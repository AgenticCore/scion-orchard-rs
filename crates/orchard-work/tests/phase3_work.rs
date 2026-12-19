use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_work::playbooks::{
    check_playbook_folder, load_playbooks_state, playbook_owner_set, playbook_publish,
    playbook_retire, playbook_reviewer_update, teamplace_clear, teamplace_fill,
};
use orchard_work::runs::{
    artifact_save, decision_add, lesson_add, load_runs_state, piece_check, piece_judge,
    piece_note, piece_open, playbook_score, run_add_note, run_open, run_set_state,
};
use orchard_work::sessions::{load_sessions, session_event};
use orchard_work::workspace::{
    load_workspace_entries, workspace_edit, workspace_flag, workspace_handover, workspace_save,
};

#[test]
fn phase3_work_full_lifecycle() {
    let tmp = std::env::temp_dir().join(format!(
        "orchard_p3_work_{}_{}",
        std::process::id(),
        orchard_core::ledger::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let owner = KeySigner::generate();
    let mut store = Store::init(&tmp, "work-test", "code", &owner.public_key, 1_700_000_000_000).unwrap();

    // 1. Playbooks & Teamplaces
    let pb_dir = tmp.join("release-playbook");
    std::fs::create_dir_all(pb_dir.join("phases")).unwrap();
    std::fs::write(
        pb_dir.join("PLAYBOOK.md"),
        "# Release Playbook\n\n## Prepare\nCheck tests.\n\n## Ship\nTag release.\n",
    )
    .unwrap();
    std::fs::write(pb_dir.join("phases").join("01-prepare.md"), "# Prepare\n").unwrap();

    let chk = check_playbook_folder(&pb_dir).unwrap();
    assert!(chk.ok);
    assert_eq!(chk.sections.len(), 2);
    assert_eq!(chk.phases.len(), 1);

    let pb = playbook_publish(&mut store, &owner, "release", None, Some("playbooks/release"), None, Some("v1")).unwrap();
    assert_eq!(pb.version, 1);
    playbook_owner_set(&store, &owner, "release", "p-owner").unwrap();
    playbook_reviewer_update(&store, &owner, "release", "p-alice", true).unwrap();
    playbook_retire(&store, &owner, "release", false).unwrap();
    playbook_retire(&store, &owner, "release", true).unwrap();
    teamplace_fill(&store, &owner, "release-lead", "p-owner").unwrap();
    teamplace_clear(&store, &owner, "release-lead").unwrap();
    let pb_st = load_playbooks_state(&store).unwrap();
    assert!(!pb_st.playbooks.get("release").unwrap().retired);

    // 2. Runs, Notes, Decisions, Lessons, Pieces, Judgments, Artifacts
    let run = run_open(&store, &owner, "release", "v1.0.0", Some("1")).unwrap();
    run_add_note(&mut store, &owner, &run.id, "worked", "CI ran fast").unwrap();
    decision_add(&mut store, &owner, Some(&run.id), "Ship Linux + Windows binaries").unwrap();
    lesson_add(
        &mut store,
        &owner,
        Some(&run.id),
        Some("release"),
        &["ci".to_string()],
        "Always run verify after release build",
    )
    .unwrap();
    let piece = piece_open(&store, &owner, &run.id, "verify-build", Some("v1.0.0")).unwrap();
    piece_note(&mut store, &owner, &piece.id, "piece-note", "All tests green").unwrap();
    piece_check(&mut store, &owner, &piece.id, true, Some("0 warnings")).unwrap();
    let judged = piece_judge(&mut store, &owner, &piece.id, true, Some("approved")).unwrap();
    assert_eq!(judged.verdict.as_deref(), Some("yes"));

    let art_file = tmp.join("report.txt");
    std::fs::write(&art_file, "Release v1.0.0 verification report").unwrap();
    let art = artifact_save(&mut store, &owner, &art_file, Some("verify-report"), Some(&run.id), Some("v1.0.0")).unwrap();
    assert!(art.content_id.starts_with("f_"));

    run_set_state(&store, &owner, &run.id, "run-stop", false).unwrap();
    run_set_state(&store, &owner, &run.id, "run-resume", false).unwrap();
    let closed = run_set_state(&store, &owner, &run.id, "run-close", false).unwrap();
    assert_eq!(closed.state, "closed");

    let score = playbook_score(&store, "release").unwrap();
    assert_eq!(score.total_runs, 1);
    assert_eq!(score.closed_runs, 1);
    assert_eq!(score.pieces_judged_yes, 1);
    assert_eq!(load_runs_state(&store).unwrap().artifacts.len(), 1);

    // 3. Sessions
    let s_start = session_event(&mut store, &owner, "start", None, None, Some("starting audit")).unwrap();
    session_event(&mut store, &owner, "helper", Some(&s_start.id), None, Some("ran search")).unwrap();
    session_event(&mut store, &owner, "end", Some(&s_start.id), None, None).unwrap();
    let sessions = load_sessions(&store).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].state, "ended");
    assert_eq!(sessions[0].events.len(), 3);

    // 4. Workspace & Memory
    let mem = workspace_save(&mut store, &owner, "memory", "prefs", "Prefer Rust static binaries").unwrap();
    let edited = workspace_edit(&mut store, &owner, &mem.id, None, "Prefer Rust static binaries with 0 warnings").unwrap();
    assert!(edited.text.unwrap().contains("0 warnings"));
    workspace_flag(&store, &owner, &mem.id, "workspace-pin", false).unwrap();
    workspace_flag(&store, &owner, &mem.id, "workspace-use", false).unwrap();
    workspace_flag(&store, &owner, &mem.id, "workspace-delete", false).unwrap();
    workspace_flag(&store, &owner, &mem.id, "workspace-restore", false).unwrap();
    let moved = workspace_handover(&store, &owner, &owner.key_id, "p-new-owner").unwrap();
    assert_eq!(moved, 1);
    let ws = load_workspace_entries(&store, false).unwrap();
    assert_eq!(ws.len(), 1);
    assert!(ws[0].pinned);
    assert_eq!(ws[0].uses, 1);
    assert!(!ws[0].deleted);

    let _ = std::fs::remove_dir_all(&tmp);
}
