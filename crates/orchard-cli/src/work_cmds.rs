use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_work::playbooks::{
    check_playbook_folder, load_playbooks_state, playbook_owner_set, playbook_publish,
    playbook_retire, playbook_reviewer_update, playbook_reviewers_all, teamplace_clear,
    teamplace_fill,
};
use orchard_work::runs::{
    artifact_save, decision_add, lesson_add, load_runs_state, piece_check, piece_judge,
    piece_note, piece_open, playbook_score, run_add_note, run_open, run_set_state,
};
use orchard_work::sessions::{load_sessions, session_event};
use orchard_work::workspace::{
    load_workspace_entries, workspace_edit, workspace_flag, workspace_handover, workspace_save,
};
use serde_json::{json, Value as JsonValue};

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.last()).map(|s| s.as_str())
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

fn opt_list(opts: &BTreeMap<String, Vec<String>>, name: &str) -> Vec<String> {
    opts.get(name).cloned().unwrap_or_default()
}

pub fn handle_work<F>(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(|s| s.as_str()).unwrap_or("");

    match cmd {
        "playbook" => handle_playbook(store_dir, sub, pos, opts, load_primary),
        "teamplace" => handle_teamplace(store_dir, sub, pos, load_primary),
        "run" => handle_run(store_dir, sub, pos, opts, load_primary),
        "decision" => handle_decision(store_dir, sub, pos, opts, load_primary),
        "lesson" => handle_lesson(store_dir, sub, pos, opts, load_primary),
        "piece" => handle_piece(store_dir, sub, pos, opts, load_primary),
        "judge" => handle_judge(store_dir, pos, opts, load_primary),
        "artifact" => handle_artifact(store_dir, sub, pos, opts, load_primary),
        "session" => handle_session(store_dir, sub, pos, opts, load_primary),
        "workspace" => handle_workspace(store_dir, sub, pos, opts, load_primary, "draft"),
        "memory" => handle_workspace(store_dir, sub, pos, opts, load_primary, "memory"),
        _ => fail(ErrorCode::Usage, format!("unknown work command '{cmd}'")),
    }
}

fn handle_playbook<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "check" => {
            let folder = pos.get(2).map(|s| s.as_str()).unwrap_or(".");
            let res = check_playbook_folder(Path::new(folder))?;
            let text = if res.ok {
                format!("Playbook '{}' is valid ({} sections, {} phases).", res.title, res.sections.len(), res.phases.len())
            } else {
                format!("Playbook '{}' has issues: {}", res.title, res.issues.join("; "))
            };
            Ok((json!(res), text, if res.ok { 0 } else { 1 }))
        }
        "publish" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let pb = playbook_publish(
                &mut store,
                &signer,
                name,
                opt_one(opts, "change"),
                opt_one(opts, "path"),
                None,
                opt_one(opts, "reason"),
            )?;
            Ok((json!(pb), format!("Published playbook '{}' v{} ({}).", pb.name, pb.version, pb.id), 0))
        }
        "derive" => {
            let from = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let name = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let pb = playbook_publish(&mut store, &signer, name, None, None, Some(from), opt_one(opts, "reason"))?;
            Ok((json!(pb), format!("Derived playbook '{}' from '{}' ({}).", pb.name, from, pb.id), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_playbooks_state(&store)?;
            let list: Vec<_> = st.playbooks.into_values().collect();
            let text = if list.is_empty() {
                "No playbooks published.".to_string()
            } else {
                list.iter()
                    .map(|p| format!("{}  v{}  retired={}  owner={}", p.name, p.version, p.retired, p.owner.as_deref().unwrap_or("-")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "playbooks": list }), text, 0))
        }
        "show" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_playbooks_state(&store)?;
            let pb = st.playbooks.get(name).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown playbook '{name}'"))
            })?;
            Ok((json!(pb), format!("{} v{} ({}) retired={}", pb.name, pb.version, pb.id, pb.retired), 0))
        }
        "owner-set" => {
            let pb = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let person = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let rec = playbook_owner_set(&store, &signer, pb, person)?;
            Ok((json!(rec), format!("Set owner of '{}' to {}.", rec.name, person), 0))
        }
        "reviewers" => {
            let pb = pos.get(2).map(|s| s.as_str());
            let store = Store::open(store_dir, true)?;
            let list = playbook_reviewers_all(&store, pb)?;
            let text = if list.is_empty() { "No playbook reviewers.".to_string() } else { list.join("\n") };
            Ok((json!({ "reviewers": list }), text, 0))
        }
        "reviewer-add" | "reviewer-remove" => {
            let pb = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let person = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let rec = playbook_reviewer_update(&store, &signer, pb, person, sub == "reviewer-add")?;
            Ok((json!(rec), format!("Updated reviewers for '{}': {}", rec.name, rec.reviewers.join(", ")), 0))
        }
        "retire" => {
            let pb = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let back = opt_flag(opts, "back");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let rec = playbook_retire(&store, &signer, pb, back)?;
            Ok((json!(rec), format!("Playbook '{}' retired={}.", rec.name, rec.retired), 0))
        }
        "score" => {
            let pb = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let s = playbook_score(&store, pb)?;
            Ok((
                json!(s),
                format!("{} runs: {} total ({} closed, {} dropped), judged yes={} no={}", s.playbook, s.total_runs, s.closed_runs, s.dropped_runs, s.pieces_judged_yes, s.pieces_judged_no),
                0,
            ))
        }
        _ => fail(ErrorCode::Usage, format!("unknown playbook subcommand '{sub}'")),
    }
}

fn handle_teamplace<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "list" | "empty" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_playbooks_state(&store)?;
            let list: Vec<_> = st
                .teamplaces
                .into_values()
                .filter(|tp| sub != "empty" || tp.who.is_none())
                .collect();
            let text = if list.is_empty() {
                "No teamplaces.".to_string()
            } else {
                list.iter()
                    .map(|tp| format!("{}  who={}", tp.place, tp.who.as_deref().unwrap_or("(empty)")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "teamplaces": list }), text, 0))
        }
        "fill" => {
            let place = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let who = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let tp = teamplace_fill(&store, &signer, place, who)?;
            Ok((json!(tp), format!("Filled teamplace {} with {}.", tp.place, who), 0))
        }
        "clear" => {
            let place = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let tp = teamplace_clear(&store, &signer, place)?;
            Ok((json!(tp), format!("Cleared teamplace {}.", tp.place), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown teamplace subcommand '{sub}'")),
    }
}

fn handle_run<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "open" => {
            let pb = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let item = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let r = run_open(&store, &signer, pb, item, opt_one(opts, "version"))?;
            Ok((json!(r), format!("Opened run {} for playbook '{}' on {}.", r.id, r.playbook, r.item), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let pb_filter = opt_one(opts, "playbook");
            let open_only = opt_flag(opts, "open");
            let list: Vec<_> = st
                .runs
                .into_values()
                .filter(|r| pb_filter.is_none() || Some(r.playbook.as_str()) == pb_filter)
                .filter(|r| !open_only || r.state == "open")
                .collect();
            let text = if list.is_empty() {
                "No runs.".to_string()
            } else {
                list.iter()
                    .map(|r| format!("{}  {}  item={}  state={}", r.id, r.playbook, r.item, r.state))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "runs": list }), text, 0))
        }
        "show" | "brief" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let r = st.runs.get(rid).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown run {rid}"))
            })?;
            let text = format!(
                "Run {}  playbook={}  item={}  state={}  pieces={}  notes={}  decisions={}",
                r.id, r.playbook, r.item, r.state, r.pieces.len(), r.notes.len(), r.decisions.len()
            );
            Ok((json!(r), text, 0))
        }
        "stop" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let r = run_set_state(&store, &signer, rid, "run-stop", false)?;
            Ok((json!(r), format!("Stopped run {}.", r.id), 0))
        }
        "resume" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let r = run_set_state(&store, &signer, rid, "run-resume", false)?;
            Ok((json!(r), format!("Resumed run {}.", r.id), 0))
        }
        "close" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let dropped = opt_flag(opts, "dropped");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let r = run_set_state(&store, &signer, rid, "run-close", dropped)?;
            Ok((json!(r), format!("Closed run {} ({}).", r.id, r.state), 0))
        }
        "notes" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let text_arg = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let label = if opt_flag(opts, "worked") {
                "worked"
            } else if opt_flag(opts, "changed") {
                "changed"
            } else if opt_flag(opts, "obstacle") {
                "obstacle"
            } else {
                "note"
            };
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let n = run_add_note(&mut store, &signer, rid, label, text_arg)?;
            Ok((json!(n), format!("Added {} note {} to run {}.", n.label, n.id, n.run), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown run subcommand '{sub}'")),
    }
}

fn handle_decision<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let text_arg = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let d = decision_add(&mut store, &signer, opt_one(opts, "run"), text_arg)?;
            Ok((json!(d), format!("Recorded decision {}.", d.id), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let text = if st.decisions.is_empty() {
                "No decisions.".to_string()
            } else {
                st.decisions
                    .iter()
                    .map(|d| format!("{}  {}", d.id, d.text))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "decisions": st.decisions }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown decision subcommand '{sub}'")),
    }
}

fn handle_lesson<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let text_arg = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let tags = opt_list(opts, "tag");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let l = lesson_add(&mut store, &signer, opt_one(opts, "run"), opt_one(opts, "playbook"), &tags, text_arg)?;
            Ok((json!(l), format!("Recorded lesson {}.", l.id), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let pb = opt_one(opts, "playbook");
            let run = opt_one(opts, "run");
            let list: Vec<_> = st
                .lessons
                .into_iter()
                .filter(|l| pb.is_none() || l.playbook.as_deref() == pb)
                .filter(|l| run.is_none() || l.run.as_deref() == run)
                .collect();
            let text = if list.is_empty() {
                "No lessons.".to_string()
            } else {
                list.iter()
                    .map(|l| format!("{}  {}", l.id, l.text))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "lessons": list }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown lesson subcommand '{sub}'")),
    }
}

fn handle_piece<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "open" => {
            let rid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let name = pos.get(3).map(|s| s.as_str()).unwrap_or("piece");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let p = piece_open(&store, &signer, rid, name, opt_one(opts, "item"))?;
            Ok((json!(p), format!("Opened piece {} in run {}.", p.id, p.run), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let list: Vec<_> = st.pieces.into_values().collect();
            let text = if list.is_empty() {
                "No pieces.".to_string()
            } else {
                list.iter()
                    .map(|p| format!("{}  run={}  {}  state={}", p.id, p.run, p.name, p.state))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "pieces": list }), text, 0))
        }
        "show" => {
            let pid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let p = st.pieces.get(pid).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown piece {pid}"))
            })?;
            Ok((json!(p), format!("{}  run={}  {}  state={}  verdict={}", p.id, p.run, p.name, p.state, p.verdict.as_deref().unwrap_or("-")), 0))
        }
        "note" | "give" => {
            let pid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let text_arg = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let kind = if sub == "give" { "piece-give" } else { "piece-note" };
            let p = piece_note(&mut store, &signer, pid, kind, text_arg)?;
            Ok((json!(p), format!("Updated piece {}.", p.id), 0))
        }
        "check" => {
            let pid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let met = !opt_flag(opts, "not-met");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let p = piece_check(&mut store, &signer, pid, met, opt_one(opts, "note"))?;
            Ok((json!(p), format!("Checked piece {}: met={}.", p.id, met), 0))
        }
        "return" => {
            let pid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let p = piece_note(&mut store, &signer, pid, "piece-return", opt_one(opts, "ask-for").unwrap_or("returned"))?;
            Ok((json!(p), format!("Returned piece {}.", p.id), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown piece subcommand '{sub}'")),
    }
}

fn handle_judge<F>(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let pid = pos.get(1).map(|s| s.as_str()).unwrap_or("");
    let yes = !opt_flag(opts, "no");
    let mut store = Store::open(store_dir, false)?;
    let signer = load_primary()?;
    let p = piece_judge(&mut store, &signer, pid, yes, opt_one(opts, "reason").or_else(|| opt_one(opts, "ask-for")))?;
    Ok((json!(p), format!("Judged piece {}: {}.", p.id, if yes { "yes" } else { "no" }), 0))
}

fn handle_artifact<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "save" => {
            let file = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let a = artifact_save(
                &mut store,
                &signer,
                Path::new(file),
                opt_one(opts, "as"),
                opt_one(opts, "run"),
                opt_one(opts, "item"),
            )?;
            Ok((json!(a), format!("Saved artifact {} ({}, {} bytes).", a.id, a.name, a.size), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let list: Vec<_> = st.artifacts.into_values().collect();
            let text = if list.is_empty() {
                "No artifacts.".to_string()
            } else {
                list.iter()
                    .map(|a| format!("{}  {}  {} bytes  content={}", a.id, a.name, a.size, a.content_id))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "artifacts": list }), text, 0))
        }
        "show" => {
            let aid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let a = st.artifacts.get(aid).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown artifact {aid}"))
            })?;
            Ok((json!(a), format!("{}  {}  content={}  size={}", a.id, a.name, a.content_id, a.size), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown artifact subcommand '{sub}'")),
    }
}

fn handle_session<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "event" => {
            let ev_type = pos.get(2).map(|s| s.as_str()).unwrap_or("start");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let ev = session_event(
                &mut store,
                &signer,
                ev_type,
                opt_one(opts, "session"),
                opt_one(opts, "grant"),
                opt_one(opts, "detail").or_else(|| opt_one(opts, "note")),
            )?;
            Ok((json!(ev), format!("Recorded {} ({}).", ev.kind, ev.id), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let open_only = opt_flag(opts, "open");
            let list: Vec<_> = load_sessions(&store)?
                .into_iter()
                .filter(|s| !open_only || s.state == "open")
                .collect();
            let text = if list.is_empty() {
                "No sessions.".to_string()
            } else {
                list.iter()
                    .map(|s| format!("{}  actor={}  state={}  events={}", s.id, s.actor, s.state, s.events.len()))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "sessions": list }), text, 0))
        }
        "show" => {
            let sid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let s = load_sessions(&store)?
                .into_iter()
                .find(|x| x.id == sid)
                .ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown session {sid}"))
                })?;
            Ok((json!(s), format!("{}  actor={}  state={}  events={}", s.id, s.actor, s.state, s.events.len()), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown session subcommand '{sub}'")),
    }
}

fn handle_workspace<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
    default_kind: &str,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "save" => {
            let text_arg = opt_one(opts, "text")
                .or_else(|| pos.get(2).map(|s| s.as_str()))
                .unwrap_or("");
            let title = opt_one(opts, "title").unwrap_or(default_kind);
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_save(&mut store, &signer, default_kind, title, text_arg)?;
            Ok((json!(e), format!("Saved {} entry {} ('{}').", e.kind, e.id, e.title), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let include_deleted = opt_flag(opts, "all");
            let list: Vec<_> = load_workspace_entries(&store, false)?
                .into_iter()
                .filter(|e| include_deleted || (!e.deleted && !e.expired))
                .collect();
            let text = if list.is_empty() {
                "No workspace entries.".to_string()
            } else {
                list.iter()
                    .map(|e| format!("{}  [{}]  {}  pinned={}  uses={}", e.id, e.kind, e.title, e.pinned, e.uses))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "entries": list }), text, 0))
        }
        "show" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let e = load_workspace_entries(&store, true)?
                .into_iter()
                .find(|x| x.id == eid)
                .ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown workspace entry {eid}"))
                })?;
            let text = format!(
                "{}  [{}]  {}\n{}",
                e.id,
                e.kind,
                e.title,
                e.text.as_deref().unwrap_or("")
            );
            Ok((json!(e), text, 0))
        }
        "edit" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let text_arg = opt_one(opts, "text")
                .or_else(|| pos.get(3).map(|s| s.as_str()))
                .unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_edit(&mut store, &signer, eid, opt_one(opts, "title"), text_arg)?;
            Ok((json!(e), format!("Updated workspace entry {}.", e.id), 0))
        }
        "delete" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_flag(&store, &signer, eid, "workspace-delete", false)?;
            Ok((json!(e), format!("Deleted workspace entry {}.", e.id), 0))
        }
        "restore" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_flag(&store, &signer, eid, "workspace-restore", false)?;
            Ok((json!(e), format!("Restored workspace entry {}.", e.id), 0))
        }
        "pin" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let off = opt_flag(opts, "off");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_flag(&store, &signer, eid, "workspace-pin", off)?;
            Ok((json!(e), format!("Workspace entry {} pinned={}.", e.id, e.pinned), 0))
        }
        "use" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_flag(&store, &signer, eid, "workspace-use", false)?;
            Ok((json!(e), format!("Recorded use of workspace entry {} (uses={}).", e.id, e.uses), 0))
        }
        "expire" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = workspace_flag(&store, &signer, eid, "workspace-expire", false)?;
            Ok((json!(e), format!("Expired workspace entry {}.", e.id), 0))
        }
        "handover" => {
            let from = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let to = opt_one(opts, "to").unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let moved = workspace_handover(&store, &signer, from, to)?;
            Ok((json!({ "from": from, "to": to, "count": moved }), format!("Handed over workspace entries from {from} to {to} ({moved} owned)."), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown workspace subcommand '{sub}'")),
    }
}
