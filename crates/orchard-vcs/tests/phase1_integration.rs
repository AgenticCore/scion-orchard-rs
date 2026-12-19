use orchard_core::enc::Value;
use orchard_core::keys::KeySigner;
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::set_rules;
use orchard_core::store::Store;
use orchard_vcs::backup::{backup_store, restore_store};
use orchard_vcs::verify::verify_store;
use orchard_vcs::work::{
    checkout_folder, diff_versions, folder_status, history_of, read_folder, redo_line, undo_line,
};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("orchard-int-{label}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn full_phase1_lifecycle_and_backup_restore() {
    let root = temp_dir("lifecycle");
    let store_dir = root.join("store");
    let work_dir = root.join("work");
    let co_dir = root.join("checkout");
    let backup_dir = root.join("backup");
    let restored_dir = root.join("restored");
    std::fs::create_dir_all(&work_dir).unwrap();

    let signer = KeySigner::generate();
    let mut store = Store::init(&store_dir, "demo", "code", &signer.public_key, 1_700_000_000_000).unwrap();

    // Update rulebook
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner).unwrap();
    let mut updates = BTreeMap::new();
    updates.insert(
        "trusted".to_string(),
        Value::List(vec![Value::Text("owner".to_string())]),
    );
    set_rules(&store.records, &store.id, &reg, &signer, updates, 1_700_000_001_000).unwrap();

    // Commit 1 with a secret that must be masked
    std::fs::write(work_dir.join("config.env"), "AWS_KEY=AKIAIOSFODNN7EXAMPLE\nMODE=prod\n").unwrap();
    std::fs::write(work_dir.join("hello.txt"), "line 1\nline 2\n").unwrap();
    let r1 = read_folder(&mut store, &work_dir, "main", "initial commit with secret", &signer, 1_700_000_002_000).unwrap();
    assert_eq!(r1.added, 2);
    assert_eq!(r1.masked, vec!["config.env".to_string()]);

    // Status should be clean
    let st = folder_status(&store, &work_dir, Some("main")).unwrap();
    assert!(st.clean);

    // Commit 2 modifying hello.txt
    std::fs::write(work_dir.join("hello.txt"), "line 1\nline 2 edited\n").unwrap();
    let r2 = read_folder(&mut store, &work_dir, "main", "edit hello file content", &signer, 1_700_000_003_000).unwrap();
    assert_eq!(r2.changed, 1);

    // History & diff
    let hist = history_of(&store, "main", 10).unwrap();
    assert_eq!(hist.len(), 2);
    let diffs = diff_versions(&store, Some(&r1.change), &r2.change).unwrap();
    assert_eq!(diffs.len(), 1);
    assert!(diffs[0].patch.contains("+line 2 edited"));

    // Undo and redo
    let u = undo_line(&store, "main", &signer, 1_700_000_004_000).unwrap();
    assert_eq!(u.to, r1.change);
    let re = redo_line(&store, "main", &signer, 1_700_000_005_000).unwrap();
    assert_eq!(re.to, r2.change);

    // Checkout into fresh folder and verify secret stayed masked
    let co = checkout_folder(&store, &co_dir, "main", false).unwrap();
    assert_eq!(co.written, 2);
    let env_text = std::fs::read_to_string(co_dir.join("config.env")).unwrap();
    assert!(env_text.contains("**MASKED**"));
    assert!(!env_text.contains("AKIAIOSFODNN7EXAMPLE"));

    // Deep verify
    let report = verify_store(&store, true).unwrap();
    assert!(report.ok, "verify problems: {:?}", report.problems);
    assert_eq!(report.counts.changes, 2);
    assert_eq!(report.counts.moves, 4);

    // Backup and verified restore
    backup_store(&store, &backup_dir).unwrap();
    let restored = restore_store(&backup_dir, &restored_dir).unwrap();
    assert_eq!(restored.store, store.id);

    let _ = std::fs::remove_dir_all(&root);
}
