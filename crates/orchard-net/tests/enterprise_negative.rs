use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use orchard_core::enc::Value;
use orchard_core::errors::ErrorCode;
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::registry::{append_key_event, load_checked_register};
use orchard_core::rulebook::set_rules;
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::actors::{actor_add, actor_define, actor_off, grant_give};
use orchard_governance::hidden::{hide_content, hold_set, purge_agree, purge_ask};
use orchard_governance::rights::access_set;
use orchard_net::server::{http_request, start_server_background_with_token};
use orchard_vcs::advanced::{
    bisect_reset, bisect_start, bisect_step, blame_file, propose_change, repair_plan,
    review_proposal, shelf_apply, shelf_drop, shelf_list, shelf_save, vote_proposal,
};
use orchard_vcs::work::read_folder;

fn make_store(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf, KeySigner) {
    let base = std::env::temp_dir().join(format!("orchard-ent-{tag}-{}", now_ms()));
    let _ = fs::remove_dir_all(&base);
    let store_dir = base.join("store");
    let work_dir = base.join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let owner = KeySigner::generate();
    Store::init(&store_dir, "EnterpriseAudit", "code", &owner.public_key, now_ms()).unwrap();
    (base, store_dir, work_dir, owner)
}

fn register_key(store: &Store, owner: &KeySigner, k: &KeySigner, name: &str, roles: &[&str]) {
    let mut body = BTreeMap::new();
    body.insert("key".to_string(), Value::Bytes(k.public_key.to_vec()));
    body.insert("name".to_string(), Value::Text(name.to_string()));
    body.insert("kind".to_string(), Value::Text("person".to_string()));
    body.insert("person".to_string(), Value::Text(name.to_string()));
    body.insert(
        "roles".to_string(),
        Value::List(roles.iter().map(|r| Value::Text((*r).to_string())).collect()),
    );
    body.insert("rights".to_string(), Value::List(vec![]));
    body.insert("vault".to_string(), Value::Null);
    append_key_event(&store.records, &store.id, owner, "add", body, now_ms()).unwrap();
}

#[test]
fn test_negative_sod_legal_hold_and_authority_guards() {
    let (base, store_dir, work_dir, owner) = make_store("gov");
    let mut store = Store::open(&store_dir, false).unwrap();

    let admin2 = KeySigner::generate();
    let bob = KeySigner::generate();
    register_key(&store, &owner, &admin2, "admin2", &["admin"]);
    register_key(&store, &owner, &bob, "bob", &[]);

    fs::write(work_dir.join("secret.txt"), "confidential payload\n").unwrap();
    read_folder(&mut store, &work_dir, "main", "add file for hide", &owner, now_ms()).unwrap();

    let objs = store.files.list().unwrap();
    let cid = objs[0].0.clone();

    // 1. Non-admin access_set rejected with NotAllowed
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner).unwrap();
    let err = access_set(&mut store, &reg, &[&bob], "all", None, None, "read", "try bypass").unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    // 2. Non-admin hide_content rejected with NotAllowed
    let err = hide_content(&mut store, &reg, &bob, &cid, "non-admin attempt").unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    // 3. Admin hides content, then active legal hold blocks purge_ask with ErrorCode::OnHold!
    hide_content(&mut store, &reg, &admin2, &cid, "incident 101").unwrap();
    hold_set(&mut store, &admin2, "store", "litigation hold 2026", None).unwrap();
    let err = purge_ask(&mut store, &reg, &admin2, &cid, "try purge under hold").unwrap_err();
    assert_eq!(err.code, ErrorCode::OnHold);

    // 4. Disabled AI actor grant rejected with NotAllowed
    let bot = KeySigner::generate();
    register_key(&store, &owner, &bot, "bot-1", &[]);
    let reg_bot = load_checked_register(&store.records, &store.id, &store.genesis.owner).unwrap();
    actor_define(&mut store, &owner, "triage-bot", Some("bot")).unwrap();
    actor_add(&mut store, &reg_bot, &owner, &bot.key_id, "triage-bot", Some("bot-1")).unwrap();
    actor_off(&mut store, &owner, &bot.key_id, Some("maintenance")).unwrap();
    let err = grant_give(&store, &owner, &bot.key_id, 30, None, vec!["read".to_string()], Some("test".to_string())).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    // 5. Same-admin SoD violation in a clean store without hold -> ErrorCode::NotAllowed
    let (base2, sdir2, wdir2, own2) = make_store("sod");
    let mut store2 = Store::open(&sdir2, false).unwrap();
    fs::write(wdir2.join("a.txt"), "hello sod\n").unwrap();
    read_folder(&mut store2, &wdir2, "main", "commit for sod", &own2, now_ms()).unwrap();
    let cid2 = store2.files.list().unwrap()[0].0.clone();
    let adm_sod = KeySigner::generate();
    register_key(&store2, &own2, &adm_sod, "adm_sod", &["admin"]);
    let reg2 = load_checked_register(&store2.records, &store2.id, &store2.genesis.owner).unwrap();
    hide_content(&mut store2, &reg2, &adm_sod, &cid2, "hide for sod").unwrap();
    purge_ask(&mut store2, &reg2, &adm_sod, &cid2, "ask purge").unwrap();
    let err = purge_agree(&mut store2, &reg2, &adm_sod, &cid2).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&base2);
}

#[test]
fn test_negative_cas_lock_secret_block_and_review_gate() {
    let (base, store_dir, work_dir, owner) = make_store("cas");
    let mut store = Store::open(&store_dir, false).unwrap();
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner).unwrap();

    // 1. SQLite CAS mismatch -> ErrorCode::Cas
    let v1 = store.records.set("meta", "k1", b"v1", Some(0)).unwrap();
    assert!(v1 > 0);
    let err = store.records.set("meta", "k1", b"v2", Some(0)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Cas);

    // 2. Exclusive StoreWriteLock contention -> ErrorCode::Busy
    {
        let _guard = StoreWriteLock::acquire(&store_dir).unwrap();
        let err = StoreWriteLock::acquire(&store_dir).unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
    }
    assert!(StoreWriteLock::acquire(&store_dir).is_ok());

    // 3. Secret block mode -> ErrorCode::Secret
    let mut patch = BTreeMap::new();
    patch.insert("secrets.mode".to_string(), Value::Text("hold".to_string()));
    set_rules(&store.records, &store.id, &reg, &owner, patch, now_ms()).unwrap();
    fs::write(work_dir.join("leak.env"), "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n").unwrap();
    let err = read_folder(&mut store, &work_dir, "main", "commit with secret", &owner, now_ms()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Secret);

    // 4. Guarded code.require_review -> ErrorCode::Waits
    fs::remove_file(work_dir.join("leak.env")).unwrap();
    fs::write(work_dir.join("clean.js"), "export const x = 1;\n").unwrap();
    let mut patch2 = BTreeMap::new();
    patch2.insert("code.require_review".to_string(), Value::Bool(true));
    set_rules(&store.records, &store.id, &reg, &owner, patch2, now_ms()).unwrap();
    let err = read_folder(&mut store, &work_dir, "main", "direct push blocked", &owner, now_ms()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Waits);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_negative_http_auth_methods_and_pagination() {
    let (base, store_dir, work_dir, owner) = make_store("http");
    let mut store = Store::open(&store_dir, false).unwrap();
    fs::write(work_dir.join("f.txt"), "v1\n").unwrap();
    read_folder(&mut store, &work_dir, "main", "commit 1 for http", &owner, now_ms()).unwrap();
    fs::write(work_dir.join("f.txt"), "v2\n").unwrap();
    read_folder(&mut store, &work_dir, "main", "commit 2 for http", &owner, now_ms()).unwrap();

    let (addr, _handle) =
        start_server_background_with_token(&store_dir, "127.0.0.1", 0, Some("topsecret".to_string()))
            .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let (code, _) = http_request("GET", &format!("http://{addr}/health"), None).unwrap();
    assert_eq!(code, 200);

    let (code, _) = http_request("GET", &format!("http://{addr}/logs"), None).unwrap();
    assert_eq!(code, 401);

    let (code, _) = http_request("GET", &format!("http://{addr}/logs"), Some("wrong")).unwrap();
    assert_eq!(code, 401);

    let (code, _) = http_request("POST", &format!("http://{addr}/logs"), Some("topsecret")).unwrap();
    assert_eq!(code, 405);

    let (code, _) = http_request("GET", &format!("http://{addr}/nope"), Some("topsecret")).unwrap();
    assert_eq!(code, 404);

    let (code, body) = http_request(
        "GET",
        &format!("http://{addr}/log/changes?after=0&limit=1"),
        Some("topsecret"),
    )
    .unwrap();
    assert_eq!(code, 200);
    let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["rows"].as_array().unwrap().len(), 1);
    assert_eq!(j["has_more"].as_bool(), Some(true));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_advanced_vcs_blame_shelf_bisect_propose_repair() {
    let (base, store_dir, work_dir, owner) = make_store("vcsadv");
    let mut store = Store::open(&store_dir, false).unwrap();

    fs::write(work_dir.join("app.txt"), "line1\n").unwrap();
    let r1 = read_folder(&mut store, &work_dir, "main", "first commit", &owner, now_ms()).unwrap();
    fs::write(work_dir.join("app.txt"), "line1\nline2\n").unwrap();
    let _r2 = read_folder(&mut store, &work_dir, "main", "second commit", &owner, now_ms()).unwrap();
    fs::write(work_dir.join("app.txt"), "line1\nline2\nline3\n").unwrap();
    let r3 = read_folder(&mut store, &work_dir, "main", "third commit", &owner, now_ms()).unwrap();

    let bl = blame_file(&store, "main", "app.txt").unwrap();
    assert_eq!(bl.len(), 3);
    assert_eq!(bl[0].change, r1.change);
    assert_eq!(bl[2].change, r3.change);

    let sh = shelf_save(&work_dir, "wip1").unwrap();
    assert_eq!(sh.files, 1);
    assert_eq!(shelf_list(&work_dir).unwrap().len(), 1);
    fs::write(work_dir.join("app.txt"), "dirty\n").unwrap();
    shelf_apply(&work_dir, "wip1").unwrap();
    assert!(fs::read_to_string(work_dir.join("app.txt")).unwrap().contains("line3"));
    shelf_drop(&work_dir, "wip1").unwrap();
    assert!(shelf_list(&work_dir).unwrap().is_empty());

    let bs = bisect_start(&store, &work_dir, "main", &r1.change, &r3.change).unwrap();
    assert!(!bs.done);
    let bs2 = bisect_step(&work_dir, false).unwrap();
    assert!(bs2.done);
    assert!(bs2.culprit.is_some());
    assert!(bisect_reset(&work_dir).unwrap());

    let prop = propose_change(&store, &owner, "main", "release v2 changes").unwrap();
    assert_eq!(prop.state, "open");
    let rev = review_proposal(&store, &owner, &prop.id, "looks good").unwrap();
    assert_eq!(rev.reviews, 1);
    let voted = vote_proposal(&store, &owner, &prop.id, "yes", Some("ship it")).unwrap();
    assert_eq!(voted.state, "approved");

    let rp = repair_plan(&store).unwrap();
    assert!(rp.ok);
    assert!(rp.problems.is_empty());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_loop1_path_traversal_stale_lock_and_http_input_validation() {
    let (base, store_dir, work_dir, owner) = make_store("loop1");
    let mut store = Store::open(&store_dir, false).unwrap();

    // 1. Path traversal in myfiles_add rejected with BadPath
    let local_f = base.join("ok.txt");
    fs::write(&local_f, "safe
").unwrap();
    let err = orchard_net::brain_myfiles::myfiles_add(
        &mut store,
        &owner,
        &local_f,
        Some("../../escape.txt"),
        "main",
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadPath);

    // 2. Stale lockfile with dead PID is recovered automatically
    let lock_path = store_dir.join(".orchard.lock");
    fs::write(&lock_path, "pid=99999999
").unwrap();
    {
        let _guard = StoreWriteLock::acquire(&store_dir).unwrap();
    }
    assert!(!lock_path.exists());

    // 3. HTTP server rejects invalid log_name and invalid content_id with 400
    fs::write(work_dir.join("a.txt"), "hello
").unwrap();
    read_folder(&mut store, &work_dir, "main", "loop1 commit", &owner, now_ms()).unwrap();
    let (addr, _h) = start_server_background_with_token(&store_dir, "127.0.0.1", 0, None).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let (code, _) = http_request("GET", &format!("http://{addr}/log/../../etc"), None).unwrap();
    assert_eq!(code, 400);
    let (code, _) = http_request("GET", &format!("http://{addr}/content/not_a_valid_id"), None).unwrap();
    assert_eq!(code, 400);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_loop2_governance_authority_and_state_machines() {
    use orchard_governance::actors::sign_decide;
    use orchard_governance::hidden::hold_end;
    use orchard_governance::people::{builder_add, tree_set_manager};
    use orchard_work::runs::{piece_judge, piece_open, run_open, run_set_state, RUNS_LOG};

    let (base, store_dir, _work_dir, owner) = make_store("loop2-gov-sm");
    let mut store = Store::open(&store_dir, false).unwrap();

    let admin2 = KeySigner::generate();
    let member = KeySigner::generate();
    register_key(&store, &owner, &admin2, "admin2-p", &["admin"]);
    register_key(&store, &owner, &member, "member-p", &["member"]);
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner).unwrap();

    // 1. Non-admin cannot set legal hold
    let err = hold_set(&mut store, &member, "store", "rogue hold", None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    // 2. Store-wide hold blocks hide_content with ErrorCode::OnHold
    let cid = orchard_core::content::put_bytes(&mut store.files, b"evidence-1").unwrap();
    store.files.flush().unwrap();
    let hold = hold_set(&mut store, &owner, "store", "litigation-2026", None).unwrap();
    let err = hide_content(&mut store, &reg, &owner, &cid, "try hide under hold").unwrap_err();
    assert_eq!(err.code, ErrorCode::OnHold);

    // 3. Non-admin cannot end legal hold
    let err = hold_end(&mut store, &member, &hold.id, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);

    // 4. End hold as admin, hide -> ask -> agree -> second agree rejected (terminal state)
    hold_end(&mut store, &owner, &hold.id, Some("cleared")).unwrap();
    hide_content(&mut store, &reg, &owner, &cid, "valid hide").unwrap();
    purge_ask(&mut store, &reg, &owner, &cid, "purge req").unwrap();
    purge_agree(&mut store, &reg, &admin2, &cid).unwrap();
    let err = purge_agree(&mut store, &reg, &admin2, &cid).unwrap_err();
    assert_eq!(err.code, ErrorCode::Exists);

    // 5. Double sign_decide rejected
    sign_decide(&mut store, &owner, "p_loop2_offer", "yes", Some("ok")).unwrap();
    let err = sign_decide(&mut store, &admin2, "p_loop2_offer", "no", Some("flip")).unwrap_err();
    assert_eq!(err.code, ErrorCode::Exists);

    // 6. Org-tree self-manager and 2-node cycle rejected
    builder_add(&mut store, &reg, &owner, &owner.key_id, Some("Owner"), None, None, None, None).unwrap();
    builder_add(&mut store, &reg, &owner, &admin2.key_id, Some("Admin2"), None, None, None, None).unwrap();
    let owner_p = reg.get(&owner.key_id).unwrap().person.clone();
    let admin2_p = reg.get(&admin2.key_id).unwrap().person.clone();
    assert_eq!(
        tree_set_manager(&store, &owner, &owner_p, Some(&owner_p)).unwrap_err().code,
        ErrorCode::Usage
    );
    tree_set_manager(&store, &owner, &admin2_p, Some(&owner_p)).unwrap();
    assert_eq!(
        tree_set_manager(&store, &owner, &owner_p, Some(&admin2_p)).unwrap_err().code,
        ErrorCode::Usage
    );

    // 7. Run & piece state-machine terminal guards + zero ledger pollution on unknown piece
    let run = run_open(&store, &owner, "pb-release", "v1.0", None).unwrap();
    let piece = piece_open(&store, &owner, &run.id, "lint", None).unwrap();
    piece_judge(&mut store, &owner, &piece.id, true, Some("pass")).unwrap();
    assert_eq!(
        piece_judge(&mut store, &owner, &piece.id, false, Some("rejudge")).unwrap_err().code,
        ErrorCode::Exists
    );
    let rows_before = store.records.range(RUNS_LOG, 0, 1000).unwrap().len();
    assert_eq!(
        piece_judge(&mut store, &owner, "r_0000000000000000000000000000000000000000000000000000000000000000", true, None)
            .unwrap_err()
            .code,
        ErrorCode::Unknown
    );
    let rows_after = store.records.range(RUNS_LOG, 0, 1000).unwrap().len();
    assert_eq!(rows_before, rows_after, "unknown piece must not pollute RUNS_LOG");

    run_set_state(&store, &owner, &run.id, "run-close", false).unwrap();
    assert_eq!(
        run_set_state(&store, &owner, &run.id, "run-resume", false).unwrap_err().code,
        ErrorCode::NotAllowed
    );
    assert_eq!(
        piece_open(&store, &owner, &run.id, "late-piece", None).unwrap_err().code,
        ErrorCode::NotAllowed
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_loop3_vcs_backup_git_and_symlink_safety() {
    use orchard_net::git::{git_bundle, git_compare};
    use orchard_vcs::backup::backup_store;
    use orchard_vcs::work::{redo_line, undo_line};

    let (base, store_dir, work_dir, owner) = make_store("loop3-vcs");
    let mut store = Store::open(&store_dir, false).unwrap();

    // 1. Symlink inside working folder is NOT read/exfiltrated into store
    fs::write(work_dir.join("real.txt"), "safe content
").unwrap();
    #[cfg(unix)]
    {
        let secret_outside = base.join("outside_secret.txt");
        fs::write(&secret_outside, "TOP_SECRET_HOST_FILE
").unwrap();
        std::os::unix::fs::symlink(&secret_outside, work_dir.join("leak.txt")).unwrap();
    }
    let r1 = read_folder(&mut store, &work_dir, "main", "initial commit safe", &owner, now_ms()).unwrap();
    assert_eq!(r1.added, 1, "symlink must be skipped so host file is never exfiltrated");

    // 2. Git argument injection rejected in git_compare and git_bundle
    let err = git_compare(&store, &work_dir, "main", Some("--upload-pack=evil")).unwrap_err();
    assert_eq!(err.code, ErrorCode::Usage);
    let err = git_bundle(&store, "--exec=evil", &base.join("out.bundle")).unwrap_err();
    assert!(matches!(err.code, ErrorCode::Usage | ErrorCode::BadPath));

    // 3. Backup destination inside store directory is rejected (prevents infinite recursion)
    let nested_bk = store_dir.join("nested-backup");
    let err = backup_store(&store, &nested_bk).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadPath);

    // 4. undo_line and redo_line respect StoreWriteLock (fail with Busy when lock held)
    fs::write(work_dir.join("real.txt"), "second version
").unwrap();
    read_folder(&mut store, &work_dir, "main", "second commit for undo", &owner, now_ms()).unwrap();
    let held = StoreWriteLock::acquire(&store_dir).unwrap();
    assert_eq!(undo_line(&store, "main", &owner, now_ms()).unwrap_err().code, ErrorCode::Busy);
    drop(held);
    let u = undo_line(&store, "main", &owner, now_ms()).unwrap();
    assert_eq!(u.kind, "undo");
    let held2 = StoreWriteLock::acquire(&store_dir).unwrap();
    assert_eq!(redo_line(&store, "main", &owner, now_ms()).unwrap_err().code, ErrorCode::Busy);
    drop(held2);
    let rd = redo_line(&store, "main", &owner, now_ms()).unwrap();
    assert_eq!(rd.kind, "redo");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_loop4_http_sync_store_id_guard_and_mcp_bounds() {
    use orchard_net::mcp::call_tool;
    use orchard_net::server::remote_add;
    use orchard_net::sync::sync_from_remote;

    // 1. Two DISTINCT stores: HTTP sync from Store A into Store B MUST be rejected (no cross-store corruption!)
    let (base_a, store_a, work_a, owner_a) = make_store("loop4-a");
    let (base_b, store_b, _work_b, owner_b) = make_store("loop4-b");
    {
        let mut sa = Store::open(&store_a, false).unwrap();
        fs::write(work_a.join("a.txt"), "from store A
").unwrap();
        read_folder(&mut sa, &work_a, "main", "commit on store A", &owner_a, now_ms()).unwrap();
    }
    let (srv_url, _srv_handle) = start_server_background_with_token(&store_a, "127.0.0.1", 0, None).unwrap();
    let http_url = if srv_url.starts_with("http://") { srv_url.clone() } else { format!("http://{srv_url}") };
    remote_add(&store_b, "foreign", &http_url, None).unwrap();
    let err = sync_from_remote(&store_b, Some("foreign"), Some(&owner_b)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Usage, "HTTP sync from different store_id must fail");
    // Verify Store B still has 0 changes and passes deep verify!
    let sb = Store::open(&store_b, true).unwrap();
    assert_eq!(sb.records.range("changes", 0, 100).unwrap().len(), 0);
    assert!(orchard_vcs::verify::verify_store(&sb, true).unwrap().ok);

    // 2. MCP write tools reject missing required arguments and missing signer key
    let err = call_tool(&store_b, "orchard_offer", &serde_json::json!({}), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed);
    let err = call_tool(&store_b, "orchard_offer", &serde_json::json!({}), Some(&owner_b)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Usage);
    let err = call_tool(&store_b, "orchard_keep", &serde_json::json!({"text": "   "}), Some(&owner_b)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Usage);

    let _ = fs::remove_dir_all(&base_a);
    let _ = fs::remove_dir_all(&base_b);
}

#[test]
fn test_loop5_chaos_tamper_detection_and_recovery() {
    use orchard_vcs::backup::{backup_store, restore_store};
    use orchard_vcs::verify::verify_store;

    let (base, store_dir, work_dir, owner) = make_store("loop5-chaos");
    {
        let mut store = Store::open(&store_dir, false).unwrap();
        fs::write(work_dir.join("ledger.txt"), "immutable audit record 2026
").unwrap();
        read_folder(&mut store, &work_dir, "main", "commit immutable ledger", &owner, now_ms()).unwrap();
    }

    // Take a clean backup before tampering
    let bk_dir = base.join("clean-backup");
    {
        let store = Store::open(&store_dir, true).unwrap();
        backup_store(&store, &bk_dir).unwrap();
    }

    // 1. Tamper with a pack file inside the backup and prove restore_store rejects AND cleans up dest!
    let tampered_bk = base.join("tampered-backup");
    {
        let store = Store::open(&store_dir, true).unwrap();
        backup_store(&store, &tampered_bk).unwrap();
    }
    let packs_dir = tampered_bk.join("files").join("packs");
    let mut flipped = false;
    for entry in fs::read_dir(&packs_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("pack") {
            let mut data = fs::read(&p).unwrap();
            if let Some(last) = data.last_mut() {
                *last ^= 0xFF;
                fs::write(&p, &data).unwrap();
                flipped = true;
                break;
            }
        }
    }
    assert!(flipped, "expected at least one .pack file to tamper with");

    let restore_bad = base.join("restore-should-fail");
    let err = restore_store(&tampered_bk, &restore_bad).unwrap_err();
    assert_eq!(err.code, ErrorCode::Damaged, "tampered pack must fail restore verify");
    assert!(!restore_bad.exists(), "failed restore must clean up partial destination dir");

    // 2. Tamper directly with a live store's pack file and prove verify_store(deep) + repair_plan catch it
    let live_packs = store_dir.join("files").join("packs");
    for entry in fs::read_dir(&live_packs).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("pack") {
            let mut data = fs::read(&p).unwrap();
            if let Some(last) = data.last_mut() {
                *last ^= 0xAA;
                fs::write(&p, &data).unwrap();
                break;
            }
        }
    }
    let corrupted_store = Store::open(&store_dir, true).unwrap();
    let vrep = verify_store(&corrupted_store, true).unwrap();
    assert!(!vrep.ok, "deep verify must catch bit-flipped pack");
    assert!(!vrep.problems.is_empty());
    let plan = repair_plan(&corrupted_store).unwrap();
    assert!(!plan.ok, "repair_plan must report unhealthy store");

    // 3. Clean backup still restores and verifies 100% healthy!
    let restore_ok = base.join("restore-clean");
    restore_store(&bk_dir, &restore_ok).unwrap();
    let healthy_store = Store::open(&restore_ok, true).unwrap();
    assert!(verify_store(&healthy_store, true).unwrap().ok);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_loop6_production_perimeter_origin_ratelimit_anchors_and_keys() {
    use orchard_core::keys::{load_key_file, save_key_file};
    use orchard_net::server::start_server_background_with_limit;
    use orchard_vcs::verify::{export_anchors, verify_against_anchors};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let (base, store_dir, work_dir, owner) = make_store("loop6-perim");
    {
        let mut store = Store::open(&store_dir, false).unwrap();
        fs::write(work_dir.join("prod.rs"), "pub fn prod() -> bool { true }
").unwrap();
        read_folder(&mut store, &work_dir, "main", "initial prod commit", &owner, now_ms()).unwrap();
    }

    // 1. Non-loopback bind without bearer token is refused with ErrorCode::NotAllowed
    let err = start_server_background_with_token(&store_dir, "0.0.0.0", 0, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotAllowed, "non-loopback bind without token must fail");

    // 2. Origin header validation (evil cross-origin -> 403, localhost origin -> 200) + Per-IP rate limiter (-> 429)
    let (addr, _handle) = start_server_background_with_limit(&store_dir, "127.0.0.1", 0, None, 3).unwrap();
    let send_raw = |origin: Option<&str>| -> String {
        let mut s = TcpStream::connect(&addr).unwrap();
        let mut req = format!("GET /status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(o) = origin {
            req.push_str(&format!("Origin: {o}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };
    let r_evil = send_raw(Some("https://evil.example"));
    assert!(r_evil.starts_with("HTTP/1.1 403"), "cross-origin must be 403, got: {r_evil}");
    let r_local = send_raw(Some("http://127.0.0.1:5173"));
    assert!(r_local.starts_with("HTTP/1.1 200"), "localhost origin must be 200, got: {r_local}");
    let r_ok3 = send_raw(None);
    assert!(r_ok3.starts_with("HTTP/1.1 200"), "3rd req within limit must be 200, got: {r_ok3}");
    let r_429 = send_raw(None);
    assert!(r_429.starts_with("HTTP/1.1 429"), "4th req exceeding limit=3 must be 429, got: {r_429}");

    // 3. External Witness Anchors: export -> verify passes -> split-view store rewrite caught!
    let store = Store::open(&store_dir, true).unwrap();
    let anchors = export_anchors(&store).unwrap();
    assert!(verify_against_anchors(&store, &anchors).unwrap().is_empty());

    // Simulate a split-view / rewritten store with a different history from scratch
    let (base2, store_dir2, work_dir2, owner2) = make_store("loop6-split");
    {
        let mut store2 = Store::open(&store_dir2, false).unwrap();
        fs::write(work_dir2.join("prod.rs"), "pub fn prod() -> bool { false }
").unwrap();
        read_folder(&mut store2, &work_dir2, "main", "rewritten history", &owner2, now_ms()).unwrap();
    }
    let store2 = Store::open(&store_dir2, true).unwrap();
    let probs_split = verify_against_anchors(&store2, &anchors).unwrap();
    assert!(!probs_split.is_empty(), "split-view rewritten store must fail external anchor verify");

    // Also test same store_id with tampered anchored chain hash
    let mut tampered_anchors = anchors.clone();
    if let Some(entry) = tampered_anchors.logs.get_mut("changes") {
        entry.chain = "0".repeat(64);
    }
    let probs_chain = verify_against_anchors(&store, &tampered_anchors).unwrap();
    assert!(!probs_chain.is_empty(), "mismatched chain hash must fail external anchor verify");

    // 4. Keyring safety: saved key has 0o600 permissions and chmod 644 is rejected with KeyUnsafe
    let kdir = base.join("keys");
    let kfile = save_key_file(&kdir, "prod-key", &owner, Some("s3cr3t-pass")).unwrap();
    let loaded = load_key_file(&kfile, Some("s3cr3t-pass"), &[store_dir.as_path()]).unwrap();
    assert_eq!(loaded.key_id, owner.key_id);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&kfile).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must be 0o600");
        fs::set_permissions(&kfile, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_key_file(&kfile, Some("s3cr3t-pass"), &[]).err().expect("world-readable key must fail");
        assert_eq!(err.code, ErrorCode::KeyUnsafe, "world-readable key must be rejected");
    }

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&base2);
}

#[test]
fn test_loop7_jwt_oauth_tls_guard_mcp_sandbox_and_write_queue() {
    use orchard_core::keyring::{os_keyring_available, KeyBackend};
    use orchard_net::auth::{mint_eddsa_jwt, verify_eddsa_jwt, JwtVerifierConfig};
    use orchard_net::mcp::call_tool;
    use orchard_net::server::start_server_background_with_jwt;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let (base, store_dir, work_dir, owner) = make_store("loop7-prod");
    {
        let mut store = Store::open(&store_dir, false).unwrap();
        fs::write(work_dir.join("app.rs"), "pub fn ok() -> i32 { 1 }
").unwrap();
        read_folder(&mut store, &work_dir, "main", "loop 7 init commit", &owner, now_ms()).unwrap();
    }

    // 1. OAuth 2.1 / RFC 8037 EdDSA JWT minting & verification (audience, issuer, scope, expiry)
    let now_s = now_ms() / 1000;
    let jwt_cfg = JwtVerifierConfig {
        public_key: owner.public_key,
        issuer: "https://idp.example".to_string(),
        audience: "orchard-sync".to_string(),
        required_scope: Some("orchard:read".to_string()),
    };
    let good_jwt = mint_eddsa_jwt(&owner, "https://idp.example", "alice", "orchard-sync", "orchard:read", 300, now_s).unwrap();
    let claims = verify_eddsa_jwt(&good_jwt, &jwt_cfg, now_s).unwrap();
    assert_eq!(claims.sub, "alice");
    // Expired JWT rejected
    assert_eq!(verify_eddsa_jwt(&good_jwt, &jwt_cfg, now_s + 301).unwrap_err().code, ErrorCode::NotAllowed);
    // Wrong audience rejected
    let bad_aud = mint_eddsa_jwt(&owner, "https://idp.example", "alice", "wrong-aud", "orchard:read", 300, now_s).unwrap();
    assert_eq!(verify_eddsa_jwt(&bad_aud, &jwt_cfg, now_s).unwrap_err().code, ErrorCode::NotAllowed);
    // Missing scope rejected
    let bad_scope = mint_eddsa_jwt(&owner, "https://idp.example", "alice", "orchard-sync", "other:scope", 300, now_s).unwrap();
    assert_eq!(verify_eddsa_jwt(&bad_scope, &jwt_cfg, now_s).unwrap_err().code, ErrorCode::NotAllowed);

    // 2. HTTP Server with EdDSA JWT + require_tls_header (426 without X-Forwarded-Proto: https, 401 without JWT, 200 with both)
    let (addr, _h) = start_server_background_with_jwt(&store_dir, "127.0.0.1", 0, None, Some(jwt_cfg), 100, true).unwrap();
    let send = |headers: &str| -> String {
        let mut s = TcpStream::connect(&addr).unwrap();
        let req = format!("GET /status HTTP/1.1\r\nHost: {addr}\r\n{headers}Connection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };
    assert!(send("").starts_with("HTTP/1.1 426"), "plaintext without X-Forwarded-Proto: https must be 426");
    assert!(send("X-Forwarded-Proto: https\r\n").starts_with("HTTP/1.1 401"), "missing JWT must be 401");
    let ok_resp = send(&format!("X-Forwarded-Proto: https\r\nAuthorization: Bearer {good_jwt}\r\n"));
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "valid JWT + https header must be 200, got: {ok_resp}");

    // 3. MCP path traversal in arguments rejected by sandbox guard
    let err = call_tool(&store_dir, "orchard_note_links", &serde_json::json!({"path": "../../etc/passwd"}), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadPath);

    // 4. Concurrent write-queue backoff: 2nd writer waits for 1st writer to release lock and succeeds!
    let lock1 = StoreWriteLock::acquire_with_wait(&store_dir, 0).unwrap();
    let sd_clone = store_dir.clone();
    let waiter = std::thread::spawn(move || {
        StoreWriteLock::acquire_with_wait(&sd_clone, 2000).is_ok()
    });
    std::thread::sleep(Duration::from_millis(60));
    drop(lock1);
    assert!(waiter.join().unwrap(), "queued 2nd writer must acquire lock after 1st releases");

    // 5. OS keyring detection API is callable & returns deterministic backend
    let _ = os_keyring_available();
    assert_eq!(KeyBackend::from_env(), KeyBackend::Auto);

    let _ = fs::remove_dir_all(&base);
}

/// Loop 8: RFC 7517 JWKS key rotation + jti revocation, Prometheus /metrics + SIEM JSONL log +
/// graceful shutdown drain, monotonic anti-rollback witness mirroring, 10,000-iteration parser
/// fuzz harness, and 16-thread concurrent writer stress test.
#[test]
fn test_loop8_jwks_jti_revocation_metrics_siem_graceful_shutdown_witness_mirror_fuzz_and_stress() {
    use orchard_core::delta::apply_delta;
    use orchard_core::enc::decode;
    use orchard_core::keyring::sign_via_external_hook;
    use orchard_core::keys::KeySigner;
    use orchard_core::paths::split_path;
    use orchard_net::auth::{
        mint_eddsa_jwt_with_jti, verify_eddsa_jwt, verify_eddsa_jwt_with_jwks, JtiRevocationList,
        JwksKeySet, JwtVerifierConfig,
    };
    use orchard_net::server::start_server_managed;
    use orchard_vcs::verify::{replicate_anchors_to_path, verify_store};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let base = std::env::temp_dir().join(format!("orchard-ent-loop8-{}", orchard_core::ledger::now_ms()));
    std::fs::create_dir_all(&base).unwrap();
    let store_dir = base.join("store");
    let work_dir = base.join("work");
    std::fs::create_dir_all(&work_dir).unwrap();
    let owner = KeySigner::generate();
    let mut store = Store::init(&store_dir, "loop8-store", "code", &owner.public_key, 1_700_000_000_000).unwrap();
    std::fs::write(work_dir.join("seed.txt"), b"seed\n").unwrap();
    read_folder(&mut store, &work_dir, "main", "initial loop8 seed", &owner, 1_700_000_000_100).unwrap();

    // 1. RFC 7517 JWKS multi-key rotation & jti revocation denylist
    let k1 = KeySigner::generate();
    let k2 = KeySigner::generate();
    let mut jwks = JwksKeySet::new();
    jwks.insert(k1.key_id.clone(), k1.public_key);
    jwks.insert(k2.key_id.clone(), k2.public_key);
    let jwks_json = jwks.to_jwks_json().unwrap();
    let parsed_jwks = JwksKeySet::parse_json(&jwks_json).unwrap();
    assert_eq!(parsed_jwks.len(), 2);

    let now_s = orchard_core::ledger::now_ms() / 1000;
    let tok1 = mint_eddsa_jwt_with_jti(
        &k1,
        "https://idp.example",
        "alice",
        "orchard-sync",
        "orchard:read",
        300,
        now_s,
        Some("jti-001"),
    )
    .unwrap();
    let tok2 = mint_eddsa_jwt_with_jti(
        &k2,
        "https://idp.example",
        "bob",
        "orchard-sync",
        "orchard:read",
        300,
        now_s,
        Some("jti-002"),
    )
    .unwrap();
    let mut denylist = JtiRevocationList::new();
    assert_eq!(
        verify_eddsa_jwt_with_jwks(
            &tok1,
            &parsed_jwks,
            "https://idp.example",
            "orchard-sync",
            Some("orchard:read"),
            Some(&denylist),
            now_s,
        )
        .unwrap()
        .sub,
        "alice"
    );
    assert_eq!(
        verify_eddsa_jwt_with_jwks(
            &tok2,
            &parsed_jwks,
            "https://idp.example",
            "orchard-sync",
            Some("orchard:read"),
            Some(&denylist),
            now_s,
        )
        .unwrap()
        .sub,
        "bob"
    );
    // Revoke jti-001 -> must be rejected immediately while jti-002 still works
    denylist.revoke("jti-001");
    let rev_err = verify_eddsa_jwt_with_jwks(
        &tok1,
        &parsed_jwks,
        "https://idp.example",
        "orchard-sync",
        Some("orchard:read"),
        Some(&denylist),
        now_s,
    )
    .unwrap_err();
    assert_eq!(rev_err.code, ErrorCode::NotAllowed);
    assert!(rev_err.message.contains("revoked"));

    // 2. Managed HTTP server: Prometheus /metrics, SIEM JSONL access log, and graceful shutdown
    let access_log = base.join("siem-access.jsonl");
    let handle = start_server_managed(
        &store_dir,
        "127.0.0.1",
        0,
        Some("loop8-secret".into()),
        None,
        100,
        false,
        Some(access_log.clone()),
    )
    .unwrap();
    let addr = handle.addr.clone();

    let send_raw = |req: &str| -> String {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf);
        buf
    };
    // Unauthenticated /status -> 401 (increments denied_total + SIEM log)
    let r401 = send_raw("GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(r401.starts_with("HTTP/1.1 401"));
    // Authenticated /metrics -> 200 Prometheus text
    let r_met = send_raw(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer loop8-secret\r\n\r\n",
    );
    assert!(r_met.starts_with("HTTP/1.1 200"));
    assert!(r_met.contains("orchard_http_requests_total"));
    assert!(r_met.contains("orchard_http_denied_total 1"));

    // Verify SIEM JSONL log wrote valid JSON lines
    let siem_raw = std::fs::read_to_string(&access_log).unwrap();
    let siem_lines: Vec<&str> = siem_raw.lines().collect();
    assert!(siem_lines.len() >= 2);
    let parsed_first: serde_json::Value = serde_json::from_str(siem_lines[0]).unwrap();
    assert_eq!(parsed_first["status"], 401);
    assert_eq!(parsed_first["denied_reason"], "unauthorized");

    // Graceful shutdown & drain
    handle.stop_and_drain(Duration::from_secs(2));
    assert!(TcpStream::connect(&addr).is_err(), "server must stop accepting after drain");

    // 3. Monotonic Anti-Rollback Witness Mirroring
    let inside_mirror = store_dir.join("bad-mirror.json");
    assert_eq!(
        replicate_anchors_to_path(&store, &inside_mirror).unwrap_err().code,
        ErrorCode::NotAllowed
    );
    let outside_mirror = base.join("witness-mirror/anchors.json");
    let snap1 = replicate_anchors_to_path(&store, &outside_mirror).unwrap();
    assert!(!snap1.logs.is_empty());
    // Corrupt the mirrored chain hash to simulate a rollback/equivocation mismatch -> must refuse!
    let mut bad_snap = snap1.clone();
    if let Some((_, entry)) = bad_snap.logs.iter_mut().next() {
        entry.chain = "00".repeat(32);
    }
    std::fs::write(&outside_mirror, serde_json::to_string(&bad_snap).unwrap()).unwrap();
    assert_eq!(
        replicate_anchors_to_path(&store, &outside_mirror).unwrap_err().code,
        ErrorCode::Damaged
    );

    // 4. External hardware signer hook validation
    assert_eq!(
        sign_via_external_hook("bad\ncmd", b"hello").unwrap_err().code,
        ErrorCode::Usage
    );

    // 5. 10,000-iteration deterministic fuzz harness (zero panics across all binary/text parsers)
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let next_u64 = |state: &mut u64| -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    };
    let dummy_cfg = JwtVerifierConfig {
        public_key: k1.public_key,
        issuer: "https://idp.example".into(),
        audience: "orchard-sync".into(),
        required_scope: None,
    };
    for i in 0..10_000usize {
        let len = (next_u64(&mut rng) % 64) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64(&mut rng) & 0xFF) as u8;
        }
        let _ = decode(&buf);
        let _ = apply_delta(b"base payload for delta fuzzing", &buf, None);
        if i % 4 == 0 {
            let s = String::from_utf8_lossy(&buf);
            let _ = verify_eddsa_jwt(&s, &dummy_cfg, now_s);
            let _ = split_path(&s);
        }
    }

    // 6. 16-thread concurrent writer stress test with bounded lock queueing
    let stress_store_dir = base.join("stress-store");
    let stress_owner = KeySigner::generate();
    let _ = Store::init(&stress_store_dir, "stress-store", "code", &stress_owner.public_key, 1_700_000_000_000).unwrap();
    std::env::set_var("ORCHARD_LOCK_WAIT_MS", "15000");
    let successes = Arc::new(Mutex::new(0usize));
    let mut handles = Vec::new();
    for tid in 0..16usize {
        let sdir = stress_store_dir.clone();
        let wdir = base.join(format!("stress-work-{tid}"));
        std::fs::create_dir_all(&wdir).unwrap();
        let signer = stress_owner.clone();
        let ok_cnt = Arc::clone(&successes);
        handles.push(std::thread::spawn(move || {
            let mut st = Store::open(&sdir, false).unwrap();
            std::fs::write(wdir.join(format!("f{tid}.txt")), format!("thread {tid}\n")).unwrap();
            read_folder(&mut st, &wdir, "main", &format!("stress-commit-{tid}"), &signer, 1_700_000_001_000 + (tid as i64)).unwrap();
            *ok_cnt.lock().unwrap() += 1;
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    std::env::remove_var("ORCHARD_LOCK_WAIT_MS");
    assert_eq!(*successes.lock().unwrap(), 16, "all 16 concurrent writers must succeed");
    let verified = Store::open(&stress_store_dir, true).unwrap();
    let report = verify_store(&verified, true).unwrap();
    assert!(report.ok, "stress store must pass deep verify: {:?}", report.problems);

    let _ = std::fs::remove_dir_all(&base);
}

/// Loop 9: Hierarchical Multi-Store Node Router (Hands-only, never-Legs isolation),
/// zero-restart mtime JWKS key rotation + jti revocation cut-off, and shell-free external
/// witness anchor hook (`push_anchors_via_hook`).
#[test]
fn test_loop9_hierarchical_node_router_hot_reload_jwks_jti_and_witness_hook() {
    use orchard_core::keys::KeySigner;
    use orchard_net::auth::{mint_eddsa_jwt_with_jti, HotReloadAuthState, JwksKeySet};
    use orchard_net::server::{start_node_router_managed, NodeRouterConfig};
    use orchard_vcs::verify::{export_anchors, push_anchors_via_hook};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    let base = std::env::temp_dir().join(format!(
        "orchard-ent-loop9-{}",
        orchard_core::ledger::now_ms()
    ));
    let nodes_root = base.join("nodes");
    let hands_store = nodes_root.join("acme/hands/video-project");
    let legs_store = nodes_root.join("acme/legs/finance-project");
    std::fs::create_dir_all(&hands_store).unwrap();
    std::fs::create_dir_all(&legs_store).unwrap();

    let owner = KeySigner::generate();
    let st_hands = Store::init(
        &hands_store,
        "acme-hands-video",
        "code",
        &owner.public_key,
        1_700_000_000_000,
    )
    .unwrap();
    let _st_legs = Store::init(
        &legs_store,
        "acme-legs-finance",
        "code",
        &owner.public_key,
        1_700_000_000_000,
    )
    .unwrap();

    // Setup initial JWKS with k1 + empty jti denylist
    let k1 = KeySigner::generate();
    let k2 = KeySigner::generate();
    let jwks_file = base.join("jwks.json");
    let jti_file = base.join("jti-denylist.txt");
    let mut jwks1 = JwksKeySet::new();
    jwks1.insert(k1.key_id.clone(), k1.public_key);
    std::fs::write(&jwks_file, jwks1.to_jwks_json().unwrap()).unwrap();
    std::fs::write(&jti_file, "# revoked token ids\n").unwrap();

    let auth_state = Arc::new(HotReloadAuthState::load(jwks_file.clone(), Some(jti_file.clone())).unwrap());
    let handle = start_node_router_managed(
        "127.0.0.1",
        0,
        NodeRouterConfig {
            nodes_root: nodes_root.clone(),
            issuer: "https://idp.acme.example".into(),
            audience: "orchard-nervous-system".into(),
            auth: auth_state,
            rate_limit_per_min: 100,
            require_tls_header: false,
            access_log_path: None,
        },
    )
    .unwrap();
    let addr = handle.addr.clone();

    let send_get = |path: &str, tok: &str| -> String {
        let mut s = TcpStream::connect(&addr).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf);
        buf
    };

    let now_s = orchard_core::ledger::now_ms() / 1000;
    let hands_tok = mint_eddsa_jwt_with_jti(
        &k1,
        "https://idp.acme.example",
        "designer-1",
        "orchard-nervous-system",
        "node:acme/hands/video-project",
        300,
        now_s,
        Some("jti-hands-1"),
    )
    .unwrap();

    // 1. Hands JWT reaches Hands store -> 200 OK
    let ok_resp = send_get("/node/acme/hands/video-project/status", &hands_tok);
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
    assert!(ok_resp.contains("acme-hands-video"));

    // 2. Hands JWT tries to reach Legs store -> 403 Forbidden (zero cross-team bleed!)
    let bleed_resp = send_get("/node/acme/legs/finance-project/status", &hands_tok);
    assert!(bleed_resp.starts_with("HTTP/1.1 403"), "got: {bleed_resp}");

    // 3. Path traversal rejected -> 400 Bad Request
    let trav_resp = send_get("/node/acme/hands/../../etc/status", &hands_tok);
    assert!(trav_resp.starts_with("HTTP/1.1 400"), "got: {trav_resp}");

    // 4. Zero-restart JWKS key rotation: sleep briefly so mtime advances, rotate to k2
    std::thread::sleep(Duration::from_millis(20));
    let mut jwks2 = JwksKeySet::new();
    jwks2.insert(k2.key_id.clone(), k2.public_key);
    std::fs::write(&jwks_file, jwks2.to_jwks_json().unwrap()).unwrap();
    let k2_tok = mint_eddsa_jwt_with_jti(
        &k2,
        "https://idp.acme.example",
        "designer-2",
        "orchard-nervous-system",
        "node:acme/hands/*",
        300,
        now_s,
        Some("jti-kill-99"),
    )
    .unwrap();
    let rot_resp = send_get("/node/acme/hands/video-project/status", &k2_tok);
    assert!(rot_resp.starts_with("HTTP/1.1 200"), "rotated key should pass: {rot_resp}");

    // 5. Zero-restart jti revocation cut-off: append jti-kill-99 -> immediate 401!
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(&jti_file, "jti-kill-99\n").unwrap();
    let kill_resp = send_get("/node/acme/hands/video-project/status", &k2_tok);
    assert!(kill_resp.starts_with("HTTP/1.1 401"), "revoked jti must fail: {kill_resp}");

    handle.stop_and_drain(Duration::from_secs(2));

    // 6. Shell-free external witness anchor hook (`push_anchors_via_hook`)
    let snap = export_anchors(&st_hands).unwrap();
    assert_eq!(
        push_anchors_via_hook("bad\nhook", &snap).unwrap_err().code,
        ErrorCode::Usage
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_file = base.join("witness-received.json");
        let script = base.join("witness-hook.sh");
        std::fs::write(&script, format!("#!/bin/sh\ncat > \"{}\"\n", out_file.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        push_anchors_via_hook(script.to_str().unwrap(), &snap).unwrap();
        let received = std::fs::read_to_string(&out_file).unwrap();
        assert!(received.contains(&snap.store_id));
    }

    let _ = std::fs::remove_dir_all(&base);
}
