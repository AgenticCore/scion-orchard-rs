use std::fs;
use std::process::Command;

use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::store::Store;
use orchard_graph::build_graph;
use orchard_net::brain_myfiles::{brain_context, brain_explain, myfiles_add, myfiles_list, myfiles_open};
use orchard_net::ci::{ci_changes, ci_export, ci_fetch, ci_record, ci_results};
use orchard_net::git::{git_bundle, git_commit_lookup, git_compare, git_import, git_map};
use orchard_net::mcp::{call_tool, tool_list};
use orchard_net::server::{http_get, load_remotes, remote_add, remote_remove, start_server_background};
use orchard_net::sync::{clone_store, load_parts, part_add, part_remove, sync_from_remote};
use orchard_vcs::verify::verify_store;
use orchard_vcs::work::read_folder;
use serde_json::json;

fn setup_store(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, KeySigner) {
    let base = std::env::temp_dir().join(format!("orchard-p4-{tag}-{}", now_ms()));
    let _ = fs::remove_dir_all(&base);
    let keys_dir = base.join("keys");
    let store_dir = base.join("store");
    let work_dir = base.join("work");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    let signer = KeySigner::generate();
    Store::init(&store_dir, "Phase4Test", "code", &signer.public_key, now_ms()).unwrap();
    fs::write(
        work_dir.join("engine.js"),
        "export function computeScore(x) { return x * 42; }\nexport function runAll() { return computeScore(2); }\n",
    )
    .unwrap();
    fs::write(work_dir.join("README.md"), "# Phase 4 Engine\nUses computeScore.\n").unwrap();

    let mut store = Store::open(&store_dir, false).unwrap();
    read_folder(&mut store, &work_dir, "main", "initial seed", &signer, now_ms()).unwrap();
    build_graph(&store, "main", false, None).unwrap();
    (base, store_dir, signer)
}

#[test]
fn test_mcp_21_tools_and_dispatch() {
    let (base, store_dir, signer) = setup_store("mcp");
    let list = tool_list(true);
    assert_eq!(list.len(), 21, "must expose all 21 MCP tools");

    let store = Store::open(&store_dir, false).unwrap();
    let lines = call_tool(&store_dir, "orchard_lines", &json!({}), Some(&signer)).unwrap();
    assert!(lines.get("lines").is_some());

    let files = call_tool(&store_dir, "orchard_files", &json!({ "line": "main" }), Some(&signer)).unwrap();
    assert!(files.get("files").and_then(|v| v.as_array()).unwrap().len() >= 2);

    let search = call_tool(
        &store_dir,
        "orchard_search",
        &json!({ "query": "computeScore", "line": "main" }),
        Some(&signer),
    )
    .unwrap();
    assert!(search.get("hits").is_some() || search.is_array() || search.is_object());

    let kept = call_tool(
        &store_dir,
        "orchard_keep",
        &json!({ "text": "Phase 4 MCP memory note", "kind": "fact" }),
        Some(&signer),
    )
    .unwrap();
    assert!(kept.get("id").is_some());

    let ver = verify_store(&store, true).unwrap();
    assert!(ver.ok, "store verify failed after MCP calls: {:?}", ver.problems);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_server_clone_sync_cache_seed() {
    let (base, store_dir, signer) = setup_store("sync");

    // Clone locally
    let clone_dir = base.join("clone");
    let cl = clone_store(&store_dir.to_string_lossy(), &clone_dir).unwrap();
    assert!(cl.objects > 0);

    // Add a new commit on origin
    let work2 = base.join("work");
    fs::write(work2.join("extra.js"), "export const extra = 99;\n").unwrap();
    let mut origin = Store::open(&store_dir, false).unwrap();
    read_folder(&mut origin, &work2, "main", "add extra", &signer, now_ms()).unwrap();

    // Start live HTTP server on ephemeral port 0
    let (addr, handle) = start_server_background(&store_dir, "127.0.0.1", 0).unwrap();
    let url = format!("http://{addr}");
    let health = http_get(&format!("{url}/health")).unwrap();
    assert!(String::from_utf8_lossy(&health).contains("\"ok\":true"));

    // Remote add & HTTP sync into clone
    remote_add(&clone_dir, "origin", &url, None).unwrap();
    assert_eq!(load_remotes(&clone_dir).unwrap().len(), 1);
    let sync_res = sync_from_remote(&clone_dir, Some("origin"), Some(&signer)).unwrap();
    assert!(sync_res.rows_pulled > 0, "expected rows pulled over HTTP");

    // Cache & seed parts
    let p_cache = part_add(&origin, &signer, "cache", "edge-01", None).unwrap();
    assert_eq!(load_parts(&origin, Some("cache")).unwrap().len(), 1);
    part_remove(&origin, &signer, &p_cache.id).unwrap();
    assert_eq!(load_parts(&origin, Some("cache")).unwrap().len(), 0);

    remote_remove(&clone_dir, "origin").unwrap();
    drop(handle);

    let ver = verify_store(&origin, true).unwrap();
    assert!(ver.ok, "origin verify failed: {:?}", ver.problems);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_git_ci_brain_myfiles() {
    let (base, store_dir, signer) = setup_store("doors");
    let mut store = Store::open(&store_dir, false).unwrap();

    // Create a small local git repo and import it
    let repo = base.join("sample-git");
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).status().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.name", "tester"]).status().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.email", "t@example.com"]).status().unwrap();
    fs::write(repo.join("hello.txt"), "hello from git\n").unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "."]).status().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-m", "git init"]).status().unwrap();

    let imp = git_import(&mut store, &signer, &repo, "git-line", None).unwrap();
    assert!(!imp.commit.is_empty());
    assert_eq!(git_map(&store).unwrap().len(), 1);
    let found = git_commit_lookup(&store, &imp.commit[..8]).unwrap();
    assert_eq!(found.commit, imp.commit);

    let cmp = git_compare(&store, &repo, "git-line", None).unwrap();
    assert_eq!(cmp.same, 1);
    assert!(cmp.different.is_empty());

    let bundle_path = base.join("out.bundle");
    let (_, bfiles) = git_bundle(&store, "git-line", &bundle_path).unwrap();
    assert_eq!(bfiles, 1);
    assert!(bundle_path.exists());

    // CI workflow
    let chs = ci_changes(&store, "main", None).unwrap();
    assert!(!chs.is_empty());
    let ci_manifest = base.join("ci.json");
    ci_export(&store, "main", &ci_manifest, None).unwrap();
    assert!(ci_manifest.exists());

    let ci_rec = ci_record(&store, &signer, &chs[0].id, "unit-tests", "pass", Some("all green"), None).unwrap();
    assert_eq!(ci_rec.state, "pass");
    let res = ci_results(&store, &chs[0].id, true).unwrap();
    assert_eq!(res.len(), 1);

    // myfiles + ci fetch
    let mf = myfiles_list(&store, "main", false).unwrap();
    assert!(mf.len() >= 2);
    let fetched = base.join("fetched.js");
    let nbytes = ci_fetch(&store, &fetched, &mf[0].id).unwrap();
    assert!(nbytes > 0);

    let new_local = base.join("notes.txt");
    fs::write(&new_local, "myfiles note\n").unwrap();
    let (added_rel, _) = myfiles_add(&mut store, &signer, &new_local, Some("docs/notes.txt"), "main", None).unwrap();
    assert_eq!(added_rel, "docs/notes.txt");
    let (_, _, txt) = myfiles_open(&store, "main", "docs/notes.txt", None).unwrap();
    assert_eq!(txt.as_deref(), Some("myfiles note\n"));

    // Brain explain + context
    let exp = brain_explain(&store, "computeScore", "main").unwrap();
    assert!(exp.is_object());
    let ctx = brain_context(&store, "computeScore", "main", 2000).unwrap();
    assert!(ctx.is_object());

    let ver = verify_store(&store, true).unwrap();
    assert!(ver.ok, "verify failed after git/ci/myfiles: {:?}", ver.problems);
    let _ = fs::remove_dir_all(&base);
}
