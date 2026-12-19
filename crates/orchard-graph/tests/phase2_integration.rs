use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_graph::{
    affected_by, build_context, build_graph, companion_of, companion_text, ensure_graph,
    explain_node, file_words, graph_status, impact_of_change, note_links, note_search, note_stale,
    search_nodes, tag_find, tag_list_all, tag_list_file, trace_from, SearchOpts,
};
use orchard_vcs::work::read_folder;
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "orchard_p2_{name}_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn phase2_full_graph_search_links_notes_tags_and_impact() {
    let root = temp_dir("full");
    let store_dir = root.join("store");
    let work_dir = root.join("work");
    fs::create_dir_all(work_dir.join("src")).unwrap();
    fs::create_dir_all(work_dir.join("docs")).unwrap();
    fs::create_dir_all(work_dir.join("media")).unwrap();

    let signer = KeySigner::generate();
    let mut store = Store::init(
        &store_dir,
        "phase2-test",
        "code",
        &signer.public_key,
        1_700_000_000_000,
    )
    .unwrap();

    // Populate multi-language project
    fs::write(
        work_dir.join("src/auth.js"),
        r#"export function verifyToken(token, secret) {
  return token && secret && token.length > 10;
}

export class SessionManager {
  createSession(userId) {
    return verifyToken(userId, "placeholder");
  }
}
"#,
    )
    .unwrap();

    fs::write(
        work_dir.join("src/api.js"),
        r#"import { verifyToken, SessionManager } from './auth.js';

export function handleLogin(req) {
  const ok = verifyToken(req.token, req.secret);
  return { ok };
}
"#,
    )
    .unwrap();

    fs::write(
        work_dir.join("docs/auth-design.md"),
        r#"---
tags: [security, auth]
aliases: [AuthDesign]
description: "Design notes for authentication"
---
# Authentication Architecture

See [[overview]] and missing [[does-not-exist]].
The entry point is `verifyToken` in `src/auth.js::verifyToken`.
Also check `handleLogin`.
"#,
    )
    .unwrap();

    fs::write(
        work_dir.join("docs/overview.md"),
        "# Overview\nLinks back to [[auth-design]].\n",
    )
    .unwrap();

    fs::write(
        work_dir.join("media/intro.srt"),
        "1\n00:00:01,000 --> 00:00:03,000\nWelcome to Orchard knowledge graph\n",
    )
    .unwrap();

    fs::write(work_dir.join("media/bad.pptx"), b"not a zip file").unwrap();

    // Companion note via companion_text
    let comp = companion_text(
        None,
        "media/intro.srt",
        &["launch".to_string(), "brand".to_string()],
        Some("Intro caption track"),
    )
    .unwrap();
    fs::write(work_dir.join(companion_of("media/intro.srt")), &comp.text).unwrap();

    let r1 = read_folder(
        &mut store,
        &work_dir,
        "main",
        "initial multi-language commit",
        &signer,
        1_700_000_001_000,
    )
    .unwrap();
    assert!(!r1.change.is_empty());

    // 1. Build graph + status
    let (rep, snap) = build_graph(&store, "main", false, None).unwrap();
    assert!(rep.up_to_date);
    assert!(rep.nodes >= 10);
    assert!(rep.links >= 5);

    let st = graph_status(&store, "main", true).unwrap();
    assert!(st.up_to_date);
    assert!(st.maps.is_some());

    // 2. Search (exact Tier 1 + BM25F + loose + tag + under)
    let s1 = search_nodes(
        &store,
        &snap,
        &SearchOpts {
            q: "verifyToken".to_string(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!s1.rows.is_empty());
    assert_eq!(s1.rows[0].place, "src/auth.js::verifyToken");
    assert_eq!(s1.rows[0].tier, 1);

    let s_tag = search_nodes(
        &store,
        &snap,
        &SearchOpts {
            q: String::new(),
            tags: vec!["kind:function".to_string()],
            under: Some("src".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(s_tag.rows.iter().any(|r| r.name == "verifyToken"));
    assert!(s_tag.rows.iter().any(|r| r.name == "handleLogin"));

    // 3. Explain & Trace
    let exp = explain_node(&snap, "src/api.js::handleLogin").unwrap();
    assert!(exp.uses.iter().any(|u| u.other.place == "src/auth.js::verifyToken" && u.kind == "calls"));

    let tr = trace_from(&snap, "src/api.js::handleLogin", false, &[], Some(3), None).unwrap();
    assert!(tr.nodes.iter().any(|n| n.place == "src/auth.js::verifyToken"));

    let tr_in = trace_from(&snap, "src/auth.js::verifyToken", true, &[], Some(3), None).unwrap();
    assert!(tr_in.nodes.iter().any(|n| n.place == "src/api.js::handleLogin"));

    // 4. Affected
    let aff = affected_by(&snap, "src/auth.js::verifyToken", Some(3), None, None, &[], false).unwrap();
    assert!(aff.rows.iter().any(|r| r.node.place == "src/api.js::handleLogin"));

    // 5. Context
    let ctx = build_context(&store, &snap, &["src/api.js::handleLogin".to_string()], Some(1500)).unwrap();
    assert!(ctx.tokens <= 1500);
    assert!(ctx.text.contains("handleLogin"));
    assert!(ctx.text.contains("verifyToken"));

    // 6. Notes & Tags & File Words
    let nl = note_links(&snap, "docs/auth-design.md", None, &[]).unwrap();
    assert_eq!(nl.missing, 1);
    assert!(nl.links.iter().any(|l| l.kind == "names" && l.target == "verifyToken"));
    assert_eq!(nl.back.linked_by.len(), 1);

    let ns = note_search(&store, &snap, "#security", &[], None, &[], None).unwrap();
    assert!(ns.rows.iter().any(|r| r.place == "docs/auth-design.md"));

    let tf = tag_find(&snap, "launch").unwrap();
    assert_eq!(tf["rows"].as_array().unwrap().len(), 1);
    assert_eq!(tf["rows"][0]["place"], "media/intro.srt");

    let tl_file = tag_list_file(&snap, "media/intro.srt").unwrap();
    assert!(tl_file["tags"].as_array().unwrap().len() >= 2);
    let tl_all = tag_list_all(&snap);
    assert!(!tl_all["tags"].as_array().unwrap().is_empty());

    let fw_ok = file_words(&snap, "media/intro.srt").unwrap();
    assert_eq!(fw_ok.state, "read");
    assert!(fw_ok.refused.is_none());
    assert!(!fw_ok.sections.is_empty());

    let fw_bad = file_words(&snap, "media/bad.pptx").unwrap();
    assert_eq!(fw_bad.state, "refused");
    assert!(fw_bad.refused.is_some());

    // 7. Contract change -> impact + note stale
    fs::write(
        work_dir.join("src/auth.js"),
        r#"export function verifyToken(token, secret, audience) {
  return token && secret && audience && token.length > 10;
}

export class SessionManager {
  createSession(userId) {
    return verifyToken(userId, "placeholder", "web");
  }
}
"#,
    )
    .unwrap();
    let r2 = read_folder(
        &mut store,
        &work_dir,
        "main",
        "add audience parameter to verifyToken",
        &signer,
        1_700_000_005_000,
    )
    .unwrap();
    let snap2 = ensure_graph(&store, "main").unwrap();
    let imp = impact_of_change(&store, &snap2, &r2.change, None).unwrap();
    assert!(imp.touched.iter().any(|t| t.name == "verifyToken" && t.what == "contract"));
    assert!(imp.alerts.iter().any(|a| a.node.place == "src/api.js::handleLogin" && a.must));

    let stale = note_stale(&store, &snap2, None).unwrap();
    assert!(stale.rows.iter().any(|r| r.place == "docs/auth-design.md" && r.names == "verifyToken"));

    let _ = fs::remove_dir_all(&root);
}
