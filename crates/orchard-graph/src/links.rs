use crate::types::{Evidence, Link, Node, Reading};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Resolve a relative import module path against `from_path` into a file path present in `all_files`.
fn resolve_module_path(from_path: &str, module: &str, all_files: &HashSet<&str>) -> Option<String> {
    let clean = module.trim();
    if clean.is_empty() {
        return None;
    }

    // Direct match
    if all_files.contains(clean) {
        return Some(clean.to_string());
    }

    let base_dir = match from_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    };

    // Rust `::` module paths: handle `crate::`, `self::`, `super::`, and cross-crate workspace imports
    // (e.g. `orchard_core::store::Store` -> `orchard-core/src/store.rs` or `crates/orchard-core/src/store.rs`).
    if clean.contains("::") && !clean.contains('/') {
        let raw_segs: Vec<&str> = clean
            .split("::")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.starts_with('{') && *s != "*")
            .collect();
        if !raw_segs.is_empty() {
            // Find the current crate's `src` prefix (e.g., `orchard-core/src` or `crates/orchard-core/src`)
            let crate_src_root: Option<&str> = from_path
                .find("/src/")
                .map(|i| &from_path[..i + 4])
                .or_else(|| if from_path.starts_with("src/") { Some("src") } else { None });
            let mut rust_candidates: Vec<String> = Vec::new();
            let push_mod_paths = |cands: &mut Vec<String>, prefix: &str, segs: &[&str]| {
                for take in [segs.len(), segs.len().saturating_sub(1)] {
                    if take == 0 {
                        continue;
                    }
                    let tail = segs[..take].join("/");
                    let base = if prefix.is_empty() {
                        tail
                    } else {
                        format!("{prefix}/{tail}")
                    };
                    cands.push(format!("{base}.rs"));
                    cands.push(format!("{base}/mod.rs"));
                }
            };
            match raw_segs[0] {
                "crate" => {
                    if let Some(root) = crate_src_root {
                        push_mod_paths(&mut rust_candidates, root, &raw_segs[1..]);
                    }
                }
                "self" => {
                    push_mod_paths(&mut rust_candidates, base_dir, &raw_segs[1..]);
                }
                "super" => {
                    let parent = base_dir.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    push_mod_paths(&mut rust_candidates, parent, &raw_segs[1..]);
                }
                crate_ident => {
                    let hyphen = crate_ident.replace('_', "-");
                    let rest = &raw_segs[1..];
                    for cname in [crate_ident, hyphen.as_str()] {
                        if rest.is_empty() {
                            rust_candidates.push(format!("{cname}/src/lib.rs"));
                            rust_candidates.push(format!("crates/{cname}/src/lib.rs"));
                        } else {
                            push_mod_paths(&mut rust_candidates, &format!("{cname}/src"), rest);
                            push_mod_paths(&mut rust_candidates, &format!("crates/{cname}/src"), rest);
                        }
                    }
                }
            }
            for cand in rust_candidates {
                if all_files.contains(cand.as_str()) {
                    return Some(cand);
                }
            }
        }
    }

    let joined = if clean.starts_with("./") || clean.starts_with("../") {
        normalize_rel_path(base_dir, clean)
    } else if (clean.contains('.') || clean.contains("::")) && !clean.contains('/') {
        // Python / Rust / Java dotted or double-colon module path
        clean.replace("::", "/").replace('.', "/")
    } else {
        clean.trim_start_matches('/').to_string()
    };

    let exts = [
        "",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".py",
        ".rs",
        ".go",
        ".java",
        ".cs",
        ".rb",
        "/index.js",
        "/index.mjs",
        "/index.ts",
        "/mod.rs",
        "/__init__.py",
    ];

    for ext in exts {
        let cand = format!("{joined}{ext}");
        if all_files.contains(cand.as_str()) {
            return Some(cand);
        }
    }

    // Fallback: unique suffix match for non-relative imports
    let suffix = format!("/{joined}");
    let mut matches: Vec<&str> = Vec::new();
    for &f in all_files {
        for ext in ["", ".js", ".mjs", ".ts", ".py", ".rs", ".go"] {
            let pat = format!("{suffix}{ext}");
            if f.ends_with(&pat) || f == format!("{joined}{ext}") {
                matches.push(f);
                break;
            }
        }
    }
    if matches.len() == 1 {
        return Some(matches[0].to_string());
    }
    None
}

fn normalize_rel_path(base_dir: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

/// Resolve all links across all files in the graph snapshot.
pub fn resolve_all_links(
    nodes: &BTreeMap<String, Node>,
    readings: &BTreeMap<String, Reading>,
) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    let mut dedup: HashSet<(String, String, String)> = HashSet::new();

    let mut push_link = |kind: &str,
                         from: String,
                         to: String,
                         how: &str,
                         score: i32,
                         rule: &str,
                         path: &str,
                         line: usize| {
        if from == to {
            return;
        }
        let key = (kind.to_string(), from.clone(), to.clone());
        if dedup.insert(key) {
            links.push(Link {
                kind: kind.to_string(),
                from,
                to,
                how: how.to_string(),
                score,
                rule: rule.to_string(),
                line: if line > 0 { Some(line) } else { None },
                evidence: if line > 0 {
                    vec![Evidence {
                        path: path.to_string(),
                        line,
                    }]
                } else {
                    Vec::new()
                },
            });
        }
    };

    // Build lookup indexes
    let mut by_place: HashMap<(&str, &str), &Node> = HashMap::new();
    let mut by_file: HashMap<&str, Vec<&Node>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<&Node>> = HashMap::new();
    let mut all_files: HashSet<&str> = HashSet::new();

    for n in nodes.values() {
        by_place.insert((n.path.as_str(), n.qual.as_str()), n);
        by_file.entry(n.path.as_str()).or_default().push(n);
        if n.kind != "file" {
            by_name.entry(n.name.as_str()).or_default().push(n);
        }
        all_files.insert(n.path.as_str());
    }

    // 1. Contains links (file -> top-level pieces, class -> methods)
    for (path, reading) in readings {
        let Some(file_node) = by_place.get(&(path.as_str(), "")).copied() else {
            continue;
        };
        for p in &reading.pieces {
            if p.kind == "file" {
                continue;
            }
            let Some(child) = by_place.get(&(path.as_str(), p.qual.as_str())).copied() else {
                continue;
            };
            let parent_node = p
                .parent
                .as_deref()
                .and_then(|pq| by_place.get(&(path.as_str(), pq)).copied())
                .unwrap_or(file_node);
            push_link(
                "contains",
                parent_node.id.clone(),
                child.id.clone(),
                "extracted",
                100,
                "contains",
                path,
                p.line,
            );
        }
    }

    // Channel collectors for cross-file HTTP routes, SQL tables, events, and env keys
    let mut http_calls: Vec<(String, String, String, usize)> = Vec::new(); // (from_id, url, path, line)
    let mut routes: Vec<(String, String, String, String, usize)> = Vec::new(); // (from_id, route, handler, path, line)
    let mut event_emits: Vec<(String, String, String, usize)> = Vec::new();
    let mut event_ons: Vec<(String, String, String, usize)> = Vec::new();
    let mut key_reads: Vec<(String, String, String, usize)> = Vec::new();
    let mut key_writes: Vec<(String, String, String, usize)> = Vec::new();

    // 2. Per-file imports, calls, extends, note code refs
    for (path, reading) in readings {
        let Some(file_node) = by_place.get(&(path.as_str(), "")).copied() else {
            continue;
        };

        // Track imported files and imported symbols for this file
        let mut imported_files: Vec<String> = Vec::new();
        let mut imported_symbols: HashMap<String, (String, String)> = HashMap::new(); // local_name -> (target_file, orig_name)

        for r in &reading.refs {
            if r.kind == "import" {
                if let Some(module) = &r.module {
                    if let Some(target_file) = resolve_module_path(path, module, &all_files) {
                        if let Some(target_node) =
                            by_place.get(&(target_file.as_str(), "")).copied()
                        {
                            push_link(
                                "imports",
                                file_node.id.clone(),
                                target_node.id.clone(),
                                "extracted",
                                100,
                                "import-file",
                                path,
                                r.line,
                            );
                        }
                        if !imported_files.contains(&target_file) {
                            imported_files.push(target_file.clone());
                        }
                        if !r.name.is_empty() {
                            let local = r.as_name.as_deref().unwrap_or(&r.name).to_string();
                            imported_symbols.insert(local, (target_file, r.name.clone()));
                        }
                    }
                }
            }
        }

        // Resolve calls, extends, routes, events, markdown code refs
        for r in &reading.refs {
            let from_node = by_place
                .get(&(path.as_str(), r.from.as_str()))
                .copied()
                .unwrap_or(file_node);

            match r.kind.as_str() {
                "call" => {
                    // Priority 1: explicitly imported symbol
                    if let Some((tf, orig)) = imported_symbols.get(&r.name) {
                        if let Some(target) = by_place.get(&(tf.as_str(), orig.as_str())).copied() {
                            push_link(
                                "calls",
                                from_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "call-imported",
                                path,
                                r.line,
                            );
                            continue;
                        }
                    }
                    // Priority 2: same-file piece
                    if let Some(same) = by_file.get(path.as_str()).and_then(|list| {
                        list.iter()
                            .find(|n| n.kind != "file" && (n.name == r.name || n.qual == r.name))
                            .copied()
                    }) {
                        push_link(
                            "calls",
                            from_node.id.clone(),
                            same.id.clone(),
                            "extracted",
                            100,
                            "call-same-file",
                            path,
                            r.line,
                        );
                        continue;
                    }
                    // Priority 3: exported symbol in any imported file
                    let mut matched_imp = None;
                    for tf in &imported_files {
                        if let Some(found) = by_file.get(tf.as_str()).and_then(|list| {
                            list.iter()
                                .find(|n| {
                                    n.kind != "file" && (n.name == r.name || n.qual == r.name)
                                })
                                .copied()
                        }) {
                            matched_imp = Some(found);
                            break;
                        }
                    }
                    if let Some(target) = matched_imp {
                        push_link(
                            "calls",
                            from_node.id.clone(),
                            target.id.clone(),
                            "extracted",
                            100,
                            "call-imported-file",
                            path,
                            r.line,
                        );
                    }
                }
                "extends" => {
                    if let Some((tf, orig)) = imported_symbols.get(&r.name) {
                        if let Some(target) = by_place.get(&(tf.as_str(), orig.as_str())).copied() {
                            push_link(
                                "extends",
                                from_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "extends-imported",
                                path,
                                r.line,
                            );
                            continue;
                        }
                    }
                    if let Some(same) = by_file.get(path.as_str()).and_then(|list| {
                        list.iter()
                            .find(|n| n.kind == "class" && n.name == r.name)
                            .copied()
                    }) {
                        push_link(
                            "extends",
                            from_node.id.clone(),
                            same.id.clone(),
                            "extracted",
                            100,
                            "extends-same-file",
                            path,
                            r.line,
                        );
                    }
                }
                "http-call" => {
                    http_calls.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "route" => {
                    let handler = r.module.clone().unwrap_or_default();
                    routes.push((
                        from_node.id.clone(),
                        r.name.clone(),
                        handler.clone(),
                        path.clone(),
                        r.line,
                    ));
                    // Link route file -> handler function if found in same or imported file
                    if !handler.is_empty() {
                        if let Some(hnode) = by_file.get(path.as_str()).and_then(|list| {
                            list.iter()
                                .find(|n| n.name == handler || n.qual == handler)
                                .copied()
                        }) {
                            push_link(
                                "handles",
                                from_node.id.clone(),
                                hnode.id.clone(),
                                "channel",
                                90,
                                "route-handler",
                                path,
                                r.line,
                            );
                        } else if let Some((tf, orig)) = imported_symbols.get(&handler) {
                            if let Some(hnode) =
                                by_place.get(&(tf.as_str(), orig.as_str())).copied()
                            {
                                push_link(
                                    "handles",
                                    from_node.id.clone(),
                                    hnode.id.clone(),
                                    "channel",
                                    90,
                                    "route-handler",
                                    path,
                                    r.line,
                                );
                            }
                        }
                    }
                }
                "event-emit" => {
                    event_emits.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "event-on" => {
                    event_ons.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "key-read" => {
                    key_reads.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "key-write" => {
                    key_writes.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "ref" if r.module.as_deref() == Some("code") => {
                    // Markdown note naming a code piece
                    if let Some((p, q)) = r.name.split_once("::") {
                        if let Some(target) = by_place.get(&(p, q)).copied() {
                            push_link(
                                "names",
                                file_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "note-names-place",
                                path,
                                r.line,
                            );
                        }
                    } else if let Some(cands) = by_name.get(r.name.as_str()) {
                        if cands.len() == 1 {
                            push_link(
                                "names",
                                file_node.id.clone(),
                                cands[0].id.clone(),
                                "extracted",
                                100,
                                "note-names-unique",
                                path,
                                r.line,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Cross-file channel links: HTTP calls -> routes, events -> listeners, key writers -> readers
    for (caller_id, url, path, line) in &http_calls {
        for (route_node_id, route_sig, _, _, _) in &routes {
            let route_path = route_sig
                .split_once(' ')
                .map(|(_, p)| p)
                .unwrap_or(route_sig);
            if url == route_path || url.ends_with(route_path) {
                push_link(
                    "requests",
                    caller_id.clone(),
                    route_node_id.clone(),
                    "channel",
                    85,
                    "http-route",
                    path,
                    *line,
                );
            }
        }
    }

    for (emit_id, ev_name, path, line) in &event_emits {
        for (on_id, on_name, _, _) in &event_ons {
            if ev_name == on_name {
                push_link(
                    "emits",
                    emit_id.clone(),
                    on_id.clone(),
                    "channel",
                    80,
                    "event-channel",
                    path,
                    *line,
                );
            }
        }
    }

    for (w_id, wk, path, line) in &key_writes {
        for (r_id, rk, _, _) in &key_reads {
            if wk == rk {
                push_link(
                    "writes-key",
                    w_id.clone(),
                    r_id.clone(),
                    "channel",
                    75,
                    "key-channel",
                    path,
                    *line,
                );
            }
        }
    }

    links.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.to.cmp(&b.to))
    });
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_rust_intra_and_cross_crate_workspace_imports() {
        let files: HashSet<&str> = [
            "orchard-core/src/store.rs",
            "orchard-core/src/errors.rs",
            "orchard-core/src/lib.rs",
            "orchard-vcs/src/work.rs",
            "orchard-vcs/src/verify.rs",
            "orchard-net/src/server.rs",
            "orchard-net/src/util.rs",
        ]
        .into_iter()
        .collect();

        // Cross-crate hyphenated workspace import (`orchard_core` -> `orchard-core/src/store.rs`)
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "orchard_core::store::Store", &files),
            Some("orchard-core/src/store.rs".to_string())
        );
        // Intra-crate `crate::` import
        assert_eq!(
            resolve_module_path("orchard-net/src/server.rs", "crate::util::list_all_refs", &files),
            Some("orchard-net/src/util.rs".to_string())
        );
        // `self::` import
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "self::verify::verify_store", &files),
            Some("orchard-vcs/src/verify.rs".to_string())
        );
        // Crate root fallback (`orchard_core::*`)
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "orchard_core::*", &files),
            Some("orchard-core/src/lib.rs".to_string())
        );
    }

    #[test]
    fn resolves_crates_prefixed_workspace_paths() {
        let files: HashSet<&str> = [
            "crates/orchard-core/src/store.rs",
            "crates/orchard-net/src/server.rs",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_module_path(
                "crates/orchard-net/src/server.rs",
                "orchard_core::store::StoreWriteLock",
                &files
            ),
            Some("crates/orchard-core/src/store.rs".to_string())
        );
    }
}
