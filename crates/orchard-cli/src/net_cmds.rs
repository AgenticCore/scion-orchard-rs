use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_net::brain_myfiles::{
    brain_context, brain_explain, myfiles_add, myfiles_list, myfiles_open, store_links,
};
use orchard_net::ci::{ci_changes, ci_export, ci_fetch, ci_record, ci_results};
use orchard_net::git::{git_bundle, git_commit_lookup, git_compare, git_import, git_map};
use orchard_net::mcp::{serve_stdio, tool_list};
use orchard_net::server::{
    load_remotes, remote_add, remote_remove, server_limits, server_status, start_server,
};
use orchard_net::sync::{
    clone_store, load_parts, part_add, part_remove, sync_from_remote,
};
use serde_json::{json, Value as JsonValue};

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

pub fn handle_net<F>(
    sdir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");

    match cmd {
        "tools" => match sub {
            "" | "list" => {
                let list = tool_list(true);
                let mut lines = vec![format!("{} MCP tools:", list.len())];
                for t in &list {
                    lines.push(format!("  {} — {}", t.name, t.description));
                }
                Ok((json!({ "count": list.len(), "tools": list }), lines.join("\n"), 0))
            }
            "serve" => {
                let signer = load_primary().ok();
                serve_stdio(sdir, signer.as_ref())?;
                Ok((json!({ "ok": true }), String::new(), 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown tools subcommand \"{other}\"")),
        },

        "server" => match sub {
            "start" => {
                let host = opt_one(opts, "host").unwrap_or("127.0.0.1");
                let port: u16 = opt_one(opts, "port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(8420);
                let _ = start_server(sdir, host, port)?;
                Ok((json!({ "ok": true, "host": host, "port": port }), String::new(), 0))
            }
            "" | "status" => {
                let store = Store::open(sdir, true)?;
                let st = server_status(&store)?;
                let text = format!(
                    "Store {} — {} logs, {} objects, {} refs.",
                    st.store, st.logs, st.objects, st.refs
                );
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "limits" => {
                let lim = server_limits();
                let text = format!(
                    "Server limits: max_body={} bytes, max_log_page={}, protocol={}.",
                    lim.max_body_bytes, lim.max_log_page, lim.protocol
                );
                Ok((serde_json::to_value(&lim).unwrap_or_default(), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown server subcommand \"{other}\"")),
        },

        "remote" => match sub {
            "add" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "remote add needs <name> <url>"))?;
                let url = pos
                    .get(3)
                    .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "remote add needs <name> <url>"))?;
                let pin = opt_one(opts, "pin");
                let rec = remote_add(sdir, name, url, pin)?;
                let text = format!("Added remote \"{}\" -> {}.", rec.name, rec.url);
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "" | "list" => {
                let list = load_remotes(sdir)?;
                let text = if list.is_empty() {
                    "No remotes configured.".to_string()
                } else {
                    list.iter()
                        .map(|r| format!("  {}  {}", r.name, r.url))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "remotes": list }), text, 0))
            }
            "remove" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "remote remove needs <name>"))?;
                let removed = remote_remove(sdir, name)?;
                let text = if removed {
                    format!("Removed remote \"{name}\".")
                } else {
                    format!("Remote \"{name}\" not found.")
                };
                Ok((json!({ "name": name, "removed": removed }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown remote subcommand \"{other}\"")),
        },

        "clone" => {
            let src = pos
                .get(1)
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "clone needs <source> <into>"))?;
            let into = pos
                .get(2)
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "clone needs <source> <into>"))?;
            let res = clone_store(src, Path::new(into))?;
            let text = format!(
                "Cloned store {} into {} ({} changes, {} objects).",
                res.store_id, res.into, res.changes, res.objects
            );
            Ok((serde_json::to_value(&res).unwrap_or_default(), text, 0))
        }

        "fetch" | "sync" => {
            if sub == "status" {
                let store = Store::open(sdir, true)?;
                let remotes = load_remotes(sdir)?;
                let st = server_status(&store)?;
                let text = format!(
                    "Sync status: {} remotes, {} logs, {} objects.",
                    remotes.len(),
                    st.logs,
                    st.objects
                );
                return Ok((
                    json!({ "store": st.store, "remotes": remotes, "logs": st.logs, "objects": st.objects }),
                    text,
                    0,
                ));
            }
            let remote_name = opt_one(opts, "remote").or_else(|| pos.get(1).map(String::as_str));
            let signer = load_primary().ok();
            let res = sync_from_remote(sdir, remote_name, signer.as_ref())?;
            let text = format!(
                "Synced from {}: {} logs, {} rows, {} objects, {} refs.",
                res.remote, res.logs_pulled, res.rows_pulled, res.objects_pulled, res.refs_updated
            );
            Ok((serde_json::to_value(&res).unwrap_or_default(), text, 0))
        }

        "push" => {
            let remote_name = opt_one(opts, "remote");
            let remotes = load_remotes(sdir)?;
            let target = if let Some(n) = remote_name {
                remotes.into_iter().find(|r| r.name == n)
            } else {
                remotes.into_iter().next()
            }
            .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "no remote configured for push"))?;
            if target.url.starts_with("http://") || target.url.starts_with("https://") {
                return fail(
                    ErrorCode::NotLocal,
                    "push over HTTP requires server write endpoint; use local store remote or sync",
                );
            }
            // Local store push: run sync_from_remote on the target pointing back at sdir
            let dst_path = Path::new(&target.url);
            let _ = remote_add(dst_path, "_push_src", &sdir.to_string_lossy(), None)?;
            let signer = load_primary().ok();
            let res = sync_from_remote(dst_path, Some("_push_src"), signer.as_ref())?;
            let _ = remote_remove(dst_path, "_push_src");
            let text = format!(
                "Pushed to {}: {} logs, {} rows, {} objects, {} refs.",
                target.name, res.logs_pulled, res.rows_pulled, res.objects_pulled, res.refs_updated
            );
            Ok((serde_json::to_value(&res).unwrap_or_default(), text, 0))
        }

        "cache" => {
            let store = Store::open(sdir, sub == "list" || sub.is_empty())?;
            match sub {
                "add" => {
                    let machine = pos.get(2).ok_or_else(|| {
                        orchard_core::errors::OrchardError::new(ErrorCode::Usage, "cache add needs <machine>")
                    })?;
                    let signer = load_primary()?;
                    let rec = part_add(&store, &signer, "cache", machine, None)?;
                    let text = format!("Added cache {} for {}.", rec.id, rec.machine);
                    Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
                }
                "" | "list" => {
                    let list = load_parts(&store, Some("cache"))?;
                    let text = if list.is_empty() {
                        "No caches registered.".to_string()
                    } else {
                        list.iter()
                            .map(|p| format!("  {}  {}", p.id, p.machine))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    Ok((json!({ "caches": list }), text, 0))
                }
                "remove" => {
                    let pid = pos.get(2).ok_or_else(|| {
                        orchard_core::errors::OrchardError::new(ErrorCode::Usage, "cache remove needs <part>")
                    })?;
                    let signer = load_primary()?;
                    let rec = part_remove(&store, &signer, pid)?;
                    let text = format!("Removed cache {}.", rec.id);
                    Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
                }
                other => fail(ErrorCode::Usage, format!("unknown cache subcommand \"{other}\"")),
            }
        }

        "seed" => match sub {
            "make" => {
                let folder = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "seed make needs <folder>")
                })?;
                let res = clone_store(&sdir.to_string_lossy(), Path::new(folder))?;
                let store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let rec = part_add(&store, &signer, "seed", folder, Some(folder))?;
                let text = format!(
                    "Created seed {} at {} ({} changes, {} objects).",
                    rec.id, res.into, res.changes, res.objects
                );
                Ok((json!({ "part": rec, "clone": res }), text, 0))
            }
            "" | "list" => {
                let store = Store::open(sdir, true)?;
                let list = load_parts(&store, Some("seed"))?;
                let text = if list.is_empty() {
                    "No seeds registered.".to_string()
                } else {
                    list.iter()
                        .map(|p| format!("  {}  {}", p.id, p.machine))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "seeds": list }), text, 0))
            }
            "use" => {
                let seed_dir = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "seed use needs <seed> <into>")
                })?;
                let into = pos.get(3).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "seed use needs <seed> <into>")
                })?;
                let res = clone_store(seed_dir, Path::new(into))?;
                let text = format!(
                    "Seeded store {} into {} ({} changes, {} objects).",
                    res.store_id, res.into, res.changes, res.objects
                );
                Ok((serde_json::to_value(&res).unwrap_or_default(), text, 0))
            }
            "remove" => {
                let pid = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "seed remove needs <part>")
                })?;
                let store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let rec = part_remove(&store, &signer, pid)?;
                let text = format!("Removed seed {}.", rec.id);
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown seed subcommand \"{other}\"")),
        },

        "git" => match sub {
            "import" => {
                let repo = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "git import needs <repo>")
                })?;
                let mut store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let rec = git_import(&mut store, &signer, Path::new(repo), line, opt_one(opts, "reason"))?;
                let text = format!(
                    "Imported git {}@{} -> change {} ({} files).",
                    rec.branch,
                    &rec.commit[..rec.commit.len().min(12)],
                    rec.change,
                    rec.files
                );
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "compare" => {
                let repo = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "git compare needs <repo>")
                })?;
                let store = Store::open(sdir, true)?;
                let res = git_compare(&store, Path::new(repo), line, opt_one(opts, "branch"))?;
                let text = format!(
                    "Git compare ({} vs {}): {} same, {} different, {} only-in-git, {} only-in-orchard.",
                    res.branch,
                    res.line,
                    res.same,
                    res.different.len(),
                    res.only_in_git.len(),
                    res.only_in_orchard.len()
                );
                Ok((serde_json::to_value(&res).unwrap_or_default(), text, 0))
            }
            "commit" => {
                let id = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "git commit needs <id>")
                })?;
                let store = Store::open(sdir, true)?;
                let rec = git_commit_lookup(&store, id)?;
                let text = format!(
                    "{} -> change {} (branch {}, {} files)",
                    rec.commit, rec.change, rec.branch, rec.files
                );
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "" | "map" => {
                let store = Store::open(sdir, true)?;
                let list = git_map(&store)?;
                let text = if list.is_empty() {
                    "No git imports recorded.".to_string()
                } else {
                    list.iter()
                        .map(|r| format!("  {}  {}  {}", &r.commit[..r.commit.len().min(12)], r.change, r.branch))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "imports": list }), text, 0))
            }
            "bundle" => {
                let out = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "git bundle needs <out>")
                })?;
                let store = Store::open(sdir, true)?;
                let (dest, files) = git_bundle(&store, line, Path::new(out))?;
                let text = format!("Wrote git bundle {dest} ({files} files).");
                Ok((json!({ "bundle": dest, "files": files, "line": line }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown git subcommand \"{other}\"")),
        },

        "ci" => match sub {
            "changes" => {
                let store = Store::open(sdir, true)?;
                let list = ci_changes(&store, line, opt_one(opts, "since"))?;
                let text = if list.is_empty() {
                    "No changes.".to_string()
                } else {
                    list.iter()
                        .map(|c| format!("  {}  {}", c.id, c.reason))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "line": line, "changes": list }), text, 0))
            }
            "export" => {
                let out = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci export needs <file>")
                })?;
                let store = Store::open(sdir, true)?;
                let (dest, ch_n, f_n) = ci_export(&store, line, Path::new(out), opt_one(opts, "since"))?;
                let text = format!("Exported CI manifest {dest} ({ch_n} changes, {f_n} files).");
                Ok((json!({ "file": dest, "changes": ch_n, "files": f_n }), text, 0))
            }
            "fetch" => {
                let out = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci fetch needs <file> <id>")
                })?;
                let cid = pos.get(3).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci fetch needs <file> <id>")
                })?;
                let store = Store::open(sdir, true)?;
                let bytes = ci_fetch(&store, Path::new(out), cid)?;
                let text = format!("Fetched {cid} to {out} ({bytes} bytes).");
                Ok((json!({ "id": cid, "file": out, "bytes": bytes }), text, 0))
            }
            "record" => {
                let change = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci record needs <change> <name> <state>")
                })?;
                let name = pos.get(3).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci record needs <change> <name> <state>")
                })?;
                let state = pos.get(4).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci record needs <change> <name> <state>")
                })?;
                let store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let rec = ci_record(
                    &store,
                    &signer,
                    change,
                    name,
                    state,
                    opt_one(opts, "summary"),
                    opt_one(opts, "artifact"),
                )?;
                let text = format!("Recorded CI {}={} for {} ({}).", rec.name, rec.state, rec.change, rec.id);
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "results" => {
                let change = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "ci results needs <change>")
                })?;
                let store = Store::open(sdir, true)?;
                let latest = opt_flag(opts, "latest");
                let list = ci_results(&store, change, latest)?;
                let text = if list.is_empty() {
                    format!("No CI results for {change}.")
                } else {
                    list.iter()
                        .map(|r| format!("  {}  {}  {}", r.name, r.state, r.summary))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "change": change, "results": list }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown ci subcommand \"{other}\"")),
        },

        "brain" => match sub {
            "explain" => {
                let piece = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "brain explain needs <piece>")
                })?;
                let store = Store::open(sdir, false)?;
                let val = brain_explain(&store, piece, line)?;
                let text = format!("Brain explain for {piece}: ready.");
                Ok((val, text, 0))
            }
            "context" => {
                let piece = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "brain context needs <piece>")
                })?;
                let budget: usize = opt_one(opts, "budget")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(4000);
                let store = Store::open(sdir, false)?;
                let val = brain_context(&store, piece, line, budget)?;
                let text = format!("Brain context for {piece} (budget {budget}): ready.");
                Ok((val, text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown brain subcommand \"{other}\"")),
        },

        "store" => match sub {
            "links" => {
                let first = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "store links needs <first> <second>")
                })?;
                let second = pos.get(3).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "store links needs <first> <second>")
                })?;
                let pairs = store_links(Path::new(first), Path::new(second))?;
                let text = format!("Found {} shared symbol links across stores.", pairs.len());
                Ok((json!({ "count": pairs.len(), "links": pairs }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown store subcommand \"{other}\"")),
        },

        "myfiles" => match sub {
            "" => {
                let store = Store::open(sdir, true)?;
                let list = myfiles_list(&store, line, opt_flag(opts, "all"))?;
                let text = if list.is_empty() {
                    "No files in store.".to_string()
                } else {
                    list.iter()
                        .map(|f| format!("  {}  ({} bytes)", f.path, f.size))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "line": line, "files": list }), text, 0))
            }
            "open" => {
                let rel = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "myfiles open needs <path>")
                })?;
                let out_path = opt_one(opts, "out").map(Path::new);
                let store = Store::open(sdir, true)?;
                let (id, bytes, text_opt) = myfiles_open(&store, line, rel, out_path)?;
                let text = if let Some(dest) = opt_one(opts, "out") {
                    format!("Wrote {rel} ({bytes} bytes) to {dest}.")
                } else {
                    text_opt.clone().unwrap_or_else(|| format!("<binary {bytes} bytes>"))
                };
                Ok((
                    json!({ "path": rel, "id": id, "bytes": bytes, "text": text_opt }),
                    text,
                    0,
                ))
            }
            "add" => {
                let src = pos.get(2).ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Usage, "myfiles add needs <file>")
                })?;
                let mut store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let (rel, change) = myfiles_add(
                    &mut store,
                    &signer,
                    Path::new(src),
                    opt_one(opts, "as"),
                    line,
                    opt_one(opts, "reason"),
                )?;
                let text = format!("Added {rel} in change {change}.");
                Ok((json!({ "path": rel, "change": change, "line": line }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown myfiles subcommand \"{other}\"")),
        },

        _ => fail(ErrorCode::Usage, format!("unknown command \"{cmd}\"")),
    }
}
