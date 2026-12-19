use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_graph::{
    affected_by, build_context, build_graph, companion_of, companion_text, ensure_graph, ensure_graph_lite, ensure_graph_search,
    explain_node, file_words, graph_status, impact_of_change, measure_gold, note_links,
    note_search, note_stale, search_nodes, tag_find, tag_list_all, tag_list_file, target_of,
    trace_from, SearchOpts,
};
use orchard_vcs::work::read_folder;
use serde_json::{json, Value as JsonValue};
use std::collections::BTreeMap;
use std::path::Path;

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

fn opt_list(opts: &BTreeMap<String, Vec<String>>, name: &str) -> Vec<String> {
    opts.get(name).cloned().unwrap_or_default()
}

fn opt_usize(opts: &BTreeMap<String, Vec<String>>, name: &str) -> Option<usize> {
    opt_one(opts, name).and_then(|s| s.parse::<usize>().ok())
}

fn to_json<T: serde::Serialize>(val: &T) -> Result<JsonValue> {
    serde_json::to_value(val).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))
}

fn fmt_size(n: usize) -> String {
    if n >= 1_048_576 {
        format!("{} MiB", n / 1_048_576)
    } else if n >= 1024 {
        format!("{} KiB", n / 1024)
    } else {
        format!("{n} bytes")
    }
}

pub fn handle_graph(
    store_dir: Option<&Path>,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line")
        .or_else(|| opt_one(opts, "at"))
        .unwrap_or("main");
    let helpers = opt_usize(opts, "helpers");

    match sub {
        "build" | "rebuild" => {
            let sdir = store_dir.ok_or_else(|| {
                OrchardError::new(
                    ErrorCode::Usage,
                    "a store folder is needed (--store or ORCHARD_STORE)",
                )
            })?;
            let store = Store::open(sdir, false)?;
            let rebuild = sub == "rebuild";
            let (report, _snap) = build_graph(&store, line, rebuild, helpers)?;
            let json_out = to_json(&report)?;
            let headline = if report.rebuilt {
                format!("The graph of the line \"{}\" was built from nothing.", report.line)
            } else if report.changes > 0 || report.linked > 0 {
                format!("The graph of the line \"{}\" was brought up.", report.line)
            } else {
                format!("The graph of the line \"{}\" was up to date already.", report.line)
            };
            let text = format!(
                "{headline}\n  changes walked {}, files read {}, files whose links were worked out {}\n  the line stands at   {}\n  the graph stands at  {}\n  files {}, nodes {}, links {}\n  Part 1, the files of this line: {} files, {} as they are.\n  Part 2, the graph and the word index: {} on this computer.\n  the index of words (format {}): {} files, {} different words",
                report.changes,
                report.read,
                report.linked,
                report.head.as_deref().unwrap_or("-"),
                report.at.as_deref().unwrap_or("-"),
                report.files,
                report.nodes,
                report.links,
                report.part_one.files,
                fmt_size(report.part_one.bytes),
                fmt_size(report.part_two.bytes),
                report.words.format,
                report.words.files,
                report.words.words
            );
            Ok((json_out, text, 0))
        }
        "status" => {
            let sdir = store_dir.ok_or_else(|| {
                OrchardError::new(
                    ErrorCode::Usage,
                    "a store folder is needed (--store or ORCHARD_STORE)",
                )
            })?;
            let store = Store::open(sdir, false)?;
            let detail = opt_flag(opts, "detail");
            let report = graph_status(&store, line, detail)?;
            let exit = if report.up_to_date { 0 } else { 2 };
            let json_out = to_json(&report)?;
            let state = if report.up_to_date {
                format!("The graph of the line \"{}\" is up to date.", report.line)
            } else if report.at.is_none() {
                format!("The graph of the line \"{}\" is not built yet.", report.line)
            } else {
                format!("The graph of the line \"{}\" is behind the line.", report.line)
            };
            let text = format!(
                "{state}\n  the line stands at   {}\n  the graph stands at  {}\n  files {}, nodes {}, links {}\n  Part 1, the files of this line: {} files, {} as they are.\n  Part 2, the graph and the word index: {} on this computer.",
                report.head.as_deref().unwrap_or("-"),
                report.at.as_deref().unwrap_or("-"),
                report.files,
                report.nodes,
                report.links,
                report.part_one.files,
                fmt_size(report.part_one.bytes),
                fmt_size(report.part_two.bytes),
            );
            Ok((json_out, text, exit))
        }
        "measure" => {
            let gold = pos.get(2).ok_or_else(|| {
                OrchardError::new(ErrorCode::Usage, "graph measure needs a GOLD folder")
            })?;
            let report = measure_gold(Path::new(gold))?;
            let exit = if report.ok { 0 } else { 2 };
            let json_out = to_json(&report)?;
            let text = format!(
                "Measured {} gold project(s). {}",
                report.projects.len(),
                if report.ok {
                    "The measure holds."
                } else {
                    "The measure does NOT hold."
                }
            );
            Ok((json_out, text, exit))
        }
        _ => fail(
            ErrorCode::Usage,
            "unknown graph subcommand (use build, rebuild, status, measure)",
        ),
    }
}

pub fn handle_search(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let line = opt_one(opts, "line")
        .or_else(|| opt_one(opts, "at"))
        .unwrap_or("main");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph_search(&store, line)?;
    let q = pos[1..].join(" ");
    let search_opts = SearchOpts {
        q,
        tags: opt_list(opts, "tag"),
        under: opt_one(opts, "under").map(str::to_string),
        not_under: opt_list(opts, "not-under"),
        limit: opt_usize(opts, "limit"),
        loose: opt_flag(opts, "loose"),
    };
    let res = search_nodes(&store, &snap, &search_opts)?;
    let exit = if res.rows.is_empty() { 2 } else { 0 };
    let json_out = to_json(&res)?;
    let text = if res.rows.is_empty() {
        "Nothing found that you may read. In the text every word you give must stand in the same file; try fewer words.".to_string()
    } else {
        let mut lines = Vec::new();
        for r in &res.rows {
            lines.push(format!(
                "{}  ({}, line {}, found by {})  {}",
                r.place,
                r.kind,
                r.at.unwrap_or(r.line),
                r.why,
                r.sig.chars().take(80).collect::<String>()
            ));
            if !r.text.is_empty() {
                lines.push(format!("  {}, line {}: {}", r.path, r.at.unwrap_or(r.line), r.text));
            }
        }
        if res.left_out > 0 {
            lines.push(format!("{} more pieces left out (a limit was reached).", res.left_out));
        }
        lines.join("\n")
    };
    Ok((json_out, text, exit))
}

pub fn handle_explain(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let piece = pos
        .get(1)
        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "explain needs PIECE"))?;
    let line = opt_one(opts, "line").unwrap_or("main");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph(&store, line)?;
    let res = explain_node(&snap, piece)?;
    let json_out = to_json(&res)?;
    let mut lines = vec![
        res.node.place.clone(),
        format!(
            "  {}{}, lines {}-{}{}, layer {}",
            res.node.kind,
            if res.node.exported { ", exported" } else { "" },
            res.node.line,
            res.node.end_line,
            res.node
                .language
                .as_deref()
                .map(|l| format!(", {l}"))
                .unwrap_or_default(),
            res.layer
        ),
        format!(
            "  contract: {}",
            if res.node.sig.is_empty() {
                "-"
            } else {
                &res.node.sig
            }
        ),
        format!("  id {}, version {}, {} version(s)", res.node.id, res.node.version, res.versions),
        format!("  tags: {}", res.tags.join(" ")),
    ];
    if let Some(ref si) = res.stands_in {
        lines.push(format!("  stands in: {}  ({}, line {})", si.place, si.kind, si.line));
    }
    if !res.holds.is_empty() {
        let names: Vec<&str> = res.holds.iter().map(|h| h.name.as_str()).collect();
        lines.push(format!("  holds: {}", names.join(", ")));
    }
    lines.push(if res.uses.is_empty() {
        "Uses nothing the graph knows.".to_string()
    } else {
        format!("Uses ({}):", res.uses.len())
    });
    for u in &res.uses {
        lines.push(format!(
            "  {}  ({})  score {}  {}",
            u.kind, u.how, u.score, u.other.place
        ));
    }
    lines.push(if res.used_by.is_empty() {
        "Nothing the graph knows uses it.".to_string()
    } else {
        format!("Used by ({}):", res.used_by.len())
    });
    for u in &res.used_by {
        lines.push(format!(
            "  {}  ({})  score {}  {}",
            u.kind, u.how, u.score, u.other.place
        ));
    }
    Ok((json_out, lines.join("\n"), 0))
}

pub fn handle_trace(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let piece = pos
        .get(1)
        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "trace needs PIECE"))?;
    let line = opt_one(opts, "line").unwrap_or("main");
    let inward = opt_flag(opts, "inward");
    let kinds = opt_list(opts, "link");
    let depth = opt_usize(opts, "depth");
    let limit = opt_usize(opts, "limit");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph_lite(&store, line)?;
    let res = trace_from(&snap, piece, inward, &kinds, depth, limit)?;
    let json_out = to_json(&res)?;
    let places: BTreeMap<&str, &str> = res
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.place.as_str()))
        .collect();
    let mut lines = vec![format!(
        "From {}, {}, {} links deep: {} pieces.",
        res.node.place,
        if inward {
            "inward (what uses it)"
        } else {
            "outward (what it uses)"
        },
        res.depth,
        res.nodes.len().saturating_sub(1)
    )];
    for s in &res.steps {
        let indent = "  ".repeat(s.hops);
        let fp = places.get(s.from.as_str()).copied().unwrap_or(&s.from);
        let tp = places.get(s.to.as_str()).copied().unwrap_or(&s.to);
        lines.push(format!("{indent}{fp}  --{} ({})-->  {tp}", s.kind, s.score));
    }
    if res.deeper {
        lines.push("The walk stopped at the depth; there is more behind it (--depth).".to_string());
    }
    Ok((json_out, lines.join("\n"), 0))
}

pub fn handle_affected(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let piece = pos
        .get(1)
        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "affected needs PIECE"))?;
    let line = opt_one(opts, "line").unwrap_or("main");
    let depth = opt_usize(opts, "depth");
    let limit = opt_usize(opts, "limit");
    let under = opt_one(opts, "under");
    let not_under = opt_list(opts, "not-under");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph_lite(&store, line)?;
    let res = affected_by(&snap, piece, depth, limit, under, &not_under, false)?;
    let json_out = to_json(&res)?;
    let mut lines = vec![if res.rows.is_empty() {
        format!("Nothing the graph knows depends on {}.", res.node.place)
    } else {
        format!(
            "If {} changes its contract, {} piece(s) are affected:",
            res.node.place,
            res.rows.len()
        )
    }];
    for r in &res.rows {
        lines.push(format!(
            "  {}  over {}  {} hop(s)  {}%{}",
            r.node.place,
            r.kind,
            r.hops,
            r.confidence,
            if r.hub { " (damped)" } else { "" }
        ));
    }
    Ok((json_out, lines.join("\n"), 0))
}

pub fn handle_impact(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let change = pos
        .get(1)
        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "impact needs CHANGE (c_...)"))?;
    let line = opt_one(opts, "line").unwrap_or("main");
    let limit = opt_usize(opts, "limit");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph_lite(&store, line)?;
    let res = impact_of_change(&store, &snap, change, limit)?;
    let json_out = to_json(&res)?;
    let mut lines = vec![format!(
        "The change {} touched {} piece(s):",
        res.change,
        res.touched.len()
    )];
    for (i, t) in res.touched.iter().enumerate() {
        lines.push(format!("  {}. {}  ({})  {}", i + 1, t.place, t.kind, t.what));
    }
    lines.push(if res.alerts.is_empty() {
        "No alerts: nothing that depends on a changed contract.".to_string()
    } else {
        format!("Alerts ({}):", res.alerts.len())
    });
    for a in &res.alerts {
        lines.push(format!(
            "  {}  {}  over {}  {}%{}",
            if a.must { "MUST ACT" } else { "look at" },
            a.node.place,
            a.kind,
            a.confidence,
            if a.hub { " (damped)" } else { "" }
        ));
    }
    Ok((json_out, lines.join("\n"), 0))
}

pub fn handle_context(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    if pos.len() < 2 {
        return fail(ErrorCode::Usage, "context needs at least one PIECE");
    }
    let line = opt_one(opts, "line").unwrap_or("main");
    let budget = opt_usize(opts, "budget");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph_lite(&store, line)?;
    let res = build_context(&store, &snap, &pos[1..], budget)?;
    let json_out = to_json(&res)?;
    let text = format!(
        "{}({} pieces, {} bytes, {} of {} tokens; the {} files they stand in hold {} bytes)",
        res.text,
        res.pieces.len(),
        res.bytes,
        res.tokens,
        res.budget,
        res.files,
        res.raw_bytes
    );
    Ok((json_out, text, 0))
}

pub fn handle_note(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");
    let store = Store::open(store_dir, false)?;
    let snap = ensure_graph(&store, line)?;

    match sub {
        "links" => {
            let note = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "note links needs NOTE"))?;
            let under = opt_one(opts, "under");
            let not_under = opt_list(opts, "not-under");
            let res = note_links(&snap, note, under, &not_under)?;
            let json_out = to_json(&res)?;
            let mut lines = vec![format!("{}: {}", res.note.store, res.note.place)];
            if !res.tags.is_empty() {
                let ts: Vec<String> = res.tags.iter().map(|t| format!("#{t}")).collect();
                lines.push(format!("  tags: {}", ts.join(" ")));
            }
            lines.push(format!("Links ({}, {} missing):", res.links.len(), res.missing));
            for l in &res.links {
                let dest = l
                    .to
                    .as_ref()
                    .map(|p| format!("{}: {}", p.store, p.place))
                    .unwrap_or_else(|| {
                        if l.kind == "web" {
                            "an address outside".to_string()
                        } else {
                            "no note you may read".to_string()
                        }
                    });
                lines.push(format!("  {}  {} (line {}) -> {}", l.kind, l.target, l.line, dest));
            }
            lines.push(format!(
                "Backlinks: {} linkedBy, {} namedBy",
                res.back.linked_by.len(),
                res.back.named_by.len()
            ));
            Ok((json_out, lines.join("\n"), 0))
        }
        "stale" => {
            let limit = opt_usize(opts, "limit");
            let res = note_stale(&store, &snap, limit)?;
            let exit = if res.rows.is_empty() { 0 } else { 2 };
            let json_out = to_json(&res)?;
            let text = if res.rows.is_empty() {
                format!(
                    "No note names a piece whose contract changed in the last {} changes ({} days) and was left as it is.",
                    res.changes, res.days
                )
            } else {
                let mut lines = vec![format!("{} stale note(s):", res.rows.len())];
                for r in &res.rows {
                    lines.push(format!(
                        "  {}: {}, line {}: names `{}` ({}: {})",
                        r.store, r.place, r.at, r.names, r.piece.place, r.what
                    ));
                }
                lines.join("\n")
            };
            Ok((json_out, text, exit))
        }
        "search" => {
            let q = pos[2..].join(" ");
            let tags = opt_list(opts, "tag");
            let under = opt_one(opts, "under");
            let not_under = opt_list(opts, "not-under");
            let limit = opt_usize(opts, "limit");
            let res = note_search(&store, &snap, &q, &tags, under, &not_under, limit)?;
            let exit = if res.rows.is_empty() { 2 } else { 0 };
            let json_out = to_json(&res)?;
            let text = if res.rows.is_empty() {
                "Nothing found that you may read.".to_string()
            } else {
                res.rows
                    .iter()
                    .map(|r| {
                        format!(
                            "{}: {}  ({}; found by {})",
                            r.store,
                            r.place,
                            r.kind,
                            r.why.join(", ")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json_out, text, exit))
        }
        _ => fail(
            ErrorCode::Usage,
            "unknown note subcommand (use links, stale, search)",
        ),
    }
}

pub fn handle_tag(
    store_dir: &Path,
    folder_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    signer_fn: impl FnOnce() -> Result<KeySigner>,
    now_ms: i64,
) -> Result<(JsonValue, String, u8)> {
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");

    match sub {
        "add" => {
            let file = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "tag add needs FILE TAG..."))?;
            let rel = file.replace('\\', "/").trim_start_matches("./").to_string();
            if target_of(&rel).is_some() {
                return fail(
                    ErrorCode::Usage,
                    format!("\"{rel}\" is itself a companion note; name the file it stands beside"),
                );
            }
            let full = folder_dir.join(&rel);
            if !full.is_file() {
                return fail(
                    ErrorCode::Unknown,
                    format!("there is no file {rel} in the working folder {}", folder_dir.display()),
                );
            }
            let tags_arg = pos[3..].to_vec();
            let about = opt_one(opts, "about");
            if tags_arg.is_empty() && about.is_none() {
                return fail(
                    ErrorCode::Usage,
                    "name at least one tag, or a description with --about",
                );
            }
            let beside = companion_of(&rel);
            let note_path = folder_dir.join(&beside);
            let old = std::fs::read_to_string(&note_path).ok();
            let made = companion_text(old.as_deref(), &rel, &tags_arg, about)?;
            if old.as_deref() != Some(made.text.as_str()) {
                std::fs::write(&note_path, &made.text).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            }
            let default_reason = format!(
                "tags of {rel}: {}",
                made.tags
                    .iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            let reason = opt_one(opts, "reason").unwrap_or(&default_reason);
            let signer = signer_fn()?;
            let mut store = Store::open(store_dir, false)?;
            let report = read_folder(&mut store, folder_dir, line, reason, &signer, now_ms)?;
            let json_out = json!({
                "file": rel,
                "note": beside,
                "tags": made.tags,
                "added": made.added,
                "description": made.description,
                "line": line,
                "state": report.state,
                "changes": if report.change.is_empty() { Vec::<String>::new() } else { vec![report.change] },
                "held": Vec::<serde_json::Value>::new(),
                "masked": report.masked,
            });
            let tag_str = made
                .tags
                .iter()
                .map(|t| format!("#{t}"))
                .collect::<Vec<_>>()
                .join(" ");
            let text = format!(
                "{rel} carries: {}\nThe companion note {beside} went to the line \"{line}\" ({}).",
                if tag_str.is_empty() { "(no tag)" } else { &tag_str },
                report.state
            );
            Ok((json_out, text, 0))
        }
        "list" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            if let Some(file) = pos.get(2) {
                let json_out = tag_list_file(&snap, file)?;
                let tags: Vec<String> = json_out["tags"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| format!("#{s}")))
                            .collect()
                    })
                    .unwrap_or_default();
                let text = format!(
                    "home: {}\n  {}",
                    json_out["file"]["place"].as_str().unwrap_or(file),
                    if tags.is_empty() {
                        "It carries no tag.".to_string()
                    } else {
                        format!("tags: {}", tags.join(" "))
                    }
                );
                Ok((json_out, text, 0))
            } else {
                let json_out = tag_list_all(&snap);
                let arr = json_out["tags"].as_array().cloned().unwrap_or_default();
                let text = if arr.is_empty() {
                    "No tag in the notes you may read.".to_string()
                } else {
                    arr.iter()
                        .map(|t| {
                            format!(
                                "#{}  ({} files)",
                                t["tag"].as_str().unwrap_or(""),
                                t["files"].as_u64().unwrap_or(0)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json_out, text, 0))
            }
        }
        "find" => {
            let tag = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "tag find needs TAG"))?;
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let json_out = tag_find(&snap, tag)?;
            let rows = json_out["rows"].as_array().cloned().unwrap_or_default();
            let exit = if rows.is_empty() { 2 } else { 0 };
            let text = if rows.is_empty() {
                format!("No file you may read carries the tag #{}.", json_out["tag"].as_str().unwrap_or(tag))
            } else {
                let mut lines = vec![format!(
                    "#{}: {} file(s)",
                    json_out["tag"].as_str().unwrap_or(tag),
                    rows.len()
                )];
                for r in &rows {
                    lines.push(format!(
                        "  home: {}  ({})",
                        r["place"].as_str().unwrap_or(""),
                        r["kind"].as_str().unwrap_or("file")
                    ));
                }
                lines.join("\n")
            };
            Ok((json_out, text, exit))
        }
        _ => fail(
            ErrorCode::Usage,
            "unknown tag subcommand (use add, list, find)",
        ),
    }
}

pub fn handle_file(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");
    match sub {
        "words" => {
            let file = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "file words needs FILE"))?;
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let res = file_words(&snap, file)?;
            let exit = if res.refused.is_some() { 2 } else { 0 };
            let json_out = to_json(&res)?;
            let mut lines = vec![format!("{}: {}", res.file.store, res.file.place)];
            if let Some(ref why) = res.refused {
                lines.push(format!("Refused, so none of its words are indexed: {why}"));
            } else if res.state != "read" {
                lines.push(format!(
                    "It was not read ({}); none of its words are indexed.",
                    res.state
                ));
            } else {
                if res.masked > 0 {
                    lines.push(format!(
                        "{} secret-looking value(s) were masked before anything was indexed.",
                        res.masked
                    ));
                }
                if res.sections.is_empty() {
                    lines.push("No words were found in it.".to_string());
                }
                for s in &res.sections {
                    lines.push(s.title.clone());
                    for l in &s.lines {
                        lines.push(format!("  {l}"));
                    }
                }
            }
            Ok((json_out, lines.join("\n"), exit))
        }
        _ => fail(ErrorCode::Usage, "unknown file subcommand (use words)"),
    }
}
