use crate::alerts::impact_of_change;
use crate::ask::folder_matches;
use crate::types::{ExtractedSection, GraphSnapshot};
use crate::words::{asked_words, best_text_snippet};
use orchard_core::content::get_bytes;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use orchard_core::store::Store;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

pub const COMPANION_SUFFIX: &str = ".note.md";
pub const TAGS_MAX: usize = 50;
pub const DESCRIPTION_MAX: usize = 500;

pub fn companion_of(path: &str) -> String {
    format!("{path}{COMPANION_SUFFIX}")
}

pub fn target_of(path: &str) -> Option<&str> {
    if path.to_ascii_lowercase().ends_with(COMPANION_SUFFIX) {
        let t = &path[..path.len() - COMPANION_SUFFIX.len()];
        if !t.is_empty() && !t.ends_with('/') {
            return Some(t);
        }
    }
    None
}

pub fn tag_word(text: &str) -> Result<String> {
    static RE_TAG: OnceLock<Regex> = OnceLock::new();
    let re = RE_TAG.get_or_init(|| Regex::new(r"^[a-z0-9_][a-z0-9_/-]{0,59}$").unwrap());
    let tag = text.trim().trim_start_matches('#').to_ascii_lowercase();
    if !re.is_match(&tag) || tag.chars().all(|c| c.is_ascii_digit()) {
        return Err(OrchardError::new(ErrorCode::Usage, format!(
            "\"{}\" is not a tag: a tag is letters, digits, \"_\", \"-\" and \"/\" (at most 60 characters, not digits only), such as brand or area/launch",
            text.chars().take(60).collect::<String>()
        )));
    }
    Ok(tag)
}

#[derive(Debug, Clone)]
pub struct CompanionResult {
    pub text: String,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub added: Vec<String>,
}

/// Build or update a `.note.md` companion note matching `src/door/notebook.mjs` byte-for-byte.
pub fn companion_text(
    old: Option<&str>,
    file: &str,
    add_raw: &[String],
    about_opt: Option<&str>,
) -> Result<CompanionResult> {
    let base_file = file.rsplit('/').next().unwrap_or(file);
    let mut add = Vec::new();
    for raw in add_raw {
        add.push(tag_word(raw)?);
    }
    let about: Option<String> = match about_opt {
        Some(a) => {
            let norm: String = a.split_whitespace().collect::<Vec<_>>().join(" ");
            if norm.len() > DESCRIPTION_MAX {
                return Err(OrchardError::new(ErrorCode::TooBig, format!(
                    "the description of a file is at most {DESCRIPTION_MAX} characters"
                )));
            }
            if norm.is_empty() {
                None
            } else {
                Some(norm)
            }
        }
        None => None,
    };

    let lines: Vec<String> = old
        .unwrap_or("")
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::to_string)
        .collect();

    let mut keys: Vec<String> = Vec::new();
    let mut body: Vec<String> = lines.clone();
    if lines.first().map(|l| l.trim_end()) == Some("---") {
        if let Some(close) = lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| l.trim_end() == "---" || l.trim_end() == "...")
            .map(|(i, _)| i)
        {
            keys = lines[1..close].to_vec();
            body = lines[close + 1..].to_vec();
        }
    }

    let mut tags: Vec<String> = Vec::new();
    let mut description: Option<String> = None;
    let mut kept: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < keys.len() {
        let line = &keys[i];
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key == "tags" {
                for t in parse_tag_list(v) {
                    if !tags.contains(&t) {
                        tags.push(t);
                    }
                }
                while i + 1 < keys.len() && keys[i + 1].trim_start().starts_with("- ") {
                    i += 1;
                    let item = keys[i].trim_start().trim_start_matches("- ");
                    for t in parse_tag_list(item) {
                        if !tags.contains(&t) {
                            tags.push(t);
                        }
                    }
                }
            } else if key == "description" {
                description = Some(unquote(v));
            } else {
                kept.push(line.clone());
            }
        } else {
            kept.push(line.clone());
        }
        i += 1;
    }

    let mut added = Vec::new();
    for t in add {
        if !tags.contains(&t) {
            tags.push(t.clone());
            added.push(t);
        }
    }
    if tags.len() > TAGS_MAX {
        return Err(OrchardError::new(ErrorCode::TooBig, format!(
            "a file carries at most {TAGS_MAX} tags"
        )));
    }
    if let Some(a) = about {
        description = Some(a);
    }

    let mut rest: Vec<String> = body
        .into_iter()
        .filter(|l| !l.trim_end().starts_with("Tags of "))
        .collect();
    while rest.first().is_some_and(|l| l.trim().is_empty()) {
        rest.remove(0);
    }
    while rest.last().is_some_and(|l| l.trim().is_empty()) {
        rest.pop();
    }

    let mut out = vec!["---".to_string(), format!("tags: [{}]", tags.join(", "))];
    if let Some(desc) = &description {
        let escaped = desc.replace('\\', "\\\\").replace('"', "\\\"");
        out.push(format!("description: \"{escaped}\""));
    }
    out.extend(kept);
    out.push("---".to_string());
    out.push(String::new());
    let tag_line = tags
        .iter()
        .map(|t| format!("#{t}"))
        .collect::<Vec<_>>()
        .join(" ");
    out.push(format!("Tags of {base_file}: {tag_line}"));
    if !rest.is_empty() {
        out.push(String::new());
        out.extend(rest);
    }
    let text = format!("{}\n", out.join("\n"));
    Ok(CompanionResult {
        text,
        tags,
        description,
        added,
    })
}

fn parse_tag_list(v: &str) -> Vec<String> {
    let trimmed = v.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed
        .split(',')
        .filter_map(|s| tag_word(&unquote(s)).ok())
        .collect()
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        t.to_string()
    }
}

fn note_tags_of(snap: &GraphSnapshot, path: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let mut push_from = |p: &str| {
        if let Some(r) = snap.readings.get(p) {
            if let Some(arr) = r.keys.get("tags").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(t) = item.as_str() {
                        let c = t.trim().trim_start_matches('#').to_ascii_lowercase();
                        if !c.is_empty() && !tags.contains(&c) {
                            tags.push(c);
                        }
                    }
                }
            }
        }
    };
    push_from(path);
    push_from(&companion_of(path));
    tags
}

fn note_description_of(snap: &GraphSnapshot, path: &str) -> Option<String> {
    for p in [path.to_string(), companion_of(path)] {
        if let Some(r) = snap.readings.get(&p) {
            if let Some(d) = r.keys.get("description").and_then(|v| v.as_str()) {
                if !d.trim().is_empty() {
                    return Some(d.trim().to_string());
                }
            }
        }
    }
    None
}

fn note_aliases_of(snap: &GraphSnapshot, path: &str) -> Vec<String> {
    snap.readings
        .get(path)
        .and_then(|r| r.keys.get("aliases"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_note_path(snap: &GraphSnapshot, query: &str) -> Option<String> {
    if snap.files.contains_key(query) {
        return Some(query.to_string());
    }
    let with_md = format!("{query}.md");
    if snap.files.contains_key(&with_md) {
        return Some(with_md);
    }
    let q_lower = query.to_ascii_lowercase();
    for path in snap.files.keys() {
        let base = path.rsplit('/').next().unwrap_or(path);
        let stem = base.strip_suffix(".md").unwrap_or(base);
        if stem.eq_ignore_ascii_case(&q_lower) || base.eq_ignore_ascii_case(&q_lower) {
            return Some(path.clone());
        }
        if note_aliases_of(snap, path)
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&q_lower))
        {
            return Some(path.clone());
        }
    }
    None
}

// ── note links ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorePlace {
    pub store: String,
    pub place: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteOutLink {
    pub kind: String, // "note" | "missing" | "web" | "names"
    pub target: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#as: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<StorePlace>,
    pub heading_missing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedName {
    pub name: String,
    pub line: usize,
    pub pieces: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BacklinkRow {
    pub store: String,
    pub place: String,
    pub at: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteBacklinks {
    pub linked_by: Vec<BacklinkRow>,
    pub named_by: Vec<BacklinkRow>,
    pub not_scanned: usize,
    pub left_out: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteLinksResult {
    pub note: StorePlace,
    pub is_note: bool,
    pub other_names: Vec<String>,
    pub tags: Vec<String>,
    pub links: Vec<NoteOutLink>,
    pub missing: usize,
    pub unnamed: Vec<String>,
    pub shared: Vec<SharedName>,
    pub left_out: usize,
    pub back: NoteBacklinks,
}

pub fn note_links(
    snap: &GraphSnapshot,
    note_arg: &str,
    under: Option<&str>,
    not_under: &[String],
) -> Result<NoteLinksResult> {
    let store_name = "home".to_string();
    let resolved_path = resolve_note_path(snap, note_arg);

    let (target_place, is_note, target_node_id) = if let Some(ref p) = resolved_path {
        let is_md = p.to_ascii_lowercase().ends_with(".md");
        (p.clone(), is_md, snap.id_at(p, "").map(str::to_string))
    } else if let Ok(piece) = crate::ask::find_piece(snap, note_arg) {
        (piece.place(), false, Some(piece.id.clone()))
    } else {
        return Err(OrchardError::new(ErrorCode::Unknown, format!(
            "there is no note or piece \"{}\" on the line \"{}\"",
            note_arg, snap.line
        )));
    };

    let other_names = resolved_path
        .as_deref()
        .map(|p| note_aliases_of(snap, p))
        .unwrap_or_default();
    let tags = resolved_path
        .as_deref()
        .map(|p| note_tags_of(snap, p))
        .unwrap_or_default();

    let mut links = Vec::new();
    let mut missing = 0usize;
    let mut unnamed = Vec::new();
    let mut shared = Vec::new();

    if let Some(ref p) = resolved_path {
        if is_note {
            if let Some(reading) = snap.readings.get(p) {
                for r in &reading.refs {
                    match r.module.as_deref() {
                        Some("web") => {
                            links.push(NoteOutLink {
                                kind: "web".to_string(),
                                target: r.name.clone(),
                                line: r.line,
                                r#as: r.as_name.clone(),
                                to: None,
                                heading_missing: false,
                                why: None,
                            });
                        }
                        Some("wiki" | "link") => {
                            let (note_part, heading_part) = match r.name.split_once('#') {
                                Some((a, b)) => (a, Some(b)),
                                None => (r.name.as_str(), None),
                            };
                            let target_p = if note_part.is_empty() {
                                Some(p.clone())
                            } else {
                                resolve_note_path(snap, note_part)
                            };
                            if let Some(tp) = target_p {
                                let heading_missing = heading_part.is_some_and(|h| {
                                    snap.id_at(&tp, &format!("#{h}")).is_none()
                                });
                                links.push(NoteOutLink {
                                    kind: "note".to_string(),
                                    target: r.name.clone(),
                                    line: r.line,
                                    r#as: r.as_name.clone(),
                                    to: Some(StorePlace {
                                        store: store_name.clone(),
                                        place: tp,
                                        kind: Some("file".to_string()),
                                    }),
                                    heading_missing,
                                    why: None,
                                });
                            } else {
                                missing += 1;
                                links.push(NoteOutLink {
                                    kind: "missing".to_string(),
                                    target: r.name.clone(),
                                    line: r.line,
                                    r#as: r.as_name.clone(),
                                    to: None,
                                    heading_missing: false,
                                    why: None,
                                });
                            }
                        }
                        Some("code") => {
                            if let Some((cp, cq)) = r.name.split_once("::") {
                                if let Some(id) = snap.id_at(cp, cq) {
                                    if let Some(n) = snap.node(id) {
                                        if folder_matches(&n.path, under, not_under) {
                                            links.push(NoteOutLink {
                                                kind: "names".to_string(),
                                                target: r.name.clone(),
                                                line: r.line,
                                                r#as: None,
                                                to: Some(StorePlace {
                                                    store: store_name.clone(),
                                                    place: n.place(),
                                                    kind: Some(n.kind.clone()),
                                                }),
                                                heading_missing: false,
                                                why: Some("by place".to_string()),
                                            });
                                        }
                                        continue;
                                    }
                                }
                                if !unnamed.contains(&r.name) {
                                    unnamed.push(r.name.clone());
                                }
                            } else {
                                let cands: Vec<_> = snap
                                    .by_name(&r.name)
                                    .into_iter()
                                    .filter(|n| {
                                        n.kind != "file"
                                            && folder_matches(&n.path, under, not_under)
                                    })
                                    .collect();
                                if cands.len() == 1 {
                                    links.push(NoteOutLink {
                                        kind: "names".to_string(),
                                        target: r.name.clone(),
                                        line: r.line,
                                        r#as: None,
                                        to: Some(StorePlace {
                                            store: store_name.clone(),
                                            place: cands[0].place(),
                                            kind: Some(cands[0].kind.clone()),
                                        }),
                                        heading_missing: false,
                                        why: Some("only piece of that name".to_string()),
                                    });
                                } else if cands.len() > 1 {
                                    if !shared.iter().any(|s: &SharedName| s.name == r.name) {
                                        shared.push(SharedName {
                                            name: r.name.clone(),
                                            line: r.line,
                                            pieces: cands.len(),
                                        });
                                    }
                                } else if !unnamed.contains(&r.name) {
                                    unnamed.push(r.name.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Backlinks: other notes that link to this note or name this piece
    let mut linked_by = Vec::new();
    let mut named_by = Vec::new();
    for (other_path, reading) in &snap.readings {
        if !other_path.to_ascii_lowercase().ends_with(".md")
            || !folder_matches(other_path, under, not_under)
        {
            continue;
        }
        for r in &reading.refs {
            if matches!(r.module.as_deref(), Some("wiki" | "link")) {
                let np = r.name.split_once('#').map(|(a, _)| a).unwrap_or(&r.name);
                if let Some(tp) = resolve_note_path(snap, np) {
                    if Some(tp) == resolved_path && other_path != resolved_path.as_deref().unwrap_or("") {
                        linked_by.push(BacklinkRow {
                            store: store_name.clone(),
                            place: other_path.clone(),
                            at: r.line,
                            text: r.text.clone(),
                        });
                    }
                }
            }
        }
    }
    if let Some(ref tid) = target_node_id {
        for l in snap.in_links(tid) {
            if l.kind == "names" {
                if let Some(src) = snap.node(&l.from) {
                    if folder_matches(&src.path, under, not_under) {
                        named_by.push(BacklinkRow {
                            store: store_name.clone(),
                            place: src.path.clone(),
                            at: l.line.unwrap_or(1),
                            text: l
                                .evidence
                                .first()
                                .map(|e| format!("line {}", e.line))
                                .unwrap_or_default(),
                        });
                    }
                }
            }
        }
    }

    Ok(NoteLinksResult {
        note: StorePlace {
            store: store_name,
            place: target_place,
            kind: None,
        },
        is_note,
        other_names,
        tags,
        links,
        missing,
        unnamed,
        shared,
        left_out: 0,
        back: NoteBacklinks {
            linked_by,
            named_by,
            not_scanned: 0,
            left_out: 0,
        },
    })
}

// ── note stale ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaleNoteRow {
    pub store: String,
    pub place: String,
    pub at: usize,
    pub names: String,
    pub piece: StorePlace,
    pub what: String,
    pub when: i64,
    pub change: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteStaleResult {
    pub changes: usize,
    pub days: usize,
    pub rows: Vec<StaleNoteRow>,
    pub left_out: usize,
}

pub fn note_stale(store: &Store, snap: &GraphSnapshot, limit: Option<usize>) -> Result<NoteStaleResult> {
    let max_rows = limit.unwrap_or(50).clamp(1, 200);
    let mut rows = Vec::new();
    let mut visited_changes = 0usize;
    let mut cursor = snap.head.clone();
    let mut note_last_changed: HashMap<String, i64> = HashMap::new();

    // Walk up to 30 recent changes
    let mut recent = Vec::new();
    while let Some(cid) = cursor {
        if visited_changes >= 30 {
            break;
        }
        let Some(ch) = store.change(&cid)? else { break; };
        for e in &ch.entries {
            note_last_changed.entry(e.path.clone()).or_insert(ch.time);
        }
        cursor = ch.parents.first().cloned();
        recent.push(ch);
        visited_changes += 1;
    }

    for ch in &recent {
        let Ok(imp) = impact_of_change(store, snap, &ch.id, Some(200)) else {
            continue;
        };
        for t in &imp.touched {
            if t.what == "internal" {
                continue;
            }
            if let Some(ref tid) = t.id {
                for l in snap.in_links(tid) {
                    if l.kind != "names" {
                        continue;
                    }
                    let Some(note_node) = snap.node(&l.from) else {
                        continue;
                    };
                    let note_time = note_last_changed
                        .get(&note_node.path)
                        .copied()
                        .unwrap_or(0);
                    if note_time < ch.time && rows.len() < max_rows {
                        rows.push(StaleNoteRow {
                            store: "home".to_string(),
                            place: note_node.path.clone(),
                            at: l.line.unwrap_or(1),
                            names: t.name.clone(),
                            piece: StorePlace {
                                store: "home".to_string(),
                                place: t.place.clone(),
                                kind: Some(t.kind.clone()),
                            },
                            what: t.what.clone(),
                            when: ch.time,
                            change: ch.id.clone(),
                            before: t.before.clone(),
                            after: t.after.clone().unwrap_or_default(),
                        });
                    }
                }
            }
        }
    }

    Ok(NoteStaleResult {
        changes: visited_changes,
        days: 30,
        rows,
        left_out: 0,
    })
}

// ── note search ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteSearchRow {
    pub store: String,
    pub place: String,
    pub kind: String,
    pub why: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,
    pub linked_by: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<usize>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    pub tier: u8,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteSearchResult {
    pub rows: Vec<NoteSearchRow>,
    pub left_out: usize,
    pub left_out_text: usize,
    pub stopped: bool,
    pub index: String,
}

pub fn note_search(
    store: &Store,
    snap: &GraphSnapshot,
    q: &str,
    tags_filter: &[String],
    under: Option<&str>,
    not_under: &[String],
    limit: Option<usize>,
) -> Result<NoteSearchResult> {
    let max_rows = limit.unwrap_or(30).clamp(1, 500);
    let mut required_tags: Vec<String> = tags_filter
        .iter()
        .map(|t| t.trim().trim_start_matches('#').to_ascii_lowercase())
        .collect();
    let mut text_parts = Vec::new();
    for tok in q.split_whitespace() {
        if let Some(t) = tok.strip_prefix('#') {
            if !t.is_empty() {
                required_tags.push(t.to_ascii_lowercase());
                continue;
            }
        }
        text_parts.push(tok);
    }
    let clean_q = text_parts.join(" ");
    let q_words = asked_words(&clean_q);

    let mut rows = Vec::new();
    for (path, meta) in &snap.files {
        if target_of(path).is_some() {
            continue; // companion notes surface through their target file
        }
        if !folder_matches(path, under, not_under) {
            continue;
        }
        let is_note = path.to_ascii_lowercase().ends_with(".md");
        let is_office_media = matches!(meta.language.as_deref(), Some("office" | "media"));
        let comp = companion_of(path);
        let has_comp = snap.files.contains_key(&comp);
        if !is_note && !is_office_media && !has_comp {
            continue;
        }
        let file_tags = note_tags_of(snap, path);
        if !required_tags
            .iter()
            .all(|rt| file_tags.iter().any(|ft| ft == rt))
        {
            continue;
        }

        let base = path.rsplit('/').next().unwrap_or(path);
        let stem = base.strip_suffix(".md").unwrap_or(base).to_ascii_lowercase();
        let mut why = Vec::new();
        let mut tier = 7u8;
        let mut at = None;
        let mut snippet = String::new();

        if q_words.is_empty() {
            why.push("tag".to_string());
            tier = 1;
        } else {
            let lower_q = clean_q.to_ascii_lowercase();
            if stem == lower_q {
                why.push("name".to_string());
                tier = 1;
            } else if q_words.iter().all(|w| stem.contains(w.as_str())) {
                why.push("name".to_string());
                tier = 2;
            } else if q_words.contains(&stem) {
                why.push("name".to_string());
                tier = 3;
            }

            // Check text / extracted words
            let all_in_text = q_words.iter().all(|w| {
                snap.word_index
                    .get(w)
                    .is_some_and(|occs| occs.iter().any(|o| o.path == *path))
            });
            if all_in_text {
                why.push("text".to_string());
                tier = tier.min(5);
                if let Ok(Some(bytes)) = get_bytes(&store.files, &meta.hash) {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        if let Some((ln, snip, _)) = best_text_snippet(text, &q_words) {
                            at = Some(ln);
                            snippet = snip;
                        }
                    }
                }
            }
        }

        if why.is_empty() {
            continue;
        }
        rows.push(NoteSearchRow {
            store: "home".to_string(),
            place: path.clone(),
            kind: if is_note {
                "note"
            } else if is_office_media {
                meta.language.as_deref().unwrap_or("file")
            } else {
                "file"
            }
            .to_string(),
            why,
            through: if has_comp { Some(comp) } else { None },
            linked_by: 0,
            at,
            text: snippet,
            tier,
        });
    }

    rows.sort_by(|a, b| a.tier.cmp(&b.tier).then_with(|| a.place.cmp(&b.place)));
    let left_out = rows.len().saturating_sub(max_rows);
    rows.truncate(max_rows);

    Ok(NoteSearchResult {
        rows,
        left_out,
        left_out_text: 0,
        stopped: false,
        index: "complete".to_string(),
    })
}

// ── tag list / tag find ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagCountRow {
    pub tag: String,
    pub files: usize,
    pub stores: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagFindRow {
    pub store: String,
    pub place: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

pub fn tag_list_file(snap: &GraphSnapshot, file: &str) -> Result<serde_json::Value> {
    let resolved = resolve_note_path(snap, file).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!(
            "there is no file \"{}\" on the line \"{}\"",
            file, snap.line
        ))
    })?;
    let tags = note_tags_of(snap, &resolved);
    let description = note_description_of(snap, &resolved);
    let comp = companion_of(&resolved);
    let companion = if snap.files.contains_key(&comp) {
        Some(serde_json::json!({ "path": comp }))
    } else {
        None
    };
    Ok(serde_json::json!({
        "file": { "store": "home", "place": resolved },
        "tags": tags,
        "description": description,
        "companion": companion,
    }))
}

pub fn tag_list_all(snap: &GraphSnapshot) -> serde_json::Value {
    let mut counts: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    for path in snap.files.keys() {
        if target_of(path).is_some() {
            continue;
        }
        for t in note_tags_of(snap, path) {
            counts.entry(t).or_default().insert(path.clone());
        }
    }
    let tags: Vec<TagCountRow> = counts
        .into_iter()
        .map(|(tag, set)| TagCountRow {
            tag,
            files: set.len(),
            stores: vec!["home".to_string()],
        })
        .collect();
    serde_json::json!({
        "tags": tags,
        "leftOut": 0,
        "notScanned": 0,
    })
}

pub fn tag_find(snap: &GraphSnapshot, tag_raw: &str) -> Result<serde_json::Value> {
    let tag = tag_word(tag_raw)?;
    let mut rows = Vec::new();
    for (path, meta) in &snap.files {
        if target_of(path).is_some() {
            continue;
        }
        let tags = note_tags_of(snap, path);
        if tags.iter().any(|t| t == &tag) {
            let comp = companion_of(path);
            let through = if snap.files.contains_key(&comp) {
                Some(comp)
            } else {
                None
            };
            rows.push(TagFindRow {
                store: "home".to_string(),
                place: path.clone(),
                kind: meta
                    .language
                    .clone()
                    .unwrap_or_else(|| "file".to_string()),
                through,
                description: note_description_of(snap, path),
            });
        }
    }
    rows.sort_by(|a, b| a.place.cmp(&b.place));
    Ok(serde_json::json!({
        "tag": tag,
        "rows": rows,
        "leftOut": 0,
    }))
}

// ── file words ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileWordsResult {
    pub file: StorePlace,
    pub state: String,
    pub refused: Option<String>,
    pub masked: usize,
    pub sections: Vec<ExtractedSection>,
    pub problems: Vec<String>,
}

pub fn file_words(snap: &GraphSnapshot, file: &str) -> Result<FileWordsResult> {
    let meta = snap.files.get(file).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!(
            "there is no file \"{}\" on the line \"{}\"",
            file, snap.line
        ))
    })?;
    if let Some(ext) = snap.extracted_words.get(file) {
        return Ok(FileWordsResult {
            file: StorePlace {
                store: "home".to_string(),
                place: file.to_string(),
                kind: None,
            },
            state: ext.state.clone(),
            refused: ext.refused.clone(),
            masked: ext.masked,
            sections: ext.sections.clone(),
            problems: ext.problems.clone(),
        });
    }
    Ok(FileWordsResult {
        file: StorePlace {
            store: "home".to_string(),
            place: file.to_string(),
            kind: None,
        },
        state: meta.state.clone(),
        refused: meta.refused.clone(),
        masked: meta.masked_count,
        sections: Vec::new(),
        problems: Vec::new(),
    })
}
