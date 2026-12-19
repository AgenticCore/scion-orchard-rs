use crate::reader::file_piece;
use crate::types::{Piece, Reading, Ref};
use crate::types::sha256_bytes as sha256;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

/// Parse Markdown: YAML frontmatter (`tags`, `aliases`, `description`), headings,
/// `#tags`, `[[wiki]]` links, `[text](url)` links, and backtick code references.
pub fn read_markdown(path: &str, text: &str) -> Reading {
    static RE_HEADING: OnceLock<Regex> = OnceLock::new();
    static RE_WIKI: OnceLock<Regex> = OnceLock::new();
    static RE_MDLINK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();
    static RE_CODE: OnceLock<Regex> = OnceLock::new();

    let re_heading = RE_HEADING.get_or_init(|| Regex::new(r"^(#{1,6})\s+(.+?)\s*#*\s*$").unwrap());
    let re_wiki = RE_WIKI.get_or_init(|| Regex::new(r"\[\[([^\]|]+)(?:\|([^\]]+))?\]\]").unwrap());
    let re_mdlink = RE_MDLINK.get_or_init(|| Regex::new(r"\[([^\]]*)\]\(([^)\s]+)\)").unwrap());
    let re_tag = RE_TAG
        .get_or_init(|| Regex::new(r"(?:^|[\s(])#([a-zA-Z][a-zA-Z0-9_/-]{0,59})\b").unwrap());
    let re_code = RE_CODE.get_or_init(|| Regex::new(r"`([^`\n]{2,160})`").unwrap());

    let lines: Vec<&str> = text.lines().collect();
    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut keys = Map::new();
    let mut tags: Vec<String> = Vec::new();
    let mut aliases: Vec<String> = Vec::new();

    let mut body_start_idx = 0usize;
    if lines.first().map(|l| l.trim_end()) == Some("---") {
        if let Some(close) = lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, l)| l.trim_end() == "---" || l.trim_end() == "...")
            .map(|(i, _)| i)
        {
            let mut i = 1usize;
            while i < close {
                let line = lines[i];
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_string();
                    let val = v.trim();
                    if key == "tags" || key == "aliases" {
                        let mut vals = parse_inline_yaml_list(val);
                        while i + 1 < close && lines[i + 1].trim_start().starts_with("- ") {
                            i += 1;
                            let item = lines[i].trim_start().trim_start_matches("- ").trim();
                            vals.push(unquote(item));
                        }
                        if key == "tags" {
                            for t in vals {
                                let clean = t.trim_start_matches('#').to_ascii_lowercase();
                                if !clean.is_empty() && !tags.contains(&clean) {
                                    tags.push(clean);
                                }
                            }
                        } else {
                            for a in vals {
                                if !a.is_empty() && !aliases.contains(&a) {
                                    aliases.push(a);
                                }
                            }
                        }
                    } else if !val.is_empty() {
                        keys.insert(key, Value::String(unquote(val)));
                    }
                }
                i += 1;
            }
            body_start_idx = close + 1;
        }
    }

    let mut in_fence = false;
    let mut current_heading: String = String::new();
    let mut headings: Vec<(usize, usize, String, String)> = Vec::new(); // (line_idx, level, name, qual)

    for (idx, line) in lines.iter().enumerate().skip(body_start_idx) {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let line_no = idx + 1;
        if let Some(cap) = re_heading.captures(line) {
            let level = cap[1].len();
            let name = cap[2].trim().to_string();
            let qual = format!("#{name}");
            current_heading = qual.clone();
            headings.push((idx, level, name, qual));
            continue;
        }
        for cap in re_tag.captures_iter(line) {
            let t = cap[1].to_ascii_lowercase();
            if !tags.contains(&t) {
                tags.push(t);
            }
        }
        for cap in re_wiki.captures_iter(line) {
            let target = cap[1].trim().to_string();
            let alias = cap.get(2).map(|m| m.as_str().trim().to_string());
            refs.push(Ref {
                kind: "ref".to_string(),
                from: current_heading.clone(),
                name: target,
                module: Some("wiki".to_string()),
                line: line_no,
                text: trimmed.chars().take(180).collect(),
                as_name: alias,
                on: None,
                re: false,
            });
        }
        for cap in re_mdlink.captures_iter(line) {
            let label = cap[1].trim().to_string();
            let target = cap[2].trim().to_string();
            let is_web = target.starts_with("http://") || target.starts_with("https://");
            refs.push(Ref {
                kind: "ref".to_string(),
                from: current_heading.clone(),
                name: target,
                module: Some(if is_web { "web" } else { "link" }.to_string()),
                line: line_no,
                text: trimmed.chars().take(180).collect(),
                as_name: if label.is_empty() { None } else { Some(label) },
                on: None,
                re: false,
            });
        }
        for cap in re_code.captures_iter(line) {
            let code_tok = cap[1].trim();
            if !code_tok.contains(' ') && code_tok.len() >= 2 {
                refs.push(Ref {
                    kind: "ref".to_string(),
                    from: current_heading.clone(),
                    name: code_tok.to_string(),
                    module: Some("code".to_string()),
                    line: line_no,
                    text: trimmed.chars().take(180).collect(),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
        }
    }

    for i in 0..headings.len() {
        let (h_idx, level, ref name, ref qual) = headings[i];
        let start = starts[h_idx];
        let next_idx = headings
            .iter()
            .skip(i + 1)
            .find(|(_, lvl, _, _)| *lvl <= level)
            .map(|(ni, _, _, _)| *ni);
        let end = next_idx.map(|ni| starts[ni]).unwrap_or(bytes.len());
        let end_line = next_idx.unwrap_or(lines.len()).max(h_idx + 1);
        pieces.push(Piece {
            kind: "heading".to_string(),
            name: name.clone(),
            qual: qual.clone(),
            parent: None,
            start,
            end,
            line: h_idx + 1,
            end_line,
            sig: format!("{} {}", "#".repeat(level), name),
            body: sha256(&bytes[start..end]),
            exported: false,
        });
    }

    if !tags.is_empty() {
        keys.insert(
            "tags".to_string(),
            Value::Array(tags.into_iter().map(Value::String).collect()),
        );
    }
    if !aliases.is_empty() {
        keys.insert(
            "aliases".to_string(),
            Value::Array(aliases.into_iter().map(Value::String).collect()),
        );
    }

    Reading {
        language: Some("markdown".to_string()),
        pieces,
        refs,
        keys: Value::Object(keys),
        problems: Vec::new(),
    }
}

fn parse_inline_yaml_list(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(|s| unquote(s.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// JSON reader (READING_FORMAT = 2: first-level keys only).
pub fn read_json(path: &str, text: &str) -> Reading {
    let mut pieces = vec![file_piece(path, text)];
    let mut problems = Vec::new();
    let starts = line_starts(text);

    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => {
            for (k, v) in map.iter().take(200) {
                let needle = format!("\"{k}\"");
                let line_no = text
                    .lines()
                    .enumerate()
                    .find(|(_, l)| l.contains(&needle))
                    .map(|(i, _)| i + 1)
                    .unwrap_or(1);
                let start = starts.get(line_no - 1).copied().unwrap_or(0);
                let end = starts.get(line_no).copied().unwrap_or(text.len());
                let sig = format!("{k}: {}", json_kind(v));
                pieces.push(Piece {
                    kind: "key".to_string(),
                    name: k.clone(),
                    qual: k.clone(),
                    parent: None,
                    start,
                    end,
                    line: line_no,
                    end_line: line_no,
                    sig,
                    body: sha256(v.to_string().as_bytes()),
                    exported: true,
                });
            }
        }
        Ok(_) => {}
        Err(e) => {
            problems.push(crate::types::Problem {
                line: e.line(),
                what: format!("invalid JSON: {e}"),
            });
        }
    }

    Reading {
        language: Some("json".to_string()),
        pieces,
        refs: Vec::new(),
        keys: Value::Object(Default::default()),
        problems,
    }
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// YAML reader (READING_FORMAT = 2: first-level keys only).
pub fn read_yaml(path: &str, text: &str) -> Reading {
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let re_key = RE_KEY.get_or_init(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_.-]*)\s*:(.*)$").unwrap());
    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];

    for (idx, line) in text.lines().enumerate() {
        if let Some(cap) = re_key.captures(line) {
            let name = cap[1].to_string();
            let offset = starts[idx];
            let end = starts.get(idx + 1).copied().unwrap_or(bytes.len());
            pieces.push(Piece {
                kind: "key".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: idx + 1,
                end_line: idx + 1,
                sig: line.trim().chars().take(120).collect(),
                body: sha256(&bytes[offset..end]),
                exported: true,
            });
        }
    }

    Reading {
        language: Some("yaml".to_string()),
        pieces,
        refs: Vec::new(),
        keys: Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_html(path: &str, text: &str) -> Reading {
    static RE_ID: OnceLock<Regex> = OnceLock::new();
    static RE_SRC: OnceLock<Regex> = OnceLock::new();

    let re_id = RE_ID
        .get_or_init(|| Regex::new(r#"<([a-zA-Z][a-zA-Z0-9-]*)\b[^>]*\bid=["']([^"']+)["']"#).unwrap());
    let re_src = RE_SRC
        .get_or_init(|| Regex::new(r#"(?:src|href|action)=["']([^"']+)["']"#).unwrap());

    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let end = starts.get(idx + 1).copied().unwrap_or(bytes.len());
        for cap in re_id.captures_iter(line) {
            let tag = &cap[1];
            let id = &cap[2];
            let qual = format!("{tag}#{id}");
            pieces.push(Piece {
                kind: "element".to_string(),
                name: id.to_string(),
                qual,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line: line_no,
                sig: format!("<{tag} id=\"{id}\">"),
                body: sha256(&bytes[offset..end]),
                exported: false,
            });
        }
        for cap in re_src.captures_iter(line) {
            let target = cap[1].to_string();
            let kind = if target.starts_with("/api") || target.starts_with("http") {
                "http-call"
            } else {
                "import"
            };
            refs.push(Ref {
                kind: kind.to_string(),
                from: String::new(),
                name: target.clone(),
                module: Some(target),
                line: line_no,
                text: line.trim().chars().take(160).collect(),
                as_name: None,
                on: None,
                re: false,
            });
        }
    }

    Reading {
        language: Some("html".to_string()),
        pieces,
        refs,
        keys: Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_css(path: &str, text: &str) -> Reading {
    static RE_SEL: OnceLock<Regex> = OnceLock::new();
    let re_sel = RE_SEL.get_or_init(|| Regex::new(r"^([.#@]?[A-Za-z_][^{;]*?)\s*\{").unwrap());
    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(cap) = re_sel.captures(trimmed) {
            let sel = cap[1].trim().to_string();
            let offset = starts[idx];
            let end = starts.get(idx + 1).copied().unwrap_or(bytes.len());
            pieces.push(Piece {
                kind: "selector".to_string(),
                name: sel.clone(),
                qual: sel,
                parent: None,
                start: offset,
                end,
                line: idx + 1,
                end_line: idx + 1,
                sig: trimmed.chars().take(120).collect(),
                body: sha256(&bytes[offset..end]),
                exported: false,
            });
        }
    }

    Reading {
        language: Some("css".to_string()),
        pieces,
        refs: Vec::new(),
        keys: Value::Object(Default::default()),
        problems: Vec::new(),
    }
}
