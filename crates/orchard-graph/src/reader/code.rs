use crate::reader::file_piece;
use crate::types::{Piece, Reading, Ref};
use crate::types::sha256_bytes as sha256;
use regex::Regex;
use std::sync::OnceLock;

/// Helper to compute 1-based line offsets for a text buffer.
fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

/// Find the end byte offset of a brace-delimited block starting at or after `start_byte`.
fn find_brace_block_end(bytes: &[u8], start_byte: usize) -> usize {
    let mut i = start_byte;
    let mut depth = 0i32;
    let mut found_open = false;
    let mut in_str: Option<u8> = None;
    let mut line_comment = false;
    let mut block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if line_comment {
            if b == b'\n' {
                line_comment = false;
            }
            i += 1;
            continue;
        }
        if block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                line_comment = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                block_comment = true;
                i += 2;
                continue;
            }
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' {
            depth += 1;
            found_open = true;
        } else if b == b'}' && found_open {
            depth -= 1;
            if depth == 0 {
                return (i + 1).min(bytes.len());
            }
        } else if !found_open && b == b';' {
            return (i + 1).min(bytes.len());
        }
        i += 1;
    }
    bytes.len()
}

fn line_at_offset(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

fn clip_sig(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() > 200 {
        let mut end = 200;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_string()
    } else {
        trimmed.to_string()
    }
}

fn enclosing_piece(pieces: &[Piece], line_no: usize) -> String {
    pieces
        .iter()
        .rev()
        .find(|p| p.kind != "file" && line_no >= p.line && line_no <= p.end_line)
        .map(|p| p.qual.clone())
        .unwrap_or_default()
}

/// Extract generic calls, HTTP calls, routes, SQL queries, events, and env/config key refs.
fn extract_common_refs(text: &str, pieces: &[Piece], refs: &mut Vec<Ref>) {
    static RE_CALL: OnceLock<Regex> = OnceLock::new();
    static RE_HTTP: OnceLock<Regex> = OnceLock::new();
    static RE_ROUTE: OnceLock<Regex> = OnceLock::new();
    static RE_SQL: OnceLock<Regex> = OnceLock::new();
    static RE_EMIT: OnceLock<Regex> = OnceLock::new();
    static RE_ON: OnceLock<Regex> = OnceLock::new();
    static RE_ENV: OnceLock<Regex> = OnceLock::new();

    let re_call = RE_CALL
        .get_or_init(|| Regex::new(r"(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\s*\(").unwrap());
    let re_http = RE_HTTP.get_or_init(|| {
        Regex::new(r#"(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|post|put|delete)|requests\.(?:get|post|put|delete))\s*\(\s*['"`]([^'"`\s]+)['"`]"#).unwrap()
    });
    let re_route = RE_ROUTE.get_or_init(|| {
        Regex::new(r#"(?:app|router)\.(get|post|put|patch|delete|use)\s*\(\s*['"`]([^'"`\s]+)['"`]\s*,\s*([A-Za-z_$][\w$.]*)"#).unwrap()
    });
    let re_sql = RE_SQL.get_or_init(|| {
        Regex::new(r"(?i)\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap()
    });
    let re_emit = RE_EMIT.get_or_init(|| {
        Regex::new(r#"\.(?:emit|publish|dispatch)\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()
    });
    let re_on = RE_ON.get_or_init(|| {
        Regex::new(r#"\.(?:on|once|subscribe|addEventListener)\s*\(\s*['"`]([^'"`]+)['"`]"#)
            .unwrap()
    });
    let re_env = RE_ENV.get_or_init(|| {
        Regex::new(r#"(?:process\.env\.([A-Z][A-Z0-9_]{2,})|os\.(?:environ\.get|getenv)\s*\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]|std::env::var\s*\(\s*"([A-Z][A-Z0-9_]{2,})")"#).unwrap()
    });

    const KEYWORDS: &[&str] = &[
        "if", "else", "for", "while", "switch", "catch", "function", "return", "typeof", "new",
        "await", "import", "export", "class", "def", "fn", "match", "loop", "func", "print",
        "println", "console", "super", "this", "self", "len", "str", "int", "float", "bool",
        "vec", "Some", "None", "Ok", "Err",
    ];

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let from = enclosing_piece(pieces, line_no);

        for cap in re_http.captures_iter(line) {
            refs.push(Ref {
                kind: "http-call".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_route.captures_iter(line) {
            let method = cap[1].to_ascii_uppercase();
            let route_path = format!("{method} {}", &cap[2]);
            let handler = cap[3].to_string();
            refs.push(Ref {
                kind: "route".to_string(),
                from: from.clone(),
                name: route_path,
                module: Some(handler),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        if trimmed.contains("SELECT ")
            || trimmed.contains("INSERT ")
            || trimmed.contains("UPDATE ")
            || trimmed.contains("DELETE ")
            || trimmed.contains("CREATE TABLE")
            || trimmed.contains("select ")
            || trimmed.contains("insert ")
        {
            for cap in re_sql.captures_iter(line) {
                let tbl = cap[1].to_string();
                if tbl.len() >= 2 && !tbl.eq_ignore_ascii_case("SELECT") {
                    refs.push(Ref {
                        kind: "sql".to_string(),
                        from: from.clone(),
                        name: tbl,
                        module: None,
                        line: line_no,
                        text: clip_sig(trimmed),
                        as_name: None,
                        on: None,
                        re: false,
                    });
                }
            }
        }
        for cap in re_emit.captures_iter(line) {
            refs.push(Ref {
                kind: "event-emit".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_on.captures_iter(line) {
            refs.push(Ref {
                kind: "event-on".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_env.captures_iter(line) {
            let key = cap
                .get(1)
                .or_else(|| cap.get(2))
                .or_else(|| cap.get(3))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            if !key.is_empty() {
                refs.push(Ref {
                    kind: "key-read".to_string(),
                    from: from.clone(),
                    name: key,
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
        }

        // Skip declaration lines for calls
        let is_decl = trimmed.starts_with("function ")
            || trimmed.starts_with("export function ")
            || trimmed.starts_with("export async function ")
            || trimmed.starts_with("async function ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("class ");
        if !is_decl {
            for cap in re_call.captures_iter(line) {
                let on = cap.get(1).map(|m| m.as_str().to_string());
                let name = cap[2].to_string();
                if KEYWORDS.contains(&name.as_str()) {
                    continue;
                }
                if name == from || from.ends_with(&format!(".{name}")) {
                    continue;
                }
                refs.push(Ref {
                    kind: "call".to_string(),
                    from: from.clone(),
                    name,
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on,
                    re: false,
                });
            }
        }
    }
}

pub fn read_js_ts(path: &str, text: &str, language: &str) -> Reading {
    static RE_IMPORT: OnceLock<Regex> = OnceLock::new();
    static RE_REQUIRE: OnceLock<Regex> = OnceLock::new();
    static RE_FN: OnceLock<Regex> = OnceLock::new();
    static RE_ARROW: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_METHOD: OnceLock<Regex> = OnceLock::new();
    static RE_TYPE: OnceLock<Regex> = OnceLock::new();
    static RE_VAR: OnceLock<Regex> = OnceLock::new();

    let re_import = RE_IMPORT.get_or_init(|| {
        Regex::new(r#"^\s*import\s+(?:(?:\{([^}]+)\}|(\*\s+as\s+[A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*))\s+from\s+)?['"]([^'"]+)['"]"#).unwrap()
    });
    let re_require = RE_REQUIRE.get_or_init(|| {
        Regex::new(r#"^\s*(?:const|let|var)\s+(?:\{([^}]+)\}|([A-Za-z_$][\w$]*))\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap()
    });
    let re_fn = RE_FN.get_or_init(|| {
        Regex::new(r"^\s*(export\s+(?:default\s+)?)?(async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(\([^)]*\)(?:\s*:\s*[^\{]+)?)").unwrap()
    });
    let re_arrow = RE_ARROW.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=>").unwrap()
    });
    let re_class = RE_CLASS.get_or_init(|| {
        Regex::new(r"^\s*(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.]*))?").unwrap()
    });
    let re_method = RE_METHOD.get_or_init(|| {
        Regex::new(r"^\s{2,}(?:public\s+|private\s+|protected\s+|static\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*(\([^)]*\))\s*(?::\s*[^\{]+)?\{").unwrap()
    });
    let re_type = RE_TYPE.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)?(?:interface|type|enum)\s+([A-Za-z_$][\w$]*)").unwrap()
    });
    let re_var = RE_VAR.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)(?:const|let|var)\s+([A-Z_][A-Z0-9_]{1,}|[A-Za-z_$][\w$]*)\s*=").unwrap()
    });

    let bytes = text.as_bytes();
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut class_stack: Vec<(String, usize)> = Vec::new(); // (class_name, end_line)

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, end_l)) = class_stack.last() {
            if line_no > *end_l {
                class_stack.pop();
            } else {
                break;
            }
        }

        if let Some(cap) = re_import.captures(line) {
            let module = cap[4].to_string();
            if let Some(named) = cap.get(1) {
                for item in named.as_str().split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let (orig, alias) = if let Some((a, b)) = item.split_once(" as ") {
                        (a.trim().to_string(), Some(b.trim().to_string()))
                    } else {
                        (item.to_string(), None)
                    };
                    refs.push(Ref {
                        kind: "import".to_string(),
                        from: String::new(),
                        name: orig,
                        module: Some(module.clone()),
                        line: line_no,
                        text: clip_sig(trimmed),
                        as_name: alias,
                        on: None,
                        re: false,
                    });
                }
            } else {
                let name = cap
                    .get(3)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                refs.push(Ref {
                    kind: "import".to_string(),
                    from: String::new(),
                    name,
                    module: Some(module),
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
            continue;
        }
        if let Some(cap) = re_require.captures(line) {
            let module = cap[3].to_string();
            let name = cap
                .get(2)
                .or_else(|| cap.get(1))
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name,
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }

        if let Some(cap) = re_class.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            if let Some(base) = cap.get(3) {
                refs.push(Ref {
                    kind: "extends".to_string(),
                    from: name.clone(),
                    name: base.as_str().to_string(),
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
            class_stack.push((name, end_line));
            continue;
        }

        if let Some(cap) = re_fn.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[3].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "function".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some(cap) = re_arrow.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = if trimmed.contains('{') {
                find_brace_block_end(bytes, offset)
            } else {
                (offset + line.len()).min(bytes.len())
            };
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "function".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some((cls, _)) = class_stack.last() {
            if let Some(cap) = re_method.captures(line) {
                let name = cap[1].to_string();
                if !matches!(
                    name.as_str(),
                    "if" | "for" | "while" | "switch" | "catch" | "return"
                ) {
                    let end = find_brace_block_end(bytes, offset);
                    let end_line = line_at_offset(&starts, end.saturating_sub(1));
                    let qual = format!("{cls}.{name}");
                    pieces.push(Piece {
                        kind: "method".to_string(),
                        name,
                        qual,
                        parent: Some(cls.clone()),
                        start: offset,
                        end,
                        line: line_no,
                        end_line,
                        sig: clip_sig(trimmed.trim_end_matches('{')),
                        body: sha256(&bytes[offset..end]),
                        exported: true,
                    });
                    continue;
                }
            }
        }

        if let Some(cap) = re_type.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "type".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some(cap) = re_var.captures(line) {
            let name = cap[2].to_string();
            let end = (offset + line.len()).min(bytes.len());
            pieces.push(Piece {
                kind: "variable".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line: line_no,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end]),
                exported: true,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some(language.to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_python(path: &str, text: &str) -> Reading {
    static RE_IMPORT: OnceLock<Regex> = OnceLock::new();
    static RE_FROM: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_DEF: OnceLock<Regex> = OnceLock::new();

    let re_import = RE_IMPORT.get_or_init(|| Regex::new(r"^\s*import\s+([A-Za-z_][\w.]*)").unwrap());
    let re_from = RE_FROM
        .get_or_init(|| Regex::new(r"^\s*from\s+([A-Za-z_.][\w.]*)\s+import\s+(.+)$").unwrap());
    let re_class = RE_CLASS
        .get_or_init(|| Regex::new(r"^(\s*)class\s+([A-Za-z_]\w*)(?:\(([^)]*)\))?\s*:").unwrap());
    let re_def = RE_DEF.get_or_init(|| {
        Regex::new(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*(\([^)]*\)(?:\s*->\s*[^:]+)?)\s*:")
            .unwrap()
    });

    let lines: Vec<&str> = text.lines().collect();
    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut class_stack: Vec<(String, usize, usize)> = Vec::new(); // (name, indent, end_line)

    let find_indent_end = |start_idx: usize, base_indent: usize| -> (usize, usize) {
        let mut end_idx = start_idx;
        for (j, l) in lines.iter().enumerate().skip(start_idx + 1) {
            if l.trim().is_empty() || l.trim().starts_with('#') {
                continue;
            }
            let ind = l.len() - l.trim_start().len();
            if ind <= base_indent {
                break;
            }
            end_idx = j;
        }
        let end_byte = if end_idx + 1 < starts.len() {
            starts[end_idx + 1]
        } else {
            bytes.len()
        };
        (end_idx + 1, end_byte)
    };

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, _, end_l)) = class_stack.last() {
            if line_no > *end_l {
                class_stack.pop();
            } else {
                break;
            }
        }

        if let Some(cap) = re_from.captures(line) {
            let module = cap[1].to_string();
            for item in cap[2].split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (orig, alias) = if let Some((a, b)) = item.split_once(" as ") {
                    (a.trim().to_string(), Some(b.trim().to_string()))
                } else {
                    (item.to_string(), None)
                };
                refs.push(Ref {
                    kind: "import".to_string(),
                    from: String::new(),
                    name: orig,
                    module: Some(module.clone()),
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: alias,
                    on: None,
                    re: false,
                });
            }
            continue;
        }
        if let Some(cap) = re_import.captures(line) {
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name: cap[1].to_string(),
                module: Some(cap[1].to_string()),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }
        if let Some(cap) = re_class.captures(line) {
            let indent = cap[1].len();
            let name = cap[2].to_string();
            let (end_line, end_byte) = find_indent_end(idx, indent);
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end: end_byte,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end_byte]),
                exported: !name.starts_with('_'),
            });
            if let Some(bases) = cap.get(3) {
                for b in bases.as_str().split(',') {
                    let b = b.trim();
                    if !b.is_empty() && b != "object" {
                        refs.push(Ref {
                            kind: "extends".to_string(),
                            from: name.clone(),
                            name: b.to_string(),
                            module: None,
                            line: line_no,
                            text: clip_sig(trimmed),
                            as_name: None,
                            on: None,
                            re: false,
                        });
                    }
                }
            }
            class_stack.push((name, indent, end_line));
            continue;
        }
        if let Some(cap) = re_def.captures(line) {
            let indent = cap[1].len();
            let name = cap[2].to_string();
            let (end_line, end_byte) = find_indent_end(idx, indent);
            let parent = class_stack
                .last()
                .filter(|(_, ci, _)| indent > *ci)
                .map(|(cn, _, _)| cn.clone());
            let (kind, qual) = match &parent {
                Some(cls) => ("method".to_string(), format!("{cls}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name: name.clone(),
                qual,
                parent,
                start: offset,
                end: end_byte,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end_byte]),
                exported: !name.starts_with('_'),
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some("python".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_rust(path: &str, text: &str) -> Reading {
    static RE_USE: OnceLock<Regex> = OnceLock::new();
    static RE_FN: OnceLock<Regex> = OnceLock::new();
    static RE_TYPE: OnceLock<Regex> = OnceLock::new();
    static RE_IMPL: OnceLock<Regex> = OnceLock::new();

    let re_use = RE_USE.get_or_init(|| Regex::new(r"^\s*(?:pub\s+)?use\s+([^;]+);").unwrap());
    let re_fn = RE_FN.get_or_init(|| {
        Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)")
            .unwrap()
    });
    let re_type = RE_TYPE.get_or_init(|| {
        Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)")
            .unwrap()
    });
    let re_impl = RE_IMPL.get_or_init(|| {
        Regex::new(r"^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z_][\w:]*\s+for\s+)?([A-Za-z_]\w*)").unwrap()
    });

    let bytes = text.as_bytes();
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut impl_stack: Vec<(String, usize)> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, end_l)) = impl_stack.last() {
            if line_no > *end_l {
                impl_stack.pop();
            } else {
                break;
            }
        }

        if let Some(cap) = re_use.captures(line) {
            let module = cap[1].trim().to_string();
            let name = module.rsplit("::").next().unwrap_or(&module).to_string();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name,
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }
        if let Some(cap) = re_impl.captures(line) {
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            impl_stack.push((cap[1].to_string(), end_line));
            continue;
        }
        if let Some(cap) = re_type.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "type".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }
        if let Some(cap) = re_fn.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            let parent = impl_stack.last().map(|(t, _)| t.clone());
            let (kind, qual) = match &parent {
                Some(t) => ("method".to_string(), format!("{t}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name,
                qual,
                parent,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some("rust".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_go(path: &str, text: &str) -> Reading {
    static RE_IMPORT: OnceLock<Regex> = OnceLock::new();
    static RE_FUNC: OnceLock<Regex> = OnceLock::new();
    static RE_TYPE: OnceLock<Regex> = OnceLock::new();

    let re_import = RE_IMPORT.get_or_init(|| Regex::new(r#"^\s*(?:import\s+)?(?:"([^"]+)")"#).unwrap());
    let re_func = RE_FUNC.get_or_init(|| {
        Regex::new(r"^\s*func\s+(?:\([^)]*\s+\*?([A-Za-z_]\w*)\)\s+)?([A-Za-z_]\w*)\s*\(").unwrap()
    });
    let re_type = RE_TYPE
        .get_or_init(|| Regex::new(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b").unwrap());

    let bytes = text.as_bytes();
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        if let Some(cap) = re_import.captures(line) {
            let module = cap[1].to_string();
            let name = module.rsplit('/').next().unwrap_or(&module).to_string();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name,
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }
        if let Some(cap) = re_type.captures(line) {
            let name = cap[1].to_string();
            let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "type".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }
        if let Some(cap) = re_func.captures(line) {
            let recv = cap.get(1).map(|m| m.as_str().to_string());
            let name = cap[2].to_string();
            let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            let (kind, qual) = match &recv {
                Some(r) => ("method".to_string(), format!("{r}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name,
                qual,
                parent: recv,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some("go".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_java(path: &str, text: &str) -> Reading {
    read_c_family(path, text, "java")
}

pub fn read_csharp(path: &str, text: &str) -> Reading {
    read_c_family(path, text, "csharp")
}

fn read_c_family(path: &str, text: &str, lang: &str) -> Reading {
    static RE_IMP: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_METH: OnceLock<Regex> = OnceLock::new();

    let re_imp = RE_IMP
        .get_or_init(|| Regex::new(r"^\s*(?:import|using)\s+([A-Za-z_][\w.]*)\s*;").unwrap());
    let re_class = RE_CLASS.get_or_init(|| {
        Regex::new(r"^\s*(public\s+|internal\s+)?(?:abstract\s+|final\s+|sealed\s+|static\s+)*(?:class|interface|record|enum)\s+([A-Za-z_]\w*)(?:\s*(?:extends|:)\s*([A-Za-z_]\w*))?").unwrap()
    });
    let re_meth = RE_METH.get_or_init(|| {
        Regex::new(r"^\s+(public\s+|private\s+|protected\s+|internal\s+)(?:static\s+|async\s+|virtual\s+|override\s+)*[A-Za-z_][\w<>\[\],?\s]*\s+([A-Za-z_]\w*)\s*\(").unwrap()
    });

    let bytes = text.as_bytes();
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut class_stack: Vec<(String, usize)> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, end_l)) = class_stack.last() {
            if line_no > *end_l {
                class_stack.pop();
            } else {
                break;
            }
        }

        if let Some(cap) = re_imp.captures(line) {
            let module = cap[1].to_string();
            let name = module.rsplit('.').next().unwrap_or(&module).to_string();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name,
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }
        if let Some(cap) = re_class.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            if let Some(base) = cap.get(3) {
                refs.push(Ref {
                    kind: "extends".to_string(),
                    from: name.clone(),
                    name: base.as_str().to_string(),
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
            class_stack.push((name, end_line));
            continue;
        }
        if let Some(cap) = re_meth.captures(line) {
            let exported = cap[1].trim() == "public";
            let name = cap[2].to_string();
            let end = find_brace_block_end(bytes, offset);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            let parent = class_stack.last().map(|(c, _)| c.clone());
            let (kind, qual) = match &parent {
                Some(c) => ("method".to_string(), format!("{c}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name,
                qual,
                parent,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some(lang.to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

pub fn read_ruby(path: &str, text: &str) -> Reading {
    static RE_REQ: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_DEF: OnceLock<Regex> = OnceLock::new();

    let re_req = RE_REQ
        .get_or_init(|| Regex::new(r#"^\s*require(?:_relative)?\s+['"]([^'"]+)['"]"#).unwrap());
    let re_class = RE_CLASS
        .get_or_init(|| Regex::new(r"^\s*(?:class|module)\s+([A-Z]\w*)(?:\s*<\s*([A-Z][\w:]*))?").unwrap());
    let re_def = RE_DEF.get_or_init(|| Regex::new(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?]?)").unwrap());

    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut current_class: Option<String> = None;

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();
        let end = (offset + line.len()).min(bytes.len());

        if let Some(cap) = re_req.captures(line) {
            let module = cap[1].to_string();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name: module.rsplit('/').next().unwrap_or(&module).to_string(),
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        } else if let Some(cap) = re_class.captures(line) {
            let name = cap[1].to_string();
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line: line_no,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end]),
                exported: true,
            });
            if let Some(base) = cap.get(2) {
                refs.push(Ref {
                    kind: "extends".to_string(),
                    from: name.clone(),
                    name: base.as_str().to_string(),
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
            current_class = Some(name);
        } else if let Some(cap) = re_def.captures(line) {
            let name = cap[1].to_string();
            let (kind, qual) = match &current_class {
                Some(c) => ("method".to_string(), format!("{c}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name,
                qual,
                parent: current_class.clone(),
                start: offset,
                end,
                line: line_no,
                end_line: line_no,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end]),
                exported: true,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs);
    Reading {
        language: Some("ruby".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}
