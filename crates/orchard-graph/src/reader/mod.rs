pub mod code;
pub mod markup;
pub mod media;
pub mod office;

use crate::identity::own_bodies;
use crate::types::{ExtractedFileWords, Piece, Reading};
use crate::types::sha256_bytes as sha256;

pub fn language_of(path: &str) -> Option<&'static str> {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let dot = base.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let ext = base[dot..].to_ascii_lowercase();
    match ext.as_str() {
        ".js" | ".mjs" | ".cjs" | ".jsx" => Some("javascript"),
        ".ts" | ".mts" | ".cts" | ".tsx" => Some("typescript"),
        ".py" | ".pyi" => Some("python"),
        ".go" => Some("go"),
        ".java" => Some("java"),
        ".cs" => Some("csharp"),
        ".rs" => Some("rust"),
        ".rb" => Some("ruby"),
        ".md" | ".markdown" => Some("markdown"),
        ".yml" | ".yaml" => Some("yaml"),
        ".json" => Some("json"),
        ".html" | ".htm" => Some("html"),
        ".css" | ".scss" => Some("css"),
        ".pptx" | ".docx" | ".xlsx" => Some("office"),
        ".png" | ".jpg" | ".jpeg" | ".mp4" | ".m4a" | ".mp3" | ".wav" | ".flac" | ".ogg"
        | ".vtt" | ".srt" => Some("media"),
        _ => None,
    }
}

pub fn reads_bytes(path: &str) -> bool {
    matches!(language_of(path), Some("office" | "media"))
}

pub fn is_word_language(lang: Option<&str>) -> bool {
    matches!(lang, Some("office" | "media"))
}

pub fn file_piece(path: &str, text: &str) -> Piece {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    let end_line = text.lines().count().max(1);
    Piece {
        kind: "file".to_string(),
        name,
        qual: String::new(),
        parent: None,
        start: 0,
        end: text.len(),
        line: 1,
        end_line,
        sig: String::new(),
        body: sha256(text.as_bytes()),
        exported: false,
    }
}

pub fn read_text(path: &str, text: &str) -> Reading {
    let lang = language_of(path);
    let mut reading = match lang {
        Some(l @ ("javascript" | "typescript")) => code::read_js_ts(path, text, l),
        Some("python") => code::read_python(path, text),
        Some("rust") => code::read_rust(path, text),
        Some("go") => code::read_go(path, text),
        Some("java") => code::read_java(path, text),
        Some("csharp") => code::read_csharp(path, text),
        Some("ruby") => code::read_ruby(path, text),
        Some("markdown") => markup::read_markdown(path, text),
        Some("json") => markup::read_json(path, text),
        Some("yaml") => markup::read_yaml(path, text),
        Some("html") => markup::read_html(path, text),
        Some("css") => markup::read_css(path, text),
        _ => Reading {
            language: lang.map(str::to_string),
            pieces: vec![file_piece(path, text)],
            refs: Vec::new(),
            keys: serde_json::Value::Object(Default::default()),
            problems: Vec::new(),
        },
    };
    if !reading.pieces.iter().any(|p| p.kind == "file") {
        reading.pieces.insert(0, file_piece(path, text));
    }
    own_bodies(&mut reading, text.as_bytes());
    reading
}

pub fn read_binary_words(path: &str, bytes: &[u8]) -> (Reading, ExtractedFileWords, String) {
    let lang = language_of(path);
    let extracted = match lang {
        Some("office") => office::extract_office(path, bytes),
        Some("media") => media::extract_media(path, bytes),
        _ => ExtractedFileWords {
            state: "skipped".to_string(),
            refused: None,
            masked: 0,
            sections: Vec::new(),
            problems: Vec::new(),
        },
    };

    let mut full_text = String::new();
    let mut pieces = Vec::new();
    let mut line_cursor = 1usize;

    for (idx, sec) in extracted.sections.iter().enumerate() {
        let start = full_text.len();
        let start_line = line_cursor;
        let heading = format!("# {}\n", sec.title);
        full_text.push_str(&heading);
        line_cursor += 1;
        for l in &sec.lines {
            full_text.push_str(l);
            full_text.push('\n');
            line_cursor += 1;
        }
        let end = full_text.len();
        let end_line = line_cursor.saturating_sub(1).max(start_line);
        let qual = format!("s{}:{}", idx + 1, sec.title);
        pieces.push(Piece {
            kind: "heading".to_string(),
            name: sec.title.clone(),
            qual,
            parent: None,
            start,
            end,
            line: start_line,
            end_line,
            sig: sec.title.clone(),
            body: sha256(&full_text.as_bytes()[start..end]),
            exported: false,
        });
    }

    pieces.insert(0, file_piece(path, &full_text));
    let mut reading = Reading {
        language: lang.map(str::to_string),
        pieces,
        refs: Vec::new(),
        keys: serde_json::Value::Object(Default::default()),
        problems: extracted
            .problems
            .iter()
            .map(|w| crate::types::Problem {
                line: 0,
                what: w.clone(),
            })
            .collect(),
    };
    own_bodies(&mut reading, full_text.as_bytes());
    (reading, extracted, full_text)
}
