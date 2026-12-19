use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub const READING_FORMAT: u32 = 2;
pub const WORDS_FORMAT: u32 = 1;
pub const LINKS_FORMAT: u32 = 2;
pub const MAX_FILE_BYTES_DEFAULT: usize = 2 * 1024 * 1024; // 2 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Piece {
    pub kind: String,
    pub name: String,
    pub qual: String,
    pub parent: Option<String>,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub end_line: usize,
    pub sig: String,
    pub body: [u8; 32],
    pub exported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ref {
    pub kind: String,
    pub from: String,
    pub name: String,
    pub module: Option<String>,
    pub line: usize,
    pub text: String,
    pub as_name: Option<String>,
    pub on: Option<String>,
    pub re: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Problem {
    pub line: usize,
    pub what: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reading {
    pub language: Option<String>,
    pub pieces: Vec<Piece>,
    pub refs: Vec<Ref>,
    pub keys: serde_json::Value,
    pub problems: Vec<Problem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub qual: String,
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub start: usize,
    pub end: usize,
    pub sig: String,
    pub body: [u8; 32],
    pub exported: bool,
    pub language: Option<String>,
    pub version: u32,
    pub state: String, // "read" | "skipped" | "refused"
    pub first_change: Option<String>,
    pub last_change: Option<String>,
}

impl Node {
    pub fn place(&self) -> String {
        if self.qual.is_empty() {
            self.path.clone()
        } else {
            format!("{}::{}", self.path, self.qual)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub kind: String,
    pub from: String,
    pub to: String,
    pub how: String,
    pub score: i32,
    pub rule: String,
    pub line: Option<usize>,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WordOccurrence {
    pub path: String,
    pub lines: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntryMeta {
    pub path: String,
    pub hash: String,
    pub bytes: usize,
    pub language: Option<String>,
    pub state: String,
    pub refused: Option<String>,
    pub masked_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedSection {
    pub title: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedFileWords {
    pub state: String,
    pub refused: Option<String>,
    pub masked: usize,
    pub sections: Vec<ExtractedSection>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshot {
    pub format: u32,
    pub words_format: u32,
    pub links_format: u32,
    pub store_id: String,
    pub line: String,
    pub head: Option<String>,
    pub truth_files: usize,
    pub truth_bytes: usize,
    pub files: BTreeMap<String, FileEntryMeta>,
    pub nodes: BTreeMap<String, Node>,
    pub links: Vec<Link>,
    pub readings: BTreeMap<String, Reading>,
    pub extracted_words: BTreeMap<String, ExtractedFileWords>,
    /// Inverted index: lowercase word -> list of (path, first few line numbers)
    pub word_index: BTreeMap<String, Vec<WordOccurrence>>,
    /// Per-file word count for word status
    pub word_files: usize,
}

impl GraphSnapshot {
    pub fn id_at(&self, path: &str, qual: &str) -> Option<&str> {
        self.nodes
            .values()
            .find(|n| n.path == path && n.qual == qual)
            .map(|n| n.id.as_str())
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.get(id)
    }

    pub fn by_name(&self, name: &str) -> Vec<&Node> {
        let lower = name.to_ascii_lowercase();
        let mut out: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.name == name || n.name.to_ascii_lowercase() == lower)
            .collect();
        out.sort_by_key(|a| a.place());
        out
    }

    pub fn in_file(&self, path: &str) -> Vec<&Node> {
        let mut out: Vec<&Node> = self.nodes.values().filter(|n| n.path == path).collect();
        out.sort_by_key(|n| (n.line, n.qual.clone()));
        out
    }

    pub fn out_links(&self, id: &str) -> Vec<&Link> {
        self.links.iter().filter(|l| l.from == id).collect()
    }

    pub fn in_links(&self, id: &str) -> Vec<&Link> {
        self.links.iter().filter(|l| l.to == id).collect()
    }

    pub fn build_indexes(&self) -> GraphIndex<'_> {
        let mut by_place: HashMap<(String, String), &Node> = HashMap::new();
        let mut out_map: HashMap<&str, Vec<&Link>> = HashMap::new();
        let mut in_map: HashMap<&str, Vec<&Link>> = HashMap::new();
        let mut by_file: HashMap<&str, Vec<&Node>> = HashMap::new();

        for n in self.nodes.values() {
            by_place.insert((n.path.clone(), n.qual.clone()), n);
            by_file.entry(n.path.as_str()).or_default().push(n);
        }
        for l in &self.links {
            out_map.entry(l.from.as_str()).or_default().push(l);
            in_map.entry(l.to.as_str()).or_default().push(l);
        }
        GraphIndex {
            by_place,
            out_map,
            in_map,
            by_file,
        }
    }
}

pub struct GraphIndex<'a> {
    pub by_place: HashMap<(String, String), &'a Node>,
    pub out_map: HashMap<&'a str, Vec<&'a Link>>,
    pub in_map: HashMap<&'a str, Vec<&'a Link>>,
    pub by_file: HashMap<&'a str, Vec<&'a Node>>,
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn mask_text_str(text: &str) -> (String, usize) {
    let res = orchard_core::secrets::scan_and_mask(text.as_bytes());
    let count = res.findings.len();
    let masked = String::from_utf8_lossy(&res.masked).to_string();
    (masked, count)
}

pub fn read_line_head(store: &orchard_core::store::Store, line: &str) -> orchard_core::errors::Result<Option<String>> {
    if let Some((raw, _)) = store.records.get("refs", line)? {
        let rv = orchard_core::refs::decode_ref(&raw)?;
        Ok(rv.target)
    } else {
        Ok(None)
    }
}
