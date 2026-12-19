use crate::ask::{find_piece, rank_around};
use crate::types::{GraphSnapshot, Node};
use orchard_core::content::get_bytes;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use crate::types::mask_text_str;
use orchard_core::store::Store;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub const TOKEN_BYTES: usize = 4;
pub const BUDGET_DEFAULT: usize = 2000;
pub const BUDGET_MIN: usize = 50;
pub const BUDGET_MAX: usize = 200_000;
pub const ASKED_SHARE: usize = 35;
const TAIL_ROOM: usize = 96;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextPiece {
    pub id: String,
    pub place: String,
    pub rank: i32,
    pub body: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextLeftOut {
    pub signatures: usize,
    pub bodies: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextResult {
    pub line: String,
    pub text: String,
    pub bytes: usize,
    pub tokens: usize,
    pub budget: usize,
    pub files: usize,
    pub raw_bytes: usize,
    pub pieces: Vec<ContextPiece>,
    pub left_out: ContextLeftOut,
}

fn read_body(
    store: &Store,
    snap: &GraphSnapshot,
    cache: &mut HashMap<String, Option<Vec<u8>>>,
    node: &Node,
) -> Option<String> {
    if node.kind == "file" || node.state != "read" || node.end <= node.start {
        return None;
    }
    if snap.out_links(&node.id).iter().any(|l| l.kind == "contains") {
        return None;
    }
    let bytes = cache
        .entry(node.path.clone())
        .or_insert_with(|| {
            snap.files
                .get(&node.path)
                .and_then(|meta| get_bytes(&store.files, &meta.hash).ok().flatten())
        })
        .as_ref()?;
    if node.end > bytes.len() {
        return None;
    }
    let raw = std::str::from_utf8(&bytes[node.start..node.end]).ok()?;
    let (masked, _) = mask_text_str(raw);
    Some(masked)
}

pub fn build_context(
    store: &Store,
    snap: &GraphSnapshot,
    piece_args: &[String],
    budget_opt: Option<usize>,
) -> Result<ContextResult> {
    if piece_args.is_empty() || piece_args.len() > 8 {
        return Err(OrchardError::new(ErrorCode::Usage, 
            "context takes between 1 and 8 pieces (id, PATH::NAME, or name)",
        ));
    }
    let budget = budget_opt
        .unwrap_or(BUDGET_DEFAULT)
        .clamp(BUDGET_MIN, BUDGET_MAX);
    let room = budget * TOKEN_BYTES;

    let mut asked_nodes = Vec::new();
    for p in piece_args {
        asked_nodes.push(find_piece(snap, p)?);
    }
    let asked_ids: HashSet<&str> = asked_nodes.iter().map(|n| n.id.as_str()).collect();
    let ranked = rank_around(snap, &asked_nodes);

    let mut file_cache: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    let header = format!(
        "Context: the pieces around what was asked, the nearest first (line {}).\n== pieces ==\n",
        snap.line
    );
    let mut used = header.len() + TAIL_ROOM;

    // Step 1: Reserve bodies of asked pieces up to ASKED_SHARE (35%) of room
    let asked_room = (room * ASKED_SHARE) / 100;
    let mut asked_used = 0usize;
    let mut reserved_bodies: HashMap<&str, String> = HashMap::new();
    for r in &ranked {
        if !asked_ids.contains(r.node.id.as_str()) {
            continue;
        }
        if let Some(body) = read_body(store, snap, &mut file_cache, r.node) {
            let block = format!("--- {} (lines {}-{}) ---\n{}\n", r.node.place(), r.node.line, r.node.end_line, body);
            if asked_used + block.len() <= asked_room {
                asked_used += block.len();
                reserved_bodies.insert(r.node.id.as_str(), block);
            }
        }
    }
    used += asked_used;

    // Step 2: Add one signature line per ranked node
    let mut sig_lines = Vec::new();
    let mut included_nodes = Vec::new();
    let mut left_out_sigs = 0usize;
    let mut sig_stopped = false;

    for r in &ranked {
        if sig_stopped {
            left_out_sigs += 1;
            continue;
        }
        let via = match &r.via {
            Some(v) => format!(" via {v}"),
            None => " (asked)".to_string(),
        };
        let sig = if r.node.sig.is_empty() {
            String::new()
        } else {
            format!(" | {}", r.node.sig.chars().take(200).collect::<String>())
        };
        let line = format!(
            "  {} ({}, lines {}-{}{}, rank {}){}\n",
            r.node.place(),
            r.node.kind,
            r.node.line,
            r.node.end_line,
            via,
            r.rank,
            sig
        );
        if used + line.len() <= room {
            used += line.len();
            sig_lines.push(line);
            included_nodes.push(r);
        } else {
            sig_stopped = true;
            left_out_sigs += 1;
        }
    }

    // Step 3: Add bodies (asked reserved first, then remaining ranked nodes while budget lasts)
    let mut body_blocks = Vec::new();
    let mut body_included: HashSet<&str> = HashSet::new();
    let mut left_out_bodies = 0usize;

    let bodies_header = "== bodies ==\n";
    let mut has_bodies_header = false;
    if !reserved_bodies.is_empty() && used + bodies_header.len() <= room {
        used += bodies_header.len();
        has_bodies_header = true;
    }

    for r in &included_nodes {
        if let Some(block) = reserved_bodies.remove(r.node.id.as_str()) {
            body_included.insert(r.node.id.as_str());
            body_blocks.push(block);
        }
    }

    for r in &included_nodes {
        if body_included.contains(r.node.id.as_str()) {
            continue;
        }
        let Some(body) = read_body(store, snap, &mut file_cache, r.node) else {
            continue;
        };
        let block = format!(
            "--- {} (lines {}-{}) ---\n{}\n",
            r.node.place(),
            r.node.line,
            r.node.end_line,
            body
        );
        let extra_hdr = if has_bodies_header { 0 } else { bodies_header.len() };
        if used + extra_hdr + block.len() <= room {
            used += extra_hdr + block.len();
            has_bodies_header = true;
            body_included.insert(r.node.id.as_str());
            body_blocks.push(block);
        } else {
            left_out_bodies += 1;
        }
    }

    let mut text = String::new();
    text.push_str(&header);
    for l in &sig_lines {
        text.push_str(l);
    }
    if !body_blocks.is_empty() {
        text.push_str(bodies_header);
        for b in &body_blocks {
            text.push_str(b);
        }
    }
    text.push_str(&format!(
        "Left out: {} signatures, {} bodies.\n",
        left_out_sigs, left_out_bodies
    ));

    let mut unique_files: HashSet<&str> = HashSet::new();
    let mut pieces = Vec::new();
    for r in &included_nodes {
        unique_files.insert(r.node.path.as_str());
        pieces.push(ContextPiece {
            id: r.node.id.clone(),
            place: r.node.place(),
            rank: r.rank,
            body: body_included.contains(r.node.id.as_str()),
        });
    }
    let raw_bytes: usize = unique_files
        .iter()
        .filter_map(|p| snap.files.get(*p).map(|m| m.bytes))
        .sum();
    let bytes = text.len();
    let tokens = bytes.div_ceil(TOKEN_BYTES);

    Ok(ContextResult {
        line: snap.line.clone(),
        text,
        bytes,
        tokens,
        budget,
        files: unique_files.len(),
        raw_bytes,
        pieces,
        left_out: ContextLeftOut {
            signatures: left_out_sigs,
            bodies: left_out_bodies,
        },
    })
}
