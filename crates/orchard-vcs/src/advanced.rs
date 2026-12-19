use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{append_ledger, now_ms, read_ledger};
use orchard_core::refs::decode_ref;
use orchard_core::store::Store;
use orchard_core::tree::{read_root, walk_tree};
use serde::{Deserialize, Serialize};

use crate::verify::verify_store;
use crate::work::history_of;

pub const PROPOSALS_LOG: &str = "offers";

#[derive(Debug, Clone, Serialize)]
pub struct BlameLine {
    pub line_no: usize,
    pub change: String,
    pub author: String,
    pub time: i64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShelfEntry {
    pub name: String,
    pub files: usize,
    pub saved_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectState {
    pub line: String,
    pub commits: Vec<String>,
    pub low: usize,
    pub high: usize,
    pub current: usize,
    pub done: bool,
    pub culprit: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProposalRecord {
    pub id: String,
    pub line: String,
    pub reason: String,
    pub state: String,
    pub by: String,
    pub at: i64,
    pub votes_yes: usize,
    pub votes_no: usize,
    pub reviews: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepairPlan {
    pub ok: bool,
    pub problems: Vec<String>,
    pub actions: Vec<String>,
}

/// Attributes each line of `rel_path` at the head of `line` to the earliest change in history
/// that introduced that line's text.
pub fn blame_file(store: &Store, line: &str, rel_path: &str) -> Result<Vec<BlameLine>> {
    let norm = rel_path.replace('\\', "/");
    let hist = history_of(store, line, 500)?;
    if hist.is_empty() {
        return fail(ErrorCode::Unknown, format!("no history on line \"{line}\""));
    }

    // Load current head text of the file
    let head = &hist[0];
    let head_root = read_root(&store.derived, &head.change)?.flatten();
    let mut head_files = BTreeMap::new();
    walk_tree(&store.derived, head_root.as_deref(), "", &mut head_files)?;
    let head_entry = head_files
        .get(&norm)
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("file \"{norm}\" not found on \"{line}\"")))?;
    let head_bytes = content::get_bytes(&store.files, &head_entry.hash)?.unwrap_or_default();
    let head_text = String::from_utf8_lossy(&head_bytes);
    let head_lines: Vec<String> = head_text.lines().map(|l| l.to_string()).collect();

    // Default attribution is head; walk older commits to push attribution back while line matches
    let mut blamed: Vec<BlameLine> = head_lines
        .iter()
        .enumerate()
        .map(|(i, text)| BlameLine {
            line_no: i + 1,
            change: head.change.clone(),
            author: head.author.clone(),
            time: head.time,
            text: text.clone(),
        })
        .collect();

    for h in hist.iter().skip(1) {
        let Some(root) = read_root(&store.derived, &h.change)?.flatten() else {
            continue;
        };
        let mut files = BTreeMap::new();
        walk_tree(&store.derived, Some(&root), "", &mut files)?;
        let Some(entry) = files.get(&norm) else {
            continue;
        };
        let bytes = content::get_bytes(&store.files, &entry.hash)?.unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let prev_set: std::collections::HashSet<&str> = text.lines().collect();
        for bl in &mut blamed {
            if prev_set.contains(bl.text.as_str()) {
                bl.change = h.change.clone();
                bl.author = h.author.clone();
                bl.time = h.time;
            }
        }
    }

    Ok(blamed)
}

fn shelves_root(folder: &Path) -> PathBuf {
    folder.join(".orchard-shelves")
}

fn copy_dir_filtered(src: &Path, dst: &Path) -> Result<usize> {
    fs::create_dir_all(dst)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir {}: {e}", dst.display())))?;
    let mut count = 0usize;
    let rd = fs::read_dir(src)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("read_dir {}: {e}", src.display())))?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".orchard" || name == ".orchard-shelves" || name == ".orchard-bisect.json" || name == ".git" {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        if sp.is_dir() {
            count += copy_dir_filtered(&sp, &dp)?;
        } else if sp.is_file() {
            fs::copy(&sp, &dp)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("copy {}: {e}", sp.display())))?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn shelf_save(folder: &Path, name: &str) -> Result<ShelfEntry> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return fail(ErrorCode::Usage, "invalid shelf name");
    }
    let dest = shelves_root(folder).join(name);
    if dest.exists() {
        return fail(ErrorCode::Exists, format!("shelf \"{name}\" already exists"));
    }
    let files = copy_dir_filtered(folder, &dest)?;
    Ok(ShelfEntry {
        name: name.to_string(),
        files,
        saved_at: now_ms(),
    })
}

pub fn shelf_list(folder: &Path) -> Result<Vec<ShelfEntry>> {
    let root = shelves_root(folder);
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let rd = fs::read_dir(&root)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("read_dir: {e}")))?;
    for entry in rd.flatten() {
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            out.push(ShelfEntry {
                name,
                files: 0,
                saved_at: 0,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn shelf_apply(folder: &Path, name: &str) -> Result<usize> {
    let src = shelves_root(folder).join(name);
    if !src.is_dir() {
        return fail(ErrorCode::Unknown, format!("unknown shelf \"{name}\""));
    }
    copy_dir_filtered(&src, folder)
}

pub fn shelf_drop(folder: &Path, name: &str) -> Result<()> {
    let src = shelves_root(folder).join(name);
    if !src.is_dir() {
        return fail(ErrorCode::Unknown, format!("unknown shelf \"{name}\""));
    }
    fs::remove_dir_all(&src)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("remove shelf: {e}")))?;
    Ok(())
}

fn bisect_file(folder: &Path) -> PathBuf {
    folder.join(".orchard-bisect.json")
}

pub fn bisect_start(
    store: &Store,
    folder: &Path,
    line: &str,
    good: &str,
    bad: &str,
) -> Result<BisectState> {
    let hist = history_of(store, line, 1000)?;
    // hist is newest-first; reverse to oldest-first
    let mut ordered: Vec<String> = hist.into_iter().map(|h| h.change).collect();
    ordered.reverse();
    let g_idx = ordered
        .iter()
        .position(|c| c == good || c.starts_with(good))
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("good change \"{good}\" not found")))?;
    let b_idx = ordered
        .iter()
        .position(|c| c == bad || c.starts_with(bad))
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("bad change \"{bad}\" not found")))?;
    if g_idx >= b_idx {
        return fail(ErrorCode::Usage, "good change must precede bad change in history");
    }
    let slice = ordered[g_idx..=b_idx].to_vec();
    let high = slice.len() - 1;
    let current = high / 2;
    let done = high <= 1;
    let culprit = if done { Some(slice[high].clone()) } else { None };
    let st = BisectState {
        line: line.to_string(),
        commits: slice,
        low: 0,
        high,
        current,
        done,
        culprit,
    };
    let raw = serde_json::to_string_pretty(&st)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    fs::write(bisect_file(folder), raw)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(st)
}

pub fn bisect_step(folder: &Path, is_good: bool) -> Result<BisectState> {
    let p = bisect_file(folder);
    if !p.exists() {
        return fail(ErrorCode::Unknown, "no active bisect session (run `orchard bisect start`)");
    }
    let raw = fs::read_to_string(&p)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let mut st: BisectState = serde_json::from_str(&raw)
        .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
    if !st.done {
        if is_good {
            st.low = st.current;
        } else {
            st.high = st.current;
        }
        if st.high <= st.low + 1 {
            st.done = true;
            st.current = st.high;
            st.culprit = st.commits.get(st.high).cloned();
        } else {
            st.current = (st.low + st.high) / 2;
        }
        let out = serde_json::to_string_pretty(&st)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        fs::write(&p, out)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    }
    Ok(st)
}

pub fn bisect_status(folder: &Path) -> Result<Option<BisectState>> {
    let p = bisect_file(folder);
    if !p.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&p)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let st: BisectState = serde_json::from_str(&raw)
        .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
    Ok(Some(st))
}

pub fn bisect_reset(folder: &Path) -> Result<bool> {
    let p = bisect_file(folder);
    if p.exists() {
        fs::remove_file(&p)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        return Ok(true);
    }
    Ok(false)
}

pub fn load_proposals(store: &Store) -> Result<Vec<ProposalRecord>> {
    let entries = read_ledger(store, PROPOSALS_LOG)?;
    let mut map: BTreeMap<String, ProposalRecord> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "proposal-open" => {
                let line = ev.payload.get("line").and_then(|v| v.as_str()).unwrap_or("main").to_string();
                let reason = ev.payload.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string();
                map.insert(
                    ev.id.clone(),
                    ProposalRecord {
                        id: ev.id,
                        line,
                        reason,
                        state: "open".to_string(),
                        by: ev.who,
                        at: ev.at,
                        votes_yes: 0,
                        votes_no: 0,
                        reviews: 0,
                    },
                );
            }
            "proposal-vote" => {
                if let Some(pid) = ev.payload.get("proposal").and_then(|v| v.as_str()) {
                    if let Some(rec) = map.get_mut(pid) {
                        let answer = ev.payload.get("answer").and_then(|v| v.as_str()).unwrap_or("");
                        if answer == "yes" {
                            rec.votes_yes += 1;
                            rec.state = "approved".to_string();
                        } else if answer == "no" {
                            rec.votes_no += 1;
                            rec.state = "rejected".to_string();
                        }
                    }
                }
            }
            "proposal-review" => {
                if let Some(pid) = ev.payload.get("proposal").and_then(|v| v.as_str()) {
                    if let Some(rec) = map.get_mut(pid) {
                        rec.reviews += 1;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(map.into_values().collect())
}

pub fn propose_change(
    store: &Store,
    signer: &KeySigner,
    line: &str,
    reason: &str,
) -> Result<ProposalRecord> {
    if reason.trim().len() < 3 {
        return fail(ErrorCode::NeedsReason, "proposal reason must be at least 3 characters");
    }
    let head = store
        .records
        .get("refs", line)?
        .and_then(|(b, _)| decode_ref(&b).ok())
        .and_then(|r| r.target)
        .unwrap_or_default();
    let mut payload = BTreeMap::new();
    payload.insert("line".to_string(), Value::Text(line.to_string()));
    payload.insert("reason".to_string(), Value::Text(reason.to_string()));
    payload.insert("base".to_string(), Value::Text(head));
    let ev = append_ledger(store, PROPOSALS_LOG, "proposal-open", payload, &[signer], now_ms())?;
    Ok(ProposalRecord {
        id: ev.id,
        line: line.to_string(),
        reason: reason.to_string(),
        state: "open".to_string(),
        by: ev.who,
        at: ev.at,
        votes_yes: 0,
        votes_no: 0,
        reviews: 0,
    })
}

pub fn vote_proposal(
    store: &Store,
    signer: &KeySigner,
    proposal_id: &str,
    answer: &str,
    reason: Option<&str>,
) -> Result<ProposalRecord> {
    if answer != "yes" && answer != "no" {
        return fail(ErrorCode::Usage, "vote requires --yes or --no");
    }
    let all = load_proposals(store)?;
    if !all.iter().any(|p| p.id == proposal_id) {
        return fail(ErrorCode::Unknown, format!("unknown proposal \"{proposal_id}\""));
    }
    let mut payload = BTreeMap::new();
    payload.insert("proposal".to_string(), Value::Text(proposal_id.to_string()));
    payload.insert("answer".to_string(), Value::Text(answer.to_string()));
    payload.insert(
        "reason".to_string(),
        Value::Text(reason.unwrap_or("").to_string()),
    );
    append_ledger(store, PROPOSALS_LOG, "proposal-vote", payload, &[signer], now_ms())?;
    load_proposals(store)?
        .into_iter()
        .find(|p| p.id == proposal_id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "proposal missing after vote"))
}

pub fn review_proposal(
    store: &Store,
    signer: &KeySigner,
    proposal_id: &str,
    comment: &str,
) -> Result<ProposalRecord> {
    let all = load_proposals(store)?;
    if !all.iter().any(|p| p.id == proposal_id) {
        return fail(ErrorCode::Unknown, format!("unknown proposal \"{proposal_id}\""));
    }
    let mut payload = BTreeMap::new();
    payload.insert("proposal".to_string(), Value::Text(proposal_id.to_string()));
    payload.insert("comment".to_string(), Value::Text(comment.to_string()));
    append_ledger(store, PROPOSALS_LOG, "proposal-review", payload, &[signer], now_ms())?;
    load_proposals(store)?
        .into_iter()
        .find(|p| p.id == proposal_id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "proposal missing after review"))
}

pub fn repair_plan(store: &Store) -> Result<RepairPlan> {
    let ver = verify_store(store, true)?;
    let mut actions = Vec::new();
    if ver.ok {
        actions.push("Store verified clean; no repair actions required.".to_string());
    } else {
        for p in &ver.problems {
            if p.contains("tree") || p.contains("derived") {
                actions.push(format!("Rebuild derived index (`orchard graph rebuild`) for: {p}"));
            } else if p.contains("hash") || p.contains("missing") {
                actions.push(format!("Restore missing/damaged object from backup (`orchard restore`) or peer (`orchard sync`): {p}"));
            } else {
                actions.push(format!("Inspect and restore from verified backup: {p}"));
            }
        }
    }
    Ok(RepairPlan {
        ok: ver.ok,
        problems: ver.problems,
        actions,
    })
}
