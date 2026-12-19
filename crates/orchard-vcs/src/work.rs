use orchard_core::change::{encode_change, ChangeEntry, FileMode};
use orchard_core::content::{get_bytes, put_bytes};
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::paths::by_bytes;
use orchard_core::refs::{check_ref_name, decode_move, decode_ref, encode_move, encode_ref, MoveRecord};
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::secrets::scan_and_mask;
use orchard_core::store::{Store, StoreWriteLock};
use orchard_core::tree::{build_tree_from_flat, write_root, FlatFile};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

const FOLDER_STATE_LAYOUT: i64 = 7;

#[derive(Debug, Clone)]
pub struct FolderFileStamp {
    pub size: i64,
    pub mtime: String,
    pub ctime: String,
    pub ino: String,
    pub mode: i64,
    pub hash: String,
    pub seen: String,
    pub as_file: bool,
    pub landed: bool,
    pub masked: bool,
}

#[derive(Debug, Clone)]
pub struct FolderState {
    pub line: Option<String>,
    pub base: Option<String>,
    pub files: BTreeMap<String, FolderFileStamp>,
    pub read_only: bool,
}

impl FolderState {
    pub fn empty() -> Self {
        Self {
            line: None,
            base: None,
            files: BTreeMap::new(),
            read_only: false,
        }
    }
}

pub fn state_file_of(folder: &Path) -> PathBuf {
    folder.join(".orchard").join("folder-state")
}

pub fn load_folder_state(folder: &Path, store_id: &str) -> FolderState {
    let file = state_file_of(folder);
    let Ok(bytes) = std::fs::read(&file) else {
        return FolderState::empty();
    };
    let Ok(v) = decode(&bytes) else {
        return FolderState::empty();
    };
    let Some(parts) = v.as_list() else {
        return FolderState::empty();
    };
    if parts.len() < 10 {
        return FolderState::empty();
    }
    let layout = parts[0].as_i64().unwrap_or(0);
    if layout != FOLDER_STATE_LAYOUT && layout != 6 {
        return FolderState::empty();
    }
    if parts[1].as_str() != Some(store_id) {
        return FolderState::empty();
    }
    let line = parts[2].as_str().map(ToString::to_string);
    let base = parts[3]
        .as_bytes()
        .and_then(|b| id_from_bytes(b, Some(Domain::Change)).ok());
    let mut files = BTreeMap::new();
    if let Some(rows) = parts[8].as_list() {
        for r in rows {
            if let Some(c) = r.as_list() {
                if c.len() >= 9 {
                    if let (Some(rel), Some(size), Some(mtime), Some(ino), Some(mode), Some(hb), Some(seen), Some(flags), Some(ctime)) = (
                        c[0].as_str(),
                        c[1].as_i64(),
                        c[2].as_str(),
                        c[3].as_str(),
                        c[4].as_i64(),
                        c[5].as_bytes(),
                        c[6].as_str(),
                        c[7].as_i64(),
                        c[8].as_str(),
                    ) {
                        if let Ok(hash) = id_from_bytes(hb, Some(Domain::Content)) {
                            files.insert(
                                rel.to_string(),
                                FolderFileStamp {
                                    size,
                                    mtime: mtime.to_string(),
                                    ctime: ctime.to_string(),
                                    ino: ino.to_string(),
                                    mode,
                                    hash,
                                    seen: seen.to_string(),
                                    as_file: (flags & 1) != 0,
                                    landed: (flags & 2) != 0,
                                    masked: (flags & 4) != 0,
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    let read_only = parts
        .get(10)
        .and_then(Value::as_i64)
        .is_some_and(|f| (f & 1) != 0);
    FolderState {
        line,
        base,
        files,
        read_only,
    }
}

pub fn save_folder_state(folder: &Path, store_id: &str, state: &FolderState) -> Result<()> {
    let file = state_file_of(folder);
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot create .orchard dir: {e}"))
        })?;
    }
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();
    let mut rows = Vec::with_capacity(state.files.len());
    let mut items: Vec<(&String, &FolderFileStamp)> = state.files.iter().collect();
    items.sort_by(|a, b| by_bytes(a.0, b.0));
    for (rel, e) in items {
        let flags = i64::from(e.as_file) | (i64::from(e.landed) << 1) | (i64::from(e.masked) << 2);
        rows.push(Value::List(vec![
            Value::Text(rel.clone()),
            Value::Int(e.size),
            Value::Text(e.mtime.clone()),
            Value::Text(e.ino.clone()),
            Value::Int(e.mode),
            Value::Bytes(id_to_bytes(&e.hash, Some(Domain::Content))?),
            Value::Text(e.seen.clone()),
            Value::Int(flags),
            Value::Text(e.ctime.clone()),
        ]));
    }
    let base_val = match &state.base {
        Some(b) => Value::Bytes(id_to_bytes(b, Some(Domain::Change))?),
        None => Value::Null,
    };
    let line_val = match &state.line {
        Some(l) => Value::Text(l.clone()),
        None => Value::Null,
    };
    let encoded = encode(&Value::List(vec![
        Value::Int(FOLDER_STATE_LAYOUT),
        Value::Text(store_id.to_string()),
        line_val,
        base_val,
        Value::Text(String::new()),
        Value::Null,
        Value::Text(now_ns),
        Value::List(vec![]),
        Value::List(rows),
        Value::Null,
        Value::Int(i64::from(state.read_only)),
    ]))?;
    let tmp = file.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&tmp, encoded)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write folder-state: {e}")))?;
    std::fs::rename(&tmp, &file)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot rename folder-state: {e}")))?;
    Ok(())
}

type ScannedFiles = BTreeMap<String, (Vec<u8>, FileMode, FolderFileStamp)>;

fn scan_working_files(folder: &Path) -> Result<ScannedFiles> {
    let mut out = BTreeMap::new();
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();

    for entry in WalkDir::new(folder).follow_links(false) {
        let entry = entry.map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let path = entry.path();
        if path == folder {
            continue;
        }
        let rel_path = path
            .strip_prefix(folder)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let rel = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        if rel == ".orchard" || rel.starts_with(".orchard/") || rel == ".git" || rel.starts_with(".git/") {
            continue;
        }
        if entry.file_type().is_dir() || entry.file_type().is_symlink() {
            continue;
        }
        let bytes = std::fs::read(path).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot read {rel}: {e}"))
        })?;
        let meta = entry.metadata().map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        #[cfg(unix)]
        let (mode, ino, mtime_ns, ctime_ns) = {
            use std::os::unix::fs::MetadataExt;
            let exec = (meta.mode() & 0o111) != 0;
            let fm = if exec { FileMode::Exec } else { FileMode::File };
            let mt = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
            let ct = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
            (fm, meta.ino().to_string(), mt.to_string(), ct.to_string())
        };
        #[cfg(not(unix))]
        let (mode, ino, mtime_ns, ctime_ns) = {
            let mt = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0u128, |d| d.as_nanos());
            (FileMode::File, "0".to_string(), mt.to_string(), mt.to_string())
        };
        let stamp = FolderFileStamp {
            size: bytes.len() as i64,
            mtime: mtime_ns,
            ctime: ctime_ns,
            ino,
            mode: mode as i64,
            hash: String::new(),
            seen: now_ns.clone(),
            as_file: false,
            landed: true,
            masked: false,
        };
        out.insert(rel, (bytes, mode, stamp));
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    pub state: String,
    pub line: String,
    pub change: String,
    pub added: usize,
    pub changed: usize,
    pub deleted: usize,
    pub masked: Vec<String>,
}

pub fn read_folder(
    store: &mut Store,
    folder: &Path,
    line: &str,
    reason: &str,
    signer: &KeySigner,
    now_ms: i64,
) -> Result<ReadResult> {
    check_ref_name(line)?;
    let _write_lock = StoreWriteLock::acquire(&store.dir)?;
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let rules = load_checked_rules(&store.records, &store.id, &reg)?;
    let min_chars = rules
        .get("reason.min_chars")
        .and_then(Value::as_u64)
        .unwrap_or(8) as usize;
    let trimmed_reason = reason.trim();
    if trimmed_reason.is_empty() {
        return fail(ErrorCode::NoReason, "the change gives no reason");
    }
    if trimmed_reason.chars().count() < min_chars {
        return fail(
            ErrorCode::NeedsReason,
            format!("the reason must be at least {min_chars} characters"),
        );
    }
    if rules
        .get("code.require_review")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return fail(
            ErrorCode::Waits,
            "this store requires review before landing directly (use `orchard propose` and `orchard vote`)",
        );
    }
    let secrets_mode = rules
        .get("secrets.mode")
        .and_then(Value::as_str)
        .unwrap_or("mask");

    let cur_ref = store
        .records
        .get("refs", line)?
        .map(|(v, ver)| Ok((decode_ref(&v)?, ver)))
        .transpose()?;
    let (parent_id, old_moves, expect_ver) = match cur_ref {
        Some((rv, ver)) => (rv.target, rv.moves, Some(ver)),
        None => (None, 0, Some(0)),
    };
    let prev_files = store.files_at(parent_id.as_deref())?;
    let scanned = scan_working_files(folder)?;

    let mut entries = Vec::new();
    let mut new_flat = prev_files.clone();
    let mut new_stamps = BTreeMap::new();
    let mut added = 0usize;
    let mut changed = 0usize;
    let mut deleted = 0usize;
    let mut masked_paths = Vec::new();

    for (rel, (raw_bytes, mode, mut stamp)) in scanned {
        let scan = scan_and_mask(&raw_bytes);
        if !scan.findings.is_empty() {
            if secrets_mode == "hold" || secrets_mode == "block" {
                return fail(
                    ErrorCode::Secret,
                    format!(
                        "a secret was found in \"{rel}\" (line {}); nothing was stored",
                        scan.findings[0].line
                    ),
                );
            }
            stamp.masked = true;
            masked_paths.push(rel.clone());
        }
        let stored_bytes = scan.masked;
        let cid = put_bytes(&mut store.files, &stored_bytes)?;
        stamp.hash = cid.clone();
        new_stamps.insert(rel.clone(), stamp);

        match prev_files.get(&rel) {
            None => {
                added += 1;
                entries.push(ChangeEntry {
                    path: rel.clone(),
                    hash: Some(cid.clone()),
                    mode,
                });
                new_flat.insert(
                    rel.clone(),
                    FlatFile {
                        path: rel,
                        mode: mode as u64,
                        hash: cid,
                    },
                );
            }
            Some(old) => {
                if old.hash != cid || old.mode != mode as u64 {
                    changed += 1;
                    entries.push(ChangeEntry {
                        path: rel.clone(),
                        hash: Some(cid.clone()),
                        mode,
                    });
                    new_flat.insert(
                        rel.clone(),
                        FlatFile {
                            path: rel,
                            mode: mode as u64,
                            hash: cid,
                        },
                    );
                }
            }
        }
    }

    for old_path in prev_files.keys() {
        if !new_stamps.contains_key(old_path) {
            deleted += 1;
            entries.push(ChangeEntry {
                path: old_path.clone(),
                hash: None,
                mode: FileMode::File,
            });
            new_flat.remove(old_path);
        }
    }

    if entries.is_empty() {
        return fail(ErrorCode::NoChange, "the change touches no file");
    }

    let reason_id = put_bytes(&mut store.files, trimmed_reason.as_bytes())?;
    store.files.flush()?;

    let parents: Vec<String> = parent_id.into_iter().collect();
    let (change_id, change_bytes) = encode_change(
        &parents,
        &signer.key_id,
        now_ms,
        &reason_id,
        &entries,
        &BTreeMap::new(),
    )?;

    let move_bytes = encode_move(&MoveRecord {
        ref_name: line.to_string(),
        to: Some(change_id.clone()),
        kind: "land".to_string(),
        who: None,
        time: None,
    })?;
    let ref_bytes = encode_ref(Some(&change_id), old_moves + 1)?;

    store.records.transaction(|tx| {
        tx.append("changes", &change_id, &change_bytes)?;
        tx.append("moves", line, &move_bytes)?;
        tx.set("refs", line, &ref_bytes, expect_ver)?;
        Ok(())
    })?;

    let root_id = build_tree_from_flat(&store.derived, &new_flat)?;
    write_root(&store.derived, &change_id, root_id.as_deref())?;

    let fstate = FolderState {
        line: Some(line.to_string()),
        base: Some(change_id.clone()),
        files: new_stamps,
        read_only: false,
    };
    save_folder_state(folder, &store.id, &fstate)?;

    Ok(ReadResult {
        state: "landed".to_string(),
        line: line.to_string(),
        change: change_id,
        added,
        changed,
        deleted,
        masked: masked_paths,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckoutResult {
    pub line: String,
    pub change: String,
    pub written: usize,
    pub removed: usize,
}

pub fn checkout_folder(
    store: &Store,
    folder: &Path,
    line_or_change: &str,
    force: bool,
) -> Result<CheckoutResult> {
    let target_change = resolve_version(store, line_or_change)?;
    let target_files = store.files_at(Some(&target_change))?;
    let old_state = load_folder_state(folder, &store.id);

    if !force && folder.exists() {
        let current = scan_working_files(folder)?;
        for (rel, (bytes, _, _)) in &current {
            let disk_hash = id_of(Domain::Content, bytes);
            match old_state.files.get(rel) {
                Some(st) if st.hash == disk_hash => {}
                _ => {
                    if target_files.get(rel).map(|f| f.hash.as_str()) != Some(disk_hash.as_str()) {
                        return fail(
                            ErrorCode::Dirty,
                            format!("the folder holds uncommitted changes in \"{rel}\"; nothing was written"),
                        );
                    }
                }
            }
        }
    }

    std::fs::create_dir_all(folder).map_err(|e| {
        OrchardError::new(ErrorCode::Fault, format!("cannot create folder: {e}"))
    })?;

    let mut removed = 0usize;
    for old_rel in old_state.files.keys() {
        if !target_files.contains_key(old_rel) {
            let p = folder.join(old_rel);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
                removed += 1;
            }
        }
    }

    let mut written = 0usize;
    let mut new_stamps = BTreeMap::new();
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();

    for (rel, f) in &target_files {
        let bytes = get_bytes(&store.files, &f.hash)?.ok_or_else(|| {
            OrchardError::new(ErrorCode::NotLocal, format!("content {} is not local", f.hash))
        })?;
        let dest = folder.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot create parent dir: {e}"))
            })?;
        }
        std::fs::write(&dest, &bytes).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot write {rel}: {e}"))
        })?;
        #[cfg(unix)]
        if f.mode == FileMode::Exec as u64 {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
        }
        #[cfg(unix)]
        let (ino, mtime, ctime) = {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(&dest)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let mt = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
            let ct = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
            (meta.ino().to_string(), mt.to_string(), ct.to_string())
        };
        #[cfg(not(unix))]
        let (ino, mtime, ctime) = ("0".to_string(), now_ns.clone(), now_ns.clone());
        new_stamps.insert(
            rel.clone(),
            FolderFileStamp {
                size: bytes.len() as i64,
                mtime,
                ctime,
                ino,
                mode: f.mode as i64,
                hash: f.hash.clone(),
                seen: now_ns.clone(),
                as_file: false,
                landed: true,
                masked: false,
            },
        );
        written += 1;
    }

    let line_name = if line_or_change.starts_with("c_") && line_or_change.len() == 66 {
        None
    } else {
        Some(line_or_change.to_string())
    };
    let new_state = FolderState {
        line: line_name.clone(),
        base: Some(target_change.clone()),
        files: new_stamps,
        read_only: false,
    };
    save_folder_state(folder, &store.id, &new_state)?;

    Ok(CheckoutResult {
        line: line_name.unwrap_or_else(|| target_change.clone()),
        change: target_change,
        written,
        removed,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResult {
    pub line: Option<String>,
    pub base: Option<String>,
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
    pub clean: bool,
}

pub fn folder_status(store: &Store, folder: &Path, line_opt: Option<&str>) -> Result<StatusResult> {
    let fstate = load_folder_state(folder, &store.id);
    let line = line_opt
        .map(ToString::to_string)
        .or_else(|| fstate.line.clone())
        .or_else(|| Some("main".to_string()));
    let base = match &fstate.base {
        Some(b) => Some(b.clone()),
        None => {
            if let Some(ref l) = line {
                store
                    .records
                    .get("refs", l)?
                    .map(|(v, _)| decode_ref(&v).map(|r| r.target))
                    .transpose()?
                    .flatten()
            } else {
                None
            }
        }
    };
    let base_files = store.files_at(base.as_deref())?;
    let current = scan_working_files(folder)?;

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut deleted = Vec::new();

    for (rel, (bytes, mode, _)) in &current {
        let scan = scan_and_mask(bytes);
        let cid = id_of(Domain::Content, &scan.masked);
        match base_files.get(rel) {
            None => added.push(rel.clone()),
            Some(old) if old.hash != cid || old.mode != *mode as u64 => changed.push(rel.clone()),
            _ => {}
        }
    }
    for old_rel in base_files.keys() {
        if !current.contains_key(old_rel) {
            deleted.push(old_rel.clone());
        }
    }
    let clean = added.is_empty() && changed.is_empty() && deleted.is_empty();
    Ok(StatusResult {
        line,
        base,
        added,
        changed,
        deleted,
        clean,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub change: String,
    pub author: String,
    pub person: String,
    pub time: i64,
    pub reason: String,
    pub files: usize,
}

pub fn history_of(store: &Store, line_or_change: &str, limit: usize) -> Result<Vec<HistoryEntry>> {
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let start = resolve_version(store, line_or_change)?;
    let mut out = Vec::new();
    let mut cur = Some(start);
    while let Some(cid) = cur {
        if out.len() >= limit {
            break;
        }
        let Some(c) = store.change(&cid)? else {
            break;
        };
        let reason_text = get_bytes(&store.files, &c.reason)?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let person = reg
            .person_of(&c.author)
            .unwrap_or(&c.author)
            .to_string();
        cur = c.parents.first().cloned();
        out.push(HistoryEntry {
            change: c.id,
            author: c.author,
            person,
            time: c.time,
            reason: reason_text,
            files: c.entries.len(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffFile {
    pub path: String,
    pub kind: String,
    pub patch: String,
}

pub fn diff_versions(
    store: &Store,
    from_ref: Option<&str>,
    to_ref: &str,
) -> Result<Vec<DiffFile>> {
    let to_id = resolve_version(store, to_ref)?;
    let from_id = match from_ref {
        Some(f) => Some(resolve_version(store, f)?),
        None => store
            .change(&to_id)?
            .and_then(|c| c.parents.first().cloned()),
    };
    let old_files = store.files_at(from_id.as_deref())?;
    let new_files = store.files_at(Some(&to_id))?;

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for k in old_files.keys() {
        all_paths.insert(k.clone());
    }
    for k in new_files.keys() {
        all_paths.insert(k.clone());
    }

    let mut diffs = Vec::new();
    for path in all_paths {
        let old = old_files.get(&path);
        let new = new_files.get(&path);
        if old.map(|f| &f.hash) == new.map(|f| &f.hash) {
            continue;
        }
        let kind = match (old, new) {
            (None, Some(_)) => "added",
            (Some(_), None) => "deleted",
            _ => "changed",
        };
        let old_text = old
            .and_then(|f| get_bytes(&store.files, &f.hash).ok().flatten())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let new_text = new
            .and_then(|f| get_bytes(&store.files, &f.hash).ok().flatten())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let patch = simple_unified_diff(&path, &old_text, &new_text);
        diffs.push(DiffFile {
            path,
            kind: kind.to_string(),
            patch,
        });
    }
    Ok(diffs)
}

fn simple_unified_diff(path: &str, old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    let max = old_lines.len().max(new_lines.len());
    for i in 0..max {
        let o = old_lines.get(i).copied();
        let n = new_lines.get(i).copied();
        if o == n {
            if let Some(l) = o {
                out.push_str(&format!(" {l}\n"));
            }
        } else {
            if let Some(l) = o {
                out.push_str(&format!("-{l}\n"));
            }
            if let Some(l) = n {
                out.push_str(&format!("+{l}\n"));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct UndoRedoResult {
    pub line: String,
    pub from: String,
    pub to: String,
    pub kind: String,
}

pub fn undo_line(store: &Store, line: &str, signer: &KeySigner, now_ms: i64) -> Result<UndoRedoResult> {
    check_ref_name(line)?;
    let _write_lock = StoreWriteLock::acquire(&store.dir)?;
    let (rv, ver) = store
        .records
        .get("refs", line)?
        .map(|(v, ver)| Ok((decode_ref(&v)?, ver)))
        .transpose()?
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no line named \"{line}\"")))?;
    let from = rv
        .target
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("the line \"{line}\" has no changes")))?;
    let c = store
        .change(&from)?
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no change {from}")))?;
    let to = c
        .parents
        .first()
        .cloned()
        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "cannot undo past the first change"))?;
    let move_bytes = encode_move(&MoveRecord {
        ref_name: line.to_string(),
        to: Some(to.clone()),
        kind: "undo".to_string(),
        who: Some(signer.key_id.clone()),
        time: Some(now_ms),
    })?;
    let ref_bytes = encode_ref(Some(&to), rv.moves + 1)?;
    store.records.transaction(|tx| {
        tx.append("moves", line, &move_bytes)?;
        tx.set("refs", line, &ref_bytes, Some(ver))?;
        Ok(())
    })?;
    Ok(UndoRedoResult {
        line: line.to_string(),
        from,
        to,
        kind: "undo".to_string(),
    })
}

pub fn redo_line(store: &Store, line: &str, signer: &KeySigner, now_ms: i64) -> Result<UndoRedoResult> {
    check_ref_name(line)?;
    let _write_lock = StoreWriteLock::acquire(&store.dir)?;
    let (rv, ver) = store
        .records
        .get("refs", line)?
        .map(|(v, ver)| Ok((decode_ref(&v)?, ver)))
        .transpose()?
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no line named \"{line}\"")))?;
    let from = rv
        .target
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("the line \"{line}\" has no changes")))?;
    // Find the last move on this line that undid away from a descendant of `from`
    let moves = store.records.find("moves", line)?;
    let mut prev_target: Option<String> = None;
    let mut redo_target: Option<String> = None;
    for row in moves {
        let m = decode_move(&row.body)?;
        if m.kind == "undo" && m.to.as_deref() == Some(from.as_str()) {
            redo_target = prev_target.clone();
        }
        prev_target = m.to;
    }
    let to = redo_target.ok_or_else(|| {
        OrchardError::new(ErrorCode::Usage, format!("nothing to redo on line \"{line}\""))
    })?;
    let move_bytes = encode_move(&MoveRecord {
        ref_name: line.to_string(),
        to: Some(to.clone()),
        kind: "redo".to_string(),
        who: Some(signer.key_id.clone()),
        time: Some(now_ms),
    })?;
    let ref_bytes = encode_ref(Some(&to), rv.moves + 1)?;
    store.records.transaction(|tx| {
        tx.append("moves", line, &move_bytes)?;
        tx.set("refs", line, &ref_bytes, Some(ver))?;
        Ok(())
    })?;
    Ok(UndoRedoResult {
        line: line.to_string(),
        from,
        to,
        kind: "redo".to_string(),
    })
}

pub fn resolve_version(store: &Store, name_or_id: &str) -> Result<String> {
    if name_or_id.len() == 66 && name_or_id.starts_with("c_") {
        if store.change(name_or_id)?.is_none() {
            return fail(ErrorCode::Unknown, format!("there is no change {name_or_id}"));
        }
        return Ok(name_or_id.to_string());
    }
    check_ref_name(name_or_id)?;
    let Some((val, _)) = store.records.get("refs", name_or_id)? else {
        return fail(
            ErrorCode::Unknown,
            format!("there is no line named \"{name_or_id}\""),
        );
    };
    let rv = decode_ref(&val)?;
    rv.target.ok_or_else(|| {
        OrchardError::new(
            ErrorCode::Unknown,
            format!("there is no line named \"{name_or_id}\""),
        )
    })
}
