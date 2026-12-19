use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, now_ms, read_all_rows, read_ledger, record_id_val, value_to_record_id,
};
use orchard_core::refs::encode_ref;
use crate::util::list_all_refs;
use orchard_core::store::{Store, StoreWriteLock};
use orchard_core::hash::{id_of, Domain};
use orchard_core::change::decode_change;
use orchard_vcs::backup::{backup_store, restore_store};
use serde::Serialize;

use crate::server::{http_get, load_remotes, remote_add};

pub const SYNC_LOG: &str = "sync";
pub const PARTS_LOG: &str = "parts";

#[derive(Debug, Clone, Serialize)]
pub struct CloneResult {
    pub from: String,
    pub into: String,
    pub store_id: String,
    pub changes: usize,
    pub objects: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncResult {
    pub remote: String,
    pub logs_pulled: usize,
    pub rows_pulled: usize,
    pub objects_pulled: usize,
    pub refs_updated: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartRecord {
    pub id: String,
    pub kind: String,
    pub machine: String,
    pub folder: Option<String>,
    pub active: bool,
    pub by: String,
    pub at: i64,
}

/// Clones a local store directory into `into`, preserving exact cryptographic history and registering `origin`.
pub fn clone_store(source: &str, into: &Path) -> Result<CloneResult> {
    if into.exists() && into.join("store.json").exists() {
        return fail(
            ErrorCode::Exists,
            format!("destination {} already contains a store", into.display()),
        );
    }
    let src_path = Path::new(source);
    if !src_path.exists() {
        return fail(
            ErrorCode::Unknown,
            format!("source store '{source}' does not exist locally"),
        );
    }
    let tmp_bundle = std::env::temp_dir().join(format!(
        "orchard_clone_{}_{}",
        std::process::id(),
        now_ms()
    ));
    let src_store = Store::open(src_path, true)?;
    let bk_res = backup_store(&src_store, &tmp_bundle);
    if let Err(e) = bk_res {
        let _ = std::fs::remove_dir_all(&tmp_bundle);
        return Err(e);
    }
    let restore_res = restore_store(&tmp_bundle, into);
    let _ = std::fs::remove_dir_all(&tmp_bundle);
    restore_res?;

    let cloned = Store::open(into, true)?;
    let changes = read_all_rows(&cloned, "changes")?.len();
    let objects = cloned.files.list()?.len();
    let _ = remote_add(into, "origin", source, None);

    Ok(CloneResult {
        from: source.to_string(),
        into: into.display().to_string(),
        store_id: cloned.id,
        changes,
        objects,
    })
}

/// Fetches new rows and content objects from a local or HTTP remote store into `store_dir`.
pub fn sync_from_remote(
    store_dir: &Path,
    remote_name: Option<&str>,
    signer: Option<&KeySigner>,
) -> Result<SyncResult> {
    let remotes = load_remotes(store_dir)?;
    let chosen = match remote_name {
        Some(n) => remotes
            .iter()
            .find(|r| r.name == n)
            .map(|r| (r.name.clone(), r.url.clone()))
            .unwrap_or_else(|| (n.to_string(), n.to_string())),
        None => remotes
            .first()
            .map(|r| (r.name.clone(), r.url.clone()))
            .ok_or_else(|| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::Unknown,
                    "no remote configured; run 'orchard remote add origin <url-or-path>'",
                )
            })?,
    };

    let _write_lock = StoreWriteLock::acquire(store_dir)?;
    let mut dst = Store::open(store_dir, false)?;
    let mut logs_pulled = 0usize;
    let mut rows_pulled = 0usize;
    let mut objects_pulled = 0usize;
    let mut refs_updated = 0usize;

    if chosen.1.starts_with("http://") {
        // HTTP sync: verify remote store identity via /status BEFORE mutating any local logs/refs
        let base = chosen.1.trim_end_matches('/');
        let status_bytes = http_get(&format!("{base}/status"))?;
        let status_json: serde_json::Value = serde_json::from_slice(&status_bytes)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Damaged, format!("invalid remote /status JSON: {e}")))?;
        let remote_id = status_json
            .get("store_id")
            .or_else(|| status_json.get("id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Damaged, "remote /status missing store_id"))?;
        if remote_id != dst.id {
            return fail(
                ErrorCode::Usage,
                format!("remote store {remote_id} does not match local store {}", dst.id),
            );
        }
        let logs_bytes = http_get(&format!("{base}/logs"))?;
        let logs_json: serde_json::Value = serde_json::from_slice(&logs_bytes).unwrap_or_default();
        let mut needed_objects: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if let Some(arr) = logs_json.get("logs").and_then(|v| v.as_array()) {
            for log_v in arr {
                let Some(log_name) = log_v.as_str() else { continue };
                if log_name == "genesis" {
                    continue;
                }
                let mut cursor = dst.records.head(log_name)?.seq;
                let mut pulled_this_log = 0usize;
                let mut pages = 0usize;
                loop {
                    pages += 1;
                    if pages > 10_000 {
                        return fail(ErrorCode::TooBig, format!("remote log {log_name} exceeded max pagination depth"));
                    }
                    let row_bytes = http_get(&format!("{base}/log/{log_name}?after={cursor}"))?;
                    let row_json: serde_json::Value =
                        serde_json::from_slice(&row_bytes).unwrap_or_default();
                    let rows = row_json
                        .get("rows")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    if rows.is_empty() {
                        break;
                    }
                    let prev_cursor = cursor;
                    for r in &rows {
                        let seq = r.get("seq").and_then(|v| v.as_i64()).unwrap_or(cursor + 1);
                        if seq <= cursor {
                            return fail(ErrorCode::Damaged, format!("non-monotonic seq {seq} <= {cursor} in remote log {log_name}"));
                        }
                        let key = r.get("key").and_then(|v| v.as_str()).unwrap_or("");
                        let body_hex = r.get("body_hex").and_then(|v| v.as_str()).unwrap_or("");
                        let body = hex::decode(body_hex).map_err(|_| {
                            orchard_core::errors::OrchardError::new(
                                ErrorCode::Damaged,
                                format!("corrupt hex body in remote log {log_name} seq {seq}"),
                            )
                        })?;
                        if log_name == "changes" {
                            if let Ok(ch) = decode_change(&body) {
                                for a in &ch.entries {
                                    if let Some(ref cid) = a.hash {
                                        needed_objects.insert(cid.clone());
                                    }
                                }
                            }
                        }
                        dst.records.append(log_name, key, &body)?;
                        rows_pulled += 1;
                        pulled_this_log += 1;
                        cursor = seq;
                    }
                    if cursor <= prev_cursor {
                        break;
                    }
                    let has_more = row_json
                        .get("has_more")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !has_more {
                        break;
                    }
                }
                if pulled_this_log > 0 {
                    logs_pulled += 1;
                }
            }
        }
        // Also fetch remote /objects inventory to guarantee complete object hydration
        if let Ok(objs_bytes) = http_get(&format!("{base}/objects")) {
            let objs_json: serde_json::Value = serde_json::from_slice(&objs_bytes).unwrap_or_default();
            if let Some(arr) = objs_json.get("objects").and_then(|v| v.as_array()) {
                for ov in arr {
                    if let Some(oid) = ov.as_str() {
                        needed_objects.insert(oid.to_string());
                    }
                }
            }
        }
        // Hydrate missing content objects with cryptographic hash verification
        for oid in needed_objects {
            if !dst.files.has(&oid)? {
                let bytes = http_get(&format!("{base}/content/{oid}"))?;
                if id_of(Domain::Content, &bytes) != oid {
                    return fail(
                        ErrorCode::Damaged,
                        format!("remote object {oid} failed hash verification"),
                    );
                }
                dst.files.put(&oid, &bytes)?;
                objects_pulled += 1;
            }
        }
        dst.files.flush()?;
        // Sync refs
        let refs_bytes = http_get(&format!("{base}/refs"))?;
        let refs_json: serde_json::Value = serde_json::from_slice(&refs_bytes).unwrap_or_default();
        if let Some(refs) = refs_json.get("refs").and_then(|v| v.as_array()) {
            for r in refs {
                if let Some(name) = r.get("name").and_then(|v| v.as_str()) {
                    let target = r.get("target").and_then(|v| v.as_str());
                    let moves = r.get("moves").and_then(|v| v.as_i64()).unwrap_or(0);
                    let enc = encode_ref(target, moves)?;
                    dst.records.set("refs", name, &enc, None)?;
                    refs_updated += 1;
                }
            }
        }
        dst.records.settle()?;
    } else {
        // Local store-to-store sync
        let src_path = Path::new(&chosen.1);
        let src = Store::open(src_path, true)?;
        if src.id != dst.id {
            return fail(
                ErrorCode::Usage,
                format!("remote store {} does not match local store {}", src.id, dst.id),
            );
        }
        for log_name in src.records.logs()? {
            if log_name == "genesis" {
                continue;
            }
            let local_head = dst.records.head(&log_name)?.seq;
            let remote_rows = read_all_rows(&src, &log_name)?;
            let mut added = 0usize;
            for row in remote_rows {
                if row.seq > local_head {
                    dst.records.append(&log_name, &row.key, &row.body)?;
                    rows_pulled += 1;
                    added += 1;
                }
            }
            if added > 0 {
                logs_pulled += 1;
            }
        }
        // Copy missing objects
        for (oid, _sz) in src.files.list()? {
            if !dst.files.has(&oid)? {
                if let Some(bytes) = content::get_bytes(&src.files, &oid)? {
                    dst.files.put(&oid, &bytes)?;
                    objects_pulled += 1;
                }
            }
        }
        dst.files.flush()?;
        // Sync refs
        for r in list_all_refs(&src.records)? {
            let enc = encode_ref(r.target.as_deref(), r.moves)?;
            dst.records.set("refs", &r.name, &enc, None)?;
            refs_updated += 1;
        }
        dst.records.settle()?;
    }

    if let Some(s) = signer {
        let mut payload = BTreeMap::new();
        payload.insert("remote".to_string(), Value::Text(chosen.0.clone()));
        payload.insert("rows".to_string(), Value::Int(rows_pulled as i64));
        payload.insert("objects".to_string(), Value::Int(objects_pulled as i64));
        let _ = append_ledger(&dst, SYNC_LOG, "sync-pull", payload, &[s], now_ms());
    }

    Ok(SyncResult {
        remote: chosen.0,
        logs_pulled,
        rows_pulled,
        objects_pulled,
        refs_updated,
    })
}

pub fn load_parts(store: &Store, kind_filter: Option<&str>) -> Result<Vec<PartRecord>> {
    let entries = read_ledger(store, PARTS_LOG)?;
    let mut map: BTreeMap<String, PartRecord> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "part-add" => {
                let kind = ev.payload.get("kind").and_then(|v| v.as_str()).unwrap_or("cache").to_string();
                let machine = ev.payload.get("machine").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let folder = ev.payload.get("folder").and_then(|v| v.as_str()).map(|s| s.to_string());
                map.insert(
                    ev.id.clone(),
                    PartRecord {
                        id: ev.id,
                        kind,
                        machine,
                        folder,
                        active: true,
                        by: ev.who,
                        at: ev.at,
                    },
                );
            }
            "part-remove" => {
                if let Some(pid) = ev.payload.get("part").and_then(value_to_record_id) {
                    if let Some(p) = map.get_mut(&pid) {
                        p.active = false;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(map
        .into_values()
        .filter(|p| p.active && (kind_filter.is_none() || Some(p.kind.as_str()) == kind_filter))
        .collect())
}

pub fn part_add(
    store: &Store,
    signer: &KeySigner,
    kind: &str,
    machine: &str,
    folder: Option<&str>,
) -> Result<PartRecord> {
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("machine".to_string(), Value::Text(machine.to_string()));
    if let Some(f) = folder {
        payload.insert("folder".to_string(), Value::Text(f.to_string()));
    }
    let ev = append_ledger(store, PARTS_LOG, "part-add", payload, &[signer], now_ms())?;
    Ok(PartRecord {
        id: ev.id,
        kind: kind.to_string(),
        machine: machine.to_string(),
        folder: folder.map(|s| s.to_string()),
        active: true,
        by: ev.who,
        at: ev.at,
    })
}

pub fn part_remove(store: &Store, signer: &KeySigner, part_id: &str) -> Result<PartRecord> {
    let existing = load_parts(store, None)?;
    let mut p = existing
        .into_iter()
        .find(|x| x.id == part_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown part {part_id}"))
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("part".to_string(), record_id_val(part_id)?);
    append_ledger(store, PARTS_LOG, "part-remove", payload, &[signer], now_ms())?;
    p.active = false;
    Ok(p)
}
