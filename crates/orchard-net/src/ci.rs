use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{append_ledger, now_ms, read_ledger};
use orchard_core::store::Store;
use orchard_vcs::work::history_of;
use serde::Serialize;

use crate::util::head_files;

pub const CI_LOG: &str = "runs";

#[derive(Debug, Clone, Serialize)]
pub struct CiChangeItem {
    pub id: String,
    pub line: String,
    pub by: String,
    pub reason: String,
    pub time: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CiResultRecord {
    pub id: String,
    pub change: String,
    pub name: String,
    pub state: String,
    pub summary: String,
    pub artifact: Option<String>,
    pub by: String,
    pub at: i64,
}

/// Lists changes on a line, optionally stopping at (excluding) `since_change`.
pub fn ci_changes(store: &Store, line: &str, since: Option<&str>) -> Result<Vec<CiChangeItem>> {
    let hist = history_of(store, line, 1000)?;
    let mut out = Vec::new();
    for h in hist {
        if let Some(s) = since {
            if h.change == s {
                break;
            }
        }
        out.push(CiChangeItem {
            id: h.change,
            line: line.to_string(),
            by: h.author,
            reason: h.reason,
            time: h.time,
        });
    }
    Ok(out)
}

/// Exports a JSON manifest of changes (and current head files) for CI pipelines.
pub fn ci_export(
    store: &Store,
    line: &str,
    out_file: &Path,
    since: Option<&str>,
) -> Result<(String, usize, usize)> {
    let changes = ci_changes(store, line, since)?;
    let (head_id, files) = head_files(store, line)?;
    let file_list: Vec<serde_json::Value> = files
        .iter()
        .map(|(p, e)| serde_json::json!({ "path": p, "id": e.hash, "mode": e.mode }))
        .collect();
    let manifest = serde_json::json!({
        "store": store.id,
        "line": line,
        "head": head_id,
        "changes": changes,
        "files": file_list,
    });
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
    }
    let body = serde_json::to_string_pretty(&manifest)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("json: {e}")))?;
    fs::write(out_file, body)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
    Ok((
        out_file.to_string_lossy().to_string(),
        changes.len(),
        files.len(),
    ))
}

/// Fetches a content object by its `f_` ID into a local file for CI steps.
pub fn ci_fetch(store: &Store, out_file: &Path, content_id: &str) -> Result<usize> {
    let bytes = orchard_core::content::get_bytes(&store.files, content_id)?
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("unknown content {content_id}")))?;
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
    }
    fs::write(out_file, &bytes)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
    Ok(bytes.len())
}

/// Records a signed CI check result (`pass`, `fail`, `running`, `skip`) for a change in the `runs` ledger log.
pub fn ci_record(
    store: &Store,
    signer: &KeySigner,
    change: &str,
    name: &str,
    state: &str,
    summary: Option<&str>,
    artifact: Option<&str>,
) -> Result<CiResultRecord> {
    match state {
        "pass" | "fail" | "running" | "skip" | "error" => {}
        other => {
            return fail(
                ErrorCode::Usage,
                format!("unknown ci state \"{other}\" (use pass, fail, running, skip, error)"),
            )
        }
    }
    let mut payload = BTreeMap::new();
    payload.insert("change".to_string(), Value::Text(change.to_string()));
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    payload.insert("state".to_string(), Value::Text(state.to_string()));
    payload.insert(
        "summary".to_string(),
        Value::Text(summary.unwrap_or("").to_string()),
    );
    if let Some(art) = artifact {
        payload.insert("artifact".to_string(), Value::Text(art.to_string()));
    }
    let ev = append_ledger(store, CI_LOG, "ci-result", payload, &[signer], now_ms())?;
    Ok(CiResultRecord {
        id: ev.id,
        change: change.to_string(),
        name: name.to_string(),
        state: state.to_string(),
        summary: summary.unwrap_or("").to_string(),
        artifact: artifact.map(|s| s.to_string()),
        by: ev.who,
        at: ev.at,
    })
}

/// Queries CI check results recorded for a change. If `latest_only` is true, keeps only the latest result per check name.
pub fn ci_results(store: &Store, change: &str, latest_only: bool) -> Result<Vec<CiResultRecord>> {
    let entries = read_ledger(store, CI_LOG)?;
    let mut all = Vec::new();
    for ev in entries {
        if ev.kind != "ci-result" {
            continue;
        }
        let ch = ev.payload.get("change").and_then(|v| v.as_str()).unwrap_or("");
        if ch != change {
            continue;
        }
        all.push(CiResultRecord {
            id: ev.id,
            change: ch.to_string(),
            name: ev.payload.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            state: ev.payload.get("state").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            summary: ev.payload.get("summary").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            artifact: ev
                .payload
                .get("artifact")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            by: ev.who,
            at: ev.at,
        });
    }
    if latest_only {
        let mut latest: BTreeMap<String, CiResultRecord> = BTreeMap::new();
        for r in all {
            latest.insert(r.name.clone(), r);
        }
        return Ok(latest.into_values().collect());
    }
    Ok(all)
}
