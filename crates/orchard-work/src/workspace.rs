use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, now_ms, put_text_content, read_ledger,
    record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::store::Store;
use serde::Serialize;

pub const WORKSPACE_LOG: &str = "workspace";

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceEntry {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub content_id: String,
    pub text: Option<String>,
    pub owner: String,
    pub pinned: bool,
    pub deleted: bool,
    pub expired: bool,
    pub uses: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

pub fn load_workspace_entries(
    store: &Store,
    include_text: bool,
) -> Result<Vec<WorkspaceEntry>> {
    let entries = read_ledger(store, WORKSPACE_LOG)?;
    let mut map: BTreeMap<String, WorkspaceEntry> = BTreeMap::new();

    for ev in entries {
        match ev.kind.as_str() {
            "workspace-save" => {
                let kind = ev
                    .payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("draft")
                    .to_string();
                let title = ev
                    .payload
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let content_id = ev
                    .payload
                    .get("content")
                    .and_then(value_to_content_id)
                    .unwrap_or_default();
                let text = if include_text && !content_id.is_empty() {
                    get_text_content(store, &content_id)
                } else {
                    None
                };
                map.insert(
                    ev.id.clone(),
                    WorkspaceEntry {
                        id: ev.id,
                        kind,
                        title,
                        content_id,
                        text,
                        owner: ev.who,
                        pinned: false,
                        deleted: false,
                        expired: false,
                        uses: 0,
                        created_at: ev.at,
                        updated_at: ev.at,
                    },
                );
            }
            "workspace-edit" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    let content_id = ev.payload.get("content").and_then(value_to_content_id);
                    let title = ev
                        .payload
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(e) = map.get_mut(&eid) {
                        if let Some(cid) = content_id {
                            if include_text {
                                e.text = get_text_content(store, &cid);
                            }
                            e.content_id = cid;
                        }
                        if let Some(t) = title {
                            e.title = t;
                        }
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-delete" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.deleted = true;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-restore" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.deleted = false;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-pin" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    let off = ev
                        .payload
                        .get("off")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Some(e) = map.get_mut(&eid) {
                        e.pinned = !off;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-use" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.uses += 1;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-expire" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.expired = true;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-handover" => {
                let from = ev.payload.get("from").and_then(|v| v.as_str()).unwrap_or("");
                let to = ev.payload.get("to").and_then(|v| v.as_str()).unwrap_or("");
                if !from.is_empty() && !to.is_empty() {
                    for e in map.values_mut() {
                        if e.owner == from {
                            e.owner = to.to_string();
                            e.updated_at = ev.at;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(map.into_values().collect())
}

pub fn workspace_save(
    store: &mut Store,
    signer: &KeySigner,
    kind: &str,
    title: &str,
    text: &str,
) -> Result<WorkspaceEntry> {
    if text.is_empty() {
        return fail(ErrorCode::Usage, "text content is required");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("title".to_string(), Value::Text(title.to_string()));
    payload.insert("content".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-save",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(WorkspaceEntry {
        id: ev.id,
        kind: kind.to_string(),
        title: title.to_string(),
        content_id: cid,
        text: Some(text.to_string()),
        owner: ev.who,
        pinned: false,
        deleted: false,
        expired: false,
        uses: 0,
        created_at: ev.at,
        updated_at: ev.at,
    })
}

pub fn workspace_edit(
    store: &mut Store,
    signer: &KeySigner,
    entry_id: &str,
    title: Option<&str>,
    text: &str,
) -> Result<WorkspaceEntry> {
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    payload.insert("content".to_string(), content_id_val(&cid)?);
    if let Some(t) = title {
        payload.insert("title".to_string(), Value::Text(t.to_string()));
    }
    append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-edit",
        payload,
        &[signer],
        now_ms(),
    )?;
    let list = load_workspace_entries(store, true)?;
    list.into_iter().find(|e| e.id == entry_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown workspace entry {entry_id}"),
        )
    })
}

pub fn workspace_flag(
    store: &Store,
    signer: &KeySigner,
    entry_id: &str,
    kind: &str,
    off: bool,
) -> Result<WorkspaceEntry> {
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    if kind == "workspace-pin" {
        payload.insert("off".to_string(), Value::Bool(off));
    }
    append_ledger(store, WORKSPACE_LOG, kind, payload, &[signer], now_ms())?;
    let list = load_workspace_entries(store, false)?;
    list.into_iter().find(|e| e.id == entry_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown workspace entry {entry_id}"),
        )
    })
}

pub fn workspace_handover(
    store: &Store,
    signer: &KeySigner,
    from: &str,
    to: &str,
) -> Result<usize> {
    let mut payload = BTreeMap::new();
    payload.insert("from".to_string(), Value::Text(from.to_string()));
    payload.insert("to".to_string(), Value::Text(to.to_string()));
    append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-handover",
        payload,
        &[signer],
        now_ms(),
    )?;
    let list = load_workspace_entries(store, false)?;
    Ok(list.iter().filter(|e| e.owner == to).count())
}
