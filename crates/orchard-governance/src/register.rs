use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, now_ms, put_text_content, read_all_rows,
    read_ledger, record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::store::Store;
use serde::Serialize;

pub const REGISTER_LOG: &str = "register";
pub const DENY_LOG: &str = "deny";
pub const TOOL_LOG: &str = "tools";
const TOOL_ROW_FORMAT: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct RegisterEntry {
    pub id: String,
    pub name: String,
    pub entry_type: String,
    pub version: String,
    pub content_hash: String,
    pub state: String,
    pub by: String,
    pub at: i64,
    pub reviewed_by: Option<String>,
    pub denied: bool,
    pub removed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DenyBlock {
    pub id: String,
    pub name: String,
    pub hash: Option<String>,
    pub active: bool,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PickRecord {
    pub entry: String,
    pub person: String,
    pub allowed: bool,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolLogRow {
    pub seq: i64,
    pub time: i64,
    pub who: String,
    pub tool: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct RegisterState {
    pub entries: BTreeMap<String, RegisterEntry>,
    pub reviewers: BTreeSet<String>,
    pub blocks: BTreeMap<String, DenyBlock>,
    pub picks: BTreeMap<(String, String), PickRecord>,
}

pub fn load_register_state(store: &Store) -> Result<RegisterState> {
    let mut state = RegisterState::default();

    for ev in read_ledger(store, REGISTER_LOG)? {
        match ev.kind.as_str() {
            "register-propose" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let entry_type = ev
                    .payload
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("skill")
                    .to_string();
                let version = ev
                    .payload
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("1.0.0")
                    .to_string();
                let content_hash = ev
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                state.entries.insert(
                    ev.id.clone(),
                    RegisterEntry {
                        id: ev.id,
                        name,
                        entry_type,
                        version,
                        content_hash,
                        state: "waiting".to_string(),
                        by: ev.who,
                        at: ev.at,
                        reviewed_by: None,
                        denied: false,
                        removed: false,
                    },
                );
            }
            "approval-decide" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    let answer = ev
                        .payload
                        .get("answer")
                        .and_then(|v| v.as_str())
                        .unwrap_or("yes");
                    if let Some(e) = state.entries.get_mut(&eid) {
                        e.reviewed_by = Some(ev.who);
                        e.state = if answer == "yes" {
                            "approved".to_string()
                        } else {
                            "refused".to_string()
                        };
                    }
                }
            }
            "register-remove" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = state.entries.get_mut(&eid) {
                        e.removed = true;
                        e.state = "removed".to_string();
                    }
                }
            }
            "register-pick" => {
                let entry = ev
                    .payload
                    .get("entry")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let allowed = ev
                    .payload
                    .get("allow")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if !entry.is_empty() && !person.is_empty() {
                    state.picks.insert(
                        (person.clone(), entry.clone()),
                        PickRecord {
                            entry,
                            person,
                            allowed,
                            at: ev.at,
                        },
                    );
                }
            }
            "reviewer-give" => {
                if let Some(p) = ev.payload.get("person").and_then(|v| v.as_str()) {
                    state.reviewers.insert(p.to_string());
                }
            }
            "reviewer-take" => {
                if let Some(p) = ev.payload.get("person").and_then(|v| v.as_str()) {
                    state.reviewers.remove(p);
                }
            }
            _ => {}
        }
    }

    for ev in read_ledger(store, DENY_LOG)? {
        match ev.kind.as_str() {
            "deny-block" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let hash = ev
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                state.blocks.insert(
                    ev.id.clone(),
                    DenyBlock {
                        id: ev.id,
                        name,
                        hash,
                        active: true,
                        by: ev.who,
                        at: ev.at,
                        why,
                    },
                );
            }
            "deny-lift" => {
                if let Some(bid) = ev.payload.get("block").and_then(value_to_record_id) {
                    if let Some(b) = state.blocks.get_mut(&bid) {
                        b.active = false;
                    }
                }
            }
            _ => {}
        }
    }

    // Mark denied entries
    for e in state.entries.values_mut() {
        let is_denied = state.blocks.values().any(|b| {
            b.active
                && (b.name == e.name
                    || b.hash
                        .as_deref()
                        .map(|h| h == e.content_hash)
                        .unwrap_or(false))
        });
        if is_denied {
            e.denied = true;
        }
    }

    Ok(state)
}

pub fn register_add_folder(
    store: &mut Store,
    signer: &KeySigner,
    folder: &Path,
    entry_type: &str,
    version: &str,
) -> Result<RegisterEntry> {
    if !folder.exists() {
        return fail(
            ErrorCode::Unknown,
            format!("folder {} does not exist", folder.display()),
        );
    }
    let name = folder
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("entry")
        .to_string();
    // Compute deterministic hash over sorted files in folder
    let mut acc = Vec::new();
    if folder.is_file() {
        let bytes = std::fs::read(folder)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        acc.extend_from_slice(&bytes);
    } else {
        let mut entries: Vec<_> = std::fs::read_dir(folder)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            if p.is_file() {
                acc.extend_from_slice(ent.file_name().to_string_lossy().as_bytes());
                acc.push(0);
                if let Ok(b) = std::fs::read(&p) {
                    acc.extend_from_slice(&b);
                }
            }
        }
    }
    let content_hash = id_of(Domain::Content, &acc);
    let _ = put_text_content(store, &format!("{name}@{version}:{content_hash}"))?;

    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.clone()));
    payload.insert("type".to_string(), Value::Text(entry_type.to_string()));
    payload.insert("version".to_string(), Value::Text(version.to_string()));
    payload.insert("hash".to_string(), Value::Text(content_hash.clone()));

    let ev = append_ledger(
        store,
        REGISTER_LOG,
        "register-propose",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(RegisterEntry {
        id: ev.id,
        name,
        entry_type: entry_type.to_string(),
        version: version.to_string(),
        content_hash,
        state: "waiting".to_string(),
        by: ev.who,
        at: ev.at,
        reviewed_by: None,
        denied: false,
        removed: false,
    })
}

pub fn register_review(
    store: &mut Store,
    signer: &KeySigner,
    entry_id: &str,
    approve: bool,
    reason: Option<&str>,
) -> Result<RegisterEntry> {
    let st = load_register_state(store)?;
    let mut e = st.entries.get(entry_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown register entry {entry_id}"),
        )
    })?;
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    payload.insert(
        "answer".to_string(),
        Value::Text(if approve { "yes" } else { "no" }.to_string()),
    );
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        REGISTER_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    e.state = if approve { "approved" } else { "refused" }.to_string();
    e.reviewed_by = Some(signer.key_id.clone());
    Ok(e)
}

pub fn register_deny(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    hash: Option<&str>,
    reason: Option<&str>,
) -> Result<DenyBlock> {
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(h) = hash {
        payload.insert("hash".to_string(), Value::Text(h.to_string()));
    }
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, DENY_LOG, "deny-block", payload, &[signer], now_ms())?;
    Ok(DenyBlock {
        id: ev.id,
        name: name.to_string(),
        hash: hash.map(|s| s.to_string()),
        active: true,
        by: ev.who,
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}

pub fn register_undeny(
    store: &mut Store,
    signer: &KeySigner,
    block_id: &str,
    reason: Option<&str>,
) -> Result<DenyBlock> {
    let st = load_register_state(store)?;
    let mut b = st.blocks.get(block_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown deny block {block_id}"),
        )
    })?;
    let mut payload = BTreeMap::new();
    payload.insert("block".to_string(), record_id_val(block_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, DENY_LOG, "deny-lift", payload, &[signer], now_ms())?;
    b.active = false;
    Ok(b)
}

pub fn register_pick(
    store: &Store,
    signer: &KeySigner,
    entry_id: &str,
    person: &str,
    allow: bool,
) -> Result<PickRecord> {
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    payload.insert("allow".to_string(), Value::Bool(allow));
    let ev = append_ledger(
        store,
        REGISTER_LOG,
        "register-pick",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(PickRecord {
        entry: entry_id.to_string(),
        person: person.to_string(),
        allowed: allow,
        at: ev.at,
    })
}

pub fn register_remove(store: &Store, signer: &KeySigner, entry_id: &str) -> Result<RegisterEntry> {
    let st = load_register_state(store)?;
    let mut e = st.entries.get(entry_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown register entry {entry_id}"),
        )
    })?;
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    append_ledger(
        store,
        REGISTER_LOG,
        "register-remove",
        payload,
        &[signer],
        now_ms(),
    )?;
    e.removed = true;
    e.state = "removed".to_string();
    Ok(e)
}

pub fn register_reviewer_set(
    store: &Store,
    signer: &KeySigner,
    person: &str,
    give: bool,
) -> Result<Vec<String>> {
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    let kind = if give {
        "reviewer-give"
    } else {
        "reviewer-take"
    };
    append_ledger(store, REGISTER_LOG, kind, payload, &[signer], now_ms())?;
    let st = load_register_state(store)?;
    Ok(st.reviewers.into_iter().collect())
}

pub fn append_tool_log(
    store: &Store,
    who_key_id: &str,
    tool: &str,
    ok: bool,
    detail: &str,
) -> Result<i64> {
    let now = now_ms();
    let kb = id_to_bytes(who_key_id, Some(Domain::Key))?;
    let body = encode(&Value::List(vec![
        Value::Int(TOOL_ROW_FORMAT),
        Value::Int(now),
        Value::Bytes(kb),
        Value::Text(tool.to_string()),
        Value::Bool(ok),
        Value::Text(detail.to_string()),
    ]))?;
    let head = store.records.append(TOOL_LOG, who_key_id, &body)?;
    store.records.settle()?;
    Ok(head.seq)
}

pub fn read_tool_log(store: &Store, after: i64, limit: usize) -> Result<Vec<ToolLogRow>> {
    let rows = read_all_rows(store, TOOL_LOG)?;
    let mut out = Vec::new();
    for row in rows {
        if row.seq <= after {
            continue;
        }
        if let Ok(Value::List(l)) = decode(&row.body) {
            if l.len() >= 6 {
                let time = l[1].as_i64().unwrap_or(0);
                let who = l[2]
                    .as_bytes()
                    .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
                    .unwrap_or_else(|| row.key.clone());
                let tool = l[3].as_str().unwrap_or("").to_string();
                let ok = l[4].as_bool().unwrap_or(true);
                let detail = l[5].as_str().unwrap_or("").to_string();
                out.push(ToolLogRow {
                    seq: row.seq,
                    time,
                    who,
                    tool,
                    ok,
                    detail,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}
