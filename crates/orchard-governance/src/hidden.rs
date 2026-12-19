use std::collections::BTreeMap;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, decode_event, encode_event, encode_request, get_text_content,
    now_ms, put_text_content, read_all_rows, read_ledger, record_id_val, value_to_content_id,
    value_to_record_id,
};
use orchard_core::packs::ObjectState;
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

pub const GRAY_LOG: &str = "gray";
pub const HOLDS_LOG: &str = "holds";

#[derive(Debug, Clone, Serialize)]
pub struct GrayEntry {
    pub content: String,
    pub state: String,
    pub hidden_by: String,
    pub hidden_at: i64,
    pub why: String,
    pub ask_seq: Option<i64>,
    pub asked_by: Option<String>,
    pub purged_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HoldRecord {
    pub id: String,
    pub on: String,
    pub name: String,
    pub by: String,
    pub at: i64,
    pub active: bool,
    pub why: Option<String>,
}

fn ensure_admin(register: &Register, signer: &KeySigner) -> Result<String> {
    let k = register.get(&signer.key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            "signing key is not registered",
        )
    })?;
    if k.revoked || k.kind != "person" || !k.roles.iter().any(|r| r == "admin" || r == "owner") {
        return fail(
            ErrorCode::NotAllowed,
            "this action requires an active admin key",
        );
    }
    Ok(k.person.clone())
}

pub fn load_gray(store: &Store) -> Result<BTreeMap<String, GrayEntry>> {
    let rows = read_all_rows(store, GRAY_LOG)?;
    let mut map: BTreeMap<String, GrayEntry> = BTreeMap::new();
    for row in rows {
        let ev = decode_event(&row.body)?;
        match ev.kind.as_str() {
            "hide" => {
                let why = ev
                    .data
                    .get("why")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                map.insert(
                    row.key.clone(),
                    GrayEntry {
                        content: row.key,
                        state: "hidden".to_string(),
                        hidden_by: ev.who.unwrap_or_default(),
                        hidden_at: ev.time,
                        why,
                        ask_seq: None,
                        asked_by: None,
                        purged_by: None,
                    },
                );
            }
            "ask" => {
                if let Some(g) = map.get_mut(&row.key) {
                    g.ask_seq = Some(row.seq);
                    g.asked_by = ev.who;
                }
            }
            "purge" => {
                if let Some(g) = map.get_mut(&row.key) {
                    g.state = "purged".to_string();
                    g.purged_by = ev.who;
                }
            }
            _ => {}
        }
    }
    Ok(map)
}

/// Hides a content ID: writes a signed `hide` event to the `gray` log (matching `verify.mjs` 7c)
/// and removes its plain bytes from `store.files`.
pub fn hide_content(
    store: &mut Store,
    register: &Register,
    admin: &KeySigner,
    content_id: &str,
    why: &str,
) -> Result<GrayEntry> {
    let _person = ensure_admin(register, admin)?;
    if why.trim().len() < 3 {
        return fail(ErrorCode::Usage, "a reason of at least 3 characters is required");
    }
    ensure_not_on_hold(store, content_id)?;
    let existing = load_gray(store)?;
    if existing.contains_key(content_id) {
        return fail(
            ErrorCode::Exists,
            format!("content {content_id} is already hidden"),
        );
    }
    if content::state_of(&store.files, content_id)? != ObjectState::Present {
        return fail(
            ErrorCode::NotLocal,
            format!("the content {content_id} is not in this store; there is nothing to hide"),
        );
    }

    let size = store.files.size_of(content_id)?.unwrap_or(0) as i64;
    let now = now_ms();
    let content_bytes = id_to_bytes(content_id, Some(Domain::Content))?;

    let mut req_payload = BTreeMap::new();
    req_payload.insert("content".to_string(), Value::Bytes(content_bytes));
    req_payload.insert("why".to_string(), Value::Text(why.to_string()));
    req_payload.insert("at".to_string(), Value::Int(now));
    let req_bytes = encode_request("hide", &store.id, req_payload)?;
    let sig = admin.sign(&req_bytes).to_vec();

    let mut data = BTreeMap::new();
    data.insert("why".to_string(), Value::Text(why.to_string()));
    data.insert("priority".to_string(), Value::Text("normal".to_string()));
    data.insert("size".to_string(), Value::Int(size));
    data.insert("marks".to_string(), Value::Int(0));
    data.insert("kept".to_string(), Value::List(Vec::new()));
    data.insert("request".to_string(), Value::Bytes(req_bytes));
    data.insert("sig".to_string(), Value::Bytes(sig));

    let ev_bytes = encode_event("hide", now, Some(&admin.key_id), data)?;
    store.records.append(GRAY_LOG, content_id, &ev_bytes)?;
    store.records.settle()?;

    store.files.remove(content_id)?;
    if let Ok(mid) = content::manifest_id(content_id) {
        let _ = store.files.remove(&mid);
    }

    Ok(GrayEntry {
        content: content_id.to_string(),
        state: "hidden".to_string(),
        hidden_by: admin.key_id.clone(),
        hidden_at: now,
        why: why.to_string(),
        ask_seq: None,
        asked_by: None,
        purged_by: None,
    })
}

fn ensure_not_on_hold(store: &Store, content_id: &str) -> Result<()> {
    let active_holds = hold_list(store, false)?;
    if let Some(h) = active_holds.into_iter().find(|h| {
        h.on == "store" || h.on.is_empty() || h.on == "*" || (h.on == "content" && h.name == content_id) || h.name == content_id
    }) {
        return fail(
            ErrorCode::OnHold,
            format!("content {} cannot be purged while legal hold {} is active ({})", content_id, h.id, h.name),
        );
    }
    Ok(())
}

/// First step of two-admin purge (`purge --ask`): records a signed `ask` event in `gray`.
pub fn purge_ask(
    store: &mut Store,
    register: &Register,
    admin: &KeySigner,
    content_id: &str,
    why: &str,
) -> Result<GrayEntry> {
    let _person = ensure_admin(register, admin)?;
    ensure_not_on_hold(store, content_id)?;
    let existing = load_gray(store)?;
    let g = existing.get(content_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("content {content_id} is not hidden"),
        )
    })?;
    if g.state != "hidden" {
        return fail(
            ErrorCode::Exists,
            format!("content {content_id} is already {}", g.state),
        );
    }
    let now = now_ms();
    let content_bytes = id_to_bytes(content_id, Some(Domain::Content))?;
    let mut req_payload = BTreeMap::new();
    req_payload.insert("content".to_string(), Value::Bytes(content_bytes));
    req_payload.insert("why".to_string(), Value::Text(why.to_string()));
    req_payload.insert("at".to_string(), Value::Int(now));
    let req_bytes = encode_request("purge-ask", &store.id, req_payload)?;
    let sig = admin.sign(&req_bytes).to_vec();

    let mut data = BTreeMap::new();
    data.insert("why".to_string(), Value::Text(why.to_string()));
    data.insert("request".to_string(), Value::Bytes(req_bytes));
    data.insert("sig".to_string(), Value::Bytes(sig));
    let ev_bytes = encode_event("ask", now, Some(&admin.key_id), data)?;
    let head = store.records.append(GRAY_LOG, content_id, &ev_bytes)?;
    store.records.settle()?;

    let mut out = g.clone();
    out.ask_seq = Some(head.seq);
    out.asked_by = Some(admin.key_id.clone());
    Ok(out)
}

/// Second step of two-admin purge (`purge`): agreed by a DIFFERENT admin person than the asker.
pub fn purge_agree(
    store: &mut Store,
    register: &Register,
    second_admin: &KeySigner,
    content_id: &str,
) -> Result<GrayEntry> {
    let second_person = ensure_admin(register, second_admin)?;
    ensure_not_on_hold(store, content_id)?;
    let existing = load_gray(store)?;
    let g = existing.get(content_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("content {content_id} is not hidden"),
        )
    })?;
    if g.state != "hidden" {
        return fail(
            ErrorCode::Exists,
            format!("content {content_id} is already {}", g.state),
        );
    }
    let ask_seq = g.ask_seq.ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::NotAllowed,
            format!("nobody asked to purge {content_id} yet"),
        )
    })?;
    if let Some(asker_key) = &g.asked_by {
        if let Some(k) = register.get(asker_key) {
            if k.person == second_person {
                return fail(
                    ErrorCode::NotAllowed,
                    "a purge must be agreed by a different admin person than the one who asked",
                );
            }
        }
    }

    let now = now_ms();
    let content_bytes = id_to_bytes(content_id, Some(Domain::Content))?;
    let mut req_payload = BTreeMap::new();
    req_payload.insert("content".to_string(), Value::Bytes(content_bytes));
    req_payload.insert("ask".to_string(), Value::Int(ask_seq));
    req_payload.insert("at".to_string(), Value::Int(now));
    let req_bytes = encode_request("purge", &store.id, req_payload)?;
    let sig = second_admin.sign(&req_bytes).to_vec();

    let mut data = BTreeMap::new();
    data.insert("ask".to_string(), Value::Int(ask_seq));
    data.insert("request".to_string(), Value::Bytes(req_bytes));
    data.insert("sig".to_string(), Value::Bytes(sig));
    let ev_bytes = encode_event("purge", now, Some(&second_admin.key_id), data)?;
    store.records.append(GRAY_LOG, content_id, &ev_bytes)?;
    store.records.settle()?;

    let mut out = g.clone();
    out.state = "purged".to_string();
    out.purged_by = Some(second_admin.key_id.clone());
    Ok(out)
}

pub fn hold_list(store: &Store, include_ended: bool) -> Result<Vec<HoldRecord>> {
    let entries = read_ledger(store, HOLDS_LOG)?;
    let mut map: BTreeMap<String, HoldRecord> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "hold-set" => {
                let on = ev
                    .payload
                    .get("on")
                    .and_then(|v| v.as_str())
                    .unwrap_or("store")
                    .to_string();
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                map.insert(
                    ev.id.clone(),
                    HoldRecord {
                        id: ev.id,
                        on,
                        name,
                        by: ev.who,
                        at: ev.at,
                        active: true,
                        why,
                    },
                );
            }
            "hold-narrow" => {
                if let Some(hid) = ev.payload.get("hold").and_then(value_to_record_id) {
                    if let Some(h) = map.get_mut(&hid) {
                        if let Some(on) = ev.payload.get("on").and_then(|v| v.as_str()) {
                            h.on = on.to_string();
                        }
                        if let Some(name) = ev.payload.get("name").and_then(|v| v.as_str()) {
                            h.name = name.to_string();
                        }
                    }
                }
            }
            "hold-end" => {
                if let Some(hid) = ev.payload.get("hold").and_then(value_to_record_id) {
                    if let Some(h) = map.get_mut(&hid) {
                        h.active = false;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(map
        .into_values()
        .filter(|h| include_ended || h.active)
        .collect())
}

pub fn hold_set(
    store: &mut Store,
    signer: &KeySigner,
    on: &str,
    name: &str,
    reason: Option<&str>,
) -> Result<HoldRecord> {
    let reg = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    ensure_admin(&reg, signer)?;
    if !matches!(on, "store" | "folder" | "file" | "line" | "content" | "person") {
        return fail(
            ErrorCode::Usage,
            "hold scope must be store, folder, file, line, content, or person",
        );
    }
    let mut payload = BTreeMap::new();
    payload.insert("on".to_string(), Value::Text(on.to_string()));
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, HOLDS_LOG, "hold-set", payload, &[signer], now_ms())?;
    Ok(HoldRecord {
        id: ev.id,
        on: on.to_string(),
        name: name.to_string(),
        by: ev.who,
        at: ev.at,
        active: true,
        why: reason.map(|s| s.to_string()),
    })
}

pub fn hold_narrow(
    store: &mut Store,
    signer: &KeySigner,
    hold_id: &str,
    on: &str,
    name: &str,
    reason: Option<&str>,
) -> Result<HoldRecord> {
    let reg = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    ensure_admin(&reg, signer)?;
    if !matches!(on, "store" | "folder" | "file" | "line" | "content" | "person") {
        return fail(
            ErrorCode::Usage,
            "hold scope must be store, folder, file, line, content, or person",
        );
    }
    let existing = hold_list(store, false)?;
    let mut h = existing
        .into_iter()
        .find(|x| x.id == hold_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("no active hold {hold_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("hold".to_string(), record_id_val(hold_id)?);
    payload.insert("on".to_string(), Value::Text(on.to_string()));
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, HOLDS_LOG, "hold-narrow", payload, &[signer], now_ms())?;
    h.on = on.to_string();
    h.name = name.to_string();
    Ok(h)
}

pub fn hold_end(
    store: &mut Store,
    signer: &KeySigner,
    hold_id: &str,
    reason: Option<&str>,
) -> Result<HoldRecord> {
    let reg = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    ensure_admin(&reg, signer)?;
    let existing = hold_list(store, false)?;
    let mut h = existing
        .into_iter()
        .find(|x| x.id == hold_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("no active hold {hold_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("hold".to_string(), record_id_val(hold_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, HOLDS_LOG, "hold-end", payload, &[signer], now_ms())?;
    h.active = false;
    Ok(h)
}
