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

pub const SHARES_LOG: &str = "shares";

#[derive(Debug, Clone, Serialize)]
pub struct ShareRecord {
    pub id: String,
    pub from: String,
    pub to: String,
    pub point: String,
    pub parent: Option<String>,
    pub state: String,
    pub at: i64,
    pub until: Option<i64>,
    pub why: Option<String>,
    pub confirmed_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareAsk {
    pub id: String,
    pub by: String,
    pub point: String,
    pub at: i64,
    pub why: Option<String>,
}

pub fn load_shares(store: &Store) -> Result<(Vec<ShareRecord>, Vec<ShareAsk>)> {
    let entries = read_ledger(store, SHARES_LOG)?;
    let mut shares: BTreeMap<String, ShareRecord> = BTreeMap::new();
    let mut asks: Vec<ShareAsk> = Vec::new();

    for ev in entries {
        match ev.kind.as_str() {
            "share-give" | "share-pass" => {
                let to = ev
                    .payload
                    .get("to")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let point = ev
                    .payload
                    .get("point")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let parent = ev.payload.get("share").and_then(value_to_record_id);
                let until = ev.payload.get("until").and_then(|v| v.as_i64());
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                shares.insert(
                    ev.id.clone(),
                    ShareRecord {
                        id: ev.id,
                        from: ev.who,
                        to,
                        point,
                        parent,
                        state: "live".to_string(),
                        at: ev.at,
                        until,
                        why,
                        confirmed_by: None,
                    },
                );
            }
            "share-end" => {
                if let Some(sid) = ev.payload.get("share").and_then(value_to_record_id) {
                    if let Some(s) = shares.get_mut(&sid) {
                        s.state = "ended".to_string();
                    }
                }
            }
            "approval-decide" | "share-confirm" => {
                if let Some(sid) = ev.payload.get("share").and_then(value_to_record_id) {
                    let answer = ev
                        .payload
                        .get("answer")
                        .and_then(|v| v.as_str())
                        .unwrap_or("yes");
                    if let Some(s) = shares.get_mut(&sid) {
                        s.confirmed_by = Some(ev.who);
                        if answer == "no" || answer == "refuse" {
                            s.state = "ended".to_string();
                        } else {
                            s.state = "confirmed".to_string();
                        }
                    }
                }
            }
            "share-ask" => {
                let point = ev
                    .payload
                    .get("point")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                asks.push(ShareAsk {
                    id: ev.id,
                    by: ev.who,
                    point,
                    at: ev.at,
                    why,
                });
            }
            _ => {}
        }
    }

    Ok((shares.into_values().collect(), asks))
}

pub fn share_give(
    store: &mut Store,
    signer: &KeySigner,
    to: &str,
    point: &str,
    until: Option<i64>,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    if to.is_empty() || point.is_empty() {
        return fail(ErrorCode::Usage, "recipient and point are required");
    }
    let mut payload = BTreeMap::new();
    payload.insert("to".to_string(), Value::Text(to.to_string()));
    payload.insert("point".to_string(), Value::Text(point.to_string()));
    if let Some(u) = until {
        payload.insert("until".to_string(), Value::Int(u));
    }
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SHARES_LOG, "share-give", payload, &[signer], now_ms())?;
    Ok(ShareRecord {
        id: ev.id,
        from: ev.who,
        to: to.to_string(),
        point: point.to_string(),
        parent: None,
        state: "live".to_string(),
        at: ev.at,
        until,
        why: reason.map(|s| s.to_string()),
        confirmed_by: None,
    })
}

pub fn share_pass(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    to: &str,
    point: &str,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    let (shares, _) = load_shares(store)?;
    let parent = shares
        .iter()
        .find(|s| s.id == share_id && s.state != "ended")
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("no live share {share_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("share".to_string(), record_id_val(&parent.id)?);
    payload.insert("to".to_string(), Value::Text(to.to_string()));
    payload.insert("point".to_string(), Value::Text(point.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SHARES_LOG, "share-pass", payload, &[signer], now_ms())?;
    Ok(ShareRecord {
        id: ev.id,
        from: ev.who,
        to: to.to_string(),
        point: point.to_string(),
        parent: Some(share_id.to_string()),
        state: "live".to_string(),
        at: ev.at,
        until: parent.until,
        why: reason.map(|s| s.to_string()),
        confirmed_by: None,
    })
}

pub fn share_end(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    let (shares, _) = load_shares(store)?;
    let existing = shares
        .into_iter()
        .find(|s| s.id == share_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown share {share_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("share".to_string(), record_id_val(share_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, SHARES_LOG, "share-end", payload, &[signer], now_ms())?;
    let mut out = existing;
    out.state = "ended".to_string();
    Ok(out)
}

pub fn share_confirm(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    answer: &str,
) -> Result<ShareRecord> {
    if !matches!(answer, "yes" | "no") {
        return fail(ErrorCode::Usage, "answer must be yes or no");
    }
    let (shares, _) = load_shares(store)?;
    let existing = shares
        .into_iter()
        .find(|s| s.id == share_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown share {share_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("share".to_string(), record_id_val(share_id)?);
    payload.insert("answer".to_string(), Value::Text(answer.to_string()));
    append_ledger(
        store,
        SHARES_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    let mut out = existing;
    out.state = if answer == "yes" {
        "confirmed".to_string()
    } else {
        "ended".to_string()
    };
    out.confirmed_by = Some(signer.key_id.clone());
    Ok(out)
}

pub fn share_ask(
    store: &mut Store,
    signer: &KeySigner,
    point: &str,
    reason: Option<&str>,
) -> Result<ShareAsk> {
    let mut payload = BTreeMap::new();
    payload.insert("point".to_string(), Value::Text(point.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SHARES_LOG, "share-ask", payload, &[signer], now_ms())?;
    Ok(ShareAsk {
        id: ev.id,
        by: ev.who,
        point: point.to_string(),
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}
