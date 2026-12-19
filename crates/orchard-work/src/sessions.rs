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

pub const SESSIONS_LOG: &str = "sessions";

#[derive(Debug, Clone, Serialize)]
pub struct SessionEvent {
    pub id: String,
    pub kind: String,
    pub by: String,
    pub at: i64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionRecord {
    pub id: String,
    pub actor: String,
    pub grant: Option<String>,
    pub state: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub events: Vec<SessionEvent>,
}

pub fn load_sessions(store: &Store) -> Result<Vec<SessionRecord>> {
    let entries = read_ledger(store, SESSIONS_LOG)?;
    let mut sessions: BTreeMap<String, SessionRecord> = BTreeMap::new();

    for ev in entries {
        match ev.kind.as_str() {
            "session-start" => {
                let grant = ev.payload.get("grant").and_then(value_to_record_id);
                let actor = ev
                    .payload
                    .get("actor")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| ev.who.clone());
                let detail = ev
                    .payload
                    .get("detail")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                sessions.insert(
                    ev.id.clone(),
                    SessionRecord {
                        id: ev.id.clone(),
                        actor,
                        grant,
                        state: "open".to_string(),
                        started_at: ev.at,
                        ended_at: None,
                        events: vec![SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail,
                        }],
                    },
                );
            }
            "session-end" => {
                if let Some(sid) = ev.payload.get("session").and_then(value_to_record_id) {
                    if let Some(s) = sessions.get_mut(&sid) {
                        s.state = "ended".to_string();
                        s.ended_at = Some(ev.at);
                        s.events.push(SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail: None,
                        });
                    }
                }
            }
            "session-helper" | "session-ask" | "session-hand" => {
                if let Some(sid) = ev.payload.get("session").and_then(value_to_record_id) {
                    let detail = ev
                        .payload
                        .get("detail")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(s) = sessions.get_mut(&sid) {
                        s.events.push(SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(sessions.into_values().collect())
}

pub fn session_event(
    store: &mut Store,
    signer: &KeySigner,
    event_type: &str,
    session_id: Option<&str>,
    grant_id: Option<&str>,
    detail: Option<&str>,
) -> Result<SessionEvent> {
    let kind = match event_type {
        "start" | "session-start" => "session-start",
        "end" | "session-end" => "session-end",
        "helper" | "session-helper" => "session-helper",
        "ask" | "session-ask" => "session-ask",
        "hand" | "session-hand" => "session-hand",
        _ => {
            return fail(
                ErrorCode::Usage,
                "session event type must be start, end, helper, ask, or hand",
            )
        }
    };
    let mut payload = BTreeMap::new();
    if let Some(sid) = session_id {
        payload.insert("session".to_string(), record_id_val(sid)?);
    }
    if let Some(gid) = grant_id {
        payload.insert("grant".to_string(), record_id_val(gid)?);
    }
    payload.insert("actor".to_string(), Value::Text(signer.key_id.clone()));
    if let Some(d) = detail {
        let cid = put_text_content(store, d)?;
        payload.insert("detail".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SESSIONS_LOG, kind, payload, &[signer], now_ms())?;
    Ok(SessionEvent {
        id: ev.id,
        kind: kind.to_string(),
        by: ev.who,
        at: ev.at,
        detail: detail.map(|s| s.to_string()),
    })
}
