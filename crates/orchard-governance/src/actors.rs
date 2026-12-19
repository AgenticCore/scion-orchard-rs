use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, key_id_val, now_ms, put_text_content,
    read_ledger, record_id_val, value_to_content_id, value_to_key_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

use crate::rights::{access_check, covers};

pub const ACTORS_LOG: &str = "actors";
pub const OFFERS_LOG: &str = "offers";

#[derive(Debug, Clone, Serialize)]
pub struct ActorDef {
    pub id: String,
    pub name: String,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActorRecord {
    pub id: String,
    pub def: String,
    pub name: String,
    pub person: String,
    pub state: String,
    pub off: bool,
    pub line: String,
    pub added_at: i64,
    pub grant: Option<GrantRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantRecord {
    pub id: String,
    pub actor: String,
    pub by: String,
    pub at: i64,
    pub until: i64,
    pub folders: Option<Vec<String>>,
    pub points: Vec<String>,
    pub item: Option<String>,
    pub ended: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantCheckResult {
    pub key: String,
    pub path: String,
    pub allowed: bool,
    pub rule: String,
    pub grant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignOffer {
    pub proposal: String,
    pub actor: String,
    pub builder: String,
    pub state: String,
    pub signature: String,
    pub answer: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
    pub note: Option<String>,
    pub tries: i64,
}

#[derive(Debug, Clone, Default)]
pub struct ActorsState {
    pub defs: BTreeMap<String, ActorDef>,
    pub actors: BTreeMap<String, ActorRecord>,
    pub grants: BTreeMap<String, GrantRecord>,
}

pub fn load_actors_state(store: &Store) -> Result<ActorsState> {
    let entries = read_ledger(store, ACTORS_LOG)?;
    let mut state = ActorsState::default();
    let now = now_ms();

    for ev in entries {
        match ev.kind.as_str() {
            "actor-define" => {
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
                if !name.is_empty() {
                    state.defs.insert(
                        name.clone(),
                        ActorDef {
                            id: ev.id,
                            name,
                            by: ev.who,
                            at: ev.at,
                            why,
                        },
                    );
                }
            }
            "actor-add" => {
                let key = match ev.payload.get("key").and_then(value_to_key_id) {
                    Some(k) => k,
                    None => continue,
                };
                let def = ev
                    .payload
                    .get("def")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let line = format!("actor/{}/{}", person, def);
                state.actors.insert(
                    key.clone(),
                    ActorRecord {
                        id: key,
                        def: def.clone(),
                        name: def,
                        person,
                        state: "live".to_string(),
                        off: false,
                        line,
                        added_at: ev.at,
                        grant: None,
                    },
                );
            }
            "actor-off" => {
                if let Some(actor_id) = ev.payload.get("actor").and_then(value_to_key_id) {
                    if let Some(a) = state.actors.get_mut(&actor_id) {
                        a.off = true;
                        a.state = "off".to_string();
                        a.grant = None;
                    }
                    for g in state.grants.values_mut() {
                        if g.actor == actor_id {
                            g.ended = true;
                        }
                    }
                }
            }
            "grant-give" => {
                let actor_id = match ev.payload.get("actor").and_then(value_to_key_id) {
                    Some(k) => k,
                    None => continue,
                };
                let until = ev.payload.get("until").and_then(|v| v.as_i64()).unwrap_or(0);
                // End prior grants for this actor
                for g in state.grants.values_mut() {
                    if g.actor == actor_id && !g.ended {
                        g.ended = true;
                    }
                }
                let folders = match ev.payload.get("folders") {
                    Some(Value::List(l)) => Some(
                        l.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect(),
                    ),
                    _ => None,
                };
                let points = match ev.payload.get("points") {
                    Some(Value::List(l)) => l
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let grant = GrantRecord {
                    id: ev.id.clone(),
                    actor: actor_id.clone(),
                    by: ev.who,
                    at: ev.at,
                    until,
                    folders,
                    points,
                    item,
                    ended: until <= now,
                };
                if let Some(a) = state.actors.get_mut(&actor_id) {
                    if !a.off && !grant.ended {
                        a.grant = Some(grant.clone());
                    }
                }
                state.grants.insert(ev.id, grant);
            }
            "grant-end" => {
                if let Some(gid) = ev.payload.get("grant").and_then(value_to_record_id) {
                    if let Some(g) = state.grants.get_mut(&gid) {
                        g.ended = true;
                        let aid = g.actor.clone();
                        if let Some(a) = state.actors.get_mut(&aid) {
                            if a.grant.as_ref().map(|x| x.id.as_str()) == Some(gid.as_str()) {
                                a.grant = None;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(state)
}

pub fn actor_define(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    reason: Option<&str>,
) -> Result<ActorDef> {
    if name.is_empty() || name.len() > 64 {
        return fail(ErrorCode::Usage, "actor definition name must be 1..64 chars");
    }
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, ACTORS_LOG, "actor-define", payload, &[signer], now_ms())?;
    Ok(ActorDef {
        id: ev.id,
        name: name.to_string(),
        by: ev.who,
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}

pub fn actor_add(
    store: &mut Store,
    register: &Register,
    signer: &KeySigner,
    actor_key_id: &str,
    def_name: &str,
    reason: Option<&str>,
) -> Result<ActorRecord> {
    let st = load_actors_state(store)?;
    if !st.defs.contains_key(def_name) {
        return fail(
            ErrorCode::Unknown,
            format!("no actor definition named '{def_name}'; run 'orchard actor define {def_name}' first"),
        );
    }
    let actor_key = register.get(actor_key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("actor key {actor_key_id} is not registered"),
        )
    })?;
    let signer_person = register
        .get(&signer.key_id)
        .map(|k| k.person.clone())
        .unwrap_or_else(|| actor_key.person.clone());
    let person = if !actor_key.person.is_empty() {
        actor_key.person.clone()
    } else {
        signer_person
    };

    let mut payload = BTreeMap::new();
    payload.insert("key".to_string(), key_id_val(actor_key_id)?);
    payload.insert("def".to_string(), Value::Text(def_name.to_string()));
    payload.insert("person".to_string(), Value::Text(person.clone()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, ACTORS_LOG, "actor-add", payload, &[signer], now_ms())?;
    let st2 = load_actors_state(store)?;
    st2.actors.get(actor_key_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("actor {actor_key_id} missing after append")))
}

pub fn actor_off(
    store: &mut Store,
    signer: &KeySigner,
    actor_key_id: &str,
    reason: Option<&str>,
) -> Result<ActorRecord> {
    let st = load_actors_state(store)?;
    if !st.actors.contains_key(actor_key_id) {
        return fail(ErrorCode::Unknown, format!("unknown actor {actor_key_id}"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("actor".to_string(), key_id_val(actor_key_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, ACTORS_LOG, "actor-off", payload, &[signer], now_ms())?;
    let st2 = load_actors_state(store)?;
    st2.actors.get(actor_key_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("actor {actor_key_id} missing after append")))
}

pub fn grant_give(
    store: &Store,
    signer: &KeySigner,
    actor_key_id: &str,
    minutes: i64,
    folders: Option<Vec<String>>,
    points: Vec<String>,
    item: Option<String>,
) -> Result<GrantRecord> {
    if minutes <= 0 || minutes > 1440 {
        return fail(ErrorCode::Usage, "minutes must be between 1 and 1440");
    }
    let st = load_actors_state(store)?;
    let actor = st.actors.get(actor_key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown actor {actor_key_id}"),
        )
    })?;
    if actor.off {
        return fail(ErrorCode::NotAllowed, "this AI actor is switched off");
    }
    let now = now_ms();
    let until = now + minutes * 60_000;
    let mut payload = BTreeMap::new();
    payload.insert("actor".to_string(), key_id_val(actor_key_id)?);
    payload.insert("until".to_string(), Value::Int(until));
    if let Some(fs) = &folders {
        payload.insert(
            "folders".to_string(),
            Value::List(fs.iter().map(|s| Value::Text(s.clone())).collect()),
        );
    } else {
        payload.insert("folders".to_string(), Value::Null);
    }
    payload.insert(
        "points".to_string(),
        Value::List(points.iter().map(|s| Value::Text(s.clone())).collect()),
    );
    if let Some(it) = &item {
        payload.insert("item".to_string(), Value::Text(it.clone()));
    }
    let ev = append_ledger(store, ACTORS_LOG, "grant-give", payload, &[signer], now)?;
    Ok(GrantRecord {
        id: ev.id,
        actor: actor_key_id.to_string(),
        by: ev.who,
        at: ev.at,
        until,
        folders,
        points,
        item,
        ended: false,
    })
}

pub fn grant_end(store: &Store, signer: &KeySigner, grant_id: &str) -> Result<GrantRecord> {
    let st = load_actors_state(store)?;
    let mut g = st
        .grants
        .get(grant_id)
        .cloned()
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown grant {grant_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("grant".to_string(), record_id_val(grant_id)?);
    append_ledger(store, ACTORS_LOG, "grant-end", payload, &[signer], now_ms())?;
    g.ended = true;
    Ok(g)
}

pub fn grant_check(
    store: &Store,
    register: &Register,
    key_id: &str,
    path: &str,
) -> Result<GrantCheckResult> {
    let st = load_actors_state(store)?;
    if let Some(actor) = st.actors.get(key_id) {
        if actor.off {
            return Ok(GrantCheckResult {
                key: key_id.to_string(),
                path: path.to_string(),
                allowed: false,
                rule: "actor-off".to_string(),
                grant_id: None,
            });
        }
        let grant = match &actor.grant {
            Some(g) if !g.ended && g.until > now_ms() => g,
            _ => {
                return Ok(GrantCheckResult {
                    key: key_id.to_string(),
                    path: path.to_string(),
                    allowed: false,
                    rule: "no-live-grant".to_string(),
                    grant_id: None,
                })
            }
        };
        let in_scope = match &grant.folders {
            None => true,
            Some(fs) => fs.iter().any(|f| covers(Some(f.as_str()), path)),
        };
        if !in_scope {
            return Ok(GrantCheckResult {
                key: key_id.to_string(),
                path: path.to_string(),
                allowed: false,
                rule: "outside-grant-scope".to_string(),
                grant_id: Some(grant.id.clone()),
            });
        }
        let builder_check = access_check(store, register, &actor.person, Some(path))?;
        return Ok(GrantCheckResult {
            key: key_id.to_string(),
            path: path.to_string(),
            allowed: builder_check.read,
            rule: if builder_check.read {
                "actor-grant".to_string()
            } else {
                format!("builder-{}", builder_check.rule)
            },
            grant_id: Some(grant.id.clone()),
        });
    }
    // Non-actor person key
    let person = register
        .get(key_id)
        .map(|k| k.person.clone())
        .unwrap_or_default();
    let check = access_check(store, register, &person, Some(path))?;
    Ok(GrantCheckResult {
        key: key_id.to_string(),
        path: path.to_string(),
        allowed: check.read,
        rule: check.rule,
        grant_id: None,
    })
}

pub fn sign_list(store: &Store) -> Result<Vec<SignOffer>> {
    let entries = read_ledger(store, OFFERS_LOG)?;
    let mut offers: BTreeMap<String, SignOffer> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "offer-open" | "approval-ask" => {
                let prop = ev
                    .payload
                    .get("proposal")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&ev.id)
                    .to_string();
                let actor = ev
                    .payload
                    .get("actor")
                    .and_then(value_to_key_id)
                    .unwrap_or_else(|| ev.who.clone());
                let builder = ev
                    .payload
                    .get("builder")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let entry = offers.entry(prop.clone()).or_insert_with(|| SignOffer {
                    proposal: prop,
                    actor,
                    builder,
                    state: "held".to_string(),
                    signature: "open".to_string(),
                    answer: None,
                    decided_by: None,
                    decided_at: None,
                    note: None,
                    tries: 0,
                });
                entry.tries += 1;
            }
            "approval-decide" => {
                let prop = ev
                    .payload
                    .get("proposal")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let answer = ev
                    .payload
                    .get("answer")
                    .and_then(|v| v.as_str())
                    .unwrap_or("yes")
                    .to_string();
                let note = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                let entry = offers.entry(prop.clone()).or_insert_with(|| SignOffer {
                    proposal: prop,
                    actor: String::new(),
                    builder: String::new(),
                    state: "closed".to_string(),
                    signature: answer.clone(),
                    answer: Some(answer.clone()),
                    decided_by: Some(ev.who.clone()),
                    decided_at: Some(ev.at),
                    note: note.clone(),
                    tries: 1,
                });
                entry.signature = answer.clone();
                entry.answer = Some(answer.clone());
                entry.state = if answer == "yes" {
                    "signed".to_string()
                } else {
                    "refused".to_string()
                };
                entry.decided_by = Some(ev.who);
                entry.decided_at = Some(ev.at);
                entry.note = note;
            }
            _ => {}
        }
    }
    Ok(offers.into_values().collect())
}

pub fn sign_decide(
    store: &mut Store,
    signer: &KeySigner,
    proposal_id: &str,
    answer: &str,
    reason: Option<&str>,
) -> Result<SignOffer> {
    if !matches!(answer, "yes" | "no") {
        return fail(ErrorCode::Usage, "answer must be yes or no");
    }
    if let Some(existing) = sign_list(store)?.into_iter().find(|o| o.proposal == proposal_id) {
        if existing.state == "signed" || existing.state == "refused" {
            return fail(
                ErrorCode::Exists,
                format!("offer {proposal_id} is already {}", existing.state),
            );
        }
        if !existing.actor.is_empty() && existing.actor == signer.key_id {
            return fail(
                ErrorCode::NotAllowed,
                "an actor cannot self-approve their own offer",
            );
        }
    }
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text("actor-change".to_string()));
    payload.insert("proposal".to_string(), Value::Text(proposal_id.to_string()));
    payload.insert("answer".to_string(), Value::Text(answer.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(
        store,
        OFFERS_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(SignOffer {
        proposal: proposal_id.to_string(),
        actor: String::new(),
        builder: String::new(),
        state: if answer == "yes" {
            "signed".to_string()
        } else {
            "refused".to_string()
        },
        signature: answer.to_string(),
        answer: Some(answer.to_string()),
        decided_by: Some(ev.who),
        decided_at: Some(ev.at),
        note: reason.map(|s| s.to_string()),
        tries: 1,
    })
}
