use std::collections::BTreeMap;

use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, now_ms, put_text_content, read_all_rows,
    read_ledger, record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

use crate::people::{load_people_state, teams_of_person};

pub const RIGHTS_LOG: &str = "rights";
pub const RESTRICTED_LOG: &str = "restricted";
pub const ACCESS_LOG: &str = "access";
const ACCESS_ROW_FORMAT: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct Right {
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub since: i64,
    pub by: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RightChange {
    pub id: String,
    pub seq: i64,
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub before: String,
    pub by: Vec<String>,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestrictedMark {
    pub id: String,
    pub kind: String,
    pub thing: String,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessLogRow {
    pub seq: i64,
    pub time: i64,
    pub who: String,
    pub kind: String,
    pub path: String,
    pub allowed: bool,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessCheckResult {
    pub person: String,
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub restricted: bool,
    pub rule: String,
}

pub fn clean_path(text: &str) -> Option<String> {
    let trimmed = text.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    if trimmed
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn covers(folder: Option<&str>, path: &str) -> bool {
    match folder {
        None => true,
        Some(f) => {
            let p = path.trim_matches('/');
            p == f || p.starts_with(&format!("{f}/"))
        }
    }
}

pub fn rights_set_flag(store: &Store) -> Result<bool> {
    Ok(store.records.head(RIGHTS_LOG)?.seq > 0)
}

pub fn rights_state(store: &Store) -> Result<(bool, Vec<Right>, Vec<RightChange>)> {
    let entries = read_ledger(store, RIGHTS_LOG)?;
    let is_set = !entries.is_empty();
    let mut current: BTreeMap<(String, Option<String>, Option<String>), Right> = BTreeMap::new();
    let mut history = Vec::with_capacity(entries.len());

    for ev in entries {
        if ev.kind != "access-set" {
            continue;
        }
        let whom = ev
            .payload
            .get("whom")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = ev
            .payload
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let folder = ev
            .payload
            .get("folder")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let mode = ev
            .payload
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_string();
        let why = ev
            .payload
            .get("why")
            .and_then(value_to_content_id)
            .and_then(|cid| get_text_content(store, &cid));

        let key = (whom.clone(), name.clone(), folder.clone());
        let before = current
            .get(&key)
            .map(|r| r.mode.clone())
            .unwrap_or_else(|| "none".to_string());

        if mode == "none" {
            current.remove(&key);
        } else {
            current.insert(
                key,
                Right {
                    whom: whom.clone(),
                    name: name.clone(),
                    folder: folder.clone(),
                    mode: mode.clone(),
                    since: ev.at,
                    by: ev.by.clone(),
                },
            );
        }

        history.push(RightChange {
            id: ev.id,
            seq: ev.seq,
            whom,
            name,
            folder,
            mode,
            before,
            by: ev.by,
            at: ev.at,
            why,
        });
    }

    Ok((is_set, current.into_values().collect(), history))
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessSetResult {
    pub id: String,
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub before: String,
    pub first: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn access_set(
    store: &mut Store,
    register: &Register,
    signers: &[&KeySigner],
    whom: &str,
    name: Option<&str>,
    folder: Option<&str>,
    mode: &str,
    reason: &str,
) -> Result<AccessSetResult> {
    if !matches!(mode, "read" | "write" | "none") {
        return fail(ErrorCode::Usage, "the mode is read, write or none");
    }
    if !matches!(whom, "person" | "team" | "all") {
        return fail(ErrorCode::Usage, "whom must be person, team, or all");
    }
    if reason.trim().len() < 3 {
        return fail(ErrorCode::Usage, "a reason of at least 3 characters is required");
    }
    // Permission check: owner, or 2 different admins
    let first_signer = signers
        .first()
        .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "key required"))?;
    let is_owner = first_signer.key_id == register.owner;
    if !is_owner {
        let mut admin_persons = std::collections::BTreeSet::new();
        for s in signers {
            if let Some(k) = register.get(&s.key_id) {
                if !k.revoked && k.kind == "person" && k.roles.iter().any(|r| r == "admin") {
                    admin_persons.insert(k.person.clone());
                }
            }
        }
        if admin_persons.len() < 2 {
            return fail(
                ErrorCode::NotAllowed,
                "access set requires the owner or two different admins",
            );
        }
    }

    let cleaned_folder = match folder {
        Some(f) if !f.is_empty() => Some(
            clean_path(f)
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "invalid folder path"))?,
        ),
        _ => None,
    };

    let (was_set, existing, _) = rights_state(store)?;
    let before = existing
        .iter()
        .find(|r| {
            r.whom == whom
                && r.name.as_deref() == name
                && r.folder.as_deref() == cleaned_folder.as_deref()
        })
        .map(|r| r.mode.clone())
        .unwrap_or_else(|| "none".to_string());

    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("whom".to_string(), Value::Text(whom.to_string()));
    payload.insert(
        "name".to_string(),
        match name {
            Some(n) => Value::Text(n.to_string()),
            None => Value::Null,
        },
    );
    payload.insert(
        "folder".to_string(),
        match &cleaned_folder {
            Some(f) => Value::Text(f.clone()),
            None => Value::Null,
        },
    );
    payload.insert("mode".to_string(), Value::Text(mode.to_string()));
    payload.insert("why".to_string(), content_id_val(&why_cid)?);

    let ev = append_ledger(store, RIGHTS_LOG, "access-set", payload, signers, now_ms())?;
    Ok(AccessSetResult {
        id: ev.id,
        whom: whom.to_string(),
        name: name.map(|s| s.to_string()),
        folder: cleaned_folder,
        mode: mode.to_string(),
        before,
        first: !was_set,
    })
}

pub fn access_check(
    store: &Store,
    register: &Register,
    person: &str,
    path: Option<&str>,
) -> Result<AccessCheckResult> {
    let target_path = path.unwrap_or("").trim_matches('/').to_string();
    let people = load_people_state(store)?;
    if let Some(b) = people.builders.get(person) {
        if b.off {
            return Ok(AccessCheckResult {
                person: person.to_string(),
                path: target_path,
                read: false,
                write: false,
                restricted: false,
                rule: "switched-off".to_string(),
            });
        }
    }

    let marks = restricted_list(store, false)?;
    let is_restricted = marks
        .iter()
        .any(|m| m.active && covers(Some(&m.thing), &target_path));

    let (is_set, rights, _) = rights_state(store)?;
    if !is_set {
        let has_live_key = register
            .keys
            .values()
            .any(|k| !k.revoked && k.person == person);
        return Ok(AccessCheckResult {
            person: person.to_string(),
            path: target_path,
            read: has_live_key && !is_restricted,
            write: has_live_key && !is_restricted,
            restricted: is_restricted,
            rule: if is_restricted {
                "restricted".to_string()
            } else if has_live_key {
                "fallback".to_string()
            } else {
                "no-key".to_string()
            },
        });
    }

    if is_restricted {
        return Ok(AccessCheckResult {
            person: person.to_string(),
            path: target_path,
            read: false,
            write: false,
            restricted: true,
            rule: "restricted".to_string(),
        });
    }

    let teams = teams_of_person(store, person)?;
    let is_active_builder = people
        .builders
        .get(person)
        .map(|b| !b.off)
        .unwrap_or(true);

    let mut can_read = false;
    let mut can_write = false;
    for r in &rights {
        let applies = match r.whom.as_str() {
            "person" => r.name.as_deref() == Some(person),
            "team" => r.name.as_deref().map(|t| teams.contains(t)).unwrap_or(false),
            "all" => is_active_builder,
            _ => false,
        };
        if !applies {
            continue;
        }
        let path_matches = if target_path.is_empty() {
            r.folder.is_none() || r.mode == "write"
        } else {
            covers(r.folder.as_deref(), &target_path)
        };
        if path_matches {
            if r.mode == "write" {
                can_read = true;
                can_write = true;
            } else if r.mode == "read" {
                can_read = true;
            }
        }
    }

    Ok(AccessCheckResult {
        person: person.to_string(),
        path: target_path,
        read: can_read,
        write: can_write,
        restricted: false,
        rule: if can_write || can_read {
            "right".to_string()
        } else {
            "denied".to_string()
        },
    })
}

pub fn restricted_add(
    store: &mut Store,
    signer: &KeySigner,
    kind: &str,
    thing: &str,
    reason: &str,
) -> Result<RestrictedMark> {
    if !matches!(kind, "folder" | "file" | "item" | "path") {
        return fail(ErrorCode::Usage, "what must be folder, file, or item");
    }
    if reason.trim().len() < 3 {
        return fail(ErrorCode::Usage, "a reason of at least 3 characters is required");
    }
    let cleaned = if kind == "item" {
        thing.to_string()
    } else {
        clean_path(thing).ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Usage, "invalid restricted path")
        })?
    };
    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("id".to_string(), Value::Text(cleaned.clone()));
    payload.insert("why".to_string(), content_id_val(&why_cid)?);

    let ev = append_ledger(store, RESTRICTED_LOG, "restricted-add", payload, &[signer], now_ms())?;
    Ok(RestrictedMark {
        id: ev.id,
        kind: kind.to_string(),
        thing: cleaned,
        by: ev.who,
        at: ev.at,
        why: Some(reason.to_string()),
        active: true,
    })
}

pub fn restricted_remove(
    store: &mut Store,
    signer: &KeySigner,
    mark_id: &str,
    reason: &str,
) -> Result<RestrictedMark> {
    let existing = restricted_list(store, true)?;
    let found = existing
        .into_iter()
        .find(|m| m.id == mark_id && m.active)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("no active restricted mark {mark_id}"),
            )
        })?;
    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("mark".to_string(), record_id_val(mark_id)?);
    payload.insert("why".to_string(), content_id_val(&why_cid)?);
    append_ledger(
        store,
        RESTRICTED_LOG,
        "restricted-remove",
        payload,
        &[signer],
        now_ms(),
    )?;
    let mut updated = found;
    updated.active = false;
    Ok(updated)
}

pub fn restricted_list(store: &Store, include_removed: bool) -> Result<Vec<RestrictedMark>> {
    let entries = read_ledger(store, RESTRICTED_LOG)?;
    let mut marks: BTreeMap<String, RestrictedMark> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "restricted-add" => {
                let kind = ev
                    .payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("folder")
                    .to_string();
                let thing = ev
                    .payload
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                marks.insert(
                    ev.id.clone(),
                    RestrictedMark {
                        id: ev.id,
                        kind,
                        thing,
                        by: ev.who,
                        at: ev.at,
                        why,
                        active: true,
                    },
                );
            }
            "restricted-remove" => {
                if let Some(mid) = ev.payload.get("mark").and_then(value_to_record_id) {
                    if let Some(m) = marks.get_mut(&mid) {
                        m.active = false;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(marks
        .into_values()
        .filter(|m| include_removed || m.active)
        .collect())
}

pub fn append_access_log(
    store: &Store,
    who_key_id: &str,
    kind: &str,
    path: &str,
    allowed: bool,
    rule: &str,
) -> Result<i64> {
    let now = now_ms();
    let kb = id_to_bytes(who_key_id, Some(Domain::Key))?;
    let body = encode(&Value::List(vec![
        Value::Int(ACCESS_ROW_FORMAT),
        Value::Int(now),
        Value::Bytes(kb),
        Value::Text(kind.to_string()),
        Value::Text(path.to_string()),
        Value::Bool(allowed),
        Value::Text(rule.to_string()),
    ]))?;
    let head = store.records.append(ACCESS_LOG, who_key_id, &body)?;
    store.records.settle()?;
    Ok(head.seq)
}

pub fn read_access_log(
    store: &Store,
    after: i64,
    limit: usize,
) -> Result<Vec<AccessLogRow>> {
    let rows = read_all_rows(store, ACCESS_LOG)?;
    let mut out = Vec::new();
    for row in rows {
        if row.seq <= after {
            continue;
        }
        if let Ok(Value::List(l)) = decode(&row.body) {
            if l.len() >= 7 {
                let time = l[1].as_i64().unwrap_or(0);
                let who = l[2]
                    .as_bytes()
                    .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
                    .unwrap_or_else(|| row.key.clone());
                let kind = l[3].as_str().unwrap_or("").to_string();
                let path = l[4].as_str().unwrap_or("").to_string();
                let allowed = l[5].as_bool().unwrap_or(false);
                let rule = l[6].as_str().unwrap_or("").to_string();
                out.push(AccessLogRow {
                    seq: row.seq,
                    time,
                    who,
                    kind,
                    path,
                    allowed,
                    rule,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}
