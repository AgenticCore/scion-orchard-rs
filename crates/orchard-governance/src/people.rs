use std::collections::{BTreeMap, BTreeSet};

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, now_ms, put_text_content, read_ledger,
    value_to_content_id,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

pub const PEOPLE_LOG: &str = "people";
pub const REGISTER_LOG: &str = "register";

#[derive(Debug, Clone, Serialize)]
pub struct Builder {
    pub person: String,
    pub card: Option<String>,
    pub name: Option<String>,
    pub email: Option<String>,
    pub handle: Option<String>,
    #[serde(rename = "fn")]
    pub fn_name: Option<String>,
    pub teams: Vec<String>,
    pub manager: Option<String>,
    pub off: bool,
    pub since: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamInfo {
    pub team: String,
    pub members: Vec<String>,
    pub since: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HrFact {
    pub id: String,
    pub person: String,
    pub fact: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Persona {
    pub name: String,
    pub shows: Vec<String>,
    pub layers: Vec<String>,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct PeopleState {
    pub builders: BTreeMap<String, Builder>,
    pub teams: BTreeMap<String, TeamInfo>,
    pub top: Option<String>,
    pub hr_facts: Vec<HrFact>,
}

/// Computes `p-` + first 10 hex characters of the key ID (after `y_`).
pub fn person_word_of(key_id: &str) -> String {
    let hex_part = key_id.strip_prefix("y_").unwrap_or(key_id);
    let prefix: String = hex_part.chars().take(10).collect();
    format!("p-{prefix}")
}

pub fn load_people_state(store: &Store) -> Result<PeopleState> {
    let entries = read_ledger(store, PEOPLE_LOG)?;
    let mut state = PeopleState::default();

    for ev in entries {
        match ev.kind.as_str() {
            "builder-add" => {
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if person.is_empty() {
                    continue;
                }
                let card = ev.payload.get("card").and_then(value_to_content_id);
                let (name, email, handle) = card
                    .as_deref()
                    .and_then(|cid| parse_card(store, cid))
                    .unwrap_or((None, None, None));
                let fn_name = ev
                    .payload
                    .get("fn")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let manager = ev
                    .payload
                    .get("manager")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                state.builders.insert(
                    person.clone(),
                    Builder {
                        person,
                        card,
                        name,
                        email,
                        handle,
                        fn_name,
                        teams: Vec::new(),
                        manager,
                        off: false,
                        since: ev.at,
                    },
                );
            }
            "builder-off" => {
                if let Some(person) = ev.payload.get("person").and_then(|v| v.as_str()) {
                    if let Some(b) = state.builders.get_mut(person) {
                        b.off = true;
                    }
                }
            }
            "builder-on" => {
                if let Some(person) = ev.payload.get("person").and_then(|v| v.as_str()) {
                    if let Some(b) = state.builders.get_mut(person) {
                        b.off = false;
                    }
                }
            }
            "team-add" => {
                if let Some(team) = ev.payload.get("team").and_then(|v| v.as_str()) {
                    state.teams.entry(team.to_string()).or_insert_with(|| TeamInfo {
                        team: team.to_string(),
                        members: Vec::new(),
                        since: ev.at,
                    });
                }
            }
            "team-member" => {
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let team = ev
                    .payload
                    .get("team")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let way = ev
                    .payload
                    .get("way")
                    .and_then(|v| v.as_str())
                    .unwrap_or("in");
                if !person.is_empty() && !team.is_empty() {
                    let t = state.teams.entry(team.to_string()).or_insert_with(|| TeamInfo {
                        team: team.to_string(),
                        members: Vec::new(),
                        since: ev.at,
                    });
                    if way == "in" || way == "add" {
                        if !t.members.contains(&person.to_string()) {
                            t.members.push(person.to_string());
                            t.members.sort();
                        }
                        if let Some(b) = state.builders.get_mut(person) {
                            if !b.teams.contains(&team.to_string()) {
                                b.teams.push(team.to_string());
                                b.teams.sort();
                            }
                        }
                    } else if way == "out" || way == "remove" {
                        t.members.retain(|m| m != person);
                        if let Some(b) = state.builders.get_mut(person) {
                            b.teams.retain(|tm| tm != team);
                        }
                    }
                }
            }
            "tree-set" | "tree-propose" => {
                let person = ev.payload.get("person").and_then(|v| v.as_str());
                let manager = ev.payload.get("manager").and_then(|v| v.as_str());
                if let Some(p) = person {
                    if let Some(b) = state.builders.get_mut(p) {
                        b.manager = manager.map(|s| s.to_string());
                    }
                }
            }
            "tree-top" => {
                if let Some(p) = ev.payload.get("person").and_then(|v| v.as_str()) {
                    state.top = Some(p.to_string());
                }
            }
            "hr-fact" => {
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let fact = ev
                    .payload
                    .get("fact")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .or_else(|| {
                        ev.payload
                            .get("fact")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();
                state.hr_facts.push(HrFact {
                    id: ev.id.clone(),
                    person,
                    fact,
                    by: ev.who.clone(),
                    at: ev.at,
                });
            }
            _ => {}
        }
    }

    Ok(state)
}

fn parse_card(store: &Store, cid: &str) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let txt = get_text_content(store, cid)?;
    let val: serde_json::Value = serde_json::from_str(&txt).ok()?;
    let name = val.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
    let email = val.get("email").and_then(|v| v.as_str()).map(|s| s.to_string());
    let handle = val
        .get("handle")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Some((name, email, handle))
}

#[allow(clippy::too_many_arguments)]
pub fn builder_add(
    store: &mut Store,
    register: &Register,
    signer: &KeySigner,
    target_key_id: &str,
    name: Option<&str>,
    email: Option<&str>,
    handle: Option<&str>,
    fn_name: Option<&str>,
    manager: Option<&str>,
) -> Result<Builder> {
    let target_key = register.get(target_key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("key {target_key_id} is not in the register"),
        )
    })?;
    let person = if target_key.person.is_empty() {
        person_word_of(target_key_id)
    } else {
        target_key.person.clone()
    };

    let card_id = if name.is_some() || email.is_some() || handle.is_some() {
        let card_json = serde_json::json!({
            "name": name,
            "email": email,
            "handle": handle,
        })
        .to_string();
        Some(put_text_content(store, &card_json)?)
    } else {
        None
    };

    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.clone()));
    if let Some(cid) = &card_id {
        payload.insert("card".to_string(), content_id_val(cid)?);
    }
    if let Some(f) = fn_name {
        payload.insert("fn".to_string(), Value::Text(f.to_string()));
    }
    if let Some(m) = manager {
        payload.insert("manager".to_string(), Value::Text(m.to_string()));
    }
    let now = now_ms();
    append_ledger(store, PEOPLE_LOG, "builder-add", payload, &[signer], now)?;

    let st = load_people_state(store)?;
    st.builders.get(&person).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, "builder record missing")
    })
}

pub fn builder_set_off(
    store: &mut Store,
    signer: &KeySigner,
    person: &str,
    off: bool,
    reason: Option<&str>,
) -> Result<Builder> {
    let st = load_people_state(store)?;
    if !st.builders.contains_key(person) {
        return fail(ErrorCode::Unknown, format!("unknown builder {person}"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let kind = if off { "builder-off" } else { "builder-on" };
    append_ledger(store, PEOPLE_LOG, kind, payload, &[signer], now_ms())?;
    let st2 = load_people_state(store)?;
    st2.builders.get(person).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("builder {person} missing after append")))
}

pub fn team_add(store: &Store, signer: &KeySigner, team: &str) -> Result<TeamInfo> {
    if team.is_empty() || team.len() > 64 {
        return fail(ErrorCode::Usage, "team name must be 1..64 characters");
    }
    let mut payload = BTreeMap::new();
    payload.insert("team".to_string(), Value::Text(team.to_string()));
    let now = now_ms();
    append_ledger(store, PEOPLE_LOG, "team-add", payload, &[signer], now)?;
    let st = load_people_state(store)?;
    st.teams.get(team).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("team {team} missing after append")))
}

pub fn team_member(
    store: &Store,
    signer: &KeySigner,
    person: &str,
    team: &str,
    way: &str,
) -> Result<TeamInfo> {
    if !matches!(way, "in" | "out" | "add" | "remove") {
        return fail(ErrorCode::Usage, "way must be 'in' or 'out'");
    }
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    payload.insert("team".to_string(), Value::Text(team.to_string()));
    payload.insert("way".to_string(), Value::Text(way.to_string()));
    append_ledger(store, PEOPLE_LOG, "team-member", payload, &[signer], now_ms())?;
    let st = load_people_state(store)?;
    st.teams.get(team).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("team {team} missing after append")))
}

pub fn tree_set_manager(
    store: &Store,
    signer: &KeySigner,
    person: &str,
    manager: Option<&str>,
) -> Result<Builder> {
    let st = load_people_state(store)?;
    if !st.builders.contains_key(person) {
        return fail(ErrorCode::Unknown, format!("unknown builder {person}"));
    }
    if let Some(m) = manager {
        if m == person {
            return fail(ErrorCode::Usage, "a person cannot be their own manager");
        }
        let mut cursor = Some(m.to_string());
        let mut seen = BTreeSet::new();
        while let Some(cur) = cursor {
            if cur == person {
                return fail(
                    ErrorCode::Usage,
                    "setting this manager would create a reporting cycle",
                );
            }
            if !seen.insert(cur.clone()) {
                break;
            }
            cursor = st.builders.get(&cur).and_then(|b| b.manager.clone());
        }
    }
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    if let Some(m) = manager {
        payload.insert("manager".to_string(), Value::Text(m.to_string()));
    } else {
        payload.insert("manager".to_string(), Value::Null);
    }
    append_ledger(store, PEOPLE_LOG, "tree-set", payload, &[signer], now_ms())?;
    let st2 = load_people_state(store)?;
    st2.builders.get(person).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("builder {person} missing after append")))
}

pub fn tree_set_top(store: &Store, signer: &KeySigner, person: &str) -> Result<String> {
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    append_ledger(store, PEOPLE_LOG, "tree-top", payload, &[signer], now_ms())?;
    Ok(person.to_string())
}

pub fn tree_gaps(store: &Store) -> Result<Vec<String>> {
    let st = load_people_state(store)?;
    let mut gaps = Vec::new();
    for b in st.builders.values() {
        if b.off {
            continue;
        }
        if let Some(mgr) = &b.manager {
            match st.builders.get(mgr) {
                None => gaps.push(b.person.clone()),
                Some(mb) if mb.off => gaps.push(b.person.clone()),
                _ => {}
            }
        }
    }
    Ok(gaps)
}

pub fn hr_fact_add(
    store: &mut Store,
    signer: &KeySigner,
    person: &str,
    fact: &str,
) -> Result<HrFact> {
    let cid = put_text_content(store, fact)?;
    let mut payload = BTreeMap::new();
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    payload.insert("fact".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(store, PEOPLE_LOG, "hr-fact", payload, &[signer], now_ms())?;
    Ok(HrFact {
        id: ev.id,
        person: person.to_string(),
        fact: fact.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn personas_list(store: &Store) -> Result<Vec<Persona>> {
    let entries = read_ledger(store, REGISTER_LOG)?;
    let mut map: BTreeMap<String, Persona> = BTreeMap::new();
    for ev in entries {
        if ev.kind == "persona-set" {
            let name = ev
                .payload
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }
            let shows = value_str_list(ev.payload.get("shows"));
            let layers = value_str_list(ev.payload.get("layers"));
            map.insert(
                name.clone(),
                Persona {
                    name,
                    shows,
                    layers,
                    by: ev.who,
                    at: ev.at,
                },
            );
        }
    }
    Ok(map.into_values().collect())
}

pub fn persona_set(
    store: &Store,
    signer: &KeySigner,
    name: &str,
    shows: &[String],
    layers: &[String],
) -> Result<Persona> {
    if name.is_empty() {
        return fail(ErrorCode::Usage, "persona name is required");
    }
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    payload.insert(
        "shows".to_string(),
        Value::List(shows.iter().map(|s| Value::Text(s.clone())).collect()),
    );
    payload.insert(
        "layers".to_string(),
        Value::List(layers.iter().map(|s| Value::Text(s.clone())).collect()),
    );
    let ev = append_ledger(store, REGISTER_LOG, "persona-set", payload, &[signer], now_ms())?;
    Ok(Persona {
        name: name.to_string(),
        shows: shows.to_vec(),
        layers: layers.to_vec(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn teams_of_person(store: &Store, person: &str) -> Result<BTreeSet<String>> {
    let st = load_people_state(store)?;
    let mut set = BTreeSet::new();
    if let Some(b) = st.builders.get(person) {
        for t in &b.teams {
            set.insert(t.clone());
        }
    }
    for (tname, tinfo) in &st.teams {
        if tinfo.members.iter().any(|m| m == person) {
            set.insert(tname.clone());
        }
    }
    Ok(set)
}

fn value_str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::List(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}
