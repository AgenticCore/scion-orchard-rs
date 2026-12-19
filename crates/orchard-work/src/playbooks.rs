use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, now_ms, put_text_content, read_ledger,
};
use orchard_core::store::Store;
use serde::Serialize;

pub const PLAYBOOKS_LOG: &str = "playbooks";

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookCheckResult {
    pub folder: String,
    pub ok: bool,
    pub title: String,
    pub sections: Vec<String>,
    pub phases: Vec<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookRecord {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub change: Option<String>,
    pub path: Option<String>,
    pub owner: Option<String>,
    pub reviewers: Vec<String>,
    pub retired: bool,
    pub derived_from: Option<String>,
    pub published_by: String,
    pub published_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamPlace {
    pub place: String,
    pub who: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct PlaybooksState {
    pub playbooks: BTreeMap<String, PlaybookRecord>,
    pub teamplaces: BTreeMap<String, TeamPlace>,
}

pub fn check_playbook_folder(folder: &Path) -> Result<PlaybookCheckResult> {
    let mut issues = Vec::new();
    let pb_file = folder.join("PLAYBOOK.md");
    let mut title = folder
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("playbook")
        .to_string();
    let mut sections = Vec::new();
    if !pb_file.exists() {
        issues.push("missing PLAYBOOK.md".to_string());
    } else if let Ok(text) = std::fs::read_to_string(&pb_file) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(h1) = trimmed.strip_prefix("# ") {
                if !h1.trim().is_empty() {
                    title = h1.trim().to_string();
                }
            } else if let Some(h2) = trimmed.strip_prefix("## ") {
                if !h2.trim().is_empty() {
                    sections.push(h2.trim().to_string());
                }
            }
        }
        if sections.is_empty() {
            issues.push("PLAYBOOK.md has no ## sections".to_string());
        }
    }

    let mut phases = Vec::new();
    let phases_dir = folder.join("phases");
    if phases_dir.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&phases_dir) {
            for ent in rd.flatten() {
                if ent.path().is_file() {
                    phases.push(ent.file_name().to_string_lossy().to_string());
                }
            }
        }
        phases.sort();
    }

    Ok(PlaybookCheckResult {
        folder: folder.display().to_string(),
        ok: issues.is_empty(),
        title,
        sections,
        phases,
        issues,
    })
}

pub fn load_playbooks_state(store: &Store) -> Result<PlaybooksState> {
    let entries = read_ledger(store, PLAYBOOKS_LOG)?;
    let mut state = PlaybooksState::default();

    for ev in entries {
        match ev.kind.as_str() {
            "playbook-publish" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                let change = ev
                    .payload
                    .get("change")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let path = ev
                    .payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let derived_from = ev
                    .payload
                    .get("from")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let prev = state.playbooks.get(&name);
                let version = prev.map(|p| p.version + 1).unwrap_or(1);
                let owner = prev.and_then(|p| p.owner.clone()).or_else(|| Some(ev.who.clone()));
                let reviewers = prev.map(|p| p.reviewers.clone()).unwrap_or_default();
                state.playbooks.insert(
                    name.clone(),
                    PlaybookRecord {
                        id: ev.id,
                        name,
                        version,
                        change,
                        path,
                        owner,
                        reviewers,
                        retired: false,
                        derived_from,
                        published_by: ev.who,
                        published_at: ev.at,
                    },
                );
            }
            "playbook-owner-set" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).map(|s| s.to_string());
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.owner = person;
                }
            }
            "playbook-reviewer-add" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(pb) = state.playbooks.get_mut(name) {
                    if !person.is_empty() && !pb.reviewers.contains(&person.to_string()) {
                        pb.reviewers.push(person.to_string());
                        pb.reviewers.sort();
                    }
                }
            }
            "playbook-reviewer-remove" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.reviewers.retain(|r| r != person);
                }
            }
            "playbook-retire" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let back = ev.payload.get("back").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.retired = !back;
                }
            }
            "teamplace-fill" => {
                let place = ev.payload.get("place").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let who = ev.payload.get("who").and_then(|v| v.as_str()).map(|s| s.to_string());
                if !place.is_empty() {
                    state.teamplaces.insert(
                        place.clone(),
                        TeamPlace {
                            place,
                            who,
                            updated_at: ev.at,
                        },
                    );
                }
            }
            "teamplace-clear" => {
                let place = ev.payload.get("place").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !place.is_empty() {
                    state.teamplaces.insert(
                        place.clone(),
                        TeamPlace {
                            place,
                            who: None,
                            updated_at: ev.at,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    Ok(state)
}

pub fn playbook_publish(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    change: Option<&str>,
    path: Option<&str>,
    derived_from: Option<&str>,
    reason: Option<&str>,
) -> Result<PlaybookRecord> {
    if name.is_empty() {
        return fail(ErrorCode::Usage, "playbook name is required");
    }
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(c) = change {
        payload.insert("change".to_string(), Value::Text(c.to_string()));
    }
    if let Some(p) = path {
        payload.insert("path".to_string(), Value::Text(p.to_string()));
    }
    if let Some(f) = derived_from {
        payload.insert("from".to_string(), Value::Text(f.to_string()));
    }
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-publish",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st = load_playbooks_state(store)?;
    st.playbooks.get(name).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {name} missing after append")))
}

pub fn playbook_owner_set(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    person: &str,
) -> Result<PlaybookRecord> {
    let st = load_playbooks_state(store)?;
    if !st.playbooks.contains_key(playbook) {
        return fail(ErrorCode::Unknown, format!("unknown playbook '{playbook}'"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-owner-set",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

pub fn playbook_reviewer_update(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    person: &str,
    add: bool,
) -> Result<PlaybookRecord> {
    let st = load_playbooks_state(store)?;
    if !st.playbooks.contains_key(playbook) {
        return fail(ErrorCode::Unknown, format!("unknown playbook '{playbook}'"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    let kind = if add {
        "playbook-reviewer-add"
    } else {
        "playbook-reviewer-remove"
    };
    append_ledger(store, PLAYBOOKS_LOG, kind, payload, &[signer], now_ms())?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

pub fn playbook_retire(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    back: bool,
) -> Result<PlaybookRecord> {
    let st = load_playbooks_state(store)?;
    if !st.playbooks.contains_key(playbook) {
        return fail(ErrorCode::Unknown, format!("unknown playbook '{playbook}'"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("back".to_string(), Value::Bool(back));
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-retire",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

pub fn teamplace_fill(
    store: &Store,
    signer: &KeySigner,
    place: &str,
    who: &str,
) -> Result<TeamPlace> {
    let mut payload = BTreeMap::new();
    payload.insert("place".to_string(), Value::Text(place.to_string()));
    payload.insert("who".to_string(), Value::Text(who.to_string()));
    let ev = append_ledger(
        store,
        PLAYBOOKS_LOG,
        "teamplace-fill",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(TeamPlace {
        place: place.to_string(),
        who: Some(who.to_string()),
        updated_at: ev.at,
    })
}

pub fn teamplace_clear(store: &Store, signer: &KeySigner, place: &str) -> Result<TeamPlace> {
    let mut payload = BTreeMap::new();
    payload.insert("place".to_string(), Value::Text(place.to_string()));
    let ev = append_ledger(
        store,
        PLAYBOOKS_LOG,
        "teamplace-clear",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(TeamPlace {
        place: place.to_string(),
        who: None,
        updated_at: ev.at,
    })
}

pub fn playbook_reviewers_all(store: &Store, playbook: Option<&str>) -> Result<Vec<String>> {
    let st = load_playbooks_state(store)?;
    let mut set = BTreeSet::new();
    for (name, pb) in &st.playbooks {
        if playbook.is_none() || playbook == Some(name.as_str()) {
            for r in &pb.reviewers {
                set.insert(r.clone());
            }
        }
    }
    Ok(set.into_iter().collect())
}
