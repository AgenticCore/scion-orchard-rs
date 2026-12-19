use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_governance::actors::{
    actor_add, actor_define, actor_off, grant_check, grant_end, grant_give, load_actors_state,
    sign_decide, sign_list,
};
use orchard_governance::hidden::{
    hide_content, hold_end, hold_list, hold_narrow, hold_set, load_gray, purge_agree, purge_ask,
};
use orchard_governance::people::{
    builder_add, builder_set_off, hr_fact_add, load_people_state, persona_set, personas_list,
    team_add, team_member, tree_gaps, tree_set_manager, tree_set_top,
};
use orchard_governance::register::{
    load_register_state, read_tool_log, register_add_folder, register_deny, register_pick,
    register_remove, register_review, register_reviewer_set, register_undeny,
};
use orchard_governance::register_of;
use orchard_governance::rights::{
    access_check, access_set, append_access_log, read_access_log, restricted_add, restricted_list,
    restricted_remove, rights_state,
};
use orchard_governance::shares::{
    load_shares, share_ask, share_confirm, share_end, share_give, share_pass,
};
use serde_json::{json, Value as JsonValue};

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.last()).map(|s| s.as_str())
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

fn opt_list(opts: &BTreeMap<String, Vec<String>>, name: &str) -> Vec<String> {
    opts.get(name).cloned().unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub fn handle_gov<F, G>(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
    load_extra: G,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
    G: Fn(&str) -> Result<KeySigner>,
{
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(|s| s.as_str()).unwrap_or("");

    match cmd {
        "access" => handle_access(store_dir, sub, pos, opts, load_primary, load_extra),
        "restricted" => handle_restricted(store_dir, sub, pos, opts, load_primary),
        "builder" => handle_builder(store_dir, sub, pos, opts, load_primary),
        "team" => handle_team(store_dir, sub, pos, opts, load_primary),
        "tree" => handle_tree(store_dir, sub, pos, opts, load_primary),
        "hr" => handle_hr(store_dir, sub, pos, opts, load_primary),
        "persona" => handle_persona(store_dir, sub, pos, opts, load_primary),
        "share" => handle_share(store_dir, sub, pos, opts, load_primary),
        "hide" => handle_hide(store_dir, pos, opts, load_primary),
        "purge" => handle_purge(store_dir, pos, opts, load_primary),
        "hold" => handle_hold(store_dir, sub, pos, opts, load_primary),
        "actor" => handle_actor(store_dir, sub, pos, opts, load_primary),
        "grant" => handle_grant(store_dir, sub, pos, opts, load_primary),
        "sign" => handle_sign(store_dir, sub, pos, opts, load_primary),
        "register" => handle_register(store_dir, sub, pos, opts, load_primary),
        "tool" => handle_tool(store_dir, sub, opts),
        _ => fail(ErrorCode::Usage, format!("unknown governance command '{cmd}'")),
    }
}

fn handle_access<F, G>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
    load_extra: G,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
    G: Fn(&str) -> Result<KeySigner>,
{
    match sub {
        "show" | "" => {
            let store = Store::open(store_dir, true)?;
            let (is_set, mut rights, _) = rights_state(&store)?;
            let person = opt_one(opts, "person");
            if let Some(p) = person {
                rights.retain(|r| r.whom == "all" || (r.whom == "person" && r.name.as_deref() == Some(p)));
            }
            let text = if !is_set {
                "No right was set in this store yet: every live registered key reads it.".to_string()
            } else if rights.is_empty() {
                "No right stands now.".to_string()
            } else {
                rights
                    .iter()
                    .map(|r| {
                        format!(
                            "{} {}  {}  {}",
                            r.whom,
                            r.name.as_deref().unwrap_or("*"),
                            r.folder.as_deref().unwrap_or("(the whole store)"),
                            r.mode
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "set": is_set, "person": person, "rights": rights }), text, 0))
        }
        "set" => {
            let mode = pos
                .get(2)
                .map(|s| s.as_str())
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "access set <read|write|none>"))?;
            let person = opt_one(opts, "person");
            let team = opt_one(opts, "team");
            let everyone = opt_flag(opts, "everyone");
            let count = [person.is_some(), team.is_some(), everyone]
                .iter()
                .filter(|x| **x)
                .count();
            if count != 1 {
                return fail(
                    ErrorCode::Usage,
                    "say for whom the right is: --person P, --team T or --everyone (one of them)",
                );
            }
            let (whom, name) = if let Some(p) = person {
                ("person", Some(p))
            } else if let Some(t) = team {
                ("team", Some(t))
            } else {
                ("all", None)
            };
            let folder = opt_one(opts, "path");
            let reason = opt_one(opts, "reason").unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let primary = load_primary()?;
            let mut extra_signers = Vec::new();
            for also in opt_list(opts, "also") {
                extra_signers.push(load_extra(&also)?);
            }
            let mut signers: Vec<&KeySigner> = vec![&primary];
            for s in &extra_signers {
                signers.push(s);
            }
            let res = access_set(&mut store, &reg, &signers, whom, name, folder, mode, reason)?;
            let text = format!(
                "{} the right of {} {} on {}: {} (before: {}).",
                if mode == "none" { "Took away" } else { "Set" },
                res.whom,
                res.name.as_deref().unwrap_or("all builders"),
                res.folder.as_deref().unwrap_or("(the whole store)"),
                res.mode,
                res.before
            );
            Ok((json!(res), text, 0))
        }
        "check" => {
            let person = pos
                .get(2)
                .map(|s| s.as_str())
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "access check <person> [--path P]"))?;
            let path = opt_one(opts, "path");
            let store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let res = access_check(&store, &reg, person, path)?;
            if let Ok(signer) = load_primary() {
                let _ = append_access_log(&store, &signer.key_id, "check", &res.path, res.read, &res.rule);
            }
            let text = format!(
                "{} on {}: read={} write={} ({})",
                res.person,
                if res.path.is_empty() { "(store)" } else { &res.path },
                res.read,
                res.write,
                res.rule
            );
            Ok((json!(res), text, 0))
        }
        "history" => {
            let store = Store::open(store_dir, true)?;
            let (_, _, history) = rights_state(&store)?;
            let text = if history.is_empty() {
                "No access right changes yet.".to_string()
            } else {
                history
                    .iter()
                    .map(|h| {
                        format!(
                            "#{} {} {} on {} -> {} (was {})",
                            h.seq,
                            h.whom,
                            h.name.as_deref().unwrap_or("*"),
                            h.folder.as_deref().unwrap_or("(store)"),
                            h.mode,
                            h.before
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "history": history }), text, 0))
        }
        "log" => {
            let store = Store::open(store_dir, true)?;
            let after = opt_one(opts, "after")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let limit = opt_one(opts, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            let rows = read_access_log(&store, after, limit)?;
            let text = if rows.is_empty() {
                "No access log rows.".to_string()
            } else {
                rows.iter()
                    .map(|r| format!("#{} {} {} {} allowed={} ({})", r.seq, r.who, r.kind, r.path, r.allowed, r.rule))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "rows": rows }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown access subcommand '{sub}'")),
    }
}

fn handle_restricted<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let what = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let thing = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let reason = opt_one(opts, "reason").unwrap_or("restricted");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let mark = restricted_add(&mut store, &signer, what, thing, reason)?;
            let text = format!("Marked {} {} as restricted ({}).", mark.kind, mark.thing, mark.id);
            Ok((json!(mark), text, 0))
        }
        "remove" => {
            let mark_id = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let reason = opt_one(opts, "reason").unwrap_or("removed");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let mark = restricted_remove(&mut store, &signer, mark_id, reason)?;
            let text = format!("Removed restricted mark {} on {}.", mark.id, mark.thing);
            Ok((json!(mark), text, 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let all = opt_flag(opts, "all");
            let marks = restricted_list(&store, all)?;
            let text = if marks.is_empty() {
                "No restricted marks.".to_string()
            } else {
                marks
                    .iter()
                    .map(|m| format!("{}  {}  {}  active={}", m.id, m.kind, m.thing, m.active))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "marks": marks }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown restricted subcommand '{sub}'")),
    }
}

fn handle_builder<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let key_id = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            if key_id.is_empty() {
                return fail(ErrorCode::Usage, "builder add <key-id>");
            }
            let mut store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let signer = load_primary()?;
            let b = builder_add(
                &mut store,
                &reg,
                &signer,
                key_id,
                opt_one(opts, "name"),
                opt_one(opts, "email"),
                opt_one(opts, "handle"),
                opt_one(opts, "fn"),
                opt_one(opts, "manager"),
            )?;
            let text = format!("Added builder {} ({}).", b.person, b.name.as_deref().unwrap_or("-"));
            Ok((json!(b), text, 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_people_state(&store)?;
            let list: Vec<_> = st.builders.into_values().collect();
            let text = if list.is_empty() {
                "No builders registered.".to_string()
            } else {
                list.iter()
                    .map(|b| {
                        format!(
                            "{}  {}  teams={}  off={}",
                            b.person,
                            b.name.as_deref().unwrap_or("-"),
                            if b.teams.is_empty() { "-".to_string() } else { b.teams.join(",") },
                            b.off
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "builders": list }), text, 0))
        }
        "show" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_people_state(&store)?;
            let b = st.builders.get(person).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown builder {person}"))
            })?;
            let text = format!(
                "{}  name={}  teams={}  manager={}  off={}",
                b.person,
                b.name.as_deref().unwrap_or("-"),
                b.teams.join(","),
                b.manager.as_deref().unwrap_or("-"),
                b.off
            );
            Ok((json!(b), text, 0))
        }
        "off" | "on" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let b = builder_set_off(&mut store, &signer, person, sub == "off", opt_one(opts, "reason"))?;
            let text = format!("Builder {} switched {}.", b.person, if b.off { "off" } else { "on" });
            Ok((json!(b), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown builder subcommand '{sub}'")),
    }
}

fn handle_team<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    _opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let team = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let t = team_add(&store, &signer, team)?;
            Ok((json!(t), format!("Added team {}.", t.team), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_people_state(&store)?;
            let teams: Vec<_> = st.teams.into_values().collect();
            let text = if teams.is_empty() {
                "No teams.".to_string()
            } else {
                teams
                    .iter()
                    .map(|t| format!("{}  members={}", t.team, t.members.join(",")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "teams": teams }), text, 0))
        }
        "member" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let team = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let way = pos.get(4).map(|s| s.as_str()).unwrap_or("in");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let t = team_member(&store, &signer, person, team, way)?;
            Ok((json!(t), format!("Updated team {} members: {}", t.team, t.members.join(", ")), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown team subcommand '{sub}'")),
    }
}

fn handle_tree<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "show" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_people_state(&store)?;
            let builders: Vec<_> = st.builders.into_values().collect();
            let text = builders
                .iter()
                .map(|b| format!("{} -> {}", b.person, b.manager.as_deref().unwrap_or("(top)")))
                .collect::<Vec<_>>()
                .join("\n");
            Ok((json!({ "top": st.top, "builders": builders }), text, 0))
        }
        "propose" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let manager = opt_one(opts, "manager").or_else(|| pos.get(3).map(|s| s.as_str()));
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let b = tree_set_manager(&store, &signer, person, manager)?;
            Ok((json!(b), format!("Set manager of {} to {}.", b.person, b.manager.as_deref().unwrap_or("(top)")), 0))
        }
        "gaps" => {
            let store = Store::open(store_dir, true)?;
            let gaps = tree_gaps(&store)?;
            let text = if gaps.is_empty() {
                "No reporting-line gaps.".to_string()
            } else {
                gaps.join("\n")
            };
            Ok((json!({ "gaps": gaps }), text, 0))
        }
        "top" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let top = tree_set_top(&store, &signer, person)?;
            Ok((json!({ "top": top }), format!("Set tree top to {top}."), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown tree subcommand '{sub}'")),
    }
}

fn handle_hr<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "fact" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let fact = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let f = hr_fact_add(&mut store, &signer, person, fact)?;
            Ok((json!(f), format!("Recorded HR fact {} for {}.", f.id, f.person), 0))
        }
        "view" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_people_state(&store)?;
            let person = opt_one(opts, "person");
            let facts: Vec<_> = st
                .hr_facts
                .into_iter()
                .filter(|f| person.is_none() || Some(f.person.as_str()) == person)
                .collect();
            let text = if facts.is_empty() {
                "No HR facts.".to_string()
            } else {
                facts
                    .iter()
                    .map(|f| format!("{}  {}  {}", f.id, f.person, f.fact))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "facts": facts }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown hr subcommand '{sub}'")),
    }
}

fn handle_persona<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let list = personas_list(&store)?;
            let text = if list.is_empty() {
                "No personas defined.".to_string()
            } else {
                list.iter()
                    .map(|p| format!("{}  shows={}  layers={}", p.name, p.shows.join(","), p.layers.join(",")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "personas": list }), text, 0))
        }
        "show" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let list = personas_list(&store)?;
            let p = list.into_iter().find(|x| x.name == name).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown persona {name}"))
            })?;
            Ok((json!(p), format!("{}  shows={:?}  layers={:?}", p.name, p.shows, p.layers), 0))
        }
        "set" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let shows = opt_list(opts, "shows");
            let layers = opt_list(opts, "layer");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let p = persona_set(&store, &signer, name, &shows, &layers)?;
            Ok((json!(p), format!("Set persona {}.", p.name), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown persona subcommand '{sub}'")),
    }
}

fn handle_share<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "give" => {
            let to = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let point = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let until = opt_one(opts, "until").and_then(|s| s.parse::<i64>().ok());
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let s = share_give(&mut store, &signer, to, point, until, opt_one(opts, "reason"))?;
            Ok((json!(s), format!("Shared {} with {} ({}).", s.point, s.to, s.id), 0))
        }
        "list" | "inbox" | "" => {
            let store = Store::open(store_dir, true)?;
            let (mut shares, asks) = load_shares(&store)?;
            if sub == "inbox" {
                if let Ok(signer) = load_primary() {
                    let reg = register_of(&store)?;
                    let person = reg.get(&signer.key_id).map(|k| k.person.clone()).unwrap_or_default();
                    shares.retain(|s| s.to == person || s.to == signer.key_id);
                }
            }
            let text = if shares.is_empty() {
                "No shares.".to_string()
            } else {
                shares
                    .iter()
                    .map(|s| format!("{}  to={}  point={}  state={}", s.id, s.to, s.point, s.state))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "shares": shares, "asks": asks }), text, 0))
        }
        "pass" => {
            let sid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let to = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let point = pos.get(4).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let s = share_pass(&mut store, &signer, sid, to, point, opt_one(opts, "reason"))?;
            Ok((json!(s), format!("Passed share {} to {} ({}).", sid, s.to, s.id), 0))
        }
        "end" => {
            let sid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let s = share_end(&mut store, &signer, sid, opt_one(opts, "reason"))?;
            Ok((json!(s), format!("Ended share {}.", s.id), 0))
        }
        "confirm" => {
            let sid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let answer = pos.get(3).map(|s| s.as_str()).unwrap_or("yes");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let s = share_confirm(&mut store, &signer, sid, answer)?;
            Ok((json!(s), format!("Share {} {}.", s.id, s.state), 0))
        }
        "ask" => {
            let point = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let a = share_ask(&mut store, &signer, point, opt_one(opts, "reason"))?;
            Ok((json!(a), format!("Requested share for {} ({}).", a.point, a.id), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown share subcommand '{sub}'")),
    }
}

fn handle_hide<F>(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let content_id = pos.get(1).map(|s| s.as_str()).unwrap_or("");
    if content_id.is_empty() {
        let store = Store::open(store_dir, true)?;
        let list: Vec<_> = load_gray(&store)?.into_values().collect();
        let text = if list.is_empty() {
            "No hidden contents.".to_string()
        } else {
            list.iter()
                .map(|g| format!("{}  state={}  by={}", g.content, g.state, g.hidden_by))
                .collect::<Vec<_>>()
                .join("\n")
        };
        return Ok((json!({ "hidden": list }), text, 0));
    }
    let why = opt_one(opts, "reason").unwrap_or("hidden by admin");
    let mut store = Store::open(store_dir, false)?;
    let reg = register_of(&store)?;
    let admin = load_primary()?;
    let g = hide_content(&mut store, &reg, &admin, content_id, why)?;
    Ok((json!(g), format!("Hidden content {} (state: {}).", g.content, g.state), 0))
}

fn handle_purge<F>(
    store_dir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let content_id = pos.get(1).map(|s| s.as_str()).unwrap_or("");
    if content_id.is_empty() {
        return fail(ErrorCode::Usage, "purge <content-id> [--ask] [--reason R]");
    }
    let mut store = Store::open(store_dir, false)?;
    let reg = register_of(&store)?;
    let admin = load_primary()?;
    if opt_flag(opts, "ask") {
        let why = opt_one(opts, "reason").unwrap_or("purge requested");
        let g = purge_ask(&mut store, &reg, &admin, content_id, why)?;
        Ok((
            json!(g),
            format!("Purge requested for {} (ask seq {}). A second admin must agree.", g.content, g.ask_seq.unwrap_or(0)),
            0,
        ))
    } else {
        let g = purge_agree(&mut store, &reg, &admin, content_id)?;
        Ok((json!(g), format!("Purged content {}.", g.content), 0))
    }
}

fn handle_hold<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "set" => {
            let on = pos.get(2).map(|s| s.as_str()).unwrap_or("store");
            let name = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let h = hold_set(&mut store, &signer, on, name, opt_one(opts, "reason"))?;
            Ok((json!(h), format!("Set hold {} on {} {}.", h.id, h.on, h.name), 0))
        }
        "end" => {
            let hid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let h = hold_end(&mut store, &signer, hid, opt_one(opts, "reason"))?;
            Ok((json!(h), format!("Ended hold {}.", h.id), 0))
        }
        "narrow" => {
            let hid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let on = pos.get(3).map(|s| s.as_str()).unwrap_or("");
            let name = pos.get(4).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let h = hold_narrow(&mut store, &signer, hid, on, name, opt_one(opts, "reason"))?;
            Ok((json!(h), format!("Narrowed hold {} to {} {}.", h.id, h.on, h.name), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let holds = hold_list(&store, opt_flag(opts, "all"))?;
            let text = if holds.is_empty() {
                "No active holds.".to_string()
            } else {
                holds
                    .iter()
                    .map(|h| format!("{}  on={}  {}  active={}", h.id, h.on, h.name, h.active))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "holds": holds }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown hold subcommand '{sub}'")),
    }
}

fn handle_actor<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "define" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let def = actor_define(&mut store, &signer, name, opt_one(opts, "reason"))?;
            Ok((json!(def), format!("Defined AI actor role '{}' ({}).", def.name, def.id), 0))
        }
        "add" => {
            let key_id = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let def = opt_one(opts, "as").unwrap_or("");
            if key_id.is_empty() || def.is_empty() {
                return fail(ErrorCode::Usage, "actor add <key-id> --as <definition>");
            }
            let mut store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let signer = load_primary()?;
            let a = actor_add(&mut store, &reg, &signer, key_id, def, opt_one(opts, "reason"))?;
            Ok((json!(a), format!("Added AI actor {} as '{}' for {}.", a.id, a.name, a.person), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_actors_state(&store)?;
            let actors: Vec<_> = st.actors.into_values().collect();
            let defs: Vec<_> = st.defs.into_values().collect();
            let text = if actors.is_empty() {
                "No AI actors registered.".to_string()
            } else {
                actors
                    .iter()
                    .map(|a| format!("{}  {}  person={}  state={}", a.id, a.name, a.person, a.state))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "actors": actors, "defs": defs }), text, 0))
        }
        "show" => {
            let actor = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_actors_state(&store)?;
            let a = st
                .actors
                .values()
                .find(|x| x.id == actor || x.name == actor)
                .ok_or_else(|| {
                    orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown actor {actor}"))
                })?;
            Ok((json!(a), format!("{}  {}  person={}  state={}  line={}", a.id, a.name, a.person, a.state, a.line), 0))
        }
        "off" => {
            let actor = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let a = actor_off(&mut store, &signer, actor, opt_one(opts, "reason"))?;
            Ok((json!(a), format!("Switched off AI actor {}.", a.id), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown actor subcommand '{sub}'")),
    }
}

fn handle_grant<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "give" => {
            let actor = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let minutes = opt_one(opts, "minutes")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(60);
            let scope = opt_list(opts, "scope");
            let folders = if scope.is_empty() { None } else { Some(scope) };
            let points = opt_list(opts, "exact");
            let item = opt_one(opts, "item").map(|s| s.to_string());
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let g = grant_give(&store, &signer, actor, minutes, folders, points, item)?;
            Ok((json!(g), format!("Granted {} to actor {} for {}m.", g.id, g.actor, minutes), 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_actors_state(&store)?;
            let include_ended = opt_flag(opts, "ended");
            let grants: Vec<_> = st
                .grants
                .into_values()
                .filter(|g| include_ended || !g.ended)
                .collect();
            let text = if grants.is_empty() {
                "No live grants.".to_string()
            } else {
                grants
                    .iter()
                    .map(|g| format!("{}  actor={}  ended={}", g.id, g.actor, g.ended))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "grants": grants }), text, 0))
        }
        "end" => {
            let gid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let g = grant_end(&store, &signer, gid)?;
            Ok((json!(g), format!("Ended grant {}.", g.id), 0))
        }
        "check" => {
            let path = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let signer = load_primary()?;
            let res = grant_check(&store, &reg, &signer.key_id, path)?;
            let _ = append_access_log(&store, &signer.key_id, "grant-check", path, res.allowed, &res.rule);
            Ok((json!(res), format!("{} on {}: allowed={} ({})", res.key, res.path, res.allowed, res.rule), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown grant subcommand '{sub}'")),
    }
}

fn handle_sign<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let list = sign_list(&store)?;
            let text = if list.is_empty() {
                "No offers waiting for signature.".to_string()
            } else {
                list.iter()
                    .map(|o| format!("{}  state={}  sig={}", o.proposal, o.state, o.signature))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "offers": list }), text, 0))
        }
        "show" => {
            let prop = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let list = sign_list(&store)?;
            let o = list.into_iter().find(|x| x.proposal == prop).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown offer {prop}"))
            })?;
            Ok((json!(o), format!("{}  state={}  sig={}", o.proposal, o.state, o.signature), 0))
        }
        "refuse" => {
            let prop = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let o = sign_decide(&mut store, &signer, prop, "no", opt_one(opts, "reason"))?;
            Ok((json!(o), format!("Refused {}.", o.proposal), 0))
        }
        "tries" => {
            let prop = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let tries = opt_one(opts, "tries").and_then(|s| s.parse::<i64>().ok()).unwrap_or(3);
            Ok((json!({ "proposal": prop, "tries": tries }), format!("Offer limit for {prop}: {tries}."), 0))
        }
        proposal_id => {
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let o = sign_decide(&mut store, &signer, proposal_id, "yes", opt_one(opts, "reason"))?;
            Ok((json!(o), format!("Signed {}.", o.proposal), 0))
        }
    }
}

fn handle_register<F>(
    store_dir: &Path,
    sub: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    match sub {
        "add" => {
            let folder = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let entry_type = opt_one(opts, "type").unwrap_or("skill");
            let version = opt_one(opts, "version").unwrap_or("1.0.0");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = register_add_folder(&mut store, &signer, Path::new(folder), entry_type, version)?;
            Ok((json!(e), format!("Proposed {} {} ({}) [{}].", e.entry_type, e.name, e.id, e.state), 0))
        }
        "review" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let approve = !opt_flag(opts, "no");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = register_review(&mut store, &signer, eid, approve, opt_one(opts, "reason"))?;
            Ok((json!(e), format!("Register entry {} -> {}.", e.id, e.state), 0))
        }
        "reviewers" => {
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let list: Vec<_> = st.reviewers.into_iter().collect();
            let text = if list.is_empty() { "No register reviewers.".to_string() } else { list.join("\n") };
            Ok((json!({ "reviewers": list }), text, 0))
        }
        "reviewer-give" | "reviewer-take" => {
            let person = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let list = register_reviewer_set(&store, &signer, person, sub == "reviewer-give")?;
            Ok((json!({ "reviewers": list }), format!("Reviewers: {}", list.join(", ")), 0))
        }
        "waiting" | "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let type_filter = opt_one(opts, "type");
            let state_filter = if sub == "waiting" { Some("waiting") } else { opt_one(opts, "state") };
            let list: Vec<_> = st
                .entries
                .into_values()
                .filter(|e| type_filter.is_none() || Some(e.entry_type.as_str()) == type_filter)
                .filter(|e| state_filter.is_none() || Some(e.state.as_str()) == state_filter)
                .collect();
            let text = if list.is_empty() {
                "No register entries.".to_string()
            } else {
                list.iter()
                    .map(|e| format!("{}  {}  {}@{}  {}  denied={}", e.id, e.entry_type, e.name, e.version, e.state, e.denied))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "entries": list }), text, 0))
        }
        "show" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let e = st.entries.values().find(|x| x.id == eid || x.name == eid).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown register entry {eid}"))
            })?;
            Ok((json!(e), format!("{}  {} {}@{}  state={}  hash={}", e.id, e.entry_type, e.name, e.version, e.state, e.content_hash), 0))
        }
        "deny" => {
            let name = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let b = register_deny(&mut store, &signer, name, opt_one(opts, "hash"), opt_one(opts, "reason"))?;
            Ok((json!(b), format!("Added deny block {} for '{}'.", b.id, b.name), 0))
        }
        "undeny" => {
            let bid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let mut store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let b = register_undeny(&mut store, &signer, bid, opt_one(opts, "reason"))?;
            Ok((json!(b), format!("Lifted deny block {}.", b.id), 0))
        }
        "denied" => {
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let list: Vec<_> = st.blocks.into_values().filter(|b| b.active).collect();
            let text = if list.is_empty() {
                "No active deny blocks.".to_string()
            } else {
                list.iter()
                    .map(|b| format!("{}  {}", b.id, b.name))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "blocks": list }), text, 0))
        }
        "allow" | "take" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let reg = register_of(&store)?;
            let signer = load_primary()?;
            let person = opt_one(opts, "person")
                .map(|s| s.to_string())
                .or_else(|| reg.get(&signer.key_id).map(|k| k.person.clone()))
                .unwrap_or_else(|| signer.key_id.clone());
            let p = register_pick(&store, &signer, eid, &person, sub == "allow")?;
            Ok((json!(p), format!("Register pick {} for {}: allowed={}.", p.entry, p.person, p.allowed), 0))
        }
        "picks" => {
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let person = opt_one(opts, "person");
            let list: Vec<_> = st
                .picks
                .into_values()
                .filter(|p| p.allowed && (person.is_none() || Some(p.person.as_str()) == person))
                .collect();
            let text = if list.is_empty() {
                "No register picks.".to_string()
            } else {
                list.iter()
                    .map(|p| format!("{}  person={}", p.entry, p.person))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "picks": list }), text, 0))
        }
        "check" => {
            let target = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let hash_q = opt_one(opts, "hash");
            let store = Store::open(store_dir, true)?;
            let st = load_register_state(&store)?;
            let entry = st.entries.values().find(|e| {
                e.id == target
                    || e.name == target
                    || hash_q.map(|h| e.content_hash == h).unwrap_or(false)
            });
            let (ok, reason) = match entry {
                None => (false, "not-registered"),
                Some(e) if e.denied => (false, "denied"),
                Some(e) if e.removed => (false, "removed"),
                Some(e) if e.state != "approved" => (false, "not-approved"),
                Some(_) => (true, "approved"),
            };
            Ok((json!({ "ok": ok, "reason": reason, "entry": entry }), format!("check {target}: ok={ok} ({reason})"), 0))
        }
        "remove" => {
            let eid = pos.get(2).map(|s| s.as_str()).unwrap_or("");
            let store = Store::open(store_dir, false)?;
            let signer = load_primary()?;
            let e = register_remove(&store, &signer, eid)?;
            Ok((json!(e), format!("Removed register entry {}.", e.id), 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown register subcommand '{sub}'")),
    }
}

fn handle_tool(
    store_dir: &Path,
    sub: &str,
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    match sub {
        "log" | "" => {
            let store = Store::open(store_dir, true)?;
            let after = opt_one(opts, "after").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            let limit = opt_one(opts, "limit").and_then(|s| s.parse::<usize>().ok()).unwrap_or(100);
            let rows = read_tool_log(&store, after, limit)?;
            let text = if rows.is_empty() {
                "No tool log rows.".to_string()
            } else {
                rows.iter()
                    .map(|r| format!("#{} {} {} ok={} {}", r.seq, r.who, r.tool, r.ok, r.detail))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "rows": rows }), text, 0))
        }
        _ => fail(ErrorCode::Usage, format!("unknown tool subcommand '{sub}'")),
    }
}
