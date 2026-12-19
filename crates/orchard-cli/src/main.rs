use chrono::{DateTime, Utc};
use orchard_core::enc::Value as EncValue;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::{key_file_of, load_key_file, save_key_file, KeySigner};
use orchard_core::rulebook::{default_rules, load_checked_rules, set_rules};
use orchard_core::store::{Store, CLASSES};
use orchard_governance::register_of;
mod gov_cmds;
mod graph_cmds;
mod net_cmds;
mod vcs_cmds;
mod work_cmds;
use orchard_vcs::backup::{backup_store, restore_store};
use orchard_vcs::verify::{export_anchors, verify_against_anchors, verify_store, AnchorSnapshot};
use orchard_vcs::work::{
    checkout_folder, diff_versions, folder_status, history_of, read_folder, redo_line,
    undo_line,
};
use serde_json::{json, Value as JsonValue};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

struct GlobalOpts {
    store: Option<PathBuf>,
    folder: Option<PathBuf>,
    keys: Option<PathBuf>,
    key: Option<String>,
    json: bool,
    help: bool,
    debug: bool,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return "-".to_string();
    }
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map_or_else(|| "-".to_string(), |dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
}

fn default_keys_dir() -> PathBuf {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".orchard").join("keys")
}

fn resolve_store_dir(g: &GlobalOpts) -> Result<PathBuf> {
    if let Some(ref p) = g.store {
        return Ok(p.clone());
    }
    if let Ok(v) = env::var("ORCHARD_STORE") {
        if !v.is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    fail(
        ErrorCode::Usage,
        "a store folder is needed (--store or ORCHARD_STORE)",
    )
}

fn resolve_folder_dir(g: &GlobalOpts) -> PathBuf {
    if let Some(ref p) = g.folder {
        return p.clone();
    }
    if let Ok(v) = env::var("ORCHARD_FOLDER") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn resolve_keys_dir(g: &GlobalOpts) -> PathBuf {
    if let Some(ref p) = g.keys {
        return p.clone();
    }
    if let Ok(v) = env::var("ORCHARD_KEYS") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    default_keys_dir()
}

fn resolve_key_name(g: &GlobalOpts) -> Result<String> {
    if let Some(ref k) = g.key {
        return Ok(k.clone());
    }
    if let Ok(v) = env::var("ORCHARD_KEY") {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    fail(
        ErrorCode::Usage,
        "a key name is needed (--key or ORCHARD_KEY)",
    )
}

fn load_named_signer(g: &GlobalOpts, key_name: &str, not_inside: &[&Path]) -> Result<KeySigner> {
    let keys_dir = resolve_keys_dir(g);
    let key_path = if key_name.ends_with(".pem") && Path::new(key_name).exists() {
        PathBuf::from(key_name)
    } else {
        key_file_of(&keys_dir, key_name)?
    };
    let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
    load_key_file(&key_path, pass.as_deref(), not_inside)
}

fn load_signer(g: &GlobalOpts, not_inside: &[&Path]) -> Result<KeySigner> {
    let keys_dir = resolve_keys_dir(g);
    let key_name = resolve_key_name(g)?;
    let key_path = if key_name.ends_with(".pem") && Path::new(&key_name).exists() {
        PathBuf::from(&key_name)
    } else {
        key_file_of(&keys_dir, &key_name)?
    };
    let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
    load_key_file(&key_path, pass.as_deref(), not_inside)
}

fn enc_to_json(v: &EncValue) -> JsonValue {
    match v {
        EncValue::Null => JsonValue::Null,
        EncValue::Bool(b) => JsonValue::Bool(*b),
        EncValue::Int(n) => json!(n),
        EncValue::Bytes(b) => json!(hex::encode(b)),
        EncValue::Text(s) => json!(s),
        EncValue::List(l) => JsonValue::Array(l.iter().map(enc_to_json).collect()),
        EncValue::Map(m) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in m {
                obj.insert(k.clone(), enc_to_json(val));
            }
            JsonValue::Object(obj)
        }
    }
}

fn parse_rule_value(key: &str, raw: &str) -> Result<EncValue> {
    let defaults = default_rules();
    match defaults.get(key) {
        Some(EncValue::Bool(_)) => match raw {
            "true" | "yes" | "1" => Ok(EncValue::Bool(true)),
            "false" | "no" | "0" => Ok(EncValue::Bool(false)),
            _ => fail(ErrorCode::Usage, format!("{key} takes true or false")),
        },
        Some(EncValue::Int(_)) => raw
            .parse::<i64>()
            .map(EncValue::Int)
            .map_err(|_| OrchardError::new(ErrorCode::Usage, format!("{key} takes a whole number"))),
        Some(EncValue::List(_)) => {
            if raw.is_empty() {
                Ok(EncValue::List(vec![]))
            } else {
                let mut items: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                items.sort();
                items.dedup();
                Ok(EncValue::List(items.into_iter().map(EncValue::Text).collect()))
            }
        }
        Some(EncValue::Text(_)) => Ok(EncValue::Text(raw.to_string())),
        _ => fail(ErrorCode::Usage, format!("the rule book has no setting \"{key}\"")),
    }
}

type ParsedCli = (GlobalOpts, Vec<String>, BTreeMap<String, Vec<String>>);

fn parse_cli(raw_args: &[String]) -> Result<ParsedCli> {
    let mut g = GlobalOpts {
        store: None,
        folder: None,
        keys: None,
        key: None,
        json: false,
        help: false,
        debug: env::var("ORCHARD_DEBUG").is_ok_and(|v| v == "1"),
    };
    let mut positional: Vec<String> = Vec::new();
    let mut opts: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, inline_val) = match rest.find('=') {
                Some(idx) => (&rest[..idx], Some(rest[idx + 1..].to_string())),
                None => (rest, None),
            };
            match name {
                "json" => g.json = true,
                "help" => g.help = true,
                "debug" => g.debug = true,
                "store" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.store = Some(PathBuf::from(val));
                }
                "folder" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.folder = Some(PathBuf::from(val));
                }
                "keys" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.keys = Some(PathBuf::from(val));
                }
                "key" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.key = Some(val);
                }
                "deep" | "quick" | "force" | "with-vault" | "detail" | "loose" | "inward"
                | "everyone" | "all" | "ended" | "ask" | "no" | "yes" | "worked"
                | "changed" | "obstacle" | "open" | "dropped" | "met" | "not-met"
                | "off" | "back" | "seal" | "fix" | "retry" | "no-text" | "latest" | "history" => {
                    opts.entry(name.to_string())
                        .or_default()
                        .push("true".to_string());
                }
                _ => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    opts.entry(name.to_string()).or_default().push(val);
                }
            }
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    Ok((g, positional, opts))
}

fn take_val(
    name: &str,
    inline: Option<String>,
    args: &[String],
    i: &mut usize,
) -> Result<String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    if *i + 1 >= args.len() {
        return fail(ErrorCode::Usage, format!("--{name} needs a value"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

fn print_help() -> (JsonValue, String) {
    let text = [
        "scion-orchard (native Rust) — one store for files, full history, governance, and knowledge graph",
        "",
        "Core & Working Folder:",
        "  init --name NAME --class code|internal|notes",
        "  key make|show|list|add|revoke|spare",
        "  rules [set KEY VAL]",
        "  read [--line L] --reason TEXT",
        "  checkout [VERSION] [--folder F] [--force]",
        "  status | history | diff | undo | redo",
        "  blame <path> | shelf save|list|apply|drop | bisect start|good|bad|status|reset",
        "  propose [list] | vote <id> --yes|--no | review <id> | verify | backup | restore | repair plan",
        "",
        "Knowledge Graph, Notes & Search:",
        "  graph build|rebuild|status|measure",
        "  search <query> | explain <piece> | trace <piece> | affected <piece> | impact <change> | context <piece>",
        "  note links|stale|search | tag add|remove|list|find | file words <path>",
        "",
        "Governance, Access & AI Actors:",
        "  access set|check|list|log | restricted add|remove|list | builder|team|tree|hr|persona",
        "  share make|open|list|end | hide <id> | purge <id> [--ask] | hold set|narrow|end|list",
        "  actor define|add|off|list | grant give|end|check|list | sign list|decide | register",
        "",
        "Playbooks, Runs & Workspace:",
        "  playbook | teamplace | run | decision | lesson | piece | judge | artifact",
        "  session event|list | workspace | memory",
        "",
        "MCP, Network Sync, Git, CI, Brain & MyFiles:",
        "  tools list|serve | server start|status|limits | remote add|list|remove",
        "  clone <src> <into> | fetch | push | sync [status] | cache | seed",
        "  git import|compare|commit|map|bundle | ci changes|export|fetch|record|results",
        "  brain explain|context | store links | myfiles [open|add]",
        "",
        "Global Options:",
        "  --store DIR   --folder DIR   --keys DIR   --key NAME   --json   --debug   --help",
    ]
    .join("\n");
    (json!({ "ok": true, "help": text }), text)
}

fn dispatch(
    g: &GlobalOpts,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String)> {
    if g.help || pos.is_empty() || pos[0] == "help" {
        return Ok(print_help());
    }

    match pos[0].as_str() {
        "init" => {
            let store_dir = resolve_store_dir(g)?;
            let name = opt_one(opts, "name")
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "--name is required"))?;
            let cls = opt_one(opts, "class")
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "--class is required"))?;
            if !CLASSES.contains(&cls) {
                return fail(
                    ErrorCode::Usage,
                    format!("--class is one of: {}", CLASSES.join(", ")),
                );
            }
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::init(&store_dir, name, cls, &signer.public_key, now_ms())?;
            let json_out = json!({
                "store": store_dir.display().to_string(),
                "id": store.id,
                "name": name,
                "class": cls,
                "owner": signer.key_id,
            });
            let text_out = format!(
                "Made the store \"{name}\" (class {cls}) in {}.\nIts id: {}\nIts owner is your key {}.",
                store_dir.display(),
                store.id,
                signer.key_id
            );
            Ok((json_out, text_out))
        }
        "key" => {
            let sub = pos.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "make" => {
                    let name = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key make needs NAME"))?;
                    let keys_dir = resolve_keys_dir(g);
                    let signer = KeySigner::generate();
                    let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
                    let file = save_key_file(&keys_dir, name, &signer, pass.as_deref())?;
                    let json_out = json!({
                        "name": name,
                        "id": signer.key_id,
                        "publicKey": hex::encode(signer.public_key),
                        "file": file.display().to_string(),
                    });
                    let text_out = format!(
                        "Made key \"{name}\" ({}) in {}.",
                        signer.key_id,
                        file.display()
                    );
                    Ok((json_out, text_out))
                }
                "show" => {
                    let keys_dir = resolve_keys_dir(g);
                    let name = match pos.get(2) {
                        Some(n) => n.clone(),
                        None => resolve_key_name(g)?,
                    };
                    let file = key_file_of(&keys_dir, &name)?;
                    let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
                    let signer = load_key_file(&file, pass.as_deref(), &[])?;
                    let json_out = json!({
                        "name": name,
                        "id": signer.key_id,
                        "publicKey": hex::encode(signer.public_key),
                        "file": file.display().to_string(),
                    });
                    let text_out = format!(
                        "Key \"{name}\": {}\nPublic key: {}\nFile: {}",
                        signer.key_id,
                        hex::encode(signer.public_key),
                        file.display()
                    );
                    Ok((json_out, text_out))
                }
                "list" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, true)?;
                    let reg = register_of(&store)?;
                    let mut list = Vec::new();
                    let mut lines = Vec::new();
                    for k in reg.keys.values() {
                        list.push(json!({
                            "id": k.id,
                            "name": k.name,
                            "kind": k.kind,
                            "person": k.person,
                            "roles": k.roles,
                            "rights": k.rights,
                            "revoked": k.revoked,
                        }));
                        lines.push(format!(
                            "{}  {} ({}, person: {}, roles: [{}])",
                            k.id,
                            k.name,
                            k.kind,
                            k.person,
                            k.roles.join(", ")
                        ));
                    }
                    Ok((json!({ "keys": list }), lines.join("\n")))
                }
                "add" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key add needs KEY_NAME_OR_ID"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let keys_dir = resolve_keys_dir(g);
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    // Resolve target public key bytes from hex or key file in keys_dir
                    let pub_bytes: Vec<u8> = if target.len() == 64 && target.chars().all(|c| c.is_ascii_hexdigit()) {
                        hex::decode(target).map_err(|e| OrchardError::new(ErrorCode::Usage, e.to_string()))?
                    } else if let Ok(kfile) = key_file_of(&keys_dir, target) {
                        if kfile.exists() {
                            let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
                            load_key_file(&kfile, pass.as_deref(), &[])?.public_key.to_vec()
                        } else {
                            // Search keys_dir for matching y_... key id
                            let mut found = None;
                            if let Ok(rd) = std::fs::read_dir(&keys_dir) {
                                let pass = env::var("ORCHARD_KEY_PASSPHRASE").ok();
                                for ent in rd.flatten() {
                                    if ent.path().extension().and_then(|x| x.to_str()) == Some("pem") {
                                        if let Ok(ks) = load_key_file(&ent.path(), pass.as_deref(), &[]) {
                                            if ks.key_id == *target {
                                                found = Some(ks.public_key.to_vec());
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            found.ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("cannot find key {target} in {}", keys_dir.display())))?
                        }
                    } else {
                        return fail(ErrorCode::Unknown, format!("cannot resolve key {target}"));
                    };
                    let key_id = orchard_core::keys::key_id_of(&pub_bytes)?;
                    let label = opt_one(opts, "name").unwrap_or("key").to_string();
                    let person = opt_one(opts, "person")
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| orchard_governance::people::person_word_of(&key_id));
                    let kind = opt_one(opts, "kind").unwrap_or("person").to_string();
                    let mut roles: Vec<String> = opts.get("role").cloned().unwrap_or_default();
                    roles.sort();
                    roles.dedup();
                    let mut rights: Vec<String> = opts.get("right").cloned().unwrap_or_default();
                    rights.sort();
                    rights.dedup();
                    let reg = register_of(&store)?;
                    let seq = if reg.get(&key_id).is_some() {
                        let mut body = BTreeMap::new();
                        body.insert(
                            "id".to_string(),
                            EncValue::Bytes(orchard_core::hash::id_to_bytes(
                                &key_id,
                                Some(orchard_core::hash::Domain::Key),
                            )?),
                        );
                        body.insert(
                            "roles".to_string(),
                            EncValue::List(roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert(
                            "rights".to_string(),
                            EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        orchard_core::registry::append_key_event(
                            &store.records,
                            &store.id,
                            &owner,
                            "set",
                            body,
                            now_ms(),
                        )?
                    } else {
                        let mut body = BTreeMap::new();
                        body.insert("key".to_string(), EncValue::Bytes(pub_bytes));
                        body.insert("name".to_string(), EncValue::Text(label.clone()));
                        body.insert("person".to_string(), EncValue::Text(person.clone()));
                        body.insert("kind".to_string(), EncValue::Text(kind.clone()));
                        body.insert(
                            "roles".to_string(),
                            EncValue::List(roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert(
                            "rights".to_string(),
                            EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert("vault".to_string(), EncValue::Null);
                        orchard_core::registry::append_key_event(
                            &store.records,
                            &store.id,
                            &owner,
                            "add",
                            body,
                            now_ms(),
                        )?
                    };
                    store.records.settle()?;
                    let json_out = json!({
                        "seq": seq,
                        "id": key_id,
                        "name": label,
                        "person": person,
                        "kind": kind,
                        "roles": roles,
                    });
                    let text_out = format!("Added key {key_id} ({label}, person {person}, kind {kind}).");
                    Ok((json_out, text_out))
                }
                _ => fail(ErrorCode::Usage, "unknown key subcommand (use make, show, list, add)"),
            }
        }
        "rules" => {
            let sub = pos.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "show" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, true)?;
                    let reg = register_of(&store)?;
                    let rules = load_checked_rules(&store.records, &store.id, &reg)?;
                    let mut obj = serde_json::Map::new();
                    let mut lines = Vec::new();
                    obj.insert("store.class".into(), json!(store.genesis.cls));
                    lines.push(format!("store.class: {}", store.genesis.cls));
                    for (k, v) in &rules {
                        let jv = enc_to_json(v);
                        lines.push(format!("{k}: {jv}"));
                        obj.insert(k.clone(), jv);
                    }
                    Ok((JsonValue::Object(obj), lines.join("\n")))
                }
                "set" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, false)?;
                    let signer = load_signer(g, &[store_dir.as_path()])?;
                    let reg = register_of(&store)?;
                    let mut updates = BTreeMap::new();
                    for item in &pos[2..] {
                        let Some(eq) = item.find('=') else {
                            return fail(ErrorCode::Usage, format!("expected KEY=VALUE, got \"{item}\""));
                        };
                        let k = item[..eq].to_string();
                        let v = parse_rule_value(&k, &item[eq + 1..])?;
                        updates.insert(k, v);
                    }
                    if updates.is_empty() {
                        return fail(ErrorCode::Usage, "rules set needs at least one KEY=VALUE");
                    }
                    let merged =
                        set_rules(&store.records, &store.id, &reg, &signer, updates, now_ms())?;
                    let mut obj = serde_json::Map::new();
                    for (k, v) in &merged {
                        obj.insert(k.clone(), enc_to_json(v));
                    }
                    Ok((
                        json!({ "ok": true, "rules": obj }),
                        "Updated the rule book.".to_string(),
                    ))
                }
                _ => fail(ErrorCode::Usage, "unknown rules subcommand (use show, set)"),
            }
        }
        "read" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let reason = opt_one(opts, "reason")
                .ok_or_else(|| OrchardError::new(ErrorCode::NoReason, "the change gives no reason"))?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path(), folder.as_path()])?;
            let mut store = Store::open(&store_dir, false)?;
            let res = read_folder(&mut store, &folder, line, reason, &signer, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let mut text = format!(
                "Landed as {} on \"{}\" (+{} ~{} -{}).",
                res.change, res.line, res.added, res.changed, res.deleted
            );
            if !res.masked.is_empty() {
                text.push_str(&format!("\nMasked secrets in: {}", res.masked.join(", ")));
            }
            Ok((json_out, text))
        }
        "checkout" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let target = pos
                .get(1)
                .map(String::as_str)
                .or_else(|| opt_one(opts, "line"))
                .unwrap_or("main");
            let force = opt_flag(opts, "force");
            let store = Store::open(&store_dir, true)?;
            let res = checkout_folder(&store, &folder, target, force)?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Checked out {} ({}) into {}: {} written, {} removed.",
                res.line,
                res.change,
                folder.display(),
                res.written,
                res.removed
            );
            Ok((json_out, text))
        }
        "status" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let line = opt_one(opts, "line");
            let store = Store::open(&store_dir, true)?;
            let res = folder_status(&store, &folder, line)?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = if res.clean {
                "Clean: no uncommitted changes.".to_string()
            } else {
                let mut lines = Vec::new();
                for p in &res.added {
                    lines.push(format!("A  {p}"));
                }
                for p in &res.changed {
                    lines.push(format!("M  {p}"));
                }
                for p in &res.deleted {
                    lines.push(format!("D  {p}"));
                }
                lines.join("\n")
            };
            Ok((json_out, text))
        }
        "history" => {
            let store_dir = resolve_store_dir(g)?;
            let target = opt_one(opts, "at")
                .or_else(|| opt_one(opts, "line"))
                .unwrap_or("main");
            let limit = opt_one(opts, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let store = Store::open(&store_dir, true)?;
            let entries = history_of(&store, target, limit)?;
            let json_out = json!({ "changes": entries });
            let lines: Vec<String> = entries
                .iter()
                .map(|e| {
                    format!(
                        "{}  {}  {}  {}",
                        e.change,
                        format_time(e.time),
                        e.person,
                        e.reason.lines().next().unwrap_or("")
                    )
                })
                .collect();
            Ok((json_out, lines.join("\n")))
        }
        "diff" => {
            let store_dir = resolve_store_dir(g)?;
            let from_ref = opt_one(opts, "from");
            let to_ref = opt_one(opts, "to").unwrap_or("main");
            let store = Store::open(&store_dir, true)?;
            let diffs = diff_versions(&store, from_ref, to_ref)?;
            let json_out = json!({ "files": diffs });
            let text = diffs
                .iter()
                .map(|d| d.patch.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            Ok((json_out, text))
        }
        "undo" => {
            let store_dir = resolve_store_dir(g)?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::open(&store_dir, false)?;
            let res = undo_line(&store, line, &signer, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!("Undid \"{}\" from {} to {}.", res.line, res.from, res.to);
            Ok((json_out, text))
        }
        "redo" => {
            let store_dir = resolve_store_dir(g)?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::open(&store_dir, false)?;
            let res = redo_line(&store, line, &signer, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!("Redid \"{}\" from {} to {}.", res.line, res.from, res.to);
            Ok((json_out, text))
        }
        "verify" => {
            let store_dir = resolve_store_dir(g)?;
            let deep = !opt_flag(opts, "quick");
            let store = Store::open(&store_dir, true)?;
            let mut report = verify_store(&store, deep)?;
            if let Some(anchor_path) = opt_one(opts, "anchors").or_else(|| opt_one(opts, "copy")) {
                let raw = std::fs::read_to_string(anchor_path).map_err(|e| {
                    OrchardError::new(ErrorCode::BadPath, format!("cannot read anchors file {anchor_path}: {e}"))
                })?;
                let snap: AnchorSnapshot = serde_json::from_str(&raw).map_err(|e| {
                    OrchardError::new(ErrorCode::Damaged, format!("invalid anchors JSON: {e}"))
                })?;
                let aprobs = verify_against_anchors(&store, &snap)?;
                if !aprobs.is_empty() {
                    report.problems.extend(aprobs);
                    report.ok = false;
                }
            }
            if let Some(export_path) = opt_one(opts, "export-anchors") {
                let snap = export_anchors(&store)?;
                let body = serde_json::to_string_pretty(&snap)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                std::fs::write(export_path, body).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot write anchors file {export_path}: {e}"))
                })?;
            }
            let json_out = serde_json::to_value(&report)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = if report.ok {
                format!(
                    "OK: {} changes, {} moves, {} refs, {} contents verified.",
                    report.counts.changes,
                    report.counts.moves,
                    report.counts.refs,
                    report.counts.contents
                )
            } else {
                format!("DAMAGED:\n{}", report.problems.join("\n"))
            };
            if !report.ok {
                return Err(OrchardError::with_detail(
                    ErrorCode::Damaged,
                    text,
                    json_out,
                ));
            }
            Ok((json_out, text))
        }
        "backup" => {
            let store_dir = resolve_store_dir(g)?;
            let dest = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "backup needs DEST folder"))?;
            let store = Store::open(&store_dir, false)?;
            let res = backup_store(&store, Path::new(dest))?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Backed up store {} to {} ({} files, {} bytes).",
                res.store, res.dest, res.files, res.bytes
            );
            Ok((json_out, text))
        }
        "restore" => {
            let src = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "restore needs SRC DEST"))?;
            let dest = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "restore needs SRC DEST"))?;
            let res = restore_store(Path::new(src), Path::new(dest))?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Restored and verified store {} into {} ({} files, {} bytes).",
                res.store, res.dest, res.files, res.bytes
            );
            Ok((json_out, text))
        }
        other => fail(ErrorCode::Usage, format!("unknown command \"{other}\"")),
    }
}

fn dispatch_with_exit(
    g: &GlobalOpts,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    if !g.help && !pos.is_empty() {
        match pos[0].as_str() {
            "graph" => {
                let sdir = resolve_store_dir(g).ok();
                return graph_cmds::handle_graph(sdir.as_deref(), pos, opts);
            }
            "search" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_search(&sdir, pos, opts);
            }
            "explain" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_explain(&sdir, pos, opts);
            }
            "trace" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_trace(&sdir, pos, opts);
            }
            "affected" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_affected(&sdir, pos, opts);
            }
            "impact" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_impact(&sdir, pos, opts);
            }
            "context" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_context(&sdir, pos, opts);
            }
            "note" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_note(&sdir, pos, opts);
            }
            "tag" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let signer_fn = || load_signer(g, &[&sdir, &fdir]);
                return graph_cmds::handle_tag(&sdir, &fdir, pos, opts, signer_fn, now_ms());
            }
            "file" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_file(&sdir, pos, opts);
            }
            "access" | "restricted" | "builder" | "team" | "tree" | "hr" | "persona"
            | "share" | "hide" | "purge" | "hold" | "actor" | "grant" | "sign"
            | "register" | "tool" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                let extra = |name: &str| load_named_signer(g, name, &[&sdir, &fdir]);
                return gov_cmds::handle_gov(&sdir, pos, opts, primary, extra);
            }
            "playbook" | "teamplace" | "run" | "decision" | "lesson" | "piece"
            | "judge" | "artifact" | "session" | "workspace" | "memory" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                return work_cmds::handle_work(&sdir, pos, opts, primary);
            }
            "blame" | "shelf" | "bisect" | "propose" | "vote" | "review" | "repair" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                return vcs_cmds::handle_vcs_advanced(&sdir, &fdir, pos, opts, primary);
            }
            "tools" | "server" | "remote" | "clone" | "fetch" | "push" | "sync"
            | "cache" | "seed" | "git" | "ci" | "brain" | "store" | "myfiles" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                return net_cmds::handle_net(&sdir, pos, opts, primary);
            }
            _ => {}
        }
    }
    let (j, t) = dispatch(g, pos, opts)?;
    Ok((j, t, 0))
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (g, pos, opts) = match parse_cli(&raw_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e.to_cli_text());
            return ExitCode::from(e.exit_code() as u8);
        }
    };

    if g.debug {
        env::set_var("ORCHARD_DEBUG", "1");
    }
    let write_stdout = |s: &str| {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        if let Err(err) = writeln!(out, "{s}") {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr().lock(), "stdout write error: {err}");
            }
        }
    };

    match dispatch_with_exit(&g, &pos, &opts) {
        Ok((json_val, text_val, exit_code)) => {
            if g.json {
                let s = serde_json::to_string_pretty(&json_val).unwrap_or_else(|_| "{}".to_string());
                write_stdout(&s);
            } else if !text_val.is_empty() {
                write_stdout(&text_val);
            }
            ExitCode::from(exit_code)
        }
        Err(e) => {
            if g.json {
                let s = serde_json::to_string_pretty(&e.to_json())
                    .unwrap_or_else(|_| "{}".to_string());
                write_stdout(&s);
            } else {
                eprint!("{}", e.to_cli_text());
                if g.debug {
                    eprintln!("Debug: {e:?}");
                }
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}
