use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain, ZERO_CHAIN};
use crate::keys::{verify_signature, KeySigner};
use crate::records::SqliteRecords;
use crate::registry::Register;
use std::collections::BTreeMap;

pub const RULEBOOK_FORMAT: u64 = 1;

pub fn default_rules() -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    m.insert("votes.required".into(), Value::Int(2));
    m.insert("votes.deadline_ms".into(), Value::Int(86_400_000));
    m.insert(
        "lines.guarded".into(),
        Value::List(vec![Value::Text("main".into())]),
    );
    m.insert("trusted".into(), Value::List(vec![]));
    m.insert("reason.min_chars".into(), Value::Int(8));
    m.insert("paths.portable".into(), Value::Bool(true));
    m.insert("paths.deny".into(), Value::List(vec![]));
    m.insert("policy".into(), Value::List(vec![]));
    m.insert("limits.entries".into(), Value::Int(100_000));
    m.insert("limits.file_bytes".into(), Value::Int(2_147_483_648));
    m.insert("limits.reason_bytes".into(), Value::Int(65_536));
    m.insert("secrets.mode".into(), Value::Text("mask".into()));
    m.insert("code.require_review".into(), Value::Bool(false));
    m.insert("secrets.accepted".into(), Value::List(vec![]));
    m.insert("guard.shrink_percent".into(), Value::Int(50));
    m.insert("undo.per_hour".into(), Value::Int(5));
    m.insert("code.approvals".into(), Value::Int(1));
    m.insert("land.machine_checked".into(), Value::List(vec![]));
    m.insert("review.window_days".into(), Value::Int(5));
    m.insert("breakglass.min_chars".into(), Value::Int(20));
    m.insert("release.min_chars".into(), Value::Int(20));
    m.insert("publish.on".into(), Value::Bool(false));
    m.insert("publish.third_for".into(), Value::List(vec![]));
    m.insert(
        "doors.on".into(),
        Value::List(vec![Value::Text("ci".into()), Value::Text("git".into())]),
    );
    m.insert("cache.hidden_list_max_age_minutes".into(), Value::Int(10));
    m.insert("graph.max_file_bytes".into(), Value::Int(2_097_152));
    m.insert("actors.grant_minutes".into(), Value::Int(60));
    m.insert("actors.own_tools".into(), Value::List(vec![]));
    m.insert("actors.offers".into(), Value::Int(3));
    m.insert("register.reviewers_min".into(), Value::Int(3));
    m.insert("register.review_days".into(), Value::Int(5));
    m.insert("register.fix_days".into(), Value::Int(1));
    m.insert("register.admins_give".into(), Value::Bool(false));
    m.insert("assets.lock_minutes".into(), Value::Int(480));
    m.insert("shares.grace_days".into(), Value::Int(30));
    m.insert("keep.days".into(), Value::Int(90));
    m.insert("reviews.months".into(), Value::Int(6));
    m.insert("reviews.powerful_months".into(), Value::Int(3));
    m.insert("reviews.window_days".into(), Value::Int(14));
    m.insert("reviews.pause_day".into(), Value::Int(28));
    m.insert("reviews.named".into(), Value::List(vec![]));
    m.insert("auditor.second".into(), Value::Text(String::new()));
    m
}

pub fn load_checked_rules(
    records: &SqliteRecords,
    store_id: &str,
    register: &Register,
) -> Result<BTreeMap<String, Value>> {
    let mut current = default_rules();
    let mut prev_chain = ZERO_CHAIN;
    let mut after = 0i64;
    loop {
        let rows = records.range("rulebook", after, 500)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.seq;
            let v = decode(&row.body)?;
            let parts = v.as_list().filter(|l| l.len() == 5).ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook row is not readable")
            })?;
            let fmt = parts[0].as_u64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook row has no format")
            })?;
            if fmt > RULEBOOK_FORMAT {
                return fail(
                    ErrorCode::BadFormat,
                    format!("rulebook has format {fmt}"),
                );
            }
            let rules_map = parts[1].as_map().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook rules must be a map")
            })?;
            let time = parts[2].as_i64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook time invalid")
            })?;
            let sigs = parts[3].as_list().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook sigs invalid")
            })?;
            let keys_seq = parts[4].as_i64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook keysSeq invalid")
            })?;

            let sign_payload = encode(&Value::List(vec![
                Value::Text("rulebook".to_string()),
                Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
                Value::Bytes(prev_chain.to_vec()),
                Value::Int(keys_seq),
                Value::Map(rules_map.clone()),
                Value::Int(time),
            ]))?;

            let mut owner_signed = false;
            for sig_item in sigs {
                let pair = sig_item.as_list().filter(|p| p.len() == 2).ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "rulebook signature pair invalid")
                })?;
                let signer_id = id_from_bytes(
                    pair[0].as_bytes().ok_or_else(|| {
                        OrchardError::new(ErrorCode::Damaged, "bad signer key id")
                    })?,
                    Some(Domain::Key),
                )?;
                let sig_bytes = pair[1].as_bytes().ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "bad signature bytes")
                })?;
                if let Some(k) = register.get(&signer_id) {
                    if verify_signature(&k.public_key, &sign_payload, sig_bytes)
                        && k.roles.iter().any(|r| r == "owner")
                    {
                        owner_signed = true;
                    }
                }
            }
            if !owner_signed {
                return fail(
                    ErrorCode::Damaged,
                    format!("rulebook row {} is not signed by the owner", row.seq),
                );
            }
            current = default_rules();
            for (k, val) in rules_map {
                current.insert(k.clone(), val.clone());
            }
            prev_chain = row.chain;
        }
    }
    Ok(current)
}

pub fn set_rules(
    records: &SqliteRecords,
    store_id: &str,
    register: &Register,
    signer: &KeySigner,
    updates: BTreeMap<String, Value>,
    time: i64,
) -> Result<BTreeMap<String, Value>> {
    if !register.is_owner(&signer.key_id) {
        return fail(
            ErrorCode::NotAllowed,
            "only the owner of the store may change the rule book",
        );
    }
    let defaults = default_rules();
    let mut merged = load_checked_rules(records, store_id, register)?;
    for (k, v) in updates {
        if k == "store.class" || k == "class" {
            return fail(
                ErrorCode::NotAllowed,
                "the class of a store (code, internal or notes) is set when the store is made and is never changed",
            );
        }
        if !defaults.contains_key(&k) {
            return fail(
                ErrorCode::Usage,
                format!("the rule book has no setting \"{k}\""),
            );
        }
        merged.insert(k, v);
    }
    let mut diff = BTreeMap::new();
    for (k, v) in &merged {
        if defaults.get(k) != Some(v) {
            diff.insert(k.clone(), v.clone());
        }
    }

    let head = records.head("rulebook")?;
    let keys_seq = records.head("keys")?.seq;
    let sign_payload = encode(&Value::List(vec![
        Value::Text("rulebook".to_string()),
        Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
        Value::Bytes(head.chain.to_vec()),
        Value::Int(keys_seq),
        Value::Map(diff.clone()),
        Value::Int(time),
    ]))?;
    let sig = signer.sign(&sign_payload);
    let body = encode(&Value::List(vec![
        Value::Int(RULEBOOK_FORMAT as i64),
        Value::Map(diff),
        Value::Int(time),
        Value::List(vec![Value::List(vec![
            Value::Bytes(id_to_bytes(&signer.key_id, Some(Domain::Key))?),
            Value::Bytes(sig.to_vec()),
        ])]),
        Value::Int(keys_seq),
    ]))?;
    let next_seq = head.seq + 1;
    records.append("rulebook", &next_seq.to_string(), &body)?;
    Ok(merged)
}
