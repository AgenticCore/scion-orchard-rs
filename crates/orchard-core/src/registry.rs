use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain, ZERO_CHAIN};
use crate::keys::{key_id_of, verify_signature, KeySigner};
use crate::records::SqliteRecords;
use std::collections::BTreeMap;

pub const KEY_EVENT_FORMAT: u64 = 1;

#[derive(Debug, Clone)]
pub struct RegisteredKey {
    pub id: String,
    pub public_key: [u8; 32],
    pub name: String,
    pub kind: String,
    pub person: String,
    pub roles: Vec<String>,
    pub rights: Vec<String>,
    pub vault: Option<[u8; 32]>,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct Register {
    pub store_id: String,
    pub owner: String,
    pub keys: BTreeMap<String, RegisteredKey>,
}

impl Register {
    pub fn new(store_id: &str, owner_public: &[u8; 32]) -> Result<Self> {
        let owner_id = key_id_of(owner_public)?;
        let mut keys = BTreeMap::new();
        keys.insert(
            owner_id.clone(),
            RegisteredKey {
                id: owner_id.clone(),
                public_key: *owner_public,
                name: "owner".to_string(),
                kind: "person".to_string(),
                person: "owner".to_string(),
                roles: vec!["owner".to_string()],
                rights: Vec::new(),
                vault: None,
                revoked: false,
            },
        );
        Ok(Self {
            store_id: store_id.to_string(),
            owner: owner_id,
            keys,
        })
    }

    pub fn get(&self, key_id: &str) -> Option<&RegisteredKey> {
        self.keys.get(key_id)
    }

    pub fn person_of(&self, key_id: &str) -> Option<&str> {
        self.keys.get(key_id).map(|k| k.person.as_str())
    }

    pub fn is_owner(&self, key_id: &str) -> bool {
        self.owner == key_id && self.keys.get(key_id).is_some_and(|k| !k.revoked)
    }
}

pub fn load_checked_register(
    records: &SqliteRecords,
    store_id: &str,
    owner_public: &[u8; 32],
) -> Result<Register> {
    let mut reg = Register::new(store_id, owner_public)?;
    let mut prev_chain = ZERO_CHAIN;
    let mut after = 0i64;
    loop {
        let rows = records.range("keys", after, 500)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.seq;
            let v = decode(&row.body)?;
            let parts = v.as_list().filter(|l| l.len() == 5).ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "key event is not readable")
            })?;
            let fmt = parts[0].as_u64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "key event has no format")
            })?;
            if fmt > KEY_EVENT_FORMAT {
                return fail(
                    ErrorCode::BadFormat,
                    format!("key event has format {fmt}"),
                );
            }
            let kind = parts[1]
                .as_str()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event kind invalid"))?;
            let body = parts[2]
                .as_map()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event body invalid"))?;
            let sigs = parts[3]
                .as_list()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event sigs invalid"))?;
            let time = parts[4]
                .as_i64()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event time invalid"))?;

            let sign_payload = encode(&Value::List(vec![
                Value::Text("key-event".to_string()),
                Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
                Value::Bytes(prev_chain.to_vec()),
                Value::Text(kind.to_string()),
                Value::Map(body.clone()),
                Value::Int(time),
            ]))?;

            let mut valid_sigs = 0usize;
            for sig_item in sigs {
                let pair = sig_item.as_list().filter(|p| p.len() == 2).ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "key event signature pair invalid")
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
                let Some(signer_key) = reg.get(&signer_id) else {
                    return fail(
                        ErrorCode::Damaged,
                        format!("key event row {} signed by unknown key {signer_id}", row.seq),
                    );
                };
                if signer_key.revoked
                    || !verify_signature(&signer_key.public_key, &sign_payload, sig_bytes)
                {
                    return fail(
                        ErrorCode::Damaged,
                        format!("key event row {} has an invalid signature", row.seq),
                    );
                }
                valid_sigs += 1;
            }
            if valid_sigs == 0 {
                return fail(
                    ErrorCode::Damaged,
                    format!("key event row {} has no signatures", row.seq),
                );
            }

            match kind {
                "add" => {
                    let pub_slice = body
                        .get("key")
                        .and_then(Value::as_bytes)
                        .filter(|b| b.len() == 32)
                        .ok_or_else(|| {
                            OrchardError::new(ErrorCode::Damaged, "key add missing 32-byte key")
                        })?;
                    let mut pub_key = [0u8; 32];
                    pub_key.copy_from_slice(pub_slice);
                    let id = key_id_of(&pub_key)?;
                    let name = body
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let kkind = body
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("person")
                        .to_string();
                    let person = body
                        .get("person")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let roles = body
                        .get("roles")
                        .and_then(Value::as_list)
                        .map(|l| {
                            l.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let rights = body
                        .get("rights")
                        .and_then(Value::as_list)
                        .map(|l| {
                            l.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let vault = body.get("vault").and_then(Value::as_bytes).and_then(|b| {
                        let arr: [u8; 32] = b.try_into().ok()?;
                        Some(arr)
                    });
                    reg.keys.insert(
                        id.clone(),
                        RegisteredKey {
                            id,
                            public_key: pub_key,
                            name,
                            kind: kkind,
                            person,
                            roles,
                            rights,
                            vault,
                            revoked: false,
                        },
                    );
                }
                "set" => {
                    let target_id = id_from_bytes(
                        body.get("id")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "set missing id"))?,
                        Some(Domain::Key),
                    )?;
                    if let Some(entry) = reg.keys.get_mut(&target_id) {
                        if let Some(roles) = body.get("roles").and_then(Value::as_list) {
                            entry.roles = roles
                                .iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect();
                        }
                        if let Some(rights) = body.get("rights").and_then(Value::as_list) {
                            entry.rights = rights
                                .iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect();
                        }
                    }
                }
                "revoke" => {
                    let target_id = id_from_bytes(
                        body.get("id")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| {
                                OrchardError::new(ErrorCode::Damaged, "revoke missing id")
                            })?,
                        Some(Domain::Key),
                    )?;
                    if let Some(entry) = reg.keys.get_mut(&target_id) {
                        entry.revoked = true;
                    }
                }
                "owner" => {
                    let new_owner = id_from_bytes(
                        body.get("key")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| {
                                OrchardError::new(ErrorCode::Damaged, "owner event missing key")
                            })?,
                        Some(Domain::Key),
                    )?;
                    if let Some(old) = reg.keys.get_mut(&reg.owner) {
                        old.roles.retain(|r| r != "owner");
                    }
                    if let Some(new_k) = reg.keys.get_mut(&new_owner) {
                        if !new_k.roles.iter().any(|r| r == "owner") {
                            new_k.roles.push("owner".to_string());
                        }
                    }
                    reg.owner = new_owner;
                }
                _ => {
                    return fail(
                        ErrorCode::Damaged,
                        format!("unknown key event kind \"{kind}\""),
                    )
                }
            }
            prev_chain = row.chain;
        }
    }
    Ok(reg)
}

pub fn append_key_event(
    records: &SqliteRecords,
    store_id: &str,
    signer: &KeySigner,
    kind: &str,
    body: BTreeMap<String, Value>,
    time: i64,
) -> Result<i64> {
    let head = records.head("keys")?;
    let sign_payload = encode(&Value::List(vec![
        Value::Text("key-event".to_string()),
        Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
        Value::Bytes(head.chain.to_vec()),
        Value::Text(kind.to_string()),
        Value::Map(body.clone()),
        Value::Int(time),
    ]))?;
    let sig = signer.sign(&sign_payload);
    let event_bytes = encode(&Value::List(vec![
        Value::Int(KEY_EVENT_FORMAT as i64),
        Value::Text(kind.to_string()),
        Value::Map(body),
        Value::List(vec![Value::List(vec![
            Value::Bytes(id_to_bytes(&signer.key_id, Some(Domain::Key))?),
            Value::Bytes(sig.to_vec()),
        ])]),
        Value::Int(time),
    ]))?;
    let next_seq = head.seq + 1;
    let res = records.append("keys", &next_seq.to_string(), &event_bytes)?;
    Ok(res.seq)
}
