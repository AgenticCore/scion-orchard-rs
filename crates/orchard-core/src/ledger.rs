use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::content;
use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use crate::keys::KeySigner;
use crate::records::LogRow;
use crate::store::Store;

pub const LEDGER_FORMAT: i64 = 1;
pub const REQUEST_FORMAT: i64 = 1;
pub const EVENT_FORMAT: i64 = 1;

#[derive(Debug, Clone)]
pub struct LedgerEntry {
    pub id: String,
    pub seq: i64,
    pub kind: String,
    pub store: String,
    pub payload: BTreeMap<String, Value>,
    pub by: Vec<String>,
    pub who: String,
    pub time: i64,
    pub at: i64,
    pub body: Vec<u8>,
    pub sigs: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct EventRecord {
    pub kind: String,
    pub time: i64,
    pub who: Option<String>,
    pub data: BTreeMap<String, Value>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Encodes a signed request body: `encode([1, kind, store_id_bytes, payload])`.
pub fn encode_request(
    kind: &str,
    store_id: &str,
    payload: BTreeMap<String, Value>,
) -> Result<Vec<u8>> {
    let store_bytes = id_to_bytes(store_id, Some(Domain::Record))?;
    let arr = Value::List(vec![
        Value::Int(REQUEST_FORMAT),
        Value::Text(kind.to_string()),
        Value::Bytes(store_bytes),
        Value::Map(payload),
    ]);
    encode(&arr)
}

/// Encodes a ledger row body: `encode([1, body, [[key_id_bytes, sig], ...], time])`.
pub fn encode_ledger_row(
    body: &[u8],
    sigs: &[(String, Vec<u8>)],
    time: i64,
) -> Result<Vec<u8>> {
    if sigs.is_empty() {
        return fail(ErrorCode::Fault, "a record of the ledger is a signed request");
    }
    let mut sig_vals = Vec::with_capacity(sigs.len());
    for (kid, sig) in sigs {
        let kb = id_to_bytes(kid, Some(Domain::Key))?;
        sig_vals.push(Value::List(vec![
            Value::Bytes(kb),
            Value::Bytes(sig.clone()),
        ]));
    }
    encode(&Value::List(vec![
        Value::Int(LEDGER_FORMAT),
        Value::Bytes(body.to_vec()),
        Value::List(sig_vals),
        Value::Int(time),
    ]))
}

/// Signs `payload` (injecting `"at"` if absent) with `signers`, appends to `log`, and returns the decoded `LedgerEntry`.
pub fn append_ledger(
    store: &Store,
    log: &str,
    kind: &str,
    mut payload: BTreeMap<String, Value>,
    signers: &[&KeySigner],
    time: i64,
) -> Result<LedgerEntry> {
    if signers.is_empty() {
        return fail(ErrorCode::Usage, "a signed request needs a key");
    }
    payload
        .entry("at".to_string())
        .or_insert_with(|| Value::Int(time));
    let body = encode_request(kind, &store.id, payload)?;
    let record_id = id_of(Domain::Record, &body);
    let mut sigs = Vec::with_capacity(signers.len());
    for s in signers {
        let sig = s.sign(&body).to_vec();
        sigs.push((s.key_id.clone(), sig));
    }
    let row_body = encode_ledger_row(&body, &sigs, time)?;
    let head = store.records.append(log, &record_id, &row_body)?;
    store.records.settle()?;
    let row = LogRow {
        seq: head.seq,
        key: record_id,
        body: row_body,
        chain: head.chain,
    };
    decode_ledger_row(&row)
}

pub fn decode_ledger_row(row: &LogRow) -> Result<LedgerEntry> {
    let val = decode(&row.body).map_err(|_| {
        OrchardError::new(
            ErrorCode::Damaged,
            format!("record {} of the ledger is not readable", row.key),
        )
    })?;
    let list = match val {
        Value::List(l) if l.len() == 4 => l,
        _ => {
            return fail(
                ErrorCode::Damaged,
                format!("record {} of the ledger is not readable", row.key),
            )
        }
    };
    let fmt = list[0].as_i64().unwrap_or(99);
    if fmt > LEDGER_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("a record of the ledger has format {fmt}; this program reads up to {LEDGER_FORMAT}"),
        );
    }
    let body = match &list[1] {
        Value::Bytes(b) => b.clone(),
        _ => {
            return fail(
                ErrorCode::Damaged,
                format!("record {} of the ledger is not readable", row.key),
            )
        }
    };
    if id_of(Domain::Record, &body) != row.key {
        return fail(
            ErrorCode::Damaged,
            format!("record {} of the ledger does not hash to its id", row.key),
        );
    }
    let inner = match decode(&body)? {
        Value::List(l) if l.len() == 4 => l,
        _ => {
            return fail(
                ErrorCode::Damaged,
                format!("record {} of the ledger is not readable", row.key),
            )
        }
    };
    let kind = inner[1]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "ledger kind missing"))?
        .to_string();
    let store_id = id_from_bytes(
        inner[2]
            .as_bytes()
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "ledger store id missing"))?,
        Some(Domain::Record),
    )?;
    let payload = match &inner[3] {
        Value::Map(m) => m.clone(),
        _ => return fail(ErrorCode::Damaged, "ledger payload is not a map"),
    };
    let sig_list = match &list[2] {
        Value::List(l) => l,
        _ => return fail(ErrorCode::Damaged, "ledger signatures missing"),
    };
    let mut sigs = Vec::with_capacity(sig_list.len());
    let mut by = Vec::new();
    for item in sig_list {
        if let Value::List(pair) = item {
            if pair.len() == 2 {
                if let (Some(kb), Some(sb)) = (pair[0].as_bytes(), pair[1].as_bytes()) {
                    let kid = id_from_bytes(kb, Some(Domain::Key))?;
                    if !by.contains(&kid) {
                        by.push(kid.clone());
                    }
                    sigs.push((kid, sb.to_vec()));
                }
            }
        }
    }
    let who = by.first().cloned().unwrap_or_default();
    let time = list[3].as_i64().unwrap_or(0);
    let at = payload
        .get("at")
        .and_then(|v| v.as_i64())
        .unwrap_or(time);
    Ok(LedgerEntry {
        id: row.key.clone(),
        seq: row.seq,
        kind,
        store: store_id,
        payload,
        by,
        who,
        time,
        at,
        body,
        sigs,
    })
}

/// Reads all rows from a chained log in pages.
pub fn read_all_rows(store: &Store, log: &str) -> Result<Vec<LogRow>> {
    let mut out = Vec::new();
    let mut after = 0i64;
    loop {
        let batch = store.records.range(log, after, 500)?;
        if batch.is_empty() {
            break;
        }
        after = batch.last().map(|r| r.seq).unwrap_or(after);
        out.extend(batch);
    }
    Ok(out)
}

/// Reads and decodes all ledger entries from `log`.
pub fn read_ledger(store: &Store, log: &str) -> Result<Vec<LedgerEntry>> {
    let rows = read_all_rows(store, log)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(decode_ledger_row(row)?);
    }
    Ok(out)
}

/// Encodes a proposal/gray/review event: `encode([1, kind, time, who_bytes_or_null, data_map])`.
pub fn encode_event(
    kind: &str,
    time: i64,
    who: Option<&str>,
    data: BTreeMap<String, Value>,
) -> Result<Vec<u8>> {
    let who_val = match who {
        Some(k) => Value::Bytes(id_to_bytes(k, Some(Domain::Key))?),
        None => Value::Null,
    };
    encode(&Value::List(vec![
        Value::Int(EVENT_FORMAT),
        Value::Text(kind.to_string()),
        Value::Int(time),
        who_val,
        Value::Map(data),
    ]))
}

pub fn decode_event(bytes: &[u8]) -> Result<EventRecord> {
    let list = match decode(bytes)? {
        Value::List(l) if l.len() == 5 => l,
        _ => return fail(ErrorCode::Damaged, "an event record is not readable"),
    };
    let fmt = list[0].as_i64().unwrap_or(99);
    if fmt > EVENT_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("an event record has format {fmt}"),
        );
    }
    let kind = list[1]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "event kind missing"))?
        .to_string();
    let time = list[2].as_i64().unwrap_or(0);
    let who = match &list[3] {
        Value::Null => None,
        Value::Bytes(b) => Some(id_from_bytes(b, Some(Domain::Key))?),
        _ => return fail(ErrorCode::Damaged, "event who invalid"),
    };
    let data = match &list[4] {
        Value::Map(m) => m.clone(),
        _ => return fail(ErrorCode::Damaged, "event data invalid"),
    };
    Ok(EventRecord {
        kind,
        time,
        who,
        data,
    })
}

/// Stores UTF-8 text as a content object in `store.files` and returns its `f_...` content ID.
pub fn put_text_content(store: &mut Store, text: &str) -> Result<String> {
    let cid = content::put_bytes(&mut store.files, text.as_bytes())?;
    store.files.flush()?;
    Ok(cid)
}

/// Reads UTF-8 text from a content object if present.
pub fn get_text_content(store: &Store, content_id: &str) -> Option<String> {
    content::get_bytes(&store.files, content_id)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
}

/// Helper to extract a content ID from either raw 33-byte Value::Bytes or Value::Text.
pub fn value_to_content_id(v: &Value) -> Option<String> {
    match v {
        Value::Bytes(b) => id_from_bytes(b, Some(Domain::Content)).ok(),
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

/// Helper to extract a key ID from either raw 33-byte Value::Bytes or Value::Text.
pub fn value_to_key_id(v: &Value) -> Option<String> {
    match v {
        Value::Bytes(b) => id_from_bytes(b, Some(Domain::Key)).ok(),
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

/// Helper to extract a record ID from either raw 33-byte Value::Bytes or Value::Text.
pub fn value_to_record_id(v: &Value) -> Option<String> {
    match v {
        Value::Bytes(b) => id_from_bytes(b, Some(Domain::Record)).ok(),
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

/// Helper to encode a content ID as 33 raw bytes for ledger payloads (matching Node's `idToBytes(id, 'content')`).
pub fn content_id_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, Some(Domain::Content))?))
}

/// Helper to encode a key ID as 33 raw bytes for ledger payloads.
pub fn key_id_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, Some(Domain::Key))?))
}

/// Helper to encode a record ID as 33 raw bytes for ledger payloads.
pub fn record_id_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, Some(Domain::Record))?))
}
