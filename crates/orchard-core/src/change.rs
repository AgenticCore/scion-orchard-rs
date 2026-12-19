use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use crate::paths::{by_bytes, split_path};
use std::collections::{BTreeMap, HashSet};

pub const CHANGE_FORMAT: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    File = 0,
    Exec = 1,
    Link = 2,
    GitLink = 3,
}

impl FileMode {
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::File),
            1 => Some(Self::Exec),
            2 => Some(Self::Link),
            3 => Some(Self::GitLink),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Exec => "exec",
            Self::Link => "link",
            Self::GitLink => "gitlink",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeEntry {
    pub path: String,
    pub hash: Option<String>,
    pub mode: FileMode,
}

#[derive(Debug, Clone)]
pub struct ChangeRecord {
    pub id: String,
    pub parents: Vec<String>,
    pub author: String,
    pub time: i64,
    pub reason: String,
    pub entries: Vec<ChangeEntry>,
    pub extra: BTreeMap<String, Value>,
}

fn bad(why: impl Into<String>) -> OrchardError {
    OrchardError::new(
        ErrorCode::BadEncoding,
        format!("not a valid change record: {}", why.into()),
    )
}

pub fn encode_change(
    parents: &[String],
    author: &str,
    time: i64,
    reason: &str,
    entries: &[ChangeEntry],
    extra: &BTreeMap<String, Value>,
) -> Result<(String, Vec<u8>)> {
    if time < 0 {
        return Err(bad("the time must be a whole number of milliseconds"));
    }
    let mut parent_set = HashSet::new();
    let mut enc_parents = Vec::with_capacity(parents.len());
    for p in parents {
        if !parent_set.insert(p) {
            return Err(bad("the parents must be a list with no change named twice"));
        }
        enc_parents.push(Value::Bytes(id_to_bytes(p, Some(Domain::Change))?));
    }

    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| by_bytes(&a.path, &b.path));
    let mut rows = Vec::with_capacity(sorted.len());
    let mut last: Option<&str> = None;
    for e in &sorted {
        split_path(&e.path)?;
        if last == Some(e.path.as_str()) {
            return fail(
                ErrorCode::BadPath,
                format!("the path \"{}\" is in the change twice", e.path),
            );
        }
        last = Some(&e.path);
        match &e.hash {
            None => {
                if e.mode != FileMode::File {
                    return Err(bad(format!(
                        "the delete of \"{}\" names a mode; a delete has none",
                        e.path
                    )));
                }
                rows.push(Value::List(vec![Value::Text(e.path.clone())]));
            }
            Some(h) => {
                let hb = Value::Bytes(id_to_bytes(h, Some(Domain::Content))?);
                if e.mode == FileMode::File {
                    rows.push(Value::List(vec![Value::Text(e.path.clone()), hb]));
                } else {
                    rows.push(Value::List(vec![
                        Value::Text(e.path.clone()),
                        hb,
                        Value::Int(e.mode as i64),
                    ]));
                }
            }
        }
    }

    let bytes = encode(&Value::List(vec![
        Value::Int(CHANGE_FORMAT as i64),
        Value::List(enc_parents),
        Value::Bytes(id_to_bytes(author, Some(Domain::Key))?),
        Value::Int(time),
        Value::Bytes(id_to_bytes(reason, Some(Domain::Content))?),
        Value::List(rows),
        Value::Map(extra.clone()),
    ]))?;
    let id = id_of(Domain::Change, &bytes);
    Ok((id, bytes))
}

pub fn decode_change(bytes: &[u8]) -> Result<ChangeRecord> {
    let v = decode(bytes)?;
    let parts = v
        .as_list()
        .filter(|l| l.len() == 7)
        .ok_or_else(|| bad("it must be a list of seven parts"))?;
    let format = parts[0]
        .as_u64()
        .ok_or_else(|| bad("unknown format"))?;
    if format != CHANGE_FORMAT {
        if format > CHANGE_FORMAT {
            return fail(
                ErrorCode::BadFormat,
                format!("a change record has format {format}; this program reads up to {CHANGE_FORMAT}"),
            );
        }
        return Err(bad("unknown format"));
    }
    let raw_parents = parts[1].as_list().ok_or_else(|| bad("wrong part types"))?;
    let mut parents = Vec::with_capacity(raw_parents.len());
    for p in raw_parents {
        let pb = p.as_bytes().ok_or_else(|| bad("wrong parent id"))?;
        parents.push(id_from_bytes(pb, Some(Domain::Change))?);
    }
    let author = id_from_bytes(
        parts[2].as_bytes().ok_or_else(|| bad("wrong author"))?,
        Some(Domain::Key),
    )?;
    let time = parts[3]
        .as_i64()
        .filter(|&t| t >= 0)
        .ok_or_else(|| bad("wrong time"))?;
    let reason = id_from_bytes(
        parts[4].as_bytes().ok_or_else(|| bad("wrong reason"))?,
        Some(Domain::Content),
    )?;
    let raw_rows = parts[5].as_list().ok_or_else(|| bad("wrong entries"))?;
    let mut entries = Vec::with_capacity(raw_rows.len());
    for r in raw_rows {
        let cols = r.as_list().ok_or_else(|| bad("wrong entry row"))?;
        if cols.is_empty() || cols.len() > 3 {
            return Err(bad("wrong entry row length"));
        }
        let path = cols[0]
            .as_str()
            .ok_or_else(|| bad("entry path must be text"))?
            .to_string();
        split_path(&path)?;
        let (hash, mode) = if cols.len() == 1 {
            (None, FileMode::File)
        } else {
            let h = id_from_bytes(
                cols[1].as_bytes().ok_or_else(|| bad("wrong content id"))?,
                Some(Domain::Content),
            )?;
            let m = if cols.len() == 3 {
                let mv = cols[2].as_u64().ok_or_else(|| bad("wrong mode"))?;
                FileMode::from_u64(mv).ok_or_else(|| bad("unknown mode"))?
            } else {
                FileMode::File
            };
            (Some(h), m)
        };
        entries.push(ChangeEntry { path, hash, mode });
    }
    let extra = parts[6]
        .as_map()
        .ok_or_else(|| bad("extra must be a map"))?
        .clone();

    Ok(ChangeRecord {
        id: id_of(Domain::Change, bytes),
        parents,
        author,
        time,
        reason,
        entries,
        extra,
    })
}

pub fn contents_of(change: &ChangeRecord) -> Vec<String> {
    let mut out = Vec::with_capacity(change.entries.len() + 1);
    out.push(change.reason.clone());
    for e in &change.entries {
        if let Some(ref h) = e.hash {
            out.push(h.clone());
        }
    }
    if let Some(Value::Bytes(gb)) = change.extra.get("g") {
        if let Ok(gid) = id_from_bytes(gb, Some(Domain::Content)) {
            out.push(gid);
        }
    }
    out
}
