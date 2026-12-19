use crate::codec::{squeeze, unsqueeze, Effort};
use crate::delta::apply_delta;
use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use crate::paths::{by_bytes, split_path};
use crate::records::SqliteRecords;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::collections::BTreeMap;

pub const TREE_FORMAT: u64 = 1;
pub const DIR_MODE: u64 = 4;
const TREE_KEY_BYTES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: u64,
    pub hash: String,
}

pub type TreeNode = BTreeMap<String, TreeEntry>;

pub fn encode_tree(node: &TreeNode) -> Result<(String, Vec<u8>)> {
    let mut rows = Vec::with_capacity(node.len());
    let mut items: Vec<(&String, &TreeEntry)> = node.iter().collect();
    items.sort_by(|a, b| by_bytes(a.0, b.0));
    for (name, e) in items {
        let dom = if e.mode == DIR_MODE {
            Domain::Tree
        } else {
            Domain::Content
        };
        rows.push(Value::List(vec![
            Value::Text(name.clone()),
            Value::Int(e.mode as i64),
            Value::Bytes(id_to_bytes(&e.hash, Some(dom))?),
        ]));
    }
    let bytes = encode(&Value::List(rows))?;
    let id = id_of(Domain::Tree, &bytes);
    Ok((id, bytes))
}

pub fn decode_tree(bytes: &[u8]) -> Result<TreeNode> {
    let v = decode(bytes)?;
    let rows = v
        .as_list()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "tree is not a list"))?;
    let mut node = BTreeMap::new();
    for r in rows {
        let cols = r
            .as_list()
            .filter(|c| c.len() == 3)
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad tree row"))?;
        let name = cols[0]
            .as_str()
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad tree name"))?
            .to_string();
        let mode = cols[1]
            .as_u64()
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad tree mode"))?;
        let dom = if mode == DIR_MODE {
            Domain::Tree
        } else {
            Domain::Content
        };
        let hash = id_from_bytes(
            cols[2]
                .as_bytes()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad tree hash"))?,
            Some(dom),
        )?;
        node.insert(name, TreeEntry { mode, hash });
    }
    Ok(node)
}

fn short_key(id: &str, domain: Domain) -> Result<String> {
    let b = id_to_bytes(id, Some(domain))?;
    Ok(URL_SAFE_NO_PAD.encode(&b[1..]))
}

fn tree_key(id: &str) -> Result<String> {
    let b = id_to_bytes(id, Some(Domain::Tree))?;
    Ok(URL_SAFE_NO_PAD.encode(&b[1..1 + TREE_KEY_BYTES]))
}

pub fn read_root(derived: &SqliteRecords, change_id: &str) -> Result<Option<Option<String>>> {
    let key = short_key(change_id, Domain::Change)?;
    match derived.get("root", &key)? {
        None => Ok(None),
        Some((val, _)) => {
            if val.is_empty() {
                Ok(Some(None))
            } else {
                Ok(Some(Some(id_from_bytes(&val, Some(Domain::Tree))?)))
            }
        }
    }
}

pub fn write_root(derived: &SqliteRecords, change_id: &str, root_id: Option<&str>) -> Result<()> {
    let key = short_key(change_id, Domain::Change)?;
    let val = match root_id {
        Some(id) => id_to_bytes(id, Some(Domain::Tree))?,
        None => Vec::new(),
    };
    derived.set("root", &key, &val, None)?;
    Ok(())
}

pub fn load_tree(derived: &SqliteRecords, id: &str) -> Result<TreeNode> {
    let bytes = tree_bytes(derived, id)?;
    decode_tree(&bytes)
}

fn tree_bytes(derived: &SqliteRecords, id: &str) -> Result<Vec<u8>> {
    let key = tree_key(id)?;
    let bytes = raw_at(derived, &key, id)?;
    if id_of(Domain::Tree, &bytes) != id {
        return fail(
            ErrorCode::Damaged,
            format!("folder listing {id} does not hash to its id; build the derived store again"),
        );
    }
    Ok(bytes)
}

fn raw_at(derived: &SqliteRecords, key: &str, id: &str) -> Result<Vec<u8>> {
    let Some((v, _)) = derived.get("tree", key)? else {
        return fail(
            ErrorCode::Damaged,
            format!("folder listing {id} is missing from the derived store; build the derived store again"),
        );
    };
    if v.len() < 2 {
        return fail(ErrorCode::Damaged, "corrupted tree record");
    }
    if v[0] == 0 {
        return unsqueeze(v[1], &v[2..], None);
    }
    if v[0] == 1 {
        if v.len() < 2 + TREE_KEY_BYTES {
            return fail(ErrorCode::Damaged, "corrupted delta tree record");
        }
        let base_key = URL_SAFE_NO_PAD.encode(&v[2..2 + TREE_KEY_BYTES]);
        let base = raw_at(derived, &base_key, id)?;
        return apply_delta(&base, &v[2 + TREE_KEY_BYTES..], None);
    }
    fail(
        ErrorCode::Damaged,
        format!("folder listing {id} is stored in a form this program does not know"),
    )
}

pub fn save_tree(derived: &SqliteRecords, node: &TreeNode) -> Result<Option<String>> {
    if node.is_empty() {
        return Ok(None);
    }
    let (id, bytes) = encode_tree(node)?;
    let key = tree_key(&id)?;
    if derived.get("tree", &key)?.is_none() {
        let (codec, payload) = squeeze(&bytes, Effort::Quick);
        let mut val = Vec::with_capacity(2 + payload.len());
        val.push(0);
        val.push(codec);
        val.extend_from_slice(&payload);
        derived.set("tree", &key, &val, None)?;
    }
    Ok(Some(id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatFile {
    pub path: String,
    pub mode: u64,
    pub hash: String,
}

pub fn walk_tree(
    derived: &SqliteRecords,
    root_id: Option<&str>,
    prefix: &str,
    out: &mut BTreeMap<String, FlatFile>,
) -> Result<()> {
    let Some(rid) = root_id else {
        return Ok(());
    };
    let node = load_tree(derived, rid)?;
    for (name, entry) in node {
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if entry.mode == DIR_MODE {
            walk_tree(derived, Some(&entry.hash), &full, out)?;
        } else {
            out.insert(
                full.clone(),
                FlatFile {
                    path: full,
                    mode: entry.mode,
                    hash: entry.hash,
                },
            );
        }
    }
    Ok(())
}

pub fn build_tree_from_flat(
    derived: &SqliteRecords,
    files: &BTreeMap<String, FlatFile>,
) -> Result<Option<String>> {
    enum DirItem {
        File(u64, String),
        Dir(BTreeMap<String, DirItem>),
    }

    fn insert_path(
        dir: &mut BTreeMap<String, DirItem>,
        parts: &[&str],
        mode: u64,
        hash: String,
    ) {
        if parts.len() == 1 {
            dir.insert(parts[0].to_string(), DirItem::File(mode, hash));
            return;
        }
        let entry = dir
            .entry(parts[0].to_string())
            .or_insert_with(|| DirItem::Dir(BTreeMap::new()));
        if let DirItem::Dir(sub) = entry {
            insert_path(sub, &parts[1..], mode, hash);
        }
    }

    fn save_dir(derived: &SqliteRecords, dir: &BTreeMap<String, DirItem>) -> Result<Option<String>> {
        let mut node = TreeNode::new();
        for (name, item) in dir {
            match item {
                DirItem::File(mode, hash) => {
                    node.insert(
                        name.clone(),
                        TreeEntry {
                            mode: *mode,
                            hash: hash.clone(),
                        },
                    );
                }
                DirItem::Dir(sub) => {
                    if let Some(sub_id) = save_dir(derived, sub)? {
                        node.insert(
                            name.clone(),
                            TreeEntry {
                                mode: DIR_MODE,
                                hash: sub_id,
                            },
                        );
                    }
                }
            }
        }
        save_tree(derived, &node)
    }

    let mut root = BTreeMap::new();
    for (path, f) in files {
        let parts = split_path(path)?;
        insert_path(&mut root, &parts, f.mode, f.hash.clone());
    }
    save_dir(derived, &root)
}
