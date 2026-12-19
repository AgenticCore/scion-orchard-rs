use std::collections::BTreeMap;

use orchard_core::errors::Result;
use orchard_core::records::SqliteRecords;
use orchard_core::refs::decode_ref;
use orchard_core::store::Store;
use orchard_core::tree::{read_root, walk_tree, FlatFile};

#[derive(Debug, Clone, serde::Serialize)]
pub struct NamedRef {
    pub name: String,
    pub target: Option<String>,
    pub moves: i64,
}

pub fn list_all_refs(records: &SqliteRecords) -> Result<Vec<NamedRef>> {
    let rows = records.keys("refs", "", None)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let rv = decode_ref(&row.value)?;
        out.push(NamedRef {
            name: row.key,
            target: rv.target,
            moves: rv.moves,
        });
    }
    Ok(out)
}

pub fn head_files(store: &Store, line: &str) -> Result<(Option<String>, BTreeMap<String, FlatFile>)> {
    let mut files = BTreeMap::new();
    let Some((raw, _)) = store.records.get("refs", line)? else {
        return Ok((None, files));
    };
    let rv = decode_ref(&raw)?;
    let Some(ref target) = rv.target else {
        return Ok((None, files));
    };
    if let Some(root_opt) = read_root(&store.derived, target)? {
        walk_tree(&store.derived, root_opt.as_deref(), "", &mut files)?;
    }
    Ok((Some(target.clone()), files))
}
