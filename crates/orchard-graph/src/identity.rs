use crate::types::Reading;
use orchard_core::enc::{encode, Value as EncValue};
use crate::types::sha256_bytes as sha256;
use orchard_core::hash::{id_of, id_to_bytes, Domain};

pub const MATCH_FORMAT: u32 = 2;
pub const SIMILAR_MIN: u32 = 60;
pub const SIMILAR_MIN_LINES: usize = 3;
pub const SIMILAR_MAX_PIECES: usize = 200;

/// Deterministic node ID matching Node.js `src/graph/identity.mjs`:
/// `idOf('node', encode([idToBytes(storeId, 'record'), kind, path, qual, ...(n > 1 ? [n] : [])]))`
pub fn node_id(store_id: &str, kind: &str, path: &str, qual: &str, n: u64) -> String {
    let store_bytes = id_to_bytes(store_id, Some(Domain::Record)).unwrap_or_else(|_| store_id.as_bytes().to_vec());
    let mut parts = vec![
        EncValue::Bytes(store_bytes),
        EncValue::Text(kind.to_string()),
        EncValue::Text(path.to_string()),
        EncValue::Text(qual.to_string()),
    ];
    if n > 1 {
        parts.push(EncValue::Int(n as i64));
    }
    let encoded = encode(&EncValue::List(parts)).unwrap_or_default();
    id_of(Domain::Node, &encoded)
}

/// Compute `ownBodies` matching `src/graph/identity.mjs`:
/// For each piece that has nested child pieces, hash only the bytes of the parent outside
/// its children so modifying a child method does not spuriously change the parent's own body hash.
pub fn own_bodies(reading: &mut Reading, text_bytes: &[u8]) {
    let n = reading.pieces.len();
    if n <= 1 {
        return;
    }
    let spans: Vec<(usize, usize, String)> = reading
        .pieces
        .iter()
        .map(|p| (p.start, p.end, p.qual.clone()))
        .collect();

    for i in 0..n {
        let p = &reading.pieces[i];
        if p.kind == "file" || p.end <= p.start || p.end > text_bytes.len() {
            continue;
        }
        let mut child_spans: Vec<(usize, usize)> = Vec::new();
        for (j, (cs, ce, _)) in spans.iter().enumerate() {
            if i == j {
                continue;
            }
            if reading.pieces[j].parent.as_deref() == Some(p.qual.as_str())
                && *cs >= p.start
                && *ce <= p.end
                && *ce > *cs
            {
                child_spans.push((*cs, *ce));
            }
        }
        if child_spans.is_empty() {
            continue;
        }
        child_spans.sort_unstable();
        let mut own = Vec::with_capacity(p.end - p.start);
        let mut cursor = p.start;
        for (cs, ce) in child_spans {
            if cs > cursor {
                own.extend_from_slice(&text_bytes[cursor..cs]);
            }
            if ce > cursor {
                cursor = ce;
            }
        }
        if cursor < p.end {
            own.extend_from_slice(&text_bytes[cursor..p.end]);
        }
        reading.pieces[i].body = sha256(&own);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_has_n_prefix() {
        let sid = id_of(Domain::Record, b"test-store");
        let id1 = node_id(&sid, "function", "src/auth.js", "login", 1);
        let id2 = node_id(&sid, "function", "src/auth.js", "login", 2);
        assert!(id1.starts_with("n_"));
        assert!(id2.starts_with("n_"));
        assert_ne!(id1, id2);
        assert_eq!(id1, node_id(&sid, "function", "src/auth.js", "login", 1));
    }
}
