use crate::errors::{fail, ErrorCode, OrchardError, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const HASH_FORMAT: u64 = 1;
pub const CHAIN_FORMAT: u64 = 1;
pub const MARK_FORMAT: u64 = 1;
pub const ZERO_CHAIN: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    Content,
    Chunk,
    Change,
    Tree,
    Key,
    Proposal,
    Record,
    Snapshot,
    Manifest,
    Node,
}

impl Domain {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Chunk => "chunk",
            Self::Change => "change",
            Self::Tree => "tree",
            Self::Key => "key",
            Self::Proposal => "proposal",
            Self::Record => "record",
            Self::Snapshot => "snapshot",
            Self::Manifest => "manifest",
            Self::Node => "node",
        }
    }

    pub const fn letter(self) -> char {
        match self {
            Self::Content => 'f',
            Self::Chunk => 'k',
            Self::Change => 'c',
            Self::Tree => 't',
            Self::Key => 'y',
            Self::Proposal => 'p',
            Self::Record => 'r',
            Self::Snapshot => 's',
            Self::Manifest => 'm',
            Self::Node => 'n',
        }
    }

    pub const fn tag(self) -> u8 {
        match self {
            Self::Content => 1,
            Self::Chunk => 2,
            Self::Change => 3,
            Self::Tree => 4,
            Self::Key => 5,
            Self::Proposal => 6,
            Self::Record => 7,
            Self::Snapshot => 8,
            Self::Manifest => 9,
            Self::Node => 10,
        }
    }

    pub fn from_letter(c: char) -> Option<Self> {
        match c {
            'f' => Some(Self::Content),
            'k' => Some(Self::Chunk),
            'c' => Some(Self::Change),
            't' => Some(Self::Tree),
            'y' => Some(Self::Key),
            'p' => Some(Self::Proposal),
            'r' => Some(Self::Record),
            's' => Some(Self::Snapshot),
            'm' => Some(Self::Manifest),
            'n' => Some(Self::Node),
            _ => None,
        }
    }

    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Content),
            2 => Some(Self::Chunk),
            3 => Some(Self::Change),
            4 => Some(Self::Tree),
            5 => Some(Self::Key),
            6 => Some(Self::Proposal),
            7 => Some(Self::Record),
            8 => Some(Self::Snapshot),
            9 => Some(Self::Manifest),
            10 => Some(Self::Node),
            _ => None,
        }
    }
}

pub fn hasher(domain_name: &str) -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"orchard:");
    h.update(domain_name.as_bytes());
    h.update([0u8]);
    h
}

pub fn hash_bytes(domain: Domain, data: &[u8]) -> [u8; 32] {
    let mut h = hasher(domain.name());
    h.update(data);
    h.finalize().into()
}

pub fn id_from_raw(domain: Domain, raw: &[u8]) -> Result<String> {
    if raw.len() != 32 {
        return fail(ErrorCode::BadId, "a hash must be 32 bytes");
    }
    Ok(format!("{}_{}", domain.letter(), hex::encode(raw)))
}

pub fn id_of(domain: Domain, data: &[u8]) -> String {
    let raw = hash_bytes(domain, data);
    format!("{}_{}", domain.letter(), hex::encode(raw))
}

pub fn parse_id(id: &str, want: Option<Domain>) -> Result<(Domain, [u8; 32])> {
    let bytes = id.as_bytes();
    if bytes.len() != 66 || bytes[1] != b'_' {
        return fail(
            ErrorCode::BadId,
            format!("not a valid id: {}", &id[..id.len().min(80)]),
        );
    }
    let Some(domain) = Domain::from_letter(bytes[0] as char) else {
        return fail(
            ErrorCode::BadId,
            format!("not a valid id: {}", &id[..id.len().min(80)]),
        );
    };
    let hex_part = &id[2..];
    if !hex_part
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return fail(
            ErrorCode::BadId,
            format!("not a valid id: {}", &id[..id.len().min(80)]),
        );
    }
    if let Some(w) = want {
        if domain != w {
            return fail(
                ErrorCode::BadId,
                format!("expected the id of a {}, got the id of a {}", w.name(), domain.name()),
            );
        }
    }
    let mut raw = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut raw)
        .map_err(|_| OrchardError::new(ErrorCode::BadId, format!("not a valid id: {id}")))?;
    Ok((domain, raw))
}

pub fn is_id(id: &str, want: Option<Domain>) -> bool {
    parse_id(id, want).is_ok()
}

pub fn id_to_bytes(id: &str, want: Option<Domain>) -> Result<Vec<u8>> {
    let (domain, raw) = parse_id(id, want)?;
    let mut out = Vec::with_capacity(33);
    out.push(domain.tag());
    out.extend_from_slice(&raw);
    Ok(out)
}

pub fn id_from_bytes(bytes: &[u8], want: Option<Domain>) -> Result<String> {
    if bytes.len() != 33 {
        return fail(ErrorCode::BadId, "an id inside a record must be 33 bytes");
    }
    let Some(domain) = Domain::from_tag(bytes[0]) else {
        return fail(ErrorCode::BadId, format!("unknown id tag {}", bytes[0]));
    };
    if let Some(w) = want {
        if domain != w {
            return fail(
                ErrorCode::BadId,
                format!("expected the id of a {}, got the id of a {}", w.name(), domain.name()),
            );
        }
    }
    id_from_raw(domain, &bytes[1..])
}

pub fn chain_next(prev_chain: &[u8; 32], log: &str, seq: i64, key: &str, body: &[u8]) -> [u8; 32] {
    let mut h = hasher("chain");
    h.update(prev_chain);
    h.update(log.as_bytes());
    h.update([0u8]);
    h.update(seq.to_string().as_bytes());
    h.update([0u8]);
    h.update(key.as_bytes());
    h.update([0u8]);
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    h.update(body_hash);
    h.finalize().into()
}

pub fn keyed_mark(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "invalid HMAC key"))?;
    mac.update(b"orchard:mark\0");
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_roundtrip_33_bytes() {
        let id = id_of(Domain::Content, b"hello world");
        assert!(id.starts_with("f_"));
        assert_eq!(id.len(), 66);
        let bytes = id_to_bytes(&id, Some(Domain::Content)).unwrap();
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 1);
        assert_eq!(id_from_bytes(&bytes, Some(Domain::Content)).unwrap(), id);
    }
}
