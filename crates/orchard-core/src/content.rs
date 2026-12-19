use crate::chunker::{Chunker, WHOLE_LIMIT};
use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{hash_bytes, hasher, id_from_raw, parse_id, Domain};
use crate::packs::{ObjectState, PackFiles};
use sha2::Digest;

pub const MANIFEST_FORMAT: u64 = 1;

pub fn manifest_id(content_id: &str) -> Result<String> {
    let (_, raw) = parse_id(content_id, Some(Domain::Content))?;
    id_from_raw(Domain::Manifest, &raw)
}

pub fn chunk_id(raw: &[u8; 32]) -> Result<String> {
    id_from_raw(Domain::Chunk, raw)
}

#[derive(Debug, Clone)]
pub struct ManifestPiece {
    pub raw: [u8; 32],
    pub len: usize,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub size: usize,
    pub pieces: Vec<ManifestPiece>,
}

pub fn encode_manifest(size: usize, pieces: &[ManifestPiece]) -> Result<Vec<u8>> {
    let list = pieces
        .iter()
        .map(|p| Value::List(vec![Value::Bytes(p.raw.to_vec()), Value::Int(p.len as i64)]))
        .collect();
    encode(&Value::List(vec![
        Value::Int(MANIFEST_FORMAT as i64),
        Value::Int(size as i64),
        Value::List(list),
    ]))
}

pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest> {
    let v = decode(bytes)?;
    let list = v
        .as_list()
        .filter(|l| l.len() == 3)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?;
    let fmt = list[0]
        .as_u64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?;
    if fmt > MANIFEST_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("a list of pieces has format {fmt}"),
        );
    }
    let size = list[1]
        .as_u64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?
        as usize;
    let raw_pieces = list[2]
        .as_list()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?;
    let mut pieces = Vec::with_capacity(raw_pieces.len());
    let mut sum = 0usize;
    for item in raw_pieces {
        let pair = item
            .as_list()
            .filter(|p| p.len() == 2)
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?;
        let raw_slice = pair[0]
            .as_bytes()
            .filter(|b| b.len() == 32)
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?;
        let len = pair[1]
            .as_u64()
            .filter(|&l| l > 0)
            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a list of pieces is not readable"))?
            as usize;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(raw_slice);
        sum += len;
        pieces.push(ManifestPiece { raw, len });
    }
    if sum != size {
        return fail(
            ErrorCode::Damaged,
            "a list of pieces does not add up to its size",
        );
    }
    Ok(Manifest { size, pieces })
}

pub fn put_bytes(files: &mut PackFiles, bytes: &[u8]) -> Result<String> {
    let id = id_from_raw(Domain::Content, &hash_bytes(Domain::Content, bytes))?;
    if bytes.len() < WHOLE_LIMIT {
        files.put(&id, bytes)?;
        return Ok(id);
    }
    let mut pieces = Vec::new();
    let mut chunker = Chunker::new(bytes.len());
    let mut err: Option<OrchardError> = None;
    let mut emit = |piece: Vec<u8>| {
        if err.is_some() {
            return;
        }
        let raw = hash_bytes(Domain::Chunk, &piece);
        match chunk_id(&raw).and_then(|cid| files.put(&cid, &piece)) {
            Ok(_) => pieces.push(ManifestPiece {
                raw,
                len: piece.len(),
            }),
            Err(e) => err = Some(e),
        }
    };
    chunker.update(bytes, &mut emit);
    chunker.end(&mut emit);
    if let Some(e) = err {
        return Err(e);
    }
    let mid = manifest_id(&id)?;
    let mbytes = encode_manifest(bytes.len(), &pieces)?;
    files.put(&mid, &mbytes)?;
    files.flush()?;
    Ok(id)
}

pub fn state_of(files: &PackFiles, id: &str) -> Result<ObjectState> {
    parse_id(id, Some(Domain::Content))?;
    let whole = files.state(id)?;
    if whole == ObjectState::Present {
        return Ok(ObjectState::Present);
    }
    let mid = manifest_id(id)?;
    let list = files.state(&mid)?;
    if list == ObjectState::Present {
        return Ok(ObjectState::Present);
    }
    if whole == ObjectState::Removed || list == ObjectState::Removed {
        Ok(ObjectState::Removed)
    } else {
        Ok(ObjectState::Absent)
    }
}

pub fn get_bytes(files: &PackFiles, id: &str) -> Result<Option<Vec<u8>>> {
    let (_, expected_raw) = parse_id(id, Some(Domain::Content))?;
    if let Some(whole) = files.get(id)? {
        return Ok(Some(whole));
    }
    let mid = manifest_id(id)?;
    let Some(mbytes) = files.get(&mid)? else {
        return Ok(None);
    };
    let manifest = decode_manifest(&mbytes)?;
    let mut out = Vec::with_capacity(manifest.size);
    let mut h = hasher("content");
    for p in &manifest.pieces {
        let cid = chunk_id(&p.raw)?;
        let piece = files.get(&cid)?.ok_or_else(|| {
            OrchardError::new(ErrorCode::Damaged, format!("a piece of {id} is missing"))
        })?;
        if piece.len() != p.len {
            return fail(
                ErrorCode::Damaged,
                format!("a piece of {id} has the wrong length"),
            );
        }
        h.update(&piece);
        out.extend_from_slice(&piece);
    }
    let got: [u8; 32] = h.finalize().into();
    if got != expected_raw {
        return fail(
            ErrorCode::Damaged,
            format!("the pieces of {id} do not hash to its id"),
        );
    }
    Ok(Some(out))
}
