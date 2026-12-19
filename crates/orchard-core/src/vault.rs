use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain};
use crate::seal::{seal, unseal};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use x25519_dalek::StaticSecret;
use zeroize::Zeroize;

pub const VAULT_FORMAT: u64 = 1;
const FRAME: usize = 1024 * 1024;

pub fn seal_content(id: &str, readers: &[(&str, [u8; 32])], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let mut nonce_start = [0u8; 8];
    OsRng.fill_bytes(&mut nonce_start);
    let id_bytes = id_to_bytes(id, Some(Domain::Content))?;

    let mut sealed_readers = Vec::with_capacity(readers.len());
    for (admin_id, vault_pub) in readers {
        sealed_readers.push(Value::List(vec![
            Value::Bytes(id_to_bytes(admin_id, Some(Domain::Key))?),
            Value::Bytes(seal(vault_pub, &key)?),
        ]));
    }
    let head = encode(&Value::List(vec![
        Value::Int(VAULT_FORMAT as i64),
        Value::Bytes(id_bytes.clone()),
        Value::List(sealed_readers),
        Value::Bytes(nonce_start.to_vec()),
    ]))?;

    let mut out = Vec::with_capacity(4 + head.len() + plaintext.len() + 64);
    out.extend_from_slice(&(head.len() as u32).to_be_bytes());
    out.extend_from_slice(&head);

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "aes key init failed"))?;

    let mut frame_idx: u32 = 0;
    let mut pos = 0usize;
    loop {
        let end = (pos + FRAME).min(plaintext.len());
        let last = end >= plaintext.len();
        let piece = &plaintext[pos..end];
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_start);
        nonce[8..12].copy_from_slice(&frame_idx.to_be_bytes());
        frame_idx += 1;

        let mut aad = Vec::with_capacity(34);
        aad.extend_from_slice(&id_bytes);
        aad.push(u8::from(last));

        let ct_and_tag = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: piece, aad: &aad })
            .map_err(|_| OrchardError::new(ErrorCode::Fault, "vault encrypt failed"))?;

        out.extend_from_slice(&(piece.len() as u32).to_be_bytes());
        out.push(u8::from(last));
        out.extend_from_slice(&ct_and_tag);

        if last {
            break;
        }
        pos = end;
    }

    key.zeroize();
    Ok(out)
}

pub fn open_sealed(
    bytes: &[u8],
    id: &str,
    admin_key_id: &str,
    vault_private: &StaticSecret,
) -> Result<Vec<u8>> {
    let cut = || {
        OrchardError::new(
            ErrorCode::Damaged,
            format!("the sealed copy of {id} is cut off or changed"),
        )
    };
    if bytes.len() < 4 {
        return Err(cut());
    }
    let head_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if 4 + head_len > bytes.len() {
        return Err(cut());
    }
    let head_val = decode(&bytes[4..4 + head_len]).map_err(|_| cut())?;
    let head = head_val
        .as_list()
        .filter(|l| l.len() == 4)
        .ok_or_else(cut)?;
    let fmt = head[0].as_u64().ok_or_else(cut)?;
    if fmt > VAULT_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("the sealed copy has format {fmt}"),
        );
    }
    let content_id_bytes = head[1].as_bytes().ok_or_else(cut)?;
    if id_from_bytes(content_id_bytes, Some(Domain::Content)).map_err(|_| cut())? != id {
        return fail(
            ErrorCode::Damaged,
            format!("this is the sealed copy of another content, not of {id}"),
        );
    }
    let readers = head[2].as_list().ok_or_else(cut)?;
    let mut sealed_key: Option<&[u8]> = None;
    for r in readers {
        let pair = r.as_list().filter(|p| p.len() == 2).ok_or_else(cut)?;
        let kid = pair[0]
            .as_bytes()
            .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
            .ok_or_else(cut)?;
        if kid == admin_key_id {
            sealed_key = Some(pair[1].as_bytes().ok_or_else(cut)?);
            break;
        }
    }
    let sk = sealed_key.ok_or_else(|| {
        OrchardError::new(
            ErrorCode::NotAllowed,
            "this content was not sealed for your key",
        )
    })?;
    let mut key = unseal(vault_private, sk)?;
    let nonce_start = head[3]
        .as_bytes()
        .filter(|b| b.len() == 8)
        .ok_or_else(cut)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| cut())?;

    let mut out = Vec::new();
    let mut at = 4 + head_len;
    let mut n: u32 = 0;
    loop {
        if at + 5 > bytes.len() {
            key.zeroize();
            return Err(cut());
        }
        let len = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
            as usize;
        let last = bytes[at + 4];
        if len > FRAME || at + 5 + len + 16 > bytes.len() {
            key.zeroize();
            return Err(cut());
        }
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(nonce_start);
        nonce[8..12].copy_from_slice(&n.to_be_bytes());
        n += 1;

        let mut aad = Vec::with_capacity(34);
        aad.extend_from_slice(content_id_bytes);
        aad.push(u8::from(last != 0));

        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &bytes[at + 5..at + 5 + len + 16],
                    aad: &aad,
                },
            )
            .map_err(|_| cut())?;
        out.extend_from_slice(&plain);
        at += 5 + len + 16;
        if last != 0 {
            break;
        }
    }
    key.zeroize();
    if at != bytes.len() {
        return Err(cut());
    }
    Ok(out)
}
