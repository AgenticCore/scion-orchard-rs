use crate::errors::{fail, ErrorCode, OrchardError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

pub const SEAL_FORMAT: u8 = 1;
pub const SEAL_MIN_BYTES: usize = 1 + 32 + 12 + 16;
const INFO: &[u8] = b"orchard:seal";

pub fn generate_vault_key() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret).to_bytes();
    (secret, public)
}

fn derive_key(shared: &[u8; 32], ephemeral: &[u8; 32], reader: &[u8; 32]) -> Result<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(reader);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = [0u8; 32];
    hk.expand(INFO, &mut okm)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "hkdf expand failed"))?;
    Ok(okm)
}

pub fn seal(reader_public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if reader_public.len() != 32 {
        return fail(ErrorCode::Usage, "a vault key is 32 bytes");
    }
    let mut reader_bytes = [0u8; 32];
    reader_bytes.copy_from_slice(reader_public);
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(reader_bytes)).to_bytes();
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(&shared, &eph_pub, &reader_bytes)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "aes key init failed"))?;
    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&eph_pub);
    aad[32..].copy_from_slice(&reader_bytes);

    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "aes-gcm encrypt failed"))?;

    let mut out = Vec::with_capacity(1 + 32 + 12 + ct_and_tag.len());
    out.push(SEAL_FORMAT);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

pub fn unseal(reader_private: &StaticSecret, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SEAL_MIN_BYTES {
        return fail(ErrorCode::Damaged, "a seal is cut off");
    }
    if sealed[0] != SEAL_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("a seal has format {}", sealed[0]),
        );
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&sealed[1..33]);
    let nonce_bytes = &sealed[33..45];
    let ct_and_tag = &sealed[45..];
    let reader_pub = PublicKey::from(reader_private).to_bytes();
    let shared = reader_private
        .diffie_hellman(&PublicKey::from(eph_pub))
        .to_bytes();
    let key = derive_key(&shared, &eph_pub, &reader_pub)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "aes key init failed"))?;
    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&eph_pub);
    aad[32..].copy_from_slice(&reader_pub);

    cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct_and_tag,
                aad: &aad,
            },
        )
        .map_err(|_| {
            OrchardError::new(
                ErrorCode::BadSignature,
                "the seal does not open with this key",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_unseal_roundtrip() {
        let (priv_k, pub_k) = generate_vault_key();
        let msg = b"top secret value";
        let sealed = seal(&pub_k, msg).unwrap();
        let opened = unseal(&priv_k, &sealed).unwrap();
        assert_eq!(opened, msg);
    }
}
