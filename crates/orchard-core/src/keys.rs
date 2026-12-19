use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_of, Domain};
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer as DalekSigner, SigningKey, Verifier, VerifyingKey};
use pkcs8::LineEnding;
use rand::rngs::OsRng;
use std::path::{Path, PathBuf};

pub const SIGNATURE_FORMAT: u64 = 1;
const SIGN_PREFIX: &[u8] = b"orchard:sign\0";

pub fn key_id_of(public_key: &[u8]) -> Result<String> {
    if public_key.len() != 32 {
        return fail(ErrorCode::BadId, "a public key is 32 bytes");
    }
    Ok(id_of(Domain::Key, public_key))
}

#[derive(Clone)]
pub struct KeySigner {
    pub key_id: String,
    pub public_key: [u8; 32],
    signing_key: SigningKey,
}

impl KeySigner {
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes();
        let key_id = id_of(Domain::Key, &public_key);
        Self {
            key_id,
            public_key,
            signing_key,
        }
    }

    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing_key)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut msg = Vec::with_capacity(SIGN_PREFIX.len() + message.len());
        msg.extend_from_slice(SIGN_PREFIX);
        msg.extend_from_slice(message);
        self.signing_key.sign(&msg).to_bytes()
    }

    /// Signs raw bytes without the Orchard domain prefix (e.g. for standard RFC 8037 EdDSA JWTs).
    pub fn sign_raw(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn from_pkcs8_pem(pem: &str, passphrase: Option<&str>) -> Result<Self> {
        let sk = if pem.contains("ENCRYPTED PRIVATE KEY") {
            let pass = passphrase.ok_or_else(|| {
                OrchardError::new(
                    ErrorCode::BadSignature,
                    "the key cannot be opened: wrong passphrase, or not a key",
                )
            })?;
            SigningKey::from_pkcs8_encrypted_pem(pem, pass).map_err(|_| {
                OrchardError::new(
                    ErrorCode::BadSignature,
                    "the key cannot be opened: wrong passphrase, or not a key",
                )
            })?
        } else {
            SigningKey::from_pkcs8_pem(pem).map_err(|_| {
                OrchardError::new(
                    ErrorCode::BadSignature,
                    "the key cannot be opened: wrong passphrase, or not a key",
                )
            })?
        };
        Ok(Self::from_signing_key(sk))
    }

    pub fn to_pkcs8_pem(&self, passphrase: Option<&str>) -> Result<String> {
        if let Some(pass) = passphrase {
            let doc = self
                .signing_key
                .to_pkcs8_encrypted_pem(&mut OsRng, pass, LineEnding::LF)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("pem encode failed: {e}")))?;
            Ok(doc.to_string())
        } else {
            let doc = self
                .signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("pem encode failed: {e}")))?;
            Ok(doc.to_string())
        }
    }
}

pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 32 || signature.len() != 64 {
        return false;
    }
    let Ok(vk_bytes): std::result::Result<[u8; 32], _> = public_key.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&vk_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    let mut msg = Vec::with_capacity(SIGN_PREFIX.len() + message.len());
    msg.extend_from_slice(SIGN_PREFIX);
    msg.extend_from_slice(message);
    vk.verify(&msg, &sig).is_ok()
}

pub fn check_key_name(name: &str) -> Result<&str> {
    let b = name.as_bytes();
    if b.is_empty()
        || b.len() > 64
        || !b[0].is_ascii_alphanumeric()
        || !b
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return fail(
            ErrorCode::Usage,
            "a key name is 1 to 64 letters, digits, dots, dashes or underscores",
        );
    }
    Ok(name)
}

pub fn key_file_of(key_dir: &Path, name: &str) -> Result<PathBuf> {
    check_key_name(name)?;
    Ok(key_dir.join(format!("{name}.pem")))
}

pub fn save_key_file(
    key_dir: &Path,
    name: &str,
    signer: &KeySigner,
    passphrase: Option<&str>,
) -> Result<PathBuf> {
    let file = key_file_of(key_dir, name)?;
    if file.exists() {
        return fail(
            ErrorCode::Exists,
            format!(
                "the key file {} exists already; a key is never overwritten",
                file.display()
            ),
        );
    }
    std::fs::create_dir_all(key_dir).map_err(|e| {
        OrchardError::new(ErrorCode::Fault, format!("cannot create key directory: {e}"))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(key_dir, std::fs::Permissions::from_mode(0o700));
    }
    let pem = signer.to_pkcs8_pem(passphrase)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&file)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write key: {e}")))?;
        f.write_all(pem.as_bytes())
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write key: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&file, pem.as_bytes())
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write key: {e}")))?;
    }
    Ok(file)
}

pub fn load_key_file(
    file: &Path,
    passphrase: Option<&str>,
    not_inside: &[&Path],
) -> Result<KeySigner> {
    let meta = std::fs::symlink_metadata(file).map_err(|_| {
        OrchardError::new(
            ErrorCode::Unknown,
            format!("there is no key file {}", file.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return fail(
            ErrorCode::KeyUnsafe,
            format!("the key file {} is a symbolic link", file.display()),
        );
    }
    if !meta.is_file() {
        return fail(
            ErrorCode::KeyUnsafe,
            format!("{} is not a plain file", file.display()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return fail(
                ErrorCode::KeyUnsafe,
                format!(
                    "the key file {} has {} names (hard links); keep one copy only, in your own key folder",
                    file.display(),
                    meta.nlink()
                ),
            );
        }
        if (meta.mode() & 0o077) != 0 {
            return fail(
                ErrorCode::KeyUnsafe,
                format!(
                    "the key file {} can be read by other users; run: chmod 600 \"{}\"",
                    file.display(),
                    file.display()
                ),
            );
        }
    }
    let real_file = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    for dir in not_inside {
        let real_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if real_file.starts_with(&real_dir) {
            return fail(
                ErrorCode::KeyUnsafe,
                format!(
                    "the key file {} lies inside {}; a private key never lives in a project or a store",
                    file.display(),
                    dir.display()
                ),
            );
        }
    }
    let pem = std::fs::read_to_string(file).map_err(|_| {
        OrchardError::new(
            ErrorCode::BadSignature,
            format!(
                "the key file {} cannot be opened: wrong passphrase, or not a key file",
                file.display()
            ),
        )
    })?;
    let sk = if pem.contains("ENCRYPTED PRIVATE KEY") {
        let pass = passphrase.ok_or_else(|| {
            OrchardError::new(
                ErrorCode::BadSignature,
                format!(
                    "the key file {} cannot be opened: wrong passphrase, or not a key file",
                    file.display()
                ),
            )
        })?;
        SigningKey::from_pkcs8_encrypted_pem(&pem, pass).map_err(|_| {
            OrchardError::new(
                ErrorCode::BadSignature,
                format!(
                    "the key file {} cannot be opened: wrong passphrase, or not a key file",
                    file.display()
                ),
            )
        })?
    } else {
        SigningKey::from_pkcs8_pem(&pem).map_err(|_| {
            OrchardError::new(
                ErrorCode::BadSignature,
                format!(
                    "the key file {} cannot be opened: wrong passphrase, or not a key file",
                    file.display()
                ),
            )
        })?
    };
    Ok(KeySigner::from_signing_key(sk))
}
