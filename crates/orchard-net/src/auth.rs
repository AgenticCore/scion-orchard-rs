use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    #[serde(default)]
    pub nbf: i64,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JwtVerifierConfig {
    pub public_key: [u8; 32],
    pub issuer: String,
    pub audience: String,
    pub required_scope: Option<String>,
}

/// RFC 7517 JWK entry for Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkEntry {
    pub kty: String,
    pub crv: String,
    pub kid: String,
    pub x: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

/// Multi-key JWKS registry supporting zero-downtime key rotation by `kid`.
#[derive(Debug, Clone, Default)]
pub struct JwksKeySet {
    keys: BTreeMap<String, [u8; 32]>,
}

impl JwksKeySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, kid: impl Into<String>, public_key: [u8; 32]) {
        self.keys.insert(kid.into(), public_key);
    }

    pub fn parse_json(raw: &str) -> Result<Self> {
        let doc: JwksDocument = serde_json::from_str(raw)
            .map_err(|e| OrchardError::new(ErrorCode::Usage, format!("invalid JWKS JSON: {e}")))?;
        let mut set = Self::new();
        for k in doc.keys {
            if k.kty != "OKP" || k.crv != "Ed25519" {
                continue;
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(&k.x)
                .map_err(|_| OrchardError::new(ErrorCode::Usage, "invalid base64url in JWK x"))?;
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| OrchardError::new(ErrorCode::Usage, "JWK Ed25519 key must be 32 bytes"))?;
            set.insert(k.kid, arr);
        }
        if set.keys.is_empty() {
            return fail(ErrorCode::Usage, "JWKS contains no valid OKP/Ed25519 keys");
        }
        Ok(set)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read JWKS file: {e}")))?;
        Self::parse_json(&raw)
    }

    pub fn to_jwks_json(&self) -> Result<String> {
        let keys: Vec<JwkEntry> = self
            .keys
            .iter()
            .map(|(kid, pk)| JwkEntry {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                kid: kid.clone(),
                x: URL_SAFE_NO_PAD.encode(pk),
            })
            .collect();
        serde_json::to_string_pretty(&JwksDocument { keys })
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))
    }

    pub fn resolve(&self, kid: Option<&str>) -> Result<[u8; 32]> {
        if let Some(id) = kid {
            self.keys.get(id).copied().ok_or_else(|| {
                OrchardError::new(ErrorCode::NotAllowed, format!("unknown JWT kid '{id}'"))
            })
        } else if self.keys.len() == 1 {
            self.keys
                .values()
                .next()
                .copied()
                .ok_or_else(|| OrchardError::new(ErrorCode::NotAllowed, "empty JWKS"))
        } else {
            fail(ErrorCode::NotAllowed, "JWT missing kid header for multi-key JWKS")
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Denylist of revoked JWT IDs (`jti`).
#[derive(Debug, Clone, Default)]
pub struct JtiRevocationList {
    revoked: HashSet<String>,
}

impl JtiRevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, jti: impl Into<String>) {
        self.revoked.insert(jti.into());
    }

    pub fn is_revoked(&self, jti: &str) -> bool {
        self.revoked.contains(jti)
    }
}

/// Mints a short-lived, audience-bound RFC 8037 EdDSA (Ed25519) JWT.
pub fn mint_eddsa_jwt(
    signer: &KeySigner,
    issuer: &str,
    subject: &str,
    audience: &str,
    scope: &str,
    ttl_secs: i64,
    now_secs: i64,
) -> Result<String> {
    mint_eddsa_jwt_with_jti(signer, issuer, subject, audience, scope, ttl_secs, now_secs, None)
}

/// Mints a short-lived, audience-bound RFC 8037 EdDSA JWT with an optional `jti` token ID.
#[allow(clippy::too_many_arguments)]
pub fn mint_eddsa_jwt_with_jti(
    signer: &KeySigner,
    issuer: &str,
    subject: &str,
    audience: &str,
    scope: &str,
    ttl_secs: i64,
    now_secs: i64,
    jti: Option<&str>,
) -> Result<String> {
    if ttl_secs <= 0 || ttl_secs > 86_400 {
        return fail(ErrorCode::Usage, "JWT ttl_secs must be between 1 and 86400");
    }
    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: "JWT".to_string(),
        kid: Some(signer.key_id.clone()),
    };
    let claims = JwtClaims {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: audience.to_string(),
        exp: now_secs + ttl_secs,
        nbf: now_secs,
        iat: now_secs,
        scope: scope.to_string(),
        jti: jti.map(|s| s.to_string()),
    };
    let h_json = serde_json::to_vec(&header)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let c_json = serde_json::to_vec(&claims)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&h_json),
        URL_SAFE_NO_PAD.encode(&c_json)
    );
    let sig = signer.sign_raw(signing_input.as_bytes());
    Ok(format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(sig)
    ))
}

/// Verifies an RFC 8037 EdDSA (Ed25519) JWT against issuer, audience, expiration, nbf, and required scope.
pub fn verify_eddsa_jwt(
    token: &str,
    cfg: &JwtVerifierConfig,
    now_secs: i64,
) -> Result<JwtClaims> {
    let mut jwks = JwksKeySet::new();
    // Single-key fallback: accept any kid matching this configured verifying key.
    jwks.insert("__single__", cfg.public_key);
    verify_eddsa_jwt_inner(
        token,
        &cfg.issuer,
        &cfg.audience,
        cfg.required_scope.as_deref(),
        None,
        now_secs,
        |_| Ok(cfg.public_key),
    )
}

/// Verifies an RFC 8037 EdDSA JWT against a rotating JWKS key set and optional `jti` revocation list.
pub fn verify_eddsa_jwt_with_jwks(
    token: &str,
    jwks: &JwksKeySet,
    issuer: &str,
    audience: &str,
    required_scope: Option<&str>,
    revoked: Option<&JtiRevocationList>,
    now_secs: i64,
) -> Result<JwtClaims> {
    verify_eddsa_jwt_inner(
        token,
        issuer,
        audience,
        required_scope,
        revoked,
        now_secs,
        |kid| jwks.resolve(kid),
    )
}

fn verify_eddsa_jwt_inner<F>(
    token: &str,
    issuer: &str,
    audience: &str,
    required_scope: Option<&str>,
    revoked: Option<&JtiRevocationList>,
    now_secs: i64,
    resolve_pk: F,
) -> Result<JwtClaims>
where
    F: FnOnce(Option<&str>) -> Result<[u8; 32]>,
{
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return fail(ErrorCode::NotAllowed, "malformed JWT");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT header encoding"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT header JSON"))?;
    if header.alg != "EdDSA" {
        return fail(ErrorCode::NotAllowed, "unsupported JWT algorithm (expected EdDSA)");
    }

    let pk = resolve_pk(header.kid.as_deref())?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT signature encoding"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid Ed25519 signature length"))?;
    let signature = Signature::from_bytes(&sig_arr);
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|_| OrchardError::new(ErrorCode::Fault, "invalid JWT verifying key"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "JWT signature verification failed"))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT claims encoding"))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT claims JSON"))?;

    if let (Some(denylist), Some(ref jti)) = (revoked, &claims.jti) {
        if denylist.is_revoked(jti) {
            return fail(ErrorCode::NotAllowed, "JWT token has been revoked (jti)");
        }
    }
    if claims.iss != issuer {
        return fail(ErrorCode::NotAllowed, "JWT issuer mismatch");
    }
    if claims.aud != audience {
        return fail(ErrorCode::NotAllowed, "JWT audience mismatch");
    }
    if now_secs >= claims.exp {
        return fail(ErrorCode::NotAllowed, "JWT token expired");
    }
    if claims.nbf > 0 && now_secs < claims.nbf {
        return fail(ErrorCode::NotAllowed, "JWT token not yet valid");
    }
    if let Some(req_scope) = required_scope {
        let has_scope = claims
            .scope
            .split_whitespace()
            .any(|s| s == req_scope || s == "orchard:admin");
        if !has_scope {
            return fail(
                ErrorCode::NotAllowed,
                format!("JWT missing required scope '{req_scope}'"),
            );
        }
    }
    Ok(claims)
}

/// Zero-restart hot-reloading JWKS + `jti` revocation state backed by atomic files on disk.
/// Checks file modification times (`mtime`) and swaps in-memory key/denylist state without
/// dropping in-flight requests or restarting the server.
pub struct HotReloadAuthState {
    jwks_path: std::path::PathBuf,
    jti_path: Option<std::path::PathBuf>,
    jwks: std::sync::RwLock<(Option<std::time::SystemTime>, JwksKeySet)>,
    denylist: std::sync::RwLock<(Option<std::time::SystemTime>, JtiRevocationList)>,
}

impl HotReloadAuthState {
    pub fn load(jwks_path: std::path::PathBuf, jti_path: Option<std::path::PathBuf>) -> Result<Self> {
        let initial_jwks = JwksKeySet::load_file(&jwks_path)?;
        let jwks_mtime = std::fs::metadata(&jwks_path).and_then(|m| m.modified()).ok();
        let (jti_mtime, initial_jti) = if let Some(ref jp) = jti_path {
            if jp.exists() {
                let mt = std::fs::metadata(jp).and_then(|m| m.modified()).ok();
                (mt, load_jti_denylist_file(jp)?)
            } else {
                (None, JtiRevocationList::new())
            }
        } else {
            (None, JtiRevocationList::new())
        };
        Ok(Self {
            jwks_path,
            jti_path,
            jwks: std::sync::RwLock::new((jwks_mtime, initial_jwks)),
            denylist: std::sync::RwLock::new((jti_mtime, initial_jti)),
        })
    }

    /// Checks `mtime` on JWKS and `jti` denylist files and atomically reloads if updated.
    pub fn reload_if_changed(&self) -> Result<bool> {
        let mut reloaded = false;
        if let Ok(meta) = std::fs::metadata(&self.jwks_path) {
            if let Ok(mt) = meta.modified() {
                let needs = self
                    .jwks
                    .read()
                    .map(|g| g.0 != Some(mt))
                    .unwrap_or(true);
                if needs {
                    let fresh = JwksKeySet::load_file(&self.jwks_path)?;
                    if let Ok(mut w) = self.jwks.write() {
                        *w = (Some(mt), fresh);
                        reloaded = true;
                    }
                }
            }
        }
        if let Some(ref jp) = self.jti_path {
            if let Ok(meta) = std::fs::metadata(jp) {
                if let Ok(mt) = meta.modified() {
                    let needs = self
                        .denylist
                        .read()
                        .map(|g| g.0 != Some(mt))
                        .unwrap_or(true);
                    if needs {
                        let fresh = load_jti_denylist_file(jp)?;
                        if let Ok(mut w) = self.denylist.write() {
                            *w = (Some(mt), fresh);
                            reloaded = true;
                        }
                    }
                }
            }
        }
        Ok(reloaded)
    }

    pub fn verify_bearer(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
        required_scope: Option<&str>,
        now_secs: i64,
    ) -> Result<JwtClaims> {
        let _ = self.reload_if_changed();
        let jwks_guard = self
            .jwks
            .read()
            .map_err(|_| OrchardError::new(ErrorCode::Fault, "JWKS lock poisoned"))?;
        let jti_guard = self
            .denylist
            .read()
            .map_err(|_| OrchardError::new(ErrorCode::Fault, "JTI lock poisoned"))?;
        verify_eddsa_jwt_with_jwks(
            token,
            &jwks_guard.1,
            issuer,
            audience,
            required_scope,
            Some(&jti_guard.1),
            now_secs,
        )
    }
}

pub fn load_jti_denylist_file(path: &Path) -> Result<JtiRevocationList> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read jti denylist: {e}")))?;
    let mut list = JtiRevocationList::new();
    for line in raw.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            list.revoke(t);
        }
    }
    Ok(list)
}
