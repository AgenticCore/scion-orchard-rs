use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::keys::KeySigner;
use std::process::{Command, Stdio};

pub const KEYRING_SERVICE: &str = "scion-orchard";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBackend {
    File,
    OsKeyring,
    Auto,
}

impl KeyBackend {
    pub fn from_env() -> Self {
        match std::env::var("ORCHARD_KEY_BACKEND")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "keyring" | "os" => Self::OsKeyring,
            "file" | "pem" => Self::File,
            _ => Self::Auto,
        }
    }
}

/// Checks whether a native OS keyring helper is available on this host.
pub fn os_keyring_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        Command::new("security")
            .arg("-h")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("secret-tool")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("powershell")
            .args(["-NoProfile", "-Command", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

fn validate_key_label(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return fail(ErrorCode::Usage, "invalid keyring account name");
    }
    Ok(())
}

/// Stores a signing key's PKCS#8 PEM inside the native OS keyring (macOS Keychain,
/// Linux libsecret `secret-tool`, or Windows DPAPI ProtectedData).
pub fn store_in_os_keyring(name: &str, signer: &KeySigner, passphrase: Option<&str>) -> Result<()> {
    validate_key_label(name)?;
    let pem = signer.to_pkcs8_pem(passphrase)?;
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                KEYRING_SERVICE,
                "-a",
                name,
                "-w",
                &pem,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("macOS Keychain failed: {e}")))?;
        if !status.success() {
            return fail(ErrorCode::Fault, "macOS Keychain refused to store key");
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &format!("Orchard key {name}"),
                "service",
                KEYRING_SERVICE,
                "account",
                name,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                OrchardError::new(
                    ErrorCode::Fault,
                    format!("Linux secret-tool unavailable: {e}"),
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(pem.as_bytes())
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("secret-tool stdin: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("secret-tool wait: {e}")))?;
        if !status.success() {
            return fail(ErrorCode::Fault, "Linux secret-tool failed to store key");
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::io::Write;
        let script = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$raw = [Console]::In.ReadToEnd()
$bytes = [Text.Encoding]::UTF8.GetBytes($raw)
$enc = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$dir = Join-Path $env:LOCALAPPDATA 'scion-orchard-keys'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
[IO.File]::WriteAllBytes((Join-Path $dir "$env:ORCHARD_DPAPI_NAME.dpapi"), $enc)
"#;
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .env("ORCHARD_DPAPI_NAME", name)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("Windows DPAPI spawn: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(pem.as_bytes())
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("Windows DPAPI stdin: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("Windows DPAPI wait: {e}")))?;
        if !status.success() {
            return fail(ErrorCode::Fault, "Windows DPAPI failed to protect key");
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (name, pem);
        fail(ErrorCode::NotAllowed, "OS keyring not supported on this platform")
    }
}

/// Loads a signing key from the native OS keyring (macOS Keychain, Linux `secret-tool`,
/// or Windows DPAPI ProtectedData).
pub fn load_from_os_keyring(name: &str, passphrase: Option<&str>) -> Result<KeySigner> {
    validate_key_label(name)?;
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("security")
            .args(["find-generic-password", "-s", KEYRING_SERVICE, "-a", name, "-w"])
            .output()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("macOS Keychain failed: {e}")))?;
        if !out.status.success() {
            return fail(ErrorCode::Fault, format!("key '{name}' not found in macOS Keychain"));
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from Keychain"))?;
        KeySigner::from_pkcs8_pem(pem.trim(), passphrase)
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", KEYRING_SERVICE, "account", name])
            .output()
            .map_err(|e| {
                OrchardError::new(
                    ErrorCode::Fault,
                    format!("Linux secret-tool unavailable: {e}"),
                )
            })?;
        if !out.status.success() || out.stdout.is_empty() {
            return fail(
                ErrorCode::Fault,
                format!("key '{name}' not found in Linux secret-service"),
            );
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from secret-tool"))?;
        KeySigner::from_pkcs8_pem(pem.trim(), passphrase)
    }
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$p = Join-Path (Join-Path $env:LOCALAPPDATA 'scion-orchard-keys') "$env:ORCHARD_DPAPI_NAME.dpapi"
if (-not (Test-Path $p)) { exit 2 }
$enc = [IO.File]::ReadAllBytes($p)
$raw = [Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Text.Encoding]::UTF8.GetString($raw))
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .env("ORCHARD_DPAPI_NAME", name)
            .output()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("Windows DPAPI failed: {e}")))?;
        if !out.status.success() || out.stdout.is_empty() {
            return fail(
                ErrorCode::Fault,
                format!("key '{name}' not found in Windows DPAPI store"),
            );
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from DPAPI"))?;
        KeySigner::from_pkcs8_pem(pem.trim(), passphrase)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (name, passphrase);
        fail(ErrorCode::NotAllowed, "OS keyring not supported on this platform")
    }
}

/// Hardware-key / external signer plug-in hook (e.g., YubiKey / PKCS#11 / ssh-agent wrapper).
/// Invokes an explicit executable binary (no shell interpolation), pipes the message bytes on
/// stdin, and parses a 64-byte raw or 128-hex-char Ed25519 signature from stdout.
pub fn sign_via_external_hook(executable: &str, payload: &[u8]) -> Result<[u8; 64]> {
    use std::io::Write;
    if executable.trim().is_empty()
        || executable.contains('\n')
        || executable.contains('\r')
        || executable.contains('\0')
    {
        return fail(ErrorCode::Usage, "invalid ORCHARD_SIGNER_CMD executable");
    }
    let mut child = Command::new(executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            OrchardError::new(
                ErrorCode::Fault,
                format!("external signer '{executable}' failed to spawn: {e}"),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("signer stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("signer wait: {e}")))?;
    if !out.status.success() {
        return fail(ErrorCode::BadSignature, "external hardware signer returned non-zero status");
    }
    if out.stdout.len() == 64 {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&out.stdout);
        return Ok(sig);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hex_str = text.trim();
    if hex_str.len() == 128 {
        let raw = hex::decode(hex_str).map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid hex from external signer"))?;
        let arr: [u8; 64] = raw
            .try_into()
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "external signature must be 64 bytes"))?;
        return Ok(arr);
    }
    fail(
        ErrorCode::BadSignature,
        "external hardware signer must output 64 raw bytes or 128 hex characters",
    )
}
