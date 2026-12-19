use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_git_rev(rev: &str) -> Result<()> {
    if rev.is_empty()
        || rev.starts_with('-')
        || rev.contains("..")
        || rev.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ')
    {
        return fail(ErrorCode::Usage, format!("invalid git revision: {rev}"));
    }
    Ok(())
}

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{append_ledger, now_ms, read_ledger};
use orchard_core::store::Store;
use orchard_vcs::work::read_folder;
use serde::Serialize;

use crate::util::head_files;

pub const IMPORTS_LOG: &str = "imports";

#[derive(Debug, Clone, Serialize)]
pub struct GitImportRecord {
    pub id: String,
    pub repo: String,
    pub branch: String,
    pub commit: String,
    pub change: String,
    pub files: usize,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitCompareResult {
    pub repo: String,
    pub branch: String,
    pub line: String,
    pub git_commit: String,
    pub only_in_git: Vec<String>,
    pub only_in_orchard: Vec<String>,
    pub different: Vec<String>,
    pub same: usize,
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("failed to run git: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return fail(
            ErrorCode::Usage,
            format!("git {} failed: {}", args.join(" "), stderr.trim()),
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Imports the current working tree of a local Git repository into the Orchard store
/// and records a signed provenance entry in the `imports` ledger log.
pub fn git_import(
    store: &mut Store,
    signer: &KeySigner,
    repo_path: &Path,
    line: &str,
    reason: Option<&str>,
) -> Result<GitImportRecord> {
    if !repo_path.exists() {
        return fail(
            ErrorCode::BadPath,
            format!("git repository not found: {}", repo_path.display()),
        );
    }
    let commit = run_git(repo_path, &["rev-parse", "HEAD"])?;
    let branch = run_git(repo_path, &["rev-parse", "--abbrev-ref", "HEAD"])
        .unwrap_or_else(|_| "HEAD".to_string());
    let msg = reason
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("git import {}@{}", branch, &commit[..commit.len().min(12)]));

    let read_res = read_folder(store, repo_path, line, &msg, signer, now_ms())?;

    let change_id = read_res.change;
    let files_count = read_res.added + read_res.changed;

    let mut payload = BTreeMap::new();
    payload.insert(
        "repo".to_string(),
        Value::Text(repo_path.to_string_lossy().to_string()),
    );
    payload.insert("branch".to_string(), Value::Text(branch.clone()));
    payload.insert("commit".to_string(), Value::Text(commit.clone()));
    payload.insert("line".to_string(), Value::Text(line.to_string()));
    payload.insert("change".to_string(), Value::Text(change_id.clone()));
    payload.insert("files".to_string(), Value::Int(files_count as i64));

    let ev = append_ledger(store, IMPORTS_LOG, "git-import", payload, &[signer], now_ms())?;
    Ok(GitImportRecord {
        id: ev.id,
        repo: repo_path.to_string_lossy().to_string(),
        branch,
        commit,
        change: change_id,
        files: files_count,
        by: ev.who,
        at: ev.at,
    })
}

/// Compares tracked files in a Git repository against the head of an Orchard line.
pub fn git_compare(
    store: &Store,
    repo_path: &Path,
    line: &str,
    branch: Option<&str>,
) -> Result<GitCompareResult> {
    if !repo_path.exists() {
        return fail(
            ErrorCode::BadPath,
            format!("git repository not found: {}", repo_path.display()),
        );
    }
    let rev = branch.unwrap_or("HEAD");
    validate_git_rev(rev)?;
    let commit = run_git(repo_path, &["rev-parse", "--verify", rev])?;
    let raw_files = run_git(repo_path, &["ls-tree", "-r", "--name-only", rev, "--"])?;
    let git_files: Vec<String> = raw_files
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();

    let (_, orchard_map) = head_files(store, line)?;

    let mut only_in_git = Vec::new();
    let mut only_in_orchard = Vec::new();
    let mut different = Vec::new();
    let mut same = 0usize;

    let git_set: std::collections::BTreeSet<String> = git_files.iter().cloned().collect();
    for gf in &git_files {
        match orchard_map.get(gf) {
            None => only_in_git.push(gf.clone()),
            Some(entry) => {
                let out = Command::new("git")
                    .arg("-C")
                    .arg(repo_path)
                    .args(["show", &format!("{rev}:{gf}")])
                    .output()
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("git show: {e}")))?;
                let git_bytes = out.stdout;
                let orch_bytes =
                    orchard_core::content::get_bytes(&store.files, &entry.hash)?.unwrap_or_default();
                if git_bytes == orch_bytes {
                    same += 1;
                } else {
                    different.push(gf.clone());
                }
            }
        }
    }
    for of in orchard_map.keys() {
        if !git_set.contains(of) {
            only_in_orchard.push(of.clone());
        }
    }

    Ok(GitCompareResult {
        repo: repo_path.to_string_lossy().to_string(),
        branch: rev.to_string(),
        line: line.to_string(),
        git_commit: commit,
        only_in_git,
        only_in_orchard,
        different,
        same,
    })
}

/// Lists all git-to-orchard commit mappings recorded in the `imports` log.
pub fn git_map(store: &Store) -> Result<Vec<GitImportRecord>> {
    let entries = read_ledger(store, IMPORTS_LOG)?;
    let mut out = Vec::new();
    for ev in entries {
        if ev.kind == "git-import" {
            out.push(GitImportRecord {
                id: ev.id,
                repo: ev.payload.get("repo").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                branch: ev.payload.get("branch").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                commit: ev.payload.get("commit").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                change: ev.payload.get("change").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                files: ev.payload.get("files").and_then(|v| v.as_i64()).unwrap_or(0) as usize,
                by: ev.who,
                at: ev.at,
            });
        }
    }
    Ok(out)
}

/// Looks up a git import record by git commit SHA prefix or orchard change ID.
pub fn git_commit_lookup(store: &Store, id: &str) -> Result<GitImportRecord> {
    let all = git_map(store)?;
    all.into_iter()
        .find(|r| r.commit.starts_with(id) || r.change == id || r.id == id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("no git mapping for {id}")))
}

/// Exports the current head of an Orchard line into a standalone Git bundle file.
pub fn git_bundle(store: &Store, line: &str, out_file: &Path) -> Result<(String, usize)> {
    orchard_core::refs::check_ref_name(line)?;
    validate_git_rev(line)?;
    let (_, files) = head_files(store, line)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "orchard-git-bundle-{}-{}-{}",
        std::process::id(),
        now_ms(),
        seq
    ));
    fs::create_dir_all(&tmp)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("temp dir: {e}")))?;
    let _guard = TempDirGuard(tmp.clone());

    let mut written = 0usize;
    for (rel, entry) in &files {
        orchard_core::paths::split_path(rel)?;
        let dest = tmp.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
        let bytes = orchard_core::content::get_bytes(&store.files, &entry.hash)?.unwrap_or_default();
        fs::write(&dest, bytes)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
        written += 1;
    }

    run_git(&tmp, &["init", "-b", line])?;
    run_git(&tmp, &["config", "user.name", "scion-orchard"])?;
    run_git(&tmp, &["config", "user.email", "orchard@local"])?;
    run_git(&tmp, &["add", "."])?;
    run_git(&tmp, &["commit", "-m", &format!("Orchard export ({line})")])?;

    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
    }
    let abs_out = if out_file.is_absolute() {
        out_file.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| Path::new(".").to_path_buf())
            .join(out_file)
    };
    run_git(
        &tmp,
        &["bundle", "create", &abs_out.to_string_lossy(), "--all"],
    )?;
    let _ = fs::remove_dir_all(&tmp);
    Ok((abs_out.to_string_lossy().to_string(), written))
}
