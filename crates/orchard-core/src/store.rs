use crate::change::{decode_change, ChangeRecord};
use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_of, Domain};
use crate::packs::PackFiles;
use crate::records::SqliteRecords;
use crate::tree::{build_tree_from_flat, read_root, walk_tree, write_root, FlatFile};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STORE_FORMAT: u64 = 1;
pub const DERIVED_LAYOUT: &str = "4";
pub const CLASSES: &[&str] = &["code", "internal", "notes"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreJson {
    pub format: u64,
    pub id: String,
    pub records: String,
    pub files: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct Genesis {
    pub format: u64,
    pub name: String,
    pub cls: String,
    pub owner: [u8; 32],
    pub time: i64,
    pub nonce: [u8; 16],
}

pub fn check_store_name(name: &str) -> Result<&str> {
    let b = name.as_bytes();
    if b.is_empty()
        || b.len() > 100
        || !b[0].is_ascii_alphanumeric()
        || !b
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'_' | b'-'))
    {
        return fail(
            ErrorCode::Usage,
            "a store name is 1 to 100 letters, digits, spaces, dots, dashes or underscores",
        );
    }
    Ok(name)
}

pub fn encode_genesis(
    name: &str,
    cls: &str,
    owner: &[u8; 32],
    time: i64,
    nonce: &[u8; 16],
) -> Result<(String, Vec<u8>)> {
    check_store_name(name)?;
    if !CLASSES.contains(&cls) {
        return fail(
            ErrorCode::Usage,
            format!("the class of a store is one of: {}", CLASSES.join(", ")),
        );
    }
    if time < 0 {
        return fail(
            ErrorCode::Usage,
            "the time must be a whole number of milliseconds",
        );
    }
    let bytes = encode(&Value::List(vec![
        Value::Int(STORE_FORMAT as i64),
        Value::Text(name.to_string()),
        Value::Text(cls.to_string()),
        Value::Bytes(owner.to_vec()),
        Value::Int(time),
        Value::Bytes(nonce.to_vec()),
    ]))?;
    let id = id_of(Domain::Record, &bytes);
    Ok((id, bytes))
}

pub fn decode_genesis(bytes: &[u8]) -> Result<Genesis> {
    let v = decode(bytes)?;
    let parts = v.as_list().filter(|l| l.len() == 6).ok_or_else(|| {
        OrchardError::new(ErrorCode::Damaged, "the first record of the store is not readable")
    })?;
    let format = parts[0].as_u64().ok_or_else(|| {
        OrchardError::new(ErrorCode::Damaged, "the first record of the store is not readable")
    })?;
    if format > STORE_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("the store has format {format}; this program reads up to {STORE_FORMAT}"),
        );
    }
    let name = parts[1]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis name"))?
        .to_string();
    let cls = parts[2]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis class"))?
        .to_string();
    let owner_slice = parts[3]
        .as_bytes()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis owner"))?;
    let mut owner = [0u8; 32];
    owner.copy_from_slice(owner_slice);
    let time = parts[4]
        .as_i64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis time"))?;
    let nonce_slice = parts[5]
        .as_bytes()
        .filter(|b| b.len() == 16)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis nonce"))?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(nonce_slice);
    Ok(Genesis {
        format,
        name,
        cls,
        owner,
        time,
        nonce,
    })
}

pub struct Store {
    pub dir: PathBuf,
    pub id: String,
    pub genesis: Genesis,
    pub read_only: bool,
    pub records: SqliteRecords,
    pub derived: SqliteRecords,
    pub files: PackFiles,
}

impl Store {
    pub fn init(dir: &Path, name: &str, cls: &str, owner: &[u8; 32], time: i64) -> Result<Self> {
        let store_json_path = dir.join("store.json");
        if store_json_path.exists() {
            return fail(
                ErrorCode::Exists,
                format!("a store exists already in {}", dir.display()),
            );
        }
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let (id, gbytes) = encode_genesis(name, cls, owner, time, &nonce)?;
        std::fs::create_dir_all(dir).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot create store dir: {e}"))
        })?;
        let records = SqliteRecords::open(&dir.join("records.sqlite"), true, false, false)?;
        let _files = PackFiles::open(&dir.join("files"), true, false, false)?;
        records.append("genesis", &id, &gbytes)?;
        records.settle()?;
        drop(records);
        drop(_files);

        let info = StoreJson {
            format: STORE_FORMAT,
            id,
            records: "sqlite".to_string(),
            files: "packs".to_string(),
            replica: None,
        };
        let mut json_str = serde_json::to_string_pretty(&info)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        json_str.push('\n');
        std::fs::write(&store_json_path, json_str)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write store.json: {e}")))?;
        Self::open(dir, false)
    }

    pub fn open(dir: &Path, read_only: bool) -> Result<Self> {
        let store_json_path = dir.join("store.json");
        if !store_json_path.exists() {
            return fail(
                ErrorCode::NoStore,
                format!("there is no store in {}", dir.display()),
            );
        }
        let raw = std::fs::read_to_string(&store_json_path).map_err(|_| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("{} is not readable", store_json_path.display()),
            )
        })?;
        let info: StoreJson = serde_json::from_str(&raw).map_err(|_| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("{} is not readable", store_json_path.display()),
            )
        })?;
        if info.format < 1 {
            return fail(
                ErrorCode::Damaged,
                format!("{} has no format number", store_json_path.display()),
            );
        }
        if info.format > STORE_FORMAT {
            return fail(
                ErrorCode::BadFormat,
                format!(
                    "the store has format {}; this program reads up to {STORE_FORMAT}",
                    info.format
                ),
            );
        }
        if info.records != "sqlite" || info.files != "packs" {
            return fail(
                ErrorCode::BadFormat,
                format!(
                    "unsupported backends: records={}, files={}",
                    info.records, info.files
                ),
            );
        }

        let records = SqliteRecords::open(&dir.join("records.sqlite"), false, read_only, false)?;
        let files = PackFiles::open(&dir.join("files"), false, read_only, false)?;
        let first = records.at("genesis", 1)?.ok_or_else(|| {
            OrchardError::new(ErrorCode::Damaged, "the store has no first record")
        })?;
        if first.key != info.id || id_of(Domain::Record, &first.body) != info.id {
            return fail(
                ErrorCode::Damaged,
                "the first record does not hash to the id of the store",
            );
        }
        let genesis = decode_genesis(&first.body)?;

        let derived_path = dir.join("derived.sqlite");
        let derived = if read_only {
            if derived_path.exists() {
                SqliteRecords::open(&derived_path, false, true, true)?
            } else {
                SqliteRecords::open(Path::new(":memory:"), true, false, true)?
            }
        } else {
            let d = SqliteRecords::open(&derived_path, !derived_path.exists(), false, true)?;
            let layout_ok = d
                .get("meta", "layout")?
                .is_some_and(|(v, _)| v == DERIVED_LAYOUT.as_bytes());
            if !layout_ok {
                d.transaction(|tx| {
                    for map in tx.maps()? {
                        tx.clear_map(&map)?;
                    }
                    tx.set("meta", "layout", DERIVED_LAYOUT.as_bytes(), None)?;
                    Ok(())
                })?;
            }
            d
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            id: info.id,
            genesis,
            read_only,
            records,
            derived,
            files,
        })
    }

    pub fn change(&self, id: &str) -> Result<Option<ChangeRecord>> {
        let Some(row) = self.records.last("changes", id)? else {
            return Ok(None);
        };
        let c = decode_change(&row.body)?;
        if c.id != id {
            return fail(
                ErrorCode::Damaged,
                format!("change {id} does not hash to its id"),
            );
        }
        Ok(Some(c))
    }

    pub fn files_at(&self, change_id: Option<&str>) -> Result<BTreeMap<String, FlatFile>> {
        let Some(cid) = change_id else {
            return Ok(BTreeMap::new());
        };
        if let Some(root_opt) = read_root(&self.derived, cid)? {
            let mut out = BTreeMap::new();
            walk_tree(&self.derived, root_opt.as_deref(), "", &mut out)?;
            return Ok(out);
        }
        // Replay along first-parent chain
        let mut chain = Vec::new();
        let mut cur = Some(cid.to_string());
        let mut base_files = BTreeMap::new();
        while let Some(id) = cur {
            if let Some(root_opt) = read_root(&self.derived, &id)? {
                walk_tree(&self.derived, root_opt.as_deref(), "", &mut base_files)?;
                break;
            }
            let c = self.change(&id)?.ok_or_else(|| {
                OrchardError::new(ErrorCode::Unknown, format!("there is no change {id}"))
            })?;
            cur = c.parents.first().cloned();
            chain.push(c);
        }
        for c in chain.into_iter().rev() {
            for e in &c.entries {
                match &e.hash {
                    None => {
                        base_files.remove(&e.path);
                    }
                    Some(h) => {
                        base_files.insert(
                            e.path.clone(),
                            FlatFile {
                                path: e.path.clone(),
                                mode: e.mode as u64,
                                hash: h.clone(),
                            },
                        );
                    }
                }
            }
            if !self.read_only {
                let root_id = build_tree_from_flat(&self.derived, &base_files)?;
                write_root(&self.derived, &c.id, root_id.as_deref())?;
            }
        }
        Ok(base_files)
    }

    pub fn settle(&self) -> Result<()> {
        self.records.settle()?;
        self.derived.settle()?;
        self.files.settle()?;
        Ok(())
    }
}

/// Cross-process exclusive write lock guard using atomic lockfile creation (`.orchard.lock`).
/// Automatically removes the lockfile on Drop so the store stays clean for verification.
#[derive(Debug)]
pub struct StoreWriteLock {
    path: PathBuf,
}

impl StoreWriteLock {
    pub fn acquire(store_dir: &Path) -> Result<Self> {
        let wait_ms = std::env::var("ORCHARD_LOCK_WAIT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        Self::acquire_with_wait(store_dir, wait_ms)
    }

    pub fn acquire_with_wait(store_dir: &Path, max_wait_ms: u64) -> Result<Self> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_wait_ms);
        let mut backoff_ms = 10u64;
        loop {
            match Self::try_acquire_once(store_dir) {
                Ok(lock) => return Ok(lock),
                Err(e) if e.code == ErrorCode::Busy && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(100);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_acquire_once(store_dir: &Path) -> Result<Self> {
        let lock_path = store_dir.join(".orchard.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(f, "pid={}", std::process::id());
                Ok(Self { path: lock_path })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Recover stale lock if older than 120s or (on Linux) if recorded PID no longer exists
                let mut stale = false;
                if let Ok(meta) = std::fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().map(|d| d.as_secs() > 120).unwrap_or(false) {
                            stale = true;
                        }
                    }
                }
                #[cfg(any(target_os = "linux", windows))]
                if !stale {
                    if let Ok(txt) = std::fs::read_to_string(&lock_path) {
                        if let Some(pid_str) = txt.trim().strip_prefix("pid=") {
                            if let Ok(pid) = pid_str.parse::<u32>() {
                                if !is_pid_alive(pid) {
                                    stale = true;
                                }
                            }
                        }
                    }
                }
                if stale {
                    let _ = std::fs::remove_file(&lock_path);
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&lock_path)
                    {
                        use std::io::Write;
                        let _ = writeln!(f, "pid={}", std::process::id());
                        return Ok(Self { path: lock_path });
                    }
                }
                fail(
                    ErrorCode::Busy,
                    format!(
                        "another writer holds the store lock at {}",
                        lock_path.display()
                    ),
                )
            }
            Err(e) => fail(ErrorCode::Fault, format!("cannot create store lock: {e}")),
        }
    }
}

impl Drop for StoreWriteLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(target_os = "linux")]
fn is_pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    extern "system" {
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
        fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
        fn CloseHandle(hObject: isize) -> i32;
        fn GetLastError() -> u32;
    }

    // SAFETY: Standard Win32 handle lifecycle; `handle` is checked for null before use and closed immediately.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if handle == 0 {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let alive = WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
        CloseHandle(handle);
        alive
    }
}
