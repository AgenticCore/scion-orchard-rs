use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{chain_next, ZERO_CHAIN};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::path::{Path, PathBuf};

pub const RECORDS_SQLITE_FORMAT: u64 = 1;
pub const MAX_KEY_BYTES: usize = 512;
const SHORT_LEN: usize = 35;

pub fn check_name(name: &str) -> Result<&str> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 41 || !bytes[0].is_ascii_lowercase() {
        return fail(
            ErrorCode::Fault,
            format!("bad log or map name: {}", &name[..name.len().min(60)]),
        );
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        return fail(
            ErrorCode::Fault,
            format!("bad log or map name: {}", &name[..name.len().min(60)]),
        );
    }
    Ok(name)
}

pub fn encode_log_key(key: &str) -> Result<Vec<u8>> {
    let kb = key.as_bytes();
    if kb.len() > MAX_KEY_BYTES {
        return fail(
            ErrorCode::Fault,
            format!("a key must be at most {MAX_KEY_BYTES} bytes"),
        );
    }
    if kb.len() == 66
        && kb[0].is_ascii_lowercase()
        && kb[1] == b'_'
        && kb[2..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        let mut out = Vec::with_capacity(SHORT_LEN);
        out.push(kb[0]);
        out.push(b'_');
        out.push(0xff);
        let raw = hex::decode(&key[2..]).map_err(|_| {
            OrchardError::new(ErrorCode::Fault, "failed to decode hex in id key")
        })?;
        out.extend_from_slice(&raw);
        return Ok(out);
    }
    Ok(kb.to_vec())
}

pub fn decode_log_key(stored: &[u8]) -> Result<String> {
    if stored.len() == SHORT_LEN && stored[2] == 0xff {
        return Ok(format!(
            "{}_{}",
            stored[0] as char,
            hex::encode(&stored[3..])
        ));
    }
    std::str::from_utf8(stored)
        .map(std::string::ToString::to_string)
        .map_err(|_| OrchardError::new(ErrorCode::Damaged, "log key is not valid UTF-8"))
}

pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut b = prefix.to_vec();
    for i in (0..b.len()).rev() {
        if b[i] != 0xff {
            b[i] += 1;
            b.truncate(i + 1);
            return Some(b);
        }
    }
    None
}

fn translate_sql_err(err: rusqlite::Error) -> OrchardError {
    let msg = err.to_string();
    if msg.contains("database is locked") || msg.contains("SQLITE_BUSY") {
        return OrchardError::new(ErrorCode::Busy, "another writer holds the records store");
    }
    if msg.to_ascii_lowercase().contains("readonly") || msg.to_ascii_lowercase().contains("read-only") {
        return OrchardError::new(ErrorCode::ReadOnly, "the records store is open read-only");
    }
    if msg.contains("malformed") || msg.contains("not a database") || msg.contains("corrupt") {
        return OrchardError::new(
            ErrorCode::Damaged,
            format!("the records store is damaged: {msg}"),
        );
    }
    OrchardError::new(ErrorCode::Fault, format!("sqlite error: {msg}"))
}

type RawLogRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Debug, Clone)]
pub struct LogRow {
    pub seq: i64,
    pub key: String,
    pub body: Vec<u8>,
    pub chain: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct MapRow {
    pub key: String,
    pub value: Vec<u8>,
    pub ver: i64,
}

#[derive(Debug, Clone)]
pub struct LogHead {
    pub seq: i64,
    pub chain: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct VerifyLogResult {
    pub ok: bool,
    pub count: i64,
    pub bad_seq: Option<i64>,
}

const RECORDS_SCHEMA: &[&str] = &[
    "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE log_rows (log TEXT NOT NULL, seq INTEGER NOT NULL, key BLOB NOT NULL, body BLOB NOT NULL, chain BLOB NOT NULL, PRIMARY KEY (log, seq)) WITHOUT ROWID",
    "CREATE INDEX log_rows_by_key ON log_rows (log, key, seq)",
    "CREATE TABLE map_rows (map TEXT NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, ver INTEGER NOT NULL, PRIMARY KEY (map, key)) WITHOUT ROWID",
    "CREATE TRIGGER log_rows_no_update BEFORE UPDATE ON log_rows BEGIN SELECT RAISE(ABORT, 'a log row is never changed'); END",
    "CREATE TRIGGER log_rows_no_delete BEFORE DELETE ON log_rows BEGIN SELECT RAISE(ABORT, 'a log row is never removed'); END",
];

pub struct SqliteRecords {
    pub file: PathBuf,
    pub read_only: bool,
    pub format: u64,
    db: Connection,
}

impl SqliteRecords {
    pub fn open(file: &Path, create: bool, read_only: bool, sync_normal: bool) -> Result<Self> {
        let is_mem = file == Path::new(":memory:");
        let exists = !is_mem && file.exists();
        if !is_mem && !exists && !create {
            return fail(
                ErrorCode::NoStore,
                format!("there is no records store at {}", file.display()),
            );
        }
        if !is_mem && exists && create {
            return fail(
                ErrorCode::Exists,
                format!("a records store exists already at {}", file.display()),
            );
        }
        if !is_mem && !exists {
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot create directory: {e}"))
                })?;
            }
        }
        let db = if is_mem {
            Connection::open_in_memory().map_err(translate_sql_err)?
        } else if read_only {
            Connection::open_with_flags(
                file,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(translate_sql_err)?
        } else {
            Connection::open(file).map_err(translate_sql_err)?
        };

        db.busy_timeout(std::time::Duration::from_millis(15000))
            .map_err(translate_sql_err)?;

        if !read_only {
            db.execute_batch(if sync_normal {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA secure_delete = ON;"
            } else {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;"
            })
            .map_err(translate_sql_err)?;
        }

        if is_mem || !exists {
            db.execute_batch("BEGIN IMMEDIATE").map_err(translate_sql_err)?;
            for sql in RECORDS_SCHEMA {
                db.execute_batch(sql).map_err(translate_sql_err)?;
            }
            db.execute(
                "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                params!["format", RECORDS_SQLITE_FORMAT.to_string().as_bytes()],
            )
            .map_err(translate_sql_err)?;
            db.execute_batch("COMMIT").map_err(translate_sql_err)?;
        }

        let fmt_bytes: Option<Vec<u8>> = db
            .query_row("SELECT v FROM meta WHERE k = 'format'", [], |r| r.get(0))
            .optional()
            .map_err(translate_sql_err)?;
        let format = fmt_bytes
            .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.parse::<u64>().ok()))
            .ok_or_else(|| {
                OrchardError::new(
                    ErrorCode::Damaged,
                    format!("the records store at {} has no format number", file.display()),
                )
            })?;
        if format > RECORDS_SQLITE_FORMAT {
            return fail(
                ErrorCode::BadFormat,
                format!(
                    "the records store has format {format}; this program reads up to {RECORDS_SQLITE_FORMAT}"
                ),
            );
        }

        Ok(Self {
            file: file.to_path_buf(),
            read_only,
            format,
            db,
        })
    }

    pub fn transaction<T, F: FnOnce(&Self) -> Result<T>>(&self, f: F) -> Result<T> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the records store is open read-only");
        }
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(translate_sql_err)?;
        match f(self) {
            Ok(v) => {
                self.db.execute_batch("COMMIT").map_err(translate_sql_err)?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn snapshot<T, F: FnOnce(&Self) -> Result<T>>(&self, f: F) -> Result<T> {
        self.db.execute_batch("BEGIN").map_err(translate_sql_err)?;
        let res = f(self);
        let _ = self.db.execute_batch("COMMIT");
        res
    }

    pub fn head(&self, log: &str) -> Result<LogHead> {
        check_name(log)?;
        let row: Option<(i64, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT seq, chain FROM log_rows WHERE log = ?1 ORDER BY seq DESC LIMIT 1",
                params![log],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(translate_sql_err)?;
        match row {
            Some((seq, chain_vec)) => {
                if chain_vec.len() != 32 {
                    return fail(ErrorCode::Damaged, "corrupted chain hash length");
                }
                let mut chain = [0u8; 32];
                chain.copy_from_slice(&chain_vec);
                Ok(LogHead { seq, chain })
            }
            None => Ok(LogHead {
                seq: 0,
                chain: ZERO_CHAIN,
            }),
        }
    }

    pub fn append(&self, log: &str, key: &str, body: &[u8]) -> Result<LogHead> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the records store is open read-only");
        }
        check_name(log)?;
        let kb = encode_log_key(key)?;
        let head = self.head(log)?;
        let seq = head.seq + 1;
        let chain = chain_next(&head.chain, log, seq, key, body);
        self.db
            .execute(
                "INSERT INTO log_rows (log, seq, key, body, chain) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![log, seq, kb, body, chain.as_slice()],
            )
            .map_err(translate_sql_err)?;
        Ok(LogHead { seq, chain })
    }

    pub fn at(&self, log: &str, seq: i64) -> Result<Option<LogRow>> {
        check_name(log)?;
        let row: Option<RawLogRow> = self
            .db
            .query_row(
                "SELECT seq, key, body, chain FROM log_rows WHERE log = ?1 AND seq = ?2",
                params![log, seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(translate_sql_err)?;
        row.map(Self::decode_row).transpose()
    }

    pub fn find(&self, log: &str, key: &str) -> Result<Vec<LogRow>> {
        check_name(log)?;
        let kb = encode_log_key(key)?;
        let mut stmt = self
            .db
            .prepare_cached("SELECT seq, key, body, chain FROM log_rows WHERE log = ?1 AND key = ?2 ORDER BY seq")
            .map_err(translate_sql_err)?;
        let mut rows = stmt.query(params![log, kb]).map_err(translate_sql_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(translate_sql_err)? {
            out.push(Self::decode_row((
                r.get(0).map_err(translate_sql_err)?,
                r.get(1).map_err(translate_sql_err)?,
                r.get(2).map_err(translate_sql_err)?,
                r.get(3).map_err(translate_sql_err)?,
            ))?);
        }
        Ok(out)
    }

    pub fn last(&self, log: &str, key: &str) -> Result<Option<LogRow>> {
        check_name(log)?;
        let kb = encode_log_key(key)?;
        let row: Option<RawLogRow> = self
            .db
            .query_row(
                "SELECT seq, key, body, chain FROM log_rows WHERE log = ?1 AND key = ?2 ORDER BY seq DESC LIMIT 1",
                params![log, kb],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(translate_sql_err)?;
        row.map(Self::decode_row).transpose()
    }

    pub fn range(&self, log: &str, after_seq: i64, limit: i64) -> Result<Vec<LogRow>> {
        check_name(log)?;
        let mut stmt = self
            .db
            .prepare_cached("SELECT seq, key, body, chain FROM log_rows WHERE log = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3")
            .map_err(translate_sql_err)?;
        let mut rows = stmt
            .query(params![log, after_seq, limit])
            .map_err(translate_sql_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(translate_sql_err)? {
            out.push(Self::decode_row((
                r.get(0).map_err(translate_sql_err)?,
                r.get(1).map_err(translate_sql_err)?,
                r.get(2).map_err(translate_sql_err)?,
                r.get(3).map_err(translate_sql_err)?,
            ))?);
        }
        Ok(out)
    }

    pub fn logs(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT DISTINCT log FROM log_rows ORDER BY log")
            .map_err(translate_sql_err)?;
        let mut rows = stmt.query([]).map_err(translate_sql_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(translate_sql_err)? {
            out.push(r.get(0).map_err(translate_sql_err)?);
        }
        Ok(out)
    }

    pub fn get(&self, map: &str, key: &str) -> Result<Option<(Vec<u8>, i64)>> {
        check_name(map)?;
        self.db
            .query_row(
                "SELECT value, ver FROM map_rows WHERE map = ?1 AND key = ?2",
                params![map, key.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(translate_sql_err)
    }

    pub fn set(&self, map: &str, key: &str, value: &[u8], expect: Option<i64>) -> Result<i64> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the records store is open read-only");
        }
        check_name(map)?;
        let kb = key.as_bytes();
        if kb.len() > MAX_KEY_BYTES {
            return fail(
                ErrorCode::Fault,
                format!("a key must be at most {MAX_KEY_BYTES} bytes"),
            );
        }
        let have: i64 = self
            .db
            .query_row(
                "SELECT ver FROM map_rows WHERE map = ?1 AND key = ?2",
                params![map, kb],
                |r| r.get(0),
            )
            .optional()
            .map_err(translate_sql_err)?
            .unwrap_or(0);
        if let Some(exp) = expect {
            if exp != have {
                return fail(
                    ErrorCode::Cas,
                    format!("{map}/{key} is at version {have}, not {exp}"),
                );
            }
        }
        let ver = have + 1;
        self.db
            .execute(
                "INSERT INTO map_rows (map, key, value, ver) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (map, key) DO UPDATE SET value = excluded.value, ver = excluded.ver",
                params![map, kb, value, ver],
            )
            .map_err(translate_sql_err)?;
        Ok(ver)
    }

    pub fn del(&self, map: &str, key: &str, expect: Option<i64>) -> Result<bool> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the records store is open read-only");
        }
        check_name(map)?;
        let kb = key.as_bytes();
        let have: i64 = self
            .db
            .query_row(
                "SELECT ver FROM map_rows WHERE map = ?1 AND key = ?2",
                params![map, kb],
                |r| r.get(0),
            )
            .optional()
            .map_err(translate_sql_err)?
            .unwrap_or(0);
        if let Some(exp) = expect {
            if exp != have {
                return fail(
                    ErrorCode::Cas,
                    format!("{map}/{key} is at version {have}, not {exp}"),
                );
            }
        }
        if have == 0 {
            return Ok(false);
        }
        self.db
            .execute(
                "DELETE FROM map_rows WHERE map = ?1 AND key = ?2",
                params![map, kb],
            )
            .map_err(translate_sql_err)?;
        Ok(true)
    }

    pub fn keys(&self, map: &str, prefix: &str, limit: Option<i64>) -> Result<Vec<MapRow>> {
        check_name(map)?;
        let lo = prefix.as_bytes();
        let hi = prefix_end(lo);
        let lim = limit.unwrap_or(-1);
        let mut out = Vec::new();
        if let Some(hi_bytes) = hi {
            let mut stmt = self
                .db
                .prepare_cached("SELECT key, value, ver FROM map_rows WHERE map = ?1 AND key >= ?2 AND key < ?3 ORDER BY key LIMIT ?4")
                .map_err(translate_sql_err)?;
            let mut rows = stmt
                .query(params![map, lo, hi_bytes.as_slice(), lim])
                .map_err(translate_sql_err)?;
            while let Some(r) = rows.next().map_err(translate_sql_err)? {
                let kb: Vec<u8> = r.get(0).map_err(translate_sql_err)?;
                let key = String::from_utf8(kb).map_err(|_| {
                    OrchardError::new(ErrorCode::Damaged, "map key is not valid UTF-8")
                })?;
                out.push(MapRow {
                    key,
                    value: r.get(1).map_err(translate_sql_err)?,
                    ver: r.get(2).map_err(translate_sql_err)?,
                });
            }
        } else {
            let mut stmt = self
                .db
                .prepare_cached("SELECT key, value, ver FROM map_rows WHERE map = ?1 AND key >= ?2 ORDER BY key LIMIT ?3")
                .map_err(translate_sql_err)?;
            let mut rows = stmt
                .query(params![map, lo, lim])
                .map_err(translate_sql_err)?;
            while let Some(r) = rows.next().map_err(translate_sql_err)? {
                let kb: Vec<u8> = r.get(0).map_err(translate_sql_err)?;
                let key = String::from_utf8(kb).map_err(|_| {
                    OrchardError::new(ErrorCode::Damaged, "map key is not valid UTF-8")
                })?;
                out.push(MapRow {
                    key,
                    value: r.get(1).map_err(translate_sql_err)?,
                    ver: r.get(2).map_err(translate_sql_err)?,
                });
            }
        }
        Ok(out)
    }

    pub fn maps(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT DISTINCT map FROM map_rows ORDER BY map")
            .map_err(translate_sql_err)?;
        let mut rows = stmt.query([]).map_err(translate_sql_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(translate_sql_err)? {
            out.push(r.get(0).map_err(translate_sql_err)?);
        }
        Ok(out)
    }

    pub fn clear_map(&self, map: &str) -> Result<usize> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the records store is open read-only");
        }
        check_name(map)?;
        self.db
            .execute("DELETE FROM map_rows WHERE map = ?1", params![map])
            .map_err(translate_sql_err)
    }

    pub fn verify_log(&self, log: &str) -> Result<VerifyLogResult> {
        check_name(log)?;
        let mut prev = ZERO_CHAIN;
        let mut count: i64 = 0;
        let mut want: i64 = 1;
        let mut stmt = self
            .db
            .prepare_cached("SELECT seq, key, body, chain FROM log_rows WHERE log = ?1 ORDER BY seq")
            .map_err(translate_sql_err)?;
        let mut rows = stmt.query(params![log]).map_err(translate_sql_err)?;
        while let Some(r) = rows.next().map_err(translate_sql_err)? {
            count += 1;
            let seq: i64 = r.get(0).map_err(translate_sql_err)?;
            let kb: Vec<u8> = r.get(1).map_err(translate_sql_err)?;
            let body: Vec<u8> = r.get(2).map_err(translate_sql_err)?;
            let stored_chain: Vec<u8> = r.get(3).map_err(translate_sql_err)?;
            let key = decode_log_key(&kb)?;
            let expected = chain_next(&prev, log, seq, &key, &body);
            if seq != want || stored_chain.as_slice() != expected.as_slice() {
                let total: i64 = self
                    .db
                    .query_row(
                        "SELECT COUNT(*) FROM log_rows WHERE log = ?1",
                        params![log],
                        |c| c.get(0),
                    )
                    .map_err(translate_sql_err)?;
                return Ok(VerifyLogResult {
                    ok: false,
                    count: total,
                    bad_seq: Some(seq),
                });
            }
            prev = expected;
            want += 1;
        }
        Ok(VerifyLogResult {
            ok: true,
            count,
            bad_seq: None,
        })
    }

    pub fn settle(&self) -> Result<()> {
        if !self.read_only {
            self.db
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .map_err(translate_sql_err)?;
        }
        Ok(())
    }

    fn decode_row(raw: RawLogRow) -> Result<LogRow> {
        let (seq, kb, body, chain_vec) = raw;
        if chain_vec.len() != 32 {
            return fail(ErrorCode::Damaged, "corrupted chain hash length");
        }
        let mut chain = [0u8; 32];
        chain.copy_from_slice(&chain_vec);
        Ok(LogRow {
            seq,
            key: decode_log_key(&kb)?,
            body,
            chain,
        })
    }
}
