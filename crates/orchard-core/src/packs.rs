use crate::codec::{squeeze, unsqueeze, Effort};
use crate::delta::apply_delta;
use crate::enc::{read_varint, varint_bytes};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{hash_bytes, id_from_bytes, id_to_bytes, parse_id, Domain};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PACK_FORMAT: u64 = 1;
const MAGIC: [u8; 5] = [0x4f, 0x52, 0x50, 0x4b, PACK_FORMAT as u8]; // "ORPK\x01"
const SEAL_MARK: &[u8; 4] = b"SEAL";
const KIND_SEAL: u8 = 3;
const F_DELTA: u8 = 0x10;
const F_WIPED: u8 = 0x40;
const F_UNKNOWN: u8 = 0xa0;
const PRESENT: i64 = 1;
const REMOVED: i64 = 2;
const MAX_DEPTH: usize = 32;

const INDEX_SCHEMA: &[&str] = &[
    "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE packs (n INTEGER PRIMARY KEY, size INTEGER NOT NULL)",
    "CREATE TABLE obj (n INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, pack INTEGER NOT NULL, off INTEGER NOT NULL, len INTEGER NOT NULL, raw INTEGER NOT NULL, depth INTEGER NOT NULL, base INTEGER, state INTEGER NOT NULL, born INTEGER NOT NULL)",
    "CREATE INDEX obj_by_base ON obj (base) WHERE base IS NOT NULL",
    "CREATE INDEX obj_by_pack ON obj (pack, off)",
    "CREATE TABLE sim (feat INTEGER NOT NULL, obj INTEGER NOT NULL, PRIMARY KEY (feat, obj)) WITHOUT ROWID",
    "CREATE TABLE dead (pack INTEGER NOT NULL, off INTEGER NOT NULL, len INTEGER NOT NULL, PRIMARY KEY (pack, off)) WITHOUT ROWID",
];

pub fn pack_name(n: i64) -> String {
    format!("p{n:06}.pack")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectState {
    Present,
    Removed,
    Absent,
}

#[derive(Debug, Clone)]
pub struct ParsedRecord {
    pub start: usize,
    pub flags: u8,
    pub kind: u8,
    pub codec: u8,
    pub raw_len: usize,
    pub payload_len: usize,
    pub manifest_raw: Option<[u8; 32]>,
    pub base_id: Option<String>,
    pub payload_pos: usize,
    pub end: usize,
    pub wiped: bool,
}

pub fn encode_record(
    kind: u8,
    codec: u8,
    raw_len: usize,
    payload: &[u8],
    manifest_raw: Option<&[u8; 32]>,
    base_id: Option<&str>,
) -> Result<Vec<u8>> {
    let flags = kind | (codec << 2) | if base_id.is_some() { F_DELTA } else { 0 };
    let mut out = Vec::with_capacity(64 + payload.len());
    out.push(flags);
    out.extend_from_slice(&varint_bytes(raw_len as u64));
    out.extend_from_slice(&varint_bytes(payload.len() as u64));
    if kind == 2 {
        let mr = manifest_raw.ok_or_else(|| {
            OrchardError::new(ErrorCode::Fault, "manifest record requires manifest_raw")
        })?;
        out.extend_from_slice(mr);
    }
    if let Some(bid) = base_id {
        out.extend_from_slice(&id_to_bytes(bid, None)?);
    }
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn encode_seal(batch_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(KIND_SEAL);
    out.extend_from_slice(&varint_bytes(batch_len as u64));
    out.extend_from_slice(SEAL_MARK);
    out
}

pub fn parse_record(buf: &[u8], mut pos: usize) -> Result<ParsedRecord> {
    let start = pos;
    if pos >= buf.len() {
        return fail(ErrorCode::Damaged, "a pack record starts past the end");
    }
    let flags = buf[pos];
    pos += 1;
    if flags == KIND_SEAL {
        return fail(ErrorCode::Damaged, "unexpected seal inside record read");
    }
    if (flags & F_UNKNOWN) != 0 {
        return fail(ErrorCode::Damaged, "a pack record has an unknown flag");
    }
    let kind = flags & 3;
    if kind > 2 {
        return fail(ErrorCode::Damaged, "a pack record has an unknown kind");
    }
    let codec = (flags >> 2) & 3;
    let (raw_len, next) = read_varint(buf, pos).map_err(|e| {
        OrchardError::new(
            ErrorCode::Damaged,
            format!("a pack record cannot be read: {}", e.message),
        )
    })?;
    let (payload_len, next2) = read_varint(buf, next).map_err(|e| {
        OrchardError::new(
            ErrorCode::Damaged,
            format!("a pack record cannot be read: {}", e.message),
        )
    })?;
    pos = next2;
    let mut manifest_raw = None;
    if kind == 2 {
        if pos + 32 > buf.len() {
            return fail(ErrorCode::Damaged, "a pack record is cut off");
        }
        let mut mr = [0u8; 32];
        mr.copy_from_slice(&buf[pos..pos + 32]);
        manifest_raw = Some(mr);
        pos += 32;
    }
    let mut base_id = None;
    if (flags & F_DELTA) != 0 {
        if pos + 33 > buf.len() {
            return fail(ErrorCode::Damaged, "a pack record is cut off");
        }
        base_id = Some(id_from_bytes(&buf[pos..pos + 33], None).map_err(|e| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("a pack record cannot be read: {}", e.message),
            )
        })?);
        pos += 33;
    }
    let payload_len = payload_len as usize;
    if pos + payload_len > buf.len() {
        return fail(ErrorCode::Damaged, "a pack record is cut off");
    }
    Ok(ParsedRecord {
        start,
        flags,
        kind,
        codec,
        raw_len: raw_len as usize,
        payload_len,
        manifest_raw,
        base_id,
        payload_pos: pos,
        end: pos + payload_len,
        wiped: (flags & F_WIPED) != 0,
    })
}

fn kind_of_domain(domain: Domain) -> Result<u8> {
    match domain {
        Domain::Content => Ok(0),
        Domain::Chunk => Ok(1),
        Domain::Manifest => Ok(2),
        _ => fail(
            ErrorCode::BadId,
            format!("the file store holds no {}", domain.name()),
        ),
    }
}

fn domain_of_kind(kind: u8) -> Result<Domain> {
    match kind {
        0 => Ok(Domain::Content),
        1 => Ok(Domain::Chunk),
        2 => Ok(Domain::Manifest),
        _ => fail(ErrorCode::Damaged, "unknown object kind in pack"),
    }
}

fn check_object_id(id: &str, bytes: Option<&[u8]>) -> Result<(Domain, [u8; 32], u8)> {
    let (domain, raw) = parse_id(id, None)?;
    let kind = kind_of_domain(domain)?;
    if let Some(b) = bytes {
        if domain != Domain::Manifest && hash_bytes(domain, b) != raw {
            return fail(ErrorCode::BadId, "the bytes do not hash to their id");
        }
    }
    Ok((domain, raw, kind))
}

#[derive(Debug, Clone)]
struct ObjRow {
    pack: i64,
    off: i64,
    len: i64,
    raw: i64,
    state: i64,
}

#[derive(Debug, Clone)]
pub struct PackVerifyResult {
    pub ok: bool,
    pub objects: usize,
    pub bad: Vec<String>,
}

pub struct PackFiles {
    pub dir: PathBuf,
    pub pack_dir: PathBuf,
    pub read_only: bool,
    pub pack_limit: usize,
    pub effort: Effort,
    db: Connection,
    pending: HashMap<String, (u8, [u8; 32], Vec<u8>)>,
}

impl PackFiles {
    pub fn open(dir: &Path, create: bool, read_only: bool, sync_normal: bool) -> Result<Self> {
        let pack_dir = dir.join("packs");
        let index_file = dir.join("index.sqlite");
        let exists = pack_dir.exists();
        if !exists && !create {
            return fail(
                ErrorCode::NoStore,
                format!("there is no file store at {}", dir.display()),
            );
        }
        if exists && create {
            return fail(
                ErrorCode::Exists,
                format!("a file store exists already at {}", dir.display()),
            );
        }
        if !exists {
            std::fs::create_dir_all(&pack_dir).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot create packs dir: {e}"))
            })?;
        }
        let had_index = index_file.exists();
        if !had_index && read_only {
            return fail(
                ErrorCode::Damaged,
                format!(
                    "the file store at {} has no index; open it for writing once to build it again",
                    dir.display()
                ),
            );
        }
        let db = if read_only {
            Connection::open_with_flags(
                &index_file,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, format!("cannot open index: {e}")))?
        } else {
            Connection::open(&index_file).map_err(|e| {
                OrchardError::new(ErrorCode::Damaged, format!("cannot open index: {e}"))
            })?
        };
        db.busy_timeout(std::time::Duration::from_millis(15000))
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        if !read_only {
            db.execute_batch(if sync_normal {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA secure_delete = ON;"
            } else {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;"
            })
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        }
        if !had_index {
            db.execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            for sql in INDEX_SCHEMA {
                db.execute_batch(sql)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            }
            db.execute(
                "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                params!["format", PACK_FORMAT.to_string().as_bytes()],
            )
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            db.execute_batch("COMMIT")
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        }
        let fmt_bytes: Option<Vec<u8>> = db
            .query_row("SELECT v FROM meta WHERE k = 'format'", [], |r| r.get(0))
            .optional()
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
        let format = fmt_bytes
            .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        if format > PACK_FORMAT {
            return fail(
                ErrorCode::BadFormat,
                format!("the file store has format {format}; this program reads up to {PACK_FORMAT}"),
            );
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            pack_dir,
            read_only,
            pack_limit: 64 * 1024 * 1024,
            effort: Effort::Normal,
            db,
            pending: HashMap::new(),
        })
    }

    fn obj_row(&self, id: &str) -> Result<Option<ObjRow>> {
        let id_bytes = id_to_bytes(id, None)?;
        self.db
            .query_row(
                "SELECT pack, off, len, raw, state FROM obj WHERE id = ?1",
                params![id_bytes],
                |r| {
                    Ok(ObjRow {
                        pack: r.get(0)?,
                        off: r.get(1)?,
                        len: r.get(2)?,
                        raw: r.get(3)?,
                        state: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))
    }

    pub fn state(&self, id: &str) -> Result<ObjectState> {
        check_object_id(id, None)?;
        if self.pending.contains_key(id) {
            return Ok(ObjectState::Present);
        }
        match self.obj_row(id)? {
            Some(r) if r.state == PRESENT => Ok(ObjectState::Present),
            Some(r) if r.state == REMOVED => Ok(ObjectState::Removed),
            _ => Ok(ObjectState::Absent),
        }
    }

    pub fn remove(&mut self, id: &str) -> Result<bool> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "this store is open for reading only");
        }
        check_object_id(id, None)?;
        self.flush()?;
        let id_bytes = id_to_bytes(id, None)?;
        let changed = self
            .db
            .execute(
                "UPDATE obj SET state = ?1 WHERE id = ?2 AND state = ?3",
                params![REMOVED, id_bytes, PRESENT],
            )
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
        Ok(changed > 0)
    }

    pub fn has(&self, id: &str) -> Result<bool> {
        Ok(self.state(id)? == ObjectState::Present)
    }

    pub fn size_of(&self, id: &str) -> Result<Option<usize>> {
        check_object_id(id, None)?;
        if let Some((_, _, b)) = self.pending.get(id) {
            return Ok(Some(b.len()));
        }
        match self.obj_row(id)? {
            Some(r) if r.state == PRESENT => Ok(Some(r.raw as usize)),
            _ => Ok(None),
        }
    }

    pub fn missing(&self, ids: &[String]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for id in ids {
            if !self.has(id)? {
                out.push(id.clone());
            }
        }
        Ok(out)
    }

    pub fn put(&mut self, id: &str, bytes: &[u8]) -> Result<bool> {
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the file store is open read-only");
        }
        let (_domain, raw, kind) = check_object_id(id, Some(bytes))?;
        if self.has(id)? {
            return Ok(false);
        }
        self.pending
            .insert(id.to_string(), (kind, raw, bytes.to_vec()));
        Ok(true)
    }

    pub fn get(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let (domain, expected_raw, _kind) = check_object_id(id, None)?;
        if let Some((_, _, b)) = self.pending.get(id) {
            return Ok(Some(b.clone()));
        }
        self.get_depth(id, domain, &expected_raw, 0)
    }

    fn get_depth(
        &self,
        id: &str,
        domain: Domain,
        expected_raw: &[u8; 32],
        depth: usize,
    ) -> Result<Option<Vec<u8>>> {
        if depth > MAX_DEPTH {
            return fail(ErrorCode::Damaged, "delta chain exceeds maximum depth");
        }
        let Some(row) = self.obj_row(id)? else {
            return Ok(None);
        };
        if row.state != PRESENT {
            return Ok(None);
        }
        let pack_path = self.pack_dir.join(pack_name(row.pack));
        let mut file = File::open(&pack_path).map_err(|_| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("pack file {} is missing", pack_name(row.pack)),
            )
        })?;
        file.seek(SeekFrom::Start(row.off as u64)).map_err(|e| {
            OrchardError::new(ErrorCode::Damaged, format!("cannot seek pack: {e}"))
        })?;
        let mut rec_buf = vec![0u8; row.len as usize];
        file.read_exact(&mut rec_buf).map_err(|e| {
            OrchardError::new(ErrorCode::Damaged, format!("cannot read pack record: {e}"))
        })?;
        let rec = parse_record(&rec_buf, 0)?;
        if rec.wiped {
            return fail(ErrorCode::Damaged, format!("object {id} was wiped"));
        }
        let payload = &rec_buf[rec.payload_pos..rec.end];
        let unpacked = if let Some(ref base_id) = rec.base_id {
            let delta_bytes = unsqueeze(rec.codec, payload, None)?;
            let (base_dom, base_raw) = parse_id(base_id, None)?;
            let base = self
                .get_depth(base_id, base_dom, &base_raw, depth + 1)?
                .ok_or_else(|| {
                    OrchardError::new(
                        ErrorCode::Damaged,
                        format!("delta base {base_id} is missing"),
                    )
                })?;
            apply_delta(&base, &delta_bytes, Some(rec.raw_len))?
        } else {
            unsqueeze(rec.codec, payload, Some(rec.raw_len))?
        };
        if domain != Domain::Manifest && hash_bytes(domain, &unpacked) != *expected_raw {
            return fail(
                ErrorCode::Damaged,
                format!("stored bytes of {id} do not hash to its id"),
            );
        }
        Ok(Some(unpacked))
    }

    pub fn flush(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if self.read_only {
            return fail(ErrorCode::ReadOnly, "the file store is open read-only");
        }
        let pending = std::mem::take(&mut self.pending);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);

        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;

        let res = (|| -> Result<()> {
            // Find or create active pack
            let active: Option<(i64, i64)> = self
                .db
                .query_row(
                    "SELECT n, size FROM packs ORDER BY n DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;

            let (pack_n, mut offset) = match active {
                Some((n, sz)) if (sz as usize) < self.pack_limit => (n, sz as usize),
                _ => {
                    let next_file = self.pack_dir.join("next");
                    let cur_next: i64 = std::fs::read_to_string(&next_file)
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    let max_db: i64 = self
                        .db
                        .query_row("SELECT COALESCE(MAX(n), 0) FROM packs", [], |r| r.get(0))
                        .unwrap_or(0);
                    let new_n = cur_next.max(max_db) + 1;
                    std::fs::write(&next_file, format!("{new_n}\n")).map_err(|e| {
                        OrchardError::new(ErrorCode::Fault, format!("cannot write next: {e}"))
                    })?;
                    let ppath = self.pack_dir.join(pack_name(new_n));
                    let mut f = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&ppath)
                        .map_err(|e| {
                            OrchardError::new(ErrorCode::Fault, format!("cannot create pack: {e}"))
                        })?;
                    f.write_all(&MAGIC).map_err(|e| {
                        OrchardError::new(ErrorCode::Fault, format!("cannot write magic: {e}"))
                    })?;
                    f.sync_all().map_err(|e| {
                        OrchardError::new(ErrorCode::Fault, format!("cannot sync pack: {e}"))
                    })?;
                    self.db
                        .execute(
                            "INSERT INTO packs (n, size) VALUES (?1, ?2)",
                            params![new_n, MAGIC.len() as i64],
                        )
                        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                    (new_n, MAGIC.len())
                }
            };

            let mut batch_bytes = Vec::new();
            let mut entries: Vec<(Vec<u8>, usize, usize, usize)> = Vec::new();

            for (id, (kind, raw, data)) in &pending {
                if self.obj_row(id)?.is_some_and(|r| r.state == PRESENT) {
                    continue;
                }
                let (codec, payload) = squeeze(data, self.effort);
                let mr = if *kind == 2 { Some(raw) } else { None };
                let rec = encode_record(*kind, codec, data.len(), &payload, mr, None)?;
                let rec_off = offset + batch_bytes.len();
                let rec_len = rec.len();
                batch_bytes.extend_from_slice(&rec);
                entries.push((id_to_bytes(id, None)?, rec_off, rec_len, data.len()));
            }

            if entries.is_empty() {
                return Ok(());
            }

            let seal = encode_seal(batch_bytes.len());
            batch_bytes.extend_from_slice(&seal);

            let ppath = self.pack_dir.join(pack_name(pack_n));
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&ppath)
                .map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot open pack: {e}"))
                })?;
            f.seek(SeekFrom::Start(offset as u64)).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot seek pack: {e}"))
            })?;
            f.write_all(&batch_bytes).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot write pack: {e}"))
            })?;
            f.sync_all().map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot sync pack: {e}"))
            })?;
            offset += batch_bytes.len();

            self.db
                .execute(
                    "UPDATE packs SET size = ?1 WHERE n = ?2",
                    params![offset as i64, pack_n],
                )
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;

            for (id_bytes, off, len, raw_len) in entries {
                self.db
                    .execute(
                        "INSERT OR REPLACE INTO obj (id, pack, off, len, raw, depth, base, state, born) VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, ?6, ?7)",
                        params![id_bytes, pack_n, off as i64, len as i64, raw_len as i64, PRESENT, now_ms],
                    )
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            }
            Ok(())
        })();

        match res {
            Ok(()) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn list(&self) -> Result<Vec<(String, usize)>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT id, raw FROM obj WHERE state = ?1")
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
        let mut rows = stmt
            .query(params![PRESENT])
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?
        {
            let idb: Vec<u8> = r.get(0).map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
            let raw: i64 = r.get(1).map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
            out.push((id_from_bytes(&idb, None)?, raw as usize));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    pub fn verify(&self) -> Result<PackVerifyResult> {
        let items = self.list()?;
        let mut bad = Vec::new();
        // Verify pack file magic headers and trailing SEAL markers
        let mut stmt = self
            .db
            .prepare("SELECT n, size FROM packs ORDER BY n")
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let pack_rows: Vec<(i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        for (n, expected_size) in pack_rows {
            let pname = pack_name(n);
            let ppath = self.pack_dir.join(&pname);
            match std::fs::read(&ppath) {
                Err(_) => bad.push(format!("pack:{pname}:missing")),
                Ok(data) => {
                    if data.len() as i64 != expected_size
                        || data.len() < MAGIC.len() + SEAL_MARK.len()
                        || !data.starts_with(&MAGIC)
                        || !data.ends_with(SEAL_MARK)
                    {
                        bad.push(format!("pack:{pname}:corrupt-seal"));
                    }
                }
            }
        }
        for (id, _) in &items {
            if self.get(id).is_err() {
                bad.push(id.clone());
            }
        }
        Ok(PackVerifyResult {
            ok: bad.is_empty(),
            objects: items.len(),
            bad,
        })
    }

    pub fn settle(&self) -> Result<()> {
        if !self.read_only {
            self.db
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        }
        Ok(())
    }

    pub fn check_kind_domain(kind: u8) -> Result<Domain> {
        domain_of_kind(kind)
    }
}
