use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    append_ledger, content_id_val, get_text_content, now_ms, put_text_content, read_ledger,
    record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::store::Store;
use serde::Serialize;

pub const RUNS_LOG: &str = "runs";

#[derive(Debug, Clone, Serialize)]
pub struct RunRecord {
    pub id: String,
    pub playbook: String,
    pub version: Option<String>,
    pub item: String,
    pub state: String,
    pub by: String,
    pub opened_at: i64,
    pub closed_at: Option<i64>,
    pub notes: Vec<RunNote>,
    pub decisions: Vec<DecisionRecord>,
    pub pieces: Vec<PieceRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunNote {
    pub id: String,
    pub run: String,
    pub label: String,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionRecord {
    pub id: String,
    pub run: Option<String>,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LessonRecord {
    pub id: String,
    pub run: Option<String>,
    pub playbook: Option<String>,
    pub tags: Vec<String>,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PieceRecord {
    pub id: String,
    pub run: String,
    pub name: String,
    pub item: Option<String>,
    pub state: String,
    pub by: String,
    pub at: i64,
    pub check_met: Option<bool>,
    pub verdict: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub content_id: String,
    pub name: String,
    pub run: Option<String>,
    pub item: Option<String>,
    pub by: String,
    pub at: i64,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookScore {
    pub playbook: String,
    pub total_runs: usize,
    pub closed_runs: usize,
    pub dropped_runs: usize,
    pub pieces_judged_yes: usize,
    pub pieces_judged_no: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RunsState {
    pub runs: BTreeMap<String, RunRecord>,
    pub pieces: BTreeMap<String, PieceRecord>,
    pub decisions: Vec<DecisionRecord>,
    pub lessons: Vec<LessonRecord>,
    pub artifacts: BTreeMap<String, ArtifactRecord>,
}

pub fn load_runs_state(store: &Store) -> Result<RunsState> {
    let entries = read_ledger(store, RUNS_LOG)?;
    let mut state = RunsState::default();

    for ev in entries {
        match ev.kind.as_str() {
            "run-open" => {
                let playbook = ev
                    .payload
                    .get("playbook")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let version = ev
                    .payload
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                state.runs.insert(
                    ev.id.clone(),
                    RunRecord {
                        id: ev.id,
                        playbook,
                        version,
                        item,
                        state: "open".to_string(),
                        by: ev.who,
                        opened_at: ev.at,
                        closed_at: None,
                        notes: Vec::new(),
                        decisions: Vec::new(),
                        pieces: Vec::new(),
                    },
                );
            }
            "run-stop" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = "stopped".to_string();
                    }
                }
            }
            "run-resume" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = "open".to_string();
                    }
                }
            }
            "run-close" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    let dropped = ev
                        .payload
                        .get("dropped")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = if dropped { "dropped" } else { "closed" }.to_string();
                        r.closed_at = Some(ev.at);
                    }
                }
            }
            "run-note" => {
                let rid = ev
                    .payload
                    .get("run")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let label = ev
                    .payload
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("note")
                    .to_string();
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                let note = RunNote {
                    id: ev.id,
                    run: rid.clone(),
                    label,
                    text,
                    by: ev.who,
                    at: ev.at,
                };
                if let Some(r) = state.runs.get_mut(&rid) {
                    r.notes.push(note);
                }
            }
            "decision-add" => {
                let rid = ev.payload.get("run").and_then(value_to_record_id);
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                let dec = DecisionRecord {
                    id: ev.id,
                    run: rid.clone(),
                    text,
                    by: ev.who,
                    at: ev.at,
                };
                if let Some(r_id) = &rid {
                    if let Some(r) = state.runs.get_mut(r_id) {
                        r.decisions.push(dec.clone());
                    }
                }
                state.decisions.push(dec);
            }
            "lesson-add" => {
                let rid = ev.payload.get("run").and_then(value_to_record_id);
                let playbook = ev
                    .payload
                    .get("playbook")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let tags = match ev.payload.get("tags") {
                    Some(Value::List(l)) => l
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                state.lessons.push(LessonRecord {
                    id: ev.id,
                    run: rid,
                    playbook,
                    tags,
                    text,
                    by: ev.who,
                    at: ev.at,
                });
            }
            "piece-open" => {
                let rid = ev
                    .payload
                    .get("run")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("piece")
                    .to_string();
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let piece = PieceRecord {
                    id: ev.id.clone(),
                    run: rid,
                    name,
                    item,
                    state: "open".to_string(),
                    by: ev.who,
                    at: ev.at,
                    check_met: None,
                    verdict: None,
                    notes: Vec::new(),
                };
                state.pieces.insert(ev.id, piece);
            }
            "piece-note" | "piece-give" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let text = ev
                        .payload
                        .get("text")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid))
                        .unwrap_or_default();
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.notes.push(text);
                    }
                }
            }
            "piece-check" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let met = ev
                        .payload
                        .get("met")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.check_met = Some(met);
                        p.state = "checked".to_string();
                    }
                }
            }
            "piece-return" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.state = "returned".to_string();
                    }
                }
            }
            "approval-decide" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let verdict = ev
                        .payload
                        .get("answer")
                        .and_then(|v| v.as_str())
                        .unwrap_or("yes")
                        .to_string();
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.verdict = Some(verdict.clone());
                        p.state = if verdict == "yes" {
                            "approved".to_string()
                        } else {
                            "refused".to_string()
                        };
                    }
                }
            }
            "artifact-save" => {
                let content_id = ev
                    .payload
                    .get("content")
                    .and_then(value_to_content_id)
                    .unwrap_or_default();
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("artifact")
                    .to_string();
                let run = ev.payload.get("run").and_then(value_to_record_id);
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let size = ev
                    .payload
                    .get("size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                state.artifacts.insert(
                    ev.id.clone(),
                    ArtifactRecord {
                        id: ev.id,
                        content_id,
                        name,
                        run,
                        item,
                        by: ev.who,
                        at: ev.at,
                        size,
                    },
                );
            }
            _ => {}
        }
    }

    // Attach pieces to their parent runs
    for piece in state.pieces.values() {
        if let Some(r) = state.runs.get_mut(&piece.run) {
            r.pieces.push(piece.clone());
        }
    }

    Ok(state)
}

pub fn run_open(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    item: &str,
    version: Option<&str>,
) -> Result<RunRecord> {
    if playbook.is_empty() || item.is_empty() {
        return fail(ErrorCode::Usage, "playbook and item are required");
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("item".to_string(), Value::Text(item.to_string()));
    if let Some(v) = version {
        payload.insert("version".to_string(), Value::Text(v.to_string()));
    }
    let ev = append_ledger(store, RUNS_LOG, "run-open", payload, &[signer], now_ms())?;
    Ok(RunRecord {
        id: ev.id,
        playbook: playbook.to_string(),
        version: version.map(|s| s.to_string()),
        item: item.to_string(),
        state: "open".to_string(),
        by: ev.who,
        opened_at: ev.at,
        closed_at: None,
        notes: Vec::new(),
        decisions: Vec::new(),
        pieces: Vec::new(),
    })
}

pub fn run_set_state(
    store: &Store,
    signer: &KeySigner,
    run_id: &str,
    kind: &str,
    dropped: bool,
) -> Result<RunRecord> {
    let st = load_runs_state(store)?;
    let cur = st.runs.get(run_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown run {run_id}"))
    })?;
    if cur.state == "closed" || cur.state == "dropped" {
        return fail(
            ErrorCode::NotAllowed,
            format!("run {run_id} is already {} and cannot transition", cur.state),
        );
    }
    if kind == "run-stop" && cur.state != "open" {
        return fail(ErrorCode::NotAllowed, format!("cannot stop run {run_id} in state {}", cur.state));
    }
    if kind == "run-resume" && cur.state != "stopped" {
        return fail(ErrorCode::NotAllowed, format!("cannot resume run {run_id} in state {}", cur.state));
    }
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    if kind == "run-close" {
        payload.insert("dropped".to_string(), Value::Bool(dropped));
    }
    append_ledger(store, RUNS_LOG, kind, payload, &[signer], now_ms())?;
    let st2 = load_runs_state(store)?;
    st2.runs.get(run_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("run {run_id} missing after append")))
}

pub fn run_add_note(
    store: &mut Store,
    signer: &KeySigner,
    run_id: &str,
    label: &str,
    text: &str,
) -> Result<RunNote> {
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    payload.insert("label".to_string(), Value::Text(label.to_string()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(store, RUNS_LOG, "run-note", payload, &[signer], now_ms())?;
    Ok(RunNote {
        id: ev.id,
        run: run_id.to_string(),
        label: label.to_string(),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn decision_add(
    store: &mut Store,
    signer: &KeySigner,
    run_id: Option<&str>,
    text: &str,
) -> Result<DecisionRecord> {
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(
        store,
        RUNS_LOG,
        "decision-add",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(DecisionRecord {
        id: ev.id,
        run: run_id.map(|s| s.to_string()),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn lesson_add(
    store: &mut Store,
    signer: &KeySigner,
    run_id: Option<&str>,
    playbook: Option<&str>,
    tags: &[String],
    text: &str,
) -> Result<LessonRecord> {
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    if let Some(pb) = playbook {
        payload.insert("playbook".to_string(), Value::Text(pb.to_string()));
    }
    payload.insert(
        "tags".to_string(),
        Value::List(tags.iter().map(|t| Value::Text(t.clone())).collect()),
    );
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(store, RUNS_LOG, "lesson-add", payload, &[signer], now_ms())?;
    Ok(LessonRecord {
        id: ev.id,
        run: run_id.map(|s| s.to_string()),
        playbook: playbook.map(|s| s.to_string()),
        tags: tags.to_vec(),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn piece_open(
    store: &Store,
    signer: &KeySigner,
    run_id: &str,
    name: &str,
    item: Option<&str>,
) -> Result<PieceRecord> {
    let st = load_runs_state(store)?;
    let run = st.runs.get(run_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown run {run_id}"))
    })?;
    if run.state == "closed" || run.state == "dropped" {
        return fail(
            ErrorCode::NotAllowed,
            format!("cannot open piece on {} run {run_id}", run.state),
        );
    }
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(it) = item {
        payload.insert("item".to_string(), Value::Text(it.to_string()));
    }
    let ev = append_ledger(store, RUNS_LOG, "piece-open", payload, &[signer], now_ms())?;
    Ok(PieceRecord {
        id: ev.id,
        run: run_id.to_string(),
        name: name.to_string(),
        item: item.map(|s| s.to_string()),
        state: "open".to_string(),
        by: ev.who,
        at: ev.at,
        check_met: None,
        verdict: None,
        notes: Vec::new(),
    })
}

pub fn piece_note(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    kind: &str,
    text: &str,
) -> Result<PieceRecord> {
    let pre = load_runs_state(store)?;
    if !pre.pieces.contains_key(piece_id) {
        return fail(ErrorCode::Unknown, format!("unknown piece {piece_id}"));
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert("text".to_string(), content_id_val(&cid)?);
    append_ledger(store, RUNS_LOG, kind, payload, &[signer], now_ms())?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn piece_check(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    met: bool,
    note: Option<&str>,
) -> Result<PieceRecord> {
    let pre = load_runs_state(store)?;
    if !pre.pieces.contains_key(piece_id) {
        return fail(ErrorCode::Unknown, format!("unknown piece {piece_id}"));
    }
    let mut payload = BTreeMap::new();
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert("met".to_string(), Value::Bool(met));
    if let Some(n) = note {
        let cid = put_text_content(store, n)?;
        payload.insert("note".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, RUNS_LOG, "piece-check", payload, &[signer], now_ms())?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn piece_judge(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    yes: bool,
    note: Option<&str>,
) -> Result<PieceRecord> {
    let pre = load_runs_state(store)?;
    let piece = pre.pieces.get(piece_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })?;
    if piece.state == "approved" || piece.state == "refused" {
        return fail(
            ErrorCode::Exists,
            format!("piece {piece_id} is already {}", piece.state),
        );
    }
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text("judgment".to_string()));
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert(
        "answer".to_string(),
        Value::Text(if yes { "yes" } else { "no" }.to_string()),
    );
    if let Some(n) = note {
        let cid = put_text_content(store, n)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        RUNS_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn artifact_save(
    store: &mut Store,
    signer: &KeySigner,
    file_path: &Path,
    name: Option<&str>,
    run_id: Option<&str>,
    item: Option<&str>,
) -> Result<ArtifactRecord> {
    let bytes = std::fs::read(file_path).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("cannot read {}: {e}", file_path.display()),
        )
    })?;
    let size = bytes.len();
    let content_id = content::put_bytes(&mut store.files, &bytes)?;
    store.files.flush()?;
    let label = name
        .map(|s| s.to_string())
        .or_else(|| {
            file_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "artifact".to_string());

    let mut payload = BTreeMap::new();
    payload.insert("content".to_string(), content_id_val(&content_id)?);
    payload.insert("name".to_string(), Value::Text(label.clone()));
    payload.insert("size".to_string(), Value::Int(size as i64));
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    if let Some(it) = item {
        payload.insert("item".to_string(), Value::Text(it.to_string()));
    }
    let ev = append_ledger(
        store,
        RUNS_LOG,
        "artifact-save",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(ArtifactRecord {
        id: ev.id,
        content_id,
        name: label,
        run: run_id.map(|s| s.to_string()),
        item: item.map(|s| s.to_string()),
        by: ev.who,
        at: ev.at,
        size,
    })
}

pub fn playbook_score(store: &Store, playbook: &str) -> Result<PlaybookScore> {
    let st = load_runs_state(store)?;
    let mut total = 0usize;
    let mut closed = 0usize;
    let mut dropped = 0usize;
    let mut yes = 0usize;
    let mut no = 0usize;
    for r in st.runs.values() {
        if r.playbook != playbook {
            continue;
        }
        total += 1;
        if r.state == "closed" {
            closed += 1;
        } else if r.state == "dropped" {
            dropped += 1;
        }
        for p in &r.pieces {
            match p.verdict.as_deref() {
                Some("yes") => yes += 1,
                Some("no") => no += 1,
                _ => {}
            }
        }
    }
    Ok(PlaybookScore {
        playbook: playbook.to_string(),
        total_runs: total,
        closed_runs: closed,
        dropped_runs: dropped,
        pieces_judged_yes: yes,
        pieces_judged_no: no,
    })
}
