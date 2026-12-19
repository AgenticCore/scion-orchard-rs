use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use crate::util::list_all_refs;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::Store;
use orchard_core::tree::{read_root, walk_tree};
use orchard_governance::actors::{sign_decide, sign_list};
use orchard_governance::register::append_tool_log;
use orchard_graph::alerts::{affected_by, impact_of_change};
use orchard_graph::ask::{explain_node, search_nodes, trace_from, SearchOpts};
use orchard_graph::build::ensure_graph;
use orchard_graph::context::build_context;
use orchard_graph::notes::{note_links, note_stale};
use orchard_vcs::work::{diff_versions, history_of, resolve_version};
use orchard_work::runs::load_runs_state;
use orchard_work::sessions::load_sessions;
use orchard_work::workspace::workspace_save;
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Clone, Serialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub writes: bool,
    #[serde(rename = "inputSchema")]
    pub input_schema: JsonValue,
}

/// Returns all 21 Scion-orchard MCP tool specifications matching `src/front/tools.mjs`.
pub fn tool_list(can_write: bool) -> Vec<McpToolSpec> {
    let all = vec![
        McpToolSpec {
            name: "orchard_lines",
            description: "List all lines (refs) in the Orchard store.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_history",
            description: "Show recent change history for a line.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_files",
            description: "List files in a line or change version.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "version": { "type": "string" },
                    "prefix": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_file",
            description: "Read the text contents of a file at a line or change version.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "version": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        McpToolSpec {
            name: "orchard_changed",
            description: "Diff two versions (lines or change IDs) in the store.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from": { "type": "string" },
                    "to": { "type": "string" }
                },
                "required": ["from", "to"]
            }),
        },
        McpToolSpec {
            name: "orchard_versions",
            description: "List recent change versions touching a file or line.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_waiting",
            description: "List open proposals / AI actor offers waiting for signature.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_rules",
            description: "Show the active rulebook of the store.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_session",
            description: "Show open and recent AI actor sessions.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_board",
            description: "Show open runs and work pieces.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_search",
            description: "Search the knowledge graph for symbols, files, or notes.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "line": { "type": "string" },
                    "kind": { "type": "string" },
                    "under": { "type": "string" },
                    "tag": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["query"]
            }),
        },
        McpToolSpec {
            name: "orchard_explain",
            description: "Explain a code piece or file and its incoming/outgoing graph links.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_trace",
            description: "Trace graph links outward or inward from a piece.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "steps": { "type": "integer" },
                    "inward": { "type": "boolean" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_context",
            description: "Build a token-budgeted context packet around a piece.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "budget": { "type": "integer" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_affected",
            description: "Find pieces affected if a given file or piece changes.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "steps": { "type": "integer" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_impact",
            description: "Compute impact alerts for a change ID or line head.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "change": { "type": "string" },
                    "line": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_note_links",
            description: "Inspect links inside a note file.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "line": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        McpToolSpec {
            name: "orchard_note_stale",
            description: "List companion notes that are stale relative to their target files.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_offer",
            description: "Submit or record an AI actor offer/proposal decision.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "proposal": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["proposal"]
            }),
        },
        McpToolSpec {
            name: "orchard_take_back",
            description: "Withdraw or refuse a pending AI actor offer.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "proposal": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["proposal"]
            }),
        },
        McpToolSpec {
            name: "orchard_keep",
            description: "Save a note or memory entry into the user's Orchard workspace.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "text": { "type": "string" },
                    "kind": { "type": "string" }
                },
                "required": ["text"]
            }),
        },
    ];
    if can_write {
        all
    } else {
        all.into_iter().filter(|t| !t.writes).collect()
    }
}

pub fn call_tool(
    store_dir: &Path,
    name: &str,
    args: &JsonValue,
    signer: Option<&KeySigner>,
) -> Result<JsonValue> {
    if let Ok(root) = std::env::var("ORCHARD_MCP_SANDBOX_ROOT") {
        if !root.trim().is_empty() {
            let canon_root = std::fs::canonicalize(root.trim()).map_err(|_| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::NotAllowed,
                    "MCP sandbox root does not exist",
                )
            })?;
            let canon_store = std::fs::canonicalize(store_dir).map_err(|_| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::NotAllowed,
                    "store directory is outside MCP sandbox",
                )
            })?;
            if !canon_store.starts_with(&canon_root) {
                return fail(
                    ErrorCode::NotAllowed,
                    "store directory is outside ORCHARD_MCP_SANDBOX_ROOT",
                );
            }
        }
    }
    for key in ["path", "under"] {
        if let Some(pval) = args.get(key).and_then(|v| v.as_str()) {
            if !pval.is_empty() {
                orchard_core::paths::split_path(pval)?;
            }
        }
    }
    let line = args.get("line").and_then(|v| v.as_str()).unwrap_or("main");
    let res = match name {
        "orchard_lines" => {
            let store = Store::open(store_dir, true)?;
            let refs = list_all_refs(&store.records)?;
            json!({ "lines": refs })
        }
        "orchard_history" | "orchard_versions" => {
            let store = Store::open(store_dir, true)?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let hist = history_of(&store, line, limit)?;
            json!({ "line": line, "history": hist })
        }
        "orchard_files" => {
            let store = Store::open(store_dir, true)?;
            let ver = args.get("version").and_then(|v| v.as_str()).unwrap_or(line);
            let prefix = args.get("prefix").and_then(|v| v.as_str()).unwrap_or("");
            let cid = resolve_version(&store, ver)?;
            let root = read_root(&store.derived, &cid)?.flatten();
            let mut entries = std::collections::BTreeMap::new();
            walk_tree(&store.derived, root.as_deref(), "", &mut entries)?;
            let files: Vec<_> = entries
                .into_iter()
                .filter(|(p, _)| prefix.is_empty() || p.starts_with(prefix))
                .map(|(p, e)| json!({ "path": p, "content": e.hash, "mode": e.mode }))
                .collect();
            json!({ "version": cid, "files": files })
        }
        "orchard_file" => {
            let store = Store::open(store_dir, true)?;
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "path is required"))?;
            let ver = args.get("version").and_then(|v| v.as_str()).unwrap_or(line);
            let cid = resolve_version(&store, ver)?;
            let root = read_root(&store.derived, &cid)?.flatten();
            let mut entries = std::collections::BTreeMap::new();
            walk_tree(&store.derived, root.as_deref(), "", &mut entries)?;
            let found = entries.remove(path).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::Unknown,
                    format!("file '{path}' not found"),
                )
            })?;
            let bytes = content::get_bytes(&store.files, &found.hash)?.unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes).to_string();
            json!({ "path": path, "version": cid, "content": found.hash, "text": text })
        }
        "orchard_changed" => {
            let store = Store::open(store_dir, true)?;
            let from = args.get("from").and_then(|v| v.as_str()).unwrap_or("main");
            let to = args.get("to").and_then(|v| v.as_str()).unwrap_or("main");
            let diff = diff_versions(&store, Some(from), to)?;
            json!(diff)
        }
        "orchard_waiting" => {
            let store = Store::open(store_dir, true)?;
            let offers = sign_list(&store)?;
            json!({ "waiting": offers })
        }
        "orchard_rules" => {
            let store = Store::open(store_dir, true)?;
            let reg = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
            let rules = load_checked_rules(&store.records, &store.id, &reg)?;
            json!({ "rules": format!("{rules:?}") })
        }
        "orchard_session" => {
            let store = Store::open(store_dir, true)?;
            let sessions = load_sessions(&store)?;
            json!({ "sessions": sessions })
        }
        "orchard_board" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let runs: Vec<_> = st.runs.into_values().collect();
            let pieces: Vec<_> = st.pieces.into_values().collect();
            json!({ "runs": runs, "pieces": pieces })
        }
        "orchard_search" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let tags = args.get("tag").and_then(|v| v.as_str()).map(|t| vec![t.to_string()]).unwrap_or_default();
            let opts = SearchOpts {
                q: query.to_string(),
                tags,
                under: args.get("under").and_then(|v| v.as_str()).map(|s| s.to_string()),
                not_under: Vec::new(),
                limit: args.get("limit").and_then(|v| v.as_u64()).map(|n| (n as usize).min(1000)),
                loose: false,
            };
            let res = search_nodes(&store, &snap, &opts)?;
            json!(res)
        }
        "orchard_explain" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            json!(explain_node(&snap, piece)?)
        }
        "orchard_trace" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let steps = (args.get("steps").and_then(|v| v.as_u64()).unwrap_or(2) as usize).min(32);
            let inward = args.get("inward").and_then(|v| v.as_bool()).unwrap_or(false);
            json!(trace_from(&snap, piece, inward, &[], Some(steps), None)?)
        }
        "orchard_context" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let budget = args.get("budget").and_then(|v| v.as_u64()).map(|n| (n as usize).min(1_000_000));
            json!(build_context(&store, &snap, &[piece.to_string()], budget)?)
        }
        "orchard_affected" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let steps = (args.get("steps").and_then(|v| v.as_u64()).unwrap_or(3) as usize).min(32);
            json!(affected_by(&snap, piece, Some(steps), None, None, &[], false)?)
        }
        "orchard_impact" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let ch = args.get("change").and_then(|v| v.as_str()).or(snap.head.as_deref()).unwrap_or("");
            json!(impact_of_change(&store, &snap, ch, None)?)
        }
        "orchard_note_links" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            json!(note_links(&snap, path, None, &[])?)
        }
        "orchard_note_stale" => {
            let store = Store::open(store_dir, false)?;
            let snap = ensure_graph(&store, line)?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize);
            json!(note_stale(&store, &snap, limit)?)
        }
        "orchard_offer" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let prop = args.get("proposal").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "proposal argument is required"))?;
            let reason = args.get("reason").and_then(|v| v.as_str());
            let mut store = Store::open(store_dir, false)?;
            json!(sign_decide(&mut store, s, prop, "yes", reason)?)
        }
        "orchard_take_back" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let prop = args.get("proposal").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "proposal argument is required"))?;
            let reason = args.get("reason").and_then(|v| v.as_str());
            let mut store = Store::open(store_dir, false)?;
            json!(sign_decide(&mut store, s, prop, "no", reason)?)
        }
        "orchard_keep" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("memory");
            let text = args.get("text").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "text argument is required"))?;
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("memory");
            let mut store = Store::open(store_dir, false)?;
            json!(workspace_save(&mut store, s, kind, title, text)?)
        }
        _ => return fail(ErrorCode::Unknown, format!("unknown MCP tool '{name}'")),
    };

    if let Some(s) = signer {
        if let Ok(store) = Store::open(store_dir, false) {
            let _ = append_tool_log(&store, &s.key_id, name, true, &format!("at={}", now_ms()));
        }
    }

    Ok(res)
}

/// Runs the JSON-RPC 2.0 stdio MCP server loop until EOF.
/// Supports both newline-delimited JSON-RPC (standard MCP stdio) and Content-Length framing.
pub fn serve_stdio(store_dir: &Path, signer: Option<&KeySigner>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while let Some((msg_str, use_headers)) = read_mcp_message(&mut reader)? {
        if msg_str.trim().is_empty() {
            continue;
        }
        let req: JsonValue = match serde_json::from_str(&msg_str) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": JsonValue::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                write_mcp_message(&mut writer, &err, use_headers)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id -> no response
        if id.is_none() {
            continue;
        }
        let id_val = id.unwrap_or(JsonValue::Null);

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "scion-orchard", "version": "0.1.0" }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id_val, "result": {} }),
            "tools/list" => {
                let tools = tool_list(signer.is_some());
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": { "tools": tools }
                })
            }
            "tools/call" => {
                let tname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let targs = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match call_tool(store_dir, tname, &targs, signer) {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                            }],
                            "structuredContent": val,
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("{} ({})", e.message, e.code.info().code)
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };

        if std::env::var("ORCHARD_DEBUG").as_deref() == Ok("1") {
            eprintln!("{}", json!({"component": "orchard-mcp", "method": method, "has_error": resp.get("error").is_some()}));
        }
        write_mcp_message(&mut writer, &resp, use_headers)?;
    }

    Ok(())
}

fn read_mcp_message<R: BufRead>(reader: &mut R) -> Result<Option<(String, bool)>> {
    let mut first = String::new();
    let n = reader
        .read_line(&mut first)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = first.trim();
    if trimmed.is_empty() {
        return Ok(Some((String::new(), false)));
    }
    if trimmed.to_ascii_lowercase().starts_with("content-length:") {
        let len: usize = trimmed
            .split(':')
            .nth(1)
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        // consume remaining header lines until empty line
        loop {
            let mut hdr = String::new();
            let r = reader.read_line(&mut hdr).map_err(|e| {
                orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string())
            })?;
            if r == 0 || hdr.trim().is_empty() {
                break;
            }
        }
        const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
        if len > MAX_MCP_MESSAGE_BYTES {
            return fail(ErrorCode::TooBig, format!("MCP message length {len} exceeds 16 MiB limit"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let s = String::from_utf8_lossy(&buf).to_string();
        Ok(Some((s, true)))
    } else {
        Ok(Some((trimmed.to_string(), false)))
    }
}

fn write_mcp_message<W: Write>(writer: &mut W, msg: &JsonValue, use_headers: bool) -> Result<()> {
    let body = serde_json::to_string(msg)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    if use_headers {
        write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    } else {
        writeln!(writer, "{body}")
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    }
    writer
        .flush()
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}
