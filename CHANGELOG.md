# Changelog

## 0.1.0 (2026-12-17)

Initial source-available release of the native Rust edition of Scion-orchard (`orchard-rs`).

### Highlights
- **Full 7-crate Rust workspace** compiled into a single ~9.9 MB release binary with 100% bidirectional on-disk and cryptographic parity (`verify --deep`) with Scion-orchard Node 24.
- **Knowledge Graph & Split Derived Caches**: Cross-crate Rust workspace link resolution plus split `g.meta`, `g.core`, and `g.search` derived caches delivering 2.3 ms `graph status` and 9–18 ms `affected`/`trace`/`context`/`impact` queries.
- **Enterprise Security & Multi-Store Routing**: Hierarchical multi-store node router, RFC 8037 EdDSA JWTs, RFC 7517 JWKS multi-key rotation and `jti` revocation with zero-restart `mtime` hot-reload, OS keyring + `ORCHARD_SIGNER_CMD`, monotonic anti-rollback witness mirroring + `ORCHARD_ANCHOR_HOOK_CMD`, SoD, legal holds, and automatic secret masking.
- **Hardened HTTP Server & 21 MCP Tools**: Bounded worker-pool HTTP/1.1 server (`ORCHARD_MAX_CONNECTIONS`, `ORCHARD_HTTP_WORKERS`) verified to 4,096 simultaneous TCP sockets with zero drops, Prometheus `/metrics`, SIEM JSONL logging, graceful shutdown, and 21 stdio MCP tools (`orchard tools serve`).
