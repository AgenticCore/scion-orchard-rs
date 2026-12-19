<p align="center">
  <img src="docs/scion-orchard-logo.png" alt="Scion-orchard: every version kept, everything connected" width="640">
</p>

# Scion-orchard (Native Rust Edition)

> Looking for the Pure JavaScript / Node.js >= 24 edition? See [scion-orchard-js](https://github.com/AgenticCore/scion-orchard-js).

> **One local, key-signed store for a project's files, full history, connected notes, governance, and code knowledge graph.**
> `v0.1.0` · `Rust (single ~9.9 MB binary)` · `21 MCP AI tools` · `100% on-disk & cryptographic parity with Scion-orchard Node 24`

[Quickstart](#try-it-in-two-minutes) · [Architecture](#workspace-crates) · [Performance](#verified-performance) · [Production Deployment](#production-deployment) · [Licence & Commercial Use](#licence)

People and their AI tools use Scion-orchard through commands, HTTP, or MCP, and each one gets back only what they are allowed to see.

It combines four jobs in one tamper-evident binary:

- **Files and cryptographic history**: every version, every change with its reason and Ed25519 signature, undo/redo, lines of work, blame, shelf, bisect, proposals, and deep verification (`verify --deep`).
- **Connected notes & knowledge graph**: functions, files, headings, cross-crate links, tags, and stale-note detection — answer *"what uses this?"* (`trace`, `affected`) and *"what breaks if this changes?"* (`impact`, `context`) in milliseconds.
- **Governance & playbooks**: org trees (`Company -> Department -> Team -> Builder`), Separation of Duties (SoD), scoped time-limited grants, legal holds, secret masking, and AI actor isolation.
- **Headless server & 21 MCP tools**: native stdio MCP server (`orchard tools serve`) for IDEs and AI agents, plus a hardened HTTP/1.1 sync & hierarchical node router with EdDSA JWT/JWKS hot-reload and `jti` revocation.

There is no UI screen and no built-in LLM. Everything is a command: `orchard ...`.

## Build from Source

Requires Rust (`cargo`, edition 2021):

```sh
cargo build --release
./target/release/orchard --help
```

Run the full test and lint suite:

```sh
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

## Try It in Two Minutes

```sh
export ORCHARD_KEYS=~/orchard-demo/keys      # where your key file lives
export ORCHARD_KEY=me                        # the name of your key
export ORCHARD_STORE=~/orchard-demo/store    # the store
export ORCHARD_FOLDER=~/my-project           # the project folder you work in

orchard key make me
orchard init --name demo --class code
orchard read --reason "initial project snapshot"
orchard graph build
orchard search "main"
orchard affected src/lib.rs
orchard verify --deep
```

## Workspace Crates

- `crates/orchard-core` — Binary codec, BLAKE/SHA content addressing, Ed25519/X25519 sealing, SQLite WAL records/packs, secret masking, OS keyring & external signer hook (`ORCHARD_SIGNER_CMD`).
- `crates/orchard-vcs` — Commits (`read`), checkout, diff, undo/redo, blame, shelf, bisect, proposals, backup/restore, repair, deep verification, and anti-rollback witness anchoring (`ORCHARD_ANCHOR_HOOK_CMD`).
- `crates/orchard-graph` — Multi-language parser, cross-crate Rust workspace link resolver, split derived caches (`g.snap`, `g.core`, `g.search`, `g.meta`), full-text search, `trace`, `affected`, `impact`, and `context`.
- `crates/orchard-governance` — Access control, restricted paths, org tree (`people`), scoped grants, AI actors, signing approvals with SoD, shares, hide/purge, and legal holds.
- `crates/orchard-work` — Playbooks, `TeamPlace` routing, runs, decisions, lessons, pieces/judging, artifacts, sessions, workspaces, and memory.
- `crates/orchard-net` — Bounded worker-pool HTTP server (`ORCHARD_MAX_CONNECTIONS`, `ORCHARD_HTTP_WORKERS`), hierarchical multi-store node router, RFC 8037 EdDSA JWT & RFC 7517 JWKS/JTI hot-reload, Prometheus `/metrics`, SIEM JSONL logs, Git/CI bridges, and 21-tool stdio MCP server.
- `crates/orchard-cli` — Unified `orchard` CLI binary.

## Verified Performance

Measured on the 84-file `orchard-rs` codebase (923 nodes, 2,856 links, 4,915 indexed words) on a 2-vCPU Linux VM:

| Operation | Rust Binary (~9.9 MB) | Speedup vs. Node 24 |
| --- | ---: | ---: |
| `graph status` | **2.3 ms** | **216×** |
| `verify --deep` | **8.5 ms** | **45×** |
| `affected` / `trace` (cross-crate) | **9.4–9.5 ms** | **55×** |
| `context` bundle | **13.5 ms** | **39×** |
| `impact <change>` | **17.8 ms** | **27×** |
| `search` | **27.0 ms** | **20×** |
| HTTP server (4,096 simultaneous TCP sockets) | **4,096 / 4,096 `200 OK`**, `0` drops, `43.3 MB` RSS | — |
| 10,000 agent ops across 100 sharded Team stores | **10,000 / 10,000 valid**, `0` errors, `100/100 verify --deep` | — |

## Production Deployment

Drop-in templates are included in the repository:

- `deploy/Caddyfile` — Automatic TLS reverse proxy in front of `orchard server start` (`ORCHARD_REQUIRE_TLS=1`).
- `deploy/orchard.service` — Hardened systemd unit (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`).
- `.github/workflows/release.yml` — Cross-platform release workflow.

## Security

See [SECURITY.md](SECURITY.md) for supported versions and private vulnerability reporting.

## Licence

Scion-orchard is **source-available** under the **Scion-orchard Community Licence Version 1.0** — see [LICENSE](LICENSE) for the full text.

- **Free** for individuals and for organisations whose yearly revenue is **not more than 1,000,000 US dollars**.
- **Commercial licence required** for organisations with yearly revenue over **1,000,000 US dollars**, or to offer the Software to others as a paid or hosted service whose main value is the Software itself.

Copyright (c) 2026 The Scion-orchard Authors. All rights reserved.
