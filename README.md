# TrustTags (`OADS-003`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Standard: OADS-003](https://img.shields.io/badge/Standard-OADS--003_v0.1-informational.svg)](https://github.com/HeliosDatabase/open-agent-data-standards)

**Cell-level provenance, monotonic taint join-semilattice, `X-Trust-Envelope` wire propagation, and deterministic OWASP LLM01 ("Lethal Trifecta") write/egress guard** — part of the vendor-neutral [Open Agent-Data Standards (`OADS-001`–`020`)](https://github.com/HeliosDatabase/open-agent-data-standards).

- **Repository:** `https://github.com/HeliosDatabase/trusttags`
- **Maintainer:** HeliosDB Research & Engineering (`HeliosDatabase`, `support@heliosdb.com`)
- **Safety & Stack:** `#![forbid(unsafe_code)]`, built on `oads-core` (`v0.1.0`), `heliosdb-proxy` (`3.4.0`, `oads` seams), `spectx` (`v0.1.0`), and `tokio`.

## Why TrustTags?

Indirect prompt injection (**OWASP LLM01**) exploits the **Lethal Trifecta**: an AI agent holding private data access, reading untrusted external content (support tickets, web scrapes, RAG documents), and invoking privileged writes or external egress tools.

TrustTags enforces deterministic Information-Flow Control (IFC) below the LLM:
1. Every read cell, SQL `JOIN`, or RAG chunk propagates a compact 16-bit `TrustBitmask` into a server-side `TaintSessionGuard`.
2. Every read emits a cryptographically digested (and optionally HMAC-SHA256 signed) `X-Trust-Envelope` header binding the session watermark and contributing sources.
3. Every write or mutating tool call is gated by `TaintPolicy` rules, rejecting poisoned sessions deterministically with **`SQLSTATE TT001`** (`HTTP 403`) — or downgrading tainted writes into an isolated `SpecTX` shadow proposal (`--downgrade-to-proposal`).

## Quickstart

### Install via Cargo or Build from Source

```bash
cargo install --git https://github.com/HeliosDatabase/trusttags.git --tag v0.1.0 --locked

# Or clone and run locally
git clone https://github.com/HeliosDatabase/trusttags.git && cd trusttags
cargo run --locked --bin trusttags-proxy -- --demo
```

### Front PostgreSQL or HeliosDB-Nano (`trusttags-proxy serve`)

```bash
trusttags-proxy serve \
  --upstream 127.0.0.1:5432 \
  --listen 127.0.0.1:6433 \
  --http-listen 127.0.0.1:8081 \
  --user postgres \
  --database postgres \
  --taint-table support_tickets.body=UNTRUSTED_WEB,NO_WRITE_TRIGGER \
  --protect-table payments \
  --redact-column users.ssn \
  --hmac-secret "$TRUSTTAGS_HMAC_SECRET"
```

| Flag | Default | Purpose |
|---|---|---|
| `--upstream <host:port>` | *(required)* | Upstream PostgreSQL or HeliosDB-Nano address |
| `--listen <host:port>` | `127.0.0.1:6433` | PostgreSQL wire listen address |
| `--user <user>` | `postgres` | Upstream user |
| `--password <pass>` | *(none)* | Upstream password |
| `--database <db>` | `postgres` | Upstream database name |
| `--http-listen <addr>` | *(off)* | Optional HTTP `POST /sql` + `/v1/*` gateway address |
| `--mcp-listen <addr>` | *(off)* | Optional MCP JSON-RPC gateway address |
| `--taint-table <tbl=MASK>` | *(repeatable)* | Mark reads from table or `tbl.col` with taint mask |
| `--protect-table <tbl>` | *(repeatable)* | Block or downgrade tainted writes to table |
| `--redact-column <tbl.col>` | *(repeatable)* | Replace column values with `[REDACTED]` on read |
| `--downgrade-to-proposal` | `false` | Isolate tainted writes into a `SpecTX` shadow branch |
| `--hmac-secret <secret>` | *(none)* | Sign/verify `X-Trust-Envelope` using HMAC-SHA256 |
| `--strict-hmac` | `false` | Reject unsigned/tampered inbound envelopes |

### Control-Plane HTTP Routes (when `--http-listen` is set)

- `GET /v1/oads/standards` — advertised `OADS` capabilities metadata
- `GET /v1/trusttags/policies` — list active taint policies
- `POST /v1/trusttags/policies` — register or update a taint policy
- `POST /v1/trusttags/check` — evaluate a session taint watermark against a target table (`TT001` / `HTTP 403` when denied)

### Docker (Build Locally)

```bash
docker build -t trusttags-proxy:0.1.0 .
docker run --rm trusttags-proxy:0.1.0 --demo
```

## Use as a Rust Library

```rust
use trusttags::{TaintPolicy, TaintSessionGuard, TrustBitmask};

let mut guard = TaintSessionGuard::new(vec![TaintPolicy {
    name: "block_poisoned_writes".into(),
    deny_when_taint_intersects: TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
    protected_tables: vec!["payments".into(), "permissions".into()],
}]);

guard.init_session("sess_01", TrustBitmask::TRUSTED_SYSTEM);
assert!(guard.check_write("sess_01", "payments").is_ok());

guard.record_read(
    "sess_01",
    "support_tickets:tk_8821.body",
    TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
);

let err = guard.check_write("sess_01", "payments").unwrap_err();
assert_eq!(err.sqlstate(), "TT001");
```

## Architecture Across HeliosDB Nano, Lite, and Full

| Capability | `trusttags-proxy` Adapter (PG/MySQL/Oracle) | **HeliosDB-Nano** (`Apache-2.0`) | **HeliosDB-Lite** (Commercial `HeliosCore`) | **HeliosDB-Full** (Commercial Multi-Protocol) |
|---|---|---|---|---|
| **Cell Bitmask Storage** | Sidecar taint watermark + wire interception | Native inline cell & vector chunk bitmask | Native page-tuple bitmask in `O_DIRECT` extents | Native cross-protocol bitmask |
| **Policy Gate & Compliance** | `TaintPolicy` (`TT001` / `HTTP 403` / `SpecTX` downgrade) | Built-in SQL + MCP Taint Gate | Enforced RLS + ZKE + Oracle TNS | ABAC + `Wasmtime` sanitizers + PQ audit receipts |

## Verification & Conformance (`oads-tck`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# Optional black-box OADS-003 conformance against a running instance
cargo install --git https://github.com/HeliosDatabase/open-agent-data-standards.git --tag v0.1.0 oads-tck
oads-tck --http http://127.0.0.1:8081 --suite OADS-003
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 HeliosDB Research & Engineering (`HeliosDatabase`). *Powered by HeliosDB.* Zenodo omnibus DOI publication is pending.
