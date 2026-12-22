# TrustTags (`OADS-003`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Standard: OADS-003](https://img.shields.io/badge/Standard-OADS--003_v0.1-informational.svg)](https://github.com/HeliosDatabase/open-agent-data-standards)
[![Zenodo DOI](https://img.shields.io/badge/Zenodo-DOI_Pending_(10.5281%2Fzenodo.XXXXXXX)-orange.svg)](https://zenodo.org)
[![Container](https://img.shields.io/badge/GHCR-ghcr.io%2Fheliosdatabase%2Ftrusttags--proxy-brightgreen.svg)](https://ghcr.io/heliosdatabase/trusttags-proxy)

**Storage-kernel cell-level provenance, monotonic taint join-semilattice, `X-Trust-Envelope` wire propagation, and deterministic OWASP LLM01 ("Lethal Trifecta") write/egress guard.**

- **Repository:** `https://github.com/HeliosDatabase/trusttags`
- **Container Image:** `ghcr.io/heliosdatabase/trusttags-proxy:latest`
- **Specification:** `OADS-003` in `https://github.com/HeliosDatabase/open-agent-data-standards`
- **Reference Engine Family:** *Powered by HeliosDB* (`HeliosDB-Nano`, `HeliosDB-Lite`, `HeliosDB-Full`)
- **Attribution:** HeliosDB Research & Engineering `<support@heliosdb.com>` (`HeliosDatabase`)
- **Safety:** Pure `std` Rust (`#![forbid(unsafe_code)]`), zero third-party runtime dependencies beyond `oads-core`.

## Why TrustTags?

Indirect prompt injection (**OWASP LLM01**) exploits the **Lethal Trifecta**: an AI agent holding private data access, reading untrusted external content (support tickets, web scrapes, RAG documents), and invoking privileged writes or external egress tools.

TrustTags enforces deterministic Information-Flow Control (IFC) below the LLM:
1. Every read cell, SQL `JOIN`, or RAG chunk propagates a compact 16-bit `TrustBitmask` into a server-side `TaintSessionGuard`.
2. Every read emits a cryptographically digested `X-Trust-Envelope` header binding the session watermark and contributing sources.
3. Every write or mutating tool call is gated by `TaintPolicy` rules, rejecting poisoned sessions deterministically with **`SQLSTATE TT001`** (`HTTP 403`)—regardless of prompt manipulation.

## Quickstart

### Run the Built-In OWASP LLM01 Demo

```bash
cargo run --bin trusttags-proxy -- --demo
```

Or via OCI container:

```bash
docker run --rm ghcr.io/heliosdatabase/trusttags-proxy:latest --demo
```

### Use as a Rust Library

```rust
use trusttags::{TaintPolicy, TaintSessionGuard, TrustBitmask};

let mut guard = TaintSessionGuard::new(vec![TaintPolicy {
    name: "block_poisoned_writes".into(),
    deny_when_taint_intersects: TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
    protected_tables: vec!["payments".into(), "permissions".into()],
}]);

guard.init_session("sess_01", TrustBitmask::TRUSTED_SYSTEM);
assert!(guard.check_write("sess_01", "payments").is_ok());

// Reading an untrusted external support ticket monotonically taints the session.
guard.record_read(
    "sess_01",
    "support_tickets:tk_8821.body",
    TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
);

let header = guard.x_trust_envelope_header("sess_01");
println!("{header}");

// Subsequent privileged write is blocked with SQLSTATE TT001 (HTTP 403).
let err = guard.check_write("sess_01", "payments").unwrap_err();
assert_eq!(err.sqlstate(), "TT001");
```

## Architecture Across HeliosDB Nano, Lite, and Full

| Capability | `trusttags-proxy` Adapter (Legacy PG/MySQL/Oracle) | **HeliosDB-Nano** (`Apache-2.0`, ~71 MB) | **HeliosDB-Lite** (Commercial `HeliosCore`, ~60 MB) | **HeliosDB-Full** (Commercial 20-Protocol, ~31 MB+) |
|---|---|---|---|---|
| **2-Byte Cell Bitmask Storage** | Sidecar taint watermark + wire interception | Native inline cell & PQ-vector chunk bitmask | Native page-tuple bitmask in `O_DIRECT` extents (`0` extra I/O) | Native cross-protocol bitmask across all 20 protocols |
| **RAG / Vector / Graph Propagation** | Middleware envelope hook | Native PQ-HNSW + BM25 + AST graph pre-filtering & join | SIMD `QueryHints`/`PushdownOps` taint filtering at NVMe speed | 10-modality multimodal + `10M+`-node ISO `GQL` GraphRAG taint propagation |
| **Policy Gate & Compliance** | `TaintPolicy` (`TT001` / `HTTP 403`) | Built-in SQL + MCP Taint Gate + `SpecTX` proposal downgrade | Enforced RLS + Zero-Knowledge Encryption (ZKE) + Oracle TNS/PL-SQL | ABAC + `Wasmtime` deterministic sanitizers + Post-Quantum (`ML-DSA`) audit receipts |
| **Deployment Model** | Drop-in proxy sidecar | `1 Container = 1 Engine` | `1 Container = 1 Engine` | Distributed multi-protocol ACID cluster |

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
Copyright 2026 HeliosDB Research & Engineering (`HeliosDatabase`). *Powered by HeliosDB.*
