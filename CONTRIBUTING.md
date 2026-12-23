# Contributing to TrustTags (`trusttags-proxy`)

Thank you for contributing to the `OADS-003` TrustTags taint-tracking library and proxy.

## Guidelines

- Retain `#![forbid(unsafe_code)]` across all library and binary crates.
- Keep policy denials fail-closed (`SQLSTATE TT001` / `HTTP 403`).
- Keep `README.md` grounded in verified CLI flags, HTTP routes, and passing tests.

## Local Checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo run --locked --bin trusttags-proxy -- --demo
```
