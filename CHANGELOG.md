# Changelog

All notable changes to `trusttags` (`trusttags-proxy`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Upgraded `heliosdb-proxy` dependency from `3.6` to `4.2` (targeting `4.2.0` on crates.io; bump `spectx` tag pin once `spectx` cuts its `4.2`-compatible release tag).
- Upgraded `heliosdb-proxy` dependency from `3.5` to `3.6` (matching published `3.6.0` on crates.io).

## [0.1.0] - 2026-12-23

### Added
- `TaintSessionGuard`, `TrustBitmask`, `TaintPolicy`, and HMAC-SHA256 `X-Trust-Envelope` verification (`#![forbid(unsafe_code)]`, `SQLSTATE TT001` / `HTTP 403`).
- `trusttags-proxy` CLI (`--demo`, `serve`) wired to published `heliosdb-proxy` `3.4.0` (`oads` seams), `oads-core` `v0.1.0`, and `spectx` `v0.1.0` (optional `--downgrade-to-proposal` shadow-branch isolation).
- Control-plane HTTP routes: `GET /v1/oads/standards`, `GET/POST /v1/trusttags/policies`, and `POST /v1/trusttags/check`.
- Standalone CI workflow (`.github/workflows/ci.yml`), `Dockerfile`, and `CONTRIBUTING.md`.
