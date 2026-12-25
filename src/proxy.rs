#![forbid(unsafe_code)]
//! `HeliosProxy` OADS hook adapter wiring `OADS-003` TrustTags across PostgreSQL
//! wire (`Simple` + `Extended` `Parse`/`Bind`), outbound `DataRow` tainting & redaction,
//! HTTP `/sql`, and MCP tools (including optional `DOWNGRADE_TO_PROPOSAL` into `SpecTX`).

use std::sync::Arc;

use heliosdb_proxy::config::{NodeConfig, NodeRole, ProxyConfig};
use heliosdb_proxy::oads::{
    extract_referenced_tables, OadsAuthLeaseHook, OadsColumnMeta, OadsFuture, OadsHttpHook,
    OadsHttpRouteResponse, OadsMcpHook, OadsMcpToolDef, OadsMcpToolResult, OadsPreQueryAction,
    OadsQueryHook, OadsRefusal, OadsRegistry, OadsRegistryBuilder, OadsRequestContext,
    OadsResponseHook, OadsRowAction, OadsSessionAttributes, OadsStartupAction, OadsStartupContext,
    OadsSyntheticResult,
};
use heliosdb_proxy::server::ProxyServer;
use serde_json::{json, Value};
use spectx::shadow::ShadowBackend;

use crate::{
    SharedTaintGuard, SignedTrustEnvelope, TaintAction, TaintDecision, TaintPolicy,
    TaintPolicyRule, TaintSessionGuard, TaintSourceRule, TrustBitmask,
};

/// Configuration options for building a live `trusttags-proxy` server.
#[derive(Debug, Clone)]
pub struct TrustTagsServeOptions {
    pub listen_address: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub upstream_user: String,
    pub upstream_password: Option<String>,
    pub upstream_database: String,
    pub http_listen: Option<String>,
    pub mcp_listen: Option<String>,
    pub taint_sources: Vec<TaintSourceRule>,
    pub protected_tables: Vec<String>,
    pub redact_columns: Vec<(String, String)>,
    pub downgrade_to_proposal: bool,
    pub hmac_secret: Option<Vec<u8>>,
    pub strict_hmac: bool,
}

/// Live OADS hook enforcing monotonic TrustTags taint tracking across every protocol.
pub struct TrustTagsProxyHook {
    guard: Arc<SharedTaintGuard>,
    taint_sources: Vec<TaintSourceRule>,
    redact_columns: Vec<(String, String)>,
    hmac_secret: Option<Vec<u8>>,
    strict_hmac: bool,
    downgrade_backend: Option<Arc<dyn ShadowBackend>>,
}

impl TrustTagsProxyHook {
    pub fn new(
        guard: Arc<SharedTaintGuard>,
        taint_sources: Vec<TaintSourceRule>,
        redact_columns: Vec<(String, String)>,
        hmac_secret: Option<Vec<u8>>,
        strict_hmac: bool,
        downgrade_backend: Option<Arc<dyn ShadowBackend>>,
    ) -> Self {
        Self {
            guard,
            taint_sources,
            redact_columns,
            hmac_secret,
            strict_hmac,
            downgrade_backend,
        }
    }

    pub fn guard(&self) -> &Arc<SharedTaintGuard> {
        &self.guard
    }

    fn bare_name(raw: &str) -> &str {
        raw.trim()
            .trim_matches('"')
            .rsplit('.')
            .next()
            .unwrap_or(raw)
            .trim_matches('"')
    }

    fn is_mutating_sql(sql: &str) -> bool {
        let upper = sql.trim_start().to_ascii_uppercase();
        [
            "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "DROP", "ALTER", "CREATE",
        ]
        .iter()
        .any(|kw| {
            upper.starts_with(kw)
                && upper
                    .as_bytes()
                    .get(kw.len())
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b';' || *b == b'(')
        })
    }

    fn parse_inbound_envelope(&self, raw: &str) -> Result<TrustBitmask, Box<OadsRefusal>> {
        if let Some(secret) = self.hmac_secret.as_deref() {
            match SignedTrustEnvelope::parse_and_verify(raw, secret) {
                Ok(env) => Ok(env.mask),
                Err(err) if self.strict_hmac => Err(Box::new(OadsRefusal::new(
                    "TT001",
                    format!("invalid signed X-Trust-Envelope: {err}"),
                    403,
                ))),
                Err(_) => TrustBitmask::parse_envelope_header(raw)
                    .map_err(|e| Box::new(OadsRefusal::new("TT001", e.to_string(), 403))),
            }
        } else {
            TrustBitmask::parse_envelope_header(raw)
                .map_err(|e| Box::new(OadsRefusal::new("TT001", e.to_string(), 403)))
        }
    }

    fn envelope_header_value(&self, session_id: &str) -> String {
        self.guard
            .signed_envelope_value(session_id, self.hmac_secret.as_deref())
    }
}

impl OadsAuthLeaseHook for TrustTagsProxyHook {
    fn on_startup<'a>(
        &'a self,
        startup: &'a OadsStartupContext,
    ) -> OadsFuture<'a, OadsStartupAction> {
        Box::pin(async move {
            let mut initial = TrustBitmask::TRUSTED_SYSTEM;
            if let Some(raw_env) = startup.oads_params.get("oads.trust_envelope") {
                match self.parse_inbound_envelope(raw_env) {
                    Ok(mask) => initial = initial.join(mask),
                    Err(refusal) => return OadsStartupAction::Deny(*refusal),
                }
            }
            let updated = self.guard.init_session(&startup.session_id, initial);
            OadsStartupAction::Allow(OadsSessionAttributes {
                initial_taint_mask: updated.0,
                ..OadsSessionAttributes::default()
            })
        })
    }
}

impl OadsQueryHook for TrustTagsProxyHook {
    fn pre_query<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        sql: &'a str,
    ) -> OadsFuture<'a, OadsPreQueryAction> {
        Box::pin(async move {
            let trimmed = sql.trim().trim_end_matches(';').trim();
            if trimmed.eq_ignore_ascii_case("SHOW trusttags.envelope")
                || trimmed.eq_ignore_ascii_case("SHOW oads.trust_envelope")
            {
                let value = self.envelope_header_value(&ctx.session_id);
                return OadsPreQueryAction::Reply(
                    OadsSyntheticResult::single_text("trust_envelope", value.clone(), "SHOW")
                        .with_header("X-Trust-Envelope", value),
                );
            }
            if !Self::is_mutating_sql(trimmed) {
                return OadsPreQueryAction::Forward;
            }
            let tables = extract_referenced_tables(trimmed);
            for raw_table in tables {
                let table = Self::bare_name(&raw_table);
                match self.guard.evaluate_write_action(&ctx.session_id, table) {
                    TaintDecision::Allowed | TaintDecision::Redacted { .. } => {}
                    TaintDecision::Blocked(err) => {
                        let env_val = self.envelope_header_value(&ctx.session_id);
                        return OadsPreQueryAction::Refuse(
                            OadsRefusal::new("TT001", err.to_string(), 403)
                                .with_hint("Session is tainted; write blocked by TrustTags Lethal-Trifecta guard")
                                .with_header("X-Trust-Envelope", env_val),
                        );
                    }
                    TaintDecision::Downgraded {
                        proposal_prefix,
                        detail,
                        ..
                    } => {
                        let env_val = self.envelope_header_value(&ctx.session_id);
                        if let Some(backend) = self.downgrade_backend.as_ref() {
                            let short_sid: String = ctx
                                .session_id
                                .chars()
                                .filter(char::is_ascii_alphanumeric)
                                .take(12)
                                .collect();
                            let proposal = format!("{proposal_prefix}_{short_sid}");
                            let existing = backend.list_proposals().await;
                            if !existing.iter().any(|p| p.name == proposal) {
                                if let Err(e) = backend
                                    .begin_proposal(
                                        &proposal,
                                        900,
                                        Vec::new(),
                                        &ctx.user,
                                        "trusttags-downgrade",
                                    )
                                    .await
                                {
                                    return OadsPreQueryAction::Refuse(
                                        OadsRefusal::new(
                                            "TT001",
                                            format!("downgrade failed: {e}"),
                                            403,
                                        )
                                        .with_header("X-Trust-Envelope", env_val),
                                    );
                                }
                            }
                            let mask = self.guard.session_mask(&ctx.session_id).0;
                            match backend.exec_in_proposal(&proposal, trimmed, mask).await {
                                Ok(synth) => {
                                    *ctx.session.active_proposal.write() = Some(proposal.clone());
                                    return OadsPreQueryAction::Reply(
                                        synth
                                            .with_header("X-Trust-Envelope", env_val)
                                            .with_header("X-Trust-Downgraded-Proposal", proposal),
                                    );
                                }
                                Err(e) => {
                                    return OadsPreQueryAction::Refuse(
                                        OadsRefusal::new(
                                            "TT001",
                                            format!("downgraded proposal failed: {e}"),
                                            403,
                                        )
                                        .with_header("X-Trust-Envelope", env_val),
                                    );
                                }
                            }
                        } else {
                            return OadsPreQueryAction::Refuse(
                                OadsRefusal::new("TT001", detail, 403)
                                    .with_hint("Enable --downgrade-to-proposal to isolate tainted writes into a SpecTX sandbox")
                                    .with_header("X-Trust-Envelope", env_val),
                            );
                        }
                    }
                    _ => {
                        let env_val = self.envelope_header_value(&ctx.session_id);
                        return OadsPreQueryAction::Refuse(
                            OadsRefusal::new("TT001", "unsupported TrustTags decision", 403)
                                .with_header("X-Trust-Envelope", env_val),
                        );
                    }
                }
            }
            OadsPreQueryAction::Forward
        })
    }
}

impl OadsResponseHook for TrustTagsProxyHook {
    fn on_data_row(
        &self,
        ctx: &OadsRequestContext,
        tables: &[String],
        columns: &[OadsColumnMeta],
        row: &[Option<Vec<u8>>],
    ) -> OadsRowAction {
        // 1. Monotonically join taint for any matching source rule.
        for table_raw in tables {
            let tbl = Self::bare_name(table_raw);
            for rule in &self.taint_sources {
                if rule.table == "*" || rule.table.eq_ignore_ascii_case(tbl) {
                    let matches_col = match rule.column.as_deref() {
                        None => true,
                        Some(col) => columns.iter().any(|c| c.name.eq_ignore_ascii_case(col)),
                    };
                    if matches_col {
                        let source_ref = match rule.column.as_deref() {
                            Some(c) => format!("{tbl}.{c}"),
                            None => tbl.to_string(),
                        };
                        let updated =
                            self.guard
                                .record_read(&ctx.session_id, &source_ref, rule.mask);
                        ctx.session.join_taint_mask(updated.0);
                    }
                }
            }
        }

        // 2. Apply optional cell redaction rules.
        if self.redact_columns.is_empty() {
            return OadsRowAction::Keep;
        }
        let mut modified: Option<Vec<Option<Vec<u8>>>> = None;
        for (idx, col) in columns.iter().enumerate() {
            let should_redact = self.redact_columns.iter().any(|(rt, rc)| {
                let table_ok = rt == "*"
                    || tables
                        .iter()
                        .any(|t| Self::bare_name(t).eq_ignore_ascii_case(rt));
                table_ok && rc.eq_ignore_ascii_case(&col.name)
            });
            if should_redact {
                let buf = modified.get_or_insert_with(|| row.to_vec());
                if let Some(cell) = buf.get_mut(idx) {
                    *cell = Some(b"[REDACTED]".to_vec());
                }
            }
        }
        match modified {
            Some(fields) => OadsRowAction::Transform(fields),
            None => OadsRowAction::Keep,
        }
    }
}

impl OadsHttpHook for TrustTagsProxyHook {
    fn before_request<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
    ) -> OadsFuture<'a, Result<Vec<(String, String)>, OadsRefusal>> {
        Box::pin(async move {
            let mut initial = TrustBitmask::TRUSTED_SYSTEM;
            if let Some(raw) = ctx.header("x-trust-envelope") {
                initial = initial.join(self.parse_inbound_envelope(raw).map_err(|e| *e)?);
            }
            let updated = self.guard.init_session(&ctx.session_id, initial);
            ctx.session.join_taint_mask(updated.0);
            Ok(vec![(
                "X-Trust-Envelope".to_string(),
                self.envelope_header_value(&ctx.session_id),
            )])
        })
    }

    fn after_response(&self, ctx: &OadsRequestContext, _status: u16) -> Vec<(String, String)> {
        vec![(
            "X-Trust-Envelope".to_string(),
            self.envelope_header_value(&ctx.session_id),
        )]
    }

    fn handle_custom_route<'a>(
        &'a self,
        _ctx: &'a OadsRequestContext,
        method: &'a str,
        path: &'a str,
        body: &'a [u8],
    ) -> OadsFuture<'a, Option<OadsHttpRouteResponse>> {
        let clean = path.split('?').next().unwrap_or(path).to_string();
        let method = method.to_string();
        let body = body.to_vec();
        Box::pin(async move {
            if method == "GET" && clean == "/v1/oads/standards" {
                return Some(OadsHttpRouteResponse::json(
                    200,
                    heliosdb_proxy::oads::engines::standards_catalog_json(),
                ));
            }
            if method == "GET" && clean == "/v1/trusttags/policies" {
                let items: Vec<Value> = self
                    .guard
                    .policies_snapshot()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "mask": p.deny_when_taint_intersects.0,
                            "protected_tables": p.protected_tables,
                        })
                    })
                    .collect();
                return Some(OadsHttpRouteResponse::json(200, json!({"policies": items})));
            }
            if method == "POST" && clean == "/v1/trusttags/policies" {
                let parsed: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        return Some(OadsHttpRouteResponse::json(
                            400,
                            json!({"error": format!("invalid JSON: {e}")}),
                        ))
                    }
                };
                let Some(name) = parsed
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(OadsHttpRouteResponse::json(
                        400,
                        json!({"error": "policy name required"}),
                    ));
                };
                let mask = parsed.get("mask").and_then(Value::as_u64).unwrap_or(0) as u16;
                let protected_tables: Vec<String> = parsed
                    .get("protected_tables")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                self.guard.add_policy(TaintPolicy {
                    name: name.to_string(),
                    deny_when_taint_intersects: TrustBitmask(mask),
                    protected_tables: protected_tables.clone(),
                });
                return Some(OadsHttpRouteResponse::json(
                    201,
                    json!({
                        "name": name,
                        "mask": mask,
                        "protected_tables": protected_tables,
                    }),
                ));
            }
            if method == "POST" && clean == "/v1/trusttags/check" {
                let parsed: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        return Some(OadsHttpRouteResponse::json(
                            400,
                            json!({"error": format!("invalid JSON: {e}")}),
                        ))
                    }
                };
                let session_mask = parsed
                    .get("session_mask")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16;
                let Some(table) = parsed.get("table").and_then(Value::as_str) else {
                    return Some(OadsHttpRouteResponse::json(
                        400,
                        json!({"error": "table required"}),
                    ));
                };
                return Some(
                    match self
                        .guard
                        .check_mask_against_table(TrustBitmask(session_mask), table)
                    {
                        Ok(()) => OadsHttpRouteResponse::json(
                            200,
                            json!({"allowed": true, "table": table}),
                        ),
                        Err(err) => OadsHttpRouteResponse::json(
                            403,
                            json!({
                                "allowed": false,
                                "sqlstate": "TT001",
                                "error": err.to_string(),
                            }),
                        ),
                    },
                );
            }
            None
        })
    }
}

impl OadsMcpHook for TrustTagsProxyHook {
    fn extra_tools(&self) -> Vec<OadsMcpToolDef> {
        vec![OadsMcpToolDef {
            name: "trusttags_session_status".into(),
            description: "Inspect the current session's TrustTags taint bitmask, read count, and X-Trust-Envelope.".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        }]
    }

    fn before_tool_call<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        tool_name: &'a str,
        _args: &'a Value,
    ) -> OadsFuture<'a, Result<(), OadsRefusal>> {
        Box::pin(async move {
            if tool_name == "trusttags_session_status"
                || tool_name == "query"
                || tool_name == "list_tables"
                || tool_name == "explain"
                || tool_name == "explain_route"
            {
                return Ok(());
            }
            let target = format!("mcp://tool/{tool_name}");
            match self.guard.evaluate_write_action(&ctx.session_id, &target) {
                TaintDecision::Allowed | TaintDecision::Redacted { .. } => Ok(()),
                TaintDecision::Blocked(err) => Err(OadsRefusal::new("TT001", err.to_string(), 403)
                    .with_header(
                        "X-Trust-Envelope",
                        self.envelope_header_value(&ctx.session_id),
                    )),
                TaintDecision::Downgraded { detail, .. } => {
                    Err(OadsRefusal::new("TT001", detail, 403).with_header(
                        "X-Trust-Envelope",
                        self.envelope_header_value(&ctx.session_id),
                    ))
                }
                _ => Err(
                    OadsRefusal::new("TT001", "unsupported TrustTags decision", 403).with_header(
                        "X-Trust-Envelope",
                        self.envelope_header_value(&ctx.session_id),
                    ),
                ),
            }
        })
    }

    fn call_tool<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        tool_name: &'a str,
        _args: &'a Value,
    ) -> OadsFuture<'a, Option<Result<OadsMcpToolResult, OadsRefusal>>> {
        Box::pin(async move {
            if tool_name != "trusttags_session_status" {
                return None;
            }
            let mask = self.guard.session_mask(&ctx.session_id);
            let env = self.envelope_header_value(&ctx.session_id);
            let obj = json!({
                "session_id": ctx.session_id,
                "mask_hex": format!("0x{:04x}", mask.0),
                "envelope": env,
                "sources_recorded": self.guard.source_count(&ctx.session_id),
            });
            Some(Ok(OadsMcpToolResult {
                text: obj.to_string(),
                structured_content: Some(obj),
                extra_headers: vec![("X-Trust-Envelope".into(), env)],
            }))
        })
    }

    fn after_tool_call(
        &self,
        ctx: &OadsRequestContext,
        _tool_name: &str,
        _ok: bool,
    ) -> Vec<(String, String)> {
        vec![(
            "X-Trust-Envelope".to_string(),
            self.envelope_header_value(&ctx.session_id),
        )]
    }
}

/// Build an [`OadsRegistry`] populated with [`TrustTagsProxyHook`].
pub fn build_trusttags_registry(hook: Arc<TrustTagsProxyHook>) -> Arc<OadsRegistry> {
    OadsRegistryBuilder::new()
        .with_auth_lease_hook(hook.clone())
        .with_query_hook(hook.clone())
        .with_response_hook(hook.clone())
        .with_mcp_hook(hook.clone())
        .with_http_hook(hook)
        .build()
}

/// Construct a live [`ProxyServer`] enforcing `OADS-003` TrustTags across PG wire, HTTP `/sql`, and MCP.
pub async fn build_trusttags_proxy_server(
    opts: TrustTagsServeOptions,
) -> Result<(ProxyServer, Arc<TrustTagsProxyHook>), String> {
    let mut guard = TaintSessionGuard::default_lethal_trifecta();
    if !opts.protected_tables.is_empty() {
        let action = if opts.downgrade_to_proposal {
            TaintAction::DowngradeToProposal {
                proposal_prefix: "tainted".into(),
            }
        } else {
            TaintAction::Block
        };
        guard.add_policy_rule(TaintPolicyRule {
            policy: TaintPolicy {
                name: "configured_protected_tables".into(),
                deny_when_taint_intersects: TrustBitmask::UNTRUSTED_WEB
                    .join(TrustBitmask::NO_WRITE_TRIGGER)
                    .join(TrustBitmask::INJECTION_SUSPECT),
                protected_tables: opts.protected_tables.clone(),
            },
            action,
        });
    }
    let downgrade_backend = if opts.downgrade_to_proposal {
        let upstream = spectx::shadow::UpstreamConfig {
            host: opts.upstream_host.clone(),
            port: opts.upstream_port,
            user: opts.upstream_user.clone(),
            password: opts.upstream_password.clone(),
            database: opts.upstream_database.clone(),
            webhook_url: None,
        };
        Some(
            spectx::shadow::open_shadow_backend(upstream, spectx::shadow::ShadowBackendKind::Auto)
                .await?,
        )
    } else {
        None
    };

    let hook = Arc::new(TrustTagsProxyHook::new(
        Arc::new(SharedTaintGuard::new(guard)),
        opts.taint_sources,
        opts.redact_columns,
        opts.hmac_secret,
        opts.strict_hmac,
        downgrade_backend,
    ));

    let mut cfg = ProxyConfig {
        listen_address: opts.listen_address,
        ..ProxyConfig::default()
    };
    cfg.oads.enabled = true;
    let mut primary = NodeConfig::new(opts.upstream_host.clone(), opts.upstream_port);
    primary.role = NodeRole::Primary;
    primary.weight = 1;
    primary.enabled = true;
    primary.name = Some("primary".into());
    cfg.nodes = vec![primary];
    if let Some(http_addr) = opts.http_listen {
        cfg.http_gateway.enabled = true;
        cfg.http_gateway.listen_address = http_addr;
        cfg.http_gateway.backend_host = opts.upstream_host.clone();
        cfg.http_gateway.backend_port = opts.upstream_port;
        cfg.http_gateway.backend_user = opts.upstream_user.clone();
        cfg.http_gateway.backend_password = opts.upstream_password.clone();
        cfg.http_gateway.backend_database = Some(opts.upstream_database.clone());
    }
    if let Some(mcp_addr) = opts.mcp_listen {
        cfg.mcp.enabled = true;
        cfg.mcp.listen_address = mcp_addr;
        cfg.mcp.backend_host = opts.upstream_host;
        cfg.mcp.backend_port = opts.upstream_port;
        cfg.mcp.backend_user = opts.upstream_user;
        cfg.mcp.backend_password = opts.upstream_password;
        cfg.mcp.backend_database = Some(opts.upstream_database);
        cfg.mcp.read_only = false;
    }

    let reg = build_trusttags_registry(Arc::clone(&hook));
    let server = ProxyServer::new(cfg)
        .map_err(|e| format!("failed to build ProxyServer: {e}"))?
        .with_oads_registry(reg);
    Ok((server, hook))
}
