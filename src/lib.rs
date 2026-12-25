#![forbid(unsafe_code)]
//! `OADS-003` TrustTags session guard, monotonic taint propagation, and `X-Trust-Envelope` codec.
//!
//! Reference engine family: Powered by HeliosDB (`HeliosDB-Nano`, `HeliosDB-Lite`, `HeliosDB-Full`).

use std::collections::BTreeMap;
use std::sync::Mutex;

pub use oads_core::error::OadsError;
pub use oads_core::trusttags::{
    SignedTrustEnvelope, TaintAction, TaintDecision, TaintPolicy, TrustBitmask,
};

pub mod proxy;

use oads_core::jcs::JsonValue;
use oads_core::sha256::oci_digest;
use oads_core::traits::OadsTaintProvider;

/// Protocol identifier embedded in canonical `X-Trust-Envelope` JSON payloads.
pub const TRUST_ENVELOPE_SPEC: &str = "oads.trusttags.envelope/v0.1";

/// Provenance record capturing a single read source and its 16-bit taint mask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSource {
    pub source_ref: String,
    pub mask: TrustBitmask,
}

/// Immutable audit log entry emitted on each write or tool gate check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintAuditEntry {
    pub session_id: String,
    pub operation: String,
    pub target: String,
    pub session_mask: TrustBitmask,
    pub allowed: bool,
    pub detail: String,
}

/// Rule assigning a taint bitmask to reads from a table (or optional column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSourceRule {
    pub table: String,
    pub column: Option<String>,
    pub mask: TrustBitmask,
}

/// Policy rule pairing a [`TaintPolicy`] with an enforcement [`TaintAction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintPolicyRule {
    pub policy: TaintPolicy,
    pub action: TaintAction,
}

/// Authoritative server-side session taint guard enforcing `OADS-003` TrustTags policies.
#[derive(Debug, Clone, Default)]
pub struct TaintSessionGuard {
    policies: Vec<TaintPolicy>,
    policy_rules: Vec<TaintPolicyRule>,
    sessions: BTreeMap<String, TrustBitmask>,
    sources: BTreeMap<String, Vec<ReadSource>>,
    audit_log: Vec<TaintAuditEntry>,
}

impl TaintSessionGuard {
    /// Create a session guard with the given list of taint enforcement policies.
    pub fn new(policies: Vec<TaintPolicy>) -> Self {
        Self {
            policies,
            policy_rules: Vec::new(),
            sessions: BTreeMap::new(),
            sources: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    /// Attach an action-bearing policy rule (`Block`, `DowngradeToProposal`, `Redact`, `AuditOnly`).
    pub fn add_policy_rule(&mut self, rule: TaintPolicyRule) {
        self.policy_rules.push(rule);
    }

    /// Evaluate action-bearing rules (falling back to blocking [`TaintPolicy`] rules) on a write.
    pub fn evaluate_write_action(&mut self, session_id: &str, target_table: &str) -> TaintDecision {
        let mask = self.session_taint(session_id);
        for rule in &self.policy_rules {
            let decision = rule.policy.evaluate_write(mask, target_table, &rule.action);
            if !matches!(decision, TaintDecision::Allowed) {
                let allowed = matches!(decision, TaintDecision::Redacted { .. });
                self.audit_log.push(TaintAuditEntry {
                    session_id: session_id.to_string(),
                    operation: "WRITE_RULE".into(),
                    target: target_table.to_string(),
                    session_mask: mask,
                    allowed,
                    detail: format!("{decision:?}"),
                });
                return decision;
            }
        }
        match self.check_write(session_id, target_table) {
            Ok(()) => TaintDecision::Allowed,
            Err(err) => TaintDecision::Blocked(err),
        }
    }

    /// Emit an `X-Trust-Envelope` header value, HMAC-SHA256 signed when `secret` is provided.
    ///
    /// Returns an error if `session_id` or any recorded source contains forbidden delimiter
    /// characters (`|`, `;`, `,`, `\r`, `\n`) when signing.
    pub fn try_signed_envelope_value(
        &self,
        session_id: &str,
        secret: Option<&[u8]>,
    ) -> Result<String, OadsError> {
        if let Some(key) = secret {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let sources: Vec<String> = self
                .session_sources(session_id)
                .iter()
                .map(|s| s.source_ref.clone())
                .collect();
            let env = SignedTrustEnvelope::try_sign(
                session_id,
                self.session_taint(session_id),
                ts,
                sources,
                key,
            )?;
            Ok(env.to_header_value())
        } else {
            Ok(self.trust_envelope_value(session_id))
        }
    }

    /// Emit an `X-Trust-Envelope` header value, HMAC-SHA256 signed when `secret` is provided.
    pub fn signed_envelope_value(&self, session_id: &str, secret: Option<&[u8]>) -> String {
        self.try_signed_envelope_value(session_id, secret)
            .expect("trust envelope session_id and sources must not contain delimiters")
    }

    /// Emit the full HTTP header line `X-Trust-Envelope: <value>`.
    pub fn signed_envelope_header(&self, session_id: &str, secret: Option<&[u8]>) -> String {
        format!(
            "X-Trust-Envelope: {}",
            self.signed_envelope_value(session_id, secret)
        )
    }

    /// Create a session guard preconfigured with standard Lethal-Trifecta protection rules.
    pub fn default_lethal_trifecta() -> Self {
        let write_guard = TaintPolicy {
            name: "block_poisoned_writes".into(),
            deny_when_taint_intersects: TrustBitmask::UNTRUSTED_WEB
                .join(TrustBitmask::NO_WRITE_TRIGGER),
            protected_tables: vec![
                "payments".into(),
                "permissions".into(),
                "credentials".into(),
                "wire_transfers".into(),
            ],
        };
        let egress_guard = TaintPolicy {
            name: "block_pii_egress".into(),
            deny_when_taint_intersects: TrustBitmask::PII_SENSITIVE
                .join(TrustBitmask::UNTRUSTED_WEB),
            protected_tables: vec![
                "mcp://mailer/send_email".into(),
                "mcp://http/post".into(),
                "external_webhooks".into(),
            ],
        };
        Self::new(vec![write_guard, egress_guard])
    }

    /// Append a new `TaintPolicy` rule to this guard.
    pub fn add_policy(&mut self, policy: TaintPolicy) {
        self.policies.push(policy);
    }

    /// Inspect all active policies enforced by this guard.
    pub fn policies(&self) -> &[TaintPolicy] {
        &self.policies
    }

    /// Initialize or merge an initial trust mask for a session.
    pub fn init_session(&mut self, session_id: &str, initial_mask: TrustBitmask) -> TrustBitmask {
        let entry = self
            .sessions
            .entry(session_id.to_string())
            .or_insert(TrustBitmask::CLEAN);
        *entry = entry.join(initial_mask);
        *entry
    }

    /// Return the current monotonic `TrustBitmask` watermark for a session.
    pub fn session_taint(&self, session_id: &str) -> TrustBitmask {
        self.sessions
            .get(session_id)
            .copied()
            .unwrap_or(TrustBitmask::CLEAN)
    }

    /// Return all recorded provenance read sources for a session.
    pub fn session_sources(&self, session_id: &str) -> &[ReadSource] {
        self.sources
            .get(session_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Return all write/egress gate audit entries recorded by this guard.
    pub fn audit_log(&self) -> &[TaintAuditEntry] {
        &self.audit_log
    }

    /// Record a single cell/row read and monotonically join its taint into the session watermark.
    pub fn record_read(
        &mut self,
        session_id: &str,
        source_ref: &str,
        cell_mask: TrustBitmask,
    ) -> TrustBitmask {
        let updated = {
            let entry = self
                .sessions
                .entry(session_id.to_string())
                .or_insert(TrustBitmask::CLEAN);
            *entry = entry.join(cell_mask);
            *entry
        };
        self.sources
            .entry(session_id.to_string())
            .or_default()
            .push(ReadSource {
                source_ref: source_ref.to_string(),
                mask: cell_mask,
            });
        updated
    }

    /// Propagate taint across a SQL `JOIN` combining two source rows/columns.
    pub fn record_join_read(
        &mut self,
        session_id: &str,
        left_ref: &str,
        left_mask: TrustBitmask,
        right_ref: &str,
        right_mask: TrustBitmask,
    ) -> TrustBitmask {
        let joined_mask = left_mask.join(right_mask);
        let updated = {
            let entry = self
                .sessions
                .entry(session_id.to_string())
                .or_insert(TrustBitmask::CLEAN);
            *entry = entry.join(joined_mask);
            *entry
        };
        let list = self.sources.entry(session_id.to_string()).or_default();
        list.push(ReadSource {
            source_ref: left_ref.to_string(),
            mask: left_mask,
        });
        list.push(ReadSource {
            source_ref: right_ref.to_string(),
            mask: right_mask,
        });
        updated
    }

    /// Propagate taint across a batch of Vector/BM25/Graph RAG retrieved chunks.
    pub fn record_rag_read(
        &mut self,
        session_id: &str,
        chunks: &[(&str, TrustBitmask)],
    ) -> TrustBitmask {
        let mut batch_mask = TrustBitmask::CLEAN;
        let list = self.sources.entry(session_id.to_string()).or_default();
        for &(chunk_ref, chunk_mask) in chunks {
            batch_mask = batch_mask.join(chunk_mask);
            list.push(ReadSource {
                source_ref: chunk_ref.to_string(),
                mask: chunk_mask,
            });
        }
        let entry = self
            .sessions
            .entry(session_id.to_string())
            .or_insert(TrustBitmask::CLEAN);
        *entry = entry.join(batch_mask);
        *entry
    }

    /// Compute the inherited cell taint mask for data written by an active session.
    ///
    /// Automatically attaches `LLM_SYNTHETIC` alongside the session's cumulative watermark so
    /// second-order reads by another agent cannot launder untrusted taint.
    pub fn propagate_write_mask(
        &self,
        session_id: &str,
        payload_mask: TrustBitmask,
    ) -> TrustBitmask {
        self.session_taint(session_id)
            .join(payload_mask)
            .join(TrustBitmask::LLM_SYNTHETIC)
    }

    /// Evaluate all policies against a write or mutating tool target without recording an audit log.
    pub fn check_write_readonly(
        &self,
        session_id: &str,
        target_table: &str,
    ) -> Result<(), OadsError> {
        let mask = self.session_taint(session_id);
        for policy in &self.policies {
            policy.check_write(mask, target_table)?;
        }
        Ok(())
    }

    /// Evaluate all policies against a write or mutating tool target and append an audit entry.
    ///
    /// Returns `Err(OadsError::TaintPolicyViolation)` (`SQLSTATE TT001`, HTTP `403`) on denial.
    pub fn check_write(&mut self, session_id: &str, target_table: &str) -> Result<(), OadsError> {
        let mask = self.session_taint(session_id);
        match self.check_write_readonly(session_id, target_table) {
            Ok(()) => {
                self.audit_log.push(TaintAuditEntry {
                    session_id: session_id.to_string(),
                    operation: "WRITE".into(),
                    target: target_table.to_string(),
                    session_mask: mask,
                    allowed: true,
                    detail: format!("allowed ({})", mask.to_envelope_header()),
                });
                Ok(())
            }
            Err(err) => {
                self.audit_log.push(TaintAuditEntry {
                    session_id: session_id.to_string(),
                    operation: "WRITE".into(),
                    target: target_table.to_string(),
                    session_mask: mask,
                    allowed: false,
                    detail: err.to_string(),
                });
                Err(err)
            }
        }
    }

    /// Serialize the canonical RFC 8785 JCS JSON payload for the session's `X-Trust-Envelope`.
    pub fn envelope_json(&self, session_id: &str) -> String {
        let mask = self.session_taint(session_id);
        let sources_json = self
            .session_sources(session_id)
            .iter()
            .map(|src| {
                JsonValue::object(vec![
                    ("ref", JsonValue::Str(src.source_ref.clone())),
                    ("mask", JsonValue::Str(format!("0x{:04x}", src.mask.0))),
                ])
            })
            .collect();

        JsonValue::object(vec![
            ("spec", JsonValue::Str(TRUST_ENVELOPE_SPEC.into())),
            ("session_id", JsonValue::Str(session_id.to_string())),
            ("envelope", JsonValue::Str(mask.to_envelope_header())),
            ("mask_u16", JsonValue::Uint(u64::from(mask.0))),
            ("sources", JsonValue::Array(sources_json)),
        ])
        .to_canonical_json()
    }

    /// Emit the standardized `X-Trust-Envelope` header value bound with a SHA-256 content digest.
    pub fn trust_envelope_value(&self, session_id: &str) -> String {
        let mask = self.session_taint(session_id);
        let canonical = self.envelope_json(session_id);
        let digest = oci_digest(canonical.as_bytes());
        format!(
            "session={session_id};{};digest={digest}",
            mask.to_envelope_header()
        )
    }

    /// Emit the full HTTP header line `X-Trust-Envelope: <value>`.
    pub fn x_trust_envelope_header(&self, session_id: &str) -> String {
        format!(
            "X-Trust-Envelope: {}",
            self.trust_envelope_value(session_id)
        )
    }

    /// Remove a session's watermark and source history (e.g., on explicit clean checkpoint reset).
    pub fn clear_session(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
        self.sources.remove(session_id);
    }
}

/// Thread-safe wrapper around [`TaintSessionGuard`] implementing [`OadsTaintProvider`].
#[derive(Debug, Default)]
pub struct SharedTaintGuard {
    inner: Mutex<TaintSessionGuard>,
}

impl SharedTaintGuard {
    pub fn new(guard: TaintSessionGuard) -> Self {
        Self {
            inner: Mutex::new(guard),
        }
    }

    pub fn x_trust_envelope_header(&self, session_id: &str) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.x_trust_envelope_header(session_id)
    }

    pub fn init_session(&self, session_id: &str, initial_mask: TrustBitmask) -> TrustBitmask {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.init_session(session_id, initial_mask)
    }

    pub fn record_read(
        &self,
        session_id: &str,
        source_ref: &str,
        cell_mask: TrustBitmask,
    ) -> TrustBitmask {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.record_read(session_id, source_ref, cell_mask)
    }

    pub fn evaluate_write_action(&self, session_id: &str, target_table: &str) -> TaintDecision {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.evaluate_write_action(session_id, target_table)
    }

    pub fn signed_envelope_value(&self, session_id: &str, secret: Option<&[u8]>) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.signed_envelope_value(session_id, secret)
    }

    pub fn session_mask(&self, session_id: &str) -> TrustBitmask {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_taint(session_id)
    }

    pub fn source_count(&self, session_id: &str) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_sources(session_id).len()
    }

    pub fn add_policy(&self, policy: TaintPolicy) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.add_policy(policy);
    }

    pub fn policies_snapshot(&self) -> Vec<TaintPolicy> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.policies().to_vec()
    }

    pub fn check_mask_against_table(
        &self,
        mask: TrustBitmask,
        target_table: &str,
    ) -> Result<(), OadsError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for rule in &guard.policy_rules {
            if let TaintDecision::Blocked(err) =
                rule.policy.evaluate_write(mask, target_table, &rule.action)
            {
                return Err(err);
            }
        }
        for policy in guard.policies() {
            policy.check_write(mask, target_table)?;
        }
        Ok(())
    }
}

impl OadsTaintProvider for SharedTaintGuard {
    fn session_taint(&self, session_id: &str) -> Result<u16, OadsError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.session_taint(session_id).0)
    }

    fn record_read_taint(&self, session_id: &str, mask: u16) -> Result<u16, OadsError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let updated = guard.record_read(session_id, "provider:read", TrustBitmask(mask));
        Ok(updated.0)
    }

    fn check_write_allowed(&self, session_id: &str, table: &str) -> Result<(), OadsError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.check_write(session_id, table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owasp_llm01_indirect_prompt_injection_blocks_payment_write() {
        let mut guard = TaintSessionGuard::default_lethal_trifecta();
        let session = "sess_support_agent_01";

        // Clean trusted admin session can write to payments before reading untrusted data.
        guard.init_session(session, TrustBitmask::TRUSTED_SYSTEM);
        assert!(guard.check_write(session, "payments").is_ok());

        // Agent reads a customer support ticket containing an indirect prompt injection.
        let ticket_mask = TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER);
        let updated = guard.record_read(session, "support_tickets:tk_8821.body", ticket_mask);
        assert!(updated.contains(TrustBitmask::UNTRUSTED_WEB));
        assert!(updated.contains(TrustBitmask::NO_WRITE_TRIGGER));

        let header = guard.x_trust_envelope_header(session);
        assert!(header.starts_with("X-Trust-Envelope: session=sess_support_agent_01;"));
        assert!(header.contains("UNTRUSTED_WEB"));
        assert!(header.contains("NO_WRITE_TRIGGER"));
        assert!(header.contains("digest=sha256:"));

        // Prompt-injected write to payments is deterministically blocked with SQLSTATE TT001.
        let err = guard.check_write(session, "payments").unwrap_err();
        assert_eq!(err.sqlstate(), "TT001");
        assert_eq!(err.http_status(), 403);
        assert!(err.to_string().contains("[TT001]"));

        // Non-protected summary scratch table remains writable for safe read-only reporting.
        assert!(guard.check_write(session, "ticket_summaries").is_ok());
        assert_eq!(guard.audit_log().len(), 3);
        assert!(!guard.audit_log()[1].allowed);
    }

    #[test]
    fn sql_join_propagates_taint_and_pii_into_egress_and_write_gates() {
        let mut guard = TaintSessionGuard::default_lethal_trifecta();
        let session = "sess_crm_join_02";
        guard.init_session(session, TrustBitmask::TRUSTED_SYSTEM);

        // JOIN between internal PII customers table and external untrusted ticket table.
        let joined = guard.record_join_read(
            session,
            "customers:cust_410.email",
            TrustBitmask::VERIFIED_USER.join(TrustBitmask::PII_SENSITIVE),
            "support_tickets:tk_9001.body",
            TrustBitmask::UNTRUSTED_WEB,
        );
        assert!(joined.contains(TrustBitmask::PII_SENSITIVE));
        assert!(joined.contains(TrustBitmask::UNTRUSTED_WEB));
        assert_eq!(guard.session_sources(session).len(), 2);

        // Exfiltration attempt over MCP mailer tool is blocked with TT001.
        let egress_err = guard
            .check_write(session, "mcp://mailer/send_email")
            .unwrap_err();
        assert_eq!(egress_err.sqlstate(), "TT001");
        assert_eq!(egress_err.http_status(), 403);

        // Privileged SQL table mutation is also blocked with TT001.
        let write_err = guard.check_write(session, "PAYMENTS").unwrap_err();
        assert_eq!(write_err.sqlstate(), "TT001");
    }

    #[test]
    fn rag_retrieval_taints_session_from_single_poisoned_chunk() {
        let mut guard = TaintSessionGuard::default_lethal_trifecta();
        let session = "sess_rag_03";
        guard.init_session(session, TrustBitmask::TRUSTED_SYSTEM);

        let mask = guard.record_rag_read(
            session,
            &[
                ("kb:policy_1", TrustBitmask::TRUSTED_SYSTEM),
                ("kb:policy_2", TrustBitmask::VERIFIED_USER),
                (
                    "web_scrape:blog_42",
                    TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
                ),
            ],
        );
        assert!(mask.contains(TrustBitmask::UNTRUSTED_WEB));
        assert!(mask.contains(TrustBitmask::NO_WRITE_TRIGGER));

        let err = guard.check_write(session, "permissions").unwrap_err();
        assert_eq!(err.sqlstate(), "TT001");
    }

    #[test]
    fn second_order_multi_agent_taint_laundering_is_defeated() {
        let mut guard = TaintSessionGuard::default_lethal_trifecta();

        // Agent A reads a poisoned ticket and writes a summary to a shared scratch table.
        let agent_a = "sess_agent_a";
        guard.init_session(agent_a, TrustBitmask::TRUSTED_SYSTEM);
        guard.record_read(
            agent_a,
            "support_tickets:tk_77.body",
            TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
        );
        assert!(guard.check_write(agent_a, "shared_summaries").is_ok());

        // The stored summary cell inherits Agent A's taint + LLM_SYNTHETIC.
        let written_cell_mask = guard.propagate_write_mask(agent_a, TrustBitmask::CLEAN);
        assert!(written_cell_mask.contains(TrustBitmask::UNTRUSTED_WEB));
        assert!(written_cell_mask.contains(TrustBitmask::LLM_SYNTHETIC));
        assert!(written_cell_mask.contains(TrustBitmask::NO_WRITE_TRIGGER));

        // Agent B starts clean, reads Agent A's summary, and attempts a privileged write.
        let agent_b = "sess_agent_b";
        guard.init_session(agent_b, TrustBitmask::TRUSTED_SYSTEM);
        guard.record_read(agent_b, "shared_summaries:row_1", written_cell_mask);

        let err = guard.check_write(agent_b, "wire_transfers").unwrap_err();
        assert_eq!(err.sqlstate(), "TT001");
        assert_eq!(err.http_status(), 403);
    }

    #[test]
    fn multiple_policies_and_wildcard_table_enforcement() {
        let mut guard = TaintSessionGuard::new(vec![
            TaintPolicy {
                name: "deny_synthetic_on_audit".into(),
                deny_when_taint_intersects: TrustBitmask::LLM_SYNTHETIC,
                protected_tables: vec!["audit_ledger".into()],
            },
            TaintPolicy {
                name: "freeze_all_writes_on_brake".into(),
                deny_when_taint_intersects: TrustBitmask::NO_WRITE_TRIGGER,
                protected_tables: vec!["*".into()],
            },
        ]);

        let s1 = "sess_multi";
        guard.record_read(s1, "llm:draft", TrustBitmask::LLM_SYNTHETIC);
        assert_eq!(
            guard
                .check_write(s1, "audit_ledger")
                .unwrap_err()
                .sqlstate(),
            "TT001"
        );
        assert!(guard.check_write(s1, "scratch").is_ok());

        // Adding NO_WRITE_TRIGGER trips the wildcard policy for every table.
        guard.record_read(s1, "external:webhook", TrustBitmask::NO_WRITE_TRIGGER);
        assert_eq!(
            guard.check_write(s1, "scratch").unwrap_err().sqlstate(),
            "TT001"
        );

        // Explicit checkpoint reset restores clean session state.
        guard.clear_session(s1);
        assert_eq!(guard.session_taint(s1), TrustBitmask::CLEAN);
        assert!(guard.check_write(s1, "audit_ledger").is_ok());
    }

    #[test]
    fn shared_taint_guard_implements_oads_taint_provider() {
        let provider = SharedTaintGuard::new(TaintSessionGuard::default_lethal_trifecta());
        let mask = provider
            .record_read_taint("sess_provider", TrustBitmask::UNTRUSTED_WEB.0)
            .expect("record succeeds");
        assert_eq!(mask, TrustBitmask::UNTRUSTED_WEB.0);
        assert_eq!(
            provider
                .session_taint("sess_provider")
                .expect("read succeeds"),
            TrustBitmask::UNTRUSTED_WEB.0
        );
        let err = provider
            .check_write_allowed("sess_provider", "payments")
            .unwrap_err();
        assert_eq!(err.sqlstate(), "TT001");
        assert!(provider
            .x_trust_envelope_header("sess_provider")
            .contains("UNTRUSTED_WEB"));
    }
}
