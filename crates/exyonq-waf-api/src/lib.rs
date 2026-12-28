/*
 * Copyright 2026 Antonio Cantallops Alba
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! Public contracts for the ExyonQ native WAF.
//!
//! Host-agnostic: no Hyper, Tokio, Pingora, or `exyonq-core`. The HTTP stack
//! builds a borrowed [`WafRequest`] and calls a sync [`WafEngine`].

#![forbid(unsafe_code)]

use std::fmt;
use std::net::IpAddr;

/// Stable rule identifier (e.g. `EXY-XSS-1001`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WafRuleId(pub String);

impl WafRuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WafRuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for WafRuleId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for WafRuleId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Inspection phase in the host request/response lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WafPhase {
    Connection,
    RequestHeaders,
    RequestBodyChunk,
    RequestBodyComplete,
    ResponseHeaders,
    ResponseBodyChunk,
}

/// Decision action returned by the engine or host abuse seam.
///
/// `Challenge` / `RateLimit` are reserved for host abuse seams (WAF6).
/// Signature engines / `EXY-*` detectors must emit only `Allow` | `Log` | `Block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WafAction {
    Allow,
    Log,
    Block,
    Challenge,
    RateLimit,
}

/// Runtime enforcement mode (host / compiled snapshot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WafMode {
    Disabled,
    Monitor,
    Block,
}

/// Policy when the body inspection budget is exhausted.
///
/// Never treat over-limit as a silent allow without recording this choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnInspectionLimit {
    AllowUninspected,
    Block,
    LogAndAllow,
}

/// Body (and related) inspection budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectionLimits {
    pub max_body_bytes: usize,
    pub on_limit: OnInspectionLimit,
}

impl Default for InspectionLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1_048_576,
            on_limit: OnInspectionLimit::LogAndAllow,
        }
    }
}

/// Violation id used when a CRS-enabled engine rejects a request body that
/// ModSecurity's body processor would not parse. The host maps this id to 400
/// (modsecurity.conf 200002/200003); signature blocks stay 403.
pub const RULE_ID_REQUEST_BODY_INVALID: &str = "EXY-REQBODY-001";

/// EXQ-032: the per-IP violation counter reached its threshold and the client
/// is temporarily banned. Host maps this to 429 with `Retry-After`.
pub const RULE_ID_ABUSE_BAN: &str = "EXY-ABUSE-BAN-1001";

/// Per-request mutable state for incremental body inspection.
#[derive(Debug, Clone, Default)]
pub struct BodyInspectionState {
    /// Bytes accepted into the inspection window so far.
    pub inspected_bytes: usize,
    /// True once [`OnInspectionLimit`] has been applied for this request.
    pub limit_applied: bool,
    /// True when inspection stopped before seeing the full body.
    pub truncated: bool,
    /// Tail of the inspected stream retained to catch a pattern split across
    /// two reads. Bounded by the engine's fixed overlap window.
    #[doc(hidden)]
    pub carry: Vec<u8>,
    /// Bounded copy of an inspected `multipart/form-data` body. File payload
    /// bytes are kept only to let the strict multipart parser separate file
    /// parts from text fields; the body inspector never scans them raw (a PNG
    /// or other binary upload must not match command-injection signatures).
    #[doc(hidden)]
    pub multipart: Vec<u8>,
}

/// Transform applied before matching (recorded as evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WafTransform {
    UrlDecode { rounds: u8 },
    Lowercase,
    PathNormalize,
    Other(String),
}

/// Which `[waf.ip]` list produced an `EXY-IP-*` hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WafIpList {
    Whitelist,
    Blacklist,
}

impl WafIpList {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Whitelist => "whitelist",
            Self::Blacklist => "blacklist",
        }
    }
}

impl fmt::Display for WafIpList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The IP/CIDR list entry that produced an `EXY-IP-*` hit.
///
/// Carried so the host can log the matched entry, its operator `reason` and
/// count hits per entry without re-parsing the violation message.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WafIpEntryEvidence {
    pub list: WafIpList,
    /// Entry text exactly as configured (`203.0.113.0/24`).
    pub entry: String,
    /// Operator-supplied reason for the entry, when set.
    pub reason: Option<String>,
}

/// Evidence attached to a violation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WafEvidence {
    /// Request field or context (e.g. `uri`, `header:cookie`, `body`).
    pub field: Option<String>,
    /// Optional matched excerpt (host may redact).
    pub matched: Option<String>,
    pub transforms: Vec<WafTransform>,
    /// IP/CIDR list entry for `EXY-IP-1001` / `EXY-IP-1002` hits.
    pub ip_entry: Option<WafIpEntryEvidence>,
}

/// Terminal response override attached to a native WAF rule hit.
///
/// `redirect` and `status` compile to a `WafAction::Block` hit plus this
/// override; `Close` requests a connection/stream close without any HTTP
/// response (the host never emits `HTTP 444`). The host applies the override
/// only when an enforced blocking decision wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WafResponseOverride {
    Redirect { status: u16, location: String },
    Status(u16),
    Close,
}

impl WafResponseOverride {
    /// Deterministic precedence among coincident terminal actions.
    pub fn priority(&self) -> u8 {
        match self {
            Self::Close => 3,
            Self::Redirect { .. } => 2,
            Self::Status(_) => 1,
        }
    }

    /// Short log label naming action and phase-visible parameters.
    pub fn label(&self) -> String {
        match self {
            Self::Redirect { status, location } => format!("redirect {status} location={location}"),
            Self::Status(status) => format!("status {status}"),
            Self::Close => "close 444".to_string(),
        }
    }
}

/// A single rule hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafViolation {
    pub rule_id: WafRuleId,
    pub phase: WafPhase,
    pub message: String,
    pub evidence: WafEvidence,
    /// Present only for native rules with a terminal response override.
    pub response_override: Option<WafResponseOverride>,
}

/// Engine output for one inspection call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafDecision {
    pub action: WafAction,
    pub violations: Vec<WafViolation>,
    /// True when the body (or other stream) was not fully inspected.
    pub inspection_truncated: bool,
    /// Optional `Retry-After` seconds (abuse rate-limit).
    pub retry_after_secs: Option<u32>,
}

impl WafDecision {
    pub fn allow() -> Self {
        Self {
            action: WafAction::Allow,
            violations: Vec::new(),
            inspection_truncated: false,
            retry_after_secs: None,
        }
    }

    pub fn is_blocking(&self) -> bool {
        matches!(
            self.action,
            WafAction::Block | WafAction::Challenge | WafAction::RateLimit
        )
    }

    /// Host abuse seam: over-quota (stable rule id for tests / metrics).
    pub fn abuse_rate_limit(phase: WafPhase) -> Self {
        Self::abuse_rate_limit_with_retry(phase, 1)
    }

    /// Host abuse seam with explicit `Retry-After` seconds.
    pub fn abuse_rate_limit_with_retry(phase: WafPhase, retry_after_secs: u32) -> Self {
        Self {
            action: WafAction::RateLimit,
            violations: vec![WafViolation {
                response_override: None,
                rule_id: WafRuleId::new("EXY-ABUSE-RL-1001"),
                phase,
                message: "abuse rate limit".into(),
                evidence: WafEvidence {
                    field: Some("client_ip".into()),
                    matched: None,
                    transforms: Vec::new(),
                    ip_entry: None,
                },
            }],
            inspection_truncated: false,
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    /// EXQ-032: temporary ban after repeated enforced WAF violations.
    pub fn abuse_ban(phase: WafPhase, retry_after_secs: u32) -> Self {
        Self {
            action: WafAction::RateLimit,
            violations: vec![WafViolation {
                response_override: None,
                rule_id: WafRuleId::new(RULE_ID_ABUSE_BAN),
                phase,
                message: "abuse ban".into(),
                evidence: WafEvidence {
                    field: Some("client_ip".into()),
                    matched: None,
                    transforms: Vec::new(),
                    ip_entry: None,
                },
            }],
            inspection_truncated: false,
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    /// Host abuse seam: challenge required (host issues real PoW HTML).
    pub fn abuse_challenge(phase: WafPhase) -> Self {
        Self {
            action: WafAction::Challenge,
            violations: vec![WafViolation {
                response_override: None,
                rule_id: WafRuleId::new("EXY-ABUSE-CH-1001"),
                phase,
                message: "abuse challenge required".into(),
                evidence: WafEvidence {
                    field: Some("client_ip".into()),
                    matched: None,
                    transforms: Vec::new(),
                    ip_entry: None,
                },
            }],
            inspection_truncated: false,
            retry_after_secs: None,
        }
    }
}

/// Optional host-side abuse gate (quota / challenge), installed by composition root.
///
/// Runs after signature inspect on request headers only. Must return only
/// [`WafAction::Challenge`] or [`WafAction::RateLimit`] (or `None` to pass).
pub trait WafAbuseGate: Send + Sync {
    fn check(&self, client_ip: IpAddr, route_id: Option<&str>) -> Option<WafDecision>;

    /// EXQ-032: hard ban evaluated **before** signature inspection.
    ///
    /// A temporary ban from the violation counter must preempt the signature
    /// engine, otherwise a client that keeps sending violating requests would
    /// only ever see 403 and never observe the ban. Rate-limit and challenge
    /// keep their documented post-signature precedence.
    ///
    /// Default `None` keeps existing gates source-compatible. Implementations
    /// must return only [`WafAction::RateLimit`] decisions here.
    fn check_ban(&self, _client_ip: IpAddr) -> Option<WafDecision> {
        None
    }

    /// EXQ-032: record one enforced blocking WAF decision for this client.
    ///
    /// Called only when the host rejects with [`WafAction::Block`]; monitor
    /// mode, allow/log decisions and abuse decisions are not violations.
    /// Default no-op for gates without a violation counter.
    fn record_violation(&self, _client_ip: IpAddr) {}
}

/// Issued challenge page (host maps to HTTP response).
#[derive(Debug, Clone)]
pub struct ChallengeIssue {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// Result of verifying a PoW challenge POST.
#[derive(Debug, Clone)]
pub enum ChallengeVerifyResult {
    /// Proof accepted — set grant cookie and respond.
    Ok {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
        set_cookie: String,
        location: Option<String>,
    },
    /// Verification failed — host returns 403.
    Fail {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    },
}

/// Host-installed challenge issuer/verifier (composition root; concrete in `exyonq-waf`).
pub trait WafChallengeHandler: Send + Sync {
    fn issue(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        path: &str,
        generation: u64,
    ) -> ChallengeIssue;

    fn verify_post(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        body: &[u8],
        generation: u64,
    ) -> ChallengeVerifyResult;

    fn grant_allows(
        &self,
        client_ip: IpAddr,
        host: Option<&str>,
        cookie_header: Option<&[u8]>,
        generation: u64,
    ) -> bool;
}

/// FIX-10: borrowed view of the verified mTLS client identity of the
/// connection that carried the request.
///
/// It is exposed by the host through [`HeaderView::peer_identity`] because that
/// trait is the request's borrowed view at the WAF boundary. It is **not** an
/// HTTP header: no client-supplied header can populate it, override it or clear
/// it. `None` means "no verified client certificate" (client auth disabled, no
/// certificate presented, or untrusted certificate — the latter aborts the
/// handshake before dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafClientIdentity<'a> {
    pub subject: &'a str,
    pub common_name: Option<&'a str>,
    pub san_dns: &'a [String],
    pub san_ip: &'a [std::net::IpAddr],
    pub san_email: &'a [String],
    pub san_uri: &'a [String],
    pub fingerprint_sha256: &'a str,
}

/// Borrowed header map view — implement for Hyper/`http` maps in the host.
pub trait HeaderView: Send + Sync {
    /// Case-insensitive name lookup; value as raw bytes.
    fn get(&self, name: &str) -> Option<&[u8]>;

    /// Visit each header once as `(name_bytes, value_bytes)`.
    fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8]));

    /// FIX-10: verified client certificate identity for the connection that
    /// carried this request. Defaults to `None` for header-only views and test
    /// doubles; the real request path implements it from handshake state.
    fn peer_identity(&self) -> Option<WafClientIdentity<'_>> {
        None
    }
}

/// Empty header view for tests and connection-phase calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyHeaders;

impl HeaderView for EmptyHeaders {
    fn get(&self, _name: &str) -> Option<&[u8]> {
        None
    }

    fn for_each(&self, _f: &mut dyn FnMut(&[u8], &[u8])) {}
}

/// GeoIP context resolved once for a request and carried across its phases.
///
/// The host resolves the offline-MMDB record at the request's first inspection
/// point and stores it here. Response-phase country rules read this context
/// instead of re-querying GeoIP, so one request always sees one country and a
/// keepalive connection cannot leak the next request's country into the previous
/// response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WafGeoContext {
    /// True once the host attempted the GeoIP lookup for this request. It is
    /// set even when the address has no record, so "GeoIP is not configured"
    /// and "the database has no entry" stay distinguishable from "the host
    /// never resolved the context".
    pub resolved: bool,
    /// ISO 3166-1 alpha-2 country, when a record exists.
    pub country: Option<String>,
    /// Continent code (e.g. `EU`), when the record carries one.
    pub continent: Option<String>,
}

impl WafGeoContext {
    pub fn resolved(country: Option<&str>, continent: Option<&str>) -> Self {
        Self {
            resolved: true,
            country: country.map(str::to_owned),
            continent: continent.map(str::to_owned),
        }
    }
}

/// Per-request WAF transaction state carried across inspection phases.
///
/// Scope contract:
///
/// - One `WafTransactionState` belongs to exactly one HTTP request. It must be
///   created for that request and dropped with it; it is never stored on the
///   connection, so keepalive requests and multiplexed HTTP/2 streams cannot
///   observe each other's exemptions or GeoIP context.
/// - A matching custom `allow` records its ruleset here. Later request/response
///   phases of that request skip that ruleset's remaining native rules. Other
///   rulesets, ACL/auth, built-in detectors and CRS rules are never exempted.
/// - The GeoIP context resolved at the request's first inspection is reused by
///   response phases; it is never recomputed there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WafTransactionState {
    exempt_rulesets: Vec<String>,
    geo: WafGeoContext,
    geo_unavailable_reported: bool,
    /// Effective route name resolved by the host for this request. Set once at
    /// the first request gate and reused by later phases; never spans requests
    /// or streams. `None` in connection admission (no HTTP route exists).
    route_id: Option<String>,
}

impl WafTransactionState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin the effective route name for this request (idempotent; the first
    /// gate wins so later fallback/rewrites do not retarget earlier phases).
    pub fn set_route_id(&mut self, route_id: Option<&str>) {
        if self.route_id.is_none() {
            self.route_id = route_id.map(str::to_owned);
        }
    }

    /// Effective route name pinned for this request, if any.
    pub fn route_id(&self) -> Option<&str> {
        self.route_id.as_deref()
    }

    /// Record that `ruleset` was exempted by a matching `allow` rule.
    pub fn exempt_ruleset(&mut self, ruleset: &str) {
        if !self.is_ruleset_exempt(ruleset) {
            self.exempt_rulesets.push(ruleset.to_owned());
        }
    }

    /// Whether a previous phase of this request exempted `ruleset`.
    pub fn is_ruleset_exempt(&self, ruleset: &str) -> bool {
        self.exempt_rulesets.iter().any(|exempt| exempt == ruleset)
    }

    /// Rulesets exempted so far, in the order the `allow` rules matched.
    pub fn exempted_rulesets(&self) -> &[String] {
        &self.exempt_rulesets
    }

    /// Store the GeoIP context resolved once for this request.
    pub fn set_geo(&mut self, geo: WafGeoContext) {
        self.geo = geo;
    }

    pub fn geo(&self) -> &WafGeoContext {
        &self.geo
    }

    /// Country carried from the request's GeoIP resolution.
    pub fn country(&self) -> Option<&str> {
        self.geo.country.as_deref()
    }

    /// Continent carried from the request's GeoIP resolution.
    pub fn continent(&self) -> Option<&str> {
        self.geo.continent.as_deref()
    }

    /// True when the host performed the GeoIP lookup, even if it found no record.
    pub fn geo_resolved(&self) -> bool {
        self.geo.resolved
    }

    /// FIX-05: record that a country-target rule could not be evaluated because
    /// this request has no GeoIP country context (GeoIP disabled or no record).
    /// Returns `true` only the first time, so evidence is emitted once per
    /// request instead of once per inspected body chunk.
    pub fn note_geo_unavailable(&mut self) -> bool {
        if self.geo_unavailable_reported {
            false
        } else {
            self.geo_unavailable_reported = true;
            true
        }
    }

    /// Whether the missing GeoIP context was already reported for this request.
    pub fn geo_unavailable_reported(&self) -> bool {
        self.geo_unavailable_reported
    }
}

/// Borrowed request view for sync inspection.
pub struct WafRequest<'a> {
    pub method: &'a str,
    pub host: Option<&'a str>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a dyn HeaderView,
    /// Already resolved by ExyonQ — do not re-parse untrusted client XFF here.
    pub client_ip: IpAddr,
    pub route_id: Option<&'a str>,
    /// ISO 3166-1 alpha-2 country resolved from the configured offline MMDB.
    /// `None` means GeoIP is disabled or the address has no record.
    pub country: Option<&'a str>,
}

/// Sync WAF engine. Implementations live in `exyonq-waf`; core depends only on this trait.
/// Response data for CRS phases 3–5.
pub struct WafResponse<'a> {
    pub status: u16,
    pub headers: &'a dyn HeaderView,
    pub body: Option<&'a [u8]>,
}

pub trait WafEngine: Send + Sync {
    fn inspect(&self, phase: WafPhase, req: &WafRequest<'_>) -> WafDecision;

    /// Stateful inspection: carries per-request `allow` exemptions and GeoIP
    /// context across phases. Default implementation keeps stateless engines
    /// (tests, `NopWafEngine`, third-party) source-compatible.
    fn inspect_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        _state: &mut WafTransactionState,
    ) -> WafDecision {
        self.inspect(phase, req)
    }

    fn inspect_body_chunk(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
    ) -> WafDecision;

    /// Stateful body inspection: a header-phase `allow` exempts the same
    /// ruleset's body-phase rules for the same request.
    fn inspect_body_chunk_with_state(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
        _transaction: &mut WafTransactionState,
    ) -> WafDecision {
        self.inspect_body_chunk(req, chunk, end_of_stream, state)
    }

    fn inspect_response(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        _resp: &WafResponse<'_>,
    ) -> WafDecision {
        let _ = (phase, req);
        WafDecision::allow()
    }

    /// Stateful response inspection: response phases read the request's carried
    /// GeoIP context and can record `allow` exemptions for later response
    /// phases (headers → body).
    fn inspect_response_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        resp: &WafResponse<'_>,
        _transaction: &mut WafTransactionState,
    ) -> WafDecision {
        self.inspect_response(phase, req, resp)
    }

    /// Whether the engine has CRS rules that inspect the response body.
    fn inspects_response_body(&self) -> bool {
        false
    }

    /// Whether the engine has CRS rules that inspect responses at all
    /// (headers or body). AUDIT-D2: paths that never produce an inspectable
    /// response (byte-level wire relays) must decline ownership when set.
    fn inspects_responses(&self) -> bool {
        false
    }

    /// Whether the engine has native `connection`-phase rules. Hosts use this
    /// to skip connection admission work (state read + engine call) when no
    /// connection rule is configured.
    fn inspects_connection(&self) -> bool {
        false
    }

    /// Whether the engine has native `response_headers` rules. The buffered
    /// response-body path must still evaluate that phase before the body.
    fn has_native_response_header_rules(&self) -> bool {
        false
    }
}

/// No-op engine: always [`WafAction::Allow`]. Useful before a concrete engine is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct NopWafEngine;

impl WafEngine for NopWafEngine {
    fn inspect(&self, _phase: WafPhase, _req: &WafRequest<'_>) -> WafDecision {
        WafDecision::allow()
    }

    fn inspect_body_chunk(
        &self,
        _req: &WafRequest<'_>,
        _chunk: &[u8],
        _end_of_stream: bool,
        _state: &mut BodyInspectionState,
    ) -> WafDecision {
        WafDecision::allow()
    }
}

/// Apply [`WafMode`] to a raw engine decision (host-side policy).
///
/// - [`WafMode::Disabled`] → allow, drop violations
/// - [`WafMode::Monitor`] → never block/challenge/rate-limit; force [`WafAction::Log`] if any hit
/// - [`WafMode::Block`] → pass through
pub fn apply_waf_mode(mode: WafMode, mut decision: WafDecision) -> WafDecision {
    match mode {
        WafMode::Disabled => WafDecision::allow(),
        WafMode::Monitor => {
            if decision.action != WafAction::Allow || !decision.violations.is_empty() {
                decision.action = WafAction::Log;
            }
            decision
        }
        WafMode::Block => decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_req<'a>(headers: &'a dyn HeaderView) -> WafRequest<'a> {
        WafRequest {
            country: None,
            method: "GET",
            host: Some("example.com"),
            path: "/",
            query: None,
            headers,
            client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            route_id: None,
        }
    }

    #[test]
    fn nop_engine_allows() {
        let engine = NopWafEngine;
        let headers = EmptyHeaders;
        let req = sample_req(&headers);
        let d = engine.inspect(WafPhase::RequestHeaders, &req);
        assert_eq!(d.action, WafAction::Allow);
        assert!(d.violations.is_empty());
    }

    #[test]
    fn monitor_mode_downgrades_block_to_log() {
        let decision = WafDecision {
            action: WafAction::Block,
            violations: vec![WafViolation {
                response_override: None,
                rule_id: WafRuleId::new("EXY-TEST-1"),
                phase: WafPhase::RequestHeaders,
                message: "test".into(),
                evidence: WafEvidence::default(),
            }],
            inspection_truncated: false,
            retry_after_secs: None,
        };
        let out = apply_waf_mode(WafMode::Monitor, decision);
        assert_eq!(out.action, WafAction::Log);
        assert_eq!(out.violations.len(), 1);
    }

    #[test]
    fn abuse_ban_has_stable_rule_id_and_retry_after() {
        let decision = WafDecision::abuse_ban(WafPhase::RequestHeaders, 120);
        assert_eq!(decision.action, WafAction::RateLimit);
        assert!(decision.is_blocking());
        assert_eq!(decision.violations[0].rule_id.as_str(), RULE_ID_ABUSE_BAN);
        assert_eq!(decision.retry_after_secs, Some(120));
        assert_eq!(
            WafDecision::abuse_ban(WafPhase::RequestHeaders, 0).retry_after_secs,
            Some(1)
        );
    }

    #[test]
    fn disabled_mode_clears_decision() {
        let decision = WafDecision {
            action: WafAction::Block,
            violations: vec![WafViolation {
                response_override: None,
                rule_id: WafRuleId::new("EXY-TEST-1"),
                phase: WafPhase::RequestHeaders,
                message: "test".into(),
                evidence: WafEvidence::default(),
            }],
            inspection_truncated: false,
            retry_after_secs: None,
        };
        let out = apply_waf_mode(WafMode::Disabled, decision);
        assert_eq!(out.action, WafAction::Allow);
        assert!(out.violations.is_empty());
    }
}
