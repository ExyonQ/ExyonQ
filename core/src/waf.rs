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
//! WAF host adapter: core depends only on `exyonq-waf-api`.
//!
//! Composition root installs generation-frozen [`WafRuntimeBinding`] values (engine +
//! abuse + enforce). Cap013 prepare stages a candidate binding; `ServerState` captures
//! it; commit promotes it to current. In-flight generations keep their frozen engines
//! (WAF-LOGIC-P3-A).

#![allow(clippy::too_many_arguments)]
#![allow(clippy::type_complexity)]

use crate::config::AppConfig;
use arc_swap::ArcSwap;
use exyonq_waf_api::{
    BodyInspectionState, ChallengeVerifyResult, EmptyHeaders, HeaderView, NopWafEngine,
    WafAbuseGate, WafAction, WafChallengeHandler, WafDecision, WafEngine, WafGeoContext, WafPhase,
    WafRequest, WafResponse, WafResponseOverride, WafTransactionState, WafViolation,
    RULE_ID_REQUEST_BODY_INVALID,
};
use http::HeaderMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{debug, info, warn};

/// Generation-coherent WAF runtime (engine snapshot + abuse + enforce).
#[derive(Clone)]
pub struct WafRuntimeBinding {
    pub engine: Arc<dyn WafEngine>,
    pub abuse: Option<Arc<dyn WafAbuseGate>>,
    pub enforce: bool,
    /// ARCH-002: generation-frozen — wire must materialize headers / run inspect when true.
    ///
    /// Matches composition compile predicate (`enabled && resolved_mode != Disabled`)
    /// plus any configured abuse gate. Abuse is independent of signature enforce.
    /// Never derive solely from IR `mode=Disabled` (EXYONQ_WAF_MODE may activate).
    pub wire_inspection_active: bool,
}

/// ARCH-002: compute generation-frozen wire inspection flag.
///
/// `signature_active` must already include env-resolved mode (`enabled && mode != Disabled`).
#[inline]
pub fn compute_wire_inspection_active(
    signature_active: bool,
    abuse_present: bool,
    _enforce: bool,
) -> bool {
    // Abuse (Challenge/429) is independent of signature enforce/monitor mode.
    signature_active || abuse_present
}

impl Default for WafRuntimeBinding {
    fn default() -> Self {
        Self {
            engine: Arc::new(NopWafEngine),
            abuse: None,
            enforce: false,
            wire_inspection_active: false,
        }
    }
}

static INSTALLED_WAF: OnceLock<Arc<dyn WafEngine>> = OnceLock::new();
/// Legacy global abuse slot (kept in sync on commit for non-state callers/tests).
static INSTALLED_ABUSE: OnceLock<ArcSwap<Option<Arc<dyn WafAbuseGate>>>> = OnceLock::new();
static INSTALLED_CHALLENGE: OnceLock<Arc<dyn WafChallengeHandler>> = OnceLock::new();
static WAF_PREPARE_HOOK: OnceLock<Arc<dyn Fn(&AppConfig) -> Result<(), String> + Send + Sync>> =
    OnceLock::new();
static WAF_COMMIT_HOOK: OnceLock<Arc<dyn Fn(u64) + Send + Sync>> = OnceLock::new();
static WAF_DISCARD_HOOK: OnceLock<Arc<dyn Fn() + Send + Sync>> = OnceLock::new();
static WAF_ENFORCE: AtomicBool = AtomicBool::new(false);
static CURRENT_BINDING: OnceLock<ArcSwap<WafRuntimeBinding>> = OnceLock::new();
static PENDING_BINDING: OnceLock<Mutex<Option<WafRuntimeBinding>>> = OnceLock::new();

fn abuse_slot() -> &'static ArcSwap<Option<Arc<dyn WafAbuseGate>>> {
    INSTALLED_ABUSE.get_or_init(|| ArcSwap::from_pointee(None))
}

fn current_binding_slot() -> &'static ArcSwap<WafRuntimeBinding> {
    CURRENT_BINDING.get_or_init(|| ArcSwap::from_pointee(WafRuntimeBinding::default()))
}

fn pending_binding_slot() -> &'static Mutex<Option<WafRuntimeBinding>> {
    PENDING_BINDING.get_or_init(|| Mutex::new(None))
}

/// Install the active binding (startup / tests). Also seeds `ServerState` construction.
pub fn install_waf_runtime_binding(binding: WafRuntimeBinding) {
    let _ = INSTALLED_WAF.set(Arc::clone(&binding.engine));
    match &binding.abuse {
        Some(g) => abuse_slot().store(Arc::new(Some(Arc::clone(g)))),
        None => abuse_slot().store(Arc::new(None)),
    }
    WAF_ENFORCE.store(binding.enforce, Ordering::SeqCst);
    current_binding_slot().store(Arc::new(binding));
    *pending_binding_slot().lock().expect("waf pending binding") = None;
}

/// Stage a candidate binding during Cap013 prepare (does not affect live generations).
pub fn stage_waf_runtime_binding(binding: WafRuntimeBinding) {
    *pending_binding_slot().lock().expect("waf pending binding") = Some(binding);
}

/// Binding captured into a newly built `ServerState` (pending if staged, else current).
pub fn waf_binding_for_new_state() -> WafRuntimeBinding {
    if let Some(pending) = pending_binding_slot()
        .lock()
        .expect("waf pending binding")
        .clone()
    {
        return pending;
    }
    (**current_binding_slot().load()).clone()
}

/// Promote staged binding to current after SharedServerState publish.
pub fn commit_staged_waf_binding(generation: u64) {
    let staged = pending_binding_slot()
        .lock()
        .expect("waf pending binding")
        .take();
    if let Some(binding) = staged {
        match &binding.abuse {
            Some(g) => abuse_slot().store(Arc::new(Some(Arc::clone(g)))),
            None => abuse_slot().store(Arc::new(None)),
        }
        WAF_ENFORCE.store(binding.enforce, Ordering::SeqCst);
        current_binding_slot().store(Arc::new(binding));
        info!(
            target: "exyonq_waf",
            generation,
            "waf runtime binding committed (generation-frozen)"
        );
    }
}

/// Drop staged binding when reload prepare fails.
pub fn discard_staged_waf_binding() {
    *pending_binding_slot().lock().expect("waf pending binding") = None;
}

/// Exact path for PoW verification (host early-dispatch).
pub const WAF_CHALLENGE_VERIFY_PATH: &str = "/.exyonq/waf-challenge";

/// Install the process WAF engine (composition root). Idempotent first-wins.
pub fn install_waf_engine(engine: Arc<dyn WafEngine>) {
    let _ = INSTALLED_WAF.set(engine);
}

/// Install or replace host abuse gate (quota/challenge). Reload-safe via ArcSwap.
pub fn install_waf_abuse_gate(gate: Arc<dyn WafAbuseGate>) {
    abuse_slot().store(Arc::new(Some(gate)));
    info!(target: "exyonq_waf", "waf abuse gate installed");
}

/// Clear abuse gate (abuse mode off after reload commit).
pub fn clear_waf_abuse_gate() {
    abuse_slot().store(Arc::new(None));
    info!(target: "exyonq_waf", "waf abuse gate cleared");
}

/// Install challenge issuer/verifier. Composition root only; first-wins.
pub fn install_waf_challenge_handler(handler: Arc<dyn WafChallengeHandler>) {
    let _ = INSTALLED_CHALLENGE.set(handler);
    info!(target: "exyonq_waf", "waf challenge handler installed");
}

/// Cap013: prepare WAF compile before publish. Failure must not swap live WAF.
pub fn install_waf_prepare_hook(hook: Arc<dyn Fn(&AppConfig) -> Result<(), String> + Send + Sync>) {
    let _ = WAF_PREPARE_HOOK.set(hook);
}

/// Cap013: commit prepared WAF after runtime generation publish.
pub fn install_waf_commit_hook(hook: Arc<dyn Fn(u64) + Send + Sync>) {
    let _ = WAF_COMMIT_HOOK.set(hook);
}

/// Cap013: discard prepared WAF when reload aborts after prepare.
pub fn install_waf_discard_hook(hook: Arc<dyn Fn() + Send + Sync>) {
    let _ = WAF_DISCARD_HOOK.set(hook);
}

/// Prepare WAF for a candidate config (Cap013). Active snapshot unchanged on Err.
pub fn prepare_waf_reload(config: &AppConfig) -> Result<(), String> {
    if let Some(hook) = WAF_PREPARE_HOOK.get() {
        hook(config)?;
    }
    Ok(())
}

/// Commit prepared WAF after successful publish.
pub fn commit_waf_reload(generation: u64) {
    if let Some(hook) = WAF_COMMIT_HOOK.get() {
        hook(generation);
    }
}

/// Discard prepared WAF (reload failed between prepare and commit).
pub fn discard_waf_reload() {
    if let Some(hook) = WAF_DISCARD_HOOK.get() {
        hook();
    }
}

/// Enable/disable host-side blocking (403/429). Independent of engine monitor/block mode.
pub fn set_waf_enforce(enabled: bool) {
    WAF_ENFORCE.store(enabled, Ordering::SeqCst);
    info!(target: "exyonq_waf", enforce = enabled, "waf host enforce updated");
}

/// Whether the host will reject on blocking WAF decisions.
pub fn waf_enforce_enabled() -> bool {
    WAF_ENFORCE.load(Ordering::SeqCst)
}

/// Engine used by new [`crate::server::state::ServerState`] instances.
pub fn current_waf_engine() -> Arc<dyn WafEngine> {
    INSTALLED_WAF
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(NopWafEngine))
}

#[allow(dead_code)] // available for Hyper HeaderMap paths
pub(crate) struct HeaderMapView<'a>(pub(crate) &'a HeaderMap);

impl HeaderView for HeaderMapView<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(|v| v.as_bytes())
    }

    fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) {
        for (name, value) in self.0.iter() {
            f(name.as_str().as_bytes(), value.as_bytes());
        }
    }
}

pub(crate) struct PairsHeaderView<'a>(pub(crate) &'a [(String, String)]);

impl HeaderView for PairsHeaderView<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        let want = name.to_ascii_lowercase();
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(&want))
            .map(|(_, v)| v.as_bytes())
    }

    fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) {
        for (n, v) in self.0 {
            f(n.as_bytes(), v.as_bytes());
        }
    }
}

/// FIX-10: request view that adds the connection's verified mTLS identity to
/// the borrowed header view handed to the WAF engine.
///
/// The identity comes from [`crate::tls_identity_context`] (connection-scoped,
/// server-derived). It is exposed through the WAF request view, never through a
/// header: `get("tls.cn")` cannot see it and a client header named like an
/// identity field is an ordinary header.
pub(crate) struct IdentityHeaderView<'a> {
    pub(crate) headers: &'a dyn HeaderView,
    pub(crate) identity: Option<Arc<exyonq_module_api::tls_identity::TlsPeerIdentity>>,
}

impl HeaderView for IdentityHeaderView<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.headers.get(name)
    }

    fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) {
        self.headers.for_each(f);
    }

    fn peer_identity(&self) -> Option<exyonq_waf_api::WafClientIdentity<'_>> {
        self.identity
            .as_deref()
            .map(|identity| exyonq_waf_api::WafClientIdentity {
                subject: &identity.subject,
                common_name: identity.common_name.as_deref(),
                san_dns: &identity.san_dns,
                san_ip: &identity.san_ip,
                san_email: &identity.san_email,
                san_uri: &identity.san_uri,
                fingerprint_sha256: &identity.fingerprint_sha256,
            })
    }
}

/// FIX-10: build the identity-aware view for the current connection. Returns
/// the plain view semantics when the connection has no verified client cert
/// (all identity lookups answer "absent").
pub(crate) fn identity_view<'a>(headers: &'a dyn HeaderView) -> IdentityHeaderView<'a> {
    IdentityHeaderView {
        headers,
        identity: crate::tls_identity_context::current(),
    }
}

/// Parse a trusted peer IP string (already host-resolved; may be `ip:port` for IPv4).
pub fn parse_client_ip(raw: Option<&str>) -> IpAddr {
    raw.and_then(|s| {
        let first = s.split(',').next().unwrap_or(s).trim();
        IpAddr::from_str(first).ok().or_else(|| {
            let (h, p) = first.rsplit_once(':')?;
            if p.chars().all(|c| c.is_ascii_digit()) {
                IpAddr::from_str(h).ok()
            } else {
                None
            }
        })
    })
    .unwrap_or_else(|| IpAddr::from_str("127.0.0.1").expect("localhost"))
}

/// EXQ-031: request context shared by every WAF log event so a violation can
/// be correlated with the access event without parsing prose.
#[derive(Clone)]
struct WafLogContext<'a> {
    client_ip: IpAddr,
    host: Option<&'a str>,
    method: &'a str,
    path: &'a str,
    user_agent: Option<&'a [u8]>,
    // Owned: the id is resolved from the request-scoped task local when the
    // caller did not pass one, so it cannot borrow from the request stack.
    request_id: Option<String>,
}

fn log_context<'a>(
    client_ip: IpAddr,
    host: Option<&'a str>,
    method: &'a str,
    path: &'a str,
    headers: &'a dyn HeaderView,
) -> WafLogContext<'a> {
    // EXQ-07: the access log's internal id is scoped on the request task; use
    // it so header- and body-phase violations correlate with the access line.
    let mut ctx = log_context_with_id(client_ip, host, method, path, headers, None);
    ctx.request_id = crate::observability::current_request_id();
    ctx
}

fn log_context_with_id<'a>(
    client_ip: IpAddr,
    host: Option<&'a str>,
    method: &'a str,
    path: &'a str,
    headers: &'a dyn HeaderView,
    request_id: Option<&'a str>,
) -> WafLogContext<'a> {
    WafLogContext {
        client_ip,
        host,
        method,
        path,
        user_agent: headers.get("user-agent"),
        // EXQ-07: an explicit id wins; otherwise use the request-scoped one so
        // header- and body-phase lines correlate with the access event.
        request_id: request_id
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .or_else(crate::observability::current_request_id),
    }
}

fn emit_decision(phase: WafPhase, decision: &WafDecision, ctx: WafLogContext<'_>) {
    crate::waf_metrics::note_decision(decision);
    if decision.violations.is_empty() && decision.action == WafAction::Allow {
        return;
    }
    let user_agent = ctx
        .user_agent
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .unwrap_or_else(|| "-".to_string());
    // EXQ-07: one request can match the same rule through several request
    // surfaces (raw body and its parsed form); emitting the identical line per
    // match doubled the log volume for one decision. Keep the first.
    let mut emitted: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    for v in &decision.violations {
        let key = (
            v.rule_id.to_string(),
            format!("{:?}", v.evidence.field),
            v.message.clone(),
        );
        if !emitted.insert(key) {
            continue;
        }
        warn!(
            target: "exyonq_waf",
            phase = ?phase,
            client_ip = %ctx.client_ip,
            host = ctx.host.unwrap_or("-"),
            method = %ctx.method,
            path = %ctx.path,
            user_agent = %user_agent,
            request_id = ctx.request_id.as_deref().unwrap_or("-"),
            rule_id = %v.rule_id,
            action = ?decision.action,
            truncated = decision.inspection_truncated,
            field = ?v.evidence.field,
            ip_entry = ?v.evidence.ip_entry,
            enforce = waf_enforce_enabled(),
            message = %v.message,
            "waf violation"
        );
    }
    if decision.violations.is_empty() && decision.inspection_truncated {
        debug!(
            target: "exyonq_waf",
            phase = ?phase,
            client_ip = %ctx.client_ip,
            host = ctx.host.unwrap_or("-"),
            method = %ctx.method,
            path = %ctx.path,
            user_agent = %user_agent,
            action = ?decision.action,
            "waf inspection truncated"
        );
    }
}

/// Wire body for a host-side WAF reject.
#[derive(Debug, Clone)]
pub enum WafRejectBody {
    Static(&'static [u8]),
    Owned(Vec<u8>),
}

impl WafRejectBody {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(b) => b,
            Self::Owned(b) => b.as_slice(),
        }
    }
}

/// Wire body for a host-side WAF reject (Challenge/RateLimit ≠ signature Block).
pub struct WafReject {
    pub status: http::StatusCode,
    pub body: WafRejectBody,
    pub content_type: &'static str,
    /// EXY-16: matched signature rule, emitted as `x-waf-rule`.
    pub rule_id: Option<String>,
    /// If set, add `Retry-After` header (seconds as decimal string).
    pub retry_after_secs: Option<u32>,
    pub set_cookie: Option<String>,
    pub location: Option<String>,
    /// `action = "444"`: close the connection/stream without writing any HTTP
    /// response. The host must never send a literal `HTTP 444` status.
    pub close_without_response: bool,
}

/// Extension marking a WAF `444` decision: the HTTP layer must close the
/// connection/stream without writing any response bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WafCloseConnection;

/// Result of a host-side WAF check.
pub enum WafHookResult {
    /// Continue the request path.
    Continue,
    /// Enforce: return this response.
    Reject(WafReject),
}

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const BLOCK_BODY: &[u8] = b"blocked by waf\n";
const RATE_LIMIT_BODY: &[u8] = b"rate limited\n";

fn finish(
    phase: WafPhase,
    decision: WafDecision,
    ctx: WafLogContext<'_>,
    generation: u64,
    enforce: bool,
) -> WafHookResult {
    emit_decision(phase, &decision, ctx.clone());
    if enforce && decision.is_blocking() {
        // Terminal response overrides (`redirect`/`status`/`444`) are carried by
        // the native rule hit. Choose the highest-priority override among the
        // hits whose strongest action won; ties keep the first hit in evaluation
        // order. In monitor/log mode the block branch is not entered, so no
        // override is ever emitted.
        let override_hit: Option<(&WafResponseOverride, &WafViolation)> = decision
            .violations
            .iter()
            .filter_map(|violation| {
                violation
                    .response_override
                    .as_ref()
                    .map(|action| (action, violation))
            })
            .fold(None, |best, current| match best {
                Some((best_action, _)) if best_action.priority() >= current.0.priority() => best,
                _ => Some(current),
            });
        let rule_id = override_hit
            .map(|(_, violation)| violation.rule_id.as_str().to_string())
            .or_else(|| {
                decision
                    .violations
                    .first()
                    .map(|violation| violation.rule_id.as_str().to_string())
            });
        let reject = match decision.action {
            WafAction::RateLimit => WafReject {
                close_without_response: false,
                status: http::StatusCode::TOO_MANY_REQUESTS,
                body: WafRejectBody::Static(RATE_LIMIT_BODY),
                content_type: TEXT_PLAIN,
                rule_id: None,
                retry_after_secs: decision.retry_after_secs.or(Some(1)),
                set_cookie: None,
                location: None,
            },
            WafAction::Challenge => {
                if let Some(handler) = INSTALLED_CHALLENGE.get() {
                    let issue = handler.issue(ctx.client_ip, ctx.host, ctx.path, generation);
                    WafReject {
                        close_without_response: false,
                        status: http::StatusCode::from_u16(issue.status)
                            .unwrap_or(http::StatusCode::FORBIDDEN),
                        body: WafRejectBody::Owned(issue.body),
                        content_type: issue.content_type,
                        rule_id: None,
                        retry_after_secs: None,
                        set_cookie: None,
                        location: None,
                    }
                } else {
                    WafReject {
                        close_without_response: false,
                        status: http::StatusCode::FORBIDDEN,
                        body: WafRejectBody::Static(b"challenge required\n"),
                        content_type: TEXT_PLAIN,
                        rule_id: None,
                        retry_after_secs: None,
                        set_cookie: None,
                        location: None,
                    }
                }
            }
            _ => {
                if let Some((action, _)) = override_hit {
                    match action {
                        WafResponseOverride::Close => WafReject {
                            close_without_response: true,
                            status: http::StatusCode::FORBIDDEN,
                            body: WafRejectBody::Static(b""),
                            content_type: TEXT_PLAIN,
                            rule_id,
                            retry_after_secs: None,
                            set_cookie: None,
                            location: None,
                        },
                        WafResponseOverride::Redirect { status, location } => WafReject {
                            close_without_response: false,
                            status: http::StatusCode::from_u16(*status)
                                .unwrap_or(http::StatusCode::FORBIDDEN),
                            body: WafRejectBody::Static(b""),
                            content_type: TEXT_PLAIN,
                            rule_id,
                            retry_after_secs: None,
                            set_cookie: None,
                            location: Some(location.clone()),
                        },
                        WafResponseOverride::Status(code) => WafReject {
                            close_without_response: false,
                            status: http::StatusCode::from_u16(*code)
                                .unwrap_or(http::StatusCode::FORBIDDEN),
                            body: WafRejectBody::Static(b""),
                            content_type: TEXT_PLAIN,
                            rule_id,
                            retry_after_secs: None,
                            set_cookie: None,
                            location: None,
                        },
                    }
                } else {
                    let invalid_body = decision.violations.iter().any(|violation| {
                        violation.rule_id.as_str() == RULE_ID_REQUEST_BODY_INVALID
                    });
                    WafReject {
                        close_without_response: false,
                        // ModSecurity rejects unparsable bodies with 400; a
                        // signature/anomaly block stays 403.
                        status: if invalid_body {
                            http::StatusCode::BAD_REQUEST
                        } else {
                            http::StatusCode::FORBIDDEN
                        },
                        body: WafRejectBody::Static(BLOCK_BODY),
                        content_type: TEXT_PLAIN,
                        rule_id,
                        retry_after_secs: None,
                        set_cookie: None,
                        location: None,
                    }
                }
            }
        };
        return WafHookResult::Reject(reject);
    }
    WafHookResult::Continue
}

/// Abuse-gate tracing, off unless `EXYONQ_WAF_ABUSE_TRACE` is set at startup.
///
/// The OL-04 differential needs to know *who* consults the gate for one client
/// request and in which phase; the token bucket itself cannot say that. This is
/// diagnostic only: it never changes a decision and costs one relaxed atomic
/// load when the variable is absent.
pub fn abuse_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("EXYONQ_WAF_ABUSE_TRACE").is_some())
}

fn finish_abuse(
    phase: WafPhase,
    ctx: WafLogContext<'_>,
    route_id: Option<&str>,
    cookie_header: Option<&[u8]>,
    generation: u64,
    skip_abuse: bool,
    abuse: Option<&dyn WafAbuseGate>,
) -> WafHookResult {
    let trace = abuse_trace_enabled();
    if trace {
        tracing::warn!(
            target: "exyonq::waf_abuse_trace",
            ?phase,
            skip_abuse,
            client_ip = %ctx.client_ip,
            host = ctx.host.unwrap_or("-"),
            method = %ctx.method,
            path = %ctx.path,
            route_id = route_id.unwrap_or("-"),
            has_cookie = cookie_header.is_some(),
            gate_installed = abuse.is_some(),
            "abuse gate consulted"
        );
    }
    if skip_abuse {
        return WafHookResult::Continue;
    }
    if let Some(handler) = INSTALLED_CHALLENGE.get() {
        if handler.grant_allows(ctx.client_ip, ctx.host, cookie_header, generation) {
            return WafHookResult::Continue;
        }
    }
    let Some(gate) = abuse else {
        return WafHookResult::Continue;
    };
    let Some(decision) = gate.check(ctx.client_ip, route_id) else {
        return WafHookResult::Continue;
    };
    debug_assert!(
        matches!(decision.action, WafAction::Challenge | WafAction::RateLimit),
        "abuse gate must return Challenge or RateLimit"
    );
    // Abuse is independent of the signature engine's monitor/block enforce flag.
    finish(phase, decision, ctx, generation, true)
}

/// H1 / H2 / H4 / H5: header-phase inspection.
///
/// Precedence: signature inspect → Block (enforce) → else abuse (grant may skip) → Challenge/RateLimit.
#[cfg(test)]
pub(crate) fn inspect_request_headers(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    route_id: Option<&str>,
    generation: u64,
    skip_abuse: bool,
    enforce: bool,
    abuse: Option<&dyn WafAbuseGate>,
) -> WafHookResult {
    let mut transaction = WafTransactionState::default();
    inspect_request_headers_with_id(
        waf,
        method,
        host,
        path,
        query,
        headers,
        client_ip,
        route_id,
        generation,
        skip_abuse,
        enforce,
        abuse,
        None,
        None,
        &mut transaction,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_request_headers_with_id(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    route_id: Option<&str>,
    generation: u64,
    skip_abuse: bool,
    enforce: bool,
    abuse: Option<&dyn WafAbuseGate>,
    request_id: Option<&str>,
    country: Option<&str>,
    transaction: &mut WafTransactionState,
) -> WafHookResult {
    let req = WafRequest {
        country,
        method,
        host,
        path,
        query,
        headers,
        client_ip,
        route_id,
    };
    let ctx = log_context_with_id(client_ip, host, method, path, headers, request_id);
    // EXQ-032: a temporary ban from the per-IP violation counter is a hard gate
    // evaluated before the signature engine, so a violating client observes the
    // ban (429) instead of an endless stream of 403s. Rate-limit/challenge keep
    // their documented post-signature precedence.
    //
    // The ban check also runs on the wire preflight (`skip_abuse = true`): it is
    // read-only and never consumes a token, so it cannot double-count the abuse
    // decision Hyper owns. Skipping it there would let a banned client bypass
    // the ban by sending a request that the preflight blocks on signatures.
    if let Some(gate) = abuse {
        if let Some(decision) = gate.check_ban(client_ip) {
            return finish(WafPhase::RequestHeaders, decision, ctx, generation, true);
        }
    }
    let started = std::time::Instant::now();
    let decision = waf.inspect_with_state(WafPhase::RequestHeaders, &req, transaction);
    crate::waf_metrics::note_inspection(WafPhase::RequestHeaders, started.elapsed());
    if enforce && decision.action == WafAction::Block {
        if let Some(gate) = abuse {
            gate.record_violation(client_ip);
        }
    }
    match finish(
        WafPhase::RequestHeaders,
        decision,
        ctx.clone(),
        generation,
        enforce,
    ) {
        reject @ WafHookResult::Reject(_) => reject,
        WafHookResult::Continue => {
            let cookie = headers.get("cookie");
            finish_abuse(
                WafPhase::RequestHeaders,
                ctx,
                route_id,
                cookie,
                generation,
                skip_abuse,
                abuse,
            )
        }
    }
}

/// CRS phase 3: response header inspection.
pub(crate) fn inspect_response_headers(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    route_id: Option<&str>,
    status: u16,
    response_headers: &dyn HeaderView,
    generation: u64,
    enforce: bool,
    transaction: &mut WafTransactionState,
) -> WafHookResult {
    let req = WafRequest {
        country: None,
        method,
        host,
        path,
        query,
        headers,
        client_ip,
        route_id,
    };
    let resp = WafResponse {
        status,
        headers: response_headers,
        body: None,
    };
    let ctx = log_context(client_ip, host, method, path, headers);
    let started = std::time::Instant::now();
    let decision =
        waf.inspect_response_with_state(WafPhase::ResponseHeaders, &req, &resp, transaction);
    crate::waf_metrics::note_inspection(WafPhase::ResponseHeaders, started.elapsed());
    finish(
        WafPhase::ResponseHeaders,
        decision,
        ctx,
        generation,
        enforce,
    )
}

/// CRS phase 4: response body inspection.
pub(crate) fn inspect_response_body(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    route_id: Option<&str>,
    status: u16,
    response_headers: &dyn HeaderView,
    body: &[u8],
    generation: u64,
    enforce: bool,
    transaction: &mut WafTransactionState,
) -> WafHookResult {
    let req = WafRequest {
        country: None,
        method,
        host,
        path,
        query,
        headers,
        client_ip,
        route_id,
    };
    let resp = WafResponse {
        status,
        headers: response_headers,
        body: Some(body),
    };
    let ctx = log_context(client_ip, host, method, path, headers);
    let started = std::time::Instant::now();
    let decision =
        waf.inspect_response_with_state(WafPhase::ResponseBodyChunk, &req, &resp, transaction);
    crate::waf_metrics::note_inspection(WafPhase::ResponseBodyChunk, started.elapsed());
    finish(
        WafPhase::ResponseBodyChunk,
        decision,
        ctx,
        generation,
        enforce,
    )
}

/// FIX-04: connection-admission verdict for a raw TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionAdmission {
    /// Continue with the connection (admitted).
    Continue,
    /// Enforce a `connection`-phase block: drop the connection before any
    /// request is parsed or served.
    Drop,
}

/// FIX-04: inspect a connection at admission.
///
/// The connection phase only has connection context: peer address plus its
/// GeoIP record. `country`/`continent` are resolved once by the caller from the
/// same generation snapshot; they are carried in the transaction so a
/// connection-phase `country` rule matches exactly what the request will see.
/// No HTTP request exists yet, so the host never fabricates one.
pub(crate) fn inspect_connection(
    waf: &dyn WafEngine,
    client_ip: IpAddr,
    country: Option<&str>,
    continent: Option<&str>,
    enforce: bool,
) -> ConnectionAdmission {
    let headers = EmptyHeaders;
    let req = WafRequest {
        country,
        method: "",
        host: None,
        path: "/",
        query: None,
        headers: &headers,
        client_ip,
        route_id: None,
    };
    let mut transaction = WafTransactionState::default();
    transaction.set_geo(WafGeoContext::resolved(country, continent));
    let started = std::time::Instant::now();
    let decision = waf.inspect_with_state(WafPhase::Connection, &req, &mut transaction);
    crate::waf_metrics::note_inspection(WafPhase::Connection, started.elapsed());
    let ctx = log_context_with_id(client_ip, None, "-", "/", &headers, None);
    emit_decision(WafPhase::Connection, &decision, ctx);
    if enforce && decision.is_blocking() {
        ConnectionAdmission::Drop
    } else {
        ConnectionAdmission::Continue
    }
}

/// Incremental request-body inspector (F-01).
///
/// Keeps the WAF window in bounded chunks so a spooled body never has to be
/// materialized in memory for inspection. A blocking decision from any chunk is
/// retained; later allow decisions cannot clear it.
pub(crate) struct RequestBodyInspector<'a> {
    waf: &'a dyn WafEngine,
    req: WafRequest<'a>,
    ctx: WafLogContext<'a>,
    state: BodyInspectionState,
    transaction: &'a mut WafTransactionState,
    decision: WafDecision,
    generation: u64,
    enforce: bool,
    abuse: Option<&'a dyn WafAbuseGate>,
}

impl<'a> RequestBodyInspector<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        waf: &'a dyn WafEngine,
        method: &'a str,
        host: Option<&'a str>,
        path: &'a str,
        query: Option<&'a str>,
        headers: &'a dyn HeaderView,
        client_ip: IpAddr,
        route_id: Option<&'a str>,
        generation: u64,
        enforce: bool,
        abuse: Option<&'a dyn WafAbuseGate>,
        transaction: &'a mut WafTransactionState,
    ) -> Self {
        Self {
            waf,
            req: WafRequest {
                country: None,
                method,
                host,
                path,
                query,
                headers,
                client_ip,
                route_id,
            },
            ctx: log_context(client_ip, host, method, path, headers),
            state: BodyInspectionState::default(),
            transaction,
            decision: WafDecision::allow(),
            generation,
            enforce,
            abuse,
        }
    }

    /// Feed one body chunk. Only the chunk is live in memory.
    pub(crate) fn push(&mut self, chunk: &[u8], end_of_stream: bool) {
        let started = std::time::Instant::now();
        let decision = self.waf.inspect_body_chunk_with_state(
            &self.req,
            chunk,
            end_of_stream,
            &mut self.state,
            self.transaction,
        );
        crate::waf_metrics::note_inspection(WafPhase::RequestBodyComplete, started.elapsed());
        if decision.is_blocking() || !self.decision.is_blocking() {
            self.decision = decision;
        }
    }

    pub(crate) fn finish(self) -> (WafHookResult, bool) {
        let inspection_limited = self.decision.inspection_truncated;
        if self.enforce && self.decision.action == WafAction::Block {
            if let Some(gate) = self.abuse {
                gate.record_violation(self.ctx.client_ip);
            }
        }
        (
            finish(
                WafPhase::RequestBodyComplete,
                self.decision,
                self.ctx,
                self.generation,
                self.enforce,
            ),
            inspection_limited,
        )
    }
}

/// H3: body chunk / complete — does **not** run abuse gate.
pub(crate) fn inspect_request_body(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    route_id: Option<&str>,
    body: &[u8],
    generation: u64,
    enforce: bool,
    abuse: Option<&dyn WafAbuseGate>,
    transaction: &mut WafTransactionState,
) -> (WafHookResult, bool) {
    let mut inspector = RequestBodyInspector::new(
        waf,
        method,
        host,
        path,
        query,
        headers,
        client_ip,
        route_id,
        generation,
        enforce,
        abuse,
        transaction,
    );
    inspector.push(body, true);
    inspector.finish()
}

/// Verify POST `/.exyonq/waf-challenge` — signature WAF still applies; abuse skipped.
pub(crate) async fn handle_waf_challenge_verify(
    waf: &dyn WafEngine,
    method: &str,
    host: Option<&str>,
    headers: &dyn HeaderView,
    client_ip: IpAddr,
    body: &[u8],
    generation: u64,
    enforce: bool,
    abuse: &exyonq_config_ir::WafAbuseConfig,
) -> WafReject {
    // Signature inspect first — Block still applies.
    let req = WafRequest {
        country: None,
        method,
        host,
        path: WAF_CHALLENGE_VERIFY_PATH,
        query: None,
        headers,
        client_ip,
        route_id: None,
    };
    let ctx = log_context(client_ip, host, method, WAF_CHALLENGE_VERIFY_PATH, headers);
    let started = std::time::Instant::now();
    let mut transaction = WafTransactionState::default();
    let decision = waf.inspect_with_state(WafPhase::RequestHeaders, &req, &mut transaction);
    crate::waf_metrics::note_inspection(WafPhase::RequestHeaders, started.elapsed());
    if enforce && decision.action == WafAction::Block {
        emit_decision(WafPhase::RequestHeaders, &decision, ctx);
        return WafReject {
            close_without_response: false,
            status: http::StatusCode::FORBIDDEN,
            body: WafRejectBody::Static(BLOCK_BODY),
            content_type: TEXT_PLAIN,
            rule_id: decision
                .violations
                .first()
                .map(|violation| violation.rule_id.as_str().to_string()),
            retry_after_secs: None,
            set_cookie: None,
            location: None,
        };
    }
    emit_decision(WafPhase::RequestHeaders, &decision, ctx);

    let Some(handler) = INSTALLED_CHALLENGE.get() else {
        return WafReject {
            close_without_response: false,
            status: http::StatusCode::FORBIDDEN,
            body: WafRejectBody::Static(b"challenge unavailable\n"),
            content_type: TEXT_PLAIN,
            rule_id: None,
            retry_after_secs: None,
            set_cookie: None,
            location: None,
        };
    };
    let verified = handler.verify_post(client_ip, host, body, generation);
    match verified {
        ChallengeVerifyResult::Ok {
            status,
            content_type,
            body: response_body,
            set_cookie,
            location,
        } => {
            // Native HMAC/PoW/replay passed. Only then spend a provider
            // round-trip; an unauthenticated invalid proof cannot drive outbound calls.
            if abuse.provider != exyonq_config_ir::WafCaptchaProvider::Native {
                let token = crate::captcha::form_value(body, "provider_token").unwrap_or_default();
                if let Err(reason) = crate::captcha::verify_provider(abuse, &token, client_ip).await
                {
                    warn!(
                        provider = ?abuse.provider,
                        reason = %reason,
                        "captcha provider verification failed"
                    );
                    return WafReject {
                        close_without_response: false,
                        status: http::StatusCode::FORBIDDEN,
                        body: WafRejectBody::Static(b"challenge failed\n"),
                        content_type: TEXT_PLAIN,
                        rule_id: None,
                        retry_after_secs: None,
                        set_cookie: None,
                        location: None,
                    };
                }
            }
            WafReject {
                close_without_response: false,
                status: http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::OK),
                body: WafRejectBody::Owned(response_body),
                content_type,
                rule_id: None,
                retry_after_secs: None,
                set_cookie: Some(set_cookie),
                location,
            }
        }
        ChallengeVerifyResult::Fail {
            status,
            content_type,
            body,
        } => WafReject {
            close_without_response: false,
            status: http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::FORBIDDEN),
            body: WafRejectBody::Owned(body),
            content_type,
            rule_id: None,
            retry_after_secs: None,
            set_cookie: None,
            location: None,
        },
    }
}

#[allow(dead_code)]
pub(crate) fn empty_headers() -> EmptyHeaders {
    EmptyHeaders
}

#[cfg(test)]
mod tests {
    use super::*;
    use exyonq_waf_api::{WafEvidence, WafRuleId, WafViolation};

    struct BlockingEngine;

    impl WafEngine for BlockingEngine {
        fn inspect(&self, phase: WafPhase, _req: &WafRequest<'_>) -> WafDecision {
            WafDecision {
                action: WafAction::Block,
                violations: vec![WafViolation {
                    response_override: None,
                    rule_id: WafRuleId::new("EXY-TEST-BLOCK"),
                    phase,
                    message: "test".into(),
                    evidence: WafEvidence::default(),
                }],
                inspection_truncated: false,
                retry_after_secs: None,
            }
        }

        fn inspect_body_chunk(
            &self,
            req: &WafRequest<'_>,
            _chunk: &[u8],
            _end: bool,
            _state: &mut BodyInspectionState,
        ) -> WafDecision {
            self.inspect(WafPhase::RequestBodyComplete, req)
        }
    }

    /// Serializes tests that mutate process-global host WAF state (`WAF_ENFORCE` / abuse gate).
    static WAF_HOST_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn enforce_off_continues_on_block() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("127.0.0.1").unwrap(),
            None,
            1,
            false,
            false,
            None,
        );
        assert!(matches!(r, WafHookResult::Continue));
    }

    #[test]
    fn enforce_on_rejects_block() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("127.0.0.1").unwrap(),
            None,
            1,
            false,
            true,
            None,
        );
        let WafHookResult::Reject(reject) = r else {
            panic!("expected Reject");
        };
        assert_eq!(reject.status, http::StatusCode::FORBIDDEN);
        assert_eq!(reject.content_type, "text/plain; charset=utf-8");
        assert!(std::str::from_utf8(reject.body.as_slice())
            .unwrap()
            .contains("blocked by waf"));
        assert!(reject.retry_after_secs.is_none());
    }

    #[test]
    fn finish_abuse_rate_limit_is_429_with_retry_after() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let ctx = WafLogContext {
            client_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            host: None,
            method: "GET",
            path: "/",
            user_agent: None,
            request_id: None,
        };
        let r = finish(
            WafPhase::RequestHeaders,
            WafDecision::abuse_rate_limit(WafPhase::RequestHeaders),
            ctx,
            1,
            true,
        );
        let WafHookResult::Reject(reject) = r else {
            panic!("expected Reject");
        };
        assert_eq!(reject.status, http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reject.retry_after_secs, Some(1));
        assert_eq!(reject.content_type, "text/plain; charset=utf-8");
        assert!(std::str::from_utf8(reject.body.as_slice())
            .unwrap()
            .contains("rate limited"));
    }

    #[test]
    fn finish_abuse_challenge_without_handler_is_plain_403() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let ctx = WafLogContext {
            client_ip: IpAddr::from_str("127.0.0.1").unwrap(),
            host: None,
            method: "GET",
            path: "/",
            user_agent: None,
            request_id: None,
        };
        let r = finish(
            WafPhase::RequestHeaders,
            WafDecision::abuse_challenge(WafPhase::RequestHeaders),
            ctx,
            1,
            true,
        );
        let WafHookResult::Reject(reject) = r else {
            panic!("expected Reject");
        };
        assert_eq!(reject.status, http::StatusCode::FORBIDDEN);
        assert!(reject.retry_after_secs.is_none());
        // Without installed handler: plain text fallback (not static HTML stub page).
        assert!(!std::str::from_utf8(reject.body.as_slice())
            .unwrap()
            .contains("blocked by waf"));
    }

    /// Shared OnceLock gate for abuse path tests (mode 0 = pass).
    struct ConfigurableAbuseGate;
    static ABUSE_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    static ABUSE_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    impl WafAbuseGate for ConfigurableAbuseGate {
        fn check(&self, _client_ip: IpAddr, _route_id: Option<&str>) -> Option<WafDecision> {
            ABUSE_CHECKS.fetch_add(1, Ordering::SeqCst);
            match ABUSE_MODE.load(Ordering::SeqCst) {
                1 => Some(WafDecision::abuse_rate_limit(WafPhase::RequestHeaders)),
                2 => Some(WafDecision::abuse_challenge(WafPhase::RequestHeaders)),
                _ => None,
            }
        }
    }

    #[test]
    fn headers_abuse_rate_limit_rejects_429() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        ABUSE_MODE.store(1, Ordering::SeqCst);
        let headers = EmptyHeaders;
        let gate = ConfigurableAbuseGate;
        let r = inspect_request_headers(
            &NopWafEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("203.0.113.9").unwrap(),
            None,
            1,
            false,
            true,
            Some(&gate),
        );
        ABUSE_MODE.store(0, Ordering::SeqCst);
        let WafHookResult::Reject(reject) = r else {
            panic!("expected Reject");
        };
        assert_eq!(reject.status, http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reject.retry_after_secs, Some(1));
    }

    #[test]
    fn abuse_rate_limit_rejects_when_signature_enforce_off() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        ABUSE_MODE.store(1, Ordering::SeqCst);
        let headers = EmptyHeaders;
        let gate = ConfigurableAbuseGate;
        let r = inspect_request_headers(
            &NopWafEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("203.0.113.10").unwrap(),
            None,
            1,
            false,
            false,
            Some(&gate),
        );
        ABUSE_MODE.store(0, Ordering::SeqCst);
        let WafHookResult::Reject(reject) = r else {
            panic!("expected abuse reject with signature enforce off");
        };
        assert_eq!(reject.status, http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn body_inspect_does_not_run_abuse_gate() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        ABUSE_MODE.store(1, Ordering::SeqCst);
        ABUSE_CHECKS.store(0, Ordering::SeqCst);
        let headers = EmptyHeaders;
        let mut transaction = WafTransactionState::default();
        let (r, inspection_limited) = inspect_request_body(
            &NopWafEngine,
            "POST",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("127.0.0.1").unwrap(),
            None,
            b"ok",
            1,
            true,
            None,
            &mut transaction,
        );
        assert!(!inspection_limited);
        ABUSE_MODE.store(0, Ordering::SeqCst);
        assert!(matches!(r, WafHookResult::Continue));
        assert_eq!(ABUSE_CHECKS.load(Ordering::SeqCst), 0);
    }

    /// EXQ-032 gate: counts enforced blocks and bans at the configured threshold.
    struct CountingBanGate {
        threshold: usize,
        records: std::sync::atomic::AtomicUsize,
    }

    impl CountingBanGate {
        fn new(threshold: usize) -> Self {
            Self {
                threshold,
                records: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl WafAbuseGate for CountingBanGate {
        fn check(&self, _client_ip: IpAddr, _route_id: Option<&str>) -> Option<WafDecision> {
            None
        }

        fn check_ban(&self, _client_ip: IpAddr) -> Option<WafDecision> {
            if self.records.load(Ordering::SeqCst) >= self.threshold {
                Some(WafDecision::abuse_ban(WafPhase::RequestHeaders, 300))
            } else {
                None
            }
        }

        fn record_violation(&self, _client_ip: IpAddr) {
            self.records.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn twenty_enforced_violations_ban_the_ip() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let gate = CountingBanGate::new(20);
        let ip = IpAddr::from_str("203.0.113.20").unwrap();
        for i in 1..=20 {
            let r = inspect_request_headers(
                &BlockingEngine,
                "GET",
                None,
                "/",
                None,
                &headers,
                ip,
                None,
                1,
                false,
                true,
                Some(&gate),
            );
            let WafHookResult::Reject(reject) = r else {
                panic!("violation {i} must be rejected");
            };
            assert_eq!(reject.status, http::StatusCode::FORBIDDEN, "violation {i}");
        }
        assert_eq!(gate.records.load(Ordering::SeqCst), 20);

        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            ip,
            None,
            1,
            false,
            true,
            Some(&gate),
        );
        let WafHookResult::Reject(reject) = r else {
            panic!("banned IP must be rejected");
        };
        assert_eq!(reject.status, http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reject.retry_after_secs, Some(300));
        assert_eq!(
            gate.records.load(Ordering::SeqCst),
            20,
            "the ban itself must not count as a new violation"
        );
    }

    #[test]
    fn preflight_skip_abuse_still_enforces_ban() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let gate = CountingBanGate::new(1);
        let ip = IpAddr::from_str("203.0.113.23").unwrap();
        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            ip,
            None,
            1,
            false,
            true,
            Some(&gate),
        );
        assert!(matches!(r, WafHookResult::Reject(_)));

        // Wire preflight for a request replayed into Hyper: signature-only by
        // design, but the ban must still preempt it.
        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            ip,
            None,
            1,
            true,
            true,
            Some(&gate),
        );
        let WafHookResult::Reject(reject) = r else {
            panic!("preflight must observe the ban");
        };
        assert_eq!(reject.status, http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn monitor_mode_block_does_not_record_violation() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let gate = CountingBanGate::new(20);
        let r = inspect_request_headers(
            &BlockingEngine,
            "GET",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("203.0.113.21").unwrap(),
            None,
            1,
            false,
            false,
            Some(&gate),
        );
        assert!(matches!(r, WafHookResult::Continue));
        assert_eq!(gate.records.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn enforced_body_block_records_violation() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = EmptyHeaders;
        let gate = CountingBanGate::new(20);
        let mut transaction = WafTransactionState::default();
        let (r, inspection_limited) = inspect_request_body(
            &BlockingEngine,
            "POST",
            None,
            "/",
            None,
            &headers,
            IpAddr::from_str("203.0.113.22").unwrap(),
            None,
            b"x",
            1,
            true,
            Some(&gate),
            &mut transaction,
        );
        assert!(!inspection_limited);
        let WafHookResult::Reject(reject) = r else {
            panic!("expected body reject");
        };
        assert_eq!(reject.status, http::StatusCode::FORBIDDEN);
        assert_eq!(gate.records.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn skip_abuse_flag_bypasses_gate() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        ABUSE_MODE.store(1, Ordering::SeqCst);
        ABUSE_CHECKS.store(0, Ordering::SeqCst);
        let headers = EmptyHeaders;
        let gate = ConfigurableAbuseGate;
        let r = inspect_request_headers(
            &NopWafEngine,
            "POST",
            None,
            WAF_CHALLENGE_VERIFY_PATH,
            None,
            &headers,
            IpAddr::from_str("127.0.0.1").unwrap(),
            None,
            1,
            true,
            true,
            Some(&gate),
        );
        ABUSE_MODE.store(0, Ordering::SeqCst);
        assert!(matches!(r, WafHookResult::Continue));
        assert_eq!(ABUSE_CHECKS.load(Ordering::SeqCst), 0);
    }

    struct UserAgentHeaders;

    impl HeaderView for UserAgentHeaders {
        fn get(&self, name: &str) -> Option<&[u8]> {
            if name.eq_ignore_ascii_case("user-agent") {
                Some(b"probe/1.0")
            } else {
                None
            }
        }

        fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) {
            f(b"user-agent", b"probe/1.0");
        }
    }

    #[test]
    fn violation_event_carries_request_context() {
        let _guard = WAF_HOST_TEST_LOCK.lock().expect("waf host test lock");
        let headers = UserAgentHeaders;
        let out = crate::observability::log_capture::capture(|| {
            let r = inspect_request_headers(
                &BlockingEngine,
                "GET",
                Some("example.com"),
                "/assets/.env",
                None,
                &headers,
                IpAddr::from_str("203.0.113.5").unwrap(),
                None,
                1,
                true,
                true,
                None,
            );
            assert!(matches!(r, WafHookResult::Reject(_)));
        });
        // The fmt layer quotes string fields: `host="example.com"`.
        let out = out.replace('"', "");
        assert!(
            out.contains("rule_id=EXY-TEST-BLOCK"),
            "violation event missing rule_id: {out}"
        );
        assert!(
            out.contains("host=example.com"),
            "violation lost host: {out}"
        );
        assert!(out.contains("method=GET"), "violation lost method: {out}");
        assert!(
            out.contains("path=/assets/.env"),
            "violation lost path: {out}"
        );
        assert!(
            out.contains("client_ip=203.0.113.5"),
            "violation lost client_ip: {out}"
        );
        assert!(
            out.contains("user_agent=probe/1.0"),
            "violation lost user_agent: {out}"
        );
    }
    /// FIX-04: connection admission enforces a blocking connection rule by
    /// dropping the TCP connection only when the host enforces; monitor/allow
    /// keep the connection.
    #[test]
    fn connection_phase_block_drops_connection_when_enforced() {
        let client_ip = IpAddr::from_str("127.0.0.1").unwrap();
        assert_eq!(
            inspect_connection(&BlockingEngine, client_ip, Some("US"), Some("NA"), true),
            ConnectionAdmission::Drop
        );
        assert_eq!(
            inspect_connection(&BlockingEngine, client_ip, Some("US"), Some("NA"), false),
            ConnectionAdmission::Continue,
            "monitor/unenforced decisions must not drop the connection"
        );
        assert_eq!(
            inspect_connection(&NopWafEngine, client_ip, None, None, true),
            ConnectionAdmission::Continue
        );
    }

    #[test]
    fn f10_identity_view_is_server_derived_and_not_a_header() {
        use exyonq_module_api::tls_identity::TlsPeerIdentity;
        use std::sync::Arc;
        let pairs = vec![
            ("tls.cn".to_string(), "allowed-client".to_string()),
            ("x-tls-cn".to_string(), "allowed-client".to_string()),
        ];
        let plain = PairsHeaderView(&pairs);
        // Header-only view: identity targets are structurally absent.
        assert!(plain.peer_identity().is_none());
        assert_eq!(plain.get("tls.cn"), Some(b"allowed-client".as_slice()));

        let identity = Arc::new(TlsPeerIdentity {
            subject: "CN=allowed-client".into(),
            common_name: Some("allowed-client".into()),
            san_dns: vec!["allowed.svc.example".into()],
            fingerprint_sha256: "ab".repeat(32),
            ..TlsPeerIdentity::default()
        });
        let view = IdentityHeaderView {
            headers: &plain,
            identity: Some(Arc::clone(&identity)),
        };
        let peer = view.peer_identity().expect("verified identity");
        assert_eq!(peer.common_name, Some("allowed-client"));
        assert_eq!(peer.fingerprint_sha256, identity.fingerprint_sha256);
        assert_eq!(peer.san_dns, identity.san_dns.as_slice());
        // Ordinary headers are still ordinary headers.
        assert_eq!(view.get("x-tls-cn"), Some(b"allowed-client".as_slice()));

        // A connection without a certificate has an explicit absence even when
        // a client sends identity-looking headers.
        let absent = IdentityHeaderView {
            headers: &plain,
            identity: None,
        };
        assert!(absent.peer_identity().is_none());
    }
}
