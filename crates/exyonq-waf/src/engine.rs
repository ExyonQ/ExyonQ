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

use crate::compile::{compile_waf, compile_waf_with_crs, CompileError, WafCompileInput};
use crate::snapshot::{strongest_action, CompiledWafSnapshot};
use crate::RULE_ID_BODY_INSPECTION_LIMIT;
use arc_swap::ArcSwap;
use exyonq_waf_api::{
    apply_waf_mode, BodyInspectionState, OnInspectionLimit, WafAction, WafDecision, WafEngine,
    WafEvidence, WafPhase, WafRequest, WafResponse, WafRuleId, WafTransactionState, WafViolation,
};
use std::sync::{Arc, Mutex};

/// Native engine: holds an atomically swappable immutable snapshot.
///
/// Cap013: [`prepare_reload_from_input`] stages a compiled snapshot; [`commit_prepared`]
/// swaps it into the live `ArcSwap`. Failed prepare / discard leaves the live snapshot
/// unchanged.
#[derive(Debug)]
pub struct NativeWafEngine {
    snapshot: ArcSwap<CompiledWafSnapshot>,
    pending: Mutex<Option<Arc<CompiledWafSnapshot>>>,
}

impl NativeWafEngine {
    pub fn from_snapshot(snapshot: Arc<CompiledWafSnapshot>) -> Self {
        Self {
            snapshot: ArcSwap::from(snapshot),
            pending: Mutex::new(None),
        }
    }

    pub fn compile(input: WafCompileInput) -> Result<Self, CompileError> {
        let snap = Arc::new(compile_waf(input)?);
        Ok(Self::from_snapshot(snap))
    }

    /// Hot-reload: replace the immutable snapshot (immediate swap; prefer Cap013 prepare).
    pub fn reload(&self, snapshot: Arc<CompiledWafSnapshot>) {
        self.snapshot.store(snapshot);
    }

    /// Compile `input` and atomically swap the live snapshot.
    pub fn reload_from_input(&self, input: WafCompileInput) -> Result<(), CompileError> {
        let snap = Arc::new(compile_waf(input)?);
        self.reload(snap);
        Ok(())
    }

    /// Cap013 prepare: compile into a pending slot. Does not swap the live snapshot.
    pub fn prepare_reload_from_input(&self, input: WafCompileInput) -> Result<(), CompileError> {
        let snap = Arc::new(compile_waf(input)?);
        let mut pending = self.pending.lock().expect("waf pending lock");
        *pending = Some(snap);
        Ok(())
    }

    /// Cap013 commit: publish the prepared snapshot (no-op if nothing pending).
    pub fn commit_prepared(&self) {
        let mut pending = self.pending.lock().expect("waf pending lock");
        if let Some(snap) = pending.take() {
            self.snapshot.store(snap);
        }
    }

    /// Cap013 discard: drop a prepared snapshot without swapping.
    pub fn discard_prepared(&self) {
        let mut pending = self.pending.lock().expect("waf pending lock");
        *pending = None;
    }

    pub fn load(&self) -> arc_swap::Guard<Arc<CompiledWafSnapshot>> {
        self.snapshot.load()
    }

    /// Generation-frozen engine for Cap013: inspects a fixed snapshot only.
    pub fn fixed_view(&self) -> FixedWafEngine {
        FixedWafEngine::from_snapshot(Arc::clone(&self.snapshot.load()))
    }

    /// Take a prepared snapshot as a frozen engine without swapping the live ArcSwap.
    pub fn take_pending_fixed(&self) -> Option<FixedWafEngine> {
        let mut pending = self.pending.lock().expect("waf pending lock");
        pending.take().map(FixedWafEngine::from_snapshot)
    }

    /// Peek prepared snapshot as frozen engine (leave pending in place for discard).
    pub fn peek_pending_fixed(&self) -> Option<FixedWafEngine> {
        let pending = self.pending.lock().expect("waf pending lock");
        pending
            .as_ref()
            .map(|snap| FixedWafEngine::from_snapshot(Arc::clone(snap)))
    }
}

/// Immutable, generation-bound WAF engine (no shared ArcSwap).
///
/// Cap013 / Cap015: each `ServerState` holds a [`FixedWafEngine`] so committing a
/// new generation cannot mutate in-flight requests' WAF snapshot.
#[derive(Debug, Clone)]
pub struct FixedWafEngine {
    snapshot: Arc<CompiledWafSnapshot>,
}

impl FixedWafEngine {
    pub fn from_snapshot(snapshot: Arc<CompiledWafSnapshot>) -> Self {
        Self { snapshot }
    }

    pub fn compile(input: WafCompileInput) -> Result<Self, CompileError> {
        Ok(Self::from_snapshot(Arc::new(compile_waf(input)?)))
    }

    pub fn compile_with_crs(
        input: WafCompileInput,
        crs: &[crate::CrsRulesetInput],
    ) -> Result<Self, CompileError> {
        Ok(Self::from_snapshot(Arc::new(compile_waf_with_crs(
            input, crs,
        )?)))
    }

    pub fn snapshot(&self) -> &Arc<CompiledWafSnapshot> {
        &self.snapshot
    }

    pub fn mode(&self) -> exyonq_waf_api::WafMode {
        self.snapshot.mode()
    }
}

fn decide_from_hits(
    snap: &CompiledWafSnapshot,
    hits: Vec<(WafViolation, WafAction)>,
    inspection_truncated: bool,
) -> WafDecision {
    if hits.is_empty() {
        return WafDecision {
            action: WafAction::Allow,
            violations: Vec::new(),
            inspection_truncated,
            retry_after_secs: None,
        };
    }
    let action = strongest_action(hits.iter().map(|(_, a)| *a));
    // Report the rule that actually blocks first: CRS has pass/nolog setup
    // rules (900990) that are present in every request and would otherwise
    // mask the blocking rule in `x-waf-rule` and audit evidence.
    let mut violations: Vec<WafViolation> = hits
        .iter()
        .filter(|(_, hit_action)| *hit_action == action)
        .map(|(violation, _)| violation.clone())
        .collect();
    violations.extend(
        hits.into_iter()
            .filter(|(_, hit_action)| *hit_action != action)
            .map(|(violation, _)| violation),
    );
    tracing::debug!(
        action = ?action,
        rules = ?violations.iter().map(|v| v.rule_id.as_str()).collect::<Vec<_>>(),
        "waf decision"
    );
    let raw = WafDecision {
        action,
        violations,
        inspection_truncated,
        retry_after_secs: None,
    };
    let mut out = apply_waf_mode(snap.mode(), raw);
    out.inspection_truncated = inspection_truncated;
    out
}

fn inspect_headers_with_snap(
    snap: &CompiledWafSnapshot,
    phase: WafPhase,
    req: &WafRequest<'_>,
    transaction: &mut WafTransactionState,
) -> WafDecision {
    if !snap.enabled() || snap.mode() == exyonq_waf_api::WafMode::Disabled {
        return WafDecision::allow();
    }
    // FIX-05: connection/request phases read the country the host carried in
    // the transaction when the borrowed request view does not name it (the
    // host always resolves GeoIP once and stores it there).
    let carried_country: Option<String> = req
        .country
        .map(str::to_owned)
        .or_else(|| transaction.country().map(str::to_owned));
    let request_view = WafRequest {
        country: carried_country.as_deref(),
        method: req.method,
        host: req.host,
        path: req.path,
        query: req.query,
        headers: req.headers,
        client_ip: req.client_ip,
        route_id: req.route_id,
    };
    let hits = snap.evaluate_phase(phase, &request_view, None, transaction);
    decide_from_hits(snap, hits, false)
}

/// Bytes of the previous read retained for custom body-rule matching. Fixed
/// and independent of the body limit so inspection memory stays bounded.
const BODY_CARRY_BYTES: usize = 64 * 1024;

fn body_window(carry: &[u8], chunk: &[u8]) -> Vec<u8> {
    let mut window = Vec::with_capacity(carry.len() + chunk.len());
    window.extend_from_slice(carry);
    window.extend_from_slice(chunk);
    window
}

fn remember_tail(carry: &mut Vec<u8>, window: &[u8]) {
    let start = window.len().saturating_sub(BODY_CARRY_BYTES);
    carry.clear();
    carry.extend_from_slice(&window[start..]);
}

fn inspect_body_with_snap(
    snap: &CompiledWafSnapshot,
    req: &WafRequest<'_>,
    chunk: &[u8],
    end_of_stream: bool,
    state: &mut BodyInspectionState,
    transaction: &mut WafTransactionState,
) -> WafDecision {
    if !snap.enabled() || snap.mode() == exyonq_waf_api::WafMode::Disabled {
        return WafDecision::allow();
    }

    let limits = snap.limits();

    if state.limit_applied {
        return WafDecision {
            action: WafAction::Allow,
            violations: Vec::new(),
            inspection_truncated: true,
            retry_after_secs: None,
        };
    }

    let content_type = match req.headers.get("content-type") {
        Some(value) => String::from_utf8_lossy(value).to_string(),
        None => String::new(),
    };
    let is_multipart = content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data");

    let remaining = limits.max_body_bytes.saturating_sub(state.inspected_bytes);

    if chunk.len() > remaining {
        let inspectable = &chunk[..remaining];
        state.inspected_bytes = limits.max_body_bytes;
        state.truncated = true;
        state.limit_applied = true;

        let mut hits = if !inspectable.is_empty() {
            if is_multipart {
                state.multipart.extend_from_slice(inspectable);
            }
            let window = body_window(&state.carry, inspectable);
            let text_view = if is_multipart {
                crate::multipart::text_fields(&content_type, inspectable)
            } else {
                None
            };
            let detector_body = if is_multipart {
                text_view.as_deref().or(Some(&[]))
            } else {
                Some(inspectable)
            };
            snap.evaluate_phase_split(
                WafPhase::RequestBodyChunk,
                req,
                detector_body,
                Some(&window),
                Some(inspectable),
                transaction,
            )
        } else {
            Vec::new()
        };

        match limits.on_limit {
            OnInspectionLimit::AllowUninspected => {
                let mut d = decide_from_hits(snap, hits, true);
                d.inspection_truncated = true;
                return d;
            }
            OnInspectionLimit::Block => {
                hits.push((
                    limit_violation(
                        WafPhase::RequestBodyChunk,
                        "body inspection limit exceeded; blocking",
                    ),
                    WafAction::Block,
                ));
                return decide_from_hits(snap, hits, true);
            }
            OnInspectionLimit::LogAndAllow => {
                hits.push((
                    limit_violation(
                        WafPhase::RequestBodyChunk,
                        "body inspection limit exceeded; logging and allowing",
                    ),
                    WafAction::Log,
                ));
                return decide_from_hits(snap, hits, true);
            }
        }
    }

    state.inspected_bytes = state.inspected_bytes.saturating_add(chunk.len());
    if is_multipart {
        state.multipart.extend_from_slice(chunk);
    }

    let window = body_window(&state.carry, chunk);
    let text_view = if is_multipart {
        crate::multipart::text_fields(&content_type, chunk)
    } else {
        None
    };
    let detector_body = if is_multipart {
        text_view.as_deref().or(Some(&[]))
    } else {
        Some(chunk)
    };
    let mut hits = snap.evaluate_phase_split(
        WafPhase::RequestBodyChunk,
        req,
        detector_body,
        Some(&window),
        Some(chunk),
        transaction,
    );
    remember_tail(&mut state.carry, &window);
    if end_of_stream {
        hits.extend(snap.evaluate_phase_split(
            WafPhase::RequestBodyComplete,
            req,
            Some(b""),
            Some(&window),
            Some(chunk),
            transaction,
        ));
        if is_multipart {
            if let Some(text) = crate::multipart::text_fields(&content_type, &state.multipart) {
                hits.extend(snap.evaluate_detectors(
                    WafPhase::RequestBodyComplete,
                    req,
                    Some(text.as_slice()),
                ));
            }
        }
        // ModSecurity rejects bodies its processor cannot parse strictly
        // (modsecurity.conf 200002/200003). CRS parity means the same 400.
        if snap.has_crs_rules() {
            let body_error = crate::multipart::strict_error(&content_type, chunk)
                .or_else(|| crate::body_syntax::strict_error(&content_type, chunk));
            if let Some(reason) = body_error {
                hits.push((
                    WafViolation {
                        response_override: None,
                        rule_id: WafRuleId::new(exyonq_waf_api::RULE_ID_REQUEST_BODY_INVALID),
                        phase: WafPhase::RequestBodyComplete,
                        message: reason.to_string(),
                        evidence: WafEvidence {
                            field: Some("body".into()),
                            matched: None,
                            transforms: Vec::new(),
                            ip_entry: None,
                        },
                    },
                    WafAction::Block,
                ));
            }
        }
    }
    decide_from_hits(snap, hits, state.truncated)
}

impl WafEngine for NativeWafEngine {
    fn inspect(&self, phase: WafPhase, req: &WafRequest<'_>) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_headers_with_snap(&self.snapshot.load(), phase, req, &mut transaction)
    }

    fn inspect_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        state: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_headers_with_snap(&self.snapshot.load(), phase, req, state)
    }

    fn inspect_body_chunk(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
    ) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_body_with_snap(
            &self.snapshot.load(),
            req,
            chunk,
            end_of_stream,
            state,
            &mut transaction,
        )
    }

    fn inspect_body_chunk_with_state(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
        transaction: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_body_with_snap(
            &self.snapshot.load(),
            req,
            chunk,
            end_of_stream,
            state,
            transaction,
        )
    }

    fn inspect_response(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        resp: &WafResponse<'_>,
    ) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_response_with_snap(&self.snapshot.load(), phase, req, resp, &mut transaction)
    }

    fn inspect_response_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        resp: &WafResponse<'_>,
        transaction: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_response_with_snap(&self.snapshot.load(), phase, req, resp, transaction)
    }

    fn inspects_response_body(&self) -> bool {
        self.snapshot.load().inspects_response_body()
    }

    fn inspects_responses(&self) -> bool {
        self.snapshot.load().inspects_responses()
    }

    fn inspects_connection(&self) -> bool {
        self.snapshot.load().inspects_connection()
    }

    fn has_native_response_header_rules(&self) -> bool {
        self.snapshot.load().has_native_response_header_rules()
    }
}

impl WafEngine for FixedWafEngine {
    fn inspect(&self, phase: WafPhase, req: &WafRequest<'_>) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_headers_with_snap(&self.snapshot, phase, req, &mut transaction)
    }

    fn inspect_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        state: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_headers_with_snap(&self.snapshot, phase, req, state)
    }

    fn inspect_body_chunk(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
    ) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_body_with_snap(
            &self.snapshot,
            req,
            chunk,
            end_of_stream,
            state,
            &mut transaction,
        )
    }

    fn inspect_body_chunk_with_state(
        &self,
        req: &WafRequest<'_>,
        chunk: &[u8],
        end_of_stream: bool,
        state: &mut BodyInspectionState,
        transaction: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_body_with_snap(
            &self.snapshot,
            req,
            chunk,
            end_of_stream,
            state,
            transaction,
        )
    }

    fn inspect_response(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        resp: &WafResponse<'_>,
    ) -> WafDecision {
        let mut transaction = WafTransactionState::default();
        inspect_response_with_snap(&self.snapshot, phase, req, resp, &mut transaction)
    }

    fn inspect_response_with_state(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        resp: &WafResponse<'_>,
        transaction: &mut WafTransactionState,
    ) -> WafDecision {
        inspect_response_with_snap(&self.snapshot, phase, req, resp, transaction)
    }

    fn inspects_response_body(&self) -> bool {
        self.snapshot.inspects_response_body()
    }

    fn inspects_responses(&self) -> bool {
        self.snapshot.inspects_responses()
    }

    fn inspects_connection(&self) -> bool {
        self.snapshot.inspects_connection()
    }

    fn has_native_response_header_rules(&self) -> bool {
        self.snapshot.has_native_response_header_rules()
    }
}

fn inspect_response_with_snap(
    snap: &CompiledWafSnapshot,
    phase: WafPhase,
    req: &WafRequest<'_>,
    resp: &WafResponse<'_>,
    transaction: &mut WafTransactionState,
) -> WafDecision {
    if !snap.enabled() || snap.mode() == exyonq_waf_api::WafMode::Disabled {
        return WafDecision::allow();
    }
    // FIX-05: response phases read the country carried from the request's GeoIP
    // resolution; they never re-query GeoIP. The fallback keeps callers that
    // build a request-phase WafRequest (tests, non-host integrations) working.
    let carried_country: Option<String> = transaction
        .country()
        .map(str::to_owned)
        .or_else(|| req.country.map(str::to_owned));
    let request_view = WafRequest {
        country: carried_country.as_deref(),
        method: req.method,
        host: req.host,
        path: req.path,
        query: req.query,
        headers: req.headers,
        client_ip: req.client_ip,
        route_id: req.route_id,
    };
    let hits = snap.evaluate_response_phase(phase, &request_view, resp, resp.body, transaction);
    decide_from_hits(snap, hits, false)
}

fn limit_violation(phase: WafPhase, message: &str) -> WafViolation {
    WafViolation {
        response_override: None,
        rule_id: WafRuleId::new(RULE_ID_BODY_INSPECTION_LIMIT),
        phase,
        message: message.into(),
        evidence: WafEvidence {
            field: Some("body".into()),
            matched: None,
            transforms: Vec::new(),
            ip_entry: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::{
        ExclusionInput, FailPolicy, MatchOperator, MatchTarget, RuleInput, RulesetInput,
        WafCompileInput,
    };
    use crate::snapshot::MapHeaders;
    use crate::RULE_ID_GEOIP_CONTEXT_UNAVAILABLE;
    use exyonq_waf_api::{EmptyHeaders, InspectionLimits, WafGeoContext, WafMode, WafPhase};
    use std::net::{IpAddr, Ipv4Addr};

    fn base_input() -> WafCompileInput {
        WafCompileInput {
            enabled: true,
            mode: WafMode::Block,
            limits: InspectionLimits {
                max_body_bytes: 16,
                on_limit: OnInspectionLimit::LogAndAllow,
            },
            fail_policy: FailPolicy::ClosedForInvalidRules,
            normalize: crate::NormalizeBudget::default(),
            builtins: Default::default(),
            rulesets: vec![RulesetInput {
                id: "exyonq-core".into(),
                enabled: true,
                rules: vec![RuleInput {
                    scope: Default::default(),
                    response_override: None,
                    id: "EXY-TEST-PATH-1".into(),
                    enabled: true,
                    phases: vec![WafPhase::RequestHeaders],
                    target: MatchTarget::Path,
                    pattern: "../".into(),
                    operator: MatchOperator::Contains,
                    action: WafAction::Block,
                }],
            }],
            exclusions: Vec::new(),
        }
        .builtins_off()
    }

    fn req<'a>(
        path: &'a str,
        query: Option<&'a str>,
        headers: &'a dyn exyonq_waf_api::HeaderView,
    ) -> WafRequest<'a> {
        WafRequest {
            country: None,
            method: "GET",
            host: Some("example.com"),
            path,
            query,
            headers,
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            route_id: None,
        }
    }

    #[test]
    fn allow_clean_path() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let headers = EmptyHeaders;
        let d = engine.inspect(WafPhase::RequestHeaders, &req("/api/ok", None, &headers));
        assert_eq!(d.action, WafAction::Allow);
        assert!(d.violations.is_empty());
    }

    #[test]
    fn block_mode_blocks_match() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let headers = EmptyHeaders;
        let d = engine.inspect(
            WafPhase::RequestHeaders,
            &req("/api/../secret", None, &headers),
        );
        assert_eq!(d.action, WafAction::Block);
        assert_eq!(d.violations[0].rule_id.as_str(), "EXY-TEST-PATH-1");
    }

    #[test]
    fn monitor_mode_logs_instead_of_block() {
        let mut input = base_input();
        input.mode = WafMode::Monitor;
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let d = engine.inspect(
            WafPhase::RequestHeaders,
            &req("/api/../secret", None, &headers),
        );
        assert_eq!(d.action, WafAction::Log);
        assert!(!d.violations.is_empty());
    }

    #[test]
    fn disabled_snapshot_allows() {
        let mut input = base_input();
        input.enabled = false;
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let d = engine.inspect(
            WafPhase::RequestHeaders,
            &req("/api/../secret", None, &headers),
        );
        assert_eq!(d.action, WafAction::Allow);
    }

    #[test]
    fn exclusion_suppresses_rule() {
        let mut input = base_input();
        input.exclusions.push(ExclusionInput {
            host: Some("example.com".into()),
            path_prefix: Some("/api".into()),
            method: Some("GET".into()),
            phases: Vec::new(),
            fields: Vec::new(),
            client_ips: Vec::new(),
            rule_ids: vec!["EXY-TEST-PATH-1".into()],
        });
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let d = engine.inspect(
            WafPhase::RequestHeaders,
            &req("/api/../secret", None, &headers),
        );
        assert_eq!(d.action, WafAction::Allow);
    }

    #[test]
    fn on_limit_block() {
        let mut input = base_input();
        input.limits = InspectionLimits {
            max_body_bytes: 4,
            on_limit: OnInspectionLimit::Block,
        };
        input.rulesets[0].rules.clear();
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let r = req("/upload", None, &headers);
        let mut state = BodyInspectionState::default();
        let d = engine.inspect_body_chunk(&r, b"12345", false, &mut state);
        assert!(state.limit_applied);
        assert!(state.truncated);
        assert_eq!(d.action, WafAction::Block);
        assert_eq!(
            d.violations[0].rule_id.as_str(),
            RULE_ID_BODY_INSPECTION_LIMIT
        );
        assert!(d.inspection_truncated);
    }

    #[test]
    fn on_limit_log_and_allow() {
        let mut input = base_input();
        input.limits = InspectionLimits {
            max_body_bytes: 4,
            on_limit: OnInspectionLimit::LogAndAllow,
        };
        input.rulesets[0].rules.clear();
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let r = req("/upload", None, &headers);
        let mut state = BodyInspectionState::default();
        let d = engine.inspect_body_chunk(&r, b"12345", false, &mut state);
        assert_eq!(d.action, WafAction::Log);
        assert!(d.inspection_truncated);
    }

    #[test]
    fn on_limit_allow_uninspected_no_silent_without_flag() {
        let mut input = base_input();
        input.limits = InspectionLimits {
            max_body_bytes: 4,
            on_limit: OnInspectionLimit::AllowUninspected,
        };
        input.rulesets[0].rules.clear();
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let r = req("/upload", None, &headers);
        let mut state = BodyInspectionState::default();
        let d = engine.inspect_body_chunk(&r, b"12345", false, &mut state);
        assert_eq!(d.action, WafAction::Allow);
        assert!(d.inspection_truncated);
        assert!(state.limit_applied);
    }

    #[test]
    fn body_rule_matches_within_budget() {
        let mut input = base_input();
        input.limits.max_body_bytes = 1024;
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-TEST-BODY-1".into(),
            enabled: true,
            phases: vec![WafPhase::RequestBodyChunk],
            target: MatchTarget::Body,
            pattern: "EVIL".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let r = req("/upload", None, &headers);
        let mut state = BodyInspectionState::default();
        let d = engine.inspect_body_chunk(&r, b"xxEVILyy", true, &mut state);
        assert_eq!(d.action, WafAction::Block);
        assert_eq!(d.violations[0].rule_id.as_str(), "EXY-TEST-BODY-1");
    }

    #[test]
    fn compile_rejects_empty_rule_id() {
        let mut input = base_input();
        input.rulesets[0].rules[0].id = "  ".into();
        let err = NativeWafEngine::compile(input).unwrap_err();
        assert_eq!(err, CompileError::EmptyRuleId);
    }

    #[test]
    fn reload_swaps_snapshot() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let headers = EmptyHeaders;
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/api/../x", None, &headers))
                .action,
            WafAction::Block
        );

        let mut next = base_input();
        next.mode = WafMode::Monitor;
        let snap = Arc::new(compile_waf(next).unwrap());
        engine.reload(snap);
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/api/../x", None, &headers))
                .action,
            WafAction::Log
        );
    }

    #[test]
    fn fixed_engine_unaffected_by_native_reload() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let frozen = engine.fixed_view();
        let headers = EmptyHeaders;
        assert_eq!(
            frozen
                .inspect(WafPhase::RequestHeaders, &req("/x/../y", None, &headers))
                .action,
            WafAction::Block
        );
        // Swap live NativeWafEngine to disabled — Fixed view must keep blocking.
        let mut off = base_input();
        off.enabled = false;
        off.mode = WafMode::Disabled;
        engine.reload_from_input(off).unwrap();
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/x/../y", None, &headers))
                .action,
            WafAction::Allow
        );
        assert_eq!(
            frozen
                .inspect(WafPhase::RequestHeaders, &req("/x/../y", None, &headers))
                .action,
            WafAction::Block
        );
    }

    #[test]
    fn prepare_commit_swaps_only_on_commit() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let headers = EmptyHeaders;
        let mut next = base_input();
        next.mode = WafMode::Monitor;
        engine.prepare_reload_from_input(next).unwrap();
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/api/../x", None, &headers))
                .action,
            WafAction::Block,
            "live snapshot unchanged before commit"
        );
        engine.commit_prepared();
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/api/../x", None, &headers))
                .action,
            WafAction::Log
        );
    }

    #[test]
    fn discard_prepared_keeps_live() {
        let engine = NativeWafEngine::compile(base_input()).unwrap();
        let headers = EmptyHeaders;
        let mut next = base_input();
        next.mode = WafMode::Monitor;
        engine.prepare_reload_from_input(next).unwrap();
        engine.discard_prepared();
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/api/../x", None, &headers))
                .action,
            WafAction::Block
        );
    }

    #[test]
    fn compile_rejects_abuse_actions_on_signature_rules() {
        let mut input = base_input();
        input.rulesets[0].rules[0].action = WafAction::RateLimit;
        let err = NativeWafEngine::compile(input).unwrap_err();
        assert!(matches!(err, CompileError::AbuseActionOnSignatureRule(_)));

        let mut input = base_input();
        input.rulesets[0].rules[0].action = WafAction::Challenge;
        let err = NativeWafEngine::compile(input).unwrap_err();
        assert!(matches!(err, CompileError::AbuseActionOnSignatureRule(_)));
    }

    #[test]
    fn header_matcher() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-TEST-HDR-1".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Header("x-evil".into()),
            pattern: "yes".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = MapHeaders::from_pairs(&[("X-Evil", "yes-please")]);
        let d = engine.inspect(WafPhase::RequestHeaders, &req("/", None, &headers));
        assert_eq!(d.action, WafAction::Block);
    }

    #[test]
    fn country_matcher_blocks_only_listed_codes() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-TEST-COUNTRY-1".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Country,
            pattern: "CN|RU".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = MapHeaders::from_pairs(&[]);
        let mut request = req("/", None, &headers);
        request.country = Some("CN");
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Block
        );
        request.country = Some("es");
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Allow
        );
        request.country = None;
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Allow,
            "missing country does not match a country denylist"
        );
    }

    #[test]
    fn country_matcher_rejects_invalid_codes_at_compile() {
        let mut input = base_input();
        input.rulesets[0].rules[0].target = MatchTarget::Country;
        input.rulesets[0].rules[0].pattern = "ESP".into();
        assert!(matches!(
            NativeWafEngine::compile(input),
            Err(CompileError::InvalidCountryPattern(_))
        ));
    }

    /// WAF-001: LiteralMatcher usa `from_utf8(...).ok()` → non-UTF8 = no match (fail-open).
    /// Detectors usan lossy; el matcher literal no debe dejar pasar el needle en bytes inválidos.
    #[test]
    fn literal_header_matcher_must_not_fail_open_on_non_utf8() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-TEST-HDR-UTF8".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Header("user-agent".into()),
            pattern: "evilbot".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = MapHeaders {
            entries: vec![("user-agent".into(), b"Mozilla/\xffevilbot".to_vec())],
        };
        let d = engine.inspect(WafPhase::RequestHeaders, &req("/", None, &headers));
        assert_eq!(
            d.action,
            WafAction::Block,
            "WAF-001: LiteralMatcher no debe fail-open en header non-UTF8 que contiene el needle en bytes"
        );
    }

    /// FIX-02 (BUG-02): an `allow` rule that matches exempts the request from
    /// later rules (and CRS) for that phase, so US+Linux can be allowed while
    /// US+Windows is blocked by a later country block rule.
    #[test]
    fn allow_rule_exempts_later_block_rule() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-ALLOW-US-LINUX".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("user-agent".into()),
                pattern: "Linux".into(),
                operator: MatchOperator::Contains,
                action: WafAction::Allow,
            },
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-BLOCK-US".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Country,
                pattern: "US".into(),
                operator: MatchOperator::Contains,
                action: WafAction::Block,
            },
        ];
        let engine = NativeWafEngine::compile(input).unwrap();

        let linux = MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (X11; Linux x86_64)")]);
        let mut request = req("/", None, &linux);
        request.country = Some("US");
        let decision = engine.inspect(WafPhase::RequestHeaders, &request);
        assert_eq!(decision.action, WafAction::Allow, "US+Linux must be exempt");
        assert!(
            decision
                .violations
                .iter()
                .any(|violation| violation.rule_id.as_str() == "EXY-ALLOW-US-LINUX"),
            "the allow rule must be recorded as evidence: {decision:?}"
        );
        assert!(
            decision
                .violations
                .iter()
                .all(|violation| violation.rule_id.as_str() != "EXY-BLOCK-US"),
            "the block after an allow must not run: {decision:?}"
        );

        let windows =
            MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")]);
        let mut request = req("/", None, &windows);
        request.country = Some("US");
        let decision = engine.inspect(WafPhase::RequestHeaders, &request);
        assert_eq!(
            decision.action,
            WafAction::Block,
            "US+Windows must be blocked"
        );
        assert_eq!(decision.violations[0].rule_id.as_str(), "EXY-BLOCK-US");
    }

    /// FIX-02 security boundary: a user `allow` rule must not hide the
    /// built-in detectors, which are evaluated before the custom rulesets.
    #[test]
    fn allow_rule_does_not_hide_builtin_detectors() {
        let mut input = base_input();
        input.builtins = crate::BuiltinDetectors::default();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-ALLOW-TRAVERSAL".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Path,
            pattern: "../".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Allow,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let decision = engine.inspect(
            WafPhase::RequestHeaders,
            &req("/api/../secret", None, &headers),
        );
        assert_eq!(
            decision.action,
            WafAction::Block,
            "built-in detectors run before custom allow rules: {decision:?}"
        );
    }

    #[test]
    fn client_ip_ipmatch_uses_resolved_peer_and_normalizes_mapped_ipv4() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-CLIENT-IP".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::ClientIp,
            pattern: "127.0.0.0/8".into(),
            operator: MatchOperator::IpMatch,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut request = req("/", None, &headers);
        request.client_ip = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Block
        );
        request.client_ip = "198.51.100.7".parse().unwrap();
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Allow
        );
    }

    #[test]
    fn client_ip_exclusion_exempts_only_listed_cidr_from_named_rule() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "9100".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::ClientIp,
            pattern: "203.0.113.0/24".into(),
            operator: MatchOperator::IpMatch,
            action: WafAction::Block,
        }];
        input.exclusions.push(ExclusionInput {
            host: None,
            path_prefix: None,
            method: None,
            phases: Vec::new(),
            fields: Vec::new(),
            client_ips: vec!["203.0.113.7/32".into()],
            rule_ids: vec!["9100".into()],
        });
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut request = req("/", None, &headers);
        request.client_ip = "203.0.113.7".parse().unwrap();
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Allow,
            "listed client IP must be exempt from rule 9100"
        );
        request.client_ip = "203.0.113.8".parse().unwrap();
        assert_eq!(
            engine.inspect(WafPhase::RequestHeaders, &request).action,
            WafAction::Block,
            "other IPs in the same /24 must stay blocked"
        );
    }

    #[test]
    fn multipart_file_payload_is_not_command_injection() {
        let mut input = base_input();
        input.limits.max_body_bytes = 4096;
        input.builtins = Default::default();
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers =
            MapHeaders::from_pairs(&[("content-type", "multipart/form-data; boundary=XB")]);
        let file_body = b"--XB\r\nContent-Disposition: form-data; name=\"file\"; filename=\"w.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n;cat /etc/passwd\r\n$(id)\r\n--XB--\r\n";
        let mut state = BodyInspectionState::default();
        let decision = engine.inspect_body_chunk(
            &req("/wp-json/wp/v2/media", None, &headers),
            file_body,
            true,
            &mut state,
        );
        assert_eq!(
            decision.action,
            WafAction::Allow,
            "binary file payload must not match EXY-CMD: {decision:?}"
        );

        let text_body = b"--XB\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\n;cat /etc/passwd\r\n--XB--\r\n";
        let mut state = BodyInspectionState::default();
        let decision = engine.inspect_body_chunk(
            &req("/wp-json/wp/v2/media", None, &headers),
            text_body,
            true,
            &mut state,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert!(
            decision
                .violations
                .iter()
                .any(|v| v.rule_id.as_str() == "EXY-CMD-1001"),
            "text multipart fields must stay inspectable: {decision:?}"
        );
    }

    #[test]
    fn multipart_file_payload_split_across_chunks_stays_allowed() {
        let mut input = base_input();
        input.limits.max_body_bytes = 4096;
        input.builtins = Default::default();
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers =
            MapHeaders::from_pairs(&[("content-type", "multipart/form-data; boundary=XB")]);
        let first = b"--XB\r\nContent-Disposition: form-data; name=\"file\"; filename=\"w.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG";
        let second = b"\r\n;cat /etc/passwd\r\n--XB--\r\n";
        let mut state = BodyInspectionState::default();
        assert_eq!(
            engine
                .inspect_body_chunk(&req("/upload", None, &headers), first, false, &mut state)
                .action,
            WafAction::Allow
        );
        let decision =
            engine.inspect_body_chunk(&req("/upload", None, &headers), second, true, &mut state);
        assert_eq!(
            decision.action,
            WafAction::Allow,
            "a split binary file part must not be inspected as text: {decision:?}"
        );
    }

    #[test]
    fn body_regex_uses_bytes_without_lossy_utf8() {
        let mut input = base_input();
        input.limits.max_body_bytes = 1024;
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-BODY-FFFD".into(),
            enabled: true,
            phases: vec![WafPhase::RequestBodyChunk],
            target: MatchTarget::Body,
            pattern: "\\x{FFFD}".into(),
            operator: MatchOperator::Regex,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut state = BodyInspectionState::default();
        let decision =
            engine.inspect_body_chunk(&req("/", None, &headers), &[0xff], true, &mut state);
        assert_eq!(
            decision.action,
            WafAction::Allow,
            "invalid UTF-8 must not be rewritten to U+FFFD and match"
        );
    }

    #[test]
    fn body_rule_matches_pattern_split_across_reads() {
        let mut input = base_input();
        input.limits.max_body_bytes = 1024;
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-SPLIT".into(),
            enabled: true,
            phases: vec![WafPhase::RequestBodyChunk],
            target: MatchTarget::Body,
            pattern: "/admin/secret".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let request = req("/", None, &headers);
        let mut state = BodyInspectionState::default();
        let first = engine.inspect_body_chunk(&request, b"xx/admin/se", false, &mut state);
        assert_eq!(first.action, WafAction::Allow);
        let second = engine.inspect_body_chunk(&request, b"cret/yy", true, &mut state);
        assert_eq!(
            second.action,
            WafAction::Block,
            "a body match split across reads must not be lost"
        );
    }

    #[test]
    fn body_limit_reports_truncated_and_blocks_under_block_policy() {
        let mut input = base_input();
        input.limits.max_body_bytes = 8;
        input.limits.on_limit = OnInspectionLimit::Block;
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-LATE".into(),
            enabled: true,
            phases: vec![WafPhase::RequestBodyChunk],
            target: MatchTarget::Body,
            pattern: "late".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let request = req("/", None, &headers);
        let mut state = BodyInspectionState::default();
        let decision = engine.inspect_body_chunk(&request, b"0123456789late", true, &mut state);
        assert_eq!(decision.action, WafAction::Block);
        assert!(decision.inspection_truncated);
        assert!(state.limit_applied);
    }

    #[test]
    fn monitor_mode_keeps_limit_observable_but_non_blocking() {
        let mut input = base_input();
        input.mode = WafMode::Monitor;
        input.limits.max_body_bytes = 8;
        input.limits.on_limit = OnInspectionLimit::Block;
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut state = BodyInspectionState::default();
        let decision =
            engine.inspect_body_chunk(&req("/", None, &headers), b"0123456789", true, &mut state);
        assert!(!decision.is_blocking());
        assert_eq!(decision.action, WafAction::Log);
        assert!(decision.inspection_truncated);
        assert!(state.limit_applied);
    }

    #[test]
    fn operator_regex_matches_bounded_pattern() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-REGEX-ADMIN".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Path,
            pattern: "^/admin/[0-9]+$".into(),
            operator: MatchOperator::Regex,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/admin/42", None, &headers))
                .action,
            WafAction::Block
        );
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/admin/x", None, &headers))
                .action,
            WafAction::Allow
        );
    }

    #[test]
    fn invalid_regex_is_rejected_at_compile() {
        let mut input = base_input();
        input.rulesets[0].rules[0].operator = MatchOperator::Regex;
        input.rulesets[0].rules[0].pattern = "[unclosed".into();
        assert!(matches!(
            NativeWafEngine::compile(input),
            Err(CompileError::InvalidRegexPattern(_, _))
        ));
    }

    #[test]
    fn operators_equals_begins_ends_and_ipmatch() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-EQUALS".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("x-mode".into()),
                pattern: "exact".into(),
                operator: MatchOperator::Equals,
                action: WafAction::Block,
            },
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-BEGINS".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("x-prefix".into()),
                pattern: "api-".into(),
                operator: MatchOperator::BeginsWith,
                action: WafAction::Block,
            },
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-ENDS".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("x-suffix".into()),
                pattern: ".json".into(),
                operator: MatchOperator::EndsWith,
                action: WafAction::Block,
            },
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-IPMATCH".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("x-real-ip".into()),
                pattern: "10.0.0.0/8, 192.0.2.10".into(),
                operator: MatchOperator::IpMatch,
                action: WafAction::Block,
            },
        ];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = MapHeaders::from_pairs(&[
            ("x-mode", "exact"),
            ("x-prefix", "api-v1"),
            ("x-suffix", "doc.json"),
            ("x-real-ip", "10.1.2.3"),
        ]);
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/", None, &headers))
                .action,
            WafAction::Block
        );
        let clean = MapHeaders::from_pairs(&[
            ("x-mode", "exactly"),
            ("x-prefix", "web-api"),
            ("x-suffix", "doc.xml"),
            ("x-real-ip", "203.0.113.5"),
        ]);
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/", None, &clean))
                .action,
            WafAction::Allow
        );
    }

    /// FIX-03 (BUG-03): custom `pattern` is a literal substring, not a regex.
    /// The documentation and the engine must agree; regex metacharacters are
    /// matched literally.
    #[test]
    fn custom_pattern_is_literal_not_regex() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![RuleInput {
            scope: Default::default(),
            response_override: None,
            id: "EXY-LITERAL-DOT".into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Path,
            pattern: "a.c".into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/a.c", None, &headers))
                .action,
            WafAction::Block,
            "literal a.c must match the same three characters"
        );
        assert_eq!(
            engine
                .inspect(WafPhase::RequestHeaders, &req("/abc", None, &headers))
                .action,
            WafAction::Allow,
            "a.c is not a regex: it must not match abc"
        );
    }

    /// FIX-02 precedence: evaluation is source-ordered. A block that already
    /// matched before the allow rule is not retroactively forgiven; an `allow`
    /// only stops the rules that follow it.
    #[test]
    fn block_before_allow_is_not_forgiven() {
        let mut input = base_input();
        input.rulesets[0].rules = vec![
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-BLOCK-US".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Country,
                pattern: "US".into(),
                operator: MatchOperator::Contains,
                action: WafAction::Block,
            },
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "EXY-ALLOW-US-LINUX".into(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Header("user-agent".into()),
                pattern: "Linux".into(),
                operator: MatchOperator::Contains,
                action: WafAction::Allow,
            },
        ];
        let engine = NativeWafEngine::compile(input).unwrap();
        let linux = MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (X11; Linux x86_64)")]);
        let mut request = req("/", None, &linux);
        request.country = Some("US");
        let decision = engine.inspect(WafPhase::RequestHeaders, &request);
        assert_eq!(
            decision.action,
            WafAction::Block,
            "a block evaluated before the allow rule stays"
        );
    }
    // ------------------------------------------------------------------
    // FIX-02 cross-phase exemption, FIX-04 phases, FIX-05 GeoIP carry.
    // ------------------------------------------------------------------

    fn ruleset(id: &str, rules: Vec<RuleInput>) -> RulesetInput {
        RulesetInput {
            id: id.into(),
            enabled: true,
            rules,
        }
    }

    fn rule(
        id: &str,
        phases: Vec<WafPhase>,
        target: MatchTarget,
        pattern: &str,
        action: WafAction,
    ) -> RuleInput {
        RuleInput {
            scope: Default::default(),
            response_override: None,
            id: id.into(),
            enabled: true,
            phases,
            target,
            pattern: pattern.into(),
            operator: MatchOperator::Contains,
            action,
        }
    }

    /// FIX-02: an `allow` in the header phase exempts the same ruleset's later
    /// body-phase rules for the same request, but never another ruleset's rules.
    #[test]
    fn allow_in_header_phase_exempts_same_ruleset_in_body_phase_only() {
        let mut input = base_input();
        input.limits.max_body_bytes = 1024;
        input.rulesets = vec![
            ruleset(
                "geo-policy",
                vec![
                    rule(
                        "EXY-ALLOW-LINUX",
                        vec![WafPhase::RequestHeaders],
                        MatchTarget::Header("user-agent".into()),
                        "Linux",
                        WafAction::Allow,
                    ),
                    rule(
                        "EXY-SAME-RULESET-BODY",
                        vec![WafPhase::RequestBodyChunk],
                        MatchTarget::Body,
                        "EVIL",
                        WafAction::Block,
                    ),
                ],
            ),
            ruleset(
                "other-policy",
                vec![rule(
                    "EXY-OTHER-RULESET-BODY",
                    vec![WafPhase::RequestBodyChunk],
                    MatchTarget::Body,
                    "EVIL",
                    WafAction::Block,
                )],
            ),
        ];
        let engine = NativeWafEngine::compile(input).unwrap();
        let linux = MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (X11; Linux x86_64)")]);
        let request = req("/", None, &linux);
        let mut transaction = WafTransactionState::default();
        let header =
            engine.inspect_with_state(WafPhase::RequestHeaders, &request, &mut transaction);
        assert_eq!(header.action, WafAction::Allow);
        assert_eq!(transaction.exempted_rulesets(), ["geo-policy"]);

        let mut body_state = BodyInspectionState::default();
        let body = engine.inspect_body_chunk_with_state(
            &request,
            b"xxEVILyy",
            true,
            &mut body_state,
            &mut transaction,
        );
        assert_eq!(body.action, WafAction::Block);
        assert!(
            body.violations
                .iter()
                .any(|v| v.rule_id.as_str() == "EXY-OTHER-RULESET-BODY"),
            "other rulesets are never exempted: {body:?}"
        );
        assert!(
            body.violations
                .iter()
                .all(|v| v.rule_id.as_str() != "EXY-SAME-RULESET-BODY"),
            "same-ruleset body rule must be exempted: {body:?}"
        );
    }

    /// FIX-02: same-phase `allow` only stops the rest of its own ruleset; a
    /// later ruleset still runs (the old behavior stopped every ruleset).
    #[test]
    fn allow_in_one_ruleset_does_not_stop_other_rulesets_in_same_phase() {
        let mut input = base_input();
        input.rulesets = vec![
            ruleset(
                "first",
                vec![rule(
                    "EXY-ALLOW",
                    vec![WafPhase::RequestHeaders],
                    MatchTarget::Path,
                    "/ok",
                    WafAction::Allow,
                )],
            ),
            ruleset(
                "second",
                vec![rule(
                    "EXY-BLOCK",
                    vec![WafPhase::RequestHeaders],
                    MatchTarget::Path,
                    "/ok",
                    WafAction::Block,
                )],
            ),
        ];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut transaction = WafTransactionState::default();
        let decision = engine.inspect_with_state(
            WafPhase::RequestHeaders,
            &req("/ok", None, &headers),
            &mut transaction,
        );
        assert_eq!(
            decision.action,
            WafAction::Block,
            "allow only exempts its own ruleset: {decision:?}"
        );
        assert_eq!(decision.violations[0].rule_id.as_str(), "EXY-BLOCK");
    }

    /// FIX-02: the exemption is transaction-scoped. A second request uses a
    /// fresh transaction, so a keepalive connection cannot inherit the first
    /// request's exemption (or leak its GeoIP context).
    #[test]
    fn allow_exemption_does_not_leak_to_next_request() {
        let mut input = base_input();
        input.limits.max_body_bytes = 1024;
        input.rulesets = vec![ruleset(
            "geo-policy",
            vec![
                rule(
                    "EXY-ALLOW-LINUX",
                    vec![WafPhase::RequestHeaders],
                    MatchTarget::Header("user-agent".into()),
                    "Linux",
                    WafAction::Allow,
                ),
                rule(
                    "EXY-BODY-EVIL",
                    vec![WafPhase::RequestBodyChunk],
                    MatchTarget::Body,
                    "EVIL",
                    WafAction::Block,
                ),
            ],
        )];
        let engine = NativeWafEngine::compile(input).unwrap();
        let linux = MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (X11; Linux x86_64)")]);
        let mut first = WafTransactionState::default();
        assert_eq!(
            engine
                .inspect_with_state(
                    WafPhase::RequestHeaders,
                    &req("/", None, &linux),
                    &mut first
                )
                .action,
            WafAction::Allow
        );
        assert!(first.is_ruleset_exempt("geo-policy"));

        // Second request on the same engine/connection: fresh transaction.
        let windows = MapHeaders::from_pairs(&[("user-agent", "Mozilla/5.0 (Windows NT 10.0)")]);
        let mut second = WafTransactionState::default();
        let header = engine.inspect_with_state(
            WafPhase::RequestHeaders,
            &req("/", None, &windows),
            &mut second,
        );
        assert_eq!(header.action, WafAction::Allow, "allow rule does not match");
        assert!(!second.is_ruleset_exempt("geo-policy"));
        let mut body_state = BodyInspectionState::default();
        let body = engine.inspect_body_chunk_with_state(
            &req("/", None, &windows),
            b"EVIL",
            true,
            &mut body_state,
            &mut second,
        );
        assert_eq!(
            body.action,
            WafAction::Block,
            "the second request must not inherit the first request's exemption: {body:?}"
        );
    }

    /// FIX-05: the response phase reads the country carried in the transaction;
    /// it never re-resolves GeoIP and never borrows another request's context.
    #[test]
    fn response_phase_country_uses_carried_context() {
        let mut input = base_input();
        input.rulesets = vec![ruleset(
            "geo-response",
            vec![rule(
                "EXY-RESPONSE-BLOCK-US",
                vec![WafPhase::ResponseHeaders],
                MatchTarget::Country,
                "US",
                WafAction::Block,
            )],
        )];
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let request = req("/", None, &headers);
        let response = WafResponse {
            status: 200,
            headers: &headers,
            body: None,
        };

        let mut us = WafTransactionState::default();
        us.set_geo(WafGeoContext::resolved(Some("US"), Some("NA")));
        assert_eq!(
            engine
                .inspect_response_with_state(
                    WafPhase::ResponseHeaders,
                    &request,
                    &response,
                    &mut us
                )
                .action,
            WafAction::Block
        );

        let mut es = WafTransactionState::default();
        es.set_geo(WafGeoContext::resolved(Some("ES"), Some("EU")));
        assert_eq!(
            engine
                .inspect_response_with_state(
                    WafPhase::ResponseHeaders,
                    &request,
                    &response,
                    &mut es
                )
                .action,
            WafAction::Allow
        );

        // Absent context must not be a silent allow: the decision carries an
        // explicit evidence hit (Log) even though it is not blocking.
        let mut absent = WafTransactionState::default();
        let decision = engine.inspect_response_with_state(
            WafPhase::ResponseHeaders,
            &request,
            &response,
            &mut absent,
        );
        assert!(!decision.is_blocking());
        assert_eq!(decision.action, WafAction::Log);
        assert!(
            decision
                .violations
                .iter()
                .any(|v| v.rule_id.as_str() == RULE_ID_GEOIP_CONTEXT_UNAVAILABLE),
            "absent GeoIP context must be visible: {decision:?}"
        );
    }

    /// FIX-04: `response_headers` native rules see the real status and response
    /// headers; `response_body_chunk` sees the real body window.
    #[test]
    fn response_phases_match_status_headers_and_body() {
        let mut input = base_input();
        input.rulesets = vec![ruleset(
            "response",
            vec![
                rule(
                    "EXY-STATUS-500",
                    vec![WafPhase::ResponseHeaders],
                    MatchTarget::Status,
                    "500",
                    WafAction::Block,
                ),
                rule(
                    "EXY-RESPONSE-HEADER",
                    vec![WafPhase::ResponseHeaders],
                    MatchTarget::ResponseHeader("server".into()),
                    "leaky",
                    WafAction::Block,
                ),
                rule(
                    "EXY-RESPONSE-BODY",
                    vec![WafPhase::ResponseBodyChunk],
                    MatchTarget::ResponseBody,
                    "stack trace",
                    WafAction::Block,
                ),
            ],
        )];
        let engine = NativeWafEngine::compile(input).unwrap();
        let request_headers = EmptyHeaders;
        let request = req("/", None, &request_headers);

        let ok_headers = EmptyHeaders;
        let ok = WafResponse {
            status: 200,
            headers: &ok_headers,
            body: None,
        };
        let mut txn = WafTransactionState::default();
        assert_eq!(
            engine
                .inspect_response_with_state(WafPhase::ResponseHeaders, &request, &ok, &mut txn)
                .action,
            WafAction::Allow
        );

        let error_headers = EmptyHeaders;
        let error = WafResponse {
            status: 500,
            headers: &error_headers,
            body: None,
        };
        let mut txn = WafTransactionState::default();
        let decision = engine.inspect_response_with_state(
            WafPhase::ResponseHeaders,
            &request,
            &error,
            &mut txn,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert_eq!(decision.violations[0].rule_id.as_str(), "EXY-STATUS-500");

        let leaked = MapHeaders::from_pairs(&[("server", "leaky/1.0")]);
        let response = WafResponse {
            status: 200,
            headers: &leaked,
            body: None,
        };
        let mut txn = WafTransactionState::default();
        let decision = engine.inspect_response_with_state(
            WafPhase::ResponseHeaders,
            &request,
            &response,
            &mut txn,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert_eq!(
            decision.violations[0].rule_id.as_str(),
            "EXY-RESPONSE-HEADER"
        );

        let body_headers = EmptyHeaders;
        let body_response = WafResponse {
            status: 200,
            headers: &body_headers,
            body: Some(b"oops: stack trace follows"),
        };
        let mut txn = WafTransactionState::default();
        let decision = engine.inspect_response_with_state(
            WafPhase::ResponseBodyChunk,
            &request,
            &body_response,
            &mut txn,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert_eq!(decision.violations[0].rule_id.as_str(), "EXY-RESPONSE-BODY");

        // The body rule is not evaluated in the headers phase.
        let mut txn = WafTransactionState::default();
        assert_eq!(
            engine
                .inspect_response_with_state(
                    WafPhase::ResponseHeaders,
                    &request,
                    &body_response,
                    &mut txn
                )
                .action,
            WafAction::Allow
        );
    }

    /// FIX-02/FIX-04: an `allow` in `response_headers` exempts its own ruleset's
    /// later response-body rules but not another ruleset's body rule.
    #[test]
    fn response_allow_exempts_same_ruleset_body_phase() {
        let mut input = base_input();
        input.rulesets = vec![
            ruleset(
                "first",
                vec![
                    rule(
                        "EXY-ALLOW-RESPONSE",
                        vec![WafPhase::ResponseHeaders],
                        MatchTarget::Status,
                        "200",
                        WafAction::Allow,
                    ),
                    rule(
                        "EXY-FIRST-BODY",
                        vec![WafPhase::ResponseBodyChunk],
                        MatchTarget::ResponseBody,
                        "weird",
                        WafAction::Block,
                    ),
                ],
            ),
            ruleset(
                "second",
                vec![rule(
                    "EXY-SECOND-BODY",
                    vec![WafPhase::ResponseBodyChunk],
                    MatchTarget::ResponseBody,
                    "weird",
                    WafAction::Block,
                )],
            ),
        ];
        let engine = NativeWafEngine::compile(input).unwrap();
        let request_headers = EmptyHeaders;
        let request = req("/", None, &request_headers);
        let response_headers = EmptyHeaders;
        let headers_response = WafResponse {
            status: 200,
            headers: &response_headers,
            body: None,
        };
        let mut txn = WafTransactionState::default();
        assert_eq!(
            engine
                .inspect_response_with_state(
                    WafPhase::ResponseHeaders,
                    &request,
                    &headers_response,
                    &mut txn
                )
                .action,
            WafAction::Allow
        );
        assert!(txn.is_ruleset_exempt("first"));

        let body_response = WafResponse {
            status: 200,
            headers: &response_headers,
            body: Some(b"weird body"),
        };
        let decision = engine.inspect_response_with_state(
            WafPhase::ResponseBodyChunk,
            &request,
            &body_response,
            &mut txn,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert_eq!(decision.violations[0].rule_id.as_str(), "EXY-SECOND-BODY");
        assert!(decision
            .violations
            .iter()
            .all(|v| v.rule_id.as_str() != "EXY-FIRST-BODY"));
    }

    /// FIX-04: `connection` rules run with connection context (peer + GeoIP).
    #[test]
    fn connection_phase_rules_use_peer_and_country() {
        let mut input = base_input();
        input.rulesets = vec![ruleset(
            "conn",
            vec![
                rule(
                    "EXY-CONN-IP",
                    vec![WafPhase::Connection],
                    MatchTarget::ClientIp,
                    "127.0.0.0/8",
                    WafAction::Block,
                ),
                rule(
                    "EXY-CONN-COUNTRY",
                    vec![WafPhase::Connection],
                    MatchTarget::Country,
                    "US",
                    WafAction::Block,
                ),
            ],
        )];
        input.rulesets[0].rules[0].operator = MatchOperator::IpMatch;
        let engine = NativeWafEngine::compile(input).unwrap();
        let headers = EmptyHeaders;
        let mut txn = WafTransactionState::default();
        let decision =
            engine.inspect_with_state(WafPhase::Connection, &req("/", None, &headers), &mut txn);
        assert_eq!(decision.action, WafAction::Block);
        assert!(decision
            .violations
            .iter()
            .any(|v| v.rule_id.as_str() == "EXY-CONN-IP"));

        let mut txn = WafTransactionState::default();
        txn.set_geo(WafGeoContext::resolved(Some("US"), Some("NA")));
        let mut request = req("/", None, &headers);
        request.client_ip = "198.51.100.7".parse().unwrap();
        let decision = engine.inspect_with_state(WafPhase::Connection, &request, &mut txn);
        assert_eq!(decision.action, WafAction::Block);
        assert!(decision
            .violations
            .iter()
            .any(|v| v.rule_id.as_str() == "EXY-CONN-COUNTRY"));

        let mut txn = WafTransactionState::default();
        let mut clean = req("/", None, &headers);
        clean.client_ip = "198.51.100.7".parse().unwrap();
        let decision = engine.inspect_with_state(WafPhase::Connection, &clean, &mut txn);
        assert!(!decision.is_blocking());
        assert!(
            decision
                .violations
                .iter()
                .any(|v| v.rule_id.as_str() == RULE_ID_GEOIP_CONTEXT_UNAVAILABLE),
            "a connection country rule without GeoIP context must be observable: {decision:?}"
        );
    }

    #[test]
    fn snapshot_reports_connection_and_response_native_rules() {
        let mut input = base_input();
        input.rulesets = vec![ruleset(
            "native-phases",
            vec![
                rule(
                    "CONN",
                    vec![WafPhase::Connection],
                    MatchTarget::ClientIp,
                    "127.0.0.0/8",
                    WafAction::Block,
                ),
                rule(
                    "RESP",
                    vec![WafPhase::ResponseHeaders],
                    MatchTarget::Status,
                    "500",
                    WafAction::Block,
                ),
            ],
        )];
        input.rulesets[0].rules[0].operator = MatchOperator::IpMatch;
        let engine = NativeWafEngine::compile(input).unwrap();
        assert!(engine.inspects_connection());
        assert!(engine.inspects_responses());
        assert!(!engine.inspects_response_body());
    }
}
