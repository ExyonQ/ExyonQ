#![no_main]

//! WAF evaluator: native rule matching, body inspection and response phases.
//! A fixed compiled snapshot is built once; libFuzzer varies request bytes.
//! Invariants: NO_PANIC, bounded input, no filesystem/network access.

use exyonq_waf::{
    FixedWafEngine, MapHeaders, MatchOperator, MatchTarget, RuleInput, RuleScope, RulesetInput,
    WafCompileInput,
};
use exyonq_waf_api::{
    BodyInspectionState, InspectionLimits, OnInspectionLimit, WafAction, WafEngine, WafMode,
    WafPhase, WafRequest, WafResponse, WafResponseOverride, WafTransactionState,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn engine() -> &'static FixedWafEngine {
    static ENGINE: OnceLock<FixedWafEngine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let rule = |id: &str, phase: WafPhase, target: MatchTarget, pattern: &str, op, action| {
            RuleInput {
                scope: Default::default(),
                response_override: None,
                id: id.to_string(),
                enabled: true,
                phases: vec![phase],
                target,
                pattern: pattern.to_string(),
                operator: op,
                action,
            }
        };
        let scoped = |id: &str, pattern: &str, hosts: &[&str], routes: &[&str], override_action| {
            RuleInput {
                id: id.to_string(),
                enabled: true,
                phases: vec![WafPhase::RequestHeaders],
                target: MatchTarget::Path,
                pattern: pattern.to_string(),
                operator: MatchOperator::Contains,
                action: WafAction::Block,
                scope: RuleScope {
                    hosts: hosts.iter().map(|h| h.to_string()).collect(),
                    routes: routes.iter().map(|r| r.to_string()).collect(),
                },
                response_override: override_action,
            }
        };
        let input = WafCompileInput {
            mode: WafMode::Block,
            limits: InspectionLimits {
                max_body_bytes: 4096,
                on_limit: OnInspectionLimit::Block,
            },
            rulesets: vec![RulesetInput {
                id: "fuzz".into(),
                enabled: true,
                rules: vec![
                    rule("fz-path", WafPhase::RequestHeaders, MatchTarget::Path, "fuzz", MatchOperator::Contains, WafAction::Block),
                    rule("fz-path-allow", WafPhase::RequestHeaders, MatchTarget::Path, "/allow", MatchOperator::Contains, WafAction::Allow),
                    rule("fz-path-re", WafPhase::RequestHeaders, MatchTarget::Path, "(?i)admin[0-9]+", MatchOperator::Regex, WafAction::Block),
                    rule("fz-query", WafPhase::RequestHeaders, MatchTarget::Query, "a+b", MatchOperator::Regex, WafAction::Block),
                    rule("fz-ua", WafPhase::RequestHeaders, MatchTarget::Header("user-agent".into()), "evil", MatchOperator::BeginsWith, WafAction::Log),
                    rule("fz-body", WafPhase::RequestBodyChunk, MatchTarget::Body, "select", MatchOperator::Contains, WafAction::Block),
                    rule("fz-resp-status", WafPhase::ResponseHeaders, MatchTarget::Status, "500", MatchOperator::Equals, WafAction::Log),
                    rule("fz-resp-hdr", WafPhase::ResponseHeaders, MatchTarget::ResponseHeader("x-fuzz".into()), "bad", MatchOperator::Contains, WafAction::Block),
                    rule("fz-resp-body", WafPhase::ResponseBodyChunk, MatchTarget::ResponseBody, "leak", MatchOperator::Contains, WafAction::Block),
                    scoped("fz-scope-redirect", "/scope-go", &[], &["admin"], Some(WafResponseOverride::Redirect { status: 302, location: "/next".into() })),
                    scoped("fz-scope-close", "/scope-close", &[], &["admin"], Some(WafResponseOverride::Close)),
                    scoped("fz-scope-status", "/scope-status", &[], &[], Some(WafResponseOverride::Status(418))),
                    scoped("fz-host-scope", "/scope-host", &["a.test"], &[], None),
                ],
            }],
            ..WafCompileInput::default()
        };
        FixedWafEngine::compile(input).expect("fixed fuzz snapshot compiles")
    })
}

fn text(bytes: &[u8], max: usize) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).into_owned()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let mut parts = data.splitn(6, |b| *b == 0);
    let method = text(parts.next().unwrap_or(b"GET"), 16);
    let path = text(parts.next().unwrap_or(b"/"), 1024);
    let query = text(parts.next().unwrap_or(b""), 1024);
    let user_agent = text(parts.next().unwrap_or(b""), 512);
    let resp_value = text(parts.next().unwrap_or(b""), 512);
    let body = parts.next().unwrap_or(b"");

    let headers = MapHeaders::from_pairs(&[("user-agent", user_agent.as_str())]);
    let response_headers = MapHeaders::from_pairs(&[("x-fuzz", resp_value.as_str())]);
    // Derive scope inputs from fuzz bytes so route/host matching is exercised.
    let (host, route_id) = match data.first().copied().unwrap_or(0) % 4 {
        0 => ("a.test", "admin"),
        1 => ("b.test", "admin"),
        2 => ("a.test", "public"),
        _ => ("b.test", "public"),
    };
    let req = WafRequest {
        method: method.as_str(),
        host: Some(host),
        path: path.as_str(),
        query: if query.is_empty() { None } else { Some(query.as_str()) },
        headers: &headers,
        client_ip: "127.0.0.1".parse().expect("literal IP"),
        route_id: Some(route_id),
        country: Some("US"),
    };
    let engine = engine();
    let mut transaction = WafTransactionState::default();
    let _ = engine.inspect_with_state(WafPhase::RequestHeaders, &req, &mut transaction);
    let mut body_state = BodyInspectionState::default();
    let _ = engine.inspect_body_chunk_with_state(
        &req,
        body,
        true,
        &mut body_state,
        &mut transaction,
    );
    let resp = WafResponse {
        status: 500,
        headers: &response_headers,
        body: Some(body),
    };
    let _ = engine.inspect_response_with_state(
        WafPhase::ResponseHeaders,
        &req,
        &resp,
        &mut transaction,
    );
    let _ = engine.inspect_response_with_state(
        WafPhase::ResponseBodyChunk,
        &req,
        &resp,
        &mut transaction,
    );
});
