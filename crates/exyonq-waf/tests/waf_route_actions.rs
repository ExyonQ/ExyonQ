//! 2026-12-27 — native route/vhost scope and terminal response overrides.

use exyonq_waf::{
    FixedWafEngine, MatchOperator, MatchTarget, RuleInput, RuleScope, RulesetInput, WafCompileInput,
};
use exyonq_waf_api::{
    BodyInspectionState, InspectionLimits, OnInspectionLimit, WafAction, WafEngine, WafMode,
    WafPhase, WafRequest, WafResponse, WafResponseOverride, WafTransactionState,
};

#[allow(clippy::too_many_arguments)]
fn rule(
    id: &str,
    phase: WafPhase,
    target: MatchTarget,
    pattern: &str,
    operator: MatchOperator,
    action: WafAction,
    scope: RuleScope,
    response_override: Option<WafResponseOverride>,
) -> RuleInput {
    RuleInput {
        id: id.into(),
        enabled: true,
        phases: vec![phase],
        target,
        pattern: pattern.into(),
        operator,
        action,
        scope,
        response_override,
    }
}

fn scope(hosts: &[&str], routes: &[&str]) -> RuleScope {
    RuleScope {
        hosts: hosts.iter().map(|s| s.to_string()).collect(),
        routes: routes.iter().map(|s| s.to_string()).collect(),
    }
}

fn compile(rules: Vec<RuleInput>, mode: WafMode) -> FixedWafEngine {
    let input = WafCompileInput {
        mode,
        limits: InspectionLimits {
            max_body_bytes: 4096,
            on_limit: OnInspectionLimit::Block,
        },
        rulesets: vec![RulesetInput {
            id: "scoped".into(),
            enabled: true,
            rules,
        }],
        ..WafCompileInput::default()
    };
    FixedWafEngine::compile(input).expect("test snapshot compiles")
}

fn request<'a>(
    method: &'a str,
    host: Option<&'a str>,
    path: &'a str,
    route_id: Option<&'a str>,
    headers: &'a exyonq_waf::MapHeaders,
) -> WafRequest<'a> {
    WafRequest {
        method,
        host,
        path,
        query: None,
        headers,
        client_ip: "127.0.0.1".parse().expect("ip"),
        route_id,
        country: None,
    }
}

fn inspect(engine: &FixedWafEngine, req: &WafRequest<'_>) -> exyonq_waf_api::WafDecision {
    engine.inspect_with_state(
        WafPhase::RequestHeaders,
        req,
        &mut WafTransactionState::default(),
    )
}

#[test]
fn route_and_host_scope_limit_only_their_native_rules() {
    let engine = compile(
        vec![
            rule(
                "admin-allow",
                WafPhase::RequestHeaders,
                MatchTarget::Path,
                "/allow",
                MatchOperator::Contains,
                WafAction::Allow,
                scope(&[], &["admin"]),
                None,
            ),
            rule(
                "admin-secret",
                WafPhase::RequestHeaders,
                MatchTarget::Path,
                "secret",
                MatchOperator::Contains,
                WafAction::Block,
                scope(&[], &["admin"]),
                None,
            ),
            rule(
                "host-b-only",
                WafPhase::RequestHeaders,
                MatchTarget::Path,
                "hostonly",
                MatchOperator::Contains,
                WafAction::Block,
                scope(&["b.test"], &[]),
                None,
            ),
            rule(
                "global",
                WafPhase::RequestHeaders,
                MatchTarget::Path,
                "global",
                MatchOperator::Contains,
                WafAction::Block,
                RuleScope::default(),
                None,
            ),
        ],
        WafMode::Block,
    );
    let headers = exyonq_waf::MapHeaders::default();
    let admin_secret = request("GET", Some("a.test"), "/secret", Some("admin"), &headers);
    assert_eq!(inspect(&engine, &admin_secret).action, WafAction::Block);
    assert_eq!(
        inspect(&engine, &admin_secret).violations[0]
            .rule_id
            .as_str(),
        "admin-secret"
    );
    // Same path on the neighbouring route: the route-scoped rule does not apply.
    let public_secret = inspect(
        &engine,
        &request("GET", Some("a.test"), "/secret", Some("public"), &headers),
    );
    assert!(!public_secret.is_blocking());
    assert!(public_secret
        .violations
        .iter()
        .all(|v| v.rule_id.as_str() != "admin-secret"));
    // A request without an effective route cannot match route-scoped rules.
    let no_route = inspect(
        &engine,
        &request("GET", Some("a.test"), "/secret", None, &headers),
    );
    assert!(!no_route.is_blocking());
    assert!(no_route
        .violations
        .iter()
        .all(|v| v.rule_id.as_str() != "admin-secret"));
    // `allow` in the same ruleset still exempts later rules of that ruleset.
    let allow = inspect(
        &engine,
        &request(
            "GET",
            Some("a.test"),
            "/allow/secret",
            Some("admin"),
            &headers,
        ),
    );
    assert!(!allow.is_blocking());
    assert!(allow
        .violations
        .iter()
        .any(|v| v.rule_id.as_str() == "admin-allow"));
    // Host scope is exact/case-insensitive and does not affect other hosts.
    let host_b = request("GET", Some("B.TEST"), "/hostonly", Some("admin"), &headers);
    assert_eq!(inspect(&engine, &host_b).action, WafAction::Block);
    let host_a = inspect(
        &engine,
        &request("GET", Some("a.test"), "/hostonly", Some("admin"), &headers),
    );
    assert!(!host_a.is_blocking());
    // Global rule applies everywhere.
    let global = request("GET", Some("x.test"), "/global", Some("public"), &headers);
    assert_eq!(inspect(&engine, &global).action, WafAction::Block);
}

#[test]
fn scope_and_override_survive_body_and_response_phases() {
    let engine = compile(
        vec![
            rule(
                "body-route",
                WafPhase::RequestBodyComplete,
                MatchTarget::Body,
                "evil",
                MatchOperator::Contains,
                WafAction::Block,
                scope(&["b.test"], &["admin"]),
                Some(WafResponseOverride::Redirect {
                    status: 307,
                    location: "/moved".into(),
                }),
            ),
            rule(
                "resp-status",
                WafPhase::ResponseHeaders,
                MatchTarget::Status,
                "200",
                MatchOperator::Equals,
                WafAction::Block,
                scope(&[], &["admin"]),
                Some(WafResponseOverride::Status(451)),
            ),
        ],
        WafMode::Block,
    );
    let headers = exyonq_waf::MapHeaders::default();
    let req_ok = request("POST", Some("b.test"), "/submit", Some("admin"), &headers);
    let mut tx = WafTransactionState::default();
    let mut body_state = BodyInspectionState::default();
    let body_decision = engine.inspect_body_chunk_with_state(
        &req_ok,
        b"this is evil",
        true,
        &mut body_state,
        &mut tx,
    );
    assert_eq!(body_decision.action, WafAction::Block);
    assert_eq!(
        body_decision.violations[0].response_override,
        Some(WafResponseOverride::Redirect {
            status: 307,
            location: "/moved".into()
        })
    );
    // Neighbouring route: the body rule is scoped out even with the same body.
    let req_other = request("POST", Some("b.test"), "/submit", Some("public"), &headers);
    let mut tx2 = WafTransactionState::default();
    let mut body_state2 = BodyInspectionState::default();
    let body_decision2 = engine.inspect_body_chunk_with_state(
        &req_other,
        b"this is evil",
        true,
        &mut body_state2,
        &mut tx2,
    );
    assert_eq!(body_decision2.action, WafAction::Allow);

    let response = WafResponse {
        status: 200,
        headers: &headers,
        body: Some(b"ok"),
    };
    let mut rt = WafTransactionState::default();
    let resp_decision =
        engine.inspect_response_with_state(WafPhase::ResponseHeaders, &req_ok, &response, &mut rt);
    assert_eq!(resp_decision.action, WafAction::Block);
    assert_eq!(
        resp_decision.violations[0].response_override,
        Some(WafResponseOverride::Status(451))
    );
    let resp_other = engine.inspect_response_with_state(
        WafPhase::ResponseHeaders,
        &req_other,
        &response,
        &mut WafTransactionState::default(),
    );
    assert_eq!(resp_other.action, WafAction::Allow);
}

#[test]
fn monitor_mode_never_returns_a_blocking_override() {
    let engine = compile(
        vec![rule(
            "redirect",
            WafPhase::RequestHeaders,
            MatchTarget::Path,
            "/go",
            MatchOperator::Contains,
            WafAction::Block,
            RuleScope::default(),
            Some(WafResponseOverride::Redirect {
                status: 302,
                location: "/next".into(),
            }),
        )],
        WafMode::Monitor,
    );
    let headers = exyonq_waf::MapHeaders::default();
    let req = request("GET", Some("a.test"), "/go", Some("site"), &headers);
    let d = inspect(&engine, &req);
    assert!(!d.is_blocking());
}
