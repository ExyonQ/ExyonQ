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
//! FIX-10 integration tests: verified mTLS identity as a WAF custom-rule
//! target, evaluated by the real compiled engine (no host, no mocks).
//!
//! The request view below is the same contract the host implements: headers
//! are ordinary HTTP headers and the identity comes from
//! `HeaderView::peer_identity`, which in the product is populated only from the
//! verified rustls handshake.

use exyonq_waf::{
    compile_waf, MatchOperator, MatchTarget, NativeWafEngine, RuleInput, RulesetInput,
    WafCompileInput,
};
use exyonq_waf_api::{
    HeaderView, WafAction, WafClientIdentity, WafEngine, WafMode, WafPhase, WafRequest,
};
use std::net::IpAddr;

#[derive(Default)]
struct OwnedIdentity {
    subject: String,
    common_name: Option<String>,
    san_dns: Vec<String>,
    san_ip: Vec<IpAddr>,
    san_email: Vec<String>,
    san_uri: Vec<String>,
    fingerprint_sha256: String,
}

struct View {
    headers: Vec<(String, Vec<u8>)>,
    identity: Option<OwnedIdentity>,
}

impl HeaderView for View {
    fn get(&self, name: &str) -> Option<&[u8]> {
        let want = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == want)
            .map(|(_, v)| v.as_slice())
    }

    fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) {
        for (n, v) in &self.headers {
            f(n.as_bytes(), v);
        }
    }

    fn peer_identity(&self) -> Option<WafClientIdentity<'_>> {
        self.identity.as_ref().map(|id| WafClientIdentity {
            subject: &id.subject,
            common_name: id.common_name.as_deref(),
            san_dns: &id.san_dns,
            san_ip: &id.san_ip,
            san_email: &id.san_email,
            san_uri: &id.san_uri,
            fingerprint_sha256: &id.fingerprint_sha256,
        })
    }
}

fn identity() -> OwnedIdentity {
    OwnedIdentity {
        subject: "CN=allowed-client,O=Acme".into(),
        common_name: Some("allowed-client".into()),
        san_dns: vec!["allowed.svc.example".into()],
        san_ip: vec!["192.0.2.7".parse().unwrap()],
        san_email: vec!["ops@example.test".into()],
        san_uri: vec!["spiffe://acme/allowed".into()],
        fingerprint_sha256: "ab".repeat(32),
    }
}

fn view(identity: Option<OwnedIdentity>) -> View {
    View {
        headers: vec![("host".into(), b"localhost".to_vec())],
        identity,
    }
}

fn request<'a>(headers: &'a View) -> WafRequest<'a> {
    WafRequest {
        country: None,
        method: "GET",
        host: Some("localhost"),
        path: "/",
        query: None,
        headers,
        client_ip: "192.0.2.1".parse().unwrap(),
        route_id: None,
    }
}

fn engine(rules: Vec<(MatchTarget, MatchOperator, &str, WafAction)>) -> NativeWafEngine {
    let rules = rules
        .into_iter()
        .enumerate()
        .map(|(i, (target, operator, pattern, action))| RuleInput {
            scope: Default::default(),
            response_override: None,
            id: format!("f10-{i}"),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target,
            pattern: pattern.to_string(),
            operator,
            action,
        })
        .collect();
    NativeWafEngine::compile(WafCompileInput {
        enabled: true,
        mode: WafMode::Block,
        rulesets: vec![RulesetInput {
            id: "f10".into(),
            enabled: true,
            rules,
        }],
        ..WafCompileInput::default()
    })
    .expect("compile FIX-10 ruleset")
}

fn action_for(engine: &NativeWafEngine, headers: &View) -> WafAction {
    let req = request(headers);
    engine.inspect(WafPhase::RequestHeaders, &req).action
}

#[test]
fn exact_cn_rule_blocks_only_the_named_client() {
    let eng = engine(vec![(
        MatchTarget::TlsCommonName,
        MatchOperator::Equals,
        "blocked-client",
        WafAction::Block,
    )]);
    let mut blocked = identity();
    blocked.common_name = Some("blocked-client".into());
    assert_eq!(action_for(&eng, &view(Some(blocked))), WafAction::Block);
    assert_ne!(action_for(&eng, &view(Some(identity()))), WafAction::Block);
    // No verified certificate: a TLS target is a non-match, never an allow.
    assert_ne!(action_for(&eng, &view(None)), WafAction::Block);
}

#[test]
fn certificate_allow_rule_cannot_be_satisfied_without_an_identity() {
    // The allow rule is what would exempt the client from the blocking path
    // rule. Without a verified certificate it must not match, so the block
    // still applies.
    // Source order matters: the allow rule exempts the rest of the ruleset,
    // and a missing certificate means it never fires.
    let eng = engine(vec![
        (
            MatchTarget::TlsCommonName,
            MatchOperator::Equals,
            "allowed-client",
            WafAction::Allow,
        ),
        (
            MatchTarget::Path,
            MatchOperator::Equals,
            "/",
            WafAction::Block,
        ),
    ]);
    assert_ne!(action_for(&eng, &view(Some(identity()))), WafAction::Block);
    assert_eq!(action_for(&eng, &view(None)), WafAction::Block);
}

#[test]
fn san_subject_and_fingerprint_targets_match() {
    let eng = engine(vec![
        (
            MatchTarget::TlsSan,
            MatchOperator::Contains,
            "svc.example",
            WafAction::Block,
        ),
        (
            MatchTarget::TlsSubject,
            MatchOperator::Contains,
            "O=Acme",
            WafAction::Block,
        ),
        (
            MatchTarget::TlsFingerprint,
            MatchOperator::Equals,
            &"ab".repeat(32),
            WafAction::Block,
        ),
    ]);
    assert_eq!(action_for(&eng, &view(Some(identity()))), WafAction::Block);
    assert_ne!(action_for(&eng, &view(None)), WafAction::Block);
}

#[test]
fn fingerprint_accepts_openssl_separators() {
    let colon = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";
    let eng = engine(vec![(
        MatchTarget::TlsFingerprint,
        MatchOperator::Equals,
        colon,
        WafAction::Block,
    )]);
    assert_eq!(action_for(&eng, &view(Some(identity()))), WafAction::Block);
    let mut other = identity();
    other.fingerprint_sha256 = "cd".repeat(32);
    assert_ne!(action_for(&eng, &view(Some(other))), WafAction::Block);
}

#[test]
fn unsupported_tls_target_combinations_fail_closed() {
    for (target, operator, pattern) in [
        (
            MatchTarget::TlsCommonName,
            MatchOperator::IpMatch,
            "10.0.0.0/8",
        ),
        (MatchTarget::TlsSan, MatchOperator::IpMatch, "10.0.0.0/8"),
        (MatchTarget::TlsFingerprint, MatchOperator::Contains, "ab"),
        (
            MatchTarget::TlsFingerprint,
            MatchOperator::Equals,
            "not-a-fingerprint",
        ),
    ] {
        let result = NativeWafEngine::compile(WafCompileInput {
            enabled: true,
            mode: WafMode::Block,
            rulesets: vec![RulesetInput {
                id: "f10".into(),
                enabled: true,
                rules: vec![RuleInput {
                    scope: Default::default(),
                    response_override: None,
                    id: "bad".into(),
                    enabled: true,
                    phases: vec![WafPhase::RequestHeaders],
                    target: target.clone(),
                    pattern: pattern.into(),
                    operator,
                    action: WafAction::Block,
                }],
            }],
            ..WafCompileInput::default()
        });
        assert!(result.is_err(), "{target:?}/{operator:?} must be rejected");
    }
}

#[test]
fn tls_target_matches_in_request_body_and_response_phases() {
    // Request body phase: the identity is part of the request view.
    let body_engine = NativeWafEngine::compile(WafCompileInput {
        enabled: true,
        mode: WafMode::Block,
        rulesets: vec![RulesetInput {
            id: "f10".into(),
            enabled: true,
            rules: vec![RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "body-tls".into(),
                enabled: true,
                phases: vec![WafPhase::RequestBodyChunk],
                target: MatchTarget::TlsCommonName,
                pattern: "blocked-client".into(),
                operator: MatchOperator::Equals,
                action: WafAction::Block,
            }],
        }],
        ..WafCompileInput::default()
    })
    .expect("body-phase TLS rule compiles");
    let mut blocked = identity();
    blocked.common_name = Some("blocked-client".into());
    let blocked_view = view(Some(blocked));
    let req = request(&blocked_view);
    let mut state = exyonq_waf_api::BodyInspectionState::default();
    assert_eq!(
        body_engine
            .inspect_body_chunk(&req, b"payload", true, &mut state)
            .action,
        WafAction::Block
    );

    // Response header phase: the host forwards the request view.
    let response_engine = NativeWafEngine::compile(WafCompileInput {
        enabled: true,
        mode: WafMode::Block,
        rulesets: vec![RulesetInput {
            id: "f10".into(),
            enabled: true,
            rules: vec![RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "response-tls".into(),
                enabled: true,
                phases: vec![WafPhase::ResponseHeaders],
                target: MatchTarget::TlsCommonName,
                pattern: "allowed-client".into(),
                operator: MatchOperator::Equals,
                action: WafAction::Block,
            }],
        }],
        ..WafCompileInput::default()
    })
    .expect("response-phase TLS rule compiles");
    let response = exyonq_waf_api::WafResponse {
        status: 200,
        headers: &exyonq_waf_api::EmptyHeaders,
        body: None,
    };
    let response_view = view(Some(identity()));
    let req = request(&response_view);
    assert_eq!(
        response_engine
            .inspect_response(WafPhase::ResponseHeaders, &req, &response)
            .action,
        WafAction::Block
    );
    let no_identity = view(None);
    let req = request(&no_identity);
    assert_ne!(
        response_engine
            .inspect_response(WafPhase::ResponseHeaders, &req, &response)
            .action,
        WafAction::Block
    );
}

#[test]
fn tls_target_response_phase_is_supported_and_connection_phase_is_rejected() {
    // Response phases carry the same request view, so a TLS target is valid
    // there (the host wraps the request header view with the connection
    // identity).
    let response_phase = WafCompileInput {
        enabled: true,
        mode: WafMode::Block,
        rulesets: vec![RulesetInput {
            id: "f10".into(),
            enabled: true,
            rules: vec![RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "response-tls".into(),
                enabled: true,
                phases: vec![WafPhase::ResponseHeaders],
                target: MatchTarget::TlsCommonName,
                pattern: "client".into(),
                operator: MatchOperator::Equals,
                action: WafAction::Block,
            }],
        }],
        ..WafCompileInput::default()
    };
    compile_waf(response_phase).expect("response phase keeps the request view");

    // Connection admission has no HTTP request and no identity.
    let connection_phase = WafCompileInput {
        enabled: true,
        mode: WafMode::Block,
        rulesets: vec![RulesetInput {
            id: "f10".into(),
            enabled: true,
            rules: vec![RuleInput {
                scope: Default::default(),
                response_override: None,
                id: "connection-tls".into(),
                enabled: true,
                phases: vec![WafPhase::Connection],
                target: MatchTarget::TlsCommonName,
                pattern: "client".into(),
                operator: MatchOperator::Equals,
                action: WafAction::Block,
            }],
        }],
        ..WafCompileInput::default()
    };
    assert!(
        compile_waf(connection_phase).is_err(),
        "a TLS target at connection admission must fail closed"
    );
}
