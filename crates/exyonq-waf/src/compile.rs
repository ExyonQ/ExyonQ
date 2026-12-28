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

use crate::crs::CrsRulesetInput;
use crate::detect::{compile_detectors, BuiltinDetectorsInput};
use crate::exclusion::CompiledExclusion;
use crate::normalize::NormalizeBudget;
use crate::snapshot::{CompiledChainMember, CompiledCrsRule, CrsMatcher};
use crate::snapshot::{
    CompiledRule, CompiledRuleset, CompiledWafSnapshot, LiteralMatcher, ValueMatcher,
};
use exyonq_waf_api::{
    InspectionLimits, OnInspectionLimit, WafAction, WafMode, WafPhase, WafResponseOverride,
};
use thiserror::Error;

pub use crate::detect::{
    BuiltinDetectorsInput as BuiltinDetectors, DetectorToggle, IpFilterEntry, IpFilterInput,
};

/// Policy when rule compilation fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPolicy {
    /// Reject the entire compile (default / required for product).
    ClosedForInvalidRules,
    /// Drop invalid rules with a diagnostic and keep compiling the rest.
    /// Used by diagnostics/tooling; product configuration stays fail-closed.
    BestEffort,
}

/// Host/path/method/rule exclusion (config shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionInput {
    pub host: Option<String>,
    pub path_prefix: Option<String>,
    pub method: Option<String>,
    pub phases: Vec<WafPhase>,
    pub fields: Vec<String>,
    /// Optional effective-client-IP scope. Empty means every client; entries
    /// are IPs or CIDRs and are matched after IPv4-mapped IPv6 normalization.
    pub client_ips: Vec<String>,
    pub rule_ids: Vec<String>,
}

/// FIX-03 pattern operator for a custom rule. `Contains` is the default so
/// existing literal-substring configurations keep their semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchOperator {
    #[default]
    Contains,
    Regex,
    Equals,
    BeginsWith,
    EndsWith,
    IpMatch,
}

/// Where a literal (WAF2) matcher looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchTarget {
    Path,
    Query,
    Body,
    /// ISO 3166-1 alpha-2 country from the configured offline MMDB.
    Country,
    /// Header name compared case-insensitively.
    Header(String),
    /// Effective client IP after trust-aware resolution (peer by default).
    ClientIp,
    /// Response status code as decimal text (`200`). Response phases only.
    Status,
    /// Response header name compared case-insensitively. Response phases only.
    ResponseHeader(String),
    /// Response body chunk. `response_body_chunk` only.
    ResponseBody,
    /// FIX-10: verified client certificate subject common name.
    TlsCommonName,
    /// FIX-10: any verified client certificate SAN (DNS/e-mail/URI/IP).
    TlsSan,
    /// FIX-10: verified client certificate RFC 4514 subject.
    TlsSubject,
    /// FIX-10: verified client certificate SHA-256 fingerprint (hex).
    TlsFingerprint,
}

impl MatchTarget {
    /// Stable config/diagnostic label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Body => "body",
            Self::Country => "country",
            Self::ClientIp => "client_ip",
            Self::Header(_) => "header",
            Self::Status => "status",
            Self::ResponseHeader(_) => "response_header",
            Self::ResponseBody => "response_body",
            Self::TlsCommonName => "tls_cn",
            Self::TlsSan => "tls_san",
            Self::TlsSubject => "tls_subject",
            Self::TlsFingerprint => "tls_fingerprint",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegexMode {
    Text,
    Bytes,
}

/// Vhost/route scope for one native rule (`hosts` and `routes` are ANDed when
/// both are present; empty means global).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleScope {
    pub hosts: Vec<String>,
    pub routes: Vec<String>,
}

impl RuleScope {
    pub fn is_global(&self) -> bool {
        self.hosts.is_empty() && self.routes.is_empty()
    }

    /// True when this scope applies to `req`. Host comparison is ASCII
    /// case-insensitive; route names are exact. A route-scoped rule never
    /// matches a request without `route_id` (for example connection phase).
    pub fn matches(&self, req: &exyonq_waf_api::WafRequest<'_>) -> bool {
        if let Some(host) = req.host {
            if !self.hosts.is_empty()
                && !self
                    .hosts
                    .iter()
                    .any(|scope| scope.eq_ignore_ascii_case(host))
            {
                return false;
            }
        } else if !self.hosts.is_empty() {
            return false;
        }
        if !self.routes.is_empty()
            && !req
                .route_id
                .is_some_and(|route| self.routes.iter().any(|scope| scope == route))
        {
            return false;
        }
        true
    }
}

/// One rule before compile (literal substring matcher).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInput {
    pub id: String,
    pub enabled: bool,
    pub phases: Vec<WafPhase>,
    pub target: MatchTarget,
    pub pattern: String,
    pub operator: MatchOperator,
    pub action: WafAction,
    pub scope: RuleScope,
    pub response_override: Option<WafResponseOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesetInput {
    pub id: String,
    pub enabled: bool,
    pub rules: Vec<RuleInput>,
}

/// Declarative WAF config compiled into [`CompiledWafSnapshot`].
#[derive(Debug, Clone)]
pub struct WafCompileInput {
    pub enabled: bool,
    pub mode: WafMode,
    pub limits: InspectionLimits,
    pub fail_policy: FailPolicy,
    pub normalize: NormalizeBudget,
    pub builtins: BuiltinDetectorsInput,
    pub rulesets: Vec<RulesetInput>,
    pub exclusions: Vec<ExclusionInput>,
}

impl Default for WafCompileInput {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: WafMode::Monitor,
            limits: InspectionLimits::default(),
            fail_policy: FailPolicy::ClosedForInvalidRules,
            normalize: NormalizeBudget::default(),
            builtins: BuiltinDetectorsInput::default(),
            rulesets: Vec::new(),
            exclusions: Vec::new(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    #[error("invalid rule id (empty)")]
    EmptyRuleId,
    #[error("rule {0}: empty pattern")]
    EmptyPattern(String),
    #[error("rule {0}: no phases")]
    NoPhases(String),
    #[error("rule {0}: header target name is empty")]
    EmptyHeaderName(String),
    #[error("rule {0}: country pattern must be ISO 3166-1 alpha-2 codes separated by | or ,")]
    InvalidCountryPattern(String),
    #[error("rule {0}: tls.fingerprint pattern must be a 64-hex-character SHA-256")]
    InvalidFingerprint(String),
    #[error("ruleset id is empty")]
    EmptyRulesetId,
    #[error("exclusion rule_id is empty")]
    EmptyExclusionRuleId,
    #[error("exclusion client_ip `{0}` is not an IP/CIDR: {1}")]
    InvalidExclusionClientIp(String, String),
    #[error("rule {0}: Challenge/RateLimit reserved for host abuse seam")]
    AbuseActionOnSignatureRule(String),
    #[error("rule {0}: a response override requires action Block")]
    ResponseOverrideWithoutBlock(String),
    #[error("detector compile failed: {0}")]
    Detector(String),
    #[error("rule {0}: invalid regex pattern: {1}")]
    InvalidRegexPattern(String, String),
    #[error("rule {0}: pattern is {1} bytes, maximum is {2}")]
    PatternTooLong(String, usize, usize),
    #[error("rule {0}: regex pattern is {1} bytes, maximum is {2}")]
    RegexPatternTooLong(String, usize, usize),
    #[error("rule {0}: invalid ipmatch pattern: {1}")]
    InvalidIpMatchPattern(String, String),
    #[error("rule {0}: operator {1} is not supported for target {2}")]
    UnsupportedOperator(String, &'static str, &'static str),
    #[error("rule {0}: target `{1}` is not evaluated in phase `{2}`")]
    TargetPhaseMismatch(String, &'static str, &'static str),
    #[error(
        "rule {0}: phase `connection` cannot be combined with request or response phases \
         (connection admission has no request to inspect)"
    )]
    ConnectionPhaseCombined(String),
    #[error(
        "rule {0}: phase `connection` supports only `client_ip` and `country` targets; \
         `{1}` has no value at connection admission"
    )]
    UnsupportedConnectionTarget(String, &'static str),
}

/// Compile input → immutable snapshot. Invalid rules fail closed.
pub fn compile_waf(input: WafCompileInput) -> Result<CompiledWafSnapshot, CompileError> {
    let fail_policy = input.fail_policy;
    let detectors =
        compile_detectors(&input.builtins, input.normalize).map_err(CompileError::Detector)?;

    let mut rulesets = Vec::with_capacity(input.rulesets.len());
    let mut stats = crate::snapshot::CompileStats::default();
    for rs in input.rulesets {
        if rs.id.trim().is_empty() {
            return Err(CompileError::EmptyRulesetId);
        }
        let mut rules = Vec::new();
        for rule in rs.rules {
            match compile_rule(rule) {
                Ok(rule) => {
                    stats.parsed += 1;
                    rules.push(rule);
                }
                Err(err) if fail_policy == FailPolicy::BestEffort => {
                    stats.discarded += 1;
                    stats.diagnostics.push(err.to_string());
                }
                Err(err) => return Err(err),
            }
        }
        rulesets.push(CompiledRuleset {
            id: rs.id,
            enabled: rs.enabled,
            rules,
            crs_rules: Vec::new(),
            inbound_threshold: 0,
            crs_detection_only: false,
            crs_disabled_ids: Vec::new(),
        });
    }

    let mut exclusions = Vec::with_capacity(input.exclusions.len());
    for ex in input.exclusions {
        for id in &ex.rule_ids {
            if id.trim().is_empty() {
                return Err(CompileError::EmptyExclusionRuleId);
            }
        }
        let mut client_ips = Vec::with_capacity(ex.client_ips.len());
        for raw in &ex.client_ips {
            let trimmed = raw.trim();
            let net = trimmed
                .parse::<ipnetwork::IpNetwork>()
                .or_else(|_| {
                    trimmed
                        .parse::<std::net::IpAddr>()
                        .map(ipnetwork::IpNetwork::from)
                })
                .map_err(|err| {
                    CompileError::InvalidExclusionClientIp(trimmed.to_string(), err.to_string())
                })?;
            client_ips.push(net);
        }
        exclusions.push(CompiledExclusion {
            host: ex.host,
            path_prefix: ex.path_prefix,
            method: ex.method,
            phases: ex.phases,
            fields: ex.fields,
            client_ips,
            rule_ids: ex.rule_ids,
        });
    }

    Ok(CompiledWafSnapshot {
        enabled: input.enabled,
        mode: input.mode,
        limits: input.limits,
        detectors,
        rulesets,
        exclusions,
        stats,
    })
}

/// Compile a CRS ruleset into the existing WAF snapshot.
pub fn compile_crs_ruleset(input: CrsRulesetInput) -> Result<CompiledRuleset, CompileError> {
    if input.id.trim().is_empty() {
        return Err(CompileError::EmptyRulesetId);
    }
    let markers = input.markers.clone();
    let mut crs_rules = Vec::with_capacity(input.rules.len());
    for rule in input.rules {
        if rule.id.trim().is_empty() {
            return Err(CompileError::EmptyRuleId);
        }
        if rule.phases.is_empty() {
            return Err(CompileError::NoPhases(rule.id));
        }
        let matcher = CrsMatcher {
            targets: rule.targets.clone(),
            op: rule.op.clone(),
            negated: rule.negated,
            transforms: rule.transforms.clone(),
        };
        let chain = rule
            .chain
            .iter()
            .map(|chained| CompiledChainMember {
                matcher: CrsMatcher {
                    targets: chained.targets.clone(),
                    op: chained.op.clone(),
                    negated: chained.negated,
                    transforms: chained.transforms.clone(),
                },
                capture: chained.capture,
                setvars: chained.setvars.clone(),
            })
            .collect();
        let skip_after = rule
            .skip_after
            .as_ref()
            .and_then(|label| markers.get(label).copied());
        crs_rules.push(CompiledCrsRule {
            id: rule.id,
            enabled: rule.enabled,
            phases: rule.phases,
            matcher,
            chain,
            action: rule.action,
            score: rule.score,
            skip: rule.skip,
            skip_after,
            ctl_detection_only: rule.ctl_detection_only,
            ctl_remove_ids: rule.ctl_remove_ids,
            setvars: rule.setvars,
            paranoia_level: rule.paranoia_level,
            capture: rule.capture,
        });
    }
    Ok(CompiledRuleset {
        id: input.id,
        enabled: input.enabled,
        rules: Vec::new(),
        crs_rules,
        inbound_threshold: input.inbound_threshold,
        crs_detection_only: input.detection_only,
        crs_disabled_ids: input.disabled_ids,
    })
}

/// Compile the native WAF plus CRS rulesets.
pub fn compile_waf_with_crs(
    input: WafCompileInput,
    crs: &[CrsRulesetInput],
) -> Result<CompiledWafSnapshot, CompileError> {
    let mut snapshot = compile_waf(input)?;
    for ruleset in crs {
        snapshot.stats.parsed += ruleset.rules.len();
        snapshot.stats.discarded += ruleset.discarded;
        snapshot
            .stats
            .diagnostics
            .extend(ruleset.diagnostics.iter().cloned());
        snapshot.stats.unsupported += ruleset.unsupported;
        snapshot
            .stats
            .unsupported_diagnostics
            .extend(ruleset.unsupported_diagnostics.iter().cloned());
        for (name, occurrences) in &ruleset.ignored_actions {
            match snapshot
                .stats
                .ignored_actions
                .iter_mut()
                .find(|(known, _)| known == name)
            {
                Some((_, total)) => *total += occurrences,
                None => snapshot
                    .stats
                    .ignored_actions
                    .push((name.clone(), *occurrences)),
            }
        }
        snapshot
            .rulesets
            .push(compile_crs_ruleset(ruleset.clone())?);
    }
    Ok(snapshot)
}

fn compile_rule(rule: RuleInput) -> Result<CompiledRule, CompileError> {
    let id = rule.id.trim();
    if id.is_empty() {
        return Err(CompileError::EmptyRuleId);
    }
    if matches!(rule.action, WafAction::Challenge | WafAction::RateLimit) {
        return Err(CompileError::AbuseActionOnSignatureRule(id.to_string()));
    }
    if rule.response_override.is_some() && rule.action != WafAction::Block {
        return Err(CompileError::ResponseOverrideWithoutBlock(id.to_string()));
    }
    if rule.pattern.is_empty() {
        return Err(CompileError::EmptyPattern(id.to_string()));
    }
    if rule.phases.is_empty() {
        return Err(CompileError::NoPhases(id.to_string()));
    }
    validate_phase_target(id, &rule.phases, &rule.target)?;
    let matcher = match rule.target {
        MatchTarget::Path => LiteralMatcher::Path(compile_value_matcher(
            id,
            rule.operator,
            &rule.pattern,
            RegexMode::Text,
        )?),
        MatchTarget::Query => LiteralMatcher::Query(compile_value_matcher(
            id,
            rule.operator,
            &rule.pattern,
            RegexMode::Text,
        )?),
        MatchTarget::Body => {
            if rule.operator == MatchOperator::IpMatch {
                return Err(CompileError::UnsupportedOperator(
                    id.to_string(),
                    operator_name(rule.operator),
                    "body",
                ));
            }
            LiteralMatcher::Body(compile_value_matcher(
                id,
                rule.operator,
                &rule.pattern,
                RegexMode::Bytes,
            )?)
        }
        MatchTarget::ClientIp => {
            if rule.operator != MatchOperator::IpMatch {
                return Err(CompileError::UnsupportedOperator(
                    id.to_string(),
                    operator_name(rule.operator),
                    "client_ip",
                ));
            }
            LiteralMatcher::ClientIp(compile_value_matcher(
                id,
                rule.operator,
                &rule.pattern,
                RegexMode::Bytes,
            )?)
        }
        MatchTarget::Country => {
            if !matches!(
                rule.operator,
                MatchOperator::Contains | MatchOperator::Equals
            ) {
                return Err(CompileError::UnsupportedOperator(
                    id.to_string(),
                    operator_name(rule.operator),
                    "country",
                ));
            }
            let mut codes = Vec::new();
            for code in rule.pattern.split(['|', ',']) {
                let code = code.trim().to_ascii_uppercase();
                if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(CompileError::InvalidCountryPattern(id.to_string()));
                }
                if !codes.contains(&code) {
                    codes.push(code);
                }
            }
            if codes.is_empty() {
                return Err(CompileError::EmptyPattern(id.to_string()));
            }
            LiteralMatcher::Country(codes)
        }
        MatchTarget::Header(name) => {
            if name.trim().is_empty() {
                return Err(CompileError::EmptyHeaderName(id.to_string()));
            }
            LiteralMatcher::Header {
                name,
                matcher: compile_value_matcher(id, rule.operator, &rule.pattern, RegexMode::Bytes)?,
            }
        }
        MatchTarget::TlsCommonName => LiteralMatcher::TlsCommonName(compile_tls_text_matcher(
            id,
            rule.operator,
            &rule.pattern,
            "tls.cn",
        )?),
        MatchTarget::TlsSan => LiteralMatcher::TlsSan(compile_tls_text_matcher(
            id,
            rule.operator,
            &rule.pattern,
            "tls.san",
        )?),
        MatchTarget::TlsSubject => LiteralMatcher::TlsSubject(compile_tls_text_matcher(
            id,
            rule.operator,
            &rule.pattern,
            "tls.subject",
        )?),
        MatchTarget::TlsFingerprint => {
            if rule.operator != MatchOperator::Equals {
                return Err(CompileError::UnsupportedOperator(
                    id.to_string(),
                    operator_name(rule.operator),
                    "tls.fingerprint",
                ));
            }
            let normalized: String = rule
                .pattern
                .chars()
                .filter(|c| *c != ':' && !c.is_ascii_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(CompileError::InvalidFingerprint(id.to_string()));
            }
            LiteralMatcher::TlsFingerprint(ValueMatcher::Equals(normalized.into_bytes()))
        }
        MatchTarget::Status => LiteralMatcher::Status(compile_value_matcher(
            id,
            rule.operator,
            &rule.pattern,
            RegexMode::Text,
        )?),
        MatchTarget::ResponseHeader(name) => {
            if name.trim().is_empty() {
                return Err(CompileError::EmptyHeaderName(id.to_string()));
            }
            LiteralMatcher::ResponseHeader {
                name,
                matcher: compile_value_matcher(id, rule.operator, &rule.pattern, RegexMode::Bytes)?,
            }
        }
        MatchTarget::ResponseBody => {
            if rule.operator == MatchOperator::IpMatch {
                return Err(CompileError::UnsupportedOperator(
                    id.to_string(),
                    operator_name(rule.operator),
                    "response_body",
                ));
            }
            LiteralMatcher::ResponseBody(compile_value_matcher(
                id,
                rule.operator,
                &rule.pattern,
                RegexMode::Bytes,
            )?)
        }
    };
    Ok(CompiledRule {
        id: id.to_string(),
        enabled: rule.enabled,
        phases: rule.phases,
        matcher,
        action: rule.action,
        scope: rule.scope,
        response_override: rule.response_override,
    })
}

fn validate_phase_target(
    id: &str,
    phases: &[WafPhase],
    target: &MatchTarget,
) -> Result<(), CompileError> {
    // FIX-04: connection admission has no HTTP request. Only values that exist
    // for a raw connection (peer address and its GeoIP record) are evaluable.
    if phases.contains(&WafPhase::Connection) {
        if phases.len() != 1 {
            return Err(CompileError::ConnectionPhaseCombined(id.to_string()));
        }
        if !matches!(target, MatchTarget::ClientIp | MatchTarget::Country) {
            return Err(CompileError::UnsupportedConnectionTarget(
                id.to_string(),
                target.label(),
            ));
        }
        return Ok(());
    }
    let supports = |phase: WafPhase| -> bool {
        match target {
            // Response-only values.
            MatchTarget::Status | MatchTarget::ResponseHeader(_) => matches!(
                phase,
                WafPhase::ResponseHeaders | WafPhase::ResponseBodyChunk
            ),
            MatchTarget::ResponseBody => phase == WafPhase::ResponseBodyChunk,
            // FIX-10: the certificate identity is captured per connection and
            // the host forwards the request view into response inspection, so
            // it is available in every non-connection phase. Connection
            // admission has no request view and is rejected above.
            MatchTarget::TlsCommonName
            | MatchTarget::TlsSan
            | MatchTarget::TlsSubject
            | MatchTarget::TlsFingerprint => true,
            // Request-only value: the response phases have no request body.
            MatchTarget::Body => matches!(
                phase,
                WafPhase::RequestBodyChunk | WafPhase::RequestBodyComplete
            ),
            // Request context values are available in every non-connection phase
            // (the host carries the request view into response inspection).
            MatchTarget::Path
            | MatchTarget::Query
            | MatchTarget::Country
            | MatchTarget::ClientIp
            | MatchTarget::Header(_) => true,
        }
    };
    for phase in phases {
        if !supports(*phase) {
            return Err(CompileError::TargetPhaseMismatch(
                id.to_string(),
                target.label(),
                phase_name(*phase),
            ));
        }
    }
    Ok(())
}

fn phase_name(phase: WafPhase) -> &'static str {
    match phase {
        WafPhase::Connection => "connection",
        WafPhase::RequestHeaders => "request_headers",
        WafPhase::RequestBodyChunk => "request_body_chunk",
        WafPhase::RequestBodyComplete => "request_body_complete",
        WafPhase::ResponseHeaders => "response_headers",
        WafPhase::ResponseBodyChunk => "response_body_chunk",
    }
}

const MAX_PATTERN_BYTES: usize = 8192;
const MAX_REGEX_PATTERN_BYTES: usize = 1024;
const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;

fn operator_name(operator: MatchOperator) -> &'static str {
    match operator {
        MatchOperator::Contains => "contains",
        MatchOperator::Regex => "regex",
        MatchOperator::Equals => "equals",
        MatchOperator::BeginsWith => "begins_with",
        MatchOperator::EndsWith => "ends_with",
        MatchOperator::IpMatch => "ipmatch",
    }
}

/// FIX-10: text operator set for certificate identity targets. `ipmatch` is
/// meaningless for a CN/SAN/subject string and is rejected.
fn compile_tls_text_matcher(
    id: &str,
    operator: MatchOperator,
    pattern: &str,
    target: &'static str,
) -> Result<ValueMatcher, CompileError> {
    if operator == MatchOperator::IpMatch {
        return Err(CompileError::UnsupportedOperator(
            id.to_string(),
            operator_name(operator),
            target,
        ));
    }
    compile_value_matcher(id, operator, pattern, RegexMode::Text)
}

fn compile_value_matcher(
    id: &str,
    operator: MatchOperator,
    pattern: &str,
    regex_mode: RegexMode,
) -> Result<ValueMatcher, CompileError> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(CompileError::PatternTooLong(
            id.to_string(),
            pattern.len(),
            MAX_PATTERN_BYTES,
        ));
    }
    match operator {
        MatchOperator::Contains => Ok(ValueMatcher::Contains(pattern.as_bytes().to_vec())),
        MatchOperator::Equals => Ok(ValueMatcher::Equals(pattern.as_bytes().to_vec())),
        MatchOperator::BeginsWith => Ok(ValueMatcher::BeginsWith(pattern.as_bytes().to_vec())),
        MatchOperator::EndsWith => Ok(ValueMatcher::EndsWith(pattern.as_bytes().to_vec())),
        MatchOperator::Regex => {
            if pattern.len() > MAX_REGEX_PATTERN_BYTES {
                return Err(CompileError::RegexPatternTooLong(
                    id.to_string(),
                    pattern.len(),
                    MAX_REGEX_PATTERN_BYTES,
                ));
            }
            match regex_mode {
                RegexMode::Text => {
                    let regex = regex::RegexBuilder::new(pattern)
                        .size_limit(MAX_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                        .build()
                        .map_err(|err| {
                            CompileError::InvalidRegexPattern(id.to_string(), err.to_string())
                        })?;
                    Ok(ValueMatcher::RegexText(regex))
                }
                RegexMode::Bytes => {
                    let regex = regex::bytes::RegexBuilder::new(pattern)
                        .size_limit(MAX_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                        .build()
                        .map_err(|err| {
                            CompileError::InvalidRegexPattern(id.to_string(), err.to_string())
                        })?;
                    Ok(ValueMatcher::RegexBytes(regex))
                }
            }
        }
        MatchOperator::IpMatch => {
            let mut networks = Vec::new();
            for token in pattern
                .split([',', ' '])
                .filter(|token| !token.trim().is_empty())
            {
                networks.push(
                    token
                        .trim()
                        .parse::<ipnetwork::IpNetwork>()
                        .map_err(|err| {
                            CompileError::InvalidIpMatchPattern(
                                id.to_string(),
                                format!("`{}` is not an IP/CIDR: {err}", token.trim()),
                            )
                        })?,
                );
            }
            if networks.is_empty() {
                return Err(CompileError::InvalidIpMatchPattern(
                    id.to_string(),
                    "at least one IP/CIDR is required".to_string(),
                ));
            }
            Ok(ValueMatcher::IpMatch(networks))
        }
    }
}

impl WafCompileInput {
    pub fn with_on_limit(mut self, on_limit: OnInspectionLimit) -> Self {
        self.limits.on_limit = on_limit;
        self
    }

    /// Disable all built-in detectors (literal rulesets only).
    pub fn builtins_off(mut self) -> Self {
        self.builtins = BuiltinDetectorsInput {
            sql_injection: crate::detect::DetectorToggle::off(),
            xss: crate::detect::DetectorToggle::off(),
            path_traversal: crate::detect::DetectorToggle::off(),
            command_injection: crate::detect::DetectorToggle::off(),
            header_anomaly: crate::detect::DetectorToggle::off(),
            bot_ua: crate::detect::DetectorToggle::off(),
            ip_filter: IpFilterInput::default(),
        };
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ruleset(rules: Vec<RuleInput>) -> RulesetInput {
        RulesetInput {
            id: "test".into(),
            enabled: true,
            rules,
        }
    }

    fn rule(id: &str, pattern: &str) -> RuleInput {
        RuleInput {
            scope: Default::default(),
            response_override: None,
            id: id.into(),
            enabled: true,
            phases: vec![WafPhase::RequestHeaders],
            target: MatchTarget::Path,
            pattern: pattern.into(),
            operator: MatchOperator::Contains,
            action: WafAction::Block,
        }
    }

    #[test]
    fn f02_fail_policy_is_effective_and_counted() {
        let input = || WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            rulesets: vec![ruleset(vec![rule("1", "/ok"), rule("2", "")])],
            ..Default::default()
        };

        let closed = compile_waf(input()).expect_err("closed policy must reject");
        assert_eq!(closed, CompileError::EmptyPattern("2".into()));

        let mut best_effort = input();
        best_effort.fail_policy = FailPolicy::BestEffort;
        let snapshot = compile_waf(best_effort).expect("best effort keeps valid rules");
        let stats = snapshot.compile_stats();
        assert_eq!(stats.parsed, 1, "only the valid rule is loaded");
        assert_eq!(stats.discarded, 1, "the empty-pattern rule is counted");
        assert_eq!(stats.diagnostics.len(), 1);
        assert!(stats.diagnostics[0].contains("empty pattern"));
        assert_eq!(snapshot.rulesets[0].rules.len(), 1);
        assert_eq!(snapshot.rulesets[0].rules[0].id, "1");
    }

    #[test]
    fn f02_crs_parser_discards_with_diagnostic_and_propagates_stats() {
        let crs = crate::crs::parse_rule_file(
            "crs",
            "SecRule REQUEST_URI \"@contains attack\" \"id:990001,deny\"\nSecRule broken\n",
            0,
        );
        assert_eq!(crs.rules.len(), 1);
        assert_eq!(crs.discarded, 1);
        assert!(crs.diagnostics[0].contains("line 2"));

        let snapshot = compile_waf_with_crs(WafCompileInput::default(), &[crs])
            .expect("valid CRS rule compiles");
        assert_eq!(snapshot.compile_stats().parsed, 1);
        assert_eq!(snapshot.compile_stats().discarded, 1);
        assert_eq!(snapshot.compile_stats().diagnostics.len(), 1);
    }

    #[test]
    fn f02_unsupported_transform_is_reported_not_discarded() {
        let crs = crate::crs::parse_rule_file(
            "crs",
            "SecRule REQUEST_URI \"@contains attack\" \"id:990002,deny,t:notARealTransform\"\n",
            0,
        );
        assert!(crs.rules.is_empty(), "a half-applied rule must not load");
        assert_eq!(crs.discarded, 0, "a scope gap is not a malformed line");
        assert_eq!(crs.unsupported, 1);
        assert!(crs.diagnostics.is_empty());
        assert!(crs.unsupported_diagnostics[0].contains("line 1"));
        assert!(crs.unsupported_diagnostics[0].contains("notARealTransform"));

        // The closed policy must not refuse a valid ruleset just because a
        // construct is outside the subset: it loads the rest and reports it.
        let snapshot = compile_waf_with_crs(WafCompileInput::default(), &[crs])
            .expect("closed policy keeps the valid rules");
        assert_eq!(snapshot.compile_stats().unsupported, 1);
        assert_eq!(snapshot.compile_stats().discarded, 0);
        assert_eq!(snapshot.compile_stats().unsupported_diagnostics.len(), 1);
    }

    #[test]
    fn f04_phase_target_combinations_fail_closed() {
        let mut input = WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            ..Default::default()
        };
        input.rulesets = vec![ruleset(vec![rule("resp-body", "secret")])];
        input.rulesets[0].rules[0].target = MatchTarget::ResponseBody;
        input.rulesets[0].rules[0].phases = vec![WafPhase::ResponseHeaders];
        assert!(matches!(
            compile_waf(input),
            Err(CompileError::TargetPhaseMismatch(
                _,
                "response_body",
                "response_headers"
            ))
        ));

        let mut input = WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            ..Default::default()
        };
        input.rulesets = vec![ruleset(vec![rule("conn-path", "/x")])];
        input.rulesets[0].rules[0].phases = vec![WafPhase::Connection];
        assert!(matches!(
            compile_waf(input),
            Err(CompileError::UnsupportedConnectionTarget(_, "path"))
        ));

        let mut input = WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            ..Default::default()
        };
        input.rulesets = vec![ruleset(vec![rule("mixed", "/x")])];
        input.rulesets[0].rules[0].phases = vec![WafPhase::Connection, WafPhase::RequestHeaders];
        assert!(matches!(
            compile_waf(input),
            Err(CompileError::ConnectionPhaseCombined(_))
        ));

        let mut input = WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            ..Default::default()
        };
        input.rulesets = vec![ruleset(vec![rule("body-in-headers", "x")])];
        input.rulesets[0].rules[0].target = MatchTarget::Body;
        input.rulesets[0].rules[0].phases = vec![WafPhase::RequestHeaders];
        assert!(matches!(
            compile_waf(input),
            Err(CompileError::TargetPhaseMismatch(
                _,
                "body",
                "request_headers"
            ))
        ));
    }

    #[test]
    fn f04_response_and_connection_targets_compile() {
        let mut input = WafCompileInput {
            builtins: BuiltinDetectorsInput::default(),
            ..Default::default()
        };
        let mut status = rule("status-500", "500");
        status.target = MatchTarget::Status;
        status.phases = vec![WafPhase::ResponseHeaders];
        let mut header = rule("hdr", "text/html");
        header.target = MatchTarget::ResponseHeader("content-type".into());
        header.phases = vec![WafPhase::ResponseHeaders];
        let mut body = rule("body", "stack trace");
        body.target = MatchTarget::ResponseBody;
        body.phases = vec![WafPhase::ResponseBodyChunk];
        let mut conn = rule("conn", "203.0.113.0/24");
        conn.target = MatchTarget::ClientIp;
        conn.operator = MatchOperator::IpMatch;
        conn.phases = vec![WafPhase::Connection];
        input.rulesets = vec![ruleset(vec![status, header, body, conn])];
        let snapshot = compile_waf(input).expect("valid phase/target combinations compile");
        assert_eq!(snapshot.compile_stats().parsed, 4);
    }

    #[test]
    fn f02_unsupported_target_is_reported_not_discarded() {
        let crs = crate::crs::parse_rule_file(
            "crs",
            "SecRule NOT_A_REAL_TARGET \"@contains attack\" \"id:990003,deny\"\n",
            0,
        );
        assert!(crs.rules.is_empty());
        assert_eq!(crs.discarded, 0);
        assert_eq!(crs.unsupported, 1);
        assert!(crs.unsupported_diagnostics[0].contains("NOT_A_REAL_TARGET"));
    }
}
