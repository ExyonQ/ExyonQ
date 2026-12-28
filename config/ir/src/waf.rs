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
//! `[waf]` product IR — engine mode, rulesets, exclusions, and abuse seam.
//!
//! ## WAF_ABUSE_CARDINALITY = SINGLETON
//!
//! Abuse protection is one process-global quota/challenge policy keyed by the
//! host-resolved trusted client IP. Multiple `[waf.abuse]` tables or an array of
//! abuse policies would require undefined precedence (which quota wins for the
//! same IP on overlapping routes). A single `[waf.abuse]` table under `[waf]`
//! keeps enforcement deterministic.

use crate::ConfigError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::SystemTime;

fn default_waf_enabled() -> bool {
    true
}

fn default_waf_mode() -> WafModeIr {
    WafModeIr::Block
}

fn default_waf_engine() -> WafEngineIr {
    WafEngineIr::Native
}

fn default_max_inspection_body_bytes() -> u64 {
    // Keep in sync with module-api::proxy_dispatch::PROXY_MAX_REQUEST_BODY_BYTES.
    // Inspecting less than the proxy accepts leaves an uninspected tail window.
    67_108_864
}

fn default_on_inspection_limit() -> WafOnInspectionLimitIr {
    WafOnInspectionLimitIr::Block
}

fn default_fail_policy() -> WafFailPolicyIr {
    WafFailPolicyIr::ClosedForInvalidRules
}

fn default_abuse_rps() -> u32 {
    10
}

fn default_abuse_burst() -> u32 {
    20
}

fn default_abuse_violation_threshold() -> u32 {
    0
}

fn default_abuse_violation_window_seconds() -> u64 {
    60
}

fn default_abuse_ban_seconds() -> u64 {
    300
}

/// Top-level `[waf]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    #[serde(default = "default_waf_enabled")]
    pub enabled: bool,
    #[serde(default = "default_waf_mode")]
    pub mode: WafModeIr,
    #[serde(default = "default_waf_engine")]
    pub engine: WafEngineIr,
    #[serde(default = "default_max_inspection_body_bytes")]
    pub max_inspection_body_bytes: u64,
    #[serde(default = "default_on_inspection_limit")]
    pub on_inspection_limit: WafOnInspectionLimitIr,
    #[serde(default = "default_fail_policy")]
    pub fail_policy: WafFailPolicyIr,
    /// Singleton abuse policy — see module docs (`WAF_ABUSE_CARDINALITY`).
    #[serde(default)]
    pub abuse: WafAbuseConfig,
    #[serde(default, rename = "ruleset")]
    pub rulesets: Vec<WafRulesetConfig>,
    #[serde(default, rename = "exclusion")]
    pub exclusions: Vec<WafExclusionConfig>,
    /// `[waf.ip]` — global client-IP allow/deny list (same detector as
    /// `[waf.ruleset.builtins.ip_filter]`).
    ///
    /// Skipped when empty so configs that do not use the table keep the same
    /// IR fingerprint.
    #[serde(default, skip_serializing_if = "WafIpConfig::is_empty")]
    pub ip: WafIpConfig,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: default_waf_enabled(),
            mode: default_waf_mode(),
            engine: default_waf_engine(),
            max_inspection_body_bytes: default_max_inspection_body_bytes(),
            on_inspection_limit: default_on_inspection_limit(),
            fail_policy: default_fail_policy(),
            abuse: WafAbuseConfig::default(),
            rulesets: Vec::new(),
            exclusions: Vec::new(),
            ip: WafIpConfig::default(),
        }
    }
}

/// `[waf.ip]` — global client-IP allow/deny list.
///
/// Declared entries populate the built-in `EXY-IP-1001` (blacklist) and
/// `EXY-IP-1002` (whitelist, fail-closed) detector; the list is active as soon
/// as it has an entry. It is unioned with any
/// `[waf.ruleset.builtins.ip_filter]` lists; blacklist wins when an address is
/// in both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WafIpConfig {
    #[serde(default)]
    pub whitelist: Vec<WafIpEntryIr>,
    #[serde(default)]
    pub blacklist: Vec<WafIpEntryIr>,
}

impl WafIpConfig {
    /// True when neither list declares an entry.
    pub fn is_empty(&self) -> bool {
        self.whitelist.is_empty() && self.blacklist.is_empty()
    }
}

/// One `[waf.ip]` entry: a bare `"203.0.113.0/24"` or the expanded table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WafIpEntryIr {
    Plain(String),
    Detailed(WafIpEntryDetailIr),
}

/// Expanded `[waf.ip]` entry with optional expiry and operator reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafIpEntryDetailIr {
    pub ip: String,
    /// RFC 3339 instant after which the entry no longer applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Why the entry exists; recorded with the violation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WafIpEntryIr {
    /// IP or CIDR text of the entry.
    pub fn network(&self) -> &str {
        match self {
            Self::Plain(network) => network,
            Self::Detailed(entry) => &entry.ip,
        }
    }

    /// RFC 3339 expiry text, when present.
    pub fn until(&self) -> Option<&str> {
        match self {
            Self::Plain(_) => None,
            Self::Detailed(entry) => entry.until.as_deref(),
        }
    }

    /// Operator reason, when present.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Plain(_) => None,
            Self::Detailed(entry) => entry.reason.as_deref(),
        }
    }

    /// Parsed expiry for the compiled filter. Validation already rejected
    /// unparsable text, so an error here means the config bypassed validation.
    pub fn until_system_time(&self) -> Result<Option<SystemTime>, crate::TimestampError> {
        match self.until() {
            Some(raw) => crate::parse_rfc3339_utc(raw).map(Some),
            None => Ok(None),
        }
    }
}

/// Runtime enforcement mode for the signature engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafModeIr {
    Monitor,
    Block,
    Disabled,
}

/// Product WAF engine selector (v1: native only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafEngineIr {
    Native,
}

/// Policy when the body inspection budget is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafOnInspectionLimitIr {
    AllowUninspected,
    Block,
    LogAndAllow,
}

/// Compile-time failure policy.
///
/// `closed_for_invalid_rules` refuses the whole snapshot; `best_effort`
/// discards only bad rules and reports them through `CompileStats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafFailPolicyIr {
    ClosedForInvalidRules,
    BestEffort,
}

/// Abuse gate mode (host seam — separate from signature `mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafAbuseMode {
    #[default]
    Off,
    RateLimit,
    Challenge,
}

/// `[waf.abuse]` — global quota/challenge policy (singleton).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafAbuseConfig {
    #[serde(default)]
    pub mode: WafAbuseMode,
    #[serde(default = "default_abuse_rps")]
    pub requests_per_second: u32,
    #[serde(default = "default_abuse_burst")]
    pub burst: u32,
    /// EXQ-032: enforced WAF Blocks per client IP inside the violation window
    /// that trigger a temporary ban. `0` disables violation counting.
    #[serde(default = "default_abuse_violation_threshold")]
    pub violation_threshold: u32,
    /// EXQ-032: window for `violation_threshold`.
    #[serde(default = "default_abuse_violation_window_seconds")]
    pub violation_window_seconds: u64,
    /// EXQ-032: ban duration after `violation_threshold` is reached.
    #[serde(default = "default_abuse_ban_seconds")]
    pub ban_seconds: u64,
    /// OL-04: external CAPTCHA provider. `native` keeps the self-hosted PoW.
    #[serde(default, skip_serializing_if = "is_native_provider")]
    pub provider: WafCaptchaProvider,
    /// Public site key rendered into the challenge page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_key: Option<String>,
    /// Environment variable holding the provider secret; never the secret itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// Optional provider verification URL (defaults to the provider endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_url: Option<String>,
}

/// OL-04: CAPTCHA provider selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafCaptchaProvider {
    #[default]
    Native,
    Recaptcha,
    Hcaptcha,
    RecaptchaV3,
}

fn is_native_provider(provider: &WafCaptchaProvider) -> bool {
    *provider == WafCaptchaProvider::Native
}

impl Default for WafAbuseConfig {
    fn default() -> Self {
        Self {
            mode: WafAbuseMode::Off,
            requests_per_second: default_abuse_rps(),
            burst: default_abuse_burst(),
            violation_threshold: default_abuse_violation_threshold(),
            violation_window_seconds: default_abuse_violation_window_seconds(),
            ban_seconds: default_abuse_ban_seconds(),
            provider: WafCaptchaProvider::Native,
            site_key: None,
            secret_env: None,
            verify_url: None,
        }
    }
}

/// `[[waf.ruleset]]` — named ruleset (builtins + optional custom rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafRulesetConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub builtins: Option<WafBuiltinToggles>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<WafCustomRuleConfig>,
    /// CRS/ModSecurity `SecRule` file for this ruleset.
    #[serde(default)]
    pub rules_file: Option<String>,
    /// CRS inbound anomaly threshold.
    #[serde(default)]
    pub inbound_threshold: Option<u32>,
    /// CRS detection-only (log, never block).
    #[serde(default)]
    pub detection_only: bool,
    /// CRS rule IDs disabled by config (allowlist).
    #[serde(default)]
    pub disabled_rule_ids: Vec<u32>,
}

fn default_true() -> bool {
    true
}

/// Optional built-in detector toggles (only fields with runtime effect).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WafBuiltinToggles {
    #[serde(default)]
    pub sql_injection: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub xss: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub path_traversal: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub command_injection: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub header_anomaly: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub bot_ua: Option<WafDetectorModeIr>,
    #[serde(default)]
    pub ip_filter: Option<WafIpFilterConfig>,
}

/// Built-in detector enablement + action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafDetectorModeIr {
    Off,
    Log,
    Block,
}

/// IP/CIDR filter toggles for built-in ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WafIpFilterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub whitelist: Vec<String>,
    #[serde(default)]
    pub blacklist: Vec<String>,
}

/// Custom literal rule inside a ruleset (`[[waf.ruleset.rule]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafCustomRuleConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub pattern: String,
    pub target: String,
    /// Pattern operator (FIX-03). Default `contains` keeps legacy configs
    /// literal-substring compatible.
    #[serde(default)]
    pub operator: WafRuleOperatorIr,
    pub action: WafRuleActionIr,
    #[serde(default)]
    pub phases: Vec<WafPhaseIr>,
    /// Native-rule vhost scope: exact host names, ASCII case-insensitive.
    /// Empty (absent) means every host. ANDed with `routes` when both exist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Native-rule route scope: exact `[[route]].name` values. Empty (absent)
    /// means every route. Connection phase cannot use host/route scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    /// Response status for `action = "status"` or `action = "redirect"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Static Location for `action = "redirect"` (never interpolated from a request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// FIX-03 custom-rule pattern operator. `regex` is compiled with a bounded
/// `regex` automaton (linear time, no backtracking) and a hard pattern-size
/// cap; `ipmatch` accepts an IP/CIDR list and compares the extracted value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafRuleOperatorIr {
    #[default]
    Contains,
    Regex,
    Equals,
    BeginsWith,
    EndsWith,
    #[serde(rename = "ipmatch", alias = "ip_match")]
    IpMatch,
}

/// Custom rule action (signature rules — no challenge/rate_limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafRuleActionIr {
    Allow,
    Log,
    Block,
    /// Terminal 3xx response with a static `location` and validated `status`.
    Redirect,
    /// Terminal response with a custom HTTP status (200..=599 except 444).
    Status,
    /// Close the connection/stream without any HTTP response (never sends
    /// `HTTP 444`). Request phases only.
    #[serde(rename = "444", alias = "close")]
    Close,
}

/// Inspection phase names in config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafPhaseIr {
    Connection,
    RequestHeaders,
    RequestBodyChunk,
    RequestBodyComplete,
    ResponseHeaders,
    ResponseBodyChunk,
}

/// `[[waf.exclusion]]` — scoped rule suppression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WafExclusionConfig {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    /// Optional phase scope. Empty means every phase, preserving legacy
    /// exclusions; a request-body-only exclusion lists
    /// `request_body_chunk` and `request_body_complete`.
    #[serde(default)]
    pub phases: Vec<WafPhaseIr>,
    /// Optional evidence-field scope (`body`, `query`, `path`,
    /// `header:user-agent`, ...). Empty means every field.
    #[serde(default)]
    pub fields: Vec<String>,
    /// Optional client-IP/CIDR scope (`192.0.2.0/24`, `2001:db8::1`). Empty
    /// means every peer; a non-empty list requires the effective client IP
    /// (trust-aware `real_ip`) to fall inside at least one entry.
    #[serde(default)]
    pub client_ips: Vec<String>,
    #[serde(default)]
    pub rule_ids: Vec<String>,
}

/// Maximum number of IP/CIDR entries in one `[[waf.exclusion]]` client scope.
/// Keeps config and per-request matching bounded; the Googlebot lists collapsed
/// to 95 CIDRs fit comfortably, with headroom for other verified crawlers.
pub const MAX_EXCLUSION_CLIENT_IPS: usize = 256;

pub(crate) fn validate_waf(
    waf: &WafConfig,
    geoip_enabled: bool,
    route_names: &HashSet<String>,
) -> Result<(), ConfigError> {
    if waf.max_inspection_body_bytes == 0 {
        return Err(ConfigError::Parse(
            "waf.max_inspection_body_bytes must be positive".into(),
        ));
    }

    if waf.engine != WafEngineIr::Native {
        return Err(ConfigError::Parse("waf.engine must be \"native\"".into()));
    }

    validate_waf_abuse(&waf.abuse)?;
    validate_waf_ip(&waf.ip)?;

    let mut ruleset_ids = HashSet::new();
    let mut rule_ids = HashSet::new();

    for ruleset in &waf.rulesets {
        let id = ruleset.id.trim();
        if id.is_empty() {
            return Err(ConfigError::Parse(
                "waf.ruleset id must not be empty".into(),
            ));
        }
        if !ruleset_ids.insert(id.to_string()) {
            return Err(ConfigError::Parse(format!(
                "duplicate waf.ruleset id `{id}`"
            )));
        }

        for rule in &ruleset.rules {
            validate_custom_rule(rule, geoip_enabled, route_names)?;
            let rid = rule.id.trim();
            if !rule_ids.insert(rid.to_string()) {
                return Err(ConfigError::Parse(format!(
                    "duplicate waf rule id `{rid}` across rulesets"
                )));
            }
        }
    }

    for exclusion in &waf.exclusions {
        validate_exclusion(exclusion)?;
    }

    Ok(())
}

fn validate_waf_ip(ip: &WafIpConfig) -> Result<(), ConfigError> {
    for (list, entries) in [("whitelist", &ip.whitelist), ("blacklist", &ip.blacklist)] {
        for entry in entries {
            let network = entry.network().trim();
            if network.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "waf.ip.{list} entry must not be empty"
                )));
            }
            crate::parse_network(network).ok_or_else(|| {
                ConfigError::Parse(format!(
                    "waf.ip.{list} entry `{network}` is not a valid IP address or CIDR"
                ))
            })?;
            if let Some(until) = entry.until() {
                crate::parse_rfc3339_utc(until).map_err(|_| {
                    ConfigError::Parse(format!(
                        "waf.ip.{list} entry `{network}`: until `{until}` is not an RFC 3339 UTC \
                         timestamp (expected e.g. 2026-11-14T08:30:00Z)"
                    ))
                })?;
            }
            if entry.reason().is_some_and(|r| r.trim().is_empty()) {
                return Err(ConfigError::Parse(format!(
                    "waf.ip.{list} entry `{network}`: reason must not be empty when set"
                )));
            }
        }
    }
    Ok(())
}

fn validate_waf_abuse(abuse: &WafAbuseConfig) -> Result<(), ConfigError> {
    if abuse.mode == WafAbuseMode::Off {
        if abuse.violation_threshold > 0 {
            return Err(ConfigError::Parse(
                "waf.abuse.violation_threshold requires mode rate_limit or challenge".into(),
            ));
        }
        return Ok(());
    }
    if abuse.violation_threshold > 1_000_000 {
        return Err(ConfigError::Parse(
            "waf.abuse.violation_threshold must be <= 1000000".into(),
        ));
    }
    if abuse.violation_threshold > 0 {
        if abuse.violation_window_seconds == 0 || abuse.violation_window_seconds > 86_400 {
            return Err(ConfigError::Parse(
                "waf.abuse.violation_window_seconds must be between 1 and 86400".into(),
            ));
        }
        if abuse.ban_seconds == 0 || abuse.ban_seconds > 604_800 {
            return Err(ConfigError::Parse(
                "waf.abuse.ban_seconds must be between 1 and 604800".into(),
            ));
        }
    }
    if abuse.requests_per_second == 0 {
        return Err(ConfigError::Parse(
            "waf.abuse.requests_per_second must be >= 1 when mode is not off".into(),
        ));
    }
    if abuse.burst == 0 {
        return Err(ConfigError::Parse(
            "waf.abuse.burst must be >= 1 when mode is not off".into(),
        ));
    }
    if abuse.provider != WafCaptchaProvider::Native {
        let site_key = abuse.site_key.as_deref().unwrap_or("").trim();
        if site_key.is_empty() {
            return Err(ConfigError::Parse(
                "waf.abuse.site_key is required when a CAPTCHA provider is set".into(),
            ));
        }
        if abuse.secret_env.as_deref().unwrap_or("").trim().is_empty() {
            return Err(ConfigError::Parse(
                "waf.abuse.secret_env is required when a CAPTCHA provider is set".into(),
            ));
        }
        if let Some(url) = abuse.verify_url.as_deref() {
            let uri: hyper::Uri = url.parse().map_err(|_| {
                ConfigError::Parse("waf.abuse.verify_url must be an absolute http(s) URI".into())
            })?;
            if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
                return Err(ConfigError::Parse(
                    "waf.abuse.verify_url must be an absolute http(s) URI".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_custom_rule(
    rule: &WafCustomRuleConfig,
    geoip_enabled: bool,
    route_names: &HashSet<String>,
) -> Result<(), ConfigError> {
    let id = rule.id.trim();
    if id.is_empty() {
        return Err(ConfigError::Parse(
            "waf.ruleset.rule id must not be empty".into(),
        ));
    }
    if rule.pattern.is_empty() {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` pattern must not be empty"
        )));
    }
    if rule.phases.is_empty() {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` must define at least one phase"
        )));
    }
    let target = parse_match_target(&rule.target)
        .map_err(|msg| ConfigError::Parse(format!("waf rule `{id}` target invalid: {msg}")))?;
    validate_rule_phase_target(id, &rule.phases, target, geoip_enabled)?;
    validate_custom_operator(id, rule)?;
    validate_rule_scope(rule, route_names)?;
    validate_rule_action(rule)?;
    Ok(())
}

fn validate_rule_scope(
    rule: &WafCustomRuleConfig,
    route_names: &HashSet<String>,
) -> Result<(), ConfigError> {
    let id = rule.id.trim();
    for (field, entries) in [("hosts", &rule.hosts), ("routes", &rule.routes)] {
        let mut seen = HashSet::new();
        for raw in entries {
            let value = raw.trim();
            if value.is_empty() || value != raw {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `{field}` entry must be non-empty and trimmed"
                )));
            }
            if field == "hosts" {
                if value.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#')
                }) {
                    return Err(ConfigError::Parse(format!(
                        "waf rule `{id}` field `hosts`: `{value}` is not a bare host name"
                    )));
                }
            } else if !route_names.contains(value) {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `routes`: unknown route `{value}`"
                )));
            }
            let key = if field == "hosts" {
                value.to_ascii_lowercase()
            } else {
                value.to_string()
            };
            if !seen.insert(key) {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `{field}` has duplicate entry `{value}`"
                )));
            }
        }
    }
    let scoped = !rule.hosts.is_empty() || !rule.routes.is_empty();
    if scoped && rule.phases.contains(&WafPhaseIr::Connection) {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` fields `hosts`/`routes` cannot be used with phase `connection`: no HTTP route exists at connection admission"
        )));
    }
    Ok(())
}

fn validate_rule_action(rule: &WafCustomRuleConfig) -> Result<(), ConfigError> {
    let id = rule.id.trim();
    let reject_status_for_non_terminal = |field: &str| -> Result<(), ConfigError> {
        if field == "status" && rule.status.is_some() {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}` field `status` is only valid with action `redirect` or `status`"
            )));
        }
        if field == "location" && rule.location.is_some() {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}` field `location` is only valid with action `redirect`"
            )));
        }
        Ok(())
    };
    let allow_terminal_phases = |allow_response_headers: bool| -> Result<(), ConfigError> {
        for phase in &rule.phases {
            let ok = match phase {
                WafPhaseIr::RequestHeaders
                | WafPhaseIr::RequestBodyChunk
                | WafPhaseIr::RequestBodyComplete => true,
                WafPhaseIr::ResponseHeaders => allow_response_headers,
                WafPhaseIr::Connection | WafPhaseIr::ResponseBodyChunk => false,
            };
            if !ok {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `action`: action `{}` is not supported in phase `{}`",
                    rule.action_label(),
                    phase_label(*phase)
                )));
            }
        }
        Ok(())
    };
    match rule.action {
        WafRuleActionIr::Allow | WafRuleActionIr::Log | WafRuleActionIr::Block => {
            reject_status_for_non_terminal("status")?;
            reject_status_for_non_terminal("location")?;
        }
        WafRuleActionIr::Redirect => {
            let status = rule.status.ok_or_else(|| {
                ConfigError::Parse(format!(
                    "waf rule `{id}` field `status` is required for action `redirect`"
                ))
            })?;
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `status`: redirect status must be one of 301,302,303,307,308 (got {status})"
                )));
            }
            let location = rule.location.as_deref().ok_or_else(|| {
                ConfigError::Parse(format!(
                    "waf rule `{id}` field `location` is required for action `redirect`"
                ))
            })?;
            validate_redirect_location(id, location)?;
            allow_terminal_phases(true)?;
        }
        WafRuleActionIr::Status => {
            let status = rule.status.ok_or_else(|| {
                ConfigError::Parse(format!(
                    "waf rule `{id}` field `status` is required for action `status`"
                ))
            })?;
            if !(200..=599).contains(&status) || status == 444 {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `status`: action `status` requires 200..=599 and forbids 444 (use action = \"444\")"
                )));
            }
            if rule.location.is_some() {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `location` is only valid with action `redirect`"
                )));
            }
            allow_terminal_phases(true)?;
        }
        WafRuleActionIr::Close => {
            if rule.status.is_some() {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `status` is forbidden with action `444`"
                )));
            }
            if rule.location.is_some() {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}` field `location` is forbidden with action `444`"
                )));
            }
            for phase in &rule.phases {
                if !matches!(
                    phase,
                    WafPhaseIr::RequestHeaders
                        | WafPhaseIr::RequestBodyChunk
                        | WafPhaseIr::RequestBodyComplete
                ) {
                    return Err(ConfigError::Parse(format!(
                        "waf rule `{id}` field `action`: action `444` is only supported before dispatch (request phases), not in phase `{}`",
                        phase_label(*phase)
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_redirect_location(id: &str, location: &str) -> Result<(), ConfigError> {
    if location.is_empty() || location.len() > 2048 {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` field `location` must be 1..=2048 bytes"
        )));
    }
    if !location.chars().all(|c| ('!'..='~').contains(&c)) {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` field `location` must contain only printable non-space ASCII (no CR/LF/controls)"
        )));
    }
    let absolute = location
        .strip_prefix("http://")
        .or_else(|| location.strip_prefix("https://"))
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
    let origin_form = location.starts_with('/') && !location.starts_with("//");
    if !(absolute || origin_form) {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}` field `location` must be an absolute http(s) URL or an origin-form path starting with a single `/`"
        )));
    }
    Ok(())
}

impl WafCustomRuleConfig {
    fn action_label(&self) -> &'static str {
        match self.action {
            WafRuleActionIr::Allow => "allow",
            WafRuleActionIr::Log => "log",
            WafRuleActionIr::Block => "block",
            WafRuleActionIr::Redirect => "redirect",
            WafRuleActionIr::Status => "status",
            WafRuleActionIr::Close => "444",
        }
    }
}

fn phase_label(phase: WafPhaseIr) -> &'static str {
    match phase {
        WafPhaseIr::Connection => "connection",
        WafPhaseIr::RequestHeaders => "request_headers",
        WafPhaseIr::RequestBodyChunk => "request_body_chunk",
        WafPhaseIr::RequestBodyComplete => "request_body_complete",
        WafPhaseIr::ResponseHeaders => "response_headers",
        WafPhaseIr::ResponseBodyChunk => "response_body_chunk",
    }
}

/// FIX-04/FIX-05: reject phase/target combinations that cannot be enforced.
///
/// The engine really evaluates `connection` and the response phases now, so a
/// target that has no value in a phase is a dead rule and must fail closed at
/// config load instead of silently never matching:
///
/// - `connection`: only `client_ip` / `country` exist at admission (no request,
///   no path, no headers, no body);
/// - `response_headers`: response status/headers exist, but the body has not
///   been produced yet, so a response-body target cannot be enforced there;
/// - `response_body_chunk`: status/headers/body are available;
/// - request body targets are only valid in the request body phases.
fn validate_rule_phase_target(
    id: &str,
    phases: &[WafPhaseIr],
    target: WafTargetKind,
    geoip_enabled: bool,
) -> Result<(), ConfigError> {
    if phases.contains(&WafPhaseIr::Connection) {
        if phases.len() != 1 {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: phase `connection` cannot be combined with request or response \
                 phases; connection admission has no request to inspect"
            )));
        }
        if !matches!(target, WafTargetKind::ClientIp | WafTargetKind::Country) {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: phase `connection` supports only `client_ip` and `country` \
                 targets; `{}` has no value at connection admission",
                target.label()
            )));
        }
        return Ok(());
    }
    for phase in phases {
        let compatible = match target {
            WafTargetKind::Status | WafTargetKind::ResponseHeader => matches!(
                phase,
                WafPhaseIr::ResponseHeaders | WafPhaseIr::ResponseBodyChunk
            ),
            WafTargetKind::ResponseBody => *phase == WafPhaseIr::ResponseBodyChunk,
            WafTargetKind::Body => matches!(
                phase,
                WafPhaseIr::RequestBodyChunk | WafPhaseIr::RequestBodyComplete
            ),
            WafTargetKind::Path
            | WafTargetKind::Query
            | WafTargetKind::Country
            | WafTargetKind::ClientIp
            | WafTargetKind::Header
            // FIX-10: the connection identity is part of the request context
            // the host forwards into every non-connection phase. A request
            // without a verified certificate simply never matches.
            | WafTargetKind::TlsCommonName
            | WafTargetKind::TlsSan
            | WafTargetKind::TlsSubject
            | WafTargetKind::TlsFingerprint => true,
        };
        if !compatible {
            // FIX-04: a response body target in `response_headers` is the
            // canonical unenforceable combination: the body does not exist
            // before the response is committed.
            let hint = if target == WafTargetKind::ResponseBody {
                "the response body is not available before the headers/response are committed"
            } else if target == WafTargetKind::Body {
                "the request body is only inspected in the request body phases"
            } else {
                "the target has no value in this phase"
            };
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: target `{}` cannot be enforced in phase `{}`: {hint}",
                target.label(),
                phase_name(*phase)
            )));
        }
    }
    // FIX-05: a response-phase country rule is only enforceable with a real
    // GeoIP context. Accepting it with GeoIP disabled would turn every request
    // into a silent non-match.
    if target == WafTargetKind::Country
        && phases.iter().any(|phase| {
            matches!(
                phase,
                WafPhaseIr::Connection
                    | WafPhaseIr::ResponseHeaders
                    | WafPhaseIr::ResponseBodyChunk
            )
        })
        && !geoip_enabled
    {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}`: target `country` in a response phase requires `[geoip] enabled = \
             true` with a database; without GeoIP the response phase has no country context"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WafTargetKind {
    Path,
    Query,
    Body,
    Country,
    ClientIp,
    Header,
    Status,
    ResponseHeader,
    ResponseBody,
    /// FIX-10: verified client certificate targets.
    TlsCommonName,
    TlsSan,
    TlsSubject,
    TlsFingerprint,
}

impl WafTargetKind {
    fn label(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Body => "body",
            Self::Country => "country",
            Self::ClientIp => "client_ip",
            Self::Header => "header",
            Self::Status => "status",
            Self::ResponseHeader => "response_header",
            Self::ResponseBody => "response_body",
            Self::TlsCommonName => "tls.cn",
            Self::TlsSan => "tls.san",
            Self::TlsSubject => "tls.subject",
            Self::TlsFingerprint => "tls.fingerprint",
        }
    }
}

/// FIX-03: operator/target compatibility and bounded-regex validation. The
/// engine repeats these checks before compiling; config load rejects a bad
/// rule with the rule id instead of failing later in the WAF snapshot.
pub const MAX_WAF_PATTERN_BYTES: usize = 8192;
pub const MAX_WAF_REGEX_PATTERN_BYTES: usize = 1024;
pub const MAX_WAF_REGEX_SIZE_BYTES: usize = 256 * 1024;

fn validate_custom_operator(id: &str, rule: &WafCustomRuleConfig) -> Result<(), ConfigError> {
    if rule.pattern.len() > MAX_WAF_PATTERN_BYTES {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}`: pattern is {} bytes, maximum is {}",
            rule.pattern.len(),
            MAX_WAF_PATTERN_BYTES
        )));
    }
    let target = rule.target.trim().to_ascii_lowercase();
    let target = match target.split(':').next().unwrap_or("") {
        "response_status" => "status",
        other => other,
    };
    match rule.operator {
        WafRuleOperatorIr::Contains | WafRuleOperatorIr::Equals => {}
        WafRuleOperatorIr::BeginsWith | WafRuleOperatorIr::EndsWith => {}
        WafRuleOperatorIr::Regex => {
            if rule.pattern.len() > MAX_WAF_REGEX_PATTERN_BYTES {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}`: regex pattern is {} bytes, maximum is {}",
                    rule.pattern.len(),
                    MAX_WAF_REGEX_PATTERN_BYTES
                )));
            }
            let build = |pattern: &str| {
                if matches!(
                    target,
                    "body" | "header" | "response_body" | "response_header"
                ) {
                    regex::bytes::RegexBuilder::new(pattern)
                        .size_limit(MAX_WAF_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_WAF_REGEX_SIZE_BYTES)
                        .build()
                        .map(|_| ())
                } else {
                    regex::RegexBuilder::new(pattern)
                        .size_limit(MAX_WAF_REGEX_SIZE_BYTES)
                        .dfa_size_limit(MAX_WAF_REGEX_SIZE_BYTES)
                        .build()
                        .map(|_| ())
                }
            };
            build(&rule.pattern).map_err(|err| {
                ConfigError::Parse(format!("waf rule `{id}`: invalid regex pattern: {err}"))
            })?;
        }
        WafRuleOperatorIr::IpMatch => {
            if matches!(target, "country" | "body" | "response_body" | "status") {
                return Err(ConfigError::Parse(format!(
                    "waf rule `{id}`: operator `ipmatch` is not supported for target `{target}`"
                )));
            }
            parse_ip_match_pattern(&rule.pattern).map_err(|err| {
                ConfigError::Parse(format!("waf rule `{id}`: invalid ipmatch pattern: {err}"))
            })?;
        }
    }
    if matches!(target, "country")
        && !matches!(
            rule.operator,
            WafRuleOperatorIr::Contains | WafRuleOperatorIr::Equals
        )
    {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}`: target `country` supports only operator `contains` or `equals`"
        )));
    }
    // FIX-10: certificate identity targets. `ipmatch` compares an IP/CIDR
    // pattern against a peer address and has no meaning for a CN/SAN/subject
    // string; the fingerprint is a fixed-length hash so only exact `equals`
    // is meaningful (never a substring or regex over a public key hash).
    let tls_target = matches!(
        target,
        "tls.cn"
            | "tls.san"
            | "tls.subject"
            | "tls.fingerprint"
            | "tls.fp"
            | "request.auth.tls.cn"
            | "request.auth.tls.san"
            | "request.auth.tls.subject"
            | "request.auth.tls.fingerprint"
    );
    if tls_target && rule.operator == WafRuleOperatorIr::IpMatch {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}`: operator `ipmatch` is not supported for target `{target}`"
        )));
    }
    if matches!(
        target,
        "tls.cn"
            | "tls.san"
            | "tls.subject"
            | "request.auth.tls.cn"
            | "request.auth.tls.san"
            | "request.auth.tls.subject"
    ) {
        let max = if target.ends_with("subject") {
            1024
        } else {
            255
        };
        if rule.pattern.len() > max {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: target `{target}` pattern is {} bytes, maximum is {max}",
                rule.pattern.len()
            )));
        }
    }
    if matches!(
        target,
        "tls.fingerprint" | "tls.fp" | "request.auth.tls.fingerprint"
    ) {
        if rule.operator != WafRuleOperatorIr::Equals {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: target `tls.fingerprint` supports only operator `equals`"
            )));
        }
        let normalized: String = rule
            .pattern
            .chars()
            .filter(|c| *c != ':' && !c.is_ascii_whitespace())
            .collect();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConfigError::Parse(format!(
                "waf rule `{id}`: target `tls.fingerprint` pattern must be a 64-hex-character \
                 SHA-256 (':' separators and uppercase accepted)"
            )));
        }
    }
    if target == "client_ip" && rule.operator != WafRuleOperatorIr::IpMatch {
        return Err(ConfigError::Parse(format!(
            "waf rule `{id}`: target `client_ip` requires operator `ipmatch`"
        )));
    }
    Ok(())
}

fn parse_ip_match_pattern(pattern: &str) -> Result<Vec<ipnetwork::IpNetwork>, String> {
    let mut networks = Vec::new();
    for token in pattern
        .split([',', ' '])
        .filter(|token| !token.trim().is_empty())
    {
        networks.push(
            token
                .trim()
                .parse::<ipnetwork::IpNetwork>()
                .map_err(|err| format!("`{}` is not an IP/CIDR: {err}", token.trim()))?,
        );
    }
    if networks.is_empty() {
        return Err("at least one IP/CIDR is required".to_string());
    }
    Ok(networks)
}

fn phase_name(phase: WafPhaseIr) -> &'static str {
    match phase {
        WafPhaseIr::Connection => "connection",
        WafPhaseIr::RequestHeaders => "request_headers",
        WafPhaseIr::RequestBodyChunk => "request_body_chunk",
        WafPhaseIr::RequestBodyComplete => "request_body_complete",
        WafPhaseIr::ResponseHeaders => "response_headers",
        WafPhaseIr::ResponseBodyChunk => "response_body_chunk",
    }
}

fn validate_exclusion(exclusion: &WafExclusionConfig) -> Result<(), ConfigError> {
    let host_empty = exclusion.host.as_ref().is_none_or(|h| h.trim().is_empty());
    let path_empty = exclusion
        .path_prefix
        .as_ref()
        .is_none_or(|p| p.trim().is_empty());
    let method_empty = exclusion
        .method
        .as_ref()
        .is_none_or(|m| m.trim().is_empty());
    let rule_ids_empty =
        exclusion.rule_ids.is_empty() || exclusion.rule_ids.iter().all(|id| id.trim().is_empty());

    if rule_ids_empty {
        return Err(ConfigError::Parse(
            "waf.exclusion rule_ids must not be empty".into(),
        ));
    }

    if host_empty && path_empty && method_empty && rule_ids_empty {
        return Err(ConfigError::Parse(
            "waf.exclusion must specify host, path_prefix, method, or rule_ids".into(),
        ));
    }

    for id in &exclusion.rule_ids {
        if id.trim().is_empty() {
            return Err(ConfigError::Parse(
                "waf.exclusion rule_ids must not contain empty entries".into(),
            ));
        }
    }
    for field in &exclusion.fields {
        if field.trim().is_empty() {
            return Err(ConfigError::Parse(
                "waf.exclusion fields must not contain empty entries".into(),
            ));
        }
    }
    if exclusion.client_ips.len() > MAX_EXCLUSION_CLIENT_IPS {
        return Err(ConfigError::Parse(format!(
            "waf.exclusion client_ips has {} entries; maximum is {MAX_EXCLUSION_CLIENT_IPS}",
            exclusion.client_ips.len()
        )));
    }
    for raw in &exclusion.client_ips {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Parse(
                "waf.exclusion client_ips must not contain empty entries".into(),
            ));
        }
        if trimmed.parse::<ipnetwork::IpNetwork>().is_err()
            && trimmed.parse::<std::net::IpAddr>().is_err()
        {
            return Err(ConfigError::Parse(format!(
                "waf.exclusion client_ips entry `{trimmed}` is not an IP or CIDR"
            )));
        }
    }

    Ok(())
}

fn parse_match_target(raw: &str) -> Result<WafTargetKind, &'static str> {
    let raw = raw.trim();
    match raw {
        "path" => Ok(WafTargetKind::Path),
        "query" => Ok(WafTargetKind::Query),
        "body" => Ok(WafTargetKind::Body),
        "country" => Ok(WafTargetKind::Country),
        "client_ip" => Ok(WafTargetKind::ClientIp),
        "status" | "response_status" => Ok(WafTargetKind::Status),
        "response_body" => Ok(WafTargetKind::ResponseBody),
        // FIX-10: verified mTLS client identity. The `request.auth.tls.*`
        // spelling is the documented alias; both map to the same target.
        "tls.cn" | "request.auth.tls.cn" => Ok(WafTargetKind::TlsCommonName),
        "tls.san" | "request.auth.tls.san" => Ok(WafTargetKind::TlsSan),
        "tls.subject" | "request.auth.tls.subject" => Ok(WafTargetKind::TlsSubject),
        "tls.fingerprint" | "tls.fp" | "request.auth.tls.fingerprint" => {
            Ok(WafTargetKind::TlsFingerprint)
        }
        _ if raw.starts_with("header:") => {
            let name = raw.strip_prefix("header:").unwrap_or("").trim();
            if name.is_empty() {
                Err("header target requires non-empty name after header:")
            } else {
                Ok(WafTargetKind::Header)
            }
        }
        _ if raw.starts_with("response_header:") => {
            let name = raw.strip_prefix("response_header:").unwrap_or("").trim();
            if name.is_empty() {
                Err("response_header target requires non-empty name after response_header:")
            } else {
                Ok(WafTargetKind::ResponseHeader)
            }
        }
        _ => Err(
            "expected path, query, body, country, client_ip, status, response_body, \
             response_header:<name>, header:<name>, tls.cn, tls.san, tls.subject, or \
             tls.fingerprint",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fingerprint, AppConfig};

    const MINIMAL: &str = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["api"]
[[route]]
name = "api"
match = { path = "/api" }
upstream = "backend"
[[upstream]]
name = "backend"
target = "http://127.0.0.1:9000"
"#;

    #[test]
    fn waf_ip_entries_parse_plain_and_detailed() {
        let input = format!(
            r#"
{MINIMAL}
[waf.ip]
whitelist = ["10.0.0.0/8", "192.0.2.7"]
blacklist = [
  "198.51.100.0/24",
  {{ ip = "203.0.113.10", until = "2099-11-14T08:30:00Z", reason = "repeated 404 scanning" }},
]
"#
        );
        let config: AppConfig = input.parse().expect("parse [waf.ip]");
        assert_eq!(config.waf.ip.whitelist.len(), 2);
        assert_eq!(config.waf.ip.blacklist.len(), 2);
        assert_eq!(config.waf.ip.blacklist[0].network(), "198.51.100.0/24");
        assert_eq!(config.waf.ip.blacklist[1].network(), "203.0.113.10");
        assert_eq!(
            config.waf.ip.blacklist[1].reason(),
            Some("repeated 404 scanning")
        );
        assert!(config.waf.ip.blacklist[1]
            .until_system_time()
            .expect("parsed expiry")
            .is_some());
        assert!(config.waf.ip.whitelist[0].until().is_none());
    }

    #[test]
    fn waf_custom_operator_defaults_to_contains_and_regex_parses() {
        let default_input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "literal"
pattern = "a.c"
target = "path"
action = "block"
phases = ["request_headers"]
"#
        );
        let config: AppConfig = default_input.parse().expect("default operator");
        assert_eq!(
            config.waf.rulesets[0].rules[0].operator,
            WafRuleOperatorIr::Contains
        );

        let regex_input = default_input.replace(
            "pattern = \"a.c\"",
            "pattern = \"^/admin/[0-9]+$\"\noperator = \"regex\"",
        );
        let config: AppConfig = regex_input.parse().expect("regex operator");
        assert_eq!(
            config.waf.rulesets[0].rules[0].operator,
            WafRuleOperatorIr::Regex
        );
    }

    #[test]
    fn waf_custom_pattern_has_a_hard_size_cap() {
        let pattern = "a".repeat(MAX_WAF_PATTERN_BYTES + 1);
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "huge-pattern"
pattern = "{pattern}"
target = "path"
action = "block"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("maximum is 8192"), "{err}");
    }

    fn tls_rule_config(
        id: &str,
        target: &str,
        operator: &str,
        pattern: &str,
        phases: &str,
    ) -> String {
        format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "{id}"
pattern = "{pattern}"
target = "{target}"
operator = "{operator}"
action = "block"
phases = [{phases}]
"#
        )
    }

    #[test]
    fn f10_waf_tls_targets_parse_and_validate() {
        // Canonical spellings and the documented `request.auth.tls.*` aliases.
        for target in [
            "tls.cn",
            "tls.san",
            "tls.subject",
            "request.auth.tls.cn",
            "request.auth.tls.san",
            "request.auth.tls.subject",
        ] {
            let text = tls_rule_config(
                "tls",
                target,
                "equals",
                "allowed-client",
                r#""request_headers""#,
            );
            let cfg: AppConfig = text.parse().unwrap_or_else(|err| {
                panic!("target {target} must be accepted: {err}");
            });
            assert_eq!(cfg.waf.rulesets[0].rules[0].target, target);
        }
        for target in ["tls.fingerprint", "request.auth.tls.fingerprint", "tls.fp"] {
            let fp = "ab".repeat(32);
            let text = tls_rule_config("tls", target, "equals", &fp, r#""request_headers""#);
            text.parse::<AppConfig>()
                .unwrap_or_else(|err| panic!("target {target} must be accepted: {err}"));
        }
        // Body phases carry the same request view.
        let text = tls_rule_config(
            "tls",
            "tls.cn",
            "contains",
            "client",
            r#""request_body_chunk""#,
        );
        text.parse::<AppConfig>().expect("body phase accepted");
    }

    #[test]
    fn f10_waf_tls_targets_fail_closed() {
        // ipmatch is meaningless for a certificate string.
        for target in ["tls.cn", "tls.san", "tls.subject"] {
            let text = tls_rule_config(
                "bad",
                target,
                "ipmatch",
                "10.0.0.0/8",
                r#""request_headers""#,
            );
            let err = text.parse::<AppConfig>().unwrap_err().to_string();
            assert!(err.contains("ipmatch"), "{target}: {err}");
        }
        // Fingerprint only supports equals and must be a 64-hex SHA-256.
        let err = tls_rule_config(
            "bad",
            "tls.fingerprint",
            "contains",
            &"ab".repeat(32),
            r#""request_headers""#,
        )
        .parse::<AppConfig>()
        .unwrap_err()
        .to_string();
        assert!(err.contains("equals"), "{err}");
        let err = tls_rule_config(
            "bad",
            "tls.fingerprint",
            "equals",
            "abcd",
            r#""request_headers""#,
        )
        .parse::<AppConfig>()
        .unwrap_err()
        .to_string();
        assert!(err.contains("64-hex"), "{err}");
        // Uppercase and ':' separators are accepted for fingerprints.
        let openssl = "AB:".repeat(31) + "AB";
        tls_rule_config(
            "ok",
            "tls.fingerprint",
            "equals",
            &openssl,
            r#""request_headers""#,
        )
        .parse::<AppConfig>()
        .expect("openssl-style fingerprint accepted");
        // A TLS target has no value at connection admission.
        let err = tls_rule_config("bad", "tls.cn", "equals", "x", r#""connection""#)
            .parse::<AppConfig>()
            .unwrap_err()
            .to_string();
        assert!(err.contains("connection"), "{err}");
        // Unknown spellings stay rejected.
        let err = tls_rule_config("bad", "tls.cn2", "equals", "x", r#""request_headers""#)
            .parse::<AppConfig>()
            .unwrap_err()
            .to_string();
        assert!(err.contains("target invalid"), "{err}");
    }

    #[test]
    fn waf_custom_invalid_regex_is_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "bad-regex"
pattern = "[unclosed"
target = "path"
operator = "regex"
action = "block"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("invalid regex pattern"), "{err}");
    }

    #[test]
    fn waf_custom_oversized_regex_is_rejected() {
        let pattern = "a".repeat(MAX_WAF_REGEX_PATTERN_BYTES + 1);
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "huge-regex"
pattern = "{pattern}"
target = "path"
operator = "regex"
action = "block"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("maximum"), "{err}");
    }

    #[test]
    fn waf_custom_ipmatch_country_target_is_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "ip-country"
pattern = "10.0.0.0/8"
target = "country"
operator = "ipmatch"
action = "block"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("ipmatch"), "{err}");
    }

    #[test]
    fn waf_custom_response_phases_are_accepted() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "response-header-rule"
pattern = "text/html"
target = "response_header:content-type"
action = "block"
phases = ["response_headers"]

[[waf.ruleset.rule]]
id = "response-status-rule"
pattern = "500"
target = "status"
action = "log"
phases = ["response_headers"]

[[waf.ruleset.rule]]
id = "response-body-rule"
pattern = "stack trace"
target = "response_body"
action = "block"
phases = ["response_body_chunk"]
"#
        );
        let config: AppConfig = input.parse().expect("response-phase custom rules");
        assert_eq!(config.waf.rulesets[0].rules.len(), 3);
    }

    #[test]
    fn waf_custom_connection_phase_is_accepted_for_connection_targets() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "connection-ip-rule"
pattern = "203.0.113.0/24"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection"]
"#
        );
        let config: AppConfig = input.parse().expect("connection-phase custom rule");
        assert_eq!(config.waf.rulesets[0].rules[0].phases.len(), 1);
    }

    #[test]
    fn waf_connection_phase_with_active_http3_is_accepted() {
        let input = format!(
            r#"
{MINIMAL}
[http3]
enabled = true
listen = "127.0.0.1:8443"
[waf]
enabled = true
mode = "block"
[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "connection-ip-rule"
pattern = "203.0.113.0/24"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection"]
"#
        );
        // FIX-04: HTTP/3 now enforces connection-phase rules at the core
        // post-accept/pre-dispatch lifecycle hook, so the config must load
        // with an active HTTP/3 listener instead of failing closed.
        let config: AppConfig = input
            .parse()
            .expect("connection-phase custom rule with active http3");
        assert!(config.http3.enabled);
        assert_eq!(config.waf.rulesets[0].rules[0].phases.len(), 1);
    }

    #[test]
    fn waf_custom_connection_phase_with_request_target_is_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "connection-path-rule"
pattern = "/admin"
target = "path"
action = "block"
phases = ["connection"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("connection"), "{err}");
        assert!(err.to_string().contains("supports only"), "{err}");
    }

    #[test]
    fn waf_custom_connection_phase_cannot_be_combined_with_request_phases() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "mixed-phase-rule"
pattern = "203.0.113.0/24"
target = "client_ip"
operator = "ipmatch"
action = "block"
phases = ["connection", "request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("cannot be combined"), "{err}");
    }

    #[test]
    fn waf_custom_response_body_target_in_headers_phase_is_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "body-in-headers"
pattern = "secret"
target = "response_body"
action = "block"
phases = ["response_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("cannot be enforced"), "{err}");
        assert!(err.to_string().contains("response_body"), "{err}");
    }

    #[test]
    fn waf_custom_request_body_target_only_in_body_phases() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "body-in-header-phase"
pattern = "secret"
target = "body"
action = "block"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("cannot be enforced"), "{err}");
        assert!(err.to_string().contains("request body"), "{err}");
    }

    #[test]
    fn waf_custom_country_response_phase_requires_geoip() {
        let without = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "country-response"
pattern = "US"
target = "country"
action = "block"
phases = ["response_headers"]
"#
        );
        let err = without.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("country"), "{err}");
        assert!(err.to_string().contains("geoip"), "{err}");

        let with = format!(
            r#"
{MINIMAL}
[geoip]
enabled = true
database = "/tmp/geoip-test.mmdb"

[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "country-response"
pattern = "US"
target = "country"
action = "block"
phases = ["response_headers"]
"#
        );
        let config: AppConfig = with.parse().expect("country response phase with GeoIP");
        assert_eq!(config.waf.rulesets[0].rules[0].target.as_str(), "country");
    }

    #[test]
    fn waf_custom_status_target_in_request_phase_is_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "status-in-request"
pattern = "200"
target = "status"
action = "log"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("cannot be enforced"), "{err}");
        assert!(err.to_string().contains("status"), "{err}");
    }

    #[test]
    fn waf_custom_request_phases_are_accepted() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"

[[waf.ruleset]]
id = "r"
[[waf.ruleset.rule]]
id = "request-rule"
pattern = "a.c"
target = "path"
action = "block"
phases = ["request_headers", "request_body_complete"]
"#
        );
        let config: AppConfig = input.parse().expect("request-phase custom rule");
        assert_eq!(config.waf.rulesets[0].rules[0].phases.len(), 2);
    }

    #[test]
    fn waf_ip_absent_is_empty_and_defaults_still_parse() {
        let config: AppConfig = MINIMAL.parse().expect("parse");
        assert!(config.waf.ip.whitelist.is_empty());
        assert!(config.waf.ip.blacklist.is_empty());
    }

    #[test]
    fn waf_ip_invalid_network_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.ip]
blacklist = ["not-an-address"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("waf.ip.blacklist"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn waf_ip_invalid_until_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.ip]
blacklist = [{{ ip = "203.0.113.10", until = "tomorrow" }}]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("RFC 3339"), "{err}");
    }

    #[test]
    fn waf_ip_empty_reason_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.ip]
whitelist = [{{ ip = "10.0.0.0/8", reason = "  " }}]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("reason"), "{err}");
    }

    #[test]
    fn waf_ip_unknown_entry_field_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.ip]
blacklist = [{{ ip = "203.0.113.10", ttl = 60 }}]
"#
        );
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn absent_waf_defaults() {
        let config: AppConfig = MINIMAL.parse().expect("parse");
        assert!(config.waf.enabled);
        assert_eq!(config.waf.mode, WafModeIr::Block);
        assert_eq!(config.waf.engine, WafEngineIr::Native);
        assert_eq!(config.waf.max_inspection_body_bytes, 67_108_864);
        assert_eq!(
            config.waf.on_inspection_limit,
            WafOnInspectionLimitIr::Block
        );
        assert_eq!(
            config.waf.fail_policy,
            WafFailPolicyIr::ClosedForInvalidRules
        );
        assert_eq!(config.waf.abuse.mode, WafAbuseMode::Off);
        assert_eq!(config.waf.abuse.requests_per_second, 10);
        assert_eq!(config.waf.abuse.burst, 20);
        assert_eq!(config.waf.abuse.violation_threshold, 0);
        assert_eq!(config.waf.abuse.violation_window_seconds, 60);
        assert_eq!(config.waf.abuse.ban_seconds, 300);
        assert_eq!(config.waf.abuse.provider, WafCaptchaProvider::Native);
        assert!(config.waf.abuse.site_key.is_none());
        assert!(config.waf.rulesets.is_empty());
        assert!(config.waf.exclusions.is_empty());
    }

    #[test]
    fn best_effort_fail_policy_is_accepted() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
fail_policy = "best_effort"
"#
        );
        let config: AppConfig = input.parse().expect("best-effort policy must parse");
        assert_eq!(config.waf.fail_policy, WafFailPolicyIr::BestEffort);
    }

    #[test]
    fn full_waf_block_parses() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
enabled = true
mode = "block"
engine = "native"
max_inspection_body_bytes = 65536
on_inspection_limit = "block"
fail_policy = "closed_for_invalid_rules"

[waf.abuse]
mode = "rate_limit"
requests_per_second = 5
burst = 15
violation_threshold = 20
violation_window_seconds = 120
ban_seconds = 600

[[waf.ruleset]]
id = "exyonq-core"
enabled = true

[[waf.exclusion]]
host = "example.com"
path_prefix = "/upload"
method = "POST"
phases = ["request_body_chunk", "request_body_complete"]
fields = ["body"]
rule_ids = ["EXY-XSS-1001"]
"#
        );
        let config: AppConfig = input.parse().expect("parse");
        assert_eq!(config.waf.mode, WafModeIr::Block);
        assert_eq!(config.waf.max_inspection_body_bytes, 65536);
        assert_eq!(
            config.waf.on_inspection_limit,
            WafOnInspectionLimitIr::Block
        );
        assert_eq!(config.waf.abuse.mode, WafAbuseMode::RateLimit);
        assert_eq!(config.waf.abuse.violation_threshold, 20);
        assert_eq!(config.waf.abuse.violation_window_seconds, 120);
        assert_eq!(config.waf.abuse.ban_seconds, 600);
        assert_eq!(config.waf.rulesets.len(), 1);
        assert_eq!(config.waf.rulesets[0].id, "exyonq-core");
        assert_eq!(config.waf.exclusions.len(), 1);
        assert_eq!(config.waf.exclusions[0].phases.len(), 2);
        assert_eq!(config.waf.exclusions[0].fields, vec!["body".to_string()]);
    }

    #[test]
    fn waf_abuse_invalid_mode_fails_parse() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "not_a_mode"
"#
        );
        assert!(input.parse::<AppConfig>().is_err());
    }

    #[test]
    fn waf_abuse_zero_rps_when_enabled_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "challenge"
requests_per_second = 0
burst = 20
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("waf.abuse"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn external_captcha_requires_site_key_and_secret_env() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "challenge"
provider = "recaptcha"
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("site_key"), "{err}");

        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "challenge"
provider = "recaptcha"
site_key = "k"
secret_env = "RECAPTCHA_SECRET"
"#
        );
        let config: AppConfig = input.parse().expect("provider config");
        assert_eq!(config.waf.abuse.provider, WafCaptchaProvider::Recaptcha);
    }

    #[test]
    fn recaptcha_v3_provider_parses() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "challenge"
provider = "recaptcha_v3"
site_key = "public-v3-key"
secret_env = "RECAPTCHA_V3_SECRET"
"#
        );
        let config: AppConfig = input.parse().expect("v3 provider config");
        assert_eq!(config.waf.abuse.provider, WafCaptchaProvider::RecaptchaV3);
    }

    #[test]
    fn duplicate_ruleset_id_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[[waf.ruleset]]
id = "a"
[[waf.ruleset]]
id = "a"
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("duplicate waf.ruleset"), "{err}");
    }

    #[test]
    fn duplicate_rule_id_across_rulesets_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[[waf.ruleset]]
id = "a"
[[waf.ruleset.rule]]
id = "R1"
pattern = "x"
target = "path"
action = "block"
phases = ["request_headers"]

[[waf.ruleset]]
id = "b"
[[waf.ruleset.rule]]
id = "R1"
pattern = "y"
target = "query"
action = "log"
phases = ["request_headers"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("duplicate waf rule id"), "{err}");
    }

    #[test]
    fn empty_exclusion_rule_ids_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[[waf.exclusion]]
host = "example.com"
rule_ids = []
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("rule_ids"), "{err}");
    }

    #[test]
    fn zero_max_inspection_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf]
max_inspection_body_bytes = 0
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("max_inspection_body_bytes"),
            "{err}"
        );
    }

    #[test]
    fn fingerprint_changes_when_abuse_mode_changes() {
        let config: AppConfig = MINIMAL.parse().unwrap();
        let base = fingerprint(&config);
        let mut changed = config.clone();
        changed.waf.abuse.mode = WafAbuseMode::RateLimit;
        assert_ne!(base, fingerprint(&changed));
    }

    #[test]
    fn violation_threshold_requires_abuse_mode() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
violation_threshold = 20
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("violation_threshold"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn zero_violation_window_rejected() {
        let input = format!(
            r#"
{MINIMAL}
[waf.abuse]
mode = "rate_limit"
violation_threshold = 20
violation_window_seconds = 0
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(
            err.to_string().contains("violation_window_seconds"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn fingerprint_changes_when_violation_threshold_changes() {
        let config: AppConfig = MINIMAL.parse().unwrap();
        let base = fingerprint(&config);
        let mut changed = config.clone();
        changed.waf.abuse.mode = WafAbuseMode::RateLimit;
        changed.waf.abuse.violation_threshold = 20;
        assert_ne!(base, fingerprint(&changed));
    }

    #[test]
    fn fingerprint_changes_when_waf_mode_changes() {
        let config: AppConfig = MINIMAL.parse().unwrap();
        let base = fingerprint(&config);
        let mut changed = config.clone();
        // Default is Block; flip to Monitor so this still proves the mode is
        // part of the fingerprint.
        changed.waf.mode = WafModeIr::Monitor;
        assert_ne!(base, fingerprint(&changed));
    }
    #[test]
    fn exclusion_client_ips_accept_ip_and_cidr() {
        let input = format!(
            r#"
{MINIMAL}
[[waf.exclusion]]
client_ips = ["81.2.69.160/32", "2001:db8::1", "198.51.100.0/24"]
rule_ids = ["9100"]
"#
        );
        let config: AppConfig = input.parse().expect("valid exclusion client_ips");
        assert_eq!(config.waf.exclusions[0].client_ips.len(), 3);
    }

    #[test]
    fn exclusion_client_ips_invalid_or_empty_rejected() {
        for bad in ["not-an-ip", ""] {
            let input = format!(
                r#"
{MINIMAL}
[[waf.exclusion]]
client_ips = ["{bad}"]
rule_ids = ["9100"]
"#
            );
            assert!(
                input.parse::<AppConfig>().is_err(),
                "client_ips entry {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn exclusion_client_ips_overflow_rejected() {
        let entries = (0..=MAX_EXCLUSION_CLIENT_IPS)
            .map(|n| format!("\"198.51.{}.{}/32\"", n / 256, n % 256))
            .collect::<Vec<_>>()
            .join(", ");
        let input = format!(
            r#"
{MINIMAL}
[[waf.exclusion]]
client_ips = [{entries}]
rule_ids = ["9100"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("client_ips"), "{err}");
    }

    // --- 2026-12-27: native route/vhost scope and terminal actions ---

    fn scoped_rule_input(rule_body: &str) -> String {
        let phases = if rule_body.contains("phases =") {
            ""
        } else {
            "phases = [\"request_headers\"]\n"
        };
        let target = if rule_body.contains("target =") {
            ""
        } else {
            "target = \"path\"\n"
        };
        let pattern = if rule_body.contains("pattern =") {
            ""
        } else {
            "pattern = \"secret\"\n"
        };
        format!(
            r#"
{MINIMAL}
[[waf.ruleset]]
id = "scoped"
[[waf.ruleset.rule]]
id = "scoped-rule"
{pattern}{target}{phases}{rule_body}
"#
        )
    }

    #[test]
    fn native_rule_scope_and_terminal_actions_parse() {
        let input = scoped_rule_input(
            r#"action = "redirect"
status = 301
location = "https://example.test/moved"
hosts = ["example.test"]
routes = ["api"]"#,
        );
        let config: AppConfig = input.parse().expect("scoped redirect parses");
        let rule = &config.waf.rulesets[0].rules[0];
        assert_eq!(rule.hosts, vec!["example.test"]);
        assert_eq!(rule.routes, vec!["api"]);
        assert_eq!(rule.action, WafRuleActionIr::Redirect);
        assert_eq!(rule.status, Some(301));
        assert_eq!(rule.location.as_deref(), Some("https://example.test/moved"));

        let status_input = scoped_rule_input("action = \"status\"\nstatus = 418");
        let config: AppConfig = status_input.parse().expect("status 418 parses");
        assert_eq!(
            config.waf.rulesets[0].rules[0].action,
            WafRuleActionIr::Status
        );

        let close_input = scoped_rule_input("action = \"444\"");
        let config: AppConfig = close_input.parse().expect("444 parses");
        assert_eq!(
            config.waf.rulesets[0].rules[0].action,
            WafRuleActionIr::Close
        );
        let alias: AppConfig = scoped_rule_input("action = \"close\"")
            .parse()
            .expect("close alias");
        assert_eq!(
            alias.waf.rulesets[0].rules[0].action,
            WafRuleActionIr::Close
        );
    }

    #[test]
    fn native_rule_scope_participates_in_fingerprint() {
        let plain: AppConfig = scoped_rule_input("action = \"block\"").parse().unwrap();
        let scoped: AppConfig =
            scoped_rule_input("action = \"block\"\nhosts = [\"example.test\"]\nroutes = [\"api\"]")
                .parse()
                .unwrap();
        assert_ne!(fingerprint(&plain), fingerprint(&scoped));
        // Serialized absent scope fields must not appear (stable canonical form).
        let canon = serde_json::to_string(&plain.waf).unwrap();
        assert!(!canon.contains("hosts"));
        assert!(!canon.contains("routes"));
    }

    #[test]
    fn native_rule_scope_rejects_unknown_route_and_bad_host() {
        for bad in [
            "action = \"block\"\nroutes = [\"missing\"]",
            "action = \"block\"\nroutes = [\"\"]",
            "action = \"block\"\nroutes = [\"api\", \"api\"]",
            "action = \"block\"\nhosts = [\"bad host\"]",
            "action = \"block\"\nhosts = [\"example.test\", \"EXAMPLE.TEST\"]",
            "action = \"block\"\nhosts = [\"https://example.test\"]",
        ] {
            let err = scoped_rule_input(bad).parse::<AppConfig>().unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("waf rule `scoped-rule`")
                    && (msg.contains("routes") || msg.contains("hosts")),
                "diagnostic must identify rule and field for {bad}: {msg}"
            );
        }
    }

    #[test]
    fn native_rule_scope_rejects_connection_phase() {
        let input = format!(
            r#"
{MINIMAL}
[[waf.ruleset]]
id = "scoped"
[[waf.ruleset.rule]]
id = "conn-scoped"
pattern = "198.51.100.0/24"
target = "client_ip"
operator = "ipmatch"
phases = ["connection"]
action = "block"
hosts = ["example.test"]
"#
        );
        let err = input.parse::<AppConfig>().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("hosts") && msg.contains("connection"), "{msg}");
    }

    #[test]
    fn redirect_action_validation_rejects_bad_status_location_and_phases() {
        for bad in [
            "action = \"redirect\"\nstatus = 302",
            "action = \"redirect\"\nlocation = \"/moved\"",
            "action = \"redirect\"\nstatus = 300\nlocation = \"/moved\"",
            "action = \"redirect\"\nstatus = 302\nlocation = \"//evil.test\"",
            "action = \"redirect\"\nstatus = 302\nlocation = \"relative\"",
            "action = \"redirect\"\nstatus = 302\nlocation = \"https://example.test/\\r\\nX-Evil: 1\"",
            "action = \"redirect\"\nstatus = 302\nlocation = \"/moved\"\nphases = [\"connection\"]",
        ] {
            let err = scoped_rule_input(bad).parse::<AppConfig>().unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("scoped-rule")
                    && (msg.contains("status")
                        || msg.contains("location")
                        || msg.contains("action")
                        || msg.contains("connection")),
                "bad redirect {bad}: {msg}"
            );
        }
        // response_headers is allowed for redirect/status; response_body_chunk is not.
        let ok: AppConfig = scoped_rule_input("action = \"redirect\"\nstatus = 307\nlocation = \"/moved\"\nphases = [\"response_headers\"]").parse().expect("redirect response_headers");
        assert_eq!(
            ok.waf.rulesets[0].rules[0].action,
            WafRuleActionIr::Redirect
        );
        let err = scoped_rule_input("action = \"redirect\"\nstatus = 307\nlocation = \"/moved\"\nphases = [\"response_body_chunk\"]").parse::<AppConfig>().unwrap_err();
        assert!(err.to_string().contains("response_body_chunk"), "{err}");
    }

    #[test]
    fn status_action_validation_and_forbidden_fields() {
        for bad in [
            "action = \"status\"",
            "action = \"status\"\nstatus = 444",
            "action = \"status\"\nstatus = 199",
            "action = \"status\"\nstatus = 600",
            "action = \"status\"\nstatus = 418\nlocation = \"/nope\"",
            "action = \"allow\"\nstatus = 418",
            "action = \"block\"\nlocation = \"/nope\"",
        ] {
            let err = scoped_rule_input(bad).parse::<AppConfig>().unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("scoped-rule"), "bad status {bad}: {msg}");
        }
        let ok: AppConfig =
            scoped_rule_input("action = \"status\"\nstatus = 451\nphases = [\"response_headers\"]")
                .parse()
                .expect("451 response_headers");
        assert_eq!(ok.waf.rulesets[0].rules[0].status, Some(451));
    }

    #[test]
    fn close_action_validation_rejects_fields_and_response_phases() {
        for bad in [
            "action = \"444\"\nstatus = 200",
            "action = \"444\"\nlocation = \"/nope\"",
            "action = \"444\"\nphases = [\"response_headers\"]",
            "action = \"444\"\nphases = [\"response_body_chunk\"]",
            "action = \"444\"\nphases = [\"connection\"]\ntarget = \"client_ip\"\npattern = \"198.51.100.0/24\"\noperator = \"ipmatch\"",
        ] {
            let err = scoped_rule_input(bad).parse::<AppConfig>().unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("scoped-rule"), "bad 444 {bad}: {msg}");
        }
        let ok: AppConfig = scoped_rule_input(
            "action = \"444\"\nphases = [\"request_body_complete\"]\ntarget = \"body\"",
        )
        .parse()
        .expect("444 body phase");
        assert_eq!(ok.waf.rulesets[0].rules[0].action, WafRuleActionIr::Close);
    }
}
