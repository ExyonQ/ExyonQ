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
//! Built-in EXY-* detectors (WAF3). Reimplemented for ExyonQ — not a Pingora port.

use crate::exclusion::CompiledExclusion;
use crate::normalize::{normalize_text, NormalizeBudget};
use exyonq_waf_api::{
    WafAction, WafEvidence, WafIpEntryEvidence, WafIpList, WafPhase, WafRequest, WafRuleId,
    WafTransform, WafViolation,
};
use ipnetwork::IpNetwork;
use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::SystemTime;

/// Toggle for one built-in detector family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorToggle {
    pub enabled: bool,
    pub action: WafAction,
}

impl DetectorToggle {
    pub fn block() -> Self {
        Self {
            enabled: true,
            action: WafAction::Block,
        }
    }

    pub fn log() -> Self {
        Self {
            enabled: true,
            action: WafAction::Log,
        }
    }

    pub fn off() -> Self {
        Self {
            enabled: false,
            action: WafAction::Allow,
        }
    }
}

/// One client-IP allow/deny entry (compiled into snapshot).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpFilterEntry {
    /// IP or CIDR text, kept verbatim for logs and metrics.
    pub network: String,
    /// Instant after which the entry no longer applies (TTL expiry).
    pub until: Option<SystemTime>,
    /// Operator reason recorded with the violation.
    pub reason: Option<String>,
}

impl IpFilterEntry {
    /// Entry with no expiry and no reason (`[waf.ruleset.builtins.ip_filter]`).
    pub fn plain(network: impl Into<String>) -> Self {
        Self {
            network: network.into(),
            until: None,
            reason: None,
        }
    }

    /// True while the entry applies at `now` (no `until` means forever).
    pub fn is_active_at(&self, now: SystemTime) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

/// IP / CIDR filter config (compiled into snapshot).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpFilterInput {
    pub enabled: bool,
    pub whitelist: Vec<IpFilterEntry>,
    pub blacklist: Vec<IpFilterEntry>,
}

/// Built-in detector pack (exyonq-core ruleset).
#[derive(Debug, Clone)]
pub struct BuiltinDetectorsInput {
    pub sql_injection: DetectorToggle,
    pub xss: DetectorToggle,
    pub path_traversal: DetectorToggle,
    pub command_injection: DetectorToggle,
    pub header_anomaly: DetectorToggle,
    pub bot_ua: DetectorToggle,
    pub ip_filter: IpFilterInput,
}

impl Default for BuiltinDetectorsInput {
    fn default() -> Self {
        Self {
            sql_injection: DetectorToggle::block(),
            xss: DetectorToggle::block(),
            path_traversal: DetectorToggle::block(),
            command_injection: DetectorToggle::block(),
            // Weak signals — prefer Log until product policy hardens.
            header_anomaly: DetectorToggle::log(),
            bot_ua: DetectorToggle::log(),
            ip_filter: IpFilterInput::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PatternRule {
    pub id: &'static str,
    pub re: Regex,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledDetectors {
    pub normalize: NormalizeBudget,
    pub sql: Option<(DetectorToggle, Vec<PatternRule>)>,
    pub xss: Option<(DetectorToggle, Vec<PatternRule>)>,
    pub path: Option<(DetectorToggle, Vec<PatternRule>)>,
    /// Narrower path signatures for the `body` field: traversal and critical
    /// system paths remain; low-signal tokens (`.htaccess`, `.env`, `id_rsa`)
    /// would otherwise fire on authored article titles and analytics payloads.
    pub path_body: Vec<PatternRule>,
    pub cmd: Option<(DetectorToggle, Vec<PatternRule>)>,
    pub header_anomaly: Option<DetectorToggle>,
    pub bot: Option<(DetectorToggle, Vec<PatternRule>, Vec<&'static str>)>,
    pub ip: Option<CompiledIpFilter>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledIpEntry {
    pub net: IpNetwork,
    pub entry: String,
    pub until: Option<SystemTime>,
    pub reason: Option<String>,
}

impl CompiledIpEntry {
    fn is_active_at(&self, now: SystemTime) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledIpFilter {
    pub action: WafAction,
    pub whitelist: Vec<CompiledIpEntry>,
    pub blacklist: Vec<CompiledIpEntry>,
}

const SAFE_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "connection",
    "content-length",
    "content-type",
    "host",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "upgrade-insecure-requests",
];

pub(crate) fn compile_detectors(
    input: &BuiltinDetectorsInput,
    normalize: NormalizeBudget,
) -> Result<CompiledDetectors, String> {
    Ok(CompiledDetectors {
        normalize,
        sql: if input.sql_injection.enabled {
            Some((input.sql_injection, compile_patterns(SQL_PATTERNS)?))
        } else {
            None
        },
        xss: if input.xss.enabled {
            Some((input.xss, compile_patterns(XSS_PATTERNS)?))
        } else {
            None
        },
        path: if input.path_traversal.enabled {
            Some((input.path_traversal, compile_patterns(PATH_PATTERNS)?))
        } else {
            None
        },
        path_body: if input.path_traversal.enabled {
            compile_patterns(BODY_PATH_PATTERNS)?
        } else {
            Vec::new()
        },
        cmd: if input.command_injection.enabled {
            Some((input.command_injection, compile_patterns(CMD_PATTERNS)?))
        } else {
            None
        },
        header_anomaly: if input.header_anomaly.enabled {
            Some(input.header_anomaly)
        } else {
            None
        },
        bot: if input.bot_ua.enabled {
            Some((
                input.bot_ua,
                compile_patterns(BAD_BOT_PATTERNS)?,
                GOOD_BOT_IDS.to_vec(),
            ))
        } else {
            None
        },
        ip: if input.ip_filter.enabled {
            Some(compile_ip_filter(&input.ip_filter)?)
        } else {
            None
        },
    })
}

fn compile_patterns(specs: &[(&'static str, &'static str)]) -> Result<Vec<PatternRule>, String> {
    specs
        .iter()
        .map(|(id, pat)| {
            Regex::new(pat)
                .map(|re| PatternRule { id, re })
                .map_err(|e| format!("{id}: {e}"))
        })
        .collect()
}

fn compile_ip_filter(input: &IpFilterInput) -> Result<CompiledIpFilter, String> {
    let mut whitelist = Vec::with_capacity(input.whitelist.len());
    for e in &input.whitelist {
        whitelist.push(compile_ip_entry(e)?);
    }
    let mut blacklist = Vec::with_capacity(input.blacklist.len());
    for e in &input.blacklist {
        blacklist.push(compile_ip_entry(e)?);
    }
    Ok(CompiledIpFilter {
        action: WafAction::Block,
        whitelist,
        blacklist,
    })
}

fn compile_ip_entry(entry: &IpFilterEntry) -> Result<CompiledIpEntry, String> {
    Ok(CompiledIpEntry {
        net: parse_ip_or_cidr(&entry.network)?,
        entry: entry.network.clone(),
        until: entry.until,
        reason: entry.reason.clone(),
    })
}

fn parse_ip_or_cidr(s: &str) -> Result<IpNetwork, String> {
    if let Ok(net) = IpNetwork::from_str(s) {
        return Ok(net);
    }
    let ip = IpAddr::from_str(s).map_err(|_| format!("invalid IP/CIDR: {s}"))?;
    match ip {
        IpAddr::V4(v4) => IpNetwork::new(IpAddr::V4(v4), 32).map_err(|e| e.to_string()),
        IpAddr::V6(v6) => IpNetwork::new(IpAddr::V6(v6), 128).map_err(|e| e.to_string()),
    }
}

impl CompiledDetectors {
    pub(crate) fn evaluate(
        &self,
        phase: WafPhase,
        req: &WafRequest<'_>,
        body_chunk: Option<&[u8]>,
        exclusions: &[CompiledExclusion],
    ) -> Vec<(WafViolation, WafAction)> {
        let mut hits = Vec::new();

        match phase {
            WafPhase::Connection | WafPhase::RequestHeaders => {
                if let Some(ip) = &self.ip {
                    if let Some(v) = check_ip(ip, req.client_ip) {
                        push_hit(&mut hits, exclusions, req, v, ip.action);
                    }
                }
                if matches!(phase, WafPhase::RequestHeaders) {
                    self.scan_request_fields(req, &mut hits, exclusions);
                    if let Some(toggle) = self.header_anomaly {
                        if let Some(v) = check_header_anomaly(req, WafPhase::RequestHeaders) {
                            push_hit(&mut hits, exclusions, req, v, toggle.action);
                        }
                    }
                    if let Some((toggle, bad, good)) = &self.bot {
                        if let Some(v) = check_bot(req, bad, good) {
                            push_hit(&mut hits, exclusions, req, v, toggle.action);
                        }
                    }
                }
            }
            WafPhase::RequestBodyChunk | WafPhase::RequestBodyComplete => {
                if let Some(raw) = body_chunk {
                    // Lossy UTF-8: binary bodies must still be inspected (no silent skip).
                    let body = String::from_utf8_lossy(raw);
                    self.scan_haystack(
                        body.as_ref(),
                        "body",
                        phase,
                        req,
                        &mut hits,
                        exclusions,
                        /*injection*/ true,
                    );
                }
            }
            WafPhase::ResponseHeaders | WafPhase::ResponseBodyChunk => {}
        }

        hits
    }

    fn scan_request_fields(
        &self,
        req: &WafRequest<'_>,
        hits: &mut Vec<(WafViolation, WafAction)>,
        exclusions: &[CompiledExclusion],
    ) {
        self.scan_haystack(
            req.path,
            "path",
            WafPhase::RequestHeaders,
            req,
            hits,
            exclusions,
            true,
        );
        if let Some(q) = req.query {
            self.scan_haystack(
                q,
                "query",
                WafPhase::RequestHeaders,
                req,
                hits,
                exclusions,
                true,
            );
        }
        req.headers.for_each(&mut |name, value| {
            // Cap015 / WAF-LOGIC-P2-G: inspect lossy UTF-8 — do not skip obs-text /
            // invalid bytes (would fail-open past header signature rules).
            let name_str = String::from_utf8_lossy(name);
            if is_safe_header(name_str.as_ref()) {
                return;
            }
            let val = String::from_utf8_lossy(value);
            let field = format!("header:{name_str}");
            self.scan_haystack(
                val.as_ref(),
                &field,
                WafPhase::RequestHeaders,
                req,
                hits,
                exclusions,
                true,
            );
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_haystack(
        &self,
        raw: &str,
        field: &str,
        phase: WafPhase,
        req: &WafRequest<'_>,
        hits: &mut Vec<(WafViolation, WafAction)>,
        exclusions: &[CompiledExclusion],
        injection_families: bool,
    ) {
        let norm = normalize_text(raw, self.normalize);
        let hay = norm.text.as_ref();

        if injection_families {
            if let Some((toggle, rules)) = &self.sql {
                if let Some(id) = first_match(rules, hay) {
                    push_hit(
                        hits,
                        exclusions,
                        req,
                        violation(id, phase, field, "sql injection pattern", &norm.transforms),
                        toggle.action,
                    );
                }
            }
            if let Some((toggle, rules)) = &self.xss {
                if let Some(id) = first_match(rules, hay) {
                    push_hit(
                        hits,
                        exclusions,
                        req,
                        violation(id, phase, field, "xss pattern", &norm.transforms),
                        toggle.action,
                    );
                }
            }
            if let Some((toggle, rules)) = &self.path {
                let matched = if field == "body" {
                    first_match(&self.path_body, hay).or_else(|| first_match(&self.path_body, raw))
                } else {
                    first_match(rules, hay).or_else(|| first_match(rules, raw))
                };
                if let Some(id) = matched {
                    push_hit(
                        hits,
                        exclusions,
                        req,
                        violation(
                            id,
                            phase,
                            field,
                            "path traversal / sensitive path",
                            &norm.transforms,
                        ),
                        toggle.action,
                    );
                }
            }
            if let Some((toggle, rules)) = &self.cmd {
                if let Some(id) = first_match(rules, hay).or_else(|| first_match(rules, raw)) {
                    push_hit(
                        hits,
                        exclusions,
                        req,
                        violation(
                            id,
                            phase,
                            field,
                            "command injection pattern",
                            &norm.transforms,
                        ),
                        toggle.action,
                    );
                }
            }
        }
    }
}

fn first_match(rules: &[PatternRule], hay: &str) -> Option<&'static str> {
    if hay.len() < 3 {
        return None;
    }
    rules.iter().find(|r| r.re.is_match(hay)).map(|r| r.id)
}

fn push_hit(
    hits: &mut Vec<(WafViolation, WafAction)>,
    exclusions: &[CompiledExclusion],
    req: &WafRequest<'_>,
    v: WafViolation,
    action: WafAction,
) {
    if exclusions.iter().any(|ex| ex.matches(req, &v)) {
        return;
    }
    // Dedup same rule_id in one evaluate call.
    if hits.iter().any(|(h, _)| h.rule_id == v.rule_id) {
        return;
    }
    hits.push((v, action));
}

fn violation(
    id: &str,
    phase: WafPhase,
    field: &str,
    message: &str,
    transforms: &[WafTransform],
) -> WafViolation {
    WafViolation {
        response_override: None,
        rule_id: WafRuleId::new(id),
        phase,
        message: message.into(),
        evidence: WafEvidence {
            field: Some(field.into()),
            matched: None,
            transforms: transforms.to_vec(),
            ip_entry: None,
        },
    }
}

fn is_safe_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SAFE_HEADERS.iter().any(|h| *h == lower)
}

fn check_ip(filter: &CompiledIpFilter, ip: IpAddr) -> Option<WafViolation> {
    check_ip_at(filter, ip, SystemTime::now())
}

/// Clock-explicit variant (deterministic TTL tests).
///
/// Expired entries stop matching. A non-empty whitelist stays fail-closed when
/// every entry has expired: an expired allow entry must not open the gate.
fn check_ip_at(filter: &CompiledIpFilter, ip: IpAddr, now: SystemTime) -> Option<WafViolation> {
    // Fail-closed: a non-empty whitelist blocks every address outside it, and
    // an expired allow entry stops allowing (it never opens the gate).
    if !filter.whitelist.is_empty()
        && !filter
            .whitelist
            .iter()
            .any(|e| e.is_active_at(now) && e.net.contains(ip))
    {
        // No entry matched the client, so there is no per-entry evidence to
        // attach: the hit is counted under EXY-IP-1002.
        return Some(violation(
            "EXY-IP-1002",
            WafPhase::RequestHeaders,
            "client_ip",
            "client IP not in whitelist",
            &[],
        ));
    }
    if let Some(entry) = filter
        .blacklist
        .iter()
        .find(|e| e.is_active_at(now) && e.net.contains(ip))
    {
        let mut v = violation(
            "EXY-IP-1001",
            WafPhase::RequestHeaders,
            "client_ip",
            "client IP blacklisted",
            &[],
        );
        v.evidence.matched = Some(entry.entry.clone());
        v.evidence.ip_entry = Some(WafIpEntryEvidence {
            list: WafIpList::Blacklist,
            entry: entry.entry.clone(),
            reason: entry.reason.clone(),
        });
        return Some(v);
    }
    None
}

fn check_header_anomaly(req: &WafRequest<'_>, phase: WafPhase) -> Option<WafViolation> {
    let ua = req.headers.get("user-agent");
    if ua.is_none() || ua.is_some_and(|v| v.is_empty()) {
        return Some(violation(
            "EXY-HDR-1001",
            phase,
            "header:user-agent",
            "missing or empty User-Agent",
            &[],
        ));
    }
    let mut oversized = false;
    req.headers.for_each(&mut |_n, v| {
        if v.len() > 8192 {
            oversized = true;
        }
    });
    if oversized {
        return Some(violation(
            "EXY-HDR-1002",
            phase,
            "headers",
            "header value exceeds 8KiB",
            &[],
        ));
    }
    None
}

fn check_bot(req: &WafRequest<'_>, bad: &[PatternRule], good: &[&str]) -> Option<WafViolation> {
    let Some(raw) = req.headers.get("user-agent") else {
        return None; // handled by header anomaly
    };
    // Lossy: non-UTF8 UA must still be evaluated (WAF-LOGIC-P2-G).
    let ua = String::from_utf8_lossy(raw);
    let lower = ua.to_ascii_lowercase();
    if good.iter().any(|g| lower.contains(g)) {
        return None;
    }
    if let Some(id) = first_match(bad, ua.as_ref()) {
        return Some(violation(
            id,
            WafPhase::RequestHeaders,
            "header:user-agent",
            "suspicious or malicious User-Agent",
            &[],
        ));
    }
    None
}

// --- Pattern tables (ExyonQ-owned IDs; compact v1 set) ---

static SQL_VALUE_RES: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
    SQL_PATTERNS
        .iter()
        .filter_map(|(_, pattern)| Regex::new(pattern).ok())
        .collect()
});

static XSS_VALUE_RES: std::sync::LazyLock<Vec<Regex>> = std::sync::LazyLock::new(|| {
    XSS_PATTERNS
        .iter()
        .filter_map(|(_, pattern)| Regex::new(pattern).ok())
        .collect()
});

/// Inline SQL comments, used to de-obfuscate before pattern matching.
static SQL_COMMENT_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?s)/\*.*?\*/").expect("valid SQL comment regex")
});

pub(crate) fn detect_sql(value: &str) -> bool {
    if SQL_VALUE_RES.iter().any(|re| re.is_match(value)) {
        return true;
    }
    // Inline comments are a common obfuscation (`1'/**/OR/**/1=1`).
    let normalized = SQL_COMMENT_RE.replace_all(value, " ");
    normalized != value && SQL_VALUE_RES.iter().any(|re| re.is_match(&normalized))
}

pub(crate) fn detect_xss(value: &str) -> bool {
    XSS_VALUE_RES.iter().any(|re| re.is_match(value))
}

const SQL_PATTERNS: &[(&str, &str)] = &[
    ("EXY-SQL-1001", r"(?i)\bunion\b[\s/\*]+.*\bselect\b"),
    ("EXY-SQL-1002", r"(?i)\b(or|and)\b\s+\d+\s*=\s*\d+"),
    (
        "EXY-SQL-1003",
        r"(?i)\b(sleep|benchmark|waitfor\s+delay)\s*\(",
    ),
    // Quoted tautology: `' OR '1'='1`.
    (
        "EXY-SQL-1004",
        r#"(?i)\b(or|and)\b\s+['"][^'"]{1,32}['"]?\s*=\s*['"]?[^'"\s]{1,32}"#,
    ),
    // Quote closed by a SQL comment: `admin'--`.
    ("EXY-SQL-1005", r#"(?i)['"]\s*(?:--|#)\s*$"#),
    // SQLite `EXCEPT SELECT` auth bypass (CRS 942340/942100).
    ("EXY-SQL-1006", r"(?i)\bexcept\s+select\b"),
    // Quoted OR/AND comparison: `'or 1 > 1` (CRS 942390/942100).
    (
        "EXY-SQL-1007",
        r#"(?i)['"`]\s*(?:or|and)\s+[0-9]+\s*[<>=]\s*[0-9]+"#,
    ),
    // A quoted cookie/argument name made only of punctuation is the SQLi
    // shape libinjection flags in 942100 (CRS 942420-t11).
    ("EXY-SQL-1008", r#"^['"`][^A-Za-z0-9]{8,}$"#),
    // `(select min(name)` is 942310's positive shape; libinjection reaches it
    // through 942100 when the standalone 942310 regex does not fire.
    ("EXY-SQL-1009", r"(?i)\(\s*select\s+[0-9a-z_]+\s*\("),
];

const XSS_PATTERNS: &[(&str, &str)] = &[
    ("EXY-XSS-1001", r"(?i)<\s*script\b"),
    (
        "EXY-XSS-1002",
        r"(?i)\bon(?:load|error|click|mouseover)\s*=",
    ),
    ("EXY-XSS-1003", r"(?i)javascript\s*:"),
    // PHP open tags are treated as XSS by libinjection (CRS 941100); 933100
    // itself only inspects cookies/args/XML, not User-Agent. `<?php` without
    // a following delimiter is explicitly a negative CRS case (933100 t24/t25).
    (
        "EXY-XSS-1004",
        r"(?i)<\?(?:php[\s\x0b]|=|xml(?:[\s\x0b]+[^a-z]|:)|$)|\[[/\x5c]?php\]|\{/?php\}",
    ),
];

const PATH_PATTERNS: &[(&str, &str)] = &[
    ("EXY-PATH-1001", r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)"),
    (
        "EXY-PATH-1002",
        r"(?i)(/etc/passwd|\.htaccess|\.env\b|id_rsa|/proc/self)",
    ),
];

/// Body-field subset of `PATH_PATTERNS`.
///
/// A WordPress/Rybbit article title or analytics `page_title` can legitimately
/// contain `.htaccess` or `.env`; that is not a request for the file. Only
/// traversal and critical system paths remain high-signal in a body; path,
/// query and header inspection keep the full sensitive-path signature.
const BODY_PATH_PATTERNS: &[(&str, &str)] = &[
    ("EXY-PATH-1001", r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)"),
    (
        "EXY-PATH-1002",
        r"(?i)(/etc/passwd|/proc/self/(?:environ|cmdline|fd))",
    ),
];

const CMD_PATTERNS: &[(&str, &str)] = &[
    (
        "EXY-CMD-1001",
        // Backticks are only a command-injection signal when they enclose a
        // command-shaped word; bare Markdown/code backticks in WordPress
        // editor bodies are legitimate text. `$(...)` remains a strong signal.
        r"(?i)(;\s*(ls|cat|id|wget|curl)\b|\|\s*(ls|cat|id)\b|`[^`]{0,80}\b(?:ls|cat|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|php)\b[^`]{0,80}`|\$\([^)]+\))",
    ),
    ("EXY-CMD-1002", r"(?i)(/bin/(?:ba)?sh|cmd\.exe|powershell)"),
    // Java expression-language / OGNL / Struts2 / WebWork remote-execution
    // shapes (private report 2026-11-12): static class access, Runtime.exec
    // chains, commons-io reflection, WebWork context and the OGNL assignment
    // idiom, plus JNDI injection and reflective class loading.
    (
        "EXY-CMD-1003",
        r"(?i)@java\.lang\.(?:runtime|processbuilder)@",
    ),
    ("EXY-CMD-1004", r"(?i)@org\.apache\.commons\.io\."),
    (
        "EXY-CMD-1005",
        r"(?i)com\.opensymphony\.(?:webwork|xwork2)\.",
    ),
    (
        "EXY-CMD-1006",
        r"(?i)\bgetruntime\s*\(\s*\)\s*\.\s*exec\s*\(",
    ),
    ("EXY-CMD-1007", r"(?i)#[a-z_][a-z0-9_]{0,20}\s*=\s*@[a-z]"),
    ("EXY-CMD-1008", r"(?i)(?:@ognl\.|ognl\.ognl|#_memberaccess)"),
    ("EXY-CMD-1009", r"(?i)x-cmd-response"),
    (
        "EXY-CMD-1010",
        r"(?i)(?:jndi:(?:ldap|rmi|dns)|javax\.naming\.)",
    ),
    ("EXY-CMD-1011", r"(?i)class\.forname\s*\("),
    ("EXY-CMD-1012", r"(?i)processbuilder\s*\("),
];

const BAD_BOT_PATTERNS: &[(&str, &str)] = &[
    (
        "EXY-BOT-1001",
        r"(?i)\b(sqlmap|nikto|nmap|masscan|burpsuite|acunetix)\b",
    ),
    (
        "EXY-BOT-1002",
        r"(?i)\b(dirbuster|gobuster|wpscan|nessus)\b",
    ),
];

const GOOD_BOT_IDS: &[&str] = &[
    "googlebot",
    "bingbot",
    "slurp",
    "duckduckbot",
    "facebookexternalhit",
    "twitterbot",
];

#[cfg(test)]
mod pattern_regression_tests {
    use super::{BODY_PATH_PATTERNS, CMD_PATTERNS, PATH_PATTERNS, SQL_PATTERNS, XSS_PATTERNS};
    use regex::Regex;

    fn matches(table: &[(&'static str, &'static str)], value: &str) -> bool {
        table.iter().any(|(_, pattern)| {
            Regex::new(pattern)
                .expect("pattern compiles")
                .is_match(value)
        })
    }

    #[test]
    fn markdown_backticks_are_not_command_injection() {
        assert!(!matches(
            CMD_PATTERNS,
            "Use `code` and `another example` in the post body"
        ));
        assert!(!matches(CMD_PATTERNS, "The editor accepts `a; b` text"));
        assert!(matches(CMD_PATTERNS, "`cat /etc/passwd`"));
        assert!(matches(CMD_PATTERNS, "`id`"));
        assert!(matches(CMD_PATTERNS, "; cat /etc/passwd"));
    }

    #[test]
    fn body_path_rules_do_not_flag_htaccess_or_dotenv_text() {
        for text in [
            "The .htaccess line that removed every ACL — ExyonQ",
            "Migration notes for .env files",
            "id_rsa rotation checklist",
        ] {
            assert!(
                matches(PATH_PATTERNS, text),
                "request paths keep the full rule: {text}"
            );
            assert!(
                !matches(BODY_PATH_PATTERNS, text),
                "benign body text must not trigger a path rule: {text}"
            );
        }
        assert!(matches(BODY_PATH_PATTERNS, "please read /etc/passwd"));
        assert!(matches(BODY_PATH_PATTERNS, "GET ../../etc/shadow"));
        assert!(matches(BODY_PATH_PATTERNS, "/proc/self/environ"));
    }

    #[test]
    fn example_html_in_content_is_still_xss_for_the_waf() {
        // This remains a true positive. Operators that must accept authored
        // HTML use a body-only, phase-scoped exclusion, not a route-wide one.
        assert!(matches(XSS_PATTERNS, "example: <script>alert(1)</script>"));
        assert!(matches(SQL_PATTERNS, "example: ' OR '1'='1"));
    }
}
