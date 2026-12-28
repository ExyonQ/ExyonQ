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
//! Compiled route/overlay access policy (AP-05).

use crate::tls_identity::{
    TlsPeerIdentity, TLS_IDENTITY_MAX_CN_LEN, TLS_IDENTITY_MAX_FINGERPRINT_LEN,
    TLS_IDENTITY_MAX_SAN_LEN,
};
use exyonq_config_ir::{
    access_day_index, parse_hhmm, parse_network, RouteAccessConfig, RouteAccessEffect,
    RouteAccessRule, RouteAccessSchedule,
};
use ipnetwork::IpNetwork;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Prefixes for FIX-10 verified-client-certificate access sources. An entry is
/// `tls:cn:<common name>`, `tls:san:<san>` or `tls:fp:<sha256>`.
const TLS_CN_PREFIX: &str = "tls:cn:";
const TLS_SAN_PREFIX: &str = "tls:san:";
const TLS_FP_PREFIXES: [&str; 2] = ["tls:fp:", "tls:fingerprint:"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum AccessNet {
    Any,
    Network(IpNetwork),
    Country(String),
    /// FIX-10: verified peer certificate common name (exact, case-insensitive).
    TlsCommonName(String),
    /// FIX-10: verified peer certificate SAN (DNS exact/wildcard, email/URI/IP
    /// exact).
    TlsSan(String),
    /// FIX-10: verified peer certificate SHA-256 fingerprint (hex, lowercase).
    TlsFingerprint(String),
}

impl AccessNet {
    fn parse(value: &str) -> Result<Self, String> {
        if value.trim().eq_ignore_ascii_case("all") {
            return Ok(Self::Any);
        }
        if let Some(code) = value.trim().strip_prefix("country:") {
            let code = code.trim().to_ascii_uppercase();
            if exyonq_config_ir::is_country_code(&code) {
                return Ok(Self::Country(code));
            }
            return Err(format!("invalid country code `{value}`"));
        }
        if let Some(cn) = value.trim().strip_prefix(TLS_CN_PREFIX) {
            let cn = cn.trim();
            if cn.is_empty() || cn.len() > TLS_IDENTITY_MAX_CN_LEN || cn.contains('\0') {
                return Err(format!("invalid TLS common name `{value}`"));
            }
            return Ok(Self::TlsCommonName(cn.to_string()));
        }
        if let Some(san) = value.trim().strip_prefix(TLS_SAN_PREFIX) {
            let san = san.trim();
            if san.is_empty() || san.len() > TLS_IDENTITY_MAX_SAN_LEN || san.contains('\0') {
                return Err(format!("invalid TLS SAN `{value}`"));
            }
            return Ok(Self::TlsSan(san.to_string()));
        }
        for prefix in TLS_FP_PREFIXES {
            if let Some(fingerprint) = value.trim().strip_prefix(prefix) {
                let normalized: String = fingerprint
                    .chars()
                    .filter(|c| *c != ':' && !c.is_ascii_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                if normalized.len() != TLS_IDENTITY_MAX_FINGERPRINT_LEN
                    || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(format!("invalid TLS SHA-256 fingerprint `{value}`"));
                }
                return Ok(Self::TlsFingerprint(normalized));
            }
        }
        parse_network(value.trim())
            .map(Self::Network)
            .ok_or_else(|| format!("invalid IP/CIDR `{value}`"))
    }

    /// True when this entry needs a verified client certificate to evaluate.
    fn requires_identity(&self) -> bool {
        matches!(
            self,
            Self::TlsCommonName(_) | Self::TlsSan(_) | Self::TlsFingerprint(_)
        )
    }

    /// Evaluate a FIX-10 identity entry. `None` never matches: absence of a
    /// verified certificate cannot satisfy or trigger a certificate rule.
    fn matches_identity(&self, identity: Option<&TlsPeerIdentity>) -> bool {
        let Some(identity) = identity else {
            return false;
        };
        match self {
            Self::TlsCommonName(cn) => identity.common_name_matches(cn),
            Self::TlsSan(san) => identity.san_dns_matches(san) || identity.san_matches(san),
            Self::TlsFingerprint(fingerprint) => identity.fingerprint_matches(fingerprint),
            _ => false,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Network(network) => network.contains(ip),
            // Country and certificate entries never match on the IP address.
            Self::Country(_)
            | Self::TlsCommonName(_)
            | Self::TlsSan(_)
            | Self::TlsFingerprint(_) => false,
        }
    }

    fn matches_country(&self, country: Option<&str>) -> bool {
        match (self, country) {
            (Self::Country(expected), Some(actual)) => expected.eq_ignore_ascii_case(actual),
            _ => false,
        }
    }
}

/// Precompiled access policy; safe to evaluate without parsing on the request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledAccessPolicy {
    allow: Vec<AccessNet>,
    deny: Vec<AccessNet>,
    rules: Vec<CompiledAccessRule>,
    methods: Vec<String>,
    schedule: Option<CompiledAccessSchedule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledAccessRule {
    allow: bool,
    source: AccessNet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledAccessSchedule {
    days: u8,
    start: u16,
    end: u16,
}

impl CompiledAccessPolicy {
    /// Compile a validated IR policy. Errors are defensive: IR validation runs first.
    pub fn compile(config: &RouteAccessConfig) -> Result<Self, String> {
        let schedule = config
            .schedule
            .as_ref()
            .map(CompiledAccessSchedule::compile)
            .transpose()?;
        Self::compile_parts(
            &config.allow,
            &config.deny,
            &config.rules,
            &config.methods,
            schedule,
        )
    }

    /// Compile `.htaccess` access directives (no schedule support in the overlay).
    pub fn from_parts(
        allow: &[String],
        deny: &[String],
        methods: &[String],
    ) -> Result<Self, String> {
        Self::compile_parts(allow, deny, &[], methods, None)
    }

    fn compile_parts(
        allow: &[String],
        deny: &[String],
        rules: &[RouteAccessRule],
        methods: &[String],
        schedule: Option<CompiledAccessSchedule>,
    ) -> Result<Self, String> {
        if allow.is_empty()
            && deny.is_empty()
            && rules.is_empty()
            && methods.is_empty()
            && schedule.is_none()
        {
            return Err("access policy has no restrictions".into());
        }
        if !rules.is_empty() && (!allow.is_empty() || !deny.is_empty()) {
            return Err("access.rules cannot be combined with allow/deny".into());
        }
        let allow = allow
            .iter()
            .map(|value| AccessNet::parse(value))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny
            .iter()
            .map(|value| AccessNet::parse(value))
            .collect::<Result<Vec<_>, _>>()?;
        let rules = rules
            .iter()
            .map(|rule| {
                Ok(CompiledAccessRule {
                    allow: matches!(rule.effect, RouteAccessEffect::Allow),
                    source: AccessNet::parse(&rule.source)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut normalized_methods = Vec::with_capacity(methods.len());
        for method in methods {
            let method = method.trim();
            if method.is_empty()
                || !method
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                return Err(format!("invalid HTTP method `{method}`"));
            }
            normalized_methods.push(method.to_ascii_uppercase());
        }
        Ok(Self {
            allow,
            deny,
            rules,
            methods: normalized_methods,
            schedule,
        })
    }

    /// Evaluate against the current UTC clock.
    pub fn allows(&self, ip: IpAddr, method: &str) -> bool {
        self.allows_with_country(ip, method, None)
    }

    /// Deterministic evaluation point used by tests and the request path.
    pub fn allows_at(&self, ip: IpAddr, method: &str, now: SystemTime) -> bool {
        self.allows_at_with_country(ip, method, None, now)
    }

    /// Evaluate a route policy with the resolved client country.
    pub fn allows_with_country(&self, ip: IpAddr, method: &str, country: Option<&str>) -> bool {
        self.allows_at_with_country(ip, method, country, SystemTime::now())
    }

    /// FIX-10: evaluate with the resolved country and the verified mTLS client
    /// identity (if any) carried by the connection.
    pub fn allows_with_identity(
        &self,
        ip: IpAddr,
        method: &str,
        country: Option<&str>,
        identity: Option<&TlsPeerIdentity>,
    ) -> bool {
        self.allows_at_with_identity(ip, method, country, identity, SystemTime::now())
    }

    /// Deterministic country-aware evaluation point.
    pub fn allows_at_with_country(
        &self,
        ip: IpAddr,
        method: &str,
        country: Option<&str>,
        now: SystemTime,
    ) -> bool {
        self.allows_at_with_identity(ip, method, country, None, now)
    }

    /// Deterministic identity-aware evaluation point (FIX-10).
    ///
    /// A policy that contains certificate sources is fail-closed when the
    /// request has no verified client certificate: such an entry never
    /// matches, so an allowlist of certificate entries rejects every
    /// certificate-less request and a deny rule only fires for a real match.
    pub fn allows_at_with_identity(
        &self,
        ip: IpAddr,
        method: &str,
        country: Option<&str>,
        identity: Option<&TlsPeerIdentity>,
        now: SystemTime,
    ) -> bool {
        if self.requires_country() && country.is_none() {
            return false;
        }
        self.allows_core(ip, method, country, identity, now, false)
    }

    /// IP/method/schedule evaluation without country rules. Used only for the
    /// explicit `on_missing_db = "fail_open"` policy.
    pub fn allows_ignoring_country(&self, ip: IpAddr, method: &str) -> bool {
        self.allows_core(ip, method, None, None, SystemTime::now(), true)
    }

    /// FIX-10 fail-open-GeoIP variant that still enforces certificate rules.
    pub fn allows_ignoring_country_with_identity(
        &self,
        ip: IpAddr,
        method: &str,
        identity: Option<&TlsPeerIdentity>,
    ) -> bool {
        self.allows_core(ip, method, None, identity, SystemTime::now(), true)
    }

    /// True when this policy needs a resolved country to be evaluated safely.
    pub fn requires_country(&self) -> bool {
        self.allow
            .iter()
            .chain(self.deny.iter())
            .any(|entry| matches!(entry, AccessNet::Country(_)))
            || self
                .rules
                .iter()
                .any(|rule| matches!(rule.source, AccessNet::Country(_)))
    }

    /// True when this policy contains a FIX-10 certificate source.
    pub fn requires_identity(&self) -> bool {
        self.allow
            .iter()
            .chain(self.deny.iter())
            .any(AccessNet::requires_identity)
            || self
                .rules
                .iter()
                .any(|rule| rule.source.requires_identity())
    }

    fn allows_core(
        &self,
        ip: IpAddr,
        method: &str,
        country: Option<&str>,
        identity: Option<&TlsPeerIdentity>,
        now: SystemTime,
        ignore_country: bool,
    ) -> bool {
        if self.rules.is_empty() {
            if self
                .deny
                .iter()
                .any(|entry| net_matches(entry, ip, country, identity, ignore_country))
            {
                return false;
            }
            let ip_entries: Vec<&AccessNet> = self
                .allow
                .iter()
                .filter(|entry| !(ignore_country && matches!(entry, AccessNet::Country(_))))
                .collect();
            if !ip_entries.is_empty()
                && !ip_entries
                    .iter()
                    .any(|entry| net_matches(entry, ip, country, identity, ignore_country))
            {
                return false;
            }
        } else {
            let allowed = self
                .rules
                .iter()
                .find(|rule| net_matches(&rule.source, ip, country, identity, ignore_country))
                .map(|rule| rule.allow)
                .unwrap_or(true);
            if !allowed {
                return false;
            }
        }
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(method))
        {
            return false;
        }
        if let Some(schedule) = &self.schedule {
            if !schedule.allows(now) {
                return false;
            }
        }
        true
    }
}

/// One allow/deny entry against a request. Country entries compare the resolved
/// country; when GeoIP is absent and the operator chose `fail_open`,
/// `ignore_country` skips them instead of treating them as a mismatch.
fn net_matches(
    entry: &AccessNet,
    ip: IpAddr,
    country: Option<&str>,
    identity: Option<&TlsPeerIdentity>,
    ignore_country: bool,
) -> bool {
    match entry {
        AccessNet::Country(_) if ignore_country => false,
        AccessNet::Country(_) => entry.matches_country(country),
        AccessNet::TlsCommonName(_) | AccessNet::TlsSan(_) | AccessNet::TlsFingerprint(_) => {
            entry.matches_identity(identity)
        }
        other => other.contains(ip),
    }
}

impl CompiledAccessSchedule {
    fn compile(config: &RouteAccessSchedule) -> Result<Self, String> {
        let mut days = 0u8;
        if config.days.is_empty() {
            days = 0x7f;
        } else {
            for day in &config.days {
                let idx = access_day_index(day)
                    .ok_or_else(|| format!("invalid access.schedule day `{day}`"))?;
                days |= 1 << idx;
            }
        }
        let start = parse_hhmm(&config.start)
            .ok_or_else(|| format!("invalid access.schedule.start `{}`", config.start))?;
        let end = parse_hhmm(&config.end)
            .ok_or_else(|| format!("invalid access.schedule.end `{}`", config.end))?;
        Ok(Self { days, start, end })
    }

    fn allows(&self, now: SystemTime) -> bool {
        let Some((weekday, minute)) = utc_weekday_minute(now) else {
            return false;
        };
        let today = self.days & (1 << weekday) != 0;
        if self.start == self.end {
            return today;
        }
        if self.start < self.end {
            return today && minute >= self.start && minute < self.end;
        }
        // Overnight window: the configured day owns the pre-midnight part;
        // the following day owns the post-midnight part.
        let yesterday = (weekday + 6) % 7;
        (today && minute >= self.start) || (self.days & (1 << yesterday) != 0 && minute < self.end)
    }
}

fn utc_weekday_minute(now: SystemTime) -> Option<(usize, u16)> {
    let secs = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = secs / 86_400;
    let minute = ((secs % 86_400) / 60) as u16;
    // 1970-01-01 was Thursday; Monday = 0.
    let weekday = ((days + 3) % 7) as usize;
    Some((weekday, minute))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn policy(allow: &[&str], deny: &[&str], methods: &[&str]) -> CompiledAccessPolicy {
        CompiledAccessPolicy::from_parts(
            &allow.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &deny.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &methods.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .expect("policy")
    }

    #[test]
    fn deny_wins_and_allow_is_allowlist() {
        let p = policy(&["10.0.0.0/8"], &["10.1.0.0/16"], &[]);
        assert!(p.allows("10.2.3.4".parse().unwrap(), "GET"));
        assert!(!p.allows("10.1.3.4".parse().unwrap(), "GET"));
        assert!(!p.allows("192.0.2.1".parse().unwrap(), "GET"));
    }

    #[test]
    fn methods_are_case_insensitive() {
        let p = policy(&[], &[], &["get", "HEAD"]);
        assert!(p.allows("192.0.2.1".parse().unwrap(), "GET"));
        assert!(p.allows("192.0.2.1".parse().unwrap(), "head"));
        assert!(!p.allows("192.0.2.1".parse().unwrap(), "POST"));
    }

    #[test]
    fn ordered_rules_preserve_first_match() {
        let cfg = RouteAccessConfig {
            allow: vec![],
            deny: vec![],
            rules: vec![
                RouteAccessRule {
                    effect: RouteAccessEffect::Deny,
                    source: "10.1.0.0/16".into(),
                },
                RouteAccessRule {
                    effect: RouteAccessEffect::Allow,
                    source: "10.0.0.0/8".into(),
                },
                RouteAccessRule {
                    effect: RouteAccessEffect::Allow,
                    source: "all".into(),
                },
            ],
            methods: vec![],
            schedule: None,
        };
        let p = CompiledAccessPolicy::compile(&cfg).expect("ordered policy");
        assert!(p.allows("10.2.3.4".parse().unwrap(), "GET"));
        assert!(!p.allows("10.1.3.4".parse().unwrap(), "GET"));
        assert!(p.allows("192.0.2.1".parse().unwrap(), "GET"));
    }

    #[test]
    fn schedule_utc_and_overnight() {
        // 2026-11-02 00:30 UTC is a Monday.
        let monday_0030 = 1_793_579_400;
        let monday_2330 = 1_793_662_200;
        let tuesday_0130 = monday_0030 + 25 * 3600;
        let cfg = RouteAccessConfig {
            allow: vec![],
            deny: vec![],
            rules: vec![],
            methods: vec![],
            schedule: Some(RouteAccessSchedule {
                days: vec!["mon".into()],
                start: "22:00".into(),
                end: "02:00".into(),
            }),
        };
        let p = CompiledAccessPolicy::compile(&cfg).expect("compile");
        assert!(p.allows_at("192.0.2.1".parse().unwrap(), "GET", at(monday_2330)));
        assert!(p.allows_at("192.0.2.1".parse().unwrap(), "GET", at(tuesday_0130)));
        assert!(!p.allows_at("192.0.2.1".parse().unwrap(), "GET", at(monday_0030)));
        assert!(!p.allows_at(
            "192.0.2.1".parse().unwrap(),
            "GET",
            at(monday_0030 + 3 * 3600)
        ));
    }

    #[test]
    fn country_allow_deny_lists_reuse_the_ip_precedence() {
        let cfg = RouteAccessConfig {
            allow: vec!["country:es".into(), "country:fr".into()],
            deny: vec!["country:fr".into()],
            rules: vec![],
            methods: vec![],
            schedule: None,
        };
        let p = CompiledAccessPolicy::compile(&cfg).expect("country policy");
        let ip = "192.0.2.1".parse().unwrap();
        assert!(p.allows_with_country(ip, "GET", Some("ES")));
        assert!(!p.allows_with_country(ip, "GET", Some("FR")));
        assert!(!p.allows_with_country(ip, "GET", Some("US")));
        assert!(!p.allows_with_country(ip, "GET", None));
        assert!(p.requires_country());
        // fail-open path explicitly skips country rules/lists
        assert!(p.allows_ignoring_country(ip, "GET"));
    }

    #[test]
    fn country_rule_is_ordered_with_ip_rules() {
        let cfg = RouteAccessConfig {
            allow: vec![],
            deny: vec![],
            rules: vec![
                RouteAccessRule {
                    effect: RouteAccessEffect::Allow,
                    source: "country:ES".into(),
                },
                RouteAccessRule {
                    effect: RouteAccessEffect::Deny,
                    source: "country:CN".into(),
                },
                RouteAccessRule {
                    effect: RouteAccessEffect::Allow,
                    source: "all".into(),
                },
            ],
            methods: vec![],
            schedule: None,
        };
        let p = CompiledAccessPolicy::compile(&cfg).expect("country rule");
        let ip = "192.0.2.1".parse().unwrap();
        assert!(p.allows_with_country(ip, "GET", Some("ES")));
        assert!(!p.allows_with_country(ip, "GET", Some("CN")));
        assert!(p.allows_with_country(ip, "GET", Some("US")));
        assert!(!p.allows_with_country(ip, "GET", None));
    }

    fn identity() -> TlsPeerIdentity {
        TlsPeerIdentity {
            subject: "CN=allowed-client,O=Acme".into(),
            common_name: Some("allowed-client".into()),
            san_dns: vec!["allowed.svc.example".into()],
            san_ip: vec!["192.0.2.7".parse().unwrap()],
            fingerprint_sha256: "ab".repeat(32),
            ..TlsPeerIdentity::default()
        }
    }

    fn ordered(rules: &[(&str, &str)]) -> CompiledAccessPolicy {
        let cfg = RouteAccessConfig {
            allow: vec![],
            deny: vec![],
            rules: rules
                .iter()
                .map(|(effect, source)| RouteAccessRule {
                    effect: if *effect == "allow" {
                        RouteAccessEffect::Allow
                    } else {
                        RouteAccessEffect::Deny
                    },
                    source: (*source).to_string(),
                })
                .collect(),
            methods: vec![],
            schedule: None,
        };
        CompiledAccessPolicy::compile(&cfg).expect("identity policy")
    }

    #[test]
    fn certificate_allow_entry_is_fail_closed_without_identity() {
        // `access.allow` is an allowlist: a certificate entry therefore denies
        // every certificate-less request instead of falling through to allow.
        let p = CompiledAccessPolicy::from_parts(&["tls:cn:allowed-client".to_string()], &[], &[])
            .expect("allowlist policy");
        let ip = "192.0.2.1".parse().unwrap();
        assert!(p.allows_with_identity(ip, "GET", None, Some(&identity())));
        assert!(!p.allows_with_identity(ip, "GET", None, None));
        assert!(p.requires_identity());
        // Also fail-closed through the legacy entry points that have no identity.
        assert!(!p.allows(ip, "GET"));
    }

    #[test]
    fn certificate_deny_entry_only_fires_on_a_real_match() {
        let p = ordered(&[("deny", "tls:cn:blocked-client"), ("allow", "all")]);
        let ip = "192.0.2.1".parse().unwrap();
        assert!(p.allows_with_identity(ip, "GET", None, Some(&identity())));
        // No identity: the deny rule cannot match, "all" allows.
        assert!(p.allows_with_identity(ip, "GET", None, None));
        let mut blocked = identity();
        blocked.common_name = Some("blocked-client".into());
        assert!(!p.allows_with_identity(ip, "GET", None, Some(&blocked)));
    }

    #[test]
    fn san_wildcard_and_fingerprint_sources_match() {
        let ip = "192.0.2.1".parse().unwrap();
        let san =
            CompiledAccessPolicy::from_parts(&["tls:san:*.svc.example".to_string()], &[], &[])
                .expect("san policy");
        assert!(san.allows_with_identity(ip, "GET", None, Some(&identity())));
        let fp =
            CompiledAccessPolicy::from_parts(&[format!("tls:fp:{}", "ab".repeat(32))], &[], &[])
                .expect("fp policy");
        assert!(fp.allows_with_identity(ip, "GET", None, Some(&identity())));
        // The colon-separated OpenSSL form is accepted and canonicalized.
        let colon = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";
        let fp2 = CompiledAccessPolicy::from_parts(&[format!("tls:fingerprint:{colon}")], &[], &[])
            .expect("colon fp policy");
        assert!(fp2.allows_with_identity(ip, "GET", None, Some(&identity())));
        let other =
            CompiledAccessPolicy::from_parts(&[format!("tls:fp:{}", "cd".repeat(32))], &[], &[])
                .expect("other fp policy");
        assert!(!other.allows_with_identity(ip, "GET", None, Some(&identity())));
    }

    #[test]
    fn malformed_certificate_sources_are_rejected() {
        for bad in [
            "tls:cn:",
            "tls:cn:bad\0value",
            "tls:san:",
            "tls:fp:",
            "tls:fp:xyz",
            "tls:fingerprint:00",
        ] {
            assert!(
                CompiledAccessPolicy::from_parts(&[bad.to_string()], &[], &[]).is_err(),
                "source `{bad}` must be rejected"
            );
        }
    }
}
