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
//! NG-20: `[[stream]]` — L4 TCP/UDP forwarding to a named upstream.

use crate::access::RouteAccessConfig;
use crate::ConfigError;
use serde::{Deserialize, Serialize};

/// Default idle timeout for an L4 connection/session.
pub const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 60_000;
/// Lower bound for `stream.idle_timeout_ms`.
pub const MIN_STREAM_IDLE_TIMEOUT_MS: u64 = 1;
/// Upper bound for `stream.idle_timeout_ms` (24 hours).
pub const MAX_STREAM_IDLE_TIMEOUT_MS: u64 = 86_400_000;
/// Default per-listener UDP session cap.
pub const DEFAULT_STREAM_MAX_SESSIONS: usize = 4_096;
/// Upper bound for `stream.max_sessions`.
pub const MAX_STREAM_MAX_SESSIONS: usize = 65_536;
/// Upper bound for the number of `[[stream]]` listeners in one config.
pub const MAX_STREAMS: usize = 128;

/// L4 transport carried by one `[[stream]]` listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamProtocol {
    /// Byte stream forwarded with a bidirectional TCP relay.
    #[default]
    Tcp,
    /// Datagram stream with client-to-backend affinity per source address.
    Udp,
}

/// NG-20: one L4 listener forwarding to an existing `[[upstream]]`.
///
/// The upstream supplies the endpoint set and weights. Stream selection uses
/// the same smooth weighted round-robin as the HTTP proxy; `priority` bands
/// and `admin_state = "disabled"` are honored. A TCP connection or UDP source
/// address is pinned to one endpoint for its lifetime.
///
/// L4 hardening (2026-11-28): `max_connections_per_ip` caps concurrency from
/// one peer, and `access` reuses the AP-05 route ACL vocabulary (allow/deny
/// lists, ordered `rules`, `country:XX`) so a database port is not open to
/// every peer that can reach it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Stable listener identity used in logs and validation.
    pub name: String,
    /// Local bind address, e.g. `0.0.0.0:3306` or `[::]:6379`.
    pub listen: String,
    /// Transport. Defaults to `tcp`.
    #[serde(default)]
    pub protocol: StreamProtocol,
    /// Name of an existing `[[upstream]]` table.
    pub upstream: String,
    /// Close an idle TCP relay or UDP session after this many milliseconds.
    #[serde(default = "default_stream_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// Maximum concurrent UDP sessions. Ignored for TCP listeners.
    #[serde(default = "default_stream_max_sessions")]
    pub max_sessions: usize,
    /// Maximum concurrent connections from one remote IP: TCP connections for
    /// a `tcp` listener, live sessions for a `udp` listener. Absent = no
    /// per-IP cap. `0` is rejected: it would silently disable the listener.
    #[serde(default, deserialize_with = "deserialize_max_connections_per_ip")]
    pub max_connections_per_ip: Option<usize>,
    /// AP-05 access policy for this listener. Same vocabulary as
    /// `[[route]].access`: `allow`/`deny` lists (deny wins, a non-empty
    /// `allow` is an allowlist) or ordered first-match `rules`; entries are
    /// `all`, `country:XX` or an IP/CIDR. `methods` is rejected because an L4
    /// listener has no HTTP method; `schedule` keeps its UTC-window meaning.
    /// Country entries require a GeoIP database (see
    /// [`StreamConfig::validate_geoip`]).
    #[serde(default, deserialize_with = "deserialize_stream_access")]
    pub access: Option<RouteAccessConfig>,
}

impl StreamConfig {
    /// Validate the L4 hardening surface of this listener.
    ///
    /// The deserializer already runs this for TOML input; bind-time callers
    /// run it again so a programmatically built `StreamConfig` cannot reach
    /// the accept path unchecked.
    pub fn validate_access(&self) -> Result<(), ConfigError> {
        let scope = format!("stream `{}`", self.name);
        if self.max_connections_per_ip == Some(0) {
            return Err(ConfigError::Parse(format!(
                "{scope}: max_connections_per_ip must be >= 1 (omit it for no per-IP cap)"
            )));
        }
        if let Some(access) = &self.access {
            validate_stream_access(access, &scope)?;
        }
        Ok(())
    }

    /// Country rules need a GeoIP database; without one they cannot be
    /// evaluated and would either deny every peer or be silently ignored.
    ///
    /// Mirrors the route rule in `AppConfig::from_raw` ("country policy
    /// requires geoip.enabled = true and a geoip.database"). Routes learn that
    /// flag from the sibling `[geoip]` table at config load; a `[[stream]]`
    /// block is deserialized on its own, so the L4 bind path applies the same
    /// rule with the resolver it actually has.
    pub fn validate_geoip(&self, geoip_enabled: bool) -> Result<(), ConfigError> {
        if geoip_enabled || !self.access_requires_country() {
            return Ok(());
        }
        Err(ConfigError::Parse(format!(
            "stream `{}`: access country rules require geoip.enabled = true and a geoip.database",
            self.name
        )))
    }

    /// True when the access policy references at least one `country:XX` entry.
    pub fn access_requires_country(&self) -> bool {
        self.access
            .as_ref()
            .is_some_and(access_uses_country_entries)
    }
}

/// Validate one `[[stream]].access` block.
///
/// Reuses [`RouteAccessConfig::validate`] for the shared vocabulary instead of
/// keeping a second ACL parser in sync, then applies the one L4-specific shape
/// rule: HTTP methods have no meaning on a raw byte stream.
pub fn validate_stream_access(access: &RouteAccessConfig, scope: &str) -> Result<(), ConfigError> {
    if !access.methods.is_empty() {
        return Err(ConfigError::Parse(format!(
            "{scope}: access.methods is not supported on [[stream]]; an L4 listener has no HTTP method"
        )));
    }
    if access.allow.is_empty() && access.deny.is_empty() && access.rules.is_empty() {
        return Err(ConfigError::Parse(format!(
            "{scope}: access requires allow, deny or rules"
        )));
    }
    match access.validate(scope) {
        Ok(()) => Ok(()),
        Err(err) => Err(relabel_route_access_error(err, scope)),
    }
}

/// `RouteAccessConfig::validate` words its errors as `route `<label>``. The
/// label is the scope we pass, so rewrite just that prefix and keep the rest
/// of the shared message verbatim.
fn relabel_route_access_error(err: ConfigError, scope: &str) -> ConfigError {
    match err {
        ConfigError::Parse(message) => {
            let from = format!("route `{scope}`:");
            let to = format!("{scope}:");
            ConfigError::Parse(message.replacen(&from, &to, 1))
        }
        other => other,
    }
}

fn access_uses_country_entries(access: &RouteAccessConfig) -> bool {
    access
        .allow
        .iter()
        .chain(access.deny.iter())
        .any(|entry| is_country_entry(entry))
        || access
            .rules
            .iter()
            .any(|rule| is_country_entry(&rule.source))
}

fn is_country_entry(value: &str) -> bool {
    value.trim().strip_prefix("country:").is_some()
}

/// Reject `max_connections_per_ip = 0` at parse time, where the operator still
/// gets the TOML field in the error path.
fn deserialize_max_connections_per_ip<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<usize>::deserialize(deserializer)? {
        Some(0) => Err(serde::de::Error::custom(
            "[[stream]].max_connections_per_ip must be >= 1",
        )),
        value => Ok(value),
    }
}

/// Validate the access block while it is being deserialized, so invalid CIDRs,
/// country codes, duplicate entries and `rules`/`allow`/`deny` combinations are
/// config errors (`exyonq validate`) instead of silent runtime surprises.
fn deserialize_stream_access<'de, D>(deserializer: D) -> Result<Option<RouteAccessConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let access = Option::<RouteAccessConfig>::deserialize(deserializer)?;
    if let Some(access) = access.as_ref() {
        validate_stream_access(access, "[[stream]]").map_err(serde::de::Error::custom)?;
    }
    Ok(access)
}

fn default_stream_idle_timeout_ms() -> u64 {
    DEFAULT_STREAM_IDLE_TIMEOUT_MS
}

fn default_stream_max_sessions() -> usize {
    DEFAULT_STREAM_MAX_SESSIONS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfigError, RouteAccessEffect, RouteAccessRule};

    fn config_with(stream_tail: &str) -> Result<crate::AppConfig, ConfigError> {
        let text = format!(
            r#"
config_version = 1

[[server]]
listen = "127.0.0.1:18080"
routes = []

[[upstream]]
name = "pool"
timeout_ms = 2000

[[upstream.endpoints]]
id = "a"
address = "127.0.0.1"
port = 6379

[[stream]]
name = "l4"
listen = "127.0.0.1:0"
upstream = "pool"
{stream_tail}
"#
        );
        text.parse()
    }

    fn stream(config: &crate::AppConfig) -> &StreamConfig {
        &config.streams[0]
    }

    #[test]
    fn hardening_surface_parses_and_defaults_to_unlimited() {
        let config = config_with(
            r#"
max_connections_per_ip = 8

[stream.access]
allow = ["10.0.0.0/8", "country:ES"]
deny = ["10.1.0.0/16"]
"#,
        )
        .expect("valid stream hardening surface");
        let stream = stream(&config);
        assert_eq!(stream.max_connections_per_ip, Some(8));
        let access = stream.access.as_ref().expect("access block");
        assert_eq!(access.allow, vec!["10.0.0.0/8", "country:ES"]);
        assert_eq!(access.deny, vec!["10.1.0.0/16"]);
        assert!(access.methods.is_empty());
        assert!(access.schedule.is_none());
    }

    #[test]
    fn absent_hardening_fields_keep_the_previous_surface() {
        let config = config_with("").expect("legacy stream config");
        let stream = stream(&config);
        assert_eq!(stream.max_connections_per_ip, None);
        assert!(stream.access.is_none());
        assert!(!stream.access_requires_country());
        stream.validate_access().expect("nothing to validate");
        stream
            .validate_geoip(false)
            .expect("no country rule needs GeoIP");
    }

    #[test]
    fn ordered_rules_parse_and_country_does_not_need_geoip_to_parse() {
        let config = config_with(
            r#"
[[stream.access.rules]]
effect = "deny"
source = "country:CN"

[[stream.access.rules]]
effect = "allow"
source = "all"
"#,
        )
        .expect("ordered rules parse");
        let stream = stream(&config);
        assert!(stream.access_requires_country());
        assert!(stream.validate_access().is_ok());
        let err = stream
            .validate_geoip(false)
            .expect_err("country needs geoip");
        assert!(
            err.to_string().contains("geoip.enabled = true"),
            "unexpected error: {err}"
        );
        stream.validate_geoip(true).expect("geoip enabled");
    }

    #[test]
    fn access_rejects_bad_cidr_and_country_code() {
        let err = config_with(
            r#"
[stream.access]
deny = ["10.0.0.0/33"]
"#,
        )
        .expect_err("bad CIDR");
        assert!(
            err.to_string().contains("not an IP/CIDR"),
            "unexpected error: {err}"
        );

        let err = config_with(
            r#"
[stream.access]
allow = ["country:ESP"]
"#,
        )
        .expect_err("bad country code");
        assert!(
            err.to_string().contains("country:XX"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn access_rejects_duplicates_and_mixed_shapes() {
        let err = config_with(
            r#"
[stream.access]
allow = ["10.0.0.0/8", "10.0.0.0/8"]
"#,
        )
        .expect_err("duplicate entry");
        assert!(
            err.to_string().contains("duplicate"),
            "unexpected error: {err}"
        );

        let err = config_with(
            r#"
[stream.access]
allow = ["10.0.0.0/8"]

[[stream.access.rules]]
effect = "deny"
source = "10.1.0.0/16"
"#,
        )
        .expect_err("rules with lists");
        assert!(
            err.to_string().contains("cannot be combined"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn access_rejects_http_methods_and_empty_blocks() {
        let err = config_with(
            r#"
[stream.access]
allow = ["10.0.0.0/8"]
methods = ["GET"]
"#,
        )
        .expect_err("methods on L4");
        assert!(
            err.to_string().contains("not supported on [[stream]]"),
            "unexpected error: {err}"
        );

        let err = config_with("[stream.access]\n").expect_err("empty access block");
        assert!(
            err.to_string().contains("requires allow, deny or rules"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn per_ip_cap_must_be_positive() {
        let err = config_with("max_connections_per_ip = 0").expect_err("zero cap");
        assert!(
            err.to_string().contains("must be >= 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn bind_time_validation_repeats_the_shape_rules() {
        // Programmatic configs (no deserializer) must not slip past the accept path.
        let mut stream = StreamConfig {
            name: "l4".into(),
            listen: "127.0.0.1:0".into(),
            protocol: StreamProtocol::Tcp,
            upstream: "pool".into(),
            idle_timeout_ms: DEFAULT_STREAM_IDLE_TIMEOUT_MS,
            max_sessions: DEFAULT_STREAM_MAX_SESSIONS,
            max_connections_per_ip: Some(0),
            access: None,
        };
        assert!(stream.validate_access().is_err());
        stream.max_connections_per_ip = Some(4);
        stream.access = Some(RouteAccessConfig {
            allow: Vec::new(),
            deny: Vec::new(),
            rules: Vec::new(),
            methods: vec!["GET".into()],
            schedule: None,
        });
        assert!(stream.validate_access().is_err());
        stream.access = Some(RouteAccessConfig {
            rules: vec![RouteAccessRule {
                effect: RouteAccessEffect::Deny,
                source: "country:es".into(),
            }],
            ..Default::default()
        });
        stream
            .validate_access()
            .expect("country rule shape is valid");
        assert!(stream.validate_geoip(false).is_err());
        stream.validate_geoip(true).expect("geoip enabled");
    }
}
