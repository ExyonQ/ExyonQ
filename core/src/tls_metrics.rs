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
//! #132: TLS handshake observability (TCP + QUIC).
//!
//! Only the group actually reported by the TLS provider is counted. A missing
//! report (handshake failure, resumption without a fresh key exchange, provider
//! without the API) is counted as `group="unknown", pq="unknown"` and never
//! promoted to a guessed group or `pq="true"`. Label cardinality is bounded to
//! the known normalized group names; no client-controlled data is used.

use std::sync::atomic::{AtomicU64, Ordering};

/// Fixed normalized group labels (order = metric series order).
pub const TLS_METRIC_GROUPS: &[&str] = &[
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X25519",
    "secp256r1",
    "secp384r1",
    "other",
    "unknown",
];

const UNKNOWN_INDEX: usize = TLS_METRIC_GROUPS.len() - 1;
const OTHER_INDEX: usize = TLS_METRIC_GROUPS.len() - 2;

/// Normalize a provider-reported group name to a fixed metric label index.
pub fn group_index(name: &str) -> usize {
    match name.trim().to_ascii_lowercase().as_str() {
        "" => UNKNOWN_INDEX,
        "x25519mlkem768" | "x25519_mlkem768" => 0,
        "secp256r1mlkem768" | "secp256r1_mlkem768" => 1,
        "secp384r1mlkem1024" | "secp384r1_mlkem1024" => 2,
        "x25519" => 3,
        "secp256r1" | "prime256v1" | "p-256" | "p256" => 4,
        "secp384r1" | "p-384" | "p384" => 5,
        _ => OTHER_INDEX,
    }
}

/// PQ/hybrid state derived from the negotiated group alone.
pub fn pq_label(group: &str) -> &'static str {
    match group {
        "X25519MLKEM768" | "SecP256r1MLKEM768" | "SecP384r1MLKEM1024" => "true",
        "X25519" | "secp256r1" | "secp384r1" => "false",
        _ => "unknown",
    }
}

static TCP_HANDSHAKES_BY_GROUP: [AtomicU64; 8] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static TCP_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Record one completed TCP TLS handshake with the provider-reported group.
/// `None`/empty means the provider did not report a group: counted as unknown.
pub fn record_tcp_handshake(group: Option<&str>) {
    TCP_HANDSHAKES_BY_GROUP[group_index(group.unwrap_or(""))].fetch_add(1, Ordering::Relaxed);
}

/// Record one TCP TLS handshake failure (policy, certificate, I/O, ...).
pub fn record_tcp_failure() {
    TCP_FAILURES.fetch_add(1, Ordering::Relaxed);
}

fn push_group_series(out: &mut String, transport: &str, counts: &[u64]) {
    for (i, name) in TLS_METRIC_GROUPS.iter().enumerate() {
        let n = counts[i];
        if n == 0 {
            continue;
        }
        out.push_str(&format!(
            "exyonq_tls_handshakes_total{{transport=\"{transport}\",group=\"{name}\",pq=\"{}\"}} {n}\n",
            pq_label(name)
        ));
    }
}

/// Append the #132 TLS handshake metrics (TCP + QUIC) to a Prometheus body.
pub fn append_tls_prometheus(out: &mut String) {
    out.push_str(
        "# HELP exyonq_tls_handshakes_total Completed TLS handshakes by transport and negotiated key-exchange group; pq is derived from that group (unknown = no group reported).\n",
    );
    out.push_str("# TYPE exyonq_tls_handshakes_total counter\n");
    let tcp_counts: Vec<u64> = TCP_HANDSHAKES_BY_GROUP
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .collect();
    push_group_series(out, "tcp", &tcp_counts);

    let (quic_groups, quic_failures) = exyonq_mod_http3::http3_tls_metrics();
    push_group_series(out, "quic", &quic_groups);

    out.push_str(
        "# HELP exyonq_tls_handshake_failures_total TLS handshake failures by transport (process lifetime).\n",
    );
    out.push_str("# TYPE exyonq_tls_handshake_failures_total counter\n");
    let tcp_failures = TCP_FAILURES.load(Ordering::Relaxed);
    if tcp_failures > 0 {
        out.push_str(&format!(
            "exyonq_tls_handshake_failures_total{{transport=\"tcp\"}} {tcp_failures}\n"
        ));
    }
    if quic_failures > 0 {
        out.push_str(&format!(
            "exyonq_tls_handshake_failures_total{{transport=\"quic\"}} {quic_failures}\n"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_index_is_normalized_and_bounded() {
        assert_eq!(group_index("X25519MLKEM768"), 0);
        assert_eq!(group_index("x25519mlkem768"), 0);
        assert_eq!(group_index("secp256r1"), 4);
        assert_eq!(group_index("P-384"), 5);
        assert_eq!(group_index("not-a-group"), OTHER_INDEX);
        assert_eq!(group_index(""), UNKNOWN_INDEX);
    }

    #[test]
    fn pq_is_derived_from_group_only() {
        assert_eq!(pq_label("X25519MLKEM768"), "true");
        assert_eq!(pq_label("X25519"), "false");
        assert_eq!(pq_label("other"), "unknown");
        assert_eq!(pq_label("unknown"), "unknown");
    }

    #[test]
    fn unknown_group_never_claims_pq() {
        let mut out = String::new();
        record_tcp_handshake(None);
        append_tls_prometheus(&mut out);
        assert!(
            out.contains("group=\"unknown\",pq=\"unknown\""),
            "missing group must stay unknown: {out}"
        );
    }

    #[test]
    fn hybrid_group_is_reported_as_pq() {
        let mut out = String::new();
        record_tcp_handshake(Some("X25519MLKEM768"));
        append_tls_prometheus(&mut out);
        assert!(
            out.contains("group=\"X25519MLKEM768\",pq=\"true\""),
            "{out}"
        );
    }
}
