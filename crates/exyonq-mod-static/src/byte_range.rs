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
//! Cap019/FIX-12 — RFC 9110 byte-range parse + satisfy.
//!
//! Supported:
//! - one or more `bytes=` ranges (`start-end`, `start-`, `-suffix`), comma
//!   separated with optional whitespace;
//! - unsatisfiable members of a satisfiable set are dropped (RFC 9110
//!   §14.2: the server sends the satisfiable ranges);
//! - a set with a single satisfiable range → `206` + `Content-Range`;
//! - a set with two or more satisfiable ranges → `206` +
//!   `multipart/byteranges`;
//! - all members unsatisfiable → `416` + `Content-Range: bytes */N`.
//!
//! Rejected as [`RangeDecision::Ignore`] (the caller serves the full `200`
//! representation, which RFC 9110 §14.2 explicitly permits):
//! - a malformed / non-`bytes` range unit;
//! - more than [`MAX_RANGES_PER_REQUEST`] range specs (abuse budget);
//! - a multipart payload over [`MAX_MULTIPART_BYTES`] (abuse budget).
//!
//! This module is transport-agnostic. The epoll/sendfile path only serves the
//! single-range and full cases; multipart is materialized on the Hyper/static
//! dispatch path with a bounded number of `pread`-style range reads.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on the number of range specs parsed from one `Range` header.
///
/// Over the cap the whole header is ignored (full `200`): a response with an
/// unbounded number of parts is an amplification vector, and RFC 9110 allows
/// the server to ignore `Range`.
pub const MAX_RANGES_PER_REQUEST: usize = 16;

/// Hard cap on the total payload bytes selected by a multipart response.
///
/// The multipart body is materialized in memory, so the sum of the selected
/// intervals (not the representation size) is what this bounds.
pub const MAX_MULTIPART_BYTES: u64 = 4 * 1024 * 1024;

/// Inclusive selected byte interval against representation length `N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedRange {
    pub start: u64,
    pub end: u64,
    pub full_length: u64,
}

impl SelectedRange {
    pub fn content_length(self) -> u64 {
        self.end - self.start + 1
    }

    pub fn content_range_value(self) -> String {
        format!("bytes {}-{}/{}", self.start, self.end, self.full_length)
    }
}

/// Two or more satisfiable ranges, encoded as `multipart/byteranges`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartRanges {
    /// Boundary token (also used in the `Content-Type` parameter).
    pub boundary: String,
    /// Satisfiable ranges, in request order.
    pub ranges: Vec<SelectedRange>,
    pub full_length: u64,
}

impl MultipartRanges {
    pub fn content_type(&self) -> String {
        format!("multipart/byteranges; boundary={}", self.boundary)
    }

    fn part_header(&self, content_type: &str, range: SelectedRange) -> String {
        format!(
            "--{}\r\ncontent-type: {}\r\ncontent-range: {}\r\n\r\n",
            self.boundary,
            content_type,
            range.content_range_value()
        )
    }

    fn closing(&self) -> String {
        format!("--{}--\r\n", self.boundary)
    }

    /// Exact `Content-Length` of the encoded multipart body.
    pub fn body_len(&self, content_type: &str) -> u64 {
        let mut total = 0u64;
        for range in &self.ranges {
            total = total
                .saturating_add(self.part_header(content_type, *range).len() as u64)
                .saturating_add(range.content_length())
                .saturating_add(2); // CRLF after each part body
        }
        total.saturating_add(self.closing().len() as u64)
    }

    /// Encode the multipart body from payloads read for [`Self::ranges`].
    ///
    /// Returns `None` when `payloads` does not line up one-to-one with
    /// [`Self::ranges`] or a payload length differs from its selected interval.
    pub fn encode(&self, content_type: &str, payloads: &[Vec<u8>]) -> Option<Vec<u8>> {
        if payloads.len() != self.ranges.len() {
            return None;
        }
        let expected = self.body_len(content_type);
        let capacity = usize::try_from(expected).ok()?;
        let mut out = Vec::with_capacity(capacity);
        for (range, payload) in self.ranges.iter().zip(payloads) {
            if payload.len() as u64 != range.content_length() {
                return None;
            }
            out.extend_from_slice(self.part_header(content_type, *range).as_bytes());
            out.extend_from_slice(payload);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(self.closing().as_bytes());
        debug_assert_eq!(out.len() as u64, expected);
        Some(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeDecision {
    /// No Range header, or malformed / unsupported / over budget → full 200.
    Ignore,
    /// Every requested range is unsatisfiable → 416.
    Unsatisfiable { full_length: u64 },
    /// Exactly one satisfiable range → 206 with `Content-Range`.
    Satisfied(SelectedRange),
    /// Two or more satisfiable ranges → 206 `multipart/byteranges`.
    Multipart(MultipartRanges),
}

/// Extract `Range` from a raw HTTP/1 request head (request-line + headers).
/// Multiple `Range` headers → `None` (Ignore).
pub fn range_header_from_raw_head(head: &[u8]) -> Option<&str> {
    let mut found: Option<&str> = None;
    let mut rest = head;
    // Skip request line.
    let nl = rest.iter().position(|&b| b == b'\n')?;
    rest = &rest[nl + 1..];
    while !rest.is_empty() {
        if rest.starts_with(b"\r\n") || rest.starts_with(b"\n") {
            break;
        }
        let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let mut line = &rest[..line_end];
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        rest = rest.get(line_end + 1..).unwrap_or(&[]);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        if !name.eq_ignore_ascii_case(b"range") {
            continue;
        }
        let mut value = &line[colon + 1..];
        while value.first() == Some(&b' ') || value.first() == Some(&b'\t') {
            value = &value[1..];
        }
        let Ok(s) = std::str::from_utf8(value) else {
            return None;
        };
        if found.is_some() {
            return None;
        }
        found = Some(s);
    }
    found
}

/// Extract the first `Range` header value (case-insensitive name). Multiple Range
/// headers → Ignore (do not merge).
pub fn range_header_value(headers: &[(String, String)]) -> Option<&str> {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("range") {
            if found.is_some() {
                return None;
            }
            found = Some(value.as_str());
        }
    }
    found
}

/// Cap019/FIX-12 decision from raw `Range` header value and representation length.
pub fn decide_range(range_value: Option<&str>, full_length: u64) -> RangeDecision {
    let Some(raw) = range_value else {
        return RangeDecision::Ignore;
    };
    let Some(specs) = parse_bytes_range_specs(raw) else {
        return RangeDecision::Ignore;
    };
    let mut selected = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(range) = satisfy(spec, full_length) {
            selected.push(range);
        }
    }
    match selected.len() {
        0 => RangeDecision::Unsatisfiable { full_length },
        1 => RangeDecision::Satisfied(selected[0]),
        _ => {
            let total = selected.iter().fold(0u64, |acc, range| {
                acc.saturating_add(range.content_length())
            });
            if total > MAX_MULTIPART_BYTES {
                // Abuse budget: ignore the header, serve the full representation.
                return RangeDecision::Ignore;
            }
            RangeDecision::Multipart(MultipartRanges {
                boundary: generate_boundary(&selected, full_length),
                ranges: selected,
                full_length,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spec {
    Inclusive { start: u64, end: u64 },
    FromStart { start: u64 },
    Suffix { length: u64 },
}

fn parse_bytes_range_specs(raw: &str) -> Option<Vec<Spec>> {
    let trimmed = raw.trim();
    let (unit, set) = trimmed.split_once('=')?;
    // RFC 9110 §14.1: range-unit is a case-insensitive token.
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return None;
    }
    let set = set.trim();
    if set.is_empty() {
        return None;
    }
    let mut specs = Vec::new();
    for element in set.split(',') {
        if specs.len() >= MAX_RANGES_PER_REQUEST {
            // Abuse budget: too many range specs.
            return None;
        }
        specs.push(parse_one(element.trim())?);
    }
    if specs.is_empty() {
        return None;
    }
    Some(specs)
}

fn parse_one(element: &str) -> Option<Spec> {
    if element.is_empty() {
        return None;
    }
    if let Some(suffix) = element.strip_prefix('-') {
        let length = parse_u64_strict(suffix.trim())?;
        if length == 0 {
            return None;
        }
        return Some(Spec::Suffix { length });
    }
    let (start_s, end_s) = element.split_once('-')?;
    let start = parse_u64_strict(start_s.trim())?;
    let end_s = end_s.trim();
    if end_s.is_empty() {
        return Some(Spec::FromStart { start });
    }
    let end = parse_u64_strict(end_s)?;
    if start > end {
        return None;
    }
    Some(Spec::Inclusive { start, end })
}

fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn satisfy(spec: Spec, n: u64) -> Option<SelectedRange> {
    match spec {
        Spec::Inclusive { start, end } => {
            if start >= n {
                return None;
            }
            Some(SelectedRange {
                start,
                end: end.min(n - 1),
                full_length: n,
            })
        }
        Spec::FromStart { start } => {
            if start >= n {
                return None;
            }
            Some(SelectedRange {
                start,
                end: n - 1,
                full_length: n,
            })
        }
        Spec::Suffix { length } => {
            if n == 0 {
                return None;
            }
            Some(SelectedRange {
                start: n.saturating_sub(length),
                end: n - 1,
                full_length: n,
            })
        }
    }
}

/// Boundary token: `exyonq-<ranges hash>-<counter>-<nanos>`.
///
/// Uniqueness per response is provided by the process counter and the clock;
/// the range hash keeps concurrent distinct responses from colliding even on
/// a platform with a coarse clock. Well under the 70-character RFC 2046 limit.
fn generate_boundary(ranges: &[SelectedRange], full_length: u64) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // FNV-1a over the selection so equal selections still get distinct tokens
    // once the counter differs; the hash only makes accidental collisions rarer.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |value: u64| {
        for byte in value.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(full_length);
    mix(ranges.len() as u64);
    for range in ranges {
        mix(range.start);
        mix(range.end);
    }
    format!("exyonq-{hash:016x}-{counter:x}-{nanos:x}")
}

/// Build the 206/416 outcome headers (lowercase names match existing static outcomes).
///
/// Returns `(status, headers, selected_body_len)`, where `selected_body_len` is
/// the single range length or the exact multipart body length. For
/// [`RangeDecision::Ignore`] the caller must serve the full representation.
#[allow(clippy::type_complexity)] // (status, headers, body_len) tuple is the wire outcome contract
pub fn range_response_headers(
    content_type: &str,
    decision: &RangeDecision,
) -> Option<(u16, Vec<(String, String)>, u64)> {
    match decision {
        RangeDecision::Ignore => None,
        RangeDecision::Unsatisfiable { full_length } => Some((
            416,
            vec![
                ("accept-ranges".into(), "bytes".into()),
                ("content-range".into(), format!("bytes */{full_length}")),
                ("content-length".into(), "0".into()),
                ("content-type".into(), content_type.to_string()),
            ],
            0,
        )),
        RangeDecision::Satisfied(sel) => {
            let len = sel.content_length();
            Some((
                206,
                vec![
                    ("accept-ranges".into(), "bytes".into()),
                    ("content-range".into(), sel.content_range_value()),
                    ("content-length".into(), len.to_string()),
                    ("content-type".into(), content_type.to_string()),
                ],
                len,
            ))
        }
        RangeDecision::Multipart(multipart) => {
            let len = multipart.body_len(content_type);
            Some((
                206,
                vec![
                    ("accept-ranges".into(), "bytes".into()),
                    ("content-type".into(), multipart.content_type()),
                    ("content-length".into(), len.to_string()),
                ],
                len,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single(start: u64, end: u64, full: u64) -> RangeDecision {
        RangeDecision::Satisfied(SelectedRange {
            start,
            end,
            full_length: full,
        })
    }

    fn multipart(decision: &RangeDecision) -> &MultipartRanges {
        match decision {
            RangeDecision::Multipart(m) => m,
            other => panic!("expected multipart, got {other:?}"),
        }
    }

    #[test]
    fn inclusive_and_clip() {
        assert_eq!(decide_range(Some("bytes=0-99"), 1000), single(0, 99, 1000));
        assert_eq!(
            decide_range(Some("bytes=0-9999"), 1000),
            single(0, 999, 1000)
        );
    }

    #[test]
    fn open_end_and_suffix() {
        assert_eq!(
            decide_range(Some("bytes=100-"), 1000),
            single(100, 999, 1000)
        );
        assert_eq!(
            decide_range(Some("bytes=-100"), 1000),
            single(900, 999, 1000)
        );
        assert_eq!(
            decide_range(Some("bytes=-5000"), 1000),
            single(0, 999, 1000)
        );
    }

    #[test]
    fn unit_is_case_insensitive() {
        assert_eq!(decide_range(Some("BYTES=5-9"), 100), single(5, 9, 100));
        assert_eq!(decide_range(Some("Bytes = 5-9"), 100), single(5, 9, 100));
    }

    #[test]
    fn unsatisfiable() {
        assert_eq!(
            decide_range(Some("bytes=1000-1001"), 1000),
            RangeDecision::Unsatisfiable { full_length: 1000 }
        );
        assert_eq!(
            decide_range(Some("bytes=5000-"), 1000),
            RangeDecision::Unsatisfiable { full_length: 1000 }
        );
        assert_eq!(
            decide_range(Some("bytes=0-0"), 0),
            RangeDecision::Unsatisfiable { full_length: 0 }
        );
        assert_eq!(
            decide_range(Some("bytes=-1"), 0),
            RangeDecision::Unsatisfiable { full_length: 0 }
        );
    }

    #[test]
    fn ignore_malformed_and_unsupported() {
        assert_eq!(decide_range(Some("items=0-10"), 100), RangeDecision::Ignore);
        assert_eq!(
            decide_range(Some("bytes=abc-def"), 100),
            RangeDecision::Ignore
        );
        assert_eq!(decide_range(Some("bytes="), 100), RangeDecision::Ignore);
        assert_eq!(decide_range(Some("bytes=10-5"), 100), RangeDecision::Ignore);
        assert_eq!(decide_range(Some("bytes=-0"), 100), RangeDecision::Ignore);
        assert_eq!(
            decide_range(Some("bytes=18446744073709551616-"), 100),
            RangeDecision::Ignore
        );
        assert_eq!(decide_range(Some("bytes=0-1,"), 100), RangeDecision::Ignore);
        assert_eq!(
            decide_range(Some("bytes=0-1,abc"), 100),
            RangeDecision::Ignore
        );
    }

    #[test]
    fn one_byte_file() {
        assert_eq!(decide_range(Some("bytes=0-0"), 1), single(0, 0, 1));
        assert_eq!(
            decide_range(Some("bytes=1-"), 1),
            RangeDecision::Unsatisfiable { full_length: 1 }
        );
    }

    #[test]
    fn multi_range_parses_to_multipart_in_request_order() {
        let decision = decide_range(Some("bytes=0-9, 100-199"), 1000);
        let multipart = multipart(&decision);
        assert_eq!(multipart.ranges.len(), 2);
        assert_eq!(
            multipart.ranges[0],
            SelectedRange {
                start: 0,
                end: 9,
                full_length: 1000
            }
        );
        assert_eq!(
            multipart.ranges[1],
            SelectedRange {
                start: 100,
                end: 199,
                full_length: 1000
            }
        );
        assert_eq!(multipart.full_length, 1000);
        assert!(!multipart.boundary.is_empty());
        assert!(multipart.boundary.len() <= 70);
        assert!(multipart
            .boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        assert_eq!(
            multipart.content_type(),
            format!("multipart/byteranges; boundary={}", multipart.boundary)
        );
    }

    #[test]
    fn multi_range_mixed_satisfiability_is_206_with_satisfiable_only() {
        let decision = decide_range(Some("bytes=0-9,5000-5999,900-"), 1000);
        let multipart = multipart(&decision);
        assert_eq!(
            multipart.ranges,
            vec![
                SelectedRange {
                    start: 0,
                    end: 9,
                    full_length: 1000
                },
                SelectedRange {
                    start: 900,
                    end: 999,
                    full_length: 1000
                },
            ]
        );
    }

    #[test]
    fn multi_range_single_survivor_collapses_to_single_206() {
        assert_eq!(
            decide_range(Some("bytes=0-9,5000-"), 1000),
            single(0, 9, 1000)
        );
    }

    #[test]
    fn multi_range_all_unsatisfiable_is_416() {
        assert_eq!(
            decide_range(Some("bytes=1000-1001,2000-"), 1000),
            RangeDecision::Unsatisfiable { full_length: 1000 }
        );
    }

    #[test]
    fn overlapping_and_duplicate_ranges_are_kept_as_parts() {
        let decision = decide_range(Some("bytes=0-99,50-149,0-99"), 1000);
        let multipart = multipart(&decision);
        assert_eq!(multipart.ranges.len(), 3);
        assert_eq!(multipart.ranges[0], multipart.ranges[2]);
        assert_eq!(multipart.ranges[1].start, 50);
    }

    #[test]
    fn suffix_and_open_multi_range() {
        let decision = decide_range(Some("bytes=-10,990-"), 1000);
        let multipart = multipart(&decision);
        assert_eq!(
            multipart.ranges,
            vec![
                SelectedRange {
                    start: 990,
                    end: 999,
                    full_length: 1000
                },
                SelectedRange {
                    start: 990,
                    end: 999,
                    full_length: 1000
                },
            ]
        );
    }

    #[test]
    fn range_count_budget_ignores_header() {
        let over: String = (0..=MAX_RANGES_PER_REQUEST)
            .map(|i| format!("{i}-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            decide_range(Some(&format!("bytes={over}")), 1000),
            RangeDecision::Ignore
        );
        let at_cap: String = (0..MAX_RANGES_PER_REQUEST)
            .map(|i| format!("{i}-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(matches!(
            decide_range(Some(&format!("bytes={at_cap}")), 1000),
            RangeDecision::Multipart(_)
        ));
    }

    #[test]
    fn multipart_byte_budget_ignores_header() {
        // Two ranges whose payload sum exceeds the multipart budget.
        let n = MAX_MULTIPART_BYTES * 4;
        let decision = decide_range(
            Some(&format!(
                "bytes=0-{},100-{}",
                MAX_MULTIPART_BYTES,
                MAX_MULTIPART_BYTES + 100
            )),
            n,
        );
        assert_eq!(decision, RangeDecision::Ignore);
        // Under budget is still multipart.
        let decision = decide_range(Some("bytes=0-9,100-109"), n);
        assert!(matches!(decision, RangeDecision::Multipart(_)));
    }

    #[test]
    fn multipart_headers_are_exact() {
        let decision = decide_range(Some("bytes=0-9,100-199"), 1000);
        let multipart = multipart(&decision);
        let (status, headers, len) =
            range_response_headers("application/octet-stream", &decision).expect("headers");
        assert_eq!(status, 206);
        assert_eq!(len, multipart.body_len("application/octet-stream"));
        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("accept-ranges"), Some("bytes"));
        assert_eq!(
            get("content-type"),
            Some(format!("multipart/byteranges; boundary={}", multipart.boundary).as_str())
        );
        assert_eq!(get("content-length"), Some(len.to_string().as_str()));
        assert!(get("content-range").is_none());
    }

    #[test]
    fn multipart_body_encoding_is_exact_and_binary_clean() {
        let decision = decide_range(Some("bytes=0-3,8-9"), 20);
        let multipart = multipart(&decision);
        let content_type = "application/octet-stream";
        let payloads: Vec<Vec<u8>> = multipart
            .ranges
            .iter()
            .map(|r| {
                (0..r.content_length())
                    .map(|i| (r.start + i) as u8)
                    .collect()
            })
            .collect();
        let body = multipart.encode(content_type, &payloads).expect("encode");
        assert_eq!(body.len() as u64, multipart.body_len(content_type));
        let text = String::from_utf8_lossy(&body);
        assert_eq!(
            text,
            format!(
                "--{b}\r\ncontent-type: {ct}\r\ncontent-range: bytes 0-3/20\r\n\r\n\u{0}\u{1}\u{2}\u{3}\r\n\
                 --{b}\r\ncontent-type: {ct}\r\ncontent-range: bytes 8-9/20\r\n\r\n\u{8}\u{9}\r\n\
                 --{b}--\r\n",
                b = multipart.boundary,
                ct = content_type
            )
        );
        // Wrong payload count / length is rejected, never silently truncated.
        assert!(multipart.encode(content_type, &payloads[..1]).is_none());
        assert!(multipart
            .encode(content_type, &[vec![0u8; 1], vec![0u8; 2]])
            .is_none());
    }

    #[test]
    fn single_and_unsatisfiable_headers() {
        let (status, headers, len) =
            range_response_headers("text/plain", &decide_range(Some("bytes=0-9"), 100))
                .expect("headers");
        assert_eq!(status, 206);
        assert_eq!(len, 10);
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-range" && v == "bytes 0-9/100"));
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-length" && v == "10"));

        let (status, headers, len) =
            range_response_headers("text/plain", &decide_range(Some("bytes=100-"), 100))
                .expect("headers");
        assert_eq!(status, 416);
        assert_eq!(len, 0);
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-range" && v == "bytes */100"));
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-length" && v == "0"));
    }

    #[test]
    fn multi_range_header_names() {
        assert!(range_header_value(&[
            ("Range".into(), "bytes=0-1".into()),
            ("range".into(), "bytes=2-3".into()),
        ])
        .is_none());
        assert_eq!(
            range_header_value(&[("Range".into(), "bytes=0-1".into())]),
            Some("bytes=0-1")
        );
    }

    #[test]
    fn raw_head_multi_range_value() {
        let head = b"GET /f.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1, 4-5\r\n\r\n";
        assert_eq!(range_header_from_raw_head(head), Some("bytes=0-1, 4-5"));
    }
}
