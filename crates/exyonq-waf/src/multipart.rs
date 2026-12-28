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
//! CRS `FILES` / `FILES_NAMES` / `FILES_COMBINED_SIZE` — bounded
//! `multipart/form-data` inspection.
//!
//! ModSecurity's `FILES` collection holds the original uploaded file names,
//! `FILES_NAMES` the form field names that carried a file, and
//! `FILES_COMBINED_SIZE` the sum of the file payload sizes. Only part headers
//! and sizes are materialized; file bytes are measured, never copied.

/// One multipart part that carried a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilePart {
    /// `Content-Disposition` field name.
    pub field: String,
    /// Original `filename` from `Content-Disposition`.
    pub filename: String,
    /// Payload length in bytes.
    pub size: usize,
}

const MAX_PARTS: usize = 256;
const MAX_PART_HEADER_BYTES: usize = 8 * 1024;

/// Parse the file parts of a `multipart/form-data` body.
///
/// Returns `None` when the content type is not multipart or the boundary is
/// missing/malformed. Malformed individual parts are skipped.
pub(crate) fn file_parts(content_type: &str, body: &[u8]) -> Option<Vec<FilePart>> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return None;
    }
    let boundary = boundary_of(content_type)?;
    let delimiter = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let mut rest = body;
    while let Some(pos) = find(rest, &delimiter) {
        rest = &rest[pos + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        rest = rest.strip_prefix(b"\r\n").unwrap_or(rest);
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            break;
        };
        if head_end > MAX_PART_HEADER_BYTES {
            break;
        }
        let head = &rest[..head_end];
        let payload = &rest[head_end + 4..];
        let next = find(payload, &delimiter).unwrap_or(payload.len());
        // The CRLF before the next boundary belongs to the delimiter.
        let size = next.saturating_sub(2);
        if let Some(part) = parse_part_header(head, size) {
            parts.push(part);
            if parts.len() >= MAX_PARTS {
                break;
            }
        }
        rest = &payload[next..];
    }
    Some(parts)
}

/// Text view of a multipart body for signature rules: part headers
/// (`Content-Disposition` names/filenames, content types) plus the payload of
/// non-file fields. Payload bytes of file parts are deliberately omitted:
/// compressed PNG/JPEG data is not a command line, and scanning it produced
/// false positives (EXY-CMD-1001 on a real WordPress media upload).
///
/// Returns `None` when the content type is not multipart or the boundary is
/// missing/malformed. The returned view is bounded by the caller's body limit.
pub(crate) fn text_fields(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return None;
    }
    let boundary = boundary_of(content_type)?;
    let delimiter = format!("--{boundary}").into_bytes();
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = find(rest, &delimiter) {
        rest = &rest[pos + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        rest = rest.strip_prefix(b"\r\n").unwrap_or(rest);
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            break;
        };
        if head_end > MAX_PART_HEADER_BYTES {
            break;
        }
        let head = &rest[..head_end];
        let header_text = String::from_utf8_lossy(head);
        let lower_header = header_text.to_ascii_lowercase();
        let is_file = lower_header.split(';').any(|param| {
            param
                .trim()
                .strip_prefix("filename")
                .map(|rest| {
                    let rest = rest.trim_start();
                    rest.starts_with('=') || rest.starts_with("*=")
                })
                .unwrap_or(false)
        });
        out.extend_from_slice(header_text.as_bytes());
        out.push(b'\n');
        let payload = &rest[head_end + 4..];
        let next = find(payload, &delimiter).unwrap_or(payload.len());
        let size = next.saturating_sub(2);
        if !is_file {
            out.extend_from_slice(&payload[..size.min(payload.len())]);
            out.push(b'\n');
        }
        rest = &payload[next..];
    }
    Some(out)
}

/// One raw multipart part header line and the field name (`name=` in its
/// `Content-Disposition`) it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PartHeader {
    pub field: String,
    pub line: String,
}

/// Split a Content-Disposition value on semicolons outside quoted strings.
/// A quoted `filename` may legitimately contain `;` (e.g. `evil;cat ...`);
/// splitting it naively truncates the FILES value and hides CRS 920120.
fn split_header_params(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                out.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out
}

fn unquote_param(raw: &str) -> String {
    let raw = raw.trim();
    let Some(inner) = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return raw.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    out
}

fn part_field_name(head: &str) -> String {
    for line in head.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in split_header_params(value).into_iter().skip(1) {
            let Some((key, raw)) = param.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("name") {
                return unquote_param(raw);
            }
        }
    }
    String::new()
}

/// Non-file multipart fields as `(name, value)` pairs, the way ModSecurity
/// exposes them in `ARGS` / `ARGS_NAMES`. File payloads are never included.
pub(crate) fn text_field_parts(content_type: &str, body: &[u8]) -> Vec<(String, String)> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return Vec::new();
    }
    let Some(boundary) = boundary_of(content_type) else {
        return Vec::new();
    };
    let delimiter = format!("--{boundary}").into_bytes();
    let mut fields = Vec::new();
    let mut rest = body;
    while let Some(pos) = find(rest, &delimiter) {
        rest = &rest[pos + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        rest = rest.strip_prefix(b"\r\n").unwrap_or(rest);
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            break;
        };
        if head_end > MAX_PART_HEADER_BYTES {
            break;
        }
        let head = String::from_utf8_lossy(&rest[..head_end]);
        let payload = &rest[head_end + 4..];
        let next = find(payload, &delimiter).unwrap_or(payload.len());
        let size = next.saturating_sub(2);
        let is_file = head.to_ascii_lowercase().split(';').any(|param| {
            let param = param.trim();
            param
                .strip_prefix("filename")
                .map(|rest| {
                    let rest = rest.trim_start();
                    rest.starts_with('=') || rest.starts_with("*=")
                })
                .unwrap_or(false)
        });
        if !is_file {
            let field = part_field_name(&head);
            if !field.is_empty() {
                fields.push((
                    field,
                    String::from_utf8_lossy(&payload[..size.min(payload.len())]).to_string(),
                ));
                if fields.len() >= MAX_PARTS {
                    break;
                }
            }
        }
        rest = &payload[next..];
    }
    fields
}

/// Every raw header line of every multipart part, in order, tagged with the
/// part field name. CRS exposes the lines as `MULTIPART_PART_HEADERS`
/// (922140/922150/922110) and counts a named part's headers for
/// `&MULTIPART_PART_HEADERS:<name>` (922100).
pub(crate) fn part_header_entries(content_type: &str, body: &[u8]) -> Vec<PartHeader> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return Vec::new();
    }
    let Some(boundary) = boundary_of(content_type) else {
        return Vec::new();
    };
    let delimiter = format!("--{boundary}").into_bytes();
    let mut headers = Vec::new();
    let mut rest = body;
    while let Some(pos) = find(rest, &delimiter) {
        rest = &rest[pos + delimiter.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        rest = rest.strip_prefix(b"\r\n").unwrap_or(rest);
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            break;
        };
        if head_end > MAX_PART_HEADER_BYTES {
            break;
        }
        let head = &rest[..head_end];
        let head_text = String::from_utf8_lossy(head);
        let field = part_field_name(&head_text);
        for line in head_text.split("\r\n") {
            let line = line.trim_end_matches('\r');
            if !line.is_empty() {
                headers.push(PartHeader {
                    field: field.clone(),
                    line: line.to_string(),
                });
                if headers.len() >= MAX_PARTS * 8 {
                    return headers;
                }
            }
        }
        let payload = &rest[head_end + 4..];
        let next = find(payload, &delimiter).unwrap_or(payload.len());
        rest = &payload[next..];
    }
    headers
}

/// ModSecurity's `MULTIPART_STRICT_ERROR` check (modsecurity.conf rule
/// 200003): a multipart body that fails strict validation is rejected with
/// 400. The regression corpus intentionally carries LF-only bodies, exactly
/// the `LF` flag ModSecurity reports, so parity requires the same rejection.
pub(crate) fn strict_error(content_type: &str, body: &[u8]) -> Option<&'static str> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return None;
    }
    let Some(boundary) = boundary_of(content_type) else {
        return Some("multipart body without a valid boundary");
    };
    let delimiter = format!("--{boundary}").into_bytes();
    let next_delimiter = [b"\r\n".as_slice(), delimiter.as_slice()].concat();
    let mut rest = body;
    while let Some(pos) = find(rest, &delimiter) {
        rest = &rest[pos + delimiter.len()..];
        if let Some(tail) = rest.strip_prefix(b"--") {
            if tail.starts_with(b"\n") {
                return Some("multipart body has a bare LF line ending");
            }
            if tail.starts_with(b"\r") && !tail.starts_with(b"\r\n") {
                return Some("multipart body has a bare CR line ending");
            }
            return None;
        }
        if !rest.starts_with(b"\r\n") {
            return Some(if rest.starts_with(b"\n") {
                "multipart body has a bare LF line ending"
            } else if rest.starts_with(b"\r") {
                "multipart body has a bare CR line ending"
            } else {
                "multipart boundary is not followed by CRLF"
            });
        }
        rest = &rest[2..];
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            return Some("multipart part headers are not CRLF terminated");
        };
        if let Some(reason) = bare_line_ending(&rest[..head_end]) {
            return Some(reason);
        }
        let payload = &rest[head_end + 4..];
        let next = find(payload, &next_delimiter)?;
        rest = &payload[next + 2..];
    }
    None
}

fn bare_line_ending(bytes: &[u8]) -> Option<&'static str> {
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' && (index == 0 || bytes[index - 1] != b'\r') {
            return Some("multipart body has a bare LF line ending");
        }
        if *byte == b'\r' && bytes.get(index + 1) != Some(&b'\n') {
            return Some("multipart body has a bare CR line ending");
        }
    }
    None
}

fn parse_part_header(head: &[u8], size: usize) -> Option<FilePart> {
    let text = String::from_utf8_lossy(head);
    let mut field = None;
    let mut filename = None;
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in split_header_params(value).into_iter().skip(1) {
            let Some((key, raw)) = param.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let raw = unquote_param(raw);
            match key.as_str() {
                "name" => field = Some(raw),
                "filename" => filename = Some(raw),
                _ => {}
            }
        }
    }
    Some(FilePart {
        field: field?,
        filename: filename?,
        size,
    })
}

fn boundary_of(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let Some((key, value)) = param.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("boundary") {
            let value = value.trim().trim_matches('"');
            if !value.is_empty() && value.len() <= 70 {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(boundary: &str, parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, filename, content) in parts {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            let disposition = match filename {
                Some(filename) => format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n"
                ),
                None => format!("Content-Disposition: form-data; name=\"{name}\"\r\n"),
            };
            out.extend_from_slice(disposition.as_bytes());
            out.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
            out.extend_from_slice(content);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    #[test]
    fn quoted_filename_with_semicolon_is_preserved_for_files_target() {
        let raw = body(
            "XyZ",
            &[("upload", Some("evil;cat /etc/passwd.png"), b"\x89PNG")],
        );
        let parts = file_parts("multipart/form-data; boundary=XyZ", &raw).expect("multipart");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].field, "upload");
        assert_eq!(parts[0].filename, "evil;cat /etc/passwd.png");
        assert_eq!(
            part_header_entries("multipart/form-data; boundary=XyZ", &raw)[0].field,
            "upload"
        );
    }

    #[test]
    fn text_fields_include_names_and_values_but_not_file_payloads() {
        let raw = body(
            "XyZ",
            &[
                ("note", None, b"hello"),
                ("upload", Some("shell.png"), b"\x89PNG;cat /etc/passwd"),
            ],
        );
        let view = text_fields("multipart/form-data; boundary=XyZ", &raw).expect("multipart");
        let text = String::from_utf8_lossy(&view);
        assert!(text.contains("note"), "field name missing: {text:?}");
        assert!(text.contains("hello"), "text field value missing: {text:?}");
        assert!(text.contains("shell.png"), "filename missing: {text:?}");
        assert!(
            !text.contains(";cat"),
            "file payload leaked into the signature view: {text:?}"
        );
    }

    #[test]
    fn text_fields_skip_file_payload_with_rfc5987_filename() {
        let raw = b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename*=UTF-8''x.png\r\nContent-Type: image/png\r\n\r\n;cat /etc/passwd\r\n--B--\r\n";
        let view = text_fields("multipart/form-data; boundary=B", raw).expect("multipart");
        let text = String::from_utf8_lossy(&view);
        assert!(!text.contains(";cat"), "file payload leaked: {text:?}");
        assert!(text.contains("x.png"), "filename missing: {text:?}");
    }

    #[test]
    fn extracts_file_names_fields_and_sizes() {
        let raw = body(
            "XyZ",
            &[
                ("note", None, b"hello"),
                ("upload", Some("shell.php"), b"<?php echo 1; ?>"),
                ("upload2", Some("a.bin"), &[0u8, 1, 2]),
            ],
        );
        let parts = file_parts("multipart/form-data; boundary=XyZ", &raw).expect("multipart");
        assert_eq!(
            parts,
            vec![
                FilePart {
                    field: "upload".into(),
                    filename: "shell.php".into(),
                    size: 16
                },
                FilePart {
                    field: "upload2".into(),
                    filename: "a.bin".into(),
                    size: 3
                },
            ]
        );
    }

    #[test]
    fn quoted_boundary_and_no_files() {
        let raw = body("abc", &[("field", None, b"v")]);
        assert_eq!(
            file_parts("multipart/form-data; boundary=\"abc\"", &raw),
            Some(Vec::new())
        );
    }

    #[test]
    fn non_multipart_and_missing_boundary_are_none() {
        assert!(file_parts("application/x-www-form-urlencoded", b"a=b").is_none());
        assert!(file_parts("multipart/form-data", b"--x--").is_none());
    }

    #[test]
    fn strict_multipart_rejects_bare_lf_and_accepts_crlf() {
        let lf = b"--b\nContent-Disposition: form-data; name=\"f\"\n\nv\n--b--\n";
        assert!(strict_error("multipart/form-data; boundary=b", lf).is_some());
        let crlf = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n";
        assert!(strict_error("multipart/form-data; boundary=b", crlf).is_none());
    }

    #[test]
    fn strict_multipart_validates_closing_delimiter_line_ending() {
        assert!(strict_error("multipart/form-data; boundary=b", b"--b--\n").is_some());
        assert!(strict_error("multipart/form-data; boundary=b", b"--b--\r\n").is_none());
    }

    #[test]
    fn strict_multipart_accepts_binary_payload_line_bytes() {
        let payload: Vec<u8> = (0..=255).collect();
        let raw = body("XyZ", &[("blob", Some("data.bin"), &payload)]);
        assert!(strict_error("multipart/form-data; boundary=XyZ", &raw).is_none());
    }

    #[test]
    fn truncated_body_does_not_panic() {
        let raw = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n";
        assert_eq!(
            file_parts("multipart/form-data; boundary=b", raw),
            Some(Vec::new())
        );
    }
}
