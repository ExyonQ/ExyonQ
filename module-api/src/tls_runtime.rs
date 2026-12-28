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
//! TLS listener binding contract (KD4.5) — no rustls types.

/// Compiled TLS material paths for one listener (reload-time immutable strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsListenerBinding {
    pub cert_path: String,
    pub key_path: String,
}

/// ALPN profile identifiers for TLS reload (contract-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAlpnProfile {
    Http11AndH2,
    Http3,
}

/// IANA TLS 1.3 key-exchange group codepoints used by the PQ policy.
pub const TLS_GROUP_ID_X25519_MLKEM768: u16 = 0x11ec;
pub const TLS_GROUP_ID_SECP256R1_MLKEM768: u16 = 0x11eb;
pub const TLS_GROUP_ID_SECP384R1_MLKEM1024: u16 = 0x11ed;

/// Facts extracted from a ClientHello, used to pick the correct TLS acceptor
/// before the handshake starts. This is parsing of public handshake fields
/// only: no key material and no cryptography.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Values advertised in the `supported_groups` extension (extension 10).
    pub supported_groups: Vec<u16>,
    /// Whether the client offered TLS 1.3 in `supported_versions`
    /// (extension 43). A ClientHello without the extension is TLS 1.2 or older.
    pub supports_tls13: bool,
}

/// Result of peeking a TLS byte stream that starts with a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloPeek {
    /// Not enough bytes yet to finish the ClientHello.
    NeedMore,
    /// The ClientHello was parsed.
    Complete(ClientHelloInfo),
    /// The bytes started with something that is not a TLS ClientHello.
    Malformed,
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(at)?, *buf.get(at + 1)?]))
}

fn read_u24(buf: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes([0, *buf.get(at)?, *buf.get(at + 1)?, *buf.get(at + 2)?]) as usize)
}

/// Parse a ClientHello handshake message body (without the 4-byte handshake
/// header). Returns `None` if the message is not a complete ClientHello body.
pub fn client_hello_info_from_message(body: &[u8]) -> Option<ClientHelloInfo> {
    // legacy_version(2) random(32) session_id(1+n) cipher_suites(2+n)
    // compression_methods(1+n) extensions(2+n)
    let mut at = 2 + 32;
    let session_id_len = *body.get(at)? as usize;
    at += 1 + session_id_len;
    let suites_len = read_u16(body, at)? as usize;
    at += 2 + suites_len;
    let compression_len = *body.get(at)? as usize;
    at += 1 + compression_len;
    let extensions_len = read_u16(body, at)? as usize;
    at += 2;
    let end = at.checked_add(extensions_len)?.min(body.len());
    let mut supported_groups = Vec::new();
    let mut supports_tls13 = false;
    while at + 4 <= end {
        let ext_type = read_u16(body, at)?;
        let ext_len = read_u16(body, at + 2)? as usize;
        at += 4;
        let ext_end = at.checked_add(ext_len)?;
        if ext_end > body.len() {
            return None;
        }
        let data = &body[at..ext_end];
        match ext_type {
            10 => {
                let list_len = read_u16(data, 0).map_or(0, |n| n as usize);
                let list_end = 2usize.saturating_add(list_len).min(data.len());
                let mut pos = 2usize;
                while pos + 2 <= list_end {
                    supported_groups.push(u16::from_be_bytes([data[pos], data[pos + 1]]));
                    pos += 2;
                }
            }
            43 => {
                // supported_versions: 1-byte list length, then u16 versions.
                let list_len = *data.first()? as usize;
                let list_end = 1usize.saturating_add(list_len).min(data.len());
                let mut pos = 1usize;
                while pos + 2 <= list_end {
                    let version = u16::from_be_bytes([data[pos], data[pos + 1]]);
                    if version == 0x0304 {
                        supports_tls13 = true;
                    }
                    pos += 2;
                }
            }
            _ => {}
        }
        at = ext_end;
    }
    Some(ClientHelloInfo {
        supported_groups,
        supports_tls13,
    })
}

/// Incremental parse of the TLS records a client has sent so far, starting at
/// byte 0 of the connection. Handles a ClientHello split across records and
/// reports `NeedMore` instead of guessing.
pub fn peek_client_hello(stream: &[u8]) -> ClientHelloPeek {
    let mut handshake = Vec::new();
    let mut at = 0usize;
    loop {
        // Need the 5-byte TLS record header.
        if stream.len() < at + 5 {
            return ClientHelloPeek::NeedMore;
        }
        let content_type = stream[at];
        let record_len = read_u16(stream, at + 3).map_or(0, |n| n as usize);
        if record_len == 0 || record_len > 0x4000 {
            return ClientHelloPeek::Malformed;
        }
        let record_end = at + 5 + record_len;
        if stream.len() < record_end {
            return ClientHelloPeek::NeedMore;
        }
        if content_type != 22 {
            return ClientHelloPeek::Malformed;
        }
        handshake.extend_from_slice(&stream[at + 5..record_end]);
        at = record_end;
        // Do we have a full handshake message yet?
        if handshake.len() >= 4 {
            if handshake[0] != 1 {
                return ClientHelloPeek::Malformed;
            }
            let Some(msg_len) = read_u24(&handshake, 1) else {
                return ClientHelloPeek::NeedMore;
            };
            if handshake.len() >= 4 + msg_len {
                let body = &handshake[4..4 + msg_len];
                return match client_hello_info_from_message(body) {
                    Some(info) => ClientHelloPeek::Complete(info),
                    None => ClientHelloPeek::Malformed,
                };
            }
        }
        // A ClientHello larger than one record keeps being framed in records;
        // bound the buffer to something no real ClientHello needs.
        if handshake.len() > 64 * 1024 {
            return ClientHelloPeek::Malformed;
        }
    }
}

#[cfg(test)]
mod client_hello_tests {
    use super::*;

    /// Build a structurally valid ClientHello body (no crypto material).
    fn hello_body(groups: &[u16], tls13: bool) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        let mut exts = Vec::new();
        if !groups.is_empty() {
            let mut data = Vec::new();
            data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
            for g in groups {
                data.extend_from_slice(&g.to_be_bytes());
            }
            exts.extend_from_slice(&10u16.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
        if tls13 {
            let data = [0x02u8, 0x03, 0x04];
            exts.extend_from_slice(&43u16.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        body
    }

    fn records(mut handshake: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        while !handshake.is_empty() {
            let chunk = handshake.len().min(1000);
            let piece: Vec<u8> = handshake.drain(..chunk).collect();
            out.push(22u8);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            out.extend_from_slice(&piece);
        }
        out
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut hs = vec![1u8];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(body);
        records(hs)
    }

    #[test]
    fn parses_groups_and_tls13() {
        let body = hello_body(&[TLS_GROUP_ID_X25519_MLKEM768, 0x001d], true);
        let info = client_hello_info_from_message(&body).expect("parse");
        assert_eq!(
            info.supported_groups,
            vec![TLS_GROUP_ID_X25519_MLKEM768, 0x001d]
        );
        assert!(info.supports_tls13);
    }

    #[test]
    fn peeks_and_reports_need_more_then_complete() {
        let body = hello_body(&[TLS_GROUP_ID_X25519_MLKEM768, 0x001d], true);
        let wire = framed(&body);
        assert_eq!(peek_client_hello(&wire[..3]), ClientHelloPeek::NeedMore);
        assert_eq!(peek_client_hello(&wire[..10]), ClientHelloPeek::NeedMore);
        match peek_client_hello(&wire) {
            ClientHelloPeek::Complete(info) => {
                assert_eq!(info.supported_groups.len(), 2);
                assert!(info.supports_tls13);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn handles_client_hello_split_across_records() {
        let body = hello_body(&[TLS_GROUP_ID_X25519_MLKEM768], true);
        let wire = framed(&body);
        let mut hs = vec![1u8];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let cut = hs.len() / 2;
        let mut two = Vec::new();
        for piece in [&hs[..cut], &hs[cut..]] {
            two.push(22u8);
            two.extend_from_slice(&[0x03, 0x01]);
            two.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            two.extend_from_slice(piece);
        }
        assert!(matches!(
            peek_client_hello(&two),
            ClientHelloPeek::Complete(_)
        ));
        assert!(matches!(
            peek_client_hello(&wire),
            ClientHelloPeek::Complete(_)
        ));
    }

    #[test]
    fn rejects_non_tls_and_short_input() {
        // A plaintext request cannot be classified from its first bytes: it
        // looks like a record with a huge length, so it is "need more". It can
        // never complete as a ClientHello and the TLS acceptor rejects it.
        assert_eq!(
            peek_client_hello(b"GET / HTTP/1.1\r\n"),
            ClientHelloPeek::NeedMore
        );
        assert_eq!(
            peek_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]),
            ClientHelloPeek::Malformed
        );
        assert_eq!(peek_client_hello(&[0x16]), ClientHelloPeek::NeedMore);
        let mut bad = framed(&hello_body(&[0x001d], true));
        bad[0] = 0x17; // application data, not handshake
        assert_eq!(peek_client_hello(&bad), ClientHelloPeek::Malformed);
    }
}
