"""Deterministic post-generation adapter for the ExyonQ admin client.

openapi-to-rust 0.12.1 emits a complete operation client, but it has no hook
for a caller-supplied transport, treats required If-Match as mandatory even
where the ExyonQ CLI has historically omitted it, and discards the body of the
NDJSON audit export. This adapter is applied to every generated client and is
part of the drift gate; it is not applied by hand.
"""
from __future__ import annotations


def _replace_once(text: str, needle: str, replacement: str, label: str) -> str:
    count = text.count(needle)
    if count != 1:
        raise SystemExit(f"generated client adapter: {label}: expected 1 match, got {count}")
    return text.replace(needle, replacement, 1)


def _patch_option_if_match(source: str, function: str) -> str:
    start = source.find(f"    pub async fn {function}(")
    if start < 0:
        raise SystemExit(f"generated client adapter: {function} not found")
    signature_end = source.find(") -> Result<", start)
    if signature_end < 0:
        raise SystemExit(f"generated client adapter: {function} signature not ended")
    signature = source[start:signature_end]
    patched = signature.replace(
        "if_match: impl AsRef<str>,",
        "if_match: Option<impl AsRef<str>>,",
    )
    if patched == signature:
        raise SystemExit(f"generated client adapter: {function} If-Match parameter not found")
    source = source[:start] + patched + source[signature_end:]
    header = '        req = req.header("If-Match", if_match.as_ref());\n'
    start = source.find(f"    pub async fn {function}(")
    body_end = source.find("\n    pub async fn ", start + 1)
    if body_end < 0:
        body_end = len(source)
    body = source[start:body_end]
    if body.count(header) != 1:
        raise SystemExit(f"generated client adapter: {function} If-Match header not unique")
    replacement = (
        "        if let Some(if_match) = if_match {\n"
        '            req = req.header("If-Match", if_match.as_ref());\n'
        "        }\n"
    )
    body = body.replace(header, replacement, 1)
    return source[:start] + body + source[body_end:]


def patch(source: str) -> str:
    # 1. Transport hook: the facade injects a reqwest middleware stack with
    #    Unix-socket/TCP support and per-call response-header capture.
    anchor = '''    /// Set the API key for authentication
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }
'''
    addition = '''
    /// ExyonQ transport adapter: replace the generated middleware stack with
    /// one built by the facade. The generated operation methods still build
    /// and send every request.
    pub fn with_client(mut self, http_client: ClientWithMiddleware) -> Self {
        self.http_client = http_client;
        self
    }
'''
    source = _replace_once(source, anchor, anchor + addition, "with_client")

    # 2. Expose the NDJSON audit export body; the generated signature drops it.
    signature = "    ) -> Result<(), ApiOpError<ExportAuditRecordsApiError>> {"
    source = _replace_once(
        source,
        signature,
        "    ) -> Result<String, ApiOpError<ExportAuditRecordsApiError>> {",
        "export signature",
    )
    export_start = source.find("    pub async fn export_audit_records(")
    if export_start < 0:
        raise SystemExit("generated client adapter: export_audit_records not found")
    export_end = source.find("\n    pub async fn ", export_start + 1)
    if export_end < 0:
        raise SystemExit("generated client adapter: export_audit_records end not found")
    body = source[export_start:export_end]
    old = '''        if false || status_code == 200u16 {
            let _ = body_text;
            let _ = raw_body;
            let _ = headers;
            Ok(())
        }'''
    new = '''        if false || status_code == 200u16 {
            let _ = raw_body;
            let _ = headers;
            Ok(body_text)
        }'''
    if body.count(old) != 1:
        raise SystemExit("generated client adapter: export success block not unique")
    source = source[:export_start] + body.replace(old, new, 1) + source[export_end:]

    # 3. Preserve the existing CLI contract: an omitted If-Match is sent as an
    #    absent header (the server answers 412) instead of being required by
    #    the Rust type. The server contract itself is unchanged.
    source = _patch_option_if_match(source, "delete_vhost")
    source = _patch_option_if_match(source, "patch_vhost")

    # 4. openapi-to-rust 0.12.1 emits `if false || status_code == ...` while
    #    selecting a success branch. The `false` literal is a generator
    #    placeholder, not a stub; removing it preserves the branch and avoids
    #    dead-branch audit findings in the generated production client.
    source = source.replace("if false || ", "if ")

    # 5. Normalize the generator header to a repository-relative path so the
    #    generated source is portable and contains no local absolute paths.
    source = source.replace(
        "Source OpenAPI document: ../../docs/control-api/openapi-v2.json",
        "Source OpenAPI document: docs/control-api/openapi-v2.json",
    )
    return source
