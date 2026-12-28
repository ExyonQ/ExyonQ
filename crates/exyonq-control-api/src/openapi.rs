/*
 * Copyright 2026 Antonio Cantallops Alba
 * Licensed under the Apache License, Version 2.0.
 */
//! ADM-07: runtime OpenAPI 3.1 document for the Admin API v1/v2 surface.
//!
//! The document is served at `/api/v1/openapi.json` and is the single source
//! of truth for the control-plane contract: `docs/control-api/openapi-v2.json`
//! is generated from a running binary by `scripts/gates/control-api-openapi-drift.py`
//! (`--update`) and compared semantically by the same gate. Every operation,
//! parameter, request body, success/error response and model schema below is
//! derived from the real handlers in `http.rs`, `service.rs` and the model
//! modules (`types.rs`, `backup.rs`, `logs.rs`, `webhooks.rs`, `tls.rs`).

use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------
// OpenAPI component helpers
// ---------------------------------------------------------------------------

fn schema_ref(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn component_response_ref(name: &str) -> Value {
    json!({"$ref": format!("#/components/responses/{name}")})
}

fn json_content(schema: Value) -> Value {
    json!({"application/json": {"schema": schema}})
}

fn json_ok(description: &str, schema: Value) -> Value {
    json!({
        "description": description,
        "content": json_content(schema),
    })
}

fn json_ok_ref(description: &str, schema: &str) -> Value {
    json_ok(description, schema_ref(schema))
}

fn json_array_ok(description: &str, item_schema: &str) -> Value {
    json_ok(
        description,
        json!({"type": "array", "items": schema_ref(item_schema)}),
    )
}

fn etag_header(description: &str) -> Value {
    json!({
        "description": description,
        "schema": {"type": "string"},
    })
}

fn json_ok_etag(description: &str, schema: &str, etag_description: &str) -> Value {
    json!({
        "description": description,
        "headers": {"ETag": etag_header(etag_description)},
        "content": json_content(schema_ref(schema)),
    })
}

fn json_ok_etag_location(description: &str, schema: &str, etag_description: &str) -> Value {
    json!({
        "description": description,
        "headers": {
            "ETag": etag_header(etag_description),
            "Location": {
                "description": "Canonical URL of the created vhost resource (`/api/v1/config/vhosts/{domain}`).",
                "schema": {"type": "string"},
            },
        },
        "content": json_content(schema_ref(schema)),
    })
}

fn json_body(schema: &str, required: bool, description: &str) -> Value {
    json!({
        "required": required,
        "description": description,
        "content": json_content(schema_ref(schema)),
    })
}

fn object_schema(required: &[&str], properties: Value) -> Value {
    json!({
        "type": "object",
        "required": required,
        "properties": properties,
    })
}

fn error_component(description: &str) -> Value {
    json!({
        "description": description,
        "content": json_content(schema_ref("ControlApiError")),
    })
}

fn sse_ok(description: &str, event_description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "text/event-stream": {
                "schema": {"type": "string"},
                "description": event_description,
            }
        },
    })
}

// ---------------------------------------------------------------------------
// Parameter helpers
// ---------------------------------------------------------------------------

fn path_string(name: &str, description: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": description,
        "schema": {"type": "string", "minLength": 1},
    })
}

fn path_backup_id(description: &str) -> Value {
    json!({
        "name": "id",
        "in": "path",
        "required": true,
        "description": description,
        "schema": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{1,64}$",
        },
    })
}

fn if_match_header(required: bool, description: &str) -> Value {
    json!({
        "name": "If-Match",
        "in": "header",
        "required": required,
        "description": description,
        "schema": {"type": "string"},
    })
}

fn last_event_id_header(schema: Value, description: &str) -> Value {
    json!({
        "name": "Last-Event-ID",
        "in": "header",
        "required": false,
        "description": description,
        "schema": schema,
    })
}

fn query_offset() -> Value {
    json!({
        "name": "offset",
        "in": "query",
        "required": false,
        "description": "Zero-based offset into the newest-first filtered entries. Defaults to 0; values above 10000 are rejected with 400.",
        "schema": {"type": "integer", "minimum": 0, "maximum": 10000, "default": 0},
    })
}

fn query_limit() -> Value {
    json!({
        "name": "limit",
        "in": "query",
        "required": false,
        "description": "Maximum entries to return. Defaults to 100; values are clamped to 1..=200.",
        "schema": {"type": "integer", "minimum": 0, "default": 100},
    })
}

// ---------------------------------------------------------------------------
// Operation builder
// ---------------------------------------------------------------------------

fn error_response(code: &str) -> Value {
    let name = match code {
        "400" => "BadRequest",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "NotFound",
        "408" => "RequestTimeout",
        "409" => "Conflict",
        "412" => "PreconditionFailed",
        "413" => "PayloadTooLarge",
        "428" => "PreconditionRequired",
        "500" => "InternalError",
        "503" => "ServiceUnavailable",
        _ => return json!({"description": "error"}),
    };
    component_response_ref(name)
}

struct Operation {
    id: &'static str,
    summary: &'static str,
    description: &'static str,
    tag: &'static str,
    scope: Option<&'static str>,
    success_status: &'static str,
    success: Value,
    parameters: Vec<Value>,
    request_body: Option<Value>,
    errors: Vec<&'static str>,
    extra_responses: Vec<(&'static str, Value)>,
}

fn op(
    id: &'static str,
    summary: &'static str,
    description: &'static str,
    tag: &'static str,
    scope: &'static str,
    success_status: &'static str,
    success: Value,
) -> Operation {
    Operation {
        id,
        summary,
        description,
        tag,
        scope: Some(scope),
        success_status,
        success,
        parameters: Vec::new(),
        request_body: None,
        errors: Vec::new(),
        extra_responses: Vec::new(),
    }
}

fn public_op(
    id: &'static str,
    summary: &'static str,
    description: &'static str,
    tag: &'static str,
    success_status: &'static str,
    success: Value,
) -> Operation {
    Operation {
        id,
        summary,
        description,
        tag,
        scope: None,
        success_status,
        success,
        parameters: Vec::new(),
        request_body: None,
        errors: Vec::new(),
        extra_responses: Vec::new(),
    }
}

impl Operation {
    fn params(mut self, parameters: Vec<Value>) -> Self {
        self.parameters = parameters;
        self
    }

    fn body(mut self, body: Value) -> Self {
        self.request_body = Some(body);
        self
    }

    fn errors(mut self, errors: &[&'static str]) -> Self {
        self.errors = errors.to_vec();
        self
    }

    fn response(mut self, status: &'static str, response: Value) -> Self {
        self.extra_responses.push((status, response));
        self
    }

    fn build(self) -> Value {
        let mut value = Map::new();
        value.insert("operationId".to_owned(), json!(self.id));
        value.insert("summary".to_owned(), json!(self.summary));
        value.insert("description".to_owned(), json!(self.description));
        value.insert("tags".to_owned(), json!([self.tag]));
        if let Some(scope) = self.scope {
            value.insert("x-required-scope".to_owned(), json!(scope));
            value.insert("security".to_owned(), json!([{"ServerToken": []}]));
        } else {
            value.insert("security".to_owned(), json!([]));
        }
        if !self.parameters.is_empty() {
            value.insert("parameters".to_owned(), Value::Array(self.parameters));
        }
        if let Some(body) = self.request_body {
            value.insert("requestBody".to_owned(), body);
        }
        let mut responses = Map::new();
        responses.insert(self.success_status.to_owned(), self.success);
        for code in &self.errors {
            responses.insert((*code).to_owned(), error_response(code));
        }
        for (status, response) in self.extra_responses {
            responses.insert(status.to_owned(), response);
        }
        value.insert("responses".to_owned(), Value::Object(responses));
        Value::Object(value)
    }
}

// ---------------------------------------------------------------------------
// Components: error responses and model schemas
// ---------------------------------------------------------------------------

fn error_responses() -> Value {
    json!({
        "BadRequest": error_component(
            "Malformed request: invalid JSON, invalid field value, malformed If-Match, invalid id/name/URL or an invalid backup/TOML candidate.",
        ),
        "Unauthorized": error_component(
            "Missing, malformed or invalid X-ExyonQ-Server-Token credential.",
        ),
        "Forbidden": error_component(
            "Token lacks the required scope, admin role, global grant or vhost/upstream resource grant.",
        ),
        "NotFound": error_component(
            "Requested resource does not exist or is hidden by the token resource scope.",
        ),
        "RequestTimeout": error_component(
            "Request body read exceeded the control API request deadline.",
        ),
        "Conflict": error_component(
            "Duplicate vhost, active configuration job, reload rejection, state conflict or job already in a terminal state.",
        ),
        "PreconditionFailed": error_component(
            "Missing, stale, weak or non-matching If-Match revision.",
        ),
        "PayloadTooLarge": error_component(
            "Request body exceeds 1048576 bytes.",
        ),
        "PreconditionRequired": error_component(
            "If-Match: * satisfies the HTTP condition but this write requires an explicit revision from /api/v1/config/revision.",
        ),
        "InternalError": error_component(
            "Internal control API error while reading or persisting durable state.",
        ),
        "ServiceUnavailable": error_component(
            "Service unavailable or a required source is not configured; control API connection-limit rejections also use 503 with Retry-After: 1.",
        ),
    })
}

fn schemas() -> Value {
    json!({
        "ControlApiError": object_schema(
            &["code", "message"],
            json!({
                "code": {"type": "string", "description": "Stable error code (for example `EXY-CTRL-0002`)."},
                "message": {"type": "string", "description": "Safe, human-readable error message."},
                "details": {"description": "Optional structured details; the current server omits it."}
            })
        ),
        "LiveResponse": object_schema(
            &["status"],
            json!({
                "status": {"type": "string", "enum": ["live"]}
            })
        ),
        "Health": object_schema(
            &["status", "generation", "revision", "draining", "reload_in_progress"],
            json!({
                "status": {"type": "string", "description": "`ok` when ready and not draining; otherwise `not_ready`."},
                "generation": {"type": "integer", "minimum": 0},
                "revision": {"type": "integer", "minimum": 0},
                "draining": {"type": "boolean"},
                "reload_in_progress": {"type": "boolean"}
            })
        ),
        "Stats": object_schema(
            &["generation", "revision", "uptime_s", "active_connections", "draining", "reload_in_progress", "version"],
            json!({
                "generation": {"type": "integer", "minimum": 0},
                "revision": {"type": "integer", "minimum": 0},
                "uptime_s": {"type": "integer", "minimum": 0},
                "active_connections": {"type": "integer", "minimum": 0},
                "draining": {"type": "boolean"},
                "reload_in_progress": {"type": "boolean"},
                "fingerprint": {"type": "string", "description": "Running configuration fingerprint; omitted when unavailable."},
                "version": {"type": ["string", "null"], "description": "Runtime version string, or null when unavailable."}
            })
        ),
        "Revision": object_schema(
            &["revision", "generation"],
            json!({
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0}
            })
        ),
        "ConfigRevision": object_schema(
            &["revision"],
            json!({
                "revision": {"type": "integer", "minimum": 0}
            })
        ),
        "CapabilityStatus": object_schema(
            &["compiled", "configured", "active"],
            json!({
                "compiled": {"type": "boolean"},
                "configured": {"type": "boolean"},
                "active": {"type": "boolean"},
                "detail": {"type": "string"}
            })
        ),
        "BuildInfo": object_schema(
            &["package_version", "build_profile", "target"],
            json!({
                "package_version": {"type": "string"},
                "build_profile": {"type": "string"},
                "target": {"type": "string"},
                "source_revision": {"type": "string"}
            })
        ),
        "ControlLimits": object_schema(
            &["max_body_bytes", "max_connections", "request_timeout_ms"],
            json!({
                "max_body_bytes": {"type": "integer", "minimum": 0},
                "max_connections": {"type": "integer", "minimum": 0},
                "request_timeout_ms": {"type": "integer", "minimum": 0}
            })
        ),
        "Capabilities": object_schema(
            &["contract_version", "api_versions", "build", "features", "limits"],
            json!({
                "contract_version": {"type": "string"},
                "api_versions": {"type": "array", "items": {"type": "string"}},
                "build": schema_ref("BuildInfo"),
                "features": {"type": "object", "additionalProperties": schema_ref("CapabilityStatus")},
                "limits": schema_ref("ControlLimits")
            })
        ),
        "VhostUpstream": object_schema(
            &["target"],
            json!({
                "target": {"type": "string", "description": "Upstream target URL."},
                "timeout_ms": {"type": "integer", "minimum": 0, "default": 30000, "description": "Defaults to 30000 ms when omitted in requests; always present in responses."}
            })
        ),
        "Vhost": object_schema(
            &["domain", "path", "revision", "generation"],
            json!({
                "domain": {"type": "string"},
                "listen": {"type": "string", "description": "Optional listen directive override."},
                "path": {"type": "string"},
                "root": {"type": "string", "description": "Optional static root."},
                "upstream": schema_ref("VhostUpstream"),
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0}
            })
        ),
        "ConfigValidateRequest": object_schema(
            &["config"],
            json!({
                "config": {"type": "string", "description": "Candidate configuration text validated with the real config parser; no state change."}
            })
        ),
        "ConfigApplyRequest": object_schema(
            &["config"],
            json!({
                "config": {"type": "string", "description": "Complete candidate configuration to publish atomically."},
                "health_gate": {"type": "boolean", "default": true, "description": "Verify the live generation/fingerprint after reload before committing."},
                "health_gate_timeout_ms": {"type": "integer", "minimum": 100, "maximum": 60000, "description": "Optional health-gate timeout; clamped to 100..=60000 ms."}
            })
        ),
        "ConfigRollbackRequest": object_schema(
            &[],
            json!({
                "revision": {"type": "integer", "minimum": 1, "description": "Target prior revision; defaults to the immediately previous committed revision."},
                "health_gate": {"type": "boolean", "default": true},
                "health_gate_timeout_ms": {"type": "integer", "minimum": 100, "maximum": 60000}
            })
        ),
        "BackupRestoreRequest": object_schema(
            &[],
            json!({
                "health_gate": {"type": "boolean", "default": true},
                "health_gate_timeout_ms": {"type": "integer", "minimum": 100, "maximum": 60000}
            })
        ),
        "VhostCreate": object_schema(
            &["domain"],
            json!({
                "domain": {"type": "string", "minLength": 1},
                "listen": {"type": "string"},
                "path": {"type": "string", "default": "/", "description": "Defaults to `/`."},
                "root": {"type": "string"},
                "upstream": schema_ref("VhostUpstream")
            })
        ),
        "VhostPatch": object_schema(
            &[],
            json!({
                "path": {"type": "string"},
                "root": {"type": "string"},
                "upstream": schema_ref("VhostUpstream")
            })
        ),
        "RuntimeConfig": object_schema(
            &["revision", "generation", "vhosts", "capabilities"],
            json!({
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "fingerprint": {"type": "string", "description": "Running configuration fingerprint; omitted when unavailable."},
                "vhosts": {"type": "array", "items": schema_ref("Vhost")},
                "capabilities": schema_ref("Capabilities")
            })
        ),
        "TokenView": object_schema(
            &["id", "name", "role", "scopes", "resources", "created_at"],
            json!({
                "id": {"type": "string"},
                "name": {"type": "string"},
                "role": {"type": "string", "enum": ["viewer", "operator", "admin"]},
                "scopes": {"type": "array", "items": {"type": "string", "enum": ["read", "write", "admin"]}},
                "resources": {"type": "array", "items": {"type": "string"}},
                "created_at": {"type": "integer", "minimum": 0, "description": "Unix seconds."},
                "expires_at": {"type": "integer", "minimum": 0, "description": "Unix seconds; omitted when the token does not expire."},
                "revoked_at": {"type": "integer", "minimum": 0, "description": "Unix seconds; omitted while active."},
                "last_used_at": {"type": "integer", "minimum": 0, "description": "Unix seconds; omitted when never used."}
            })
        ),
        "TokenCreate": object_schema(
            &["name"],
            json!({
                "name": {"type": "string", "minLength": 1, "maxLength": 128},
                "role": {"type": "string", "enum": ["viewer", "operator", "admin"], "default": "viewer"},
                "scopes": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["read", "write", "admin"]},
                    "description": "Omitted or empty derives the role defaults: viewer -> [read]; operator -> [read, write]; admin -> [read, write, admin]."
                },
                "resources": {"type": "array", "items": {"type": "string"}, "default": ["*"]},
                "expires_at": {"type": "integer", "minimum": 0, "description": "Future Unix timestamp in seconds."}
            })
        ),
        "TokenSecret": object_schema(
            &["token", "secret"],
            json!({
                "token": schema_ref("TokenView"),
                "secret": {"type": "string", "description": "Bearer secret returned once at creation or rotation; never listed."}
            })
        ),
        "AuditRecord": object_schema(
            &["seq", "ts_unix", "actor", "actor_id", "role", "action", "resource", "result", "prev_hash", "hash"],
            json!({
                "seq": {"type": "integer", "minimum": 0},
                "ts_unix": {"type": "integer", "minimum": 0},
                "actor": {"type": "string"},
                "actor_id": {"type": "string"},
                "role": {"type": "string"},
                "action": {"type": "string"},
                "resource": {"type": "string"},
                "result": {"type": "string"},
                "diff": {"description": "Optional redacted JSON diff; omitted when the action recorded none."},
                "prev_hash": {"type": "string"},
                "hash": {"type": "string"}
            })
        ),
        "JobState": {
            "type": "string",
            "enum": ["pending", "running", "succeeded", "failed", "cancelled"]
        },
        "JobView": object_schema(
            &["job_id", "kind", "state", "created_unix_ms", "cancel_requested", "actor_id", "resource"],
            json!({
                "job_id": {"type": "string"},
                "kind": {"type": "string", "description": "Job kind, for example `config.apply`, `config.rollback`, `backup.restore`, `cert.issue` or `cert.revoke`."},
                "state": schema_ref("JobState"),
                "created_unix_ms": {"type": "integer", "minimum": 0},
                "started_unix_ms": {"type": "integer", "minimum": 0},
                "finished_unix_ms": {"type": "integer", "minimum": 0},
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "error": {"type": "string"},
                "cancel_requested": {"type": "boolean"},
                "actor_id": {"type": "string"},
                "resource": {"type": "string"},
                "base_revision": {"type": "integer", "minimum": 0},
                "candidate_fingerprint": {"type": "string"}
            })
        ),
        "JobAccepted": object_schema(
            &["job_id", "state", "status_url", "cancel_url"],
            json!({
                "job_id": {"type": "string"},
                "state": schema_ref("JobState"),
                "status_url": {"type": "string"},
                "cancel_url": {"type": "string"}
            })
        ),
        "BackupEntryView": object_schema(
            &["path", "sha256", "bytes"],
            json!({
                "path": {"type": "string"},
                "sha256": {"type": "string"},
                "bytes": {"type": "integer", "minimum": 0}
            })
        ),
        "BackupView": object_schema(
            &["id", "created_unix_ms", "revision", "generation", "exyonq_version", "entries", "includes", "excludes", "bytes"],
            json!({
                "id": {"type": "string"},
                "created_unix_ms": {"type": "integer", "minimum": 0},
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "exyonq_version": {"type": "string"},
                "entries": {"type": "array", "items": schema_ref("BackupEntryView")},
                "includes": {"type": "array", "items": {"type": "string"}},
                "excludes": {"type": "array", "items": {"type": "string"}},
                "bytes": {"type": "integer", "minimum": 0}
            })
        ),
        "BackupVerifyView": object_schema(
            &["valid", "id", "revision", "generation", "created_unix_ms", "entries", "checks"],
            json!({
                "valid": {"type": "boolean"},
                "id": {"type": "string"},
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "created_unix_ms": {"type": "integer", "minimum": 0},
                "entries": {"type": "array", "items": schema_ref("BackupEntryView")},
                "checks": {"type": "array", "items": {"type": "string"}}
            })
        ),
        "BackupRestoreView": object_schema(
            &["id", "revision", "generation", "detail"],
            json!({
                "id": {"type": "string"},
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "detail": {"type": "string"}
            })
        ),
        "CertificateView": object_schema(
            &["id", "source", "domains", "issuer", "subject", "not_before_unix", "not_after_unix", "fingerprint_sha256", "status", "server_indices"],
            json!({
                "id": {"type": "string"},
                "source": {"type": "string", "description": "`configured`, `imported` or `acme`."},
                "domains": {"type": "array", "items": {"type": "string"}},
                "issuer": {"type": "string"},
                "subject": {"type": "string"},
                "not_before_unix": {"type": "integer"},
                "not_after_unix": {"type": "integer"},
                "fingerprint_sha256": {"type": "string"},
                "status": {"type": "string", "description": "`valid`, `not_yet_valid`, `expired` or `error`."},
                "server_indices": {"type": "array", "items": {"type": "integer", "minimum": 0}},
                "detail": {"type": "string", "description": "Present for error inventory entries."}
            })
        ),
        "CertificateImportRequest": object_schema(
            &["cert_pem", "key_pem"],
            json!({
                "cert_pem": {"type": "string"},
                "chain_pem": {"type": "string"},
                "key_pem": {"type": "string"},
                "domains": {"type": "array", "items": {"type": "string"}},
                "activate_server": {"type": "integer", "minimum": 0, "description": "Optional server index to activate after validation; requires If-Match."},
                "health_gate": {"type": "boolean", "default": true},
                "health_gate_timeout_ms": {"type": "integer", "minimum": 100, "maximum": 60000, "default": 5000, "description": "Clamped to 100..=60000 ms; default 5000."}
            })
        ),
        "AcmeIssueRequest": object_schema(
            &["server"],
            json!({
                "server": {"type": "integer", "minimum": 0, "description": "Server index whose `[tls.acme]` block is enabled."},
                "force": {"type": "boolean", "default": false, "description": "Force renewal even when the existing certificate is not due."}
            })
        ),
        "CertificateOperation": object_schema(
            &["action", "id", "detail"],
            json!({
                "action": {"type": "string", "description": "`import` or `import.activate`."},
                "id": {"type": "string", "description": "Certificate SHA-256 fingerprint."},
                "revision": {"type": "integer", "minimum": 0},
                "generation": {"type": "integer", "minimum": 0},
                "detail": {"type": "string"}
            })
        ),
        "LogEntry": object_schema(
            &["id", "host", "path", "status"],
            json!({
                "id": {"type": "integer", "minimum": 0, "description": "Byte offset/cursor for the entry in the current log file."},
                "host": {"type": ["string", "null"]},
                "path": {"type": "string"},
                "status": {"type": "integer", "minimum": 0, "maximum": 65535},
                "client_ip": {"type": "string"},
                "request_id": {"type": "string"},
                "outcome": {"type": "string"},
                "protocol": {"type": "string"}
            })
        ),
        "LogsPage": object_schema(
            &["entries", "offset", "limit", "next_offset", "truncated", "source_rotation_note"],
            json!({
                "entries": {"type": "array", "items": schema_ref("LogEntry")},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 0},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
                "truncated": {"type": "boolean", "description": "True when the page read only the bounded tail of the current file."},
                "source_rotation_note": {"type": "string"}
            })
        ),
        "UpstreamMember": object_schema(
            &["upstream", "endpoint_id", "enabled", "weight", "selectable"],
            json!({
                "upstream": {"type": "string"},
                "endpoint_id": {"type": "string"},
                "enabled": {"type": "boolean"},
                "weight": {"type": "integer", "minimum": 0},
                "selectable": {"type": "boolean"}
            })
        ),
        "UpstreamMemberPatch": object_schema(
            &[],
            json!({
                "enabled": {"type": "boolean"},
                "weight": {"type": "integer", "minimum": 0, "maximum": 100000, "description": "At least one of `enabled` or `weight` must be present."}
            })
        ),
        "CachePurgeRequest": object_schema(
            &["url"],
            json!({
                "url": {"type": "string", "maxLength": 2048, "description": "Absolute http(s) URL with a host; no userinfo, port or fragment."}
            })
        ),
        "CachePurgeView": object_schema(
            &["operation", "site_id", "purged_entries", "purged_bytes", "not_found", "generation", "query_included"],
            json!({
                "operation": {"type": "string"},
                "site_id": {"type": "integer", "minimum": 0},
                "purged_entries": {"type": "integer", "minimum": 0},
                "purged_bytes": {"type": "integer", "minimum": 0},
                "not_found": {"type": "boolean"},
                "generation": {"type": "integer", "minimum": 0},
                "query_included": {"type": "boolean"}
            })
        ),
        "WebhookView": object_schema(
            &["id", "name", "url", "enabled", "created_unix", "allow_http", "allow_private", "last_seq", "dropped", "https"],
            json!({
                "id": {"type": "string"},
                "name": {"type": "string"},
                "url": {"type": "string"},
                "enabled": {"type": "boolean"},
                "created_unix": {"type": "integer", "minimum": 0},
                "allow_http": {"type": "boolean"},
                "allow_private": {"type": "boolean"},
                "last_seq": {"type": "integer", "minimum": 0},
                "dropped": {"type": "integer", "minimum": 0},
                "https": {"type": "boolean"}
            })
        ),
        "WebhookCreate": object_schema(
            &["name", "url"],
            json!({
                "name": {"type": "string", "minLength": 1, "maxLength": 128},
                "url": {"type": "string", "maxLength": 2048},
                "allow_http": {"type": "boolean", "default": false, "description": "Required true for plain http URLs; rejected for https URLs."},
                "allow_private": {"type": "boolean", "default": false},
                "ca_pem": {"type": "string", "description": "Optional extra CA PEM for an https URL."}
            })
        ),
        "WebhookCreated": {
            "description": "Created webhook view plus the one-time HMAC signing secret.",
            "allOf": [
                schema_ref("WebhookView"),
                object_schema(
                    &["secret"],
                    json!({
                        "secret": {"type": "string", "description": "HMAC signing secret returned only at creation."}
                    })
                )
            ]
        },
        "DeliveryView": object_schema(
            &["delivery_id", "webhook_id", "seq", "attempts", "next_unix", "failed"],
            json!({
                "delivery_id": {"type": "string"},
                "webhook_id": {"type": "string"},
                "seq": {"type": "integer", "minimum": 0},
                "attempts": {"type": "integer", "minimum": 0},
                "next_unix": {"type": "integer", "minimum": 0},
                "failed": {"type": "boolean"},
                "last_error": {"type": "string"}
            })
        ),
        "DeleteResult": object_schema(
            &["id", "deleted"],
            json!({
                "id": {"type": "string"},
                "deleted": {"type": "boolean"}
            })
        ),
        "ValidationResult": object_schema(
            &["valid"],
            json!({
                "valid": {"type": "boolean", "enum": [true]}
            })
        ),
        "VersionInfo": object_schema(
            &["build", "api_versions"],
            json!({
                "build": schema_ref("BuildInfo"),
                "api_versions": {"type": "array", "items": {"type": "string"}}
            })
        )
    })
}

// ---------------------------------------------------------------------------
// Paths and operations
// ---------------------------------------------------------------------------

fn paths() -> Map<String, Value> {
    let mut paths = Map::new();

    paths.insert(
        "/api/v1/live".to_owned(),
        json!({
            "get": public_op(
                "getLive",
                "Liveness (no token)",
                "Unauthenticated liveness probe. Returns `status: live` whenever the control API accepts the connection; the token is not required.",
                "Health",
                "200",
                json_ok_ref("process is live", "LiveResponse"),
            )
            .errors(&["503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/health".to_owned(),
        json!({
            "get": op(
                "getHealth",
                "Process health",
                "Runtime health derived from the real runtime status and committed revision. Returns 503 with a Health body when the process reports `not_ready`.",
                "Health",
                "read",
                "200",
                json_ok_ref("process is ready", "Health"),
            )
            .errors(&["401", "403", "500"])
            .response(
                "503",
                json!({
                    "description": "Process reports not_ready; the body is Health. Control API connection-limit rejections also use 503 but carry ControlApiError and Retry-After: 1.",
                    "content": json_content(schema_ref("Health")),
                }),
            )
            .build()
        }),
    );

    paths.insert(
        "/api/v1/stats".to_owned(),
        json!({
            "get": op(
                "getStats",
                "Process stats",
                "Runtime counters and version. Requires read scope and a global grant (`*` or `global`); a resource-scoped token receives 403.",
                "Stats",
                "read",
                "200",
                json_ok_ref("process stats", "Stats"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/capabilities".to_owned(),
        json!({
            "get": op(
                "getCapabilities",
                "Effective build/config capabilities",
                "Effective build and configured capability report derived from real compiled features and the effective configuration.",
                "Capabilities",
                "read",
                "200",
                json_ok_ref("effective capabilities", "Capabilities"),
            )
            .errors(&["401", "403", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/version".to_owned(),
        json!({
            "get": op(
                "getVersion",
                "Build and API versions",
                "Build metadata and supported API versions from the capabilities report.",
                "Capabilities",
                "read",
                "200",
                json_ok_ref("build and API versions", "VersionInfo"),
            )
            .errors(&["401", "403", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/openapi.json".to_owned(),
        json!({
            "get": op(
                "getOpenApiDocument",
                "This OpenAPI document",
                "This OpenAPI 3.1.1 document, generated by the running binary from the implemented route table.",
                "Contract",
                "read",
                "200",
                json_ok(
                    "OpenAPI 3.1.1 document for the implemented Admin API routes",
                    json!({
                        "type": "object",
                        "description": "OpenAPI 3.1.1 document; also available as the generated artifact docs/control-api/openapi-v2.json."
                    }),
                ),
            )
            .errors(&["401", "403", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/upstreams".to_owned(),
        json!({
            "get": op(
                "listUpstreamMembers",
                "List upstream members visible to this admin identity",
                "List upstream members filtered to upstreams whose vhosts the token can access. Requires admin scope; a global grant is not required.",
                "Upstreams",
                "admin",
                "200",
                json_array_ok("visible upstream members", "UpstreamMember"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/upstreams/{name}".to_owned(),
        json!({
            "get": op(
                "listUpstreamMembersForUpstream",
                "List one upstream's members",
                "List one upstream's members after the resource ownership check. Requires admin scope; a global grant is not required.",
                "Upstreams",
                "admin",
                "200",
                json_array_ok("upstream members", "UpstreamMember"),
            )
            .params(vec![path_string(
                "name",
                "Upstream name (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/upstreams/{name}/members/{id}".to_owned(),
        json!({
            "patch": op(
                "patchUpstreamMember",
                "Hot enable/disable or weight an upstream member",
                "Hot enable/disable or set the weight of an upstream member. The patch must set `enabled` and/or `weight`; weight is capped at 100000. Requires admin scope and vhost ownership of the upstream; a global grant is not required.",
                "Upstreams",
                "admin",
                "200",
                json_ok_ref("updated member", "UpstreamMember"),
            )
            .params(vec![
                path_string(
                    "name",
                    "Upstream name (percent-decoded; must not be empty or contain `/`).",
                ),
                path_string(
                    "id",
                    "Upstream endpoint/member id (percent-decoded; must not be empty, contain `/` or exceed 256 characters).",
                ),
            ])
            .body(json_body(
                "UpstreamMemberPatch",
                true,
                "Member patch; `enabled` and/or `weight` must be present.",
            ))
            .errors(&["400", "401", "403", "404", "408", "413", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/cache/purge".to_owned(),
        json!({
            "post": op(
                "purgeCache",
                "Purge one exact cached URL identity for an allowed vhost",
                "Purge one exact cached URL identity for a vhost the token can access. Returns 200 even when the key is absent (`not_found: true`). Requires write scope and a vhost resource grant for the URL host; 503 when no cache purge source is available or cache is not configured.",
                "Cache",
                "write",
                "200",
                json_ok_ref("purge outcome; not_found=true is idempotent", "CachePurgeView"),
            )
            .body(json_body(
                "CachePurgeRequest",
                true,
                "Absolute http(s) URL identity to purge.",
            ))
            .errors(&["400", "401", "403", "408", "413", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/metrics".to_owned(),
        json!({
            "get": op(
                "getMetrics",
                "Global process metrics from the real metrics module (Prometheus text)",
                "Global process metrics rendered by the real metrics module. Requires admin scope plus a global grant; 503 when the metrics module is not enabled or its source is unavailable.",
                "Metrics",
                "admin",
                "200",
                json!({
                    "description": "Prometheus/OpenMetrics text exposition (`text/plain; version=0.0.4; charset=utf-8`).",
                    "content": {"text/plain": {"schema": {"type": "string"}}},
                }),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/logs".to_owned(),
        json!({
            "get": op(
                "listLogs",
                "Paginated resource-filtered access logs",
                "Paginated access-log entries, newest first, filtered by token resource grants. `offset` defaults to 0 and must be <= 10000; `limit` defaults to 100 and is clamped to 1..=200. Reads only the configured `[logging.file]` source.",
                "Logs",
                "read",
                "200",
                json_ok_ref("page of access-log entries", "LogsPage"),
            )
            .params(vec![query_offset(), query_limit()])
            .errors(&["400", "401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/logs/stream".to_owned(),
        json!({
            "get": op(
                "streamLogs",
                "Authenticated SSE stream of access-log entries",
                "Authenticated SSE tail of access-log entries. `Last-Event-ID` is an `inode:offset` cursor; an invalid or stale cursor emits a `gap` and replays the current file from its start. Event names: `log` (access entry), `waf.blocked` (access entry whose outcome is `waf_block`), `gap` (file rotated/truncated/rewritten or unavailable), `auth` (token revoked or expired; ends the stream). `: keepalive` comments are sent every 15 seconds. Requires read scope; at most 8 concurrent stream consumers (503 when exhausted).",
                "Logs",
                "read",
                "200",
                sse_ok(
                    "Access-log event stream (`Content-Type: text/event-stream`, `Cache-Control: no-store`, `x-accel-buffering: no`).",
                    "SSE frames. Event names: `log` (a LogEntry JSON object), `waf.blocked` (a LogEntry JSON object whose outcome is `waf_block`), `gap` (JSON with `lost: true` and a reason), `auth` (JSON with a reason; the stream then closes). `id:` is the `inode:offset` cursor. Keepalive comments (`: keepalive`) are emitted every 15 seconds.",
                ),
            )
            .params(vec![last_event_id_header(
                json!({"type": "string"}),
                "Opaque `inode:offset` cursor from a previous log event's `id:`. Invalid or stale cursors are ignored and a `gap` event is emitted before replaying the current file.",
            )])
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/backups".to_owned(),
        json!({
            "get": op(
                "listBackups",
                "List configuration backups (metadata only)",
                "List configuration backups metadata, newest first. Requires admin scope plus a global grant.",
                "Backups",
                "admin",
                "200",
                json_array_ok("backup metadata, newest first", "BackupView"),
            )
            .errors(&["401", "403", "500", "503"])
            .build(),
            "post": op(
                "createBackup",
                "Create an owner-only configuration backup",
                "Create an owner-only configuration backup of canonical and effective config TOML. Tokens, private keys, ACME credentials, access logs, audit records and caches are excluded. Requires admin scope plus a global grant; returns 201 with the backup metadata.",
                "Backups",
                "admin",
                "201",
                json_ok_ref("backup created", "BackupView"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/backups/{id}/verify".to_owned(),
        json!({
            "post": op(
                "verifyBackup",
                "Verify backup integrity and configuration syntax",
                "Re-verify a stored backup: format, id, entry SHA-256 checks, TOML validity and credential-exclusion checks. Returns 200 with the checks; 400 when the stored backup is invalid or tampered.",
                "Backups",
                "admin",
                "200",
                json_ok_ref("backup verified", "BackupVerifyView"),
            )
            .params(vec![path_backup_id(
                "Backup identifier matching `[A-Za-z0-9_-]{1,64}`.",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/backups/{id}/restore".to_owned(),
        json!({
            "post": op(
                "restoreBackup",
                "Restore the managed effective configuration from a backup as a job",
                "Restore the managed effective configuration from a verified backup as an async `backup.restore` job. Requires admin scope plus a global grant and a strong `If-Match`; stale or missing returns 412 and `If-Match: *` returns 428. The body is optional (defaults: health_gate=true). Returns 202 with JobAccepted; the job outcome is observed via `/api/v2/jobs/{id}`.",
                "Backups",
                "admin",
                "202",
                json_ok_ref("restore job accepted", "JobAccepted"),
            )
            .params(vec![
                path_backup_id("Backup identifier matching `[A-Za-z0-9_-]{1,64}`."),
                if_match_header(
                    true,
                    "Strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Missing or stale returns 412; `*` returns 428.",
                ),
            ])
            .body(json_body(
                "BackupRestoreRequest",
                false,
                "Optional restore options; an empty body uses defaults (health_gate=true).",
            ))
            .errors(&[
                "400", "401", "403", "404", "408", "412", "413", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/backups/{id}".to_owned(),
        json!({
            "get": op(
                "getBackup",
                "Read backup metadata",
                "Read one backup's metadata. Requires admin scope plus a global grant; 404 when the backup id is unknown.",
                "Backups",
                "admin",
                "200",
                json_ok_ref("backup metadata", "BackupView"),
            )
            .params(vec![path_backup_id(
                "Backup identifier matching `[A-Za-z0-9_-]{1,64}`.",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build(),
            "delete": op(
                "deleteBackup",
                "Delete a backup; no live configuration change",
                "Delete a backup document. This does not change the live configuration. Requires admin scope plus a global grant; 404 when the backup id is unknown.",
                "Backups",
                "admin",
                "200",
                json_ok_ref("backup deleted", "DeleteResult"),
            )
            .params(vec![path_backup_id(
                "Backup identifier matching `[A-Za-z0-9_-]{1,64}`.",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/tls/certificates".to_owned(),
        json!({
            "get": op(
                "listCertificates",
                "List configured TLS certificates (public metadata only)",
                "List configured TLS certificates with public metadata only (no private key material). Token resource grants filter the returned domains.",
                "Certificates",
                "read",
                "200",
                json_array_ok("configured certificates with public metadata", "CertificateView"),
            )
            .errors(&["401", "403", "500", "503"])
            .build(),
            "post": op(
                "importCertificate",
                "Validate, store (0600) and optionally activate an imported certificate",
                "Validate certificate/key/chain material, store it 0600 and optionally activate it on `activate_server` through the durable config transaction. Requires admin scope plus a global grant. Returns 200 with CertificateOperation (`action` is `import` or `import.activate`). When `activate_server` is set, `If-Match` is required; stale/missing returns 412 and `If-Match: *` returns 428.",
                "Certificates",
                "admin",
                "200",
                json_ok_ref("certificate validation/import outcome", "CertificateOperation"),
            )
            .params(vec![if_match_header(
                false,
                "Required when `activate_server` is set, and then must be the strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Ignored for a validate-and-store-only import. Stale returns 412; `*` with activation returns 428.",
            )])
            .body(json_body(
                "CertificateImportRequest",
                true,
                "Certificate, optional chain, private key and optional activation/health-gate options.",
            ))
            .errors(&[
                "400", "401", "403", "404", "408", "409", "412", "413", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/tls/acme/issue".to_owned(),
        json!({
            "post": op(
                "issueAcmeCertificate",
                "Request real ACME issuance/renewal as an async job",
                "Request real ACME issuance/renewal for a server whose `[tls.acme]` block is enabled, as an async `cert.issue` job. Requires admin scope plus a global grant; returns 202 with JobAccepted; 404 when the server index is unknown; 409 when another configuration job is active.",
                "Certificates",
                "admin",
                "202",
                json_ok_ref("ACME issue job accepted", "JobAccepted"),
            )
            .body(json_body(
                "AcmeIssueRequest",
                true,
                "Target server index and optional force flag.",
            ))
            .errors(&[
                "400", "401", "403", "404", "408", "409", "413", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/tls/certificates/{id}/renew".to_owned(),
        json!({
            "post": op(
                "renewCertificate",
                "Force ACME renewal of a configured certificate as a job",
                "Force ACME renewal for the configured certificate identified by fingerprint or id, as an async `cert.issue` job. Requires admin scope plus a global grant; returns 202 with JobAccepted; 404 when the certificate is unknown; 409 when another configuration job is active.",
                "Certificates",
                "admin",
                "202",
                json_ok_ref("ACME renew job accepted", "JobAccepted"),
            )
            .params(vec![path_string(
                "id",
                "Certificate fingerprint or configured certificate id (percent-decoded; must not contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "409", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/tls/certificates/{id}/revoke".to_owned(),
        json!({
            "post": op(
                "revokeCertificate",
                "Revoke the configured certificate at the ACME CA as a job",
                "Revoke the configured certificate at its ACME CA as an async `cert.revoke` job. Requires admin scope plus a global grant; returns 202 with JobAccepted; 404 when the certificate is unknown; 409 when another configuration job is active.",
                "Certificates",
                "admin",
                "202",
                json_ok_ref("ACME revoke job accepted", "JobAccepted"),
            )
            .params(vec![path_string(
                "id",
                "Certificate fingerprint or configured certificate id (percent-decoded; must not contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "409", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/revision".to_owned(),
        json!({
            "get": op(
                "getConfigRevision",
                "Strong configuration revision ETag for If-Match",
                "Strong configuration revision validator for `If-Match`, returned in the ETag header and as `revision` in the body. Writes built on a revision require this explicit validator; `If-Match: *` returns 428.",
                "Config",
                "read",
                "200",
                json_ok_etag(
                    "current revision",
                    "ConfigRevision",
                    "Strong revision validator (`rev-N` including quotes); use it verbatim in If-Match.",
                ),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config".to_owned(),
        json!({
            "get": op(
                "getConfig",
                "Effective redacted config and revision ETag",
                "Effective managed configuration for the token's visible vhosts plus capabilities. The response carries a strong, permission-specific ETag over the exact body bytes; use `/api/v1/config/revision` for write preconditions.",
                "Config",
                "read",
                "200",
                json_ok_etag(
                    "effective configuration for the token",
                    "RuntimeConfig",
                    "Strong ETag (SHA-256 over the exact response bytes) for this permission-filtered representation; not a revision validator for If-Match.",
                ),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/vhosts".to_owned(),
        json!({
            "get": op(
                "listVhosts",
                "List managed vhosts filtered by token resources",
                "List managed vhosts visible to the token's resource grants.",
                "Vhosts",
                "read",
                "200",
                json_array_ok("managed vhosts visible to the token", "Vhost"),
            )
            .errors(&["401", "403", "500", "503"])
            .build(),
            "post": op(
                "createVhost",
                "Create a managed vhost (If-Match optional)",
                "Create a managed vhost. Requires write scope and a vhost resource grant for the created domain. Returns 201 with the Vhost, a strong revision ETag and a Location header; 409 for a duplicate vhost, reload rejection or state conflict. `If-Match` is optional; when supplied it must be the strong current revision (`rev-N`).",
                "Vhosts",
                "write",
                "201",
                json_ok_etag_location(
                    "vhost created",
                    "Vhost",
                    "Strong revision validator (`rev-N` including quotes) for the committed revision.",
                ),
            )
            .params(vec![if_match_header(
                false,
                "Optional strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). If supplied it must match the current revision; stale returns 412 and `*` returns 428.",
            )])
            .body(json_body(
                "VhostCreate",
                true,
                "Managed vhost to create; `domain` is required, `path` defaults to `/`.",
            ))
            .errors(&[
                "400", "401", "403", "408", "409", "412", "413", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/vhosts/{domain}".to_owned(),
        json!({
            "get": op(
                "getVhost",
                "Read one vhost",
                "Read one managed vhost. A domain outside the token's resource grants is reported as 404.",
                "Vhosts",
                "read",
                "200",
                json_ok_ref("managed vhost", "Vhost"),
            )
            .params(vec![path_string(
                "domain",
                "Managed vhost domain (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build(),
            "patch": op(
                "patchVhost",
                "Patch path/root/upstream; requires If-Match",
                "Patch path, root and/or upstream fields of a managed vhost. Requires write scope, a vhost resource grant and a strong `If-Match`; missing/stale returns 412 and `*` returns 428. Returns the updated Vhost with a revision ETag.",
                "Vhosts",
                "write",
                "200",
                json_ok_etag(
                    "updated vhost",
                    "Vhost",
                    "Strong revision validator (`rev-N` including quotes) for the committed revision.",
                ),
            )
            .params(vec![
                path_string(
                    "domain",
                    "Managed vhost domain (percent-decoded; must not be empty or contain `/`).",
                ),
                if_match_header(
                    true,
                    "Strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Missing or stale returns 412; `*` returns 428.",
                ),
            ])
            .body(json_body(
                "VhostPatch",
                true,
                "Fields to patch; at least one of `path`, `root` or `upstream` must be supplied.",
            ))
            .errors(&[
                "400", "401", "403", "404", "408", "409", "412", "413", "428", "500", "503",
            ])
            .build(),
            "delete": op(
                "deleteVhost",
                "Delete a managed vhost; requires If-Match",
                "Delete a managed vhost. Requires write scope, a vhost resource grant and a strong `If-Match`; missing/stale returns 412 and `*` returns 428. Returns the new Revision with a revision ETag.",
                "Vhosts",
                "write",
                "200",
                json_ok_etag(
                    "vhost deleted",
                    "Revision",
                    "Strong revision validator (`rev-N` including quotes) for the committed revision.",
                ),
            )
            .params(vec![
                path_string(
                    "domain",
                    "Managed vhost domain (percent-decoded; must not be empty or contain `/`).",
                ),
                if_match_header(
                    true,
                    "Strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Missing or stale returns 412; `*` returns 428.",
                ),
            ])
            .errors(&[
                "400", "401", "403", "404", "409", "412", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/validate".to_owned(),
        json!({
            "post": op(
                "validateConfig",
                "Parse and validate candidate TOML without applying it",
                "Parse and validate candidate TOML without applying it. Returns 200 with `{valid: true}` on success; invalid TOML is 400. Requires write scope; no If-Match or job is involved.",
                "Config",
                "write",
                "200",
                json_ok_ref("candidate is valid", "ValidationResult"),
            )
            .body(json_body(
                "ConfigValidateRequest",
                true,
                "Candidate configuration TOML text.",
            ))
            .errors(&["400", "401", "403", "408", "413", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/apply".to_owned(),
        json!({
            "post": op(
                "applyConfig",
                "Publish a complete validated candidate as an async job",
                "Enqueue a complete validated candidate as a durable `config.apply` job. Requires admin scope plus a global grant and a strong `If-Match` from `/api/v1/config/revision`; stale or missing returns 412 and `*` returns 428. Returns 202 with JobAccepted; 409 when another configuration job is active. Job execution, health gate and rollback outcome are reported by `/api/v2/jobs/{id}`.",
                "Config",
                "admin",
                "202",
                json_ok_ref("apply job accepted", "JobAccepted"),
            )
            .params(vec![if_match_header(
                true,
                "Strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Missing or stale returns 412; `*` returns 428.",
            )])
            .body(json_body(
                "ConfigApplyRequest",
                true,
                "Complete candidate configuration and optional health-gate options.",
            ))
            .errors(&[
                "400", "401", "403", "408", "409", "412", "413", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/config/rollback".to_owned(),
        json!({
            "post": op(
                "rollbackConfig",
                "Roll back to a previous committed revision as an async job",
                "Enqueue a rollback to a previous committed revision as a durable `config.rollback` job; `revision` defaults to current minus one and must be lower than current. Requires admin scope plus a global grant and a strong `If-Match`; stale or missing returns 412 and `*` returns 428. Returns 202 with JobAccepted; 409 when another configuration job is active.",
                "Config",
                "admin",
                "202",
                json_ok_ref("rollback job accepted", "JobAccepted"),
            )
            .params(vec![if_match_header(
                true,
                "Strong configuration revision validator from `/api/v1/config/revision` (`rev-N` including quotes). Missing or stale returns 412; `*` returns 428.",
            )])
            .body(json_body(
                "ConfigRollbackRequest",
                true,
                "Optional target revision and health-gate options; an empty JSON object rolls back to current minus one.",
            ))
            .errors(&[
                "400", "401", "403", "408", "409", "412", "413", "428", "500", "503",
            ])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/jobs/{id}".to_owned(),
        json!({
            "get": op(
                "getJob",
                "Read async job state and real result",
                "Read durable async job state and the real result (revision/generation or error). Requires admin scope plus a global grant; 404 for an unknown job id.",
                "Jobs",
                "admin",
                "200",
                json_ok_ref("job state", "JobView"),
            )
            .params(vec![path_string(
                "id",
                "Job identifier returned by a 202 response; must not be empty or contain `/`.",
            )])
            .errors(&["400", "401", "403", "404", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/jobs/{id}/cancel".to_owned(),
        json!({
            "post": op(
                "cancelJob",
                "Request cancellation; effective before the commit point",
                "Request cancellation of a job. A pending job becomes `cancelled`; a running job gets `cancel_requested: true` and is rolled back before the commit point. Requires admin scope plus a global grant; 409 for an already terminal job.",
                "Jobs",
                "admin",
                "200",
                json_ok_ref("job after cancellation request", "JobView"),
            )
            .params(vec![path_string(
                "id",
                "Job identifier returned by a 202 response; must not be empty or contain `/`.",
            )])
            .errors(&["400", "401", "403", "404", "409", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/reload".to_owned(),
        json!({
            "post": op(
                "reloadConfig",
                "Reload the effective config",
                "Reload the managed effective configuration without changing the committed revision. Requires admin scope plus a global grant; 409 when the runtime rejects the reload; 503 when the reload outcome is unavailable or rollback failed.",
                "Operations",
                "admin",
                "200",
                json_ok_ref("reload outcome", "Revision"),
            )
            .errors(&["401", "403", "409", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/drain".to_owned(),
        json!({
            "post": op(
                "drainServer",
                "Stop accepting new connections and drain",
                "Stop accepting new connections and drain, as reported by the runtime control port. Requires admin scope plus a global grant; 503 when the drain request is rejected.",
                "Operations",
                "admin",
                "200",
                json_ok_ref("drain outcome", "Revision"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v1/shutdown".to_owned(),
        json!({
            "post": op(
                "shutdownServer",
                "Request graceful shutdown",
                "Request graceful shutdown through the runtime control port. Requires admin scope plus a global grant; 503 when the shutdown request is rejected.",
                "Operations",
                "admin",
                "200",
                json_ok_ref("shutdown outcome", "Revision"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/tokens".to_owned(),
        json!({
            "get": op(
                "listTokens",
                "List token metadata (never secrets)",
                "List token metadata; secrets are never returned. Requires admin scope plus a global grant.",
                "Tokens",
                "admin",
                "200",
                json_array_ok("token metadata without secrets", "TokenView"),
            )
            .errors(&["401", "403", "503"])
            .build(),
            "post": op(
                "createToken",
                "Create a token; the secret is returned once",
                "Create a bearer token; the secret is returned once in the 201 body and is never listed. Requires admin scope plus a global grant. `role` defaults to `viewer`, `resources` to `[*]`, and `scopes` to the role defaults; explicit scopes are validated against the role.",
                "Tokens",
                "admin",
                "201",
                json_ok_ref("token created; secret is shown once", "TokenSecret"),
            )
            .body(json_body(
                "TokenCreate",
                true,
                "Token metadata; the secret is generated by the server.",
            ))
            .errors(&["400", "401", "403", "408", "413", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/tokens/{id}".to_owned(),
        json!({
            "delete": op(
                "revokeToken",
                "Revoke a token",
                "Revoke a token by id; returns the updated TokenView. Requires admin scope plus a global grant; 404 when unknown.",
                "Tokens",
                "admin",
                "200",
                json_ok_ref("revoked token metadata", "TokenView"),
            )
            .params(vec![path_string(
                "id",
                "Token identifier (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/tokens/{id}/rotate".to_owned(),
        json!({
            "post": op(
                "rotateToken",
                "Rotate a token; the new secret is returned once",
                "Rotate a token, returning the new secret once; a revoked token cannot be rotated (400). Requires admin scope plus a global grant; 404 when unknown.",
                "Tokens",
                "admin",
                "200",
                json_ok_ref("token rotated; new secret is shown once", "TokenSecret"),
            )
            .params(vec![path_string(
                "id",
                "Token identifier (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/audit".to_owned(),
        json!({
            "get": op(
                "listAuditRecords",
                "Read the append-only audit chain",
                "Read append-only hash-chained audit records, oldest-to-newest from the oldest retained segment, up to 200 records. Requires admin scope plus a global grant.",
                "Audit",
                "admin",
                "200",
                json_array_ok("audit records", "AuditRecord"),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/audit/export".to_owned(),
        json!({
            "get": op(
                "exportAuditRecords",
                "Export audit records as NDJSON",
                "Export audit records as NDJSON (`application/x-ndjson`), one AuditRecord per line, up to 1000 records oldest-to-newest from the oldest retained segment. Requires admin scope plus a global grant.",
                "Audit",
                "admin",
                "200",
                json!({
                    "description": "Newline-delimited AuditRecord JSON objects (up to 1000 records, oldest-to-newest from the oldest retained segment).",
                    "content": {"application/x-ndjson": {"schema": {"type": "string"}}},
                }),
            )
            .errors(&["401", "403", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/events/stream".to_owned(),
        json!({
            "get": op(
                "streamAuditEvents",
                "Authenticated SSE stream of audit events (public fields only)",
                "Authenticated SSE stream of audit-event projections (public fields only, no diff/secrets). Requires admin scope; the GET route also checks read scope. A global grant is not required; vhost resources are filtered by token grants. `Last-Event-ID` is an audit sequence number; invalid values are ignored. Event names: `config.changed`, `health.changed`, `cert.expiring`, `backup.finished`, `job.cancelled`, `job.finished`, `waf.blocked`, `audit`, plus `gap` (source unavailable or rotated) and `auth` (token revoked/expired; ends the stream).",
                "Events",
                "admin",
                "200",
                sse_ok(
                    "Audit event stream (`Content-Type: text/event-stream`, `Cache-Control: no-store`, `x-accel-buffering: no`).",
                    "SSE frames. Event names: `config.changed`, `health.changed`, `cert.expiring`, `backup.finished`, `job.cancelled`, `job.finished`, `waf.blocked`, `audit` (unmapped actions), `gap` (JSON with `lost: true` and a reason) and `auth` (JSON with a reason; the stream then closes). Audit event frames carry an `id:` equal to the audit seq and a JSON object with the public projection fields `seq`, `ts_unix`, `actor`, `role`, `action`, `resource`, `result` and `event`; `gap`/`auth` frames carry only their reason fields.",
                ),
            )
            .params(vec![last_event_id_header(
                json!({"type": "integer", "minimum": 0}),
                "Audit sequence number to resume after. Invalid values are ignored.",
            )])
            .errors(&["401", "403", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/webhooks".to_owned(),
        json!({
            "get": op(
                "listWebhooks",
                "List audit webhook subscriptions (secrets redacted)",
                "List audit webhook subscriptions. Secrets and CA material are redacted. Requires admin scope plus a global grant.",
                "Webhooks",
                "admin",
                "200",
                json_array_ok("webhook subscriptions without secrets", "WebhookView"),
            )
            .errors(&["401", "403", "503"])
            .build(),
            "post": op(
                "createWebhook",
                "Create an HTTP audit webhook; secret returned once",
                "Create an HTTP audit webhook. The HMAC signing secret is returned only once in the 201 body and is never listed again. `http` URLs require `allow_http: true`; `https` URLs reject `allow_http: true`. Requires admin scope plus a global grant.",
                "Webhooks",
                "admin",
                "201",
                json_ok_ref("webhook created; secret is shown once", "WebhookCreated"),
            )
            .body(json_body(
                "WebhookCreate",
                true,
                "Webhook subscription and transport policy.",
            ))
            .errors(&["400", "401", "403", "408", "413", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/webhooks/{id}/deliveries".to_owned(),
        json!({
            "get": op(
                "listWebhookDeliveries",
                "List durable pending/failed deliveries for a webhook",
                "List durable pending/failed deliveries for a webhook. An unknown webhook id returns an empty list. Requires admin scope plus a global grant.",
                "Webhooks",
                "admin",
                "200",
                json_array_ok("durable deliveries for the webhook", "DeliveryView"),
            )
            .params(vec![path_string(
                "id",
                "Webhook identifier (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/webhooks/{id}/deliveries/{delivery_id}/retry".to_owned(),
        json!({
            "post": op(
                "retryWebhookDelivery",
                "Requeue a failed webhook delivery with the same delivery id",
                "Requeue a failed webhook delivery with its original delivery id and bytes. A missing webhook returns 404; a delivery that is not failed (or does not exist) returns 400. Requires admin scope plus a global grant.",
                "Webhooks",
                "admin",
                "200",
                json_ok_ref("requeued delivery", "DeliveryView"),
            )
            .params(vec![
                path_string(
                    "id",
                    "Webhook identifier (percent-decoded; must not be empty or contain `/`).",
                ),
                path_string(
                    "delivery_id",
                    "Delivery identifier (percent-decoded; must not be empty or contain `/`; format `<webhook_id>:<audit_seq>`).",
                ),
            ])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths.insert(
        "/api/v2/webhooks/{id}".to_owned(),
        json!({
            "delete": op(
                "deleteWebhook",
                "Delete a webhook subscription",
                "Delete a webhook subscription and its queued deliveries. Requires admin scope plus a global grant; 404 when the webhook id is unknown.",
                "Webhooks",
                "admin",
                "200",
                json_ok_ref("webhook deleted", "DeleteResult"),
            )
            .params(vec![path_string(
                "id",
                "Webhook identifier (percent-decoded; must not be empty or contain `/`).",
            )])
            .errors(&["400", "401", "403", "404", "500", "503"])
            .build()
        }),
    );

    paths
}

/// Paths whose GET handler is also wired for HEAD by the control HTTP router.
/// HEAD returns the same status/headers as GET with no body; it is listed as a
/// separate operation so the method/path matrix and drift gate cannot ignore it.
const HEAD_PATHS: &[&str] = &[
    "/api/v1/live",
    "/api/v1/health",
    "/api/v1/stats",
    "/api/v1/capabilities",
    "/api/v1/version",
    "/api/v1/openapi.json",
    "/api/v1/config/revision",
    "/api/v1/config",
    "/api/v1/config/vhosts",
    "/api/v1/config/vhosts/{domain}",
    "/api/v1/tls/certificates",
    "/api/v1/metrics",
    "/api/v1/upstreams",
    "/api/v1/upstreams/{name}",
    "/api/v1/logs",
    "/api/v2/webhooks",
    "/api/v2/webhooks/{id}/deliveries",
    "/api/v1/backups",
    "/api/v1/backups/{id}",
    "/api/v2/tokens",
    "/api/v2/audit",
    "/api/v2/audit/export",
    "/api/v2/jobs/{id}",
];

fn head_operation_id(get_id: &str) -> String {
    let suffix = get_id.strip_prefix("get").unwrap_or(get_id);
    let mut chars = suffix.chars();
    match chars.next() {
        Some(first) => format!("head{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => "head".to_owned(),
    }
}

fn add_head_operations(paths: &mut Map<String, Value>) {
    for path in HEAD_PATHS {
        let Some(get) = paths.get(*path).and_then(|item| item.get("get")).cloned() else {
            continue;
        };
        let mut head = get;
        if let Some(id) = head.get("operationId").and_then(Value::as_str) {
            let new_id = head_operation_id(id);
            head["operationId"] = json!(new_id);
        }
        head["summary"] = json!(format!(
            "HEAD mirror of {} (same status/headers, empty body)",
            path
        ));
        head["x-head-mirror-of"] = json!("GET");
        if let Some(responses) = head.get_mut("responses").and_then(Value::as_object_mut) {
            for response in responses.values_mut() {
                if let Some(object) = response.as_object_mut() {
                    object.remove("content");
                }
            }
        }
        if let Some(item) = paths.get_mut(*path).and_then(Value::as_object_mut) {
            item.insert("head".to_owned(), head);
        }
    }
}

/// Build the OpenAPI 3.1 document for the implemented v1/v2 operations.
pub fn document() -> Value {
    let mut paths = paths();
    add_head_operations(&mut paths);
    json!({
        "openapi": "3.1.1",
        "info": {
            "title": "ExyonQ Admin API v2",
            "version": "2.0.0",
            "summary": "Local control-plane contract derived from the implemented route table",
            "description": "Runtime-generated OpenAPI 3.1.1 contract for the implemented ExyonQ Admin API v1/v2 routes. Authenticate with the X-ExyonQ-Server-Token header; /api/v1 is the frozen compatibility surface and /api/v2 adds tokens, audit, jobs, webhooks and audit events. Resource routes are also accepted under /api/v2 as aliases of their /api/v1 handlers. The document is served by the running binary and is the single source of truth for docs/control-api/openapi-v2.json.",
            "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"}
        },
        "servers": [
            {"url": "http://localhost", "description": "Unix socket or loopback TCP; loopback only"}
        ],
        "security": [{"ServerToken": []}],
        "tags": [
            {"name": "Health", "description": "Liveness and runtime health"},
            {"name": "Stats", "description": "Process stats"},
            {"name": "Capabilities", "description": "Build, version and effective capability reporting"},
            {"name": "Contract", "description": "The runtime OpenAPI document"},
            {"name": "Upstreams", "description": "Upstream member visibility and hot updates"},
            {"name": "Cache", "description": "Targeted cache purge"},
            {"name": "Metrics", "description": "Global Prometheus metrics"},
            {"name": "Logs", "description": "Access-log pagination and SSE tailing"},
            {"name": "Backups", "description": "Configuration backups, verification and restore jobs"},
            {"name": "Certificates", "description": "Certificate inventory, import and ACME jobs"},
            {"name": "Config", "description": "Configuration validation, apply, rollback and revision preconditions"},
            {"name": "Vhosts", "description": "Managed virtual-host CRUD"},
            {"name": "Operations", "description": "Reload, drain and shutdown"},
            {"name": "Jobs", "description": "Durable async job state and cancellation"},
            {"name": "Tokens", "description": "Bearer token lifecycle"},
            {"name": "Audit", "description": "Append-only hash-chained audit records"},
            {"name": "Events", "description": "Authenticated audit-event SSE stream"},
            {"name": "Webhooks", "description": "Durable audit webhook subscriptions and deliveries"},
        ],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "ServerToken": {"type": "apiKey", "in": "header", "name": "X-ExyonQ-Server-Token"}
            },
            "responses": error_responses(),
            "schemas": schemas(),
        },
        "x-versioning": {
            "v1": "frozen compatibility surface",
            "v2": "tokens, audit, jobs, webhooks and audit events live under /api/v2; resource paths are also available under /api/v2 as aliases",
            "deprecation": "legacy flat token remains operator-only for one release"
        }
    })
}
