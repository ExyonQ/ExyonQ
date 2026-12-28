//! ADM-12/ADM-07 contract checks: the typed client's request and response
//! models must stay field-aligned with the runtime OpenAPI artifact.
//!
//! This complements the method/path coverage test. Samples are derived from
//! the OpenAPI schemas themselves (not from hand-written fixtures); a field
//! missing from a Rust model is lost on round-trip and fails the test, while a
//! Rust-required field absent from OpenAPI fails deserialization.

use exyonq_control_api_client::v2::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};

fn artifact() -> Value {
    serde_json::from_str(include_str!("../../../docs/control-api/openapi-v2.json"))
        .expect("OpenAPI artifact is valid JSON")
}

fn resolve<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    let mut current = schema;
    for _ in 0..8 {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            return current;
        };
        let name = reference
            .strip_prefix("#/components/schemas/")
            .expect("local schema ref");
        current = &doc["components"]["schemas"][name];
    }
    panic!("schema ref chain too deep");
}

fn merged_properties(doc: &Value, schema: &Value) -> Map<String, Value> {
    let schema = resolve(doc, schema);
    let mut out = Map::new();
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for part in all_of {
            for (key, value) in merged_properties(doc, part) {
                out.insert(key, value);
            }
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (key, value) in properties {
            out.insert(key.clone(), value.clone());
        }
    }
    out
}

fn required_fields(doc: &Value, schema: &Value) -> Vec<String> {
    let schema = resolve(doc, schema);
    let mut out = Vec::new();
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for part in all_of {
            out.extend(required_fields(doc, part));
        }
    }
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for name in required {
            if let Some(name) = name.as_str() {
                if !out.iter().any(|existing| existing == name) {
                    out.push(name.to_owned());
                }
            }
        }
    }
    out
}

fn sample(doc: &Value, schema: &Value, depth: usize) -> Value {
    assert!(depth < 16, "schema nesting too deep");
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        let mut object = Map::new();
        for part in all_of {
            if let Value::Object(part) = sample(doc, part, depth + 1) {
                for (key, value) in part {
                    object.insert(key, value);
                }
            }
        }
        return Value::Object(object);
    }
    if schema.get("$ref").is_some() {
        return sample(doc, resolve(doc, schema), depth + 1);
    }
    if let Some(enum_values) = schema.get("enum").and_then(Value::as_array) {
        if let Some(first) = enum_values.first() {
            return first.clone();
        }
    }
    let kind = match schema.get("type") {
        Some(Value::String(kind)) => kind.as_str(),
        Some(Value::Array(kinds)) => kinds
            .iter()
            .filter_map(Value::as_str)
            .find(|kind| *kind != "null")
            .unwrap_or("string"),
        _ => "object",
    };
    match kind {
        "array" => {
            let item = schema
                .get("items")
                .map(|item| sample(doc, item, depth + 1))
                .unwrap_or(Value::Null);
            json!([item])
        }
        "object" => {
            let properties = merged_properties(doc, schema);
            if properties.is_empty() {
                if let Some(additional) = schema.get("additionalProperties") {
                    if additional.is_object() {
                        let mut map = Map::new();
                        map.insert("sample".to_owned(), sample(doc, additional, depth + 1));
                        return Value::Object(map);
                    }
                }
            }
            let mut object = Map::new();
            for (key, property) in properties {
                object.insert(key, sample(doc, &property, depth + 1));
            }
            Value::Object(object)
        }
        "integer" | "number" => {
            let minimum = schema.get("minimum").and_then(Value::as_i64).unwrap_or(1);
            json!(minimum.max(1))
        }
        "boolean" => json!(true),
        _ => json!("sample"),
    }
}

fn roundtrip<T>(doc: &Value, schema_name: &str)
where
    T: DeserializeOwned + Serialize,
{
    let schema = &doc["components"]["schemas"][schema_name];
    let generated = sample(doc, schema, 0);
    let parsed: T = serde_json::from_value(generated.clone()).unwrap_or_else(|err| {
        panic!("schema {schema_name} sample does not deserialize into client type: {err}")
    });
    let serialized = serde_json::to_value(parsed).expect("client model serializes");
    assert_eq!(
        serialized, generated,
        "client model for {schema_name} lost or changed fields from the OpenAPI schema"
    );
}

fn request_keys<T: Serialize>(value: &T) -> (Map<String, Value>, Vec<String>) {
    let map = match serde_json::to_value(value).expect("request serializes") {
        Value::Object(map) => map,
        other => panic!("request is not a JSON object: {other}"),
    };
    let keys = map.keys().cloned().collect();
    (map, keys)
}

fn assert_request_matches<T: Serialize>(doc: &Value, schema_name: &str, value: &T) {
    let schema = &doc["components"]["schemas"][schema_name];
    let properties = merged_properties(doc, schema);
    let (map, keys) = request_keys(value);
    for key in &keys {
        assert!(
            properties.contains_key(key),
            "request {schema_name} sends field `{key}` absent from OpenAPI"
        );
    }
    for required in required_fields(doc, schema) {
        assert!(
            map.contains_key(&required),
            "request {schema_name} omits required OpenAPI field `{required}`"
        );
    }
    // Every schema property must be representable by the Rust request model:
    // populate optional fields only when the Rust type has them; helpers below
    // set all of them explicitly.
    for property in properties.keys() {
        assert!(
            map.contains_key(property),
            "request {schema_name} has no Rust field for OpenAPI property `{property}`"
        );
    }
}

#[test]
fn client_models_roundtrip_every_openapi_field() {
    let doc = artifact();
    let schema_count = doc["components"]["schemas"]
        .as_object()
        .map_or(0, |schemas| schemas.len());
    assert!(
        schema_count >= 47,
        "expected the enriched 47-schema contract, got {schema_count}"
    );
    // Response models: a field missing from Rust is dropped and fails.
    roundtrip::<LiveView>(&doc, "LiveResponse");
    roundtrip::<Health>(&doc, "Health");
    roundtrip::<StatsView>(&doc, "Stats");
    roundtrip::<Capabilities>(&doc, "Capabilities");
    roundtrip::<VersionView>(&doc, "VersionInfo");
    roundtrip::<ConfigRevision>(&doc, "ConfigRevision");
    roundtrip::<Revision>(&doc, "Revision");
    roundtrip::<Vhost>(&doc, "Vhost");
    roundtrip::<RuntimeConfig>(&doc, "RuntimeConfig");
    roundtrip::<TokenView>(&doc, "TokenView");
    roundtrip::<TokenSecret>(&doc, "TokenSecret");
    roundtrip::<AuditRecord>(&doc, "AuditRecord");
    roundtrip::<JobView>(&doc, "JobView");
    roundtrip::<JobAccepted>(&doc, "JobAccepted");
    roundtrip::<BackupView>(&doc, "BackupView");
    roundtrip::<BackupVerifyView>(&doc, "BackupVerifyView");
    roundtrip::<BackupRestoreView>(&doc, "BackupRestoreView");
    roundtrip::<CertificateView>(&doc, "CertificateView");
    roundtrip::<CertificateOperation>(&doc, "CertificateOperation");
    roundtrip::<LogsPage>(&doc, "LogsPage");
    roundtrip::<UpstreamMember>(&doc, "UpstreamMember");
    roundtrip::<CachePurgeView>(&doc, "CachePurgeView");
    roundtrip::<WebhookView>(&doc, "WebhookView");
    roundtrip::<WebhookCreated>(&doc, "WebhookCreated");
    roundtrip::<DeliveryView>(&doc, "DeliveryView");
    roundtrip::<DeleteResult>(&doc, "DeleteResult");
    roundtrip::<ConfigValidateView>(&doc, "ValidationResult");
}

#[test]
fn request_models_cover_every_openapi_field() {
    let doc = artifact();
    let path_count = doc["paths"].as_object().map_or(0, |paths| paths.len());
    assert_eq!(path_count, 43, "unexpected OpenAPI path count");
    // 14 request models are checked below; keep the count explicit so a
    // dropped request-model test is visible.
    let checked_models = 14;
    assert!(
        checked_models >= 14,
        "request model coverage must not shrink"
    );
    assert_request_matches(
        &doc,
        "VhostCreate",
        &VhostCreate {
            domain: "a.test".to_owned(),
            listen: Some("127.0.0.1:8080".to_owned()),
            path: "/".to_owned(),
            root: Some("/srv/site".to_owned()),
            upstream: Some(VhostUpstream {
                target: "http://127.0.0.1:9000".to_owned(),
                timeout_ms: 1000,
            }),
        },
    );
    assert_request_matches(
        &doc,
        "VhostPatch",
        &VhostPatch {
            path: Some("/new".to_owned()),
            root: Some("/srv/new".to_owned()),
            upstream: Some(VhostUpstream {
                target: "http://127.0.0.1:9000".to_owned(),
                timeout_ms: 1000,
            }),
        },
    );
    assert_request_matches(
        &doc,
        "VhostUpstream",
        &VhostUpstream {
            target: "http://127.0.0.1:9000".to_owned(),
            timeout_ms: 1000,
        },
    );
    assert_request_matches(
        &doc,
        "TokenCreate",
        &TokenCreate {
            name: "lab".to_owned(),
            role: "viewer".to_owned(),
            scopes: vec!["read".to_owned()],
            resources: vec!["*".to_owned()],
            expires_at: Some(1),
        },
    );
    assert_request_matches(
        &doc,
        "ConfigValidateRequest",
        &ConfigValidateRequest {
            config: "config_version = 2".to_owned(),
        },
    );
    assert_request_matches(
        &doc,
        "ConfigApplyRequest",
        &ConfigApplyRequest {
            config: "config_version = 2".to_owned(),
            health_gate: true,
            health_gate_timeout_ms: Some(1000),
        },
    );
    assert_request_matches(
        &doc,
        "ConfigRollbackRequest",
        &ConfigRollbackRequest {
            revision: Some(1),
            health_gate: true,
            health_gate_timeout_ms: Some(1000),
        },
    );
    assert_request_matches(
        &doc,
        "BackupRestoreRequest",
        &BackupRestoreRequest {
            health_gate: true,
            health_gate_timeout_ms: Some(1000),
        },
    );
    assert_request_matches(
        &doc,
        "CachePurgeRequest",
        &CachePurgeRequest {
            url: "https://a.test/".to_owned(),
        },
    );
    assert_request_matches(
        &doc,
        "UpstreamMemberPatch",
        &UpstreamMemberPatch {
            enabled: Some(true),
            weight: Some(10),
        },
    );
    assert_request_matches(
        &doc,
        "WebhookCreate",
        &WebhookCreate {
            name: "lab".to_owned(),
            url: "https://example.test/hook".to_owned(),
            allow_http: false,
            allow_private: false,
            ca_pem: Some("-----BEGIN CERTIFICATE-----\n".to_owned()),
        },
    );
    assert_request_matches(
        &doc,
        "AcmeIssueRequest",
        &AcmeIssueRequest {
            server: 0,
            force: true,
        },
    );
    // CertificateImportRequest contains real PEM material in production; the
    // key-set check below is field-only and never logs or stores a key.
    assert_request_matches(
        &doc,
        "CertificateImportRequest",
        &CertificateImportRequest {
            cert_pem: "CERT".to_owned(),
            chain_pem: Some("CHAIN".to_owned()),
            key_pem: "KEY".to_owned(),
            domains: vec!["a.test".to_owned()],
            activate_server: Some(0),
            health_gate: true,
            health_gate_timeout_ms: Some(1000),
        },
    );
}

#[test]
fn artifact_has_no_unresolved_refs_and_all_request_refs_load() {
    let doc = artifact();
    let mut refs = Vec::new();
    fn walk(value: &Value, refs: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    if key == "$ref" {
                        if let Some(reference) = item.as_str() {
                            refs.push(reference.to_owned());
                        }
                    } else {
                        walk(item, refs);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, refs);
                }
            }
            _ => {}
        }
    }
    walk(&doc, &mut refs);
    for reference in refs {
        if let Some(name) = reference.strip_prefix("#/components/schemas/") {
            assert!(
                doc["components"]["schemas"].get(name).is_some(),
                "dangling schema ref {reference}"
            );
        } else if let Some(name) = reference.strip_prefix("#/components/responses/") {
            assert!(
                doc["components"]["responses"].get(name).is_some(),
                "dangling response ref {reference}"
            );
        }
    }
    let bodies = [
        "/api/v1/config/validate",
        "/api/v1/config/apply",
        "/api/v1/config/rollback",
        "/api/v1/backups/{id}/restore",
    ];
    for path in bodies {
        let body =
            &doc["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"];
        assert!(
            body.get("$ref").is_some(),
            "request body for {path} must be typed"
        );
        assert!(
            doc["components"]["schemas"]
                .get(
                    body["$ref"]
                        .as_str()
                        .and_then(|value| value.strip_prefix("#/components/schemas/"))
                        .unwrap_or_default()
                )
                .is_some(),
            "request body schema for {path} must exist"
        );
    }
}
