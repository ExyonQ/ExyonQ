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
use crate::error::CtrlError;
use crate::types::{VhostCreate, VhostPatch, VhostUpstream};
use toml::value::{Array, Table};
use toml::Value;

const CONTROL_PREFIX: &str = "ctrl-api-";

#[derive(Debug, Clone)]
pub struct MutationSummary {
    pub domain: String,
    pub listen: String,
    pub path: String,
    pub root: Option<String>,
    pub upstream: Option<VhostUpstream>,
}

#[derive(Debug, Clone)]
pub struct PreparedMutation {
    /// Serialized next effective config; it is not on disk until the caller's
    /// transactional state store writes it.
    pub config: String,
    /// Present for vhost mutations; `None` for a whole-config apply/rollback.
    pub summary: Option<MutationSummary>,
}

/// Validate and prepare a complete candidate configuration. The full document
/// is parsed and validated by the same IR path used by `exyonq validate`; the
/// runtime reload is the second gate.
pub fn prepare_config(candidate: &str) -> Result<PreparedMutation, CtrlError> {
    if candidate.trim().is_empty() {
        return Err(CtrlError::BadRequest(
            "candidate configuration is empty".to_owned(),
        ));
    }
    candidate
        .parse::<exyonq_config_ir::AppConfig>()
        .map_err(|err| {
            CtrlError::BadRequest(format!("candidate configuration is invalid: {err}"))
        })?;
    Ok(PreparedMutation {
        config: candidate.to_owned(),
        summary: None,
    })
}

/// Point one `[[server]]` TLS block at new certificate/key material. The
/// paths are validated as absolute by the caller; the transaction validates
/// and reloads the whole candidate before committing.
pub fn prepare_certificate_activation(
    current_config: &str,
    server_index: usize,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<PreparedMutation, CtrlError> {
    let mut value: Value = toml::from_str(current_config)?;
    let servers = value
        .get_mut("server")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| {
            CtrlError::BadRequest("managed config has no [[server]] blocks".to_owned())
        })?;
    let server = servers
        .get_mut(server_index)
        .and_then(Value::as_table_mut)
        .ok_or(CtrlError::NotFound)?;
    let tls = server
        .get_mut("tls")
        .and_then(Value::as_table_mut)
        .ok_or_else(|| CtrlError::BadRequest("selected server has no [tls] block".to_owned()))?;
    tls.insert(
        "cert".to_owned(),
        Value::String(cert_path.to_string_lossy().into_owned()),
    );
    tls.insert(
        "key".to_owned(),
        Value::String(key_path.to_string_lossy().into_owned()),
    );
    Ok(PreparedMutation {
        config: toml::to_string_pretty(&value)?,
        summary: None,
    })
}

pub fn prepare_create(
    current_config: &str,
    input: &VhostCreate,
) -> Result<PreparedMutation, CtrlError> {
    let mut value: Value = toml::from_str(current_config)?;
    let summary = create_vhost_in_value(&mut value, input)?;
    Ok(PreparedMutation {
        config: toml::to_string_pretty(&value)?,
        summary: Some(summary),
    })
}

pub fn prepare_update(
    current_config: &str,
    domain: &str,
    patch: &VhostPatch,
) -> Result<PreparedMutation, CtrlError> {
    let mut value: Value = toml::from_str(current_config)?;
    let summary = update_vhost_in_value(&mut value, domain, patch)?;
    Ok(PreparedMutation {
        config: toml::to_string_pretty(&value)?,
        summary: Some(summary),
    })
}

pub fn update_vhost_in_value(
    value: &mut Value,
    domain: &str,
    patch: &VhostPatch,
) -> Result<MutationSummary, CtrlError> {
    if patch.path.is_none() && patch.root.is_none() && patch.upstream.is_none() {
        return Err(CtrlError::BadRequest("empty vhost patch".to_owned()));
    }
    if patch.root.is_some() && patch.upstream.is_some() {
        return Err(CtrlError::BadRequest(
            "a patch may set root or upstream, not both".to_owned(),
        ));
    }
    let route_name = route_name(domain);
    let primary = primary_listen(value)?.to_owned();
    if let Some(upstream) = &patch.upstream {
        let upstream_name = upstream_name(domain);
        set_upstream(value, &upstream_name, upstream)?;
    }
    let routes = value
        .get_mut("route")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| CtrlError::BadRequest("managed vhost route is missing".to_owned()))?;
    let route = routes
        .iter_mut()
        .filter_map(Value::as_table_mut)
        .find(|table| table.get("name").and_then(Value::as_str) == Some(route_name.as_str()))
        .ok_or(CtrlError::NotFound)?;
    if let Some(path) = &patch.path {
        if !normalized_path(path).starts_with('/') {
            return Err(CtrlError::BadRequest(
                "vhost path must start with '/'".to_owned(),
            ));
        }
        let matcher = route
            .entry("match")
            .or_insert_with(|| Value::Table(Table::new()));
        let matcher = matcher
            .as_table_mut()
            .ok_or_else(|| CtrlError::BadRequest("invalid route matcher".to_owned()))?;
        matcher.insert("path".to_owned(), Value::String(normalized_path(path)));
    }
    if let Some(root) = &patch.root {
        route.insert("root".to_owned(), Value::String(root.clone()));
        route.remove("upstream");
    }
    if patch.upstream.is_some() {
        let upstream_name = upstream_name(domain);
        route.insert("upstream".to_owned(), Value::String(upstream_name));
        route.remove("root");
    }
    Ok(MutationSummary {
        domain: domain.to_owned(),
        listen: primary,
        path: route
            .get("match")
            .and_then(|m| m.get("path"))
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_owned(),
        root: route
            .get("root")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        upstream: patch.upstream.clone(),
    })
}

fn set_upstream(value: &mut Value, name: &str, upstream: &VhostUpstream) -> Result<(), CtrlError> {
    let upstreams = value.get_mut("upstream").and_then(Value::as_array_mut);
    let Some(upstreams) = upstreams else {
        return Err(CtrlError::BadRequest(
            "managed upstream list is missing".to_owned(),
        ));
    };
    if let Some(table) = upstreams
        .iter_mut()
        .filter_map(Value::as_table_mut)
        .find(|table| table.get("name").and_then(Value::as_str) == Some(name))
    {
        table.insert("target".to_owned(), Value::String(upstream.target.clone()));
        table.insert(
            "timeout_ms".to_owned(),
            Value::Integer(upstream.timeout_ms as i64),
        );
        return Ok(());
    }
    Err(CtrlError::NotFound)
}

pub fn prepare_delete(current_config: &str, domain: &str) -> Result<PreparedMutation, CtrlError> {
    let mut value: Value = toml::from_str(current_config)?;
    let summary = delete_vhost_in_value(&mut value, domain)?;
    Ok(PreparedMutation {
        config: toml::to_string_pretty(&value)?,
        summary: Some(summary),
    })
}

pub fn create_vhost_in_value(
    value: &mut Value,
    input: &VhostCreate,
) -> Result<MutationSummary, CtrlError> {
    validate_vhost_create(input)?;
    let primary = primary_listen(value)?.to_owned();
    if let Some(listen) = input.listen.as_deref() {
        if listen != primary {
            return Err(CtrlError::BadRequest(
                "vhost listen must equal primary listen".to_owned(),
            ));
        }
    }
    if domain_exists(value, &input.domain) {
        return Err(CtrlError::DuplicateVhost);
    }

    let route_name = route_name(&input.domain);
    let upstream_name = input
        .upstream
        .as_ref()
        .map(|_| upstream_name(&input.domain));

    // Cap013 forbids changing the listen/server-count set on reload (EXY-RELOAD-0005).
    // Cap016 MVP therefore attaches server_name + route to the existing primary server.
    append_route(value, &route_name, input, upstream_name.as_deref())?;
    if let Some(upstream) = &input.upstream {
        append_upstream(
            value,
            upstream_name.as_deref().expect("upstream name"),
            upstream,
        )?;
    }
    attach_to_primary_server(value, &input.domain, &route_name)?;

    Ok(MutationSummary {
        domain: input.domain.clone(),
        listen: primary,
        path: normalized_path(&input.path),
        root: input.root.clone(),
        upstream: input.upstream.clone(),
    })
}

pub fn delete_vhost_in_value(
    value: &mut Value,
    domain: &str,
) -> Result<MutationSummary, CtrlError> {
    let primary = primary_listen(value)?.to_owned();
    let route_name = route_name(domain);
    let upstream_name = upstream_name(domain);
    // Only Cap016-managed routes (ctrl-api-* prefix) may be deleted via this API.
    if !route_exists(value, &route_name) {
        return Err(CtrlError::NotFound);
    }
    detach_from_servers(value, domain, &route_name)?;
    let path = route_path(value, &route_name).unwrap_or_else(|| "/".to_owned());
    remove_named_item(value, "route", |table| {
        table
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name == route_name)
    });
    remove_named_item(value, "upstream", |table| {
        table
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name == upstream_name)
    });
    Ok(MutationSummary {
        domain: domain.to_owned(),
        listen: primary,
        path,
        root: None,
        upstream: None,
    })
}

fn validate_vhost_create(input: &VhostCreate) -> Result<(), CtrlError> {
    if !is_valid_vhost_domain(&input.domain) {
        return Err(CtrlError::BadRequest("invalid vhost domain".to_owned()));
    }
    if input.root.is_some() == input.upstream.is_some() {
        return Err(CtrlError::BadRequest(
            "exactly one of root or upstream is required".to_owned(),
        ));
    }
    if !normalized_path(&input.path).starts_with('/') {
        return Err(CtrlError::BadRequest(
            "vhost path must start with '/'".to_owned(),
        ));
    }
    Ok(())
}

/// OpenAPI `VhostCreate.domain` pattern `^[A-Za-z0-9._*-]+$` (bare `*` rejected).
fn is_valid_vhost_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain == "*" {
        return false;
    }
    domain
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'*'))
}

fn primary_listen(value: &Value) -> Result<&str, CtrlError> {
    value
        .get("server")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(|server| server.get("listen"))
        .and_then(Value::as_str)
        .ok_or_else(|| CtrlError::BadRequest("missing primary server listen".to_owned()))
}

fn domain_exists(value: &Value, domain: &str) -> bool {
    value
        .get("server")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|server| server_names(server).iter().any(|name| name == domain))
}

fn attach_to_primary_server(
    value: &mut Value,
    domain: &str,
    route_name: &str,
) -> Result<(), CtrlError> {
    let servers = array_mut(value, "server")?;
    let Some(primary) = servers.first_mut().and_then(Value::as_table_mut) else {
        return Err(CtrlError::BadRequest("missing primary server".to_owned()));
    };
    let mut names = server_names_from_table(primary);
    if !names.iter().any(|n| n == domain) {
        names.push(domain.to_owned());
    }
    primary.insert(
        "server_name".to_owned(),
        Value::Array(names.into_iter().map(Value::String).collect()),
    );
    let mut routes = string_array(primary.get("routes")).unwrap_or_default();
    if !routes.iter().any(|r| r == route_name) {
        routes.push(route_name.to_owned());
    }
    primary.insert(
        "routes".to_owned(),
        Value::Array(routes.into_iter().map(Value::String).collect()),
    );
    Ok(())
}

fn detach_from_servers(value: &mut Value, domain: &str, route_name: &str) -> Result<(), CtrlError> {
    let servers = array_mut(value, "server")?;
    let mut found = false;
    for server in servers.iter_mut() {
        let Some(table) = server.as_table_mut() else {
            continue;
        };
        let mut names = server_names_from_table(table);
        let before = names.len();
        names.retain(|n| n != domain);
        if names.len() != before {
            found = true;
            if names.is_empty() {
                table.remove("server_name");
            } else {
                table.insert(
                    "server_name".to_owned(),
                    Value::Array(names.into_iter().map(Value::String).collect()),
                );
            }
        }
        if let Some(routes) = string_array(table.get("routes")) {
            let filtered: Vec<String> = routes.into_iter().filter(|r| r != route_name).collect();
            table.insert(
                "routes".to_owned(),
                Value::Array(filtered.into_iter().map(Value::String).collect()),
            );
        }
    }
    if !found {
        return Err(CtrlError::NotFound);
    }
    Ok(())
}

fn route_exists(value: &Value, route_name: &str) -> bool {
    value
        .get("route")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .any(|table| table.get("name").and_then(Value::as_str) == Some(route_name))
}

fn server_names_from_table(table: &Table) -> Vec<String> {
    match table.get("server_name") {
        Some(raw) => string_array(Some(raw))
            .unwrap_or_else(|| raw.as_str().map(|s| vec![s.to_owned()]).unwrap_or_default()),
        None => Vec::new(),
    }
}

fn append_route(
    value: &mut Value,
    route_name: &str,
    input: &VhostCreate,
    upstream_name: Option<&str>,
) -> Result<(), CtrlError> {
    let mut route = Table::new();
    route.insert("name".to_owned(), Value::String(route_name.to_owned()));
    let mut matcher = Table::new();
    matcher.insert(
        "path".to_owned(),
        Value::String(normalized_path(&input.path)),
    );
    // RouteIndex matches Host via match.host — server_name alone is not consulted.
    matcher.insert("host".to_owned(), Value::String(input.domain.clone()));
    route.insert("match".to_owned(), Value::Table(matcher));
    if let Some(root) = &input.root {
        route.insert("root".to_owned(), Value::String(root.clone()));
    }
    if let Some(name) = upstream_name {
        route.insert("upstream".to_owned(), Value::String(name.to_owned()));
    }
    array_mut(value, "route")?.push(Value::Table(route));
    Ok(())
}

fn append_upstream(
    value: &mut Value,
    upstream_name: &str,
    upstream: &VhostUpstream,
) -> Result<(), CtrlError> {
    let mut table = Table::new();
    table.insert("name".to_owned(), Value::String(upstream_name.to_owned()));
    table.insert("target".to_owned(), Value::String(upstream.target.clone()));
    table.insert(
        "timeout_ms".to_owned(),
        Value::Integer(upstream.timeout_ms.try_into().unwrap_or(i64::MAX)),
    );
    array_mut(value, "upstream")?.push(Value::Table(table));
    Ok(())
}

fn array_mut<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Array, CtrlError> {
    let Some(root) = value.as_table_mut() else {
        return Err(CtrlError::BadRequest(
            "config root must be a table".to_owned(),
        ));
    };
    let entry = root
        .entry(key.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    entry
        .as_array_mut()
        .ok_or_else(|| CtrlError::BadRequest(format!("{key} must be an array")))
}

fn remove_named_item<F>(value: &mut Value, key: &str, mut should_remove: F)
where
    F: FnMut(&Table) -> bool,
{
    if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
        items.retain(|item| !item.as_table().is_some_and(&mut should_remove));
    }
}

fn route_path(value: &Value, route_name: &str) -> Option<String> {
    value
        .get("route")?
        .as_array()?
        .iter()
        .filter_map(Value::as_table)
        .find(|table| table.get("name").and_then(Value::as_str) == Some(route_name))?
        .get("match")?
        .get("path")?
        .as_str()
        .map(ToOwned::to_owned)
}

fn server_names(server: &Value) -> Vec<String> {
    let Some(raw) = server.get("server_name") else {
        return Vec::new();
    };
    string_array(Some(raw))
        .unwrap_or_else(|| raw.as_str().map(|s| vec![s.to_owned()]).unwrap_or_default())
}

fn string_array(value: Option<&Value>) -> Option<Vec<String>> {
    value.and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect()
    })
}

fn normalized_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else {
        path.to_owned()
    }
}

pub(crate) fn route_name(domain: &str) -> String {
    format!("{CONTROL_PREFIX}route-{}", hex_name(domain))
}

fn upstream_name(domain: &str) -> String {
    format!("{CONTROL_PREFIX}upstream-{}", hex_name(domain))
}

fn hex_name(domain: &str) -> String {
    let mut out = String::with_capacity(domain.len() * 2);
    for byte in domain.as_bytes() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> Value {
        toml::from_str(
            r#"
config_version = 1

[[server]]
listen = "127.0.0.1:8080"
routes = ["site"]

[[route]]
name = "site"
match = { path = "/" }
root = "/srv/site"
"#,
        )
        .expect("valid base config")
    }

    #[test]
    fn create_sets_match_host_to_domain() {
        let mut config = base_config();
        let input = VhostCreate {
            domain: "example.test".to_owned(),
            listen: None,
            path: "/".to_owned(),
            root: Some("/srv/example".to_owned()),
            upstream: None,
        };
        create_vhost_in_value(&mut config, &input).expect("create");
        let host = config
            .get("route")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_table)
            .find(|table| {
                table.get("name").and_then(Value::as_str) == Some(&route_name("example.test"))
            })
            .and_then(|table| table.get("match"))
            .and_then(Value::as_table)
            .and_then(|m| m.get("host"))
            .and_then(Value::as_str);
        assert_eq!(host, Some("example.test"));
    }

    #[test]
    fn create_rejects_invalid_domain_charset() {
        let mut config = base_config();
        let input = VhostCreate {
            domain: "bad domain".to_owned(),
            listen: None,
            path: "/".to_owned(),
            root: Some("/srv/example".to_owned()),
            upstream: None,
        };
        assert!(matches!(
            create_vhost_in_value(&mut config, &input),
            Err(CtrlError::BadRequest(_))
        ));
    }

    #[test]
    fn create_rejects_duplicate_domain() {
        let mut config = base_config();
        let input = VhostCreate {
            domain: "example.test".to_owned(),
            listen: Some("127.0.0.1:8080".to_owned()),
            path: "/".to_owned(),
            root: Some("/srv/example".to_owned()),
            upstream: None,
        };
        create_vhost_in_value(&mut config, &input).expect("first create");
        assert!(matches!(
            create_vhost_in_value(&mut config, &input),
            Err(CtrlError::DuplicateVhost)
        ));
    }

    #[test]
    fn create_rejects_listen_change() {
        let mut config = base_config();
        let input = VhostCreate {
            domain: "example.test".to_owned(),
            listen: Some("127.0.0.1:9090".to_owned()),
            path: "/".to_owned(),
            root: Some("/srv/example".to_owned()),
            upstream: None,
        };
        assert!(matches!(
            create_vhost_in_value(&mut config, &input),
            Err(CtrlError::BadRequest(_))
        ));
    }

    #[test]
    fn delete_removes_only_control_api_named_objects() {
        let mut config = base_config();
        let input = VhostCreate {
            domain: "example.test".to_owned(),
            listen: None,
            path: "/api".to_owned(),
            root: None,
            upstream: Some(VhostUpstream {
                target: "http://127.0.0.1:9000".to_owned(),
                timeout_ms: 5000,
            }),
        };
        create_vhost_in_value(&mut config, &input).expect("create");
        delete_vhost_in_value(&mut config, "example.test").expect("delete");
        assert!(!domain_exists(&config, "example.test"));
        assert!(config
            .get("route")
            .and_then(Value::as_array)
            .expect("routes")
            .iter()
            .any(|route| route.get("name").and_then(Value::as_str) == Some("site")));
    }
}
