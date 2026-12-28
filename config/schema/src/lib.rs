#![forbid(unsafe_code)]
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
//! JSON Schema for ExyonQ IR v1/v2.

#![recursion_limit = "256"]

use exyonq_config_ir::{
    deterministic_endpoint_id, AdminEndpointState, Endpoint, EndpointFailoverPolicy,
    EndpointSelectionPolicy, CONFIG_VERSION_V1, CONFIG_VERSION_V2,
};

/// JSON Schema draft 2020-12 document for native IR TOML (logical schema).
///
/// FIX-08: draft 2020-12 is required because `access.allow`/`access.deny`
/// cap only their IP/CIDR entries (`MAX_ACCESS_NETWORKS`); `all` and
/// `country:XX` are exempt. That CIDR-only count is expressed with
/// `contains` + `minContains: 0` + `maxContains`, which draft-07 cannot
/// represent. The tests validate the same documents against this schema and
/// `AppConfig::parse_str`, using the `jsonschema` crate (dev-dependency).
pub fn ir_json_schema() -> serde_json::Value {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://exyonq.org/schema/ir-v1.json",
        "title": "ExyonQConfigIR",
        "type": "object",
        "required": ["config_version", "server"],
        "properties": {
            "config_version": {
                "type": "integer",
                "enum": [CONFIG_VERSION_V1, CONFIG_VERSION_V2]
            },
            "include": {
                "type": "array",
                "items": { "type": "string" },
                "description": "config_version 2 only; fragment paths"
            },
            "server": {
                "type": "array",
                "minItems": 1,
                "items": { "$ref": "#/definitions/server" }
            },
            "route": {
                "type": "array",
                "items": { "$ref": "#/definitions/route" }
            },
            "upstream": {
                "type": "array",
                "items": { "$ref": "#/definitions/upstream" }
            },
            "stream": {
                "type": "array",
                "maxItems": exyonq_config_ir::MAX_STREAMS,
                "items": { "$ref": "#/definitions/stream" }
            },
            "modules": { "$ref": "#/definitions/modules" },
            "static": { "$ref": "#/definitions/static" },
            "http3": { "$ref": "#/definitions/http3" },
            // EXQ-09: documented top-level sections the hand-written schema
            // did not describe, so editors/CI flagged valid configuration as
            // unknown keys. They are permissive objects until the schema is
            // generated from the IR type itself (`x-exyonq-schema-scope`).
            "logging": { "type": "object" },
            "waf": { "type": "object" },
            "full_page_cache": { "type": "object" },
            "fcgi_pool": { "type": "array", "items": { "type": "object" } },
            "tuning": { "type": "object" },
            "control_api": { "type": "object" },
            "map": { "type": "array", "items": { "type": "object" } },
            "cache_policy": { "type": "array", "items": { "type": "object" } },
            "geoip": { "$ref": "#/definitions/geoip" }
        },
        "x-exyonq-schema-scope": "partial: top-level sections are listed; nested coverage tracks the hand-written mirror, not the full IR",
        "definitions": {
            // FIX-08: the entry vocabulary of `access.allow`, `access.deny` and
            // `access.rules[].source`, mirroring the IR's trim + parse rules.
            // This is a structural gate; exact IP/CIDR parsing stays in the
            // IR, which is the authority for every accepted config.
            "access_entry": {
                "type": "string",
                "pattern": "^\\s*(?:[Aa][Ll][Ll]|country:\\s*[A-Za-z]{2}|tls:(?:cn|san|fp|fingerprint):.{1,255}|(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?|[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?)\\s*$",
                "description": "`all` (case-insensitive), `country:XX`, a `tls:cn:`/`tls:san:`/`tls:fp:` certificate source (FIX-10) or an IPv4/IPv6 address or CIDR. Exact certificate/fingerprint parsing stays in the IR."
            },
            // FIX-08: only this shape counts toward MAX_ACCESS_NETWORKS.
            // `contains` + `minContains: 0` + `maxContains` is the draft
            // 2020-12 construct that caps a *subset* of the array, which is
            // exactly how the IR counts networks: `all`/`country:XX` entries
            // do not count.
            "network_entry": {
                "type": "string",
                "pattern": "^\\s*(?:(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?|[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?)\\s*$",
                "description": "An IPv4/IPv6 address or CIDR; the only entries that count toward MAX_ACCESS_NETWORKS."
            },
            // AP-05 access policy, shared by `[[route]].access` and
            // `[[stream]].access` (NG-20) so both surfaces cannot drift apart.
            "access": {
                "type": "object",
                "description": "Declarative per-route ACL. `deny` wins; a non-empty `allow` list is an allowlist; `rules` is an ordered first-match list and is mutually exclusive with allow/deny.",
                "properties": {
                    "allow": {
                        "type": "array",
                        "items": { "$ref": "#/definitions/access_entry" },
                        "contains": { "$ref": "#/definitions/network_entry" },
                        "minContains": 0,
                        "maxContains": exyonq_config_ir::MAX_ACCESS_NETWORKS,
                        "description": "IPs, CIDRs, `all`, `country:XX` or a `tls:` certificate source. Only IP/CIDR entries count toward the 64-network cap: `contains` matches the IP/CIDR shape and `maxContains` caps those matches, so `all`/`country:XX`/`tls:` entries are exempt exactly as the IR counts them."
                    },
                    "deny": {
                        "type": "array",
                        "items": { "$ref": "#/definitions/access_entry" },
                        "contains": { "$ref": "#/definitions/network_entry" },
                        "minContains": 0,
                        "maxContains": exyonq_config_ir::MAX_ACCESS_NETWORKS,
                        "description": "IPs, CIDRs, `all`, `country:XX` or a `tls:` certificate source. Only IP/CIDR entries count toward the 64-network cap: `contains` matches the IP/CIDR shape and `maxContains` caps those matches, so `all`/`country:XX`/`tls:` entries are exempt exactly as the IR counts them."
                    },
                    "rules": {
                        "type": "array",
                        "maxItems": exyonq_config_ir::MAX_ACCESS_RULES,
                        "items": {
                            "type": "object",
                            "required": ["effect", "source"],
                            "additionalProperties": false,
                            "properties": {
                                "effect": { "enum": ["allow", "deny"] },
                                "source": { "$ref": "#/definitions/access_entry" }
                            }
                        }
                    },
                    "methods": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": exyonq_config_ir::MAX_ACCESS_METHODS,
                        "description": "HTTP-method allowlist. Rejected by IR on `[[stream]]`, which has no HTTP method."
                    },
                    "schedule": {
                        "type": "object",
                        "required": ["start", "end"],
                        "properties": {
                            "days": {
                                "type": "array",
                                "items": { "type": "string" },
                                "maxItems": 7
                            },
                            "start": { "type": "string", "pattern": "^[0-2][0-9]:[0-5][0-9]$" },
                            "end": { "type": "string", "pattern": "^[0-2][0-9]:[0-5][0-9]$" }
                        }
                    }
                },
                // The IR rejects an access block with no effective selector, and
                // rejects `rules` combined with a non-empty allow/deny list.
                "anyOf": [
                    { "required": ["allow"], "properties": { "allow": { "minItems": 1 } } },
                    { "required": ["deny"], "properties": { "deny": { "minItems": 1 } } },
                    { "required": ["rules"], "properties": { "rules": { "minItems": 1 } } },
                    { "required": ["methods"], "properties": { "methods": { "minItems": 1 } } },
                    { "required": ["schedule"] }
                ],
                "not": {
                    "anyOf": [
                        {
                            "required": ["rules", "allow"],
                            "properties": { "rules": { "minItems": 1 }, "allow": { "minItems": 1 } }
                        },
                        {
                            "required": ["rules", "deny"],
                            "properties": { "rules": { "minItems": 1 }, "deny": { "minItems": 1 } }
                        }
                    ]
                }
            },
            // L4 listeners have no HTTP method, and the IR requires at least
            // one non-empty allow/deny/rules list for `[[stream]].access`.
            "stream_access": {
                "type": "object",
                "description": "`[[stream]].access` shares the route ACL vocabulary but is L4-only: `methods` is not applicable and at least one of allow/deny/rules must be non-empty.",
                "allOf": [
                    { "$ref": "#/definitions/access" },
                    {
                        "anyOf": [
                            { "required": ["allow"], "properties": { "allow": { "minItems": 1 } } },
                            { "required": ["deny"], "properties": { "deny": { "minItems": 1 } } },
                            { "required": ["rules"], "properties": { "rules": { "minItems": 1 } } }
                        ]
                    },
                    { "properties": { "methods": { "maxItems": 0 } } }
                ]
            },
            "http3": {
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean", "default": true },
                    "provider": { "type": "string", "enum": ["s2n", "s2n-quic", "quiche"] },
                    "listen": {
                        "type": "string",
                        "description": "Global QUIC UDP address shared by every TLS host; per-server http3_listen overrides it"
                    },
                    "max_ack_delay_ms": { "type": "integer", "minimum": 0, "maximum": 25000 },
                    "request_body_drain_cap_bytes": { "type": "integer", "minimum": 1 },
                    "qlog": { "type": "boolean", "default": false }
                }
            },
            "server": {
                "type": "object",
                "required": ["listen"],
                "properties": {
                    "listen": { "type": "string" },
                    "server_name": {
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "items": { "type": "string" } }
                        ]
                    },
                    "routes": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "tls": {
                        "type": "object",
                        "required": ["cert", "key"],
                        "properties": {
                            "cert": { "type": "string" },
                            "key": { "type": "string" },
                            "pqc": {
                                "type": "string",
                                "enum": ["off", "prefer", "require"],
                                "description": "TLS 1.3 key-exchange PQ policy: off = classic groups only, prefer = hybrid first with classic fallback, require = hybrid/PQ only (TLS 1.3 only)."
                            },
                            "groups": {
                                "type": "array",
                                "minItems": 1,
                                "uniqueItems": true,
                                "items": {
                                    "type": "string",
                                    "enum": [
                                        "X25519MLKEM768",
                                        "SecP256r1MLKEM768",
                                        "SecP384r1MLKEM1024",
                                        "X25519",
                                        "secp256r1",
                                        "secp384r1",
                                        "secp521r1"
                                    ]
                                },
                                "description": "Ordered TLS key-exchange group list (server preference order). Mutually exclusive with tls.curves."
                            },
                            "protocols": {
                                "type": "array",
                                "items": { "type": "string", "enum": ["TLSv1.2", "TLSv1.3"] }
                            },
                            "ciphers": { "type": "array", "items": { "type": "string" } },
                            "curves": { "type": "array", "items": { "type": "string" } },
                            "min_version": { "type": "string", "enum": ["TLSv1.2", "TLSv1.3"] },
                            "acme": {
                                "type": "object",
                                "required": ["email", "domains"],
                                "properties": {
                                    "enabled": { "type": "boolean", "default": true },
                                    "email": { "type": "string", "format": "email" },
                                    "domains": {
                                        "type": "array",
                                        "items": { "type": "string" },
                                        "minItems": 1
                                    },
                                    "staging": { "type": "boolean", "default": false },
                                    "challenge": {
                                        "type": "string",
                                        "enum": ["http-01", "dns-01", "tls-alpn-01"]
                                    },
                                    "dns_hook": { "type": "string" },
                                    "dns_propagation_secs": { "type": "integer", "minimum": 0 },
                                    "directory_url": { "type": "string", "format": "uri" },
                                    "ca_cert": { "type": "string" },
                                    "account_path": { "type": "string" }
                                }
                            }
                        }
                    },
                    "http3_listen": { "type": "string" }
                }
            },
            "route": {
                "type": "object",
                "required": ["name", "match"],
                "properties": {
                    "name": { "type": "string" },
                    "match": {
                        "type": "object",
                        "required": ["path"],
                        "properties": {
                            "path": { "type": "string", "pattern": "^/" },
                            "host": { "type": "string" },
                            "exact": { "type": "boolean" },
                            "literal": { "type": "boolean" },
                            "listen_port": { "type": "integer", "minimum": 1, "maximum": 65535 }
                        }
                    },
                    "upstream": { "type": "string" },
                    "root": { "type": "string" },
                    "index": { "type": "string" },
                    "access": { "$ref": "#/definitions/access" },
                    "redirect": {
                        "type": "object",
                        "required": ["location"],
                        "properties": {
                            "status": { "type": "integer" },
                            "location": { "type": "string" }
                        }
                    },
                    "respond": {
                        "type": "object",
                        "properties": {
                            "status": { "type": "integer", "minimum": 200, "maximum": 599 },
                            "body": { "type": "string", "maxLength": 65536 },
                            "content_type": { "type": "string" }
                        }
                    },
                    "rewrite": { "type": "string", "pattern": "^/" },
                    "location_rewrite": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["from", "to"],
                            "properties": {
                                "from": { "type": "string" },
                                "to": { "type": "string" }
                            }
                        }
                    }
                }
            },
            "upstream": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {
                        "type": "string",
                        "maxLength": 128,
                        "pattern": "^[A-Za-z0-9._-]+$"
                    },
                    "target": { "type": "string", "pattern": "^http://" },
                    "endpoints": {
                        "type": "array",
                        "maxItems": 256,
                        "items": {
                            "type": "object",
                            "required": ["address", "port"],
                            "properties": {
                                "id": {
                                    "type": "string",
                                    "maxLength": 128,
                                    "pattern": "^[A-Za-z0-9._-]+$"
                                },
                                "address": { "type": "string" },
                                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                                "weight": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 4294967295u64
                                },
                                "priority": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 4294967295u64
                                },
                                "admin_state": {
                                    "type": "string",
                                    "enum": ["enabled", "disabled", "drain_requested"]
                                }
                            }
                        }
                    },
                    "selection_policy": {
                        "type": "string",
                        "enum": ["weighted_round_robin"]
                    },
                    "failover_policy": {
                        "type": "string",
                        "enum": ["priority_bands", "none"]
                    },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "not": {
                    "required": ["target", "endpoints"]
                }
            },
            "stream": {
                "type": "object",
                "required": ["name", "listen", "upstream"],
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string" },
                    "listen": { "type": "string" },
                    "protocol": { "enum": ["tcp", "udp"], "default": "tcp" },
                    "upstream": { "type": "string" },
                    "idle_timeout_ms": {
                        "type": "integer",
                        "minimum": exyonq_config_ir::MIN_STREAM_IDLE_TIMEOUT_MS,
                        "maximum": exyonq_config_ir::MAX_STREAM_IDLE_TIMEOUT_MS
                    },
                    "max_sessions": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": exyonq_config_ir::MAX_STREAM_MAX_SESSIONS
                    },
                    "max_connections_per_ip": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Per-peer concurrency cap; `0` is rejected by the IR because it would silently disable the listener."
                    },
                    "access": { "$ref": "#/definitions/stream_access" }
                }
            },
            "modules": {
                "type": "object",
                "properties": {
                    "response_body_limit_bytes": {
                        "type": "integer",
                        "minimum": 1024,
                        "maximum": exyonq_config_ir::MAX_MODULE_RESPONSE_BODY_LIMIT_BYTES,
                        "description": "Ceiling for response bodies collected by the module pipeline. Larger declared bodies stream uncollected; unknown-length bodies over the limit return 413. Default 4194304 (4 MiB)."
                    },
                    "ssi": {
                        "type": "object",
                        "description": "NG-22: nginx-compatible SSI per static route (directives include/echo/set/if/config/block).",
                        "properties": {
                            "routes": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "properties": {
                                        "types": { "type": "array", "items": { "type": "string" } },
                                        "errmsg": { "type": "string" },
                                        "timefmt": { "type": "string" },
                                        "max_include_depth": { "type": "integer", "minimum": 1, "maximum": exyonq_config_ir::MAX_SSI_INCLUDE_DEPTH },
                                        "max_output_bytes": { "type": "integer", "minimum": 1024, "maximum": exyonq_config_ir::MAX_SSI_OUTPUT_BYTES }
                                    }
                                }
                            }
                        }
                    },
                    "metrics": {
                        "type": "object",
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "path": { "type": "string" },
                            "health_path": { "type": "string" },
                            "scrape_bearer_token": {
                                "type": "string",
                                "description": "Required when metrics enabled and any server.listen is non-loopback (LA-CAP054-008)"
                            }
                        }
                    },
                    "compression": {
                        "type": "object",
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "min_bytes": { "type": "integer" }
                        }
                    },
                    "ratelimit": {
                        "type": "object",
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "requests_per_second": { "type": "integer" },
                            "burst": { "type": "integer" },
                            "zones": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "properties": {
                                        "key": { "type": "string" },
                                        "requests_per_second": { "type": "integer" },
                                        "burst": { "type": "integer" }
                                    },
                                    "required": ["key"]
                                }
                            },
                            "routes": {
                                "type": "object",
                                "additionalProperties": { "type": "string" }
                            },
                            "route_options": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "properties": {
                                        "burst": { "type": "integer", "minimum": 0 },
                                        "delay": { "type": "integer", "minimum": 0 },
                                        "nodelay": { "type": "boolean" }
                                    }
                                }
                            },
                            "route_limits": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "required": ["limits"],
                                    "properties": {
                                        "limits": {
                                            "type": "array",
                                            "minItems": 1,
                                            "items": {
                                                "type": "object",
                                                "required": ["zone"],
                                                "properties": {
                                                    "zone": { "type": "string" },
                                                    "burst": { "type": "integer", "minimum": 0 },
                                                    "delay": { "type": "integer", "minimum": 0 },
                                                    "nodelay": { "type": "boolean" }
                                                }
                                            }
                                        },
                                        "status": { "type": "integer", "minimum": 400, "maximum": 599 },
                                        "dry_run": { "type": "boolean" },
                                        "log_level": { "enum": ["info", "notice", "warn", "error"] }
                                    }
                                }
                            }
                        }
                    },
                    "real_ip": {
                        "type": "object",
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "trusted": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Trusted proxy CIDRs/IPs (nginx set_real_ip_from). Required when enabled."
                            },
                            "header": {
                                "type": "string",
                                "description": "Forwarding chain header (nginx real_ip_header); default x-forwarded-for"
                            }
                        }
                    }
                }
            },
            "static": {
                "type": "object",
                "properties": {
                    "preload": {
                        "type": "object",
                        "properties": {
                            "max_file_bytes": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "0 disables preload; default 33554432 (32 MiB)"
                            },
                            "max_total_bytes": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "0 disables preload; default 268435456 (256 MiB)"
                            },
                            "max_entries": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "0 disables preload; default 4096"
                            }
                        }
                    }
                }
            },
            "geoip": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "enabled": { "type": "boolean", "default": false },
                    "database": { "type": "string" },
                    "reload_interval": {
                        "type": "string",
                        "pattern": "^[1-9][0-9]*[smhd]$",
                        "default": "24h"
                    },
                    "on_missing_db": { "enum": ["fail_closed", "fail_open"], "default": "fail_closed" }
                }
            }
        }
    })
}

pub fn write_ir_schema(path: &std::path::Path) -> std::io::Result<()> {
    let schema = ir_json_schema();
    let pretty = serde_json::to_string_pretty(&schema).expect("schema serializes");
    std::fs::write(path, pretty)
}

/// Migrate v1 TOML string to v2 (sets config_version, preserves content).
pub fn migrate_v1_to_v2_toml(input: &str) -> Result<String, exyonq_config_ir::ConfigError> {
    let config = exyonq_config_ir::AppConfig::parse_str(input)?;
    let migrated = config.migrate_v1_to_v2();
    render_toml(&migrated)
}

fn admin_state_toml(state: AdminEndpointState) -> &'static str {
    match state {
        AdminEndpointState::Enabled => "enabled",
        AdminEndpointState::Disabled => "disabled",
        AdminEndpointState::DrainRequested => "drain_requested",
    }
}

fn render_toml(
    config: &exyonq_config_ir::AppConfig,
) -> Result<String, exyonq_config_ir::ConfigError> {
    let mut out = String::new();
    out.push_str(&format!("config_version = {}\n\n", config.config_version));
    for server in &config.servers {
        out.push_str("[[server]]\n");
        out.push_str(&format!("listen = {:?}\n", server.listen));
        if !server.server_name.is_empty() {
            let names = server.server_name.to_vec();
            if names.len() == 1 {
                out.push_str(&format!("server_name = {:?}\n", names[0]));
            } else {
                out.push_str("server_name = [");
                for (i, n) in names.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&format!("{n:?}"));
                }
                out.push_str("]\n");
            }
        }
        if !server.routes.is_empty() {
            out.push_str("routes = [");
            for (i, r) in server.routes.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&format!("{r:?}"));
            }
            out.push_str("]\n");
        }
        out.push('\n');
    }
    for route in &config.routes {
        out.push_str("[[route]]\n");
        out.push_str(&format!("name = {:?}\n", route.name));
        out.push_str(&format!("match = {{ path = {:?}", route.r#match.path));
        if let Some(host) = &route.r#match.host {
            out.push_str(&format!(", host = {host:?}"));
        }
        out.push_str(" }\n");
        if let Some(upstream) = &route.upstream {
            out.push_str(&format!("upstream = {upstream:?}\n"));
        }
        if let Some(root) = &route.root {
            out.push_str(&format!("root = {:?}\n", root.display()));
        }
        if let Some(index) = &route.index {
            out.push_str(&format!("index = {index:?}\n"));
        }
        if let Some(limit) = route.max_request_body_bytes {
            out.push_str(&format!("max_request_body_bytes = {limit}\n"));
        }
        if let Some(access) = &route.access {
            out.push_str("access = {");
            let mut parts = Vec::new();
            if !access.allow.is_empty() {
                parts.push(format!("allow = {:?}", access.allow));
            }
            if !access.deny.is_empty() {
                parts.push(format!("deny = {:?}", access.deny));
            }
            if !access.rules.is_empty() {
                let rules = access
                    .rules
                    .iter()
                    .map(|rule| {
                        let effect = match rule.effect {
                            exyonq_config_ir::RouteAccessEffect::Allow => "allow",
                            exyonq_config_ir::RouteAccessEffect::Deny => "deny",
                        };
                        format!("{{ effect = {effect:?}, source = {:?} }}", rule.source)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!("rules = [{rules}]"));
            }
            if !access.methods.is_empty() {
                parts.push(format!("methods = {:?}", access.methods));
            }
            if let Some(schedule) = &access.schedule {
                parts.push(format!(
                    "schedule = {{ days = {:?}, start = {:?}, end = {:?} }}",
                    schedule.days, schedule.start, schedule.end
                ));
            }
            out.push_str(&format!(" {} }}\n", parts.join(", ")));
        }
        for lr in &route.location_rewrite {
            out.push_str("[[route.location_rewrite]]\n");
            out.push_str(&format!("from = {:?}\n", lr.from));
            out.push_str(&format!("to = {:?}\n", lr.to));
        }
        out.push('\n');
    }
    let mut streams = config.streams.iter().collect::<Vec<_>>();
    streams.sort_by(|a, b| a.name.cmp(&b.name));
    for stream in streams {
        out.push_str("[[stream]]\n");
        out.push_str(&format!("name = {:?}\n", stream.name));
        out.push_str(&format!("listen = {:?}\n", stream.listen));
        out.push_str(&format!(
            "protocol = {:?}\n",
            match stream.protocol {
                exyonq_config_ir::StreamProtocol::Tcp => "tcp",
                exyonq_config_ir::StreamProtocol::Udp => "udp",
            }
        ));
        out.push_str(&format!("upstream = {:?}\n", stream.upstream));
        out.push_str(&format!("idle_timeout_ms = {}\n", stream.idle_timeout_ms));
        out.push_str(&format!("max_sessions = {}\n\n", stream.max_sessions));
    }
    for upstream in config.upstreams.values() {
        out.push_str("[[upstream]]\n");
        out.push_str(&format!("name = {:?}\n", upstream.name));
        // TOML: every scalar of the [[upstream]] table must precede the
        // [[upstream.endpoints]] sub-tables or it lands inside the last one.
        out.push_str(&format!("timeout_ms = {}\n", upstream.timeout_ms));
        if upstream.max_connect_retries != 1 {
            out.push_str(&format!(
                "max_connect_retries = {}\n",
                upstream.max_connect_retries
            ));
        }
        if upstream.selection_policy != EndpointSelectionPolicy::default() {
            let policy = match upstream.selection_policy {
                EndpointSelectionPolicy::WeightedRoundRobin => "weighted_round_robin",
                EndpointSelectionPolicy::LeastConn => "least_conn",
                EndpointSelectionPolicy::PowerOfTwo => "power_of_two",
                EndpointSelectionPolicy::ConsistentHash => "consistent_hash",
                EndpointSelectionPolicy::CookieAffinity => "cookie_affinity",
                EndpointSelectionPolicy::SourceAffinity => "source_affinity",
                EndpointSelectionPolicy::HeaderAffinity => "header_affinity",
            };
            out.push_str(&format!("selection_policy = {policy:?}\n"));
        }
        if let Some(cookie) = &upstream.sticky_cookie {
            out.push_str(&format!("sticky_cookie = {cookie:?}\n"));
        }
        if let Some(header) = &upstream.sticky_header {
            out.push_str(&format!("sticky_header = {header:?}\n"));
        }
        // NG-09: emit refresh interval only when periodic re-resolve is on.
        if upstream.dns_refresh_ms != 0 {
            out.push_str(&format!("dns_refresh_ms = {}\n", upstream.dns_refresh_ms));
        }
        if upstream.failover_policy != EndpointFailoverPolicy::default() {
            let policy = match upstream.failover_policy {
                EndpointFailoverPolicy::PriorityBands => "priority_bands",
                EndpointFailoverPolicy::None => "none",
            };
            out.push_str(&format!("failover_policy = {policy:?}\n"));
        }
        // SERIALIZATION_POLICY: `target` sugar only when the sole endpoint is
        // all-default — weight/priority/admin_state/passive-health params and
        // a custom endpoint id must not be silently dropped by the shorthand.
        let eps = upstream.endpoint_set.endpoints();
        let legacy_single = eps.len() == 1
            && eps[0].weight == Endpoint::DEFAULT_WEIGHT
            && eps[0].priority == Endpoint::DEFAULT_PRIORITY
            && eps[0].admin_state == AdminEndpointState::Enabled
            && eps[0].max_fails == Endpoint::DEFAULT_MAX_FAILS
            && eps[0].fail_timeout_ms == Endpoint::DEFAULT_FAIL_TIMEOUT_MS
            && eps[0].slow_start_ms == Endpoint::DEFAULT_SLOW_START_MS
            && eps[0].endpoint_id
                == deterministic_endpoint_id(
                    &eps[0].address,
                    eps[0].port,
                    eps[0].weight,
                    eps[0].priority,
                );
        if upstream.endpoint_set.len() <= 1 && !upstream.target.is_empty() && legacy_single {
            out.push_str(&format!("target = {:?}\n", upstream.target));
        }
        if upstream.health_check.enabled {
            let hc = &upstream.health_check;
            out.push_str(&format!(
                "health_check = {{ enabled = true, interval_ms = {}, timeout_ms = {}, path = {:?}, healthy_threshold = {}, unhealthy_threshold = {}",
                hc.interval_ms, hc.timeout_ms, hc.path, hc.healthy_threshold, hc.unhealthy_threshold
            ));
            if !hc.expect_status.is_empty() {
                out.push_str(&format!(", expect_status = {:?}", hc.expect_status));
            }
            if let Some(b) = &hc.expect_body {
                out.push_str(&format!(", expect_body = {:?}", b));
            }
            if let Some(h) = &hc.expect_header {
                out.push_str(&format!(", expect_header = {:?}", h));
            }
            out.push_str(" }\n");
        }
        if !(upstream.endpoint_set.len() <= 1 && !upstream.target.is_empty() && legacy_single) {
            for ep in eps {
                out.push_str("[[upstream.endpoints]]\n");
                out.push_str(&format!("id = {:?}\n", ep.endpoint_id.as_str()));
                out.push_str(&format!("address = {:?}\n", ep.address.as_host_str()));
                out.push_str(&format!("port = {}\n", ep.port));
                out.push_str(&format!("weight = {}\n", ep.weight));
                out.push_str(&format!("priority = {}\n", ep.priority));
                if ep.admin_state != AdminEndpointState::Enabled {
                    out.push_str(&format!(
                        "admin_state = {:?}\n",
                        admin_state_toml(ep.admin_state)
                    ));
                }
                if ep.max_fails != Endpoint::DEFAULT_MAX_FAILS {
                    out.push_str(&format!("max_fails = {}\n", ep.max_fails));
                }
                if ep.fail_timeout_ms != Endpoint::DEFAULT_FAIL_TIMEOUT_MS {
                    out.push_str(&format!("fail_timeout_ms = {}\n", ep.fail_timeout_ms));
                }
                if ep.slow_start_ms != Endpoint::DEFAULT_SLOW_START_MS {
                    out.push_str(&format!("slow_start_ms = {}\n", ep.slow_start_ms));
                }
            }
        }
        out.push('\n');
    }
    // NG-11: trusted-proxy client-IP resolution.
    let rip = &config.modules.real_ip;
    if rip.enabled || !rip.trusted.is_empty() {
        out.push_str("[modules.real_ip]\n");
        out.push_str(&format!("enabled = {}\n", rip.enabled));
        out.push_str(&format!("trusted = {:?}\n", rip.trusted));
        if rip.header != "x-forwarded-for" {
            out.push_str(&format!("header = {:?}\n", rip.header));
        }
        out.push('\n');
    }
    if config.geoip.enabled {
        out.push_str("[geoip]\nenabled = true\n");
        if let Some(database) = &config.geoip.database {
            out.push_str(&format!("database = {:?}\n", database.display()));
        }
        let missing = match config.geoip.on_missing_db {
            exyonq_config_ir::GeoIpMissingPolicy::FailClosed => "fail_closed",
            exyonq_config_ir::GeoIpMissingPolicy::FailOpen => "fail_open",
        };
        out.push_str(&format!(
            "reload_interval = {:?}\non_missing_db = {missing:?}\n\n",
            config.geoip.reload_interval
        ));
    }
    Ok(out)
}

/// Render validated IR as TOML (used by migrator and Serverfile lowering).
pub fn render_toml_public(
    config: &exyonq_config_ir::AppConfig,
) -> Result<String, exyonq_config_ir::ConfigError> {
    render_toml(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_has_required_fields() {
        let schema = ir_json_schema();
        assert!(schema.get("definitions").is_some());
    }

    use exyonq_config_ir::{
        MAX_ACCESS_METHODS, MAX_ACCESS_NETWORKS, MAX_ACCESS_RULES, MAX_STREAMS,
    };

    // FIX-08: the same TOML document is validated by the exported JSON Schema
    // (real draft-2020-12 validator) and by the real IR parser. Neither side
    // receives a hand-written copy: the TOML is parsed once, converted to JSON
    // for the schema, and the original text goes to `AppConfig::parse_str`.
    fn dual_validate_with_schema(
        schema: &serde_json::Value,
        document: &str,
    ) -> (Result<(), String>, Result<(), String>) {
        let parsed: toml::Value = toml::from_str(document).expect("test document is TOML");
        let json = serde_json::to_value(parsed).expect("TOML document converts to JSON");
        let validator = jsonschema::validator_for(schema).expect("exported schema compiles");
        let schema_result = validator.validate(&json).map_err(|error| error.to_string());
        let ir_result = exyonq_config_ir::AppConfig::parse_str(document)
            .map(|_| ())
            .map_err(|error| error.to_string());
        (schema_result, ir_result)
    }

    fn dual_validate(document: &str) -> (Result<(), String>, Result<(), String>) {
        dual_validate_with_schema(&ir_json_schema(), document)
    }

    fn assert_both_accept(label: &str, document: &str) {
        let (schema, ir) = dual_validate(document);
        assert!(
            schema.is_ok(),
            "{label}: schema rejected a document the IR accepted ({ir:?}): {schema:?}"
        );
        assert!(
            ir.is_ok(),
            "{label}: IR rejected a document the schema accepted ({schema:?}): {ir:?}"
        );
    }

    fn assert_both_reject(label: &str, document: &str, ir_needle: &str) {
        let (schema, ir) = dual_validate(document);
        assert!(
            schema.is_err(),
            "{label}: schema accepted the document but the IR rejects it ({ir:?})"
        );
        let ir_error = ir.expect_err("IR must reject the document");
        assert!(
            ir_error.contains(ir_needle),
            "{label}: unexpected IR error, expected {ir_needle:?}: {ir_error}"
        );
    }

    fn inline(entries: &[String]) -> String {
        entries.join(", ")
    }

    fn cidrs(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("\"10.{index}.0.0/24\""))
            .collect()
    }

    fn country_codes(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| {
                let first = char::from(b'A' + (index / 26) as u8);
                let second = char::from(b'A' + (index % 26) as u8);
                format!("\"country:{first}{second}\"")
            })
            .collect()
    }

    fn route_document(access: &str) -> String {
        format!(
            "config_version = 1\n\n[geoip]\nenabled = true\n\
             database = \"/tmp/GeoLite2-Country.mmdb\"\n\n\
             [[server]]\nlisten = \"127.0.0.1:8080\"\nroutes = [\"r\"]\n\n\
             [[route]]\nname = \"r\"\nmatch = {{ path = \"/\" }}\nroot = \"/srv\"\n{access}"
        )
    }

    fn rules_document(count: usize) -> String {
        let mut text = String::from(
            "config_version = 1\n\n[[server]]\nlisten = \"127.0.0.1:8080\"\nroutes = [\"r\"]\n\n\
             [[route]]\nname = \"r\"\nmatch = { path = \"/\" }\nroot = \"/srv\"\n\n\
             [route.access]\nrules = [\n",
        );
        for index in 0..count {
            text.push_str(&format!(
                "  {{ effect = \"deny\", source = \"10.{index}.0.0/24\" }},\n"
            ));
        }
        text.push_str("]\n");
        text
    }

    fn streams_document(count: usize) -> String {
        let mut text = String::from(
            "config_version = 1\n\n[[server]]\nlisten = \"127.0.0.1:8080\"\nroutes = []\n\n\
             [[upstream]]\nname = \"pool\"\ntimeout_ms = 2000\n\n\
             [[upstream.endpoints]]\nid = \"a\"\naddress = \"127.0.0.1\"\nport = 6379\n",
        );
        for index in 0..count {
            text.push_str(&format!(
                "\n[[stream]]\nname = \"l4-{index}\"\nlisten = \"127.0.0.1:{}\"\nupstream = \"pool\"\n",
                20_000 + index
            ));
        }
        text
    }

    fn stream_document(extra: &str, access: &str) -> String {
        format!(
            "config_version = 1\n\n[geoip]\nenabled = true\n\
             database = \"/tmp/GeoLite2-Country.mmdb\"\n\n\
             [[server]]\nlisten = \"127.0.0.1:8080\"\nroutes = []\n\n\
             [[upstream]]\nname = \"pool\"\ntimeout_ms = 2000\n\n\
             [[upstream.endpoints]]\nid = \"a\"\naddress = \"127.0.0.1\"\nport = 6379\n\n\
             [[stream]]\nname = \"l4\"\nlisten = \"127.0.0.1:0\"\nupstream = \"pool\"\n{extra}\n{access}"
        )
    }

    /// FIX-08/BUG-11: the exported schema must state the same bounds as the
    /// IR. The CIDR-only cap cannot be a whole-array `maxItems`, so the schema
    /// declares draft 2020-12 and encodes it with
    /// `contains` + `minContains: 0` + `maxContains` over an IP/CIDR subschema.
    #[test]
    fn schema_declares_draft_2020_12_and_exact_access_bounds() {
        let schema = ir_json_schema();
        assert_eq!(
            schema["$schema"].as_str(),
            Some("https://json-schema.org/draft/2020-12/schema")
        );
        // The exported document itself conforms to that draft's meta-schema.
        assert!(
            jsonschema::meta::options().is_valid(&schema),
            "exported schema does not validate against the 2020-12 meta-schema"
        );

        let access = &schema["definitions"]["access"]["properties"];
        for field in ["allow", "deny"] {
            assert_eq!(
                access[field]["maxContains"].as_u64(),
                Some(MAX_ACCESS_NETWORKS as u64),
                "access.{field} must cap only its IP/CIDR entries"
            );
            assert_eq!(
                access[field]["minContains"].as_u64(),
                Some(0),
                "access.{field} must allow a country-only list"
            );
            assert_eq!(
                access[field]["contains"]["$ref"].as_str(),
                Some("#/definitions/network_entry"),
                "access.{field}.contains must match the IP/CIDR shape"
            );
            assert_eq!(
                access[field]["items"]["$ref"].as_str(),
                Some("#/definitions/access_entry"),
                "access.{field}.items must use the shared entry vocabulary"
            );
            assert!(
                access[field].get("maxItems").is_none(),
                "access.{field} must not cap the whole array: country entries are exempt"
            );
        }

        assert_eq!(
            access["rules"]["maxItems"].as_u64(),
            Some(MAX_ACCESS_RULES as u64)
        );
        assert_eq!(
            access["methods"]["maxItems"].as_u64(),
            Some(MAX_ACCESS_METHODS as u64)
        );
        assert_eq!(
            schema["properties"]["stream"]["maxItems"].as_u64(),
            Some(MAX_STREAMS as u64)
        );

        // `[[route]]` and `[[stream]]` share the vocabulary but not the L4
        // shape: a stream access rejects HTTP methods instead of advertising
        // a field the IR rejects.
        assert_eq!(
            schema["definitions"]["route"]["properties"]["access"]["$ref"]
                .as_str()
                .unwrap_or_default(),
            "#/definitions/access"
        );
        assert_eq!(
            schema["definitions"]["stream"]["properties"]["access"]["$ref"]
                .as_str()
                .unwrap_or_default(),
            "#/definitions/stream_access"
        );
        assert_eq!(
            schema["definitions"]["stream"]["additionalProperties"],
            serde_json::Value::Bool(false)
        );
        // L4 hardening: the IR accepts `max_connections_per_ip`; a schema with
        // additionalProperties: false must advertise it.
        assert!(
            schema["definitions"]["stream"]["properties"]
                .get("max_connections_per_ip")
                .is_some(),
            "stream schema must advertise max_connections_per_ip"
        );
    }

    #[test]
    fn schema_and_ir_agree_on_cidr_only_cap_and_country_exemption() {
        // 64 IP/CIDR entries: accepted by both surfaces.
        assert_both_accept(
            "64 CIDRs",
            &route_document(&format!(
                "access = {{ allow = [{}] }}\n",
                inline(&cidrs(MAX_ACCESS_NETWORKS))
            )),
        );
        // The 65th CIDR is rejected by both; the IR names the CIDR-only cap.
        assert_both_reject(
            "65 CIDRs",
            &route_document(&format!(
                "access = {{ allow = [{}] }}\n",
                inline(&cidrs(MAX_ACCESS_NETWORKS + 1))
            )),
            "IP/CIDR entries",
        );

        // `country:XX` and `all` are exempt: 64 networks + country entries are
        // accepted by both.
        let mut allow = cidrs(MAX_ACCESS_NETWORKS);
        allow.push("\"country:ES\"".into());
        allow.push("\"country:FR\"".into());
        allow.push("\"all\"".into());
        assert_both_accept(
            "64 CIDRs + country/all",
            &route_document(&format!(
                "access = {{ allow = [{}], deny = [\"country:CN\"] }}\n",
                inline(&allow)
            )),
        );

        // Hundreds of country entries do not count toward the 64-network cap.
        assert_both_accept(
            "200 country entries",
            &route_document(&format!(
                "access = {{ allow = [{}] }}\n",
                inline(&country_codes(200))
            )),
        );

        // The deny list follows the same CIDR-only rule on both surfaces.
        assert_both_accept(
            "deny 64 CIDRs",
            &route_document(&format!(
                "access = {{ deny = [{}] }}\n",
                inline(&cidrs(MAX_ACCESS_NETWORKS))
            )),
        );
        assert_both_reject(
            "deny 65 CIDRs",
            &route_document(&format!(
                "access = {{ deny = [{}] }}\n",
                inline(&cidrs(MAX_ACCESS_NETWORKS + 1))
            )),
            "IP/CIDR entries",
        );

        // Country entries never buy extra CIDR slots.
        let mut over = cidrs(MAX_ACCESS_NETWORKS + 1);
        over.push("\"country:ES\"".into());
        assert_both_reject(
            "65 CIDRs + country",
            &route_document(&format!("access = {{ allow = [{}] }}\n", inline(&over))),
            "IP/CIDR entries",
        );

        // The entry vocabulary itself is shared: a malformed country code and
        // the trimmed `country: XX` form agree on both surfaces.
        assert_both_reject(
            "3-letter country code",
            &route_document("access = { allow = [\"country:ESP\"] }\n"),
            "country:XX code",
        );
        assert_both_accept(
            "country code with leading space",
            &route_document("access = { allow = [\"country: ES\"] }\n"),
        );

        // FIX-10 certificate sources are part of the same vocabulary and are
        // exempt from the IP/CIDR count, so both surfaces accept them.
        assert_both_accept(
            "tls certificate access source",
            &route_document("access = { allow = [\"tls:cn:client.example\", \"all\"] }\n"),
        );
    }

    #[test]
    fn schema_and_ir_agree_on_methods_rules_and_stream_limits() {
        // methods: 16 accepted, 17 rejected by both.
        let methods = |count: usize| {
            (0..count)
                .map(|index| format!("\"M{index:02}\""))
                .collect::<Vec<_>>()
        };
        assert_both_accept(
            "16 methods",
            &route_document(&format!(
                "access = {{ methods = [{}] }}\n",
                inline(&methods(MAX_ACCESS_METHODS))
            )),
        );
        assert_both_reject(
            "17 methods",
            &route_document(&format!(
                "access = {{ methods = [{}] }}\n",
                inline(&methods(MAX_ACCESS_METHODS + 1))
            )),
            "methods exceeds max",
        );

        // An empty access block has no effect: both reject it.
        assert_both_reject(
            "empty access",
            &route_document("access = {}\n"),
            "requires allow, deny, rules, methods or schedule",
        );

        // rules: 128 accepted, 129 rejected by both.
        assert_both_accept("128 rules", &rules_document(MAX_ACCESS_RULES));
        assert_both_reject(
            "129 rules",
            &rules_document(MAX_ACCESS_RULES + 1),
            "rules exceeds max",
        );

        // [[stream]] listeners: 128 accepted, 129 rejected by both.
        assert_both_accept("128 streams", &streams_document(MAX_STREAMS));
        assert_both_reject(
            "129 streams",
            &streams_document(MAX_STREAMS + 1),
            "at most 128 [[stream]] listeners",
        );
    }

    #[test]
    fn schema_and_ir_agree_on_stream_access() {
        // A stream access with 64 CIDRs plus a country entry is valid on both.
        let mut allow = cidrs(MAX_ACCESS_NETWORKS);
        allow.push("\"country:ES\"".into());
        assert_both_accept(
            "stream access 64 CIDRs + country",
            &stream_document(
                "",
                &format!("access = {{ allow = [{}] }}\n", inline(&allow)),
            ),
        );

        // The 65th CIDR is rejected by both in the L4 surface too.
        assert_both_reject(
            "stream access 65 CIDRs",
            &stream_document(
                "",
                &format!(
                    "access = {{ allow = [{}] }}\n",
                    inline(&cidrs(MAX_ACCESS_NETWORKS + 1))
                ),
            ),
            "IP/CIDR entries",
        );

        // L4 listeners have no HTTP method: the schema rejects the field the
        // IR rejects instead of advertising it.
        assert_both_reject(
            "stream access methods",
            &stream_document("", "access = { methods = [\"GET\"] }\n"),
            "access.methods is not supported on [[stream]]",
        );

        // A stream access needs an effective allow/deny/rules list.
        assert_both_reject(
            "stream access empty",
            &stream_document("", "access = {}\n"),
            "access requires allow, deny or rules",
        );

        // L4 hardening field: IR accepts it, so the schema must not reject the
        // document through additionalProperties: false.
        assert_both_accept(
            "stream max_connections_per_ip",
            &stream_document(
                "max_connections_per_ip = 4\n",
                "access = { allow = [\"10.0.0.0/8\"] }\n",
            ),
        );
    }

    /// The CLI's `exyonq export-schema` writes [`ir_json_schema`]; the tests
    /// above and the exported file must stay the same document, otherwise the
    /// alignment proof would cover a schema operators never see.
    #[test]
    fn exported_schema_is_the_validated_document() {
        let path = std::env::temp_dir().join(format!(
            "exyonq-ir-schema-fix08-{}.json",
            std::process::id()
        ));
        write_ir_schema(&path).expect("export schema");
        let text = std::fs::read_to_string(&path).expect("read exported schema");
        let _ = std::fs::remove_file(&path);
        let exported: serde_json::Value =
            serde_json::from_str(&text).expect("exported schema is JSON");
        assert_eq!(
            exported,
            ir_json_schema(),
            "exported schema differs from the library schema"
        );

        // Validate the same cap documents against the exported JSON document.
        let at_cap = route_document(&format!(
            "access = {{ allow = [{}] }}\n",
            inline(&cidrs(MAX_ACCESS_NETWORKS))
        ));
        let over_cap = route_document(&format!(
            "access = {{ allow = [{}] }}\n",
            inline(&cidrs(MAX_ACCESS_NETWORKS + 1))
        ));
        let (schema, ir) = dual_validate_with_schema(&exported, &at_cap);
        assert!(
            schema.is_ok(),
            "exported schema rejects 64 CIDRs: {schema:?}"
        );
        assert!(ir.is_ok(), "IR rejects 64 CIDRs: {ir:?}");
        let (schema, ir) = dual_validate_with_schema(&exported, &over_cap);
        assert!(schema.is_err(), "exported schema accepts 65 CIDRs");
        assert!(ir.is_err(), "IR accepts 65 CIDRs");
    }

    /// #132: the exported schema must expose the PQ policy and group list, and
    /// every advertised value must be accepted by the real parser (no schema /
    /// parser drift).
    #[test]
    fn schema_exposes_pqc_and_groups_matching_the_parser() {
        let schema = ir_json_schema();
        let tls = &schema["definitions"]["server"]["properties"]["tls"]["properties"];
        let pqc = tls["pqc"]["enum"].as_array().expect("pqc enum");
        assert_eq!(
            pqc.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>(),
            vec!["off", "prefer", "require"]
        );
        let groups = tls["groups"]["items"]["enum"]
            .as_array()
            .expect("groups enum");
        let advertised: Vec<&str> = groups.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(advertised.len(), 7);
        for name in &advertised {
            assert!(
                exyonq_config_ir::canonical_tls_group(name).is_some(),
                "schema advertises {name:?} but the parser rejects it"
            );
        }
        // Every mode the schema advertises is accepted by the parser.
        for mode in ["off", "prefer", "require"] {
            let extra = if mode == "require" {
                format!("pqc = \"{mode}\"\nprotocols = [\"TLSv1.3\"]")
            } else {
                format!("pqc = \"{mode}\"")
            };
            let toml = format!(
                "config_version = 1\n[[server]]\nlisten = \"127.0.0.1:8443\"\n\
                 routes = [\"r\"]\n[server.tls]\ncert = \"/tmp/c.pem\"\nkey = \"/tmp/k.pem\"\n\
                 {extra}\n[[route]]\nname = \"r\"\nmatch = {{ path = \"/\" }}\n\
                 redirect = {{ status = 301, location = \"https://example/\" }}\n"
            );
            exyonq_config_ir::AppConfig::parse_str(&toml)
                .unwrap_or_else(|err| panic!("schema mode {mode:?} rejected: {err}"));
        }
    }

    #[test]
    fn migrate_v1_to_v2_bumps_version() {
        let input = include_str!("../../../tests/fixtures/minimal.toml");
        let out = migrate_v1_to_v2_toml(input).unwrap();
        assert!(out.starts_with("config_version = 2"));
    }

    #[test]
    fn render_keeps_nondefault_passive_fields() {
        // NG-08/F6: passive-health params must survive render — a tuned
        // endpoint must not collapse into the `target` shorthand.
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
endpoints = [
    { address = "10.0.0.2", port = 8080, max_fails = 3, fail_timeout_ms = 5_000, slow_start_ms = 30_000 },
]
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(
            out.contains("max_fails = 3"),
            "render must emit max_fails: {out}"
        );
        assert!(out.contains("fail_timeout_ms = 5000"));
        assert!(out.contains("slow_start_ms = 30000"));
        assert!(
            !out.contains("target = "),
            "tuned endpoint must not render as target sugar"
        );
        // Round-trip: the rendered TOML re-parses with the same values.
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        let ep = &cfg2.upstreams["b"].endpoint_set.endpoints()[0];
        assert_eq!(ep.max_fails, 3);
        assert_eq!(ep.fail_timeout_ms, 5_000);
        assert_eq!(ep.slow_start_ms, 30_000);
    }

    #[test]
    fn render_keeps_route_request_body_limit() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
max_request_body_bytes = 2097152
[[upstream]]
name = "b"
target = "http://127.0.0.1:9000"
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(
            out.contains("max_request_body_bytes = 2097152"),
            "render must emit the route body limit: {out}"
        );
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        assert_eq!(cfg2.routes[0].max_request_body_bytes, Some(2_097_152));
    }

    #[test]
    fn render_keeps_failover_policy() {
        // NG-08 audit N2: failover_policy must survive render — silently
        // dropping it turns "none" back into the default banded failover.
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
failover_policy = "none"
target = "http://10.0.0.2:8080"
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(
            out.contains("failover_policy = \"none\""),
            "render must emit failover_policy: {out}"
        );
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        assert_eq!(
            cfg2.upstreams["b"].failover_policy,
            exyonq_config_ir::EndpointFailoverPolicy::None
        );
    }

    #[test]
    fn render_keeps_health_expect_fields() {
        // NG-10: expect_* must round-trip through render (migrator path).
        let input = r#"
config_version = 2
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
health_check = { enabled = true, interval_ms = 500, timeout_ms = 200, path = "/health", healthy_threshold = 1, unhealthy_threshold = 2, expect_status = [200, 204], expect_body = "READY", expect_header = "X-Health: pass" }
endpoints = [ { address = "10.0.0.2", port = 8080 } ]
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        let hc = &cfg2.upstreams["b"].health_check;
        assert_eq!(hc.expect_status, vec![200, 204]);
        assert_eq!(hc.expect_body.as_deref(), Some("READY"));
        assert_eq!(hc.expect_header.as_deref(), Some("X-Health: pass"));
    }

    #[test]
    fn render_keeps_route_access() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/srv"
access = { allow = ["10.0.0.0/8"], deny = ["10.1.0.0/16"], methods = ["GET"], schedule = { days = ["mon"], start = "22:00", end = "02:00" } }
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(out.contains("access = {"), "access preserved: {out}");
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        let access = cfg2.routes[0].access.as_ref().expect("access roundtrip");
        assert_eq!(access.allow, vec!["10.0.0.0/8"]);
        assert_eq!(access.deny, vec!["10.1.0.0/16"]);
        assert_eq!(access.methods, vec!["GET"]);
        let schedule = access.schedule.as_ref().expect("schedule roundtrip");
        assert_eq!(schedule.days, vec!["mon"]);
        assert_eq!(schedule.start, "22:00");
        assert_eq!(schedule.end, "02:00");
    }

    #[test]
    fn render_keeps_route_access_rules() {
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
root = "/srv"
access = { rules = [{ effect = "deny", source = "10.1.0.0/16" }, { effect = "allow", source = "10.0.0.0/8" }, { effect = "allow", source = "all" }] }
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(out.contains("rules = ["));
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        let rules = &cfg2.routes[0]
            .access
            .as_ref()
            .expect("access roundtrip")
            .rules;
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].source, "10.1.0.0/16");
        assert_eq!(rules[1].source, "10.0.0.0/8");
        assert_eq!(rules[2].source, "all");
    }

    #[test]
    fn render_keeps_explicit_endpoint_id() {
        // NG-08 audit N3: a custom endpoint id must not collapse into the
        // `target` shorthand — re-parse would mint a deterministic id and
        // silently change endpoint identity (fingerprints, cookie pins).
        let input = r#"
config_version = 1
[[server]]
listen = "127.0.0.1:8080"
routes = ["r"]
[[route]]
name = "r"
match = { path = "/" }
upstream = "b"
[[upstream]]
name = "b"
endpoints = [
    { id = "web1", address = "10.0.0.2", port = 8080 },
]
"#;
        let cfg = exyonq_config_ir::AppConfig::parse_str(input).unwrap();
        let out = render_toml(&cfg).unwrap();
        assert!(
            !out.contains("target = "),
            "custom-id endpoint must not render as target sugar: {out}"
        );
        assert!(out.contains("id = \"web1\""), "custom id preserved: {out}");
        let cfg2 = exyonq_config_ir::AppConfig::parse_str(&out).unwrap();
        assert_eq!(
            cfg2.upstreams["b"].endpoint_set.endpoints()[0]
                .endpoint_id
                .as_str(),
            "web1"
        );
    }
}
