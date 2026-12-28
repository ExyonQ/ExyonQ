| Método | Ruta | Cliente Rust `v2::AdminClient` | `exyonqctl admin` |
|---|---|---|---|
| GET | `/api/v1/backups` | `list_backups` | `admin backups list` |
| HEAD | `/api/v1/backups` | `head` | — |
| POST | `/api/v1/backups` | `create_backup` | `admin backups create` |
| DELETE | `/api/v1/backups/{id}` | `delete_backup` | `admin backups delete` |
| GET | `/api/v1/backups/{id}` | `get_backup` | `admin backups get` |
| HEAD | `/api/v1/backups/{id}` | `head` | — |
| POST | `/api/v1/backups/{id}/restore` | `restore_backup` | `admin backups restore` |
| POST | `/api/v1/backups/{id}/verify` | `verify_backup` | `admin backups verify` |
| POST | `/api/v1/cache/purge` | `purge_cache` | `admin cache purge` |
| GET | `/api/v1/capabilities` | `capabilities` | `admin capabilities` |
| HEAD | `/api/v1/capabilities` | `head` | — |
| GET | `/api/v1/config` | `config` | `admin config get` |
| HEAD | `/api/v1/config` | `head` | — |
| POST | `/api/v1/config/apply` | `apply_config` | `admin config apply` |
| GET | `/api/v1/config/revision` | `config_revision` | `admin config revision` |
| HEAD | `/api/v1/config/revision` | `head` | — |
| POST | `/api/v1/config/rollback` | `rollback_config` | `admin config rollback` |
| POST | `/api/v1/config/validate` | `validate_config` | `admin config validate` |
| GET | `/api/v1/config/vhosts` | `list_vhosts` | `admin vhosts list` |
| HEAD | `/api/v1/config/vhosts` | `head` | — |
| POST | `/api/v1/config/vhosts` | `create_vhost` | `admin vhosts create` |
| DELETE | `/api/v1/config/vhosts/{domain}` | `delete_vhost` | `admin vhosts delete` |
| GET | `/api/v1/config/vhosts/{domain}` | `get_vhost` | `admin vhosts get` |
| HEAD | `/api/v1/config/vhosts/{domain}` | `head` | — |
| PATCH | `/api/v1/config/vhosts/{domain}` | `patch_vhost` | `admin vhosts patch` |
| POST | `/api/v1/drain` | `drain` | `admin drain` |
| GET | `/api/v1/health` | `health` | `admin health` |
| HEAD | `/api/v1/health` | `head` | — |
| GET | `/api/v1/live` | `live` | — |
| HEAD | `/api/v1/live` | `head` | — |
| GET | `/api/v1/logs` | `logs` | `admin logs` |
| HEAD | `/api/v1/logs` | `head` | — |
| GET | `/api/v1/logs/stream` | `stream_logs` | `admin stream logs` |
| GET | `/api/v1/metrics` | `metrics` | `admin metrics` |
| HEAD | `/api/v1/metrics` | `head` | — |
| GET | `/api/v1/openapi.json` | `openapi` | `admin openapi` |
| HEAD | `/api/v1/openapi.json` | `head` | — |
| POST | `/api/v1/reload` | `reload` | `admin reload` |
| POST | `/api/v1/shutdown` | `shutdown` | `admin shutdown` |
| GET | `/api/v1/stats` | `stats` | — |
| HEAD | `/api/v1/stats` | `head` | — |
| POST | `/api/v1/tls/acme/issue` | `issue_acme` | `admin certificates acme-issue` |
| GET | `/api/v1/tls/certificates` | `list_certificates` | `admin certificates list` |
| HEAD | `/api/v1/tls/certificates` | `head` | — |
| POST | `/api/v1/tls/certificates` | `import_certificate` | `admin certificates import` |
| POST | `/api/v1/tls/certificates/{id}/renew` | `renew_certificate` | `admin certificates renew` |
| POST | `/api/v1/tls/certificates/{id}/revoke` | `revoke_certificate` | `admin certificates revoke` |
| GET | `/api/v1/upstreams` | `list_upstreams` | `admin upstreams list` |
| HEAD | `/api/v1/upstreams` | `head` | — |
| GET | `/api/v1/upstreams/{name}` | `get_upstream` | `admin upstreams get` |
| HEAD | `/api/v1/upstreams/{name}` | `head` | — |
| PATCH | `/api/v1/upstreams/{name}/members/{id}` | `patch_upstream_member` | `admin upstreams set` |
| GET | `/api/v1/version` | `version` | `admin version` |
| HEAD | `/api/v1/version` | `head` | — |
| GET | `/api/v2/audit` | `audit` | `admin audit` |
| HEAD | `/api/v2/audit` | `head` | — |
| GET | `/api/v2/audit/export` | `audit_export` | `admin audit --export` |
| HEAD | `/api/v2/audit/export` | `head` | — |
| GET | `/api/v2/events/stream` | `stream_events` | `admin stream events` |
| GET | `/api/v2/jobs/{id}` | `job` | `admin jobs get/wait` |
| HEAD | `/api/v2/jobs/{id}` | `head` | — |
| POST | `/api/v2/jobs/{id}/cancel` | `cancel_job` | `admin jobs cancel` |
| GET | `/api/v2/tokens` | `list_tokens` | `admin tokens list` |
| HEAD | `/api/v2/tokens` | `head` | — |
| POST | `/api/v2/tokens` | `create_token` | `admin tokens create` |
| DELETE | `/api/v2/tokens/{id}` | `revoke_token` | `admin tokens revoke` |
| POST | `/api/v2/tokens/{id}/rotate` | `rotate_token` | `admin tokens rotate` |
| GET | `/api/v2/webhooks` | `list_webhooks` | `admin webhooks list` |
| HEAD | `/api/v2/webhooks` | `head` | — |
| POST | `/api/v2/webhooks` | `create_webhook` | `admin webhooks create` |
| DELETE | `/api/v2/webhooks/{id}` | `delete_webhook` | `admin webhooks delete` |
| GET | `/api/v2/webhooks/{id}/deliveries` | `webhook_deliveries` | `admin webhooks deliveries` |
| HEAD | `/api/v2/webhooks/{id}/deliveries` | `head` | — |
| POST | `/api/v2/webhooks/{id}/deliveries/{delivery_id}/retry` | `retry_webhook_delivery` | `admin webhooks retry` |

Total: **74 operaciones / 43 paths**. Todas las operaciones tienen método y ruta en OpenAPI y en el cliente; las celdas `—` son operaciones sin comando CLI dedicado (siguen disponibles en el cliente). Las 23 operaciones `HEAD` son espejos de transporte de su `GET` y usan `AdminClient::head`.
