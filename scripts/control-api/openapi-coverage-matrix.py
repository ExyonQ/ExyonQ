#!/usr/bin/env python3
"""ADM-07: render the operation -> OpenAPI -> client -> CLI coverage matrix."""
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "docs/control-api/openapi-v2.json"

# operation -> (typed client method, exyonqctl admin command or "—")
CLIENT = {
    ("GET", "/api/v1/live"): ("live", "—"),
    ("GET", "/api/v1/health"): ("health", "admin health"),
    ("GET", "/api/v1/stats"): ("stats", "—"),
    ("GET", "/api/v1/capabilities"): ("capabilities", "admin capabilities"),
    ("GET", "/api/v1/version"): ("version", "admin version"),
    ("GET", "/api/v1/openapi.json"): ("openapi", "admin openapi"),
    ("GET", "/api/v1/config/revision"): ("config_revision", "admin config revision"),
    ("GET", "/api/v1/config"): ("config", "admin config get"),
    ("POST", "/api/v1/config/validate"): ("validate_config", "admin config validate"),
    ("POST", "/api/v1/config/apply"): ("apply_config", "admin config apply"),
    ("POST", "/api/v1/config/rollback"): ("rollback_config", "admin config rollback"),
    ("POST", "/api/v1/reload"): ("reload", "admin reload"),
    ("POST", "/api/v1/drain"): ("drain", "admin drain"),
    ("POST", "/api/v1/shutdown"): ("shutdown", "admin shutdown"),
    ("GET", "/api/v1/config/vhosts"): ("list_vhosts", "admin vhosts list"),
    ("POST", "/api/v1/config/vhosts"): ("create_vhost", "admin vhosts create"),
    ("GET", "/api/v1/config/vhosts/{domain}"): ("get_vhost", "admin vhosts get"),
    ("PATCH", "/api/v1/config/vhosts/{domain}"): ("patch_vhost", "admin vhosts patch"),
    ("DELETE", "/api/v1/config/vhosts/{domain}"): ("delete_vhost", "admin vhosts delete"),
    ("GET", "/api/v2/jobs/{id}"): ("job", "admin jobs get/wait"),
    ("POST", "/api/v2/jobs/{id}/cancel"): ("cancel_job", "admin jobs cancel"),
    ("GET", "/api/v2/tokens"): ("list_tokens", "admin tokens list"),
    ("POST", "/api/v2/tokens"): ("create_token", "admin tokens create"),
    ("DELETE", "/api/v2/tokens/{id}"): ("revoke_token", "admin tokens revoke"),
    ("POST", "/api/v2/tokens/{id}/rotate"): ("rotate_token", "admin tokens rotate"),
    ("GET", "/api/v2/audit"): ("audit", "admin audit"),
    ("GET", "/api/v2/audit/export"): ("audit_export", "admin audit --export"),
    ("GET", "/api/v1/logs"): ("logs", "admin logs"),
    ("GET", "/api/v1/logs/stream"): ("stream_logs", "admin stream logs"),
    ("GET", "/api/v2/events/stream"): ("stream_events", "admin stream events"),
    ("GET", "/api/v1/metrics"): ("metrics", "admin metrics"),
    ("GET", "/api/v1/backups"): ("list_backups", "admin backups list"),
    ("POST", "/api/v1/backups"): ("create_backup", "admin backups create"),
    ("GET", "/api/v1/backups/{id}"): ("get_backup", "admin backups get"),
    ("POST", "/api/v1/backups/{id}/verify"): ("verify_backup", "admin backups verify"),
    ("POST", "/api/v1/backups/{id}/restore"): ("restore_backup", "admin backups restore"),
    ("DELETE", "/api/v1/backups/{id}"): ("delete_backup", "admin backups delete"),
    ("GET", "/api/v1/tls/certificates"): ("list_certificates", "admin certificates list"),
    ("POST", "/api/v1/tls/certificates"): ("import_certificate", "admin certificates import"),
    ("POST", "/api/v1/tls/acme/issue"): ("issue_acme", "admin certificates acme-issue"),
    ("POST", "/api/v1/tls/certificates/{id}/renew"): ("renew_certificate", "admin certificates renew"),
    ("POST", "/api/v1/tls/certificates/{id}/revoke"): ("revoke_certificate", "admin certificates revoke"),
    ("GET", "/api/v1/upstreams"): ("list_upstreams", "admin upstreams list"),
    ("GET", "/api/v1/upstreams/{name}"): ("get_upstream", "admin upstreams get"),
    ("PATCH", "/api/v1/upstreams/{name}/members/{id}"): ("patch_upstream_member", "admin upstreams set"),
    ("POST", "/api/v1/cache/purge"): ("purge_cache", "admin cache purge"),
    ("GET", "/api/v2/webhooks"): ("list_webhooks", "admin webhooks list"),
    ("POST", "/api/v2/webhooks"): ("create_webhook", "admin webhooks create"),
    ("DELETE", "/api/v2/webhooks/{id}"): ("delete_webhook", "admin webhooks delete"),
    ("GET", "/api/v2/webhooks/{id}/deliveries"): ("webhook_deliveries", "admin webhooks deliveries"),
    ("POST", "/api/v2/webhooks/{id}/deliveries/{delivery_id}/retry"): ("retry_webhook_delivery", "admin webhooks retry"),
}
# HEAD mirrors of GET handlers; the generic AdminClient::head helper is the
# client entry point and no dedicated CLI command is needed.
for _head_path in [
    "/api/v1/live", "/api/v1/health", "/api/v1/stats", "/api/v1/capabilities",
    "/api/v1/version", "/api/v1/openapi.json", "/api/v1/config/revision",
    "/api/v1/config", "/api/v1/config/vhosts", "/api/v1/config/vhosts/{domain}",
    "/api/v1/tls/certificates", "/api/v1/metrics", "/api/v1/upstreams",
    "/api/v1/upstreams/{name}", "/api/v1/logs", "/api/v2/webhooks",
    "/api/v2/webhooks/{id}/deliveries", "/api/v1/backups", "/api/v1/backups/{id}",
    "/api/v2/tokens", "/api/v2/audit", "/api/v2/audit/export", "/api/v2/jobs/{id}",
]:
    CLIENT[("HEAD", _head_path)] = ("head", "—")
METHODS = {"get", "post", "put", "patch", "delete", "head"}


def main() -> int:
    doc = json.loads(ARTIFACT.read_text())
    actual = set()
    for path, item in doc.get("paths", {}).items():
        for method in item:
            if method.lower() in METHODS:
                actual.add((method.upper(), path))
    declared = set(CLIENT)
    if actual != declared:
        print("COVERAGE_MATRIX=FAIL")
        print("missing from matrix:", sorted(actual - declared))
        print("extra in matrix:", sorted(declared - actual))
        return 1
    print("| Método | Ruta | Cliente Rust `v2::AdminClient` | `exyonqctl admin` |")
    print("|---|---|---|---|")
    for method, path in sorted(actual, key=lambda item: (item[1], item[0])):
        client, cli = CLIENT[(method, path)]
        print(f"| {method} | `{path}` | `{client}` | {cli if cli == '—' else '`' + cli + '`'} |")
    print(f"\nTotal: **{len(actual)} operaciones / {len(doc.get('paths', {}))} paths**. "
          "Todas las operaciones tienen método y ruta en OpenAPI y en el cliente; "
          "las celdas `—` son operaciones sin comando CLI dedicado (siguen disponibles en el cliente). "
          "Las 23 operaciones `HEAD` son espejos de transporte de su `GET` y usan `AdminClient::head`.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
