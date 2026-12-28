#!/usr/bin/env python3
"""ADM-04 failure and concurrency E2E: reload rejection and two activations."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("adm04", HERE / "adm04-certificates-e2e.py")
adm04 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adm04)
BIN = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("EXYONQ_BIN", "target/debug/exyonq")
check = adm04.check


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="adm04-failure-"))
    adm04.make_ca(root)
    cert1, key1 = adm04.make_leaf(root, "leaf1", 4001)
    cert2, key2 = adm04.make_leaf(root, "leaf2", 4002)
    cert3, key3 = adm04.make_leaf(root, "leaf3", 4003)
    port = adm04.free_port()
    cfg = adm04.write_config(root, port, cert1, key1)
    env = dict(os.environ)
    env.update({
        "EXYONQ_CONFIG": str(cfg),
        "EXYONQ_CONTROL_SOCKET": str(root / "control.sock"),
        "EXYONQ_CACHE_PURGE_SOCKET": str(root / "purge.sock"),
        "EXYONQ_CONTROL_API_TEST_HOLD": "after_config_write",
        "EXYONQ_CONTROL_API_TEST_HOLD_DIR": str(root),
        "EXYONQ_CONTROL_API_TEST_HOLD_MS": "3000",
    })
    proc = subprocess.Popen([BIN, "serve", "-c", str(cfg)], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    sock = root / "api.sock"
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not sock.exists():
            if proc.poll() is not None:
                raise RuntimeError(proc.stderr.read())
            time.sleep(0.1)
        admin = (root / "state" / "control-api-bootstrap-token").read_text().strip()
        conn = adm04.UnixHTTP(str(sock))
        status, headers, _ = adm04.request(conn, "GET", "/api/v1/config/revision", admin)
        etag = headers["etag"]
        check("failure lab starts on old certificate",
              adm04.served_fingerprint(port, root / "ca.pem") == adm04.pem_fingerprint(cert1))

        result: dict[str, object] = {}

        def activate(cert: Path, key: Path) -> None:
            try:
                c = adm04.UnixHTTP(str(sock), timeout=20)
                result["response"] = adm04.request(
                    c, "POST", "/api/v1/tls/certificates", admin,
                    {"cert_pem": cert.read_text(), "key_pem": key.read_text(),
                     "domains": ["localhost"], "activate_server": 0, "health_gate": True},
                    {"If-Match": etag},
                )
            except Exception as exc:  # noqa: BLE001 - record the transport failure
                result["error"] = repr(exc)

        thread = threading.Thread(target=activate, args=(cert2, key2))
        thread.start()
        hold = root / "hold-after_config_write"
        for _ in range(100):
            if hold.exists():
                break
            time.sleep(0.05)
        check("activation reached reload hold", hold.exists())
        fp2 = adm04.pem_fingerprint(cert2)
        (root / "state" / "certificates" / f"{fp2}.pem").write_text("corrupt certificate\n")
        thread.join(25)
        status = result.get("response", (0, {}, b""))[0]
        check("corrupt reload rejected activation", status != 200 and status != 202, str(status))
        check("reload rejection restored old certificate",
              adm04.served_fingerprint(port, root / "ca.pem") == adm04.pem_fingerprint(cert1))
        status, _, body = adm04.request(conn, "GET", "/api/v1/config/revision", admin)
        check("reload rejection did not advance revision", status == 200 and json.loads(body)["revision"] == 0, body[:80].decode())

        # Restore the valid imported material, then race two activations with
        # the same If-Match. Exactly one transaction may commit.
        (root / "state" / "certificates" / f"{fp2}.pem").write_text(cert2.read_text())
        results: list[int] = []
        lock = threading.Lock()

        def race(cert: Path, key: Path) -> None:
            try:
                c = adm04.UnixHTTP(str(sock), timeout=25)
                s, _, _ = adm04.request(c, "POST", "/api/v1/tls/certificates", admin,
                                        {"cert_pem": cert.read_text(), "key_pem": key.read_text(),
                                         "domains": ["localhost"], "activate_server": 0,
                                         "health_gate": False},
                                        {"If-Match": etag})
            except Exception:  # noqa: BLE001 - a transport failure is not success
                s = 0
            with lock:
                results.append(s)

        threads = [threading.Thread(target=race, args=(cert2, key2)),
                   threading.Thread(target=race, args=(cert3, key3))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        check("one concurrent activation commits", sorted(results) == [200, 412], str(results))
        check("concurrent winner is served",
              adm04.served_fingerprint(port, root / "ca.pem") in
              (adm04.pem_fingerprint(cert2), adm04.pem_fingerprint(cert3)))
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(root, ignore_errors=True)
    failed = [name for name, ok in adm04.CHECKS if not ok]
    print(f"ADM04_CERT_FAILURE_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm04.CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
