#!/usr/bin/env python3
"""ADM-07: OpenAPI drift gate.

Starts the real binary with an isolated control-API socket, fetches the runtime
OpenAPI document, and compares it with the committed artifact. The artifact is
generated from the server, never hand-edited; `--update` is the only way to
refresh it after a deliberate contract change. The comparison is semantic
(canonical JSON), so formatting does not hide a difference.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "docs/control-api/openapi-v2.json"
BIN = os.environ.get("EXYONQ_BIN", str(ROOT / "target/debug/exyonq"))


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=8)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def fetch_runtime() -> dict:
    root = Path(tempfile.mkdtemp(prefix="adm07-openapi-"))
    sock = root / "api.sock"
    state = root / "state"
    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("ok")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    cfg = root / "c.toml"
    cfg.write_text(
        "config_version = 2\n"
        "[logging]\nlevel = \"warn\"\n"
        "[control_api]\n"
        "enabled = true\n"
        f'unix_socket = "{sock}"\n'
        f'state_dir = "{state}"\n'
        "[[server]]\n"
        f'listen = "127.0.0.1:{port}"\n'
        "routes = [\"site\"]\n"
        "[[route]]\nname = \"site\"\nmatch = { path = \"/\" }\n"
        f'root = "{web}"\n'
    )
    env = dict(os.environ)
    env["EXYONQ_CONFIG"] = str(cfg)
    env["EXYONQ_CONTROL_SOCKET"] = str(root / "control.sock")
    proc = subprocess.Popen(
        [BIN, "serve", "-c", str(cfg)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(proc.stderr.read())
            if sock.exists():
                break
            time.sleep(0.1)
        token = (state / "control-api-bootstrap-token").read_text().strip()
        conn = UnixHTTP(str(sock))
        conn.request(
            "GET",
            "/api/v1/openapi.json",
            headers={"Host": "localhost", "X-ExyonQ-Server-Token": token},
        )
        response = conn.getresponse()
        body = response.read()
        conn.close()
        if response.status != 200:
            raise RuntimeError(f"OpenAPI endpoint returned {response.status}")
        return json.loads(body)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare the runtime Admin API OpenAPI contract with the committed artifact; --selftest proves the gate detects method/path and schema drift in a temporary copy."
    )
    parser.add_argument("--update", action="store_true")
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="start the real binary, mutate a temporary copy of the committed artifact, and prove each drift is detected",
    )
    args = parser.parse_args()
    runtime = fetch_runtime()
    if args.update:
        ARTIFACT.write_text(json.dumps(runtime, indent=2, sort_keys=True) + "\n")
        print(f"OPENAPI_DRIFT=UPDATED path={ARTIFACT.relative_to(ROOT)}")
        return 0
    if not ARTIFACT.exists():
        print(f"OPENAPI_DRIFT=FAIL missing {ARTIFACT.relative_to(ROOT)} (run --update)")
        return 1
    committed = json.loads(ARTIFACT.read_text())
    unresolved = [
        ("runtime", ref) for ref in dangling_refs(runtime)
    ] + [
        ("committed", ref) for ref in dangling_refs(committed)
    ]
    if unresolved:
        print("OPENAPI_DRIFT=FAIL unresolved local $refs")
        for source, ref in unresolved:
            print(f"  {source}: {ref}")
        return 1
    ok, detail = compare_documents(committed, runtime)
    if not ok:
        print("OPENAPI_DRIFT=FAIL committed artifact differs from the runtime contract")
        print(detail)
        print("Run: python3 scripts/gates/control-api-openapi-drift.py --update")
        return 1
    if args.selftest:
        return selftest(committed, runtime)
    print(f"OPENAPI_DRIFT=PASS paths={len(runtime.get('paths', {}))}")
    return 0


def operation_set(document: dict) -> set[tuple[str, str]]:
    methods = {"get", "head", "post", "put", "patch", "delete", "options", "trace"}
    out = set()
    for path, item in document.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method in item:
            if method.lower() in methods:
                out.add((method.upper(), path))
    return out


def dangling_refs(document: dict) -> list[str]:
    """Return unresolved local $ref pointers; the artifact must be self-contained."""
    refs: list[str] = []

    def walk(value, pointer: str = "") -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "$ref" and isinstance(item, str):
                    refs.append(item)
                else:
                    walk(item, pointer + "/" + str(key))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, pointer + f"/{index}")

    walk(document)
    missing: set[str] = set()
    for ref in refs:
        if not ref.startswith("#/"):
            continue
        target = document
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict) and part in target:
                target = target[part]
            else:
                missing.add(ref)
                break
    return sorted(missing)


def compare_documents(committed: dict, runtime: dict) -> tuple[bool, str]:
    """Full semantic comparison; method/path differences are reported explicitly."""
    if committed == runtime:
        return True, ""
    lines = []
    committed_ops = operation_set(committed)
    runtime_ops = operation_set(runtime)
    missing = sorted(runtime_ops - committed_ops)
    extra = sorted(committed_ops - runtime_ops)
    if missing:
        lines.append("missing from committed artifact: " + ", ".join(f"{m} {p}" for m, p in missing))
    if extra:
        lines.append("absent from runtime contract: " + ", ".join(f"{m} {p}" for m, p in extra))
    changed = sorted(
        key for key in set(committed) | set(runtime) if committed.get(key) != runtime.get(key)
    )
    if changed:
        lines.append("changed top-level sections: " + ", ".join(changed))
    if not lines:
        lines.append("semantic difference outside method/path sets")
    return False, "\n".join(lines)


def selftest(committed: dict, runtime: dict) -> int:
    """Prove the gate detects method/path and contract drift on TEMP copies.

    The committed artifact is never written. Each case loads a temporary copy
    of the committed document, applies one drift, and requires
    compare_documents() to reject it.
    """
    import copy
    import tempfile

    failures = []
    cases: list[tuple[str, object]] = []
    paths = sorted(committed.get("paths", {}))
    if not paths:
        print("OPENAPI_SELFTEST=FAIL no paths in committed artifact")
        return 1
    first = paths[0]
    first_method = next(
        (m for m in committed["paths"][first] if m.lower() in {"get", "post", "put", "patch", "delete", "head"}),
        None,
    )
    if first_method is None:
        print("OPENAPI_SELFTEST=FAIL no method in first path")
        return 1

    def removed_method(doc: dict) -> None:
        del doc["paths"][first][first_method]

    def extra_method(doc: dict) -> None:
        doc["paths"][first]["trace"] = {"responses": {"200": {"description": "temporary"}}}

    def removed_parameter(doc: dict) -> None:
        item = doc["paths"][first][first_method]
        params = item.get("parameters")
        if params:
            params.pop()
        else:
            item.setdefault("responses", {})["418"] = {"description": "temporary"}

    def changed_schema(doc: dict) -> None:
        schemas = doc.setdefault("components", {}).setdefault("schemas", {})
        schemas.setdefault("__selftest__", {})["type"] = "string"

    cases = [
        ("missing-method", removed_method),
        ("extra-method", extra_method),
        ("changed-parameter-or-response", removed_parameter),
        ("changed-schema", changed_schema),
    ]
    with tempfile.TemporaryDirectory(prefix="adm07-openapi-selftest-") as tmp:
        for name, mutate in cases:
            candidate = copy.deepcopy(committed)
            mutate(candidate)
            temporary = Path(tmp) / f"{name}.json"
            temporary.write_text(json.dumps(candidate, indent=2, sort_keys=True) + "\n")
            loaded = json.loads(temporary.read_text())
            ok, _ = compare_documents(loaded, runtime)
            if ok:
                failures.append(name)
            else:
                print(f"PASS selftest {name}: drift detected")
        # A dangling local $ref must be rejected independently of semantic equality.
        unresolved_case = copy.deepcopy(committed)
        unresolved_case.setdefault("components", {}).setdefault("schemas", {})[
            "__selftest_missing_ref__"
        ] = {"$ref": "#/components/schemas/DoesNotExist"}
        unresolved_path = Path(tmp) / "dangling-ref.json"
        unresolved_path.write_text(json.dumps(unresolved_case, indent=2, sort_keys=True) + "\n")
        unresolved_loaded = json.loads(unresolved_path.read_text())
        if not dangling_refs(unresolved_loaded):
            failures.append("dangling-ref")
        else:
            print("PASS selftest dangling-ref: drift detected")
    if failures:
        print("OPENAPI_SELFTEST=FAIL " + ",".join(failures))
        return 1
    print("OPENAPI_SELFTEST=PASS cases=5 committed_artifact_unchanged=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
