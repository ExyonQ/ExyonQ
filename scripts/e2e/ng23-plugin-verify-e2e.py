#!/usr/bin/env python3
"""NG-23 evidence: offline signed-plugin verification with the real `exyonqctl`.

The script generates ephemeral Ed25519 keys with `cryptography`, signs the
canonical artifact statement from ADR-092, writes real `plugin.toml` manifests
and trust stores, and runs the built `exyonqctl plugin verify` binary against
them. Every accept and every fail-closed rejection is asserted from the process
exit code and the message, including tampered wasm, tampered manifest, unknown
key, revoked key, foreign ABI, traversal path, malformed trust store and
uppercase digest normalisation.

No key material is written outside the temporary directory.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CTL = os.environ.get("EXYONQCTL_BIN", os.path.join(ROOT, "target/debug/exyonqctl"))
WORK = tempfile.mkdtemp(prefix="exyonq-ng23-verify-")
ABI = "exyonq:plugin@0.1.0"
WASM = b"\x00asm\x01\x00\x00\x00"  # valid empty wasm module
CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}".rstrip())


def statement(name, wasm, sha256, abi):
    """ADR-092 canonical statement; lengths are UTF-8 byte lengths."""
    out = b"exyonq-plugin-artifact/v1\n"
    for label, value in (("name", name), ("wasm", wasm), ("sha256", sha256), ("abi", abi)):
        raw = value.encode("utf-8")
        out += label.encode() + b" " + str(len(raw)).encode() + b":" + raw + b"\n"
    return out


def make_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, public.hex()


def sign(private, payload):
    return private.sign(payload).hex()


def artifact(
    directory,
    *,
    name="blocker",
    wasm=WASM,
    abi=ABI,
    key_id="e2e-key",
    private=None,
    signature=None,
    manifest_sha=None,
    wasm_name="blocker.wasm",
    write_manifest=True,
):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, wasm_name), "wb") as handle:
        handle.write(wasm)
    observed = hashlib.sha256(wasm).hexdigest()
    sha = manifest_sha if manifest_sha is not None else observed
    if signature is None:
        signature = sign(private, statement(name, wasm_name, observed, abi))
    if write_manifest:
        lines = [
            "[plugin]",
            f'name = "{name}"',
            f'wasm = "{wasm_name}"',
            f'sha256 = "{sha}"',
            f'abi = "{abi}"',
        ]
        if key_id is not None:
            lines.append(f'key_id = "{key_id}"')
        if signature is not None:
            lines.append(f'signature = "{signature}"')
        with open(os.path.join(directory, "plugin.toml"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return directory


def trust_store(path, keys, revoked=()):
    lines = []
    if revoked:
        rendered = ", ".join(f'"{item}"' for item in revoked)
        lines.append(f"revoked = [{rendered}]")
        lines.append("")
    for key_id, public_hex in keys:
        lines += ["[[key]]", f'id = "{key_id}"', f'public_key = "{public_hex}"', ""]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return path


def run(artifact_dir, trust):
    return subprocess.run(
        [CTL, "plugin", "verify", artifact_dir, "--trust", trust],
        capture_output=True,
        text=True,
        timeout=60,
    )


def expect(label, result, expected_exit, needle):
    text = (result.stdout + result.stderr).lower()
    ok = result.returncode == expected_exit and needle.lower() in text
    check(label, ok, f"exit={result.returncode} needle={needle!r}")
    if not ok:
        print(f"  stdout: {result.stdout.strip()[:300]}")
        print(f"  stderr: {result.stderr.strip()[:300]}")


def main():
    if not os.access(CTL, os.X_OK):
        print(f"NG23_PLUGIN_VERIFY_E2E=NOT_EXECUTED reason=missing_binary path={CTL}")
        return 3
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
    except ImportError:
        print("NG23_PLUGIN_VERIFY_E2E=NOT_EXECUTED reason=missing_python_cryptography")
        return 3

    private, public = make_key()
    other_private, other_public = make_key()
    trust = trust_store(os.path.join(WORK, "trust.toml"), [("e2e-key", public)])

    # 1. Valid artifact accepts and reports the identity.
    good = artifact(os.path.join(WORK, "good"), private=private, signature=None)
    result = run(good, trust)
    check("valid_exit", result.returncode == 0, f"exit={result.returncode}")
    check("valid_ok_marker", "PLUGIN_VERIFY=OK" in result.stdout, result.stdout.strip())
    check("valid_name", "name=blocker" in result.stdout, result.stdout.strip())
    check("valid_abi", f"abi={ABI}" in result.stdout, result.stdout.strip())
    check("valid_key_id", "key_id=e2e-key" in result.stdout, result.stdout.strip())
    check(
        "valid_sha",
        hashlib.sha256(WASM).hexdigest() in result.stdout,
        result.stdout.strip(),
    )

    # 2. JSON mode is machine-readable.
    result = run(good, trust)
    result = subprocess.run(
        [CTL, "plugin", "verify", good, "--trust", trust, "--json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    payload = json.loads(result.stdout) if result.returncode == 0 else {}
    check(
        "json_mode",
        result.returncode == 0 and payload.get("result") == "verified" and payload.get("name") == "blocker",
        result.stdout.strip()[:200],
    )

    # 3. Tampered wasm is refused by the digest.
    tampered = artifact(os.path.join(WORK, "tampered_wasm"), private=private)
    with open(os.path.join(tampered, "blocker.wasm"), "wb") as handle:
        handle.write(WASM + b"tamper")
    expect("tampered_wasm", run(tampered, trust), 2, "sha256 mismatch")

    # 4. Tampered manifest name is refused by the signature.
    tampered_manifest = artifact(os.path.join(WORK, "tampered_manifest"), private=private)
    with open(os.path.join(tampered_manifest, "plugin.toml"), encoding="utf-8") as handle:
        text = handle.read()
    text = text.replace('name = "blocker"', 'name = "blocker2"')
    with open(os.path.join(tampered_manifest, "plugin.toml"), "w", encoding="utf-8") as handle:
        handle.write(text)
    expect("tampered_manifest", run(tampered_manifest, trust), 2, "signature verification failed")

    # 5. Missing signature fails closed.
    unsigned = artifact(
        os.path.join(WORK, "unsigned"),
        private=private,
        signature="",
        write_manifest=True,
    )
    # Empty signature is written; rewrite without the field to model a missing one.
    with open(os.path.join(unsigned, "plugin.toml"), encoding="utf-8") as handle:
        text = handle.read()
    lines = [line for line in text.splitlines() if not line.startswith("signature =")]
    with open(os.path.join(unsigned, "plugin.toml"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    expect("missing_signature", run(unsigned, trust), 2, "no signature")

    # 6. Unknown key id.
    unknown = artifact(os.path.join(WORK, "unknown"), private=private, key_id="unknown-key")
    expect("unknown_key", run(unknown, trust), 2, "unknown signing key")

    # 7. Revoked key wins even when its public key is present.
    revoked_trust = trust_store(
        os.path.join(WORK, "trust_revoked.toml"), [("e2e-key", public)], revoked=["e2e-key"]
    )
    expect("revoked_key", run(good, revoked_trust), 2, "revoked")

    # 8. Foreign ABI.
    foreign = artifact(os.path.join(WORK, "foreign_abi"), private=private, abi="exyonq:plugin@9.9.9")
    expect("foreign_abi", run(foreign, trust), 2, "abi mismatch")

    # 9. Traversal wasm path.
    traversal = artifact(
        os.path.join(WORK, "traversal"),
        private=private,
        wasm_name="../escape.wasm",
    )
    expect("traversal", run(traversal, trust), 2, "path traversal")

    # 10. Missing manifest.
    missing = os.path.join(WORK, "missing_manifest")
    os.makedirs(missing, exist_ok=True)
    expect("missing_manifest", run(missing, trust), 2, "cannot read")

    # 11. Malformed trust store and empty trust store trust nobody.
    bad_trust = os.path.join(WORK, "trust_bad.toml")
    with open(bad_trust, "w", encoding="utf-8") as handle:
        handle.write('[[key]]\nid = "e2e-key"\npublic_key = "zz"\n')
    expect("malformed_trust", run(good, bad_trust), 2, "64 hex characters")
    empty_trust = trust_store(os.path.join(WORK, "trust_empty.toml"), [])
    expect("empty_trust", run(good, empty_trust), 2, "unknown signing key")

    # 12. Signature from a different private key under the trusted id.
    wrong = artifact(
        os.path.join(WORK, "wrong_key"),
        private=other_private,
        key_id="e2e-key",
        signature=None,
    )
    expect("wrong_private_key", run(wrong, trust), 2, "signature verification failed")

    # 13. Uppercase manifest digest still verifies (host normalises case).
    uppercase = artifact(
        os.path.join(WORK, "uppercase_digest"),
        private=private,
        manifest_sha=hashlib.sha256(WASM).hexdigest().upper(),
    )
    expect("uppercase_digest", run(uppercase, trust), 0, "plugin_verify=ok")

    # 14. A second trusted key can verify an artifact signed by it.
    two_keys = trust_store(
        os.path.join(WORK, "trust_two.toml"),
        [("e2e-key", public), ("second-key", other_public)],
    )
    second = artifact(os.path.join(WORK, "second_key"), private=other_private, key_id="second-key")
    expect("second_key", run(second, two_keys), 0, "key_id=second-key")

    failed = [name for name, ok in CHECKS if not ok]
    if failed:
        print(f"NG23_PLUGIN_VERIFY_E2E=FAIL failed={','.join(failed)}")
        return 1
    print(f"NG23_PLUGIN_VERIFY_E2E=PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(code)
