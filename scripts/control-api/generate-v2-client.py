#!/usr/bin/env python3
"""Generate the production Admin API v2 client from the committed OpenAPI artifact.

Pinned generator: openapi-to-rust 0.12.1. The generated operation client and
models are the production wire layer; the deterministic adapter in
`patches/v2-client-transport.py` adds the transport hook and exposes the
NDJSON export body. Run from the repository root:

  python3 scripts/control-api/generate-v2-client.py --update
  python3 scripts/control-api/generate-v2-client.py --check

`--check` regenerates into a temporary directory, applies the same adapter,
and fails if any committed generated file, manifest field or contract hash is
stale. It does not edit the tree.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "scripts/control-api/openapi-to-rust-v2.toml"
SPEC = ROOT / "docs/control-api/openapi-v2.json"
OUT_DIR = ROOT / "crates/exyonq-control-api-client/src/generated_v2"
MANIFEST = ROOT / "scripts/control-api/openapi-v2-client.manifest.json"
PATCH = ROOT / "scripts/control-api/patches/v2-client-transport.py"
GENERATOR = "openapi-to-rust"
GENERATOR_VERSION = "0.12.1"
FILES = ("mod.rs", "client.rs", "types.rs")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_patch():
    spec = importlib.util.spec_from_file_location("v2_client_transport_patch", PATCH)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load transport adapter")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_generator() -> str:
    try:
        result = subprocess.run(
            [GENERATOR, "--version"], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError) as err:
        raise SystemExit(
            f"cannot run pinned {GENERATOR} {GENERATOR_VERSION}: {err}"
        )
    version = result.stdout.strip()
    if version != f"{GENERATOR} {GENERATOR_VERSION}":
        raise SystemExit(
            f"unsupported generator version `{version}`; pinned {GENERATOR} {GENERATOR_VERSION}"
        )
    return version


def generate_into(destination: Path) -> dict:
    """Run the pinned generator into destination, apply the adapter, return manifest."""
    generator_version = check_generator()
    config_text = CONFIG.read_text()
    output_line = (
        'output_dir = "../../crates/exyonq-control-api-client/src/generated_v2"'
    )
    if config_text.count(output_line) != 1:
        raise SystemExit("config output_dir changed; update generate-v2-client.py")
    temp_config = ROOT / "scripts/control-api/.openapi-to-rust.generated.toml"
    temp_config.write_text(config_text.replace(output_line, f'output_dir = "{destination}"'))
    try:
        subprocess.run(
            [GENERATOR, "generate", "-c", str(temp_config), "--quiet"],
            cwd=ROOT,
            check=True,
        )
    except subprocess.CalledProcessError as err:
        raise SystemExit(f"generator failed: {err}")
    finally:
        temp_config.unlink(missing_ok=True)
    required = destination / "REQUIRED_DEPS.toml"
    required.unlink(missing_ok=True)
    patch = load_patch()
    for name in ("client.rs", "types.rs", "mod.rs"):
        path = destination / name
        if not path.exists():
            raise SystemExit(f"generator did not write {name}")
        source = path.read_text()
        if name == "client.rs":
            source = patch.patch(source)
        source = source.replace(
            "Source OpenAPI document: ../../docs/control-api/openapi-v2.json",
            "Source OpenAPI document: docs/control-api/openapi-v2.json",
        )
        forbidden = [token for token in ("/Volumes/", "/Users/", "/private/", "/tmp/") if token in source]
        if forbidden:
            raise SystemExit(f"generated {name} contains local absolute path fragment: {forbidden}")
        path.write_text(source)
    client_source = (destination / "client.rs").read_text()
    operations = re.findall(r"^    pub async fn (\w+)\(", client_source, re.MULTILINE)
    head = [name for name in operations if name.startswith("head_")]
    if len(operations) != 74 or len(head) != 23:
        raise SystemExit(
            f"unexpected generated operation inventory: total={len(operations)} head={len(head)}"
        )
    try:
        rustfmt = subprocess.run(
            ["rustfmt", "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()
        subprocess.run(
            ["rustfmt", "--edition", "2021", "--emit", "files", *[str(destination / name) for name in FILES]],
            cwd=ROOT,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as err:
        raise SystemExit(f"rustfmt failed on generated client: {err}")
    files = {name: sha256_file(destination / name) for name in FILES}
    return {
        "generator": GENERATOR,
        "generator_version": generator_version,
        "openapi_spec": "docs/control-api/openapi-v2.json",
        "openapi_sha256": sha256_file(SPEC),
        "config": "scripts/control-api/openapi-to-rust-v2.toml",
        "config_sha256": sha256_file(CONFIG),
        "adapter": "scripts/control-api/patches/v2-client-transport.py",
        "adapter_sha256": sha256_file(PATCH),
        "rustfmt_version": rustfmt,
        "operations": len(operations),
        "head_operations": len(head),
        "business_operations": len(operations) - len(head),
        "files": files,
    }


def serialize_manifest(manifest: dict) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="regenerate checked-in client")
    mode.add_argument("--check", action="store_true", help="verify generated client is current")
    args = parser.parse_args()
    if not args.update and not args.check:
        parser.error("use --update or --check")
    with tempfile.TemporaryDirectory(prefix="exyonq-generated-v2-") as tmp:
        temp_out = Path(tmp) / "generated"
        temp_out.mkdir()
        manifest = generate_into(temp_out)
        expected_manifest = serialize_manifest(manifest)
        if args.check:
            errors = []
            for name in FILES:
                committed = OUT_DIR / name
                if not committed.exists():
                    errors.append(f"missing generated file {committed.relative_to(ROOT)}")
                elif committed.read_bytes() != (temp_out / name).read_bytes():
                    errors.append(f"stale generated file {committed.relative_to(ROOT)}")
            extra = sorted(
                path.name for path in OUT_DIR.glob("*.rs") if path.name not in FILES
            ) if OUT_DIR.exists() else []
            if extra:
                errors.append(f"unexpected generated files: {extra}")
            if not MANIFEST.exists():
                errors.append("missing generated client manifest")
            elif MANIFEST.read_text() != expected_manifest:
                errors.append("generated client manifest is stale")
            if errors:
                print("GENERATED_CLIENT_CHECK=FAIL")
                for error in errors:
                    print(f"  {error}")
                return 1
            print(
                "GENERATED_CLIENT_CHECK=PASS "
                f"operations={manifest['operations']} files={len(manifest['files'])} "
                f"spec={manifest['openapi_sha256'][:12]}"
            )
            return 0
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        for stale in OUT_DIR.glob("*.rs"):
            if stale.name not in FILES:
                stale.unlink()
        for name in FILES:
            shutil.copyfile(temp_out / name, OUT_DIR / name)
        MANIFEST.write_text(expected_manifest)
        print(
            "GENERATED_CLIENT_UPDATED "
            f"operations={manifest['operations']} head={manifest['head_operations']} "
            f"business={manifest['business_operations']} spec={manifest['openapi_sha256'][:12]}"
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
