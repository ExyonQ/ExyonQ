#!/usr/bin/env bash
# Materialize the two patched crates required by the 0.9.4 s2n-only build from
# their pinned crates.io distributions plus auditable local patches.
# No untracked vendor directory from a developer station is required.
# Usage: vendor-third-party.sh [output-dir]   (default: <repo>/third_party)
set -euo pipefail
LC_ALL=C
export LC_ALL

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PATCH_DIR="$SCRIPT_DIR/vendor-patches"
OUT="${1:-$ROOT/third_party}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/exyonq-vendor.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

die() { echo "ERROR: $*" >&2; exit 1; }
for tool in curl tar patch; do command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"; done
if command -v sha256sum >/dev/null 2>&1; then
  sha256_check() { sha256sum -c -; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_check() { shasum -a 256 -c -; }
else
  die "sha256sum or shasum is required"
fi

# Pinned crates.io identities (sha256 equals the crates.io sparse-index cksum).
materialize() {
  local name="$1" version="$2" sha="$3"
  local crate="$TMP/${name}-${version}.crate"
  echo "FETCH ${name} ${version} sha256=${sha}"
  curl -fsSL --retry 3 --retry-delay 2 -o "$crate" \
    "https://static.crates.io/crates/${name}/${name}-${version}.crate"
  echo "${sha}  ${crate}" | sha256_check
  tar -xzf "$crate" -C "$TMP"
  [[ -d "$TMP/${name}-${version}" ]] || die "crate archive layout unexpected for ${name}-${version}"
  rm -rf "$OUT/$name"
  mkdir -p "$OUT"
  mv "$TMP/${name}-${version}" "$OUT/$name"
  patch --batch --forward --no-backup-if-mismatch -p1 -d "$OUT/$name" \
    < "$PATCH_DIR/${name}-${version}.patch"
  rm -f "$OUT/$name/.cargo-ok"
}

mkdir -p "$OUT"
materialize rustls-openssl 0.4.2 ddabe409dbf2e374bae07c4b8cc90dbb890de5a47890312c46951661eb78760c
materialize s2n-quic-rustls 0.93.0 a158c4876e8c9501a5b184fe9c3f9da443c8e1656395f6835161f5d1ef0eb950

# The result must be byte-identical to the reviewed vendor manifest.
(cd "$OUT" && sha256_check < "$PATCH_DIR/files.sha256")

echo "VENDOR_THIRD_PARTY=OK out=${OUT}"
