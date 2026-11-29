#!/usr/bin/env bash
# WIT_CONTRACT_GATE — NG-23: the WASM plugin interface is a versioned contract.
#
# `wasm/wit/exyonq-plugin.wit` is the ABI between ExyonQ and WASM plugins. Its
# `package exyonq:plugin@MAJOR.MINOR.PATCH` version follows SemVer and the host
# refuses a guest whose major does not match. This gate pins both the package
# version and the file hash:
#
#   - hash changed, version unchanged -> FAIL (silent breaking ABI change)
#   - version changed at all          -> FAIL until the fixture is updated
#                                        deliberately (--update), which is the
#                                        review point for the compatibility
#                                        policy
#
# Usage:
#   scripts/gates/wit-contract-gate.sh [--tree DIR]
#   scripts/gates/wit-contract-gate.sh --update [--tree DIR]
#   scripts/gates/wit-contract-gate.sh --selftest
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TREE="$ROOT"
UPDATE=0
SELFTEST=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tree)
            TREE="${2:?--tree needs a directory}"
            shift 2
            ;;
        --update)
            UPDATE=1
            shift
            ;;
        --selftest)
            SELFTEST=1
            shift
            ;;
        *)
            echo "wit-contract-gate: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

WIT="$TREE/wasm/wit/exyonq-plugin.wit"
FIXTURE="$TREE/scripts/gates/fixtures/wit-contract.json"

die() {
    echo "WIT_CONTRACT_GATE=FAIL reason=$1" >&2
    exit 1
}

file_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

read_version() {
    sed -n 's/^package exyonq:plugin@\([0-9][0-9.a-zA-Z-]*\);.*/\1/p' "$1" | head -1
}

read_fixture_field() {
    # Minimal JSON read (the fixture is gate-owned and has one flat object).
    sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" "$2" | head -1
}

write_fixture() {
    local version="$1" sha="$2"
    cat >"$FIXTURE" <<EOF
{
  "package": "exyonq:plugin",
  "version": "$version",
  "sha256": "$sha",
  "policy": "SemVer on the WIT package; breaking ABI requires a major bump and a deliberate fixture update"
}
EOF
}

run_gate() {
    [[ -f "$WIT" ]] || die "missing_wit"

    local version sha pinned_version pinned_sha
    version="$(read_version "$WIT")"
    [[ -n "$version" ]] || die "unreadable_package_version"
    sha="$(file_sha256 "$WIT")"

    if [[ "$UPDATE" == "1" ]]; then
        write_fixture "$version" "$sha"
        echo "WIT_CONTRACT_GATE=UPDATED version=$version sha256=$sha"
        return 0
    fi

    [[ -f "$FIXTURE" ]] || die "missing_fixture"
    pinned_version="$(read_fixture_field version "$FIXTURE")"
    pinned_sha="$(read_fixture_field sha256 "$FIXTURE")"

    # The host constant must name the same ABI as the WIT package, or the loader
    # would advertise a contract it does not implement (NG-23).
    local host_source="$TREE/wasm/exyonq-wasm-host/src/lib.rs"
    [[ -f "$host_source" ]] || die "missing_host_abi_source"
    local host_abi
    host_abi="$(sed -n 's/^pub const HOST_PLUGIN_ABI: &str = "\([^"]*\)";.*/\1/p' "$host_source" | head -1)"
    [[ -n "$host_abi" ]] || die "missing_host_abi_const"
    if [[ "$host_abi" != "exyonq:plugin@$version" ]]; then
        die "host_abi_drift host=$host_abi wit=exyonq:plugin@$version"
    fi

    if [[ "$version" != "$pinned_version" ]]; then
        die "version_changed pinned=$pinned_version observed=$version (update the fixture and the compatibility policy)"
    fi
    if [[ "$sha" != "$pinned_sha" ]]; then
        die "contract_changed_without_version_bump version=$version pinned=$pinned_sha observed=$sha"
    fi
    echo "WIT_CONTRACT_GATE=PASS package=exyonq:plugin version=$version sha256=$sha host_abi=$host_abi"
}

selftest() {
    local tmp
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/exyonq-wit-gate.XXXXXX")"
    trap 'rm -rf "$tmp"' RETURN
    mkdir -p "$tmp/wasm/wit" "$tmp/wasm/exyonq-wasm-host/src" "$tmp/scripts/gates/fixtures"
    cp "$WIT" "$tmp/wasm/wit/exyonq-plugin.wit"
    cp "$FIXTURE" "$tmp/scripts/gates/fixtures/wit-contract.json"
    cp "$ROOT/wasm/exyonq-wasm-host/src/lib.rs" "$tmp/wasm/exyonq-wasm-host/src/lib.rs"

    bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null \
        && echo "SELFTEST_PASS matching_contract" \
        || die "selftest_matching_contract_should_pass"

    printf '\n// comment\n' >>"$tmp/wasm/wit/exyonq-plugin.wit"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_hash_drift_should_fail"
    fi
    echo "SELFTEST_OK_FAILS hash_drift_without_version_bump"

    cp "$WIT" "$tmp/wasm/wit/exyonq-plugin.wit"
    sed -i.bak 's/@0\.1\.0;/@2.0.0;/' "$tmp/wasm/wit/exyonq-plugin.wit"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_version_bump_should_require_update"
    fi
    echo "SELFTEST_OK_FAILS version_change_requires_fixture_update"

    # The host constant must move with the WIT: a stale host advertises an ABI
    # it does not implement.
    sed -i.bak 's/@0\.1\.0";/@3.0.0";/' "$tmp/wasm/exyonq-wasm-host/src/lib.rs"
    bash "${BASH_SOURCE[0]}" --tree "$tmp" --update >/dev/null
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_host_abi_drift_should_fail"
    fi
    echo "SELFTEST_OK_FAILS stale_host_abi"

    cp "$ROOT/wasm/exyonq-wasm-host/src/lib.rs" "$tmp/wasm/exyonq-wasm-host/src/lib.rs"
    sed -i.bak 's/@0\.1\.0";/@2.0.0";/' "$tmp/wasm/exyonq-wasm-host/src/lib.rs"
    bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null \
        && echo "SELFTEST_PASS explicit_update" \
        || die "selftest_update_then_gate_should_pass"

    echo "WIT_CONTRACT_GATE_SELFTEST=PASS"
}

if [[ "$SELFTEST" == "1" ]]; then
    selftest
else
    run_gate
fi
