#!/usr/bin/env bash
# FIX-13: documentation claims that contradict implementation/schema fail.
#
# Narrow and evidence-backed: each check names a concrete artifact (file,
# symbol, test or gate) that must still support the doc claim. It is not a
# keyword linter and does not decide product scope.
set -euo pipefail

ROOT="${DOCS_CLAIMS_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
FAIL=0

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1 ${2:-}"; FAIL=1; }

check_file() { if [[ -f "$ROOT/$1" ]]; then pass "$2"; else fail "$2" "missing $1"; fi; }
check_grep() {
  if grep -q "$1" "$ROOT/$2"; then pass "$3"; else fail "$3" "pattern not found in $2"; fi
}
check_not_grep() {
  if grep -q "$1" "$ROOT/$2"; then fail "$3" "contradictory claim still in $2"; else pass "$3"; fi
}

PARITY="docs/architecture/085-nginx-feature-parity.md"
CATALOG="docs/compat/APACHE_DIRECTIVE_CATALOG_V1.md"
MIGRATION_DOC="docs/architecture/078-migration-corpus.md"
XTASK="xtask/src/main.rs"
SIGNAL="crates/exyonq-reload-runtime/src/signal_runtime.rs"
L4_TEST="core/tests/fix01_l4_country_startup.rs"
SCHEMA="config/schema/src/lib.rs"

# 1. 085 row 4.8: L4 country implemented + test.
check_grep '| 4.8 | IP geolocation | \*\*IMPLEMENTED\*\*' "$PARITY" "l4_country_row_implemented"
check_file "$L4_TEST" "l4_country_test_exists"
check_not_grep '| 4.8 | IP geolocation | \*\*ABSENT\*\*' "$PARITY" "l4_country_not_absent"

# 2. SSI implemented and not listed as "do not build".
check_not_grep '^| \*\*XSLT, SSI' "$PARITY" "ssi_not_in_do_not_build"
check_file "core/src/ssi.rs" "ssi_implemented"

# 3. SIGUSR2 hot restart exists and 085 does not deny it.
check_grep 'SIGUSR2' "$SIGNAL" "sigusr2_implemented"
check_grep 'SIGUSR2' "$PARITY" "sigusr2_documented"
check_not_grep 'No `execve`/`SIGUSR2` anywhere' "$PARITY" "no_sigusr2_denial"

# 4. Apache catalog: Include/ErrorDocument migrated.
check_grep '| `Include` / `IncludeOptional` | MIGRATED_TO_EXYONQ_CONSTRUCT' "$CATALOG" "apache_include_migrated"
check_grep '| `ErrorDocument` | MIGRATED_TO_EXYONQ_CONSTRUCT' "$CATALOG" "apache_errordocument_migrated"

# 5. Migration corpus claim true: gate wired into xtask ci.
check_grep 'migration-corpus-gate.sh' "$MIGRATION_DOC" "migration_gate_doc_claim"
check_grep 'migration-corpus-gate.sh' "$XTASK" "migration_gate_wired"

# 6. Schema access cap: the IR counts only IP/CIDR, so the exported schema
#    must encode a CIDR-only `maxContains` (draft 2020-12) instead of a
#    whole-array `maxItems` — and must not fall back to capping the array.
check_grep '"maxContains": exyonq_config_ir::MAX_ACCESS_NETWORKS' "$SCHEMA" "schema_access_cidr_max_contains"
check_grep '"minContains": 0' "$SCHEMA" "schema_access_cidr_min_contains"
if grep -q '"maxItems": exyonq_config_ir::MAX_ACCESS_NETWORKS' "$ROOT/$SCHEMA"; then
  fail "schema_access_no_whole_array_maxitems" "schema caps the whole access array again"
else
  pass "schema_access_no_whole_array_maxitems"
fi

if [[ "${1:-}" == "--selftest" ]]; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  for path in "$PARITY" "$CATALOG" "$MIGRATION_DOC" "$SCHEMA" "$XTASK" "$SIGNAL" "$L4_TEST" core/src/ssi.rs; do
    mkdir -p "$TMP/$(dirname "$path")"
    cp "$ROOT/$path" "$TMP/$path"
  done
  sed -i.bak 's/| 4.8 | IP geolocation | \*\*IMPLEMENTED\*\*/| 4.8 | IP geolocation | **ABSENT**/' \
    "$TMP/$PARITY"
  if DOCS_CLAIMS_ROOT="$TMP" bash "$0" >/dev/null 2>&1; then
    echo "FAIL selftest: injected contradiction was accepted"
    exit 1
  fi
  echo "PASS selftest: injected contradiction rejected"
fi

if [[ "$FAIL" != "0" ]]; then
  echo "RESULT=FAIL DOCS_CLAIMS_CONSISTENCY"
  exit 1
fi
echo "RESULT=PASS DOCS_CLAIMS_CONSISTENCY"
