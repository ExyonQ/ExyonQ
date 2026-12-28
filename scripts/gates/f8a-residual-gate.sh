#!/usr/bin/env bash
# F8A_RESIDUAL_GATE — 0.9.4 (F8a) residual rows and the parity declaration.
#
# The roadmap may only be called "100 % parity declared" when the owner signs
# the declaration. This gate fails closed when:
#   - a residual row has no recognized status token;
#   - a tracked document claims parity is declared while PARITY_DECLARED != YES;
#   - PARITY_DECLARED = YES without OWNER_SIGNOFF = ACCEPTED;
#   - the owner signs while residual rows are still PROPOSED / IN PROGRESS.
#
# Usage:
#   scripts/gates/f8a-residual-gate.sh [--tree DIR]
#   scripts/gates/f8a-residual-gate.sh --selftest
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TREE="$ROOT"
SELFTEST=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tree)
            TREE="${2:?--tree needs a directory}"
            shift 2
            ;;
        --selftest)
            SELFTEST=1
            shift
            ;;
        *)
            echo "f8a-residual-gate: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

SCOPE="$TREE/docs/compat/compatibility-scope-v1.md"
DECL="$TREE/docs/releases/0.9.4-parity-declaration.md"
MEMO="$TREE/docs/releases/0.9.4-owner-signoff.md"

die() {
    echo "F8A_RESIDUAL_GATE=FAIL reason=$1" >&2
    exit 1
}

field() {
    # field <NAME> <FILE> — value of a `NAME = VALUE` line in the declaration.
    sed -n "s/^$1 *= *//p" "$2" | head -1 | tr -d '\r'
}

run_gate() {
    [[ -f "$SCOPE" ]] || die "missing_compat_scope"
    [[ -f "$DECL" ]] || die "missing_parity_declaration"

    local declared signoff
    declared="$(field PARITY_DECLARED "$DECL")"
    signoff="$(field OWNER_SIGNOFF "$DECL")"
    case "$declared" in
        YES | NO) ;;
        *) die "invalid_PARITY_DECLARED value='$declared'" ;;
    esac
    [[ -n "$signoff" ]] || die "missing_OWNER_SIGNOFF"

    # Residual table rows: | Row | Residual | Status | ...
    # `DEFERRED (0.9.5)` is an owner-approved deferral to the next roadmap:
    # it is neither open work for 0.9.4 nor an implemented/accepted parity row.
    # It is counted separately and must name the target version.
    local rows=0 open=0 deferred=0 status
    while IFS= read -r status; do
        [[ -z "$status" ]] && continue
        rows=$((rows + 1))
        case "$status" in
            *PROPOSED* | *IN\ PROGRESS*) open=$((open + 1)) ;;
            *DEFERRED*)
                if [[ "$status" == *0.9.5* ]]; then
                    deferred=$((deferred + 1))
                else
                    die "deferred_without_target_version date='$status'"
                fi
                ;;
            *ACCEPTED* | *DOCUMENTED* | *IMPLEMENTED*) ;;
            *) die "unknown_residual_status date='$status'" ;;
        esac
    done < <(
        awk '/^## Residual rows \(F8a/{flag=1;next} /^## /{flag=0} flag' "$SCOPE" |
            awk -F'|' 'NF>=5 {gsub(/^ +| +$/,"",$2); gsub(/^ +| +$/,"",$4); if ($2 == "Row" || $4 == "Status" || $4 == "") next; if ($4 !~ /^---/) print $4}'
    )
    [[ "$rows" -gt 0 ]] || die "no_residual_rows"

    if [[ "$declared" == "YES" && "$signoff" != ACCEPTED* ]]; then
        die "parity_declared_without_owner_signoff signoff='$signoff'"
    fi
    if [[ "$signoff" == ACCEPTED* && "$open" -gt 0 ]]; then
        die "owner_signoff_with_open_rows open=$open"
    fi
    if [[ "$open" -gt 0 && "$declared" == "YES" ]]; then
        die "parity_declared_with_open_rows open=$open"
    fi

    # No tracked document may claim the declaration while it is not signed.
    # A claim is the field on its own line, an affirmative phrase, or the token
    # outside inline code. A backticked mention (e.g. the owner-signoff memo's
    # conditional instruction) is not a claim.
    if [[ "$declared" != "YES" ]]; then
        local hits
        hits="$(grep -rIlE '^[[:space:]]*PARITY_DECLARED[[:space:]]*=[[:space:]]*YES[[:space:]]*$|paridad 100 ?% declarada|parity 100 ?% declared|(^|[^`])PARITY_DECLARED[[:space:]]*=[[:space:]]*YES([^`]|$)' \
            "$TREE/docs" "$TREE/README.md" "$TREE/PROJECT_STATUS.md" 2>/dev/null |
            grep -v "^$DECL$" || true)"
        if [[ -n "$hits" ]]; then
            die "unilateral_parity_claim files=$(echo "$hits" | tr '\n' ',')"
        fi
    fi

    echo "F8A_RESIDUAL_GATE=PASS rows=$rows open=$open deferred=$deferred declared=$declared signoff=$(echo "$signoff" | cut -d' ' -f1)"
}

selftest() {
    local tmp
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/exyonq-f8a-gate.XXXXXX")"
    trap 'rm -rf "$tmp"' RETURN
    mkdir -p "$tmp/docs/compat" "$tmp/docs/releases" "$tmp/docs/architecture"
    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"
    cp "$DECL" "$tmp/docs/releases/0.9.4-parity-declaration.md"
    [[ -f "$MEMO" ]] && cp "$MEMO" "$tmp/docs/releases/0.9.4-owner-signoff.md"
    printf '# note\n' >"$tmp/README.md"
    printf '# status\n' >"$tmp/PROJECT_STATUS.md"

    local current
    current="$(bash "${BASH_SOURCE[0]}" --tree "$tmp")" \
        && echo "SELFTEST_PASS current_tree" \
        || die "selftest_current_tree_should_pass"
    [[ "$current" == *"open=0 deferred=1"* ]] \
        && echo "SELFTEST_PASS approved_deferred_row" \
        || die "selftest_expected_approved_deferred_row"

    sed -i.bak 's/^PARITY_DECLARED = NO$/PARITY_DECLARED = YES/' "$tmp/docs/releases/0.9.4-parity-declaration.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_declared_without_signoff_should_fail"
    fi
    echo "SELFTEST_OK_FAILS declared_without_signoff"

    cp "$DECL" "$tmp/docs/releases/0.9.4-parity-declaration.md"
    sed -i.bak 's/\*\*✅ DOCUMENTED\*\*/**IN PROGRESS**/' "$tmp/docs/compat/compatibility-scope-v1.md"
    sed -i.bak 's/^OWNER_SIGNOFF = PENDING$/OWNER_SIGNOFF = ACCEPTED (owner, 2026-01-01)/' \
        "$tmp/docs/releases/0.9.4-parity-declaration.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_signoff_with_open_rows_should_fail"
    fi
    echo "SELFTEST_OK_FAILS signoff_with_open_rows"
    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"

    cp "$DECL" "$tmp/docs/releases/0.9.4-parity-declaration.md"
    printf 'Sí: paridad 100%% declarada en 0.9.4.\n' >"$tmp/docs/architecture/claim.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_parity_claim_should_fail"
    fi
    echo "SELFTEST_OK_FAILS unilateral_parity_claim"

    rm -f "$tmp/docs/architecture/claim.md"
    printf 'Only then may the declaration set `PARITY_DECLARED = YES`.\n' \
        >"$tmp/docs/architecture/mention.md"
    bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null \
        && echo "SELFTEST_PASS inline_mention" \
        || die "selftest_inline_mention_should_pass"
    rm -f "$tmp/docs/architecture/mention.md"

    printf 'PARITY_DECLARED = YES\n' >"$tmp/docs/architecture/claim-field.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_parity_field_claim_should_fail"
    fi
    echo "SELFTEST_OK_FAILS parity_field_claim"
    rm -f "$tmp/docs/architecture/claim-field.md"

    printf 'Status: PARITY_DECLARED=YES\n' >"$tmp/docs/architecture/claim-inline.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_parity_inline_claim_should_fail"
    fi
    echo "SELFTEST_OK_FAILS parity_inline_claim"
    rm -f "$tmp/docs/architecture/claim-inline.md"

    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"
    sed -i.bak 's/\*\*✅ DOCUMENTED\*\*/**SOMETHING ELSE**/' "$tmp/docs/compat/compatibility-scope-v1.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_unknown_status_should_fail"
    fi
    echo "SELFTEST_OK_FAILS unknown_residual_status"

    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"
    sed -i.bak 's/\*\*❌ DEFERRED (0\.9\.5; D-NG23(c), 2026-12-28)\*\*/**❌ DEFERRED (0.9.4)**/' \
        "$tmp/docs/compat/compatibility-scope-v1.md"
    if bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null 2>&1; then
        die "selftest_deferred_without_target_should_fail"
    fi
    echo "SELFTEST_OK_FAILS deferred_without_target_version"
    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"
    # Terminal rows + signed declaration is the only PASS with YES.
    cp "$SCOPE" "$tmp/docs/compat/compatibility-scope-v1.md"
    sed -i.bak 's/\*\*❌ PROPOSED\*\*/**❌ ACCEPTED**/g; s/\*\*IN PROGRESS\*\*/**✅ IMPLEMENTED**/g' \
        "$tmp/docs/compat/compatibility-scope-v1.md"
    sed -i.bak 's/^PARITY_DECLARED = NO$/PARITY_DECLARED = YES/; s/^OWNER_SIGNOFF = PENDING$/OWNER_SIGNOFF = ACCEPTED (owner, 2026-01-01)/' \
        "$tmp/docs/releases/0.9.4-parity-declaration.md"
    bash "${BASH_SOURCE[0]}" --tree "$tmp" >/dev/null \
        && echo "SELFTEST_PASS signed_terminal" \
        || die "selftest_signed_terminal_should_pass"

    echo "F8A_RESIDUAL_GATE_SELFTEST=PASS"
}

if [[ "$SELFTEST" == "1" ]]; then
    selftest
else
    run_gate
fi
