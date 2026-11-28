#!/usr/bin/env bash
# Q-12 performance anti-regression gate.
#
# Compares two reports produced by scripts/bench/run-http-bench.sh and
# fails when the candidate loses too much throughput or gains too much p99
# latency for any measured server/payload cell.
set -euo pipefail

BASELINE=""
CANDIDATE=""
MAX_RPS_DROP="${BENCH_MAX_RPS_DROP_PCT:-10}"
MAX_P99_RISE="${BENCH_MAX_P99_RISE_PCT:-15}"
NORMALIZE_TO="${BENCH_NORMALIZE_TO:-}"
PRODUCT_SERVERS="${BENCH_PRODUCT_SERVERS:-exyonq}"
SELFTEST=0

usage() {
    cat <<'EOF'
Usage: bench-regression-gate.sh --baseline report.json --candidate report.json
                                [--max-rps-drop-pct 10] [--max-p99-rise-pct 15]
                                [--normalize-to nginx]

Exit 0 only when every candidate cell stays within both tolerances.
With --normalize-to, RPS and p99 are compared as ratios to that server
measured in the same run, cancelling host-wide shifts between runs.

Both reports MUST come from the same host (same CPU model, logical CPU
count, arch and OS); comparing two ephemeral CI runners is not a
measurement and exits 2 (NOT_EXECUTED). --selftest replays the pass,
regression and cross-host cases.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --baseline) BASELINE="${2:?}"; shift 2 ;;
        --candidate) CANDIDATE="${2:?}"; shift 2 ;;
        --max-rps-drop-pct) MAX_RPS_DROP="${2:?}"; shift 2 ;;
        --max-p99-rise-pct) MAX_P99_RISE="${2:?}"; shift 2 ;;
        --normalize-to) NORMALIZE_TO="${2:?}"; shift 2 ;;
        --product-servers) PRODUCT_SERVERS="${2:?}"; shift 2 ;;
        --selftest) SELFTEST=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "$SELFTEST" -eq 0 ]] || {
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    python3 - "$tmp" <<'PYFIX'
import json, sys
from pathlib import Path

out = Path(sys.argv[1])


def report(p99_exyonq, hardware):
    results = {}
    for payload in ("1k.bin", "64k.bin"):
        results[payload] = {}
        for server, p99, rps in (
            ("exyonq", p99_exyonq, 100000.0),
            ("nginx", 1.0, 100000.0),
            ("apache", 1.0, 90000.0),
        ):
            results[payload][server] = {
                "repetitions": 3,
                "rps": {"median": rps, "ci95": [rps * 0.9, rps * 1.1]},
                "p50_ms": {"median": p99 / 2, "ci95": [p99 / 3, p99]},
                "p95_ms": {"median": p99, "ci95": [p99, p99]},
                "p99_ms": {"median": p99, "ci95": [p99, p99]},
                "rss_peak_mib": {"median": 10.0, "ci95": [9.0, 11.0]},
            }
    return {
        "schema": 1,
        "measurement_class": "selftest",
        "meta": {"repetitions": 3, "hardware": hardware},
        "results": results,
    }


host = {"cpu": "selftest-cpu", "logical_cpus": 8, "arch": "x86_64", "os": "linux"}
(out / "base.json").write_text(json.dumps(report(1.0, host)), encoding="utf-8")
(out / "same.json").write_text(json.dumps(report(1.0, host)), encoding="utf-8")
(out / "regressed.json").write_text(json.dumps(report(2.0, host)), encoding="utf-8")
(out / "otherhost.json").write_text(
    json.dumps(report(1.0, {**host, "cpu": "another-cpu"})), encoding="utf-8"
)

# Reference server (nginx) doubled p99 and a product cell with overlapping
# intervals: neither is a hard failure.
reference = report(1.0, host)
for payload, servers in reference["results"].items():
    servers["nginx"]["p99_ms"] = {"median": 2.0, "ci95": [2.0, 2.0]}
(out / "reference-noisy.json").write_text(json.dumps(reference), encoding="utf-8")
overlap = report(1.0, host)
for payload, servers in overlap["results"].items():
    servers["exyonq"]["p99_ms"] = {"median": 1.5, "ci95": [0.9, 2.1]}
(out / "overlap.json").write_text(json.dumps(overlap), encoding="utf-8")
PYFIX
    failures=0
    if bash "$0" --baseline "$tmp/base.json" --candidate "$tmp/same.json" \
        --normalize-to nginx >"$tmp/pass.out" 2>&1; then
        echo "SELFTEST_OK: same-host identical reports pass"
    else
        echo "SELFTEST_UNEXPECTED_FAIL: identical reports"
        cat "$tmp/pass.out"
        failures=$((failures + 1))
    fi
    if bash "$0" --baseline "$tmp/base.json" --candidate "$tmp/regressed.json" \
        --normalize-to nginx >"$tmp/fail.out" 2>&1; then
        echo "SELFTEST_UNEXPECTED_PASS: p99 doubled must fail"
        failures=$((failures + 1))
    else
        if grep -q 'REGRESSION' "$tmp/fail.out"; then
            echo "SELFTEST_OK: p99 doubled is reported as a regression"
        else
            echo "SELFTEST_BAD_FAILURE: no regression line"
            cat "$tmp/fail.out"
            failures=$((failures + 1))
        fi
    fi
    set +e
    bash "$0" --baseline "$tmp/base.json" --candidate "$tmp/otherhost.json" \
        --normalize-to nginx >"$tmp/host.out" 2>&1
    rc=$?
    set -e
    if bash "$0" --baseline "$tmp/base.json" --candidate "$tmp/reference-noisy.json" \
        --normalize-to nginx >"$tmp/ref.out" 2>&1; then
        if grep -q 'INFO 1k.bin/nginx' "$tmp/ref.out"; then
            echo "SELFTEST_OK: reference-server noise is INFO, not a failure"
        else
            echo "SELFTEST_BAD_INFO: reference server not reported"
            cat "$tmp/ref.out"
            failures=$((failures + 1))
        fi
    else
        echo "SELFTEST_UNEXPECTED_FAIL: reference-server noise must not fail the gate"
        cat "$tmp/ref.out"
        failures=$((failures + 1))
    fi
    if bash "$0" --baseline "$tmp/base.json" --candidate "$tmp/overlap.json" \
        --normalize-to nginx >"$tmp/overlap.out" 2>&1; then
        grep -q 'WARN 1k.bin/exyonq' "$tmp/overlap.out" || {
            echo "SELFTEST_BAD_WARN: overlapping intervals not warned"
            cat "$tmp/overlap.out"
            failures=$((failures + 1))
        }
        echo "SELFTEST_OK: overlapping intervals WARN instead of fail"
    else
        echo "SELFTEST_UNEXPECTED_FAIL: overlapping intervals must not fail"
        cat "$tmp/overlap.out"
        failures=$((failures + 1))
    fi
    if [[ "$rc" -eq 2 ]] && grep -q 'reason=different_host' "$tmp/host.out"; then
        echo "SELFTEST_OK: different host is NOT_EXECUTED (exit 2)"
    else
        echo "SELFTEST_FAIL: different host rc=$rc"
        cat "$tmp/host.out"
        failures=$((failures + 1))
    fi
    if [[ "$failures" -ne 0 ]]; then
        echo "BENCH_REGRESSION_GATE_SELFTEST=FAIL failures=$failures"
        exit 1
    fi
    echo "BENCH_REGRESSION_GATE_SELFTEST=PASS"
    exit 0
}

[[ -n "$BASELINE" && -n "$CANDIDATE" ]] || { usage >&2; exit 2; }
[[ -f "$BASELINE" ]] || { echo "ERROR: missing baseline: $BASELINE" >&2; exit 2; }
[[ -f "$CANDIDATE" ]] || { echo "ERROR: missing candidate: $CANDIDATE" >&2; exit 2; }

python3 - "$BASELINE" "$CANDIDATE" "$MAX_RPS_DROP" "$MAX_P99_RISE" "$NORMALIZE_TO" "$PRODUCT_SERVERS" <<'PY'
import json
import sys

baseline_path, candidate_path, max_drop, max_rise, normalize_to, product_csv = sys.argv[1:7]
product_servers = {name.strip() for name in product_csv.split(",") if name.strip()}
if not product_servers:
    raise SystemExit("BENCH_REGRESSION_GATE=FAIL reason=empty_product_servers")
max_drop = float(max_drop)
max_rise = float(max_rise)
baseline = json.load(open(baseline_path, encoding="utf-8"))
candidate = json.load(open(candidate_path, encoding="utf-8"))


hw_base = baseline.get("meta", {}).get("hardware") or {}
hw_cand = candidate.get("meta", {}).get("hardware") or {}


def host_identity(hw):
    return (hw.get("cpu"), hw.get("logical_cpus"), hw.get("arch"), hw.get("os"))


base_host = host_identity(hw_base)
cand_host = host_identity(hw_cand)
if all(base_host) and all(cand_host) and base_host != cand_host:
    print(
        "BENCH_REGRESSION_GATE=NOT_EXECUTED reason=different_host "
        f"baseline={base_host} candidate={cand_host}",
        file=sys.stderr,
    )
    sys.exit(2)

if baseline.get("schema") != 1 or candidate.get("schema") != 1:
    raise SystemExit("BENCH_REGRESSION_GATE=FAIL reason=unsupported_report_schema")


def ratio(value, reference):
    value = float(value)
    reference = float(reference)
    if reference <= 0:
        raise ValueError("non-positive normalization reference")
    return value / reference


failures = []
checked = 0
mode = f"normalized-to-{normalize_to}" if normalize_to else "absolute"
for payload, servers in baseline["results"].items():
    ref_base = None
    ref_cand = None
    if normalize_to:
        ref_base = servers.get(normalize_to)
        ref_cand = candidate.get("results", {}).get(payload, {}).get(normalize_to)
        if ref_base is None or ref_cand is None:
            failures.append(f"{payload}: missing normalization reference {normalize_to}")
            continue
    for server, expected in servers.items():
        actual = candidate.get("results", {}).get(payload, {}).get(server)
        if actual is None:
            failures.append(f"{payload}/{server}: missing in candidate")
            continue
        try:
            if normalize_to:
                base_rps = ratio(expected["rps"]["median"], ref_base["rps"]["median"])
                cand_rps = ratio(actual["rps"]["median"], ref_cand["rps"]["median"])
                base_p99 = ratio(expected["p99_ms"]["median"], ref_base["p99_ms"]["median"])
                cand_p99 = ratio(actual["p99_ms"]["median"], ref_cand["p99_ms"]["median"])
            else:
                base_rps = float(expected["rps"]["median"])
                cand_rps = float(actual["rps"]["median"])
                base_p99 = float(expected["p99_ms"]["median"])
                cand_p99 = float(actual["p99_ms"]["median"])
        except (KeyError, TypeError, ValueError) as error:
            failures.append(f"{payload}/{server}: invalid metric: {error}")
            continue
        drop = (base_rps - cand_rps) / base_rps * 100.0 if base_rps > 0 else 100.0
        rise = (cand_p99 - base_p99) / base_p99 * 100.0 if base_p99 > 0 else 100.0
        detail = (
            f"mode={mode} rps={cand_rps:.4f} (base {base_rps:.4f}, drop {drop:.1f}%) "
            f"p99={cand_p99:.4f} (base {base_p99:.4f}, rise {rise:.1f}%)"
        )
        if server not in product_servers:
            # nginx/apache are the normalization reference, not shipped code:
            # their noise must not fail the product gate.
            print(f"INFO {payload}/{server} {detail} (reference server, not gated)")
            continue
        checked += 1

        def separated(candidate_cell, baseline_cell, metric, worse_when):
            candidate_ci = candidate_cell.get(metric, {}).get("ci95")
            baseline_ci = baseline_cell.get(metric, {}).get("ci95")
            if not candidate_ci or not baseline_ci:
                return True
            low, high = float(candidate_ci[0]), float(candidate_ci[1])
            base_low, base_high = float(baseline_ci[0]), float(baseline_ci[1])
            if worse_when == "lower":
                return high < base_low
            return low > base_high

        status = "PASS"
        if drop > max_drop:
            if separated(actual, expected, "rps", "lower"):
                status = "FAIL"
                failures.append(
                    f"{payload}/{server}: rps drop {drop:.1f}% > {max_drop:.1f}% "
                    f"({base_rps:.4f} -> {cand_rps:.4f}, 95% intervals separated)"
                )
            else:
                status = "WARN"
        if rise > max_rise:
            if separated(actual, expected, "p99_ms", "higher"):
                status = "FAIL"
                failures.append(
                    f"{payload}/{server}: p99 rise {rise:.1f}% > {max_rise:.1f}% "
                    f"({base_p99:.4f} -> {cand_p99:.4f}, 95% intervals separated)"
                )
            else:
                status = "WARN"
        if status == "WARN":
            detail += " (95% intervals overlap: not enough evidence to fail)"
        print(f"{status} {payload}/{server} {detail}")

if checked == 0:
    raise SystemExit("BENCH_REGRESSION_GATE=FAIL reason=no_overlapping_cells")
if failures:
    for failure in failures:
        print(f"REGRESSION: {failure}")
    raise SystemExit("BENCH_REGRESSION_GATE=FAIL")
print("BENCH_REGRESSION_GATE=PASS")
PY
