#!/usr/bin/env bash
# EXYONQ-UNSAFE-METRICS
# Read-only, reproducible memory-safety surface metrics for the ExyonQ tree.
#
# Usage:
#   unsafe-metrics.sh [TREE]      # TREE defaults to the current directory
#
# Prints key=value lines plus a per-file table. The number to quote is the
# pair (unsafe_constructs, unsafe_block_lines), never a bare percentage: the
# percentage is lines inside `unsafe { ... }` blocks over all tracked Rust
# lines and it includes tests, braces and blank lines. See
# docs/security/unsafe-metrics.md for the method and its limits.
set -euo pipefail
LC_ALL=C
export LC_ALL
set +x

ROOT="${1:-.}"
cd "$ROOT"

python3 - <<'PY'
import collections
import os
import re
import subprocess

files = [
    f
    for f in subprocess.run(
        ["git", "ls-files", "*.rs"], capture_output=True, text=True
    ).stdout.split()
    if os.path.exists(f)
]

# Same construct regex as scripts/gates/unsafe-allowlist-gate.sh.
construct = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)")
block_open = re.compile(r"\bunsafe\s*\{")
allow_prefixes = ("crates/exyonq-linux-ffi/", "crates/exyonq-platform-linux/")

total_lines = 0
constructs = 0
blocks = 0
block_lines = 0
block_code_lines = 0
allowlisted = 0
per_file = collections.Counter()

for path in files:
    try:
        src = open(path, errors="ignore").read()
    except OSError:
        continue
    lines = src.splitlines()
    total_lines += len(lines)

    n = len(construct.findall(src))
    constructs += n
    if n:
        per_file[path] = n
        if path.startswith(allow_prefixes):
            allowlisted += n

    for match in block_open.finditer(src):
        blocks += 1
        i = match.end() - 1
        depth = 0
        j = i
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        start = src.count("\n", 0, match.start()) + 1
        end = src.count("\n", 0, j) + 1
        block_lines += end - start + 1
        for line in lines[start - 1:end]:
            stripped = line.strip()
            if stripped and not stripped.startswith("//"):
                block_code_lines += 1

pct = (100.0 * block_code_lines / total_lines) if total_lines else 0.0

print(f"files={len(files)}")
print(f"lines={total_lines}")
print(f"unsafe_constructs={constructs}")
print(f"unsafe_blocks={blocks}")
print(f"unsafe_block_lines={block_lines}")
print(f"unsafe_block_code_lines={block_code_lines}")
print(f"unsafe_block_pct={pct:.4f}")
print(f"files_with_unsafe={len(per_file)}")
print(f"allowlist_constructs={allowlisted}")
print(f"outside_allowlist_constructs={constructs - allowlisted}")
print("--- per file ---")
for path, n in per_file.most_common():
    print(f"{n:3d} {path}")
PY
