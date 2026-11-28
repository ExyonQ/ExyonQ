#!/usr/bin/env python3
"""Real keep-alive memory probe for a running ExyonQ server.

Opens N real TCP connections to a running `exyonq` process, sends one HTTP/1.1
keep-alive request per connection, reads the full response, and keeps every
socket open. Then it reads the server's resident memory from
`/proc/<pid>/status` (VmRSS) and reports the delta against an idle baseline and
the cost per held connection.

Why this shape:

* It is a **real** client: real TCP sockets, real request bytes, real responses,
  and the server's own file descriptor table is counted to prove the
  connections are held by the process (not just by the client).
* The baseline is taken after a one-connection warm-up, so allocator warm-up,
  thread spawn and lazy one-time allocations are not charged to the
  connections.
* Nothing is estimated: when the environment cannot hold N, the probe binary-
  searches the largest count it can really hold, reports that number and exits
  3 (`RESULT=FALLBACK`) instead of inventing a per-connection figure.

Usage (native Linux; the server must be started with a raised file limit, e.g.
`ulimit -n 1048576` in the launching shell):

    python3 scripts/e2e/keepalive-memory-probe.py \
        --pid "$(pgrep -n -x exyonq)" --host 127.0.0.1 --port 18080 \
        --connections 10000 --path /probe.txt

Exit codes: 0 = measured at the requested N; 3 = measured the largest N the
environment holds (FALLBACK); 1 = real failure; 2 = bad usage/BLOCKED.

Classification: REAL_MEASUREMENT_LINUX (native Linux /proc RSS + real sockets).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import resource
import sys
import time

PROBE = "keepalive-memory-probe"
REQUEST_TEMPLATE = (
    "GET {path} HTTP/1.1\r\n"
    "Host: keepalive-probe\r\n"
    "User-Agent: {probe}\r\n"
    "Accept: */*\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
)


class TrialError(RuntimeError):
    """A trial could not establish/hold all requested connections."""


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Measure VmRSS growth of a running exyonq while N real "
        "HTTP/1.1 keep-alive connections are held open.",
    )
    p.add_argument("--pid", type=int, required=True, help="exyonq server PID")
    p.add_argument("--host", default="127.0.0.1", help="server address (default 127.0.0.1)")
    p.add_argument("--port", type=int, required=True, help="server TCP port")
    p.add_argument("--connections", "-n", type=int, default=10000, help="target connections (default 10000)")
    p.add_argument("--path", default="/", help="request path with a 200 response (default /)")
    p.add_argument("--concurrency", type=int, default=256, help="parallel handshakes (default 256)")
    p.add_argument(
        "--connect-timeout",
        type=float,
        default=10.0,
        help="per-connection connect+response timeout in seconds (default 10)",
    )
    p.add_argument(
        "--settle",
        type=float,
        default=0.5,
        help="seconds to wait after the last response before reading RSS (default 0.5)",
    )
    p.add_argument(
        "--fallback",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="search the largest N the environment really holds when N fails (default on)",
    )
    p.add_argument("--json", metavar="PATH", help="also write the result as JSON")
    args = p.parse_args()
    if args.connections < 1:
        p.error("--connections must be >= 1")
    if args.port < 1 or args.port > 65535:
        p.error("--port must be 1..65535")
    return args


def read_status_field(pid: int, key: str) -> int:
    with open(f"/proc/{pid}/status", "r", encoding="ascii") as fh:
        for line in fh:
            if line.startswith(key + ":"):
                return int(line.split()[1])
    raise FileNotFoundError(f"/proc/{pid}/status has no {key}")

def read_vmrss_kib(pid: int) -> int:
    return read_status_field(pid, "VmRSS")


def read_vmsize_kib(pid: int) -> int:
    return read_status_field(pid, "VmSize")


def read_fd_count(pid: int) -> int:
    return len(os.listdir(f"/proc/{pid}/fd"))


def read_nofile_limits(pid: int) -> tuple[int, int]:
    with open(f"/proc/{pid}/limits", "r", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("Max open files"):
                parts = line.split()
                # "Max open files  1024  1048576  files"
                return int(parts[3]), int(parts[4])
    raise FileNotFoundError(f"/proc/{pid}/limits has no 'Max open files'")


def read_comm(pid: int) -> str:
    with open(f"/proc/{pid}/comm", "r", encoding="ascii") as fh:
        return fh.read().strip()


def raise_client_nofile(target: int) -> tuple[int, int]:
    """Raise this process's soft RLIMIT_NOFILE (never above the hard limit)."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = target + 512
    if hard != resource.RLIM_INFINITY:
        want = min(want, hard)
    if want > soft:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
        soft = want
    return soft, hard


async def _read_response(reader: asyncio.StreamReader, timeout: float) -> tuple[int, bytes]:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    status_line = head.split(b"\r\n", 1)[0]
    try:
        status = int(status_line.split()[1])
    except (IndexError, ValueError) as exc:
        raise TrialError(f"unparseable status line: {status_line!r}") from exc
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.strip().lower()] = value.strip()
    body = b""
    if b"content-length" in headers:
        length = int(headers[b"content-length"])
        if length:
            body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    elif headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            size = int(size_line.split(b";")[0].strip(), 16)
            if size == 0:
                await asyncio.wait_for(reader.readline(), timeout=timeout)  # trailing CRLF
                break
            body += await asyncio.wait_for(reader.readexactly(size + 2), timeout=timeout)
    return status, body


async def _open_and_hold(
    host: str,
    port: int,
    path: str,
    timeout: float,
    sem: asyncio.Semaphore,
    held: list,
    errors: list[str],
) -> None:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            if len(errors) < 8:
                errors.append(f"connect: {exc!r}")
            raise
        try:
            request = REQUEST_TEMPLATE.format(path=path, probe=PROBE).encode()
            writer.write(request)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            status, _body = await _read_response(reader, timeout)
            if status != 200:
                raise TrialError(f"GET {path} -> HTTP {status}")
        except BaseException:
            writer.close()
            raise
        held.append((reader, writer))


async def _reuse_check(held: list, path: str, timeout: float) -> int:
    """Send a second request on a sample of connections: they are still alive."""
    sample = sorted({0, len(held) // 2, len(held) - 1})
    ok = 0
    for idx in sample:
        reader, writer = held[idx]
        writer.write(REQUEST_TEMPLATE.format(path=path, probe=PROBE).encode())
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        status, _body = await _read_response(reader, timeout)
        if status != 200:
            raise TrialError(f"keep-alive reuse on connection #{idx} -> HTTP {status}")
        ok += 1
    return ok


async def _establish(
    n: int, args: argparse.Namespace, held: list
) -> None:
    """Open n connections, send one keep-alive request each, and hold them."""
    sem = asyncio.Semaphore(max(1, min(args.concurrency, n)))
    errors: list[str] = []
    tasks = [
        asyncio.create_task(
            _open_and_hold(args.host, args.port, args.path, args.connect_timeout, sem, held, errors)
        )
        for _ in range(n)
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    failures = [r for r in results if isinstance(r, BaseException)]
    if failures:
        detail = errors[0] if errors else repr(failures[0])
        for _reader, writer in held:
            writer.close()
        raise TrialError(
            f"{len(failures)}/{n} connections failed (first: {detail}; "
            f"{type(failures[0]).__name__})"
        )


def run_trial(n: int, args: argparse.Namespace) -> dict:
    """Open n connections, hold them, measure the server, then close them."""

    async def _main() -> dict:
        held: list = []
        await _establish(n, args, held)
        # A second request on a sample proves these are live keep-alive
        # connections, not half-open sockets the server already dropped.
        reused = await _reuse_check(held, args.path, args.connect_timeout)
        await asyncio.sleep(args.settle)
        result = {
            "n_requested": n,
            "n_established": len(held),
            "keepalive_reuse_verified": reused,
            "rss_kib": read_vmrss_kib(args.pid),
            "vmsize_kib": read_vmsize_kib(args.pid),
            "server_fds": read_fd_count(args.pid),
        }
        for _reader, writer in held:
            writer.close()
        await asyncio.sleep(0.2)
        return result

    return asyncio.run(_main())


def warmup(args: argparse.Namespace) -> None:
    async def _one() -> None:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(args.host, args.port), timeout=args.connect_timeout
        )
        writer.write(REQUEST_TEMPLATE.format(path=args.path, probe=PROBE).encode())
        await asyncio.wait_for(writer.drain(), timeout=args.connect_timeout)
        status, _body = await _read_response(reader, args.connect_timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        if status != 200:
            raise TrialError(f"warm-up GET {args.path} -> HTTP {status}")

    asyncio.run(_one())


def main() -> int:
    args = parse_args()
    try:
        if not os.path.isdir(f"/proc/{args.pid}"):
            print(f"RESULT=BLOCKED reason=pid {args.pid} not running", file=sys.stderr)
            return 2
        comm = read_comm(args.pid)
        vmrss_base = read_vmrss_kib(args.pid)
        vmsize_base = read_vmsize_kib(args.pid)
        fds_base = read_fd_count(args.pid)
        nofile_soft, nofile_hard = read_nofile_limits(args.pid)
    except OSError as exc:
        print(f"RESULT=BLOCKED reason=cannot read /proc/{args.pid}: {exc}", file=sys.stderr)
        return 2

    client_soft, client_hard = raise_client_nofile(args.connections)
    print(f"KEEPALIVE_MEMORY_PROBE=START")
    print(f"SERVER_PID={args.pid}")
    print(f"SERVER_COMM={comm}")
    print(f"SERVER_NOFILE_SOFT={nofile_soft}")
    print(f"SERVER_NOFILE_HARD={nofile_hard}")
    print(f"CLIENT_NOFILE_SOFT={client_soft}")
    print(f"CLIENT_NOFILE_HARD={client_hard}")
    print(f"N_TARGET={args.connections}")
    print(f"TARGET_URL=http://{args.host}:{args.port}{args.path}")

    if nofile_soft < args.connections + fds_base + 64:
        print(
            f"WARNING=SERVER_NOFILE_SOFT_{nofile_soft}_MAY_NOT_HOLD_{args.connections}_CONNECTIONS",
            file=sys.stderr,
        )

    # Warm-up first, then baseline: one-time allocations are not per connection.
    try:
        warmup(args)
    except (OSError, TrialError, asyncio.TimeoutError) as exc:
        print(f"RESULT=FAIL reason=warm-up request failed: {exc}", file=sys.stderr)
        return 1
    time.sleep(0.2)
    rss_base = read_vmrss_kib(args.pid)
    fds_base = read_fd_count(args.pid)
    print(f"WARMUP=OK")
    print(f"RSS_BASELINE_KIB={rss_base}")
    print(f"VMSIZE_BASELINE_KIB={vmsize_base}")
    print(f"SERVER_FDS_BASELINE={fds_base}")

    started = time.monotonic()
    best: dict | None = None
    last_error: str | None = None
    try:
        best = run_trial(args.connections, args)
    except TrialError as exc:
        last_error = str(exc)
        print(f"WARNING=TARGET_N_FAILED n={args.connections} reason={last_error}", file=sys.stderr)

    if best is None and args.fallback:
        lo, hi = 0, args.connections  # lo = largest known-good, hi = known-bad
        trials = 0
        while hi - lo > 1 and trials < 16:
            mid = (lo + hi) // 2
            if mid < 16:
                break
            trials += 1
            try:
                candidate = run_trial(mid, args)
            except TrialError as exc:
                last_error = str(exc)
                hi = mid
                time.sleep(0.3)
                continue
            best = candidate
            lo = mid
        if best is not None:
            print(f"FALLBACK=TRIALS_{trials}")

    if best is None:
        print(f"RESULT=BLOCKED reason=environment did not hold any probe count: {last_error}")
        return 3

    elapsed = time.monotonic() - started
    n = best["n_established"]
    rss = best["rss_kib"]
    delta_kib = rss - rss_base
    delta_bytes = delta_kib * 1024
    per_conn = delta_bytes / n if n else 0.0
    fds_delta = best["server_fds"] - fds_base
    vmsize_delta_kib = best["vmsize_kib"] - vmsize_base

    print(f"N_ESTABLISHED={n}")
    print(f"KEEPALIVE_REUSE_VERIFIED={best['keepalive_reuse_verified']}")
    print(f"SERVER_FDS_MEASURED={best['server_fds']}")
    print(f"SERVER_FDS_DELTA={fds_delta}")
    print(f"RSS_MEASURED_KIB={rss}")
    print(f"RSS_DELTA_KIB={delta_kib}")
    print(f"RSS_DELTA_BYTES={delta_bytes}")
    print(f"RSS_DELTA_BYTES_PER_CONNECTION={per_conn:.1f}")
    print(f"RSS_DELTA_KIB_PER_CONNECTION={delta_kib / n:.3f}")
    print(f"VMSIZE_DELTA_KIB={vmsize_delta_kib}")
    print(f"ELAPSED_SECONDS={elapsed:.2f}")

    result = {
        "probe": PROBE,
        "server_pid": args.pid,
        "server_comm": comm,
        "server_nofile_soft": nofile_soft,
        "client_nofile_soft": client_soft,
        "n_target": args.connections,
        "n_established": n,
        "rss_baseline_kib": rss_base,
        "rss_measured_kib": rss,
        "rss_delta_kib": delta_kib,
        "rss_delta_bytes": delta_bytes,
        "rss_delta_bytes_per_connection": per_conn,
        "vmsize_baseline_kib": vmsize_base,
        "vmsize_delta_kib": vmsize_delta_kib,
        "server_fds_baseline": fds_base,
        "server_fds_measured": best["server_fds"],
        "server_fds_delta": fds_delta,
        "keepalive_reuse_verified": best["keepalive_reuse_verified"],
        "elapsed_seconds": round(elapsed, 3),
    }
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
            fh.write("\n")
        print(f"JSON_REPORT={args.json}")

    # File descriptors are the proof that the server, not only the client, is
    # holding the connections.
    if fds_delta < n:
        print(
            f"RESULT=FAIL reason=server fd delta {fds_delta} < {n} established connections",
            file=sys.stderr,
        )
        return 1
    if n < args.connections:
        print(f"RESULT=FALLBACK n_measured={n} n_target={args.connections}")
        return 3
    print("RESULT=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
