# 089 — The "io_uring" path is a std accept-thread pool: rename and correction

Status: naming fixed in 0.9.4 (2026-11-28). Behaviour unchanged.

## What was wrong

The workspace shipped a path called `io_uring`: modules
`core/src/server/io_uring_start.rs` and
`crates/exyonq-platform-linux/src/io_uring_worker.rs`, an `EXYONQ_IO_URING`
environment gate, a `startup` log field `io_uring=`, a
`TransportKind::IoUring` label and a benchmark compose entry. It is **not**
io_uring:

- there is no `io-uring` dependency in any manifest;
- `grep -rn "io_uring_setup\|io_uring_enter\|IoUring" -- '*.rs'` finds no
  syscall or ring setup (only the names above);
- `crates/exyonq-platform-linux/src/accept_pool_worker.rs` spawns N OS threads
  and each one loops on the blocking `TcpListener::accept()`.

So the name claimed a Linux asynchronous-I/O mechanism that was never
implemented, and the governance record already says the opposite:
`IO_URING_RECOMMENDATION = NOT_JUSTIFIED_YET`
(`docs/governance/performance-competitive-admission.md:201`). This is an
evidence-integrity defect, not a performance one: the audit that found it is
`docs/architecture/085-nginx-feature-parity.md` row 5.8 and §7 P6.

## What changed in 0.9.4

| Before | After |
| --- | --- |
| `core/src/server/io_uring_start.rs` | `core/src/server/accept_pool_start.rs` |
| `crates/exyonq-platform-linux/src/io_uring_worker.rs` | `.../accept_pool_worker.rs` |
| `io_uring_env_enabled` / `register_io_uring_start` / `start_registered_io_uring` | `accept_pool_env_enabled` / `register_accept_pool_start` / `start_registered_accept_pool` |
| `start_io_uring_workers` / `uring_accept_loop` | `start_accept_pool_workers` / `accept_pool_loop` |
| `EXYONQ_IO_URING=1` | `EXYONQ_ACCEPT_POOL=1` (old name still honored as a deprecated alias) |
| startup field `io_uring=` | `accept_pool=` |
| `TransportKind::IoUring` | `TransportKind::AcceptPool` |

The old environment variable keeps working on purpose: service units and
benchmark scripts in the field must not break over a rename, and the alias is
tested. The log field and the type name are what make the mechanism honest.

## What this is NOT claiming

- It is not an io_uring implementation and this document does not schedule one;
  the governance decision (`NOT_JUSTIFIED_YET`) stands.
- The pool's semantics are unchanged: one blocking `accept()` thread per worker,
  reuseport per listener, handoff to `PlatformConnectionEntry`. That is a
  legitimate mechanism; it just has to be named after what it does.

## Evidence

- `git grep -n 'io_uring\|IoUring' -- '*.rs'` returns only comments and the
  deprecated alias in `accept_pool_start.rs`; every functional name is
  `accept_pool*`.
- `cargo clippy -p exyonq -p exyonq-platform-linux --all-targets --locked -D
  warnings` and the workspace test suite (Linux) pass after the rename; the
  startup log now prints `accept_pool=<bool>`.
