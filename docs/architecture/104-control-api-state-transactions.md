# 104 — Transactional control-API state, permissions and recovery (FIX-07/BUG-08/09/10)

Status: **IMPLEMENTED (0.9.4 / W0)**.

## Decision

The local HTTP control API no longer mutates the operator-managed canonical
config (`EXYONQ_CONFIG`). That file is a read-only base: the hardened systemd
unit declares `ReadOnlyPaths=/etc/exyonq`, and `apply` must work under it. API
mutations are staged into a **managed effective config** inside an explicit,
writable **effective state directory**, recovered on startup from a journal, and
serialized across processes with `flock(2)`.

| Concern | Before | Now |
| --- | --- | --- |
| mutation target | canonical config next to `/etc` | managed effective config in the state dir |
| state location | `<config>.control-api-state.json` next to the base | effective state dir, per-config keyed |
| permissions | inherited from `write()`/`copy()` | dir `0750`, every state file `0600`, no group-readable state |
| durability | `write` + `rename` without `fsync` | `fsync(file)` → `rename` → `fsync(parent)` |
| crash between reload and revision bump | runtime/ETag mismatch possible | journal + startup rollback/roll-forward |
| concurrent apply (two processes) | none | non-blocking `flock`, `409 EXY-CTRL-0009` |
| symlink / path escape | unchecked | state dir and every state file reject symlinks; journal file names are single components |

## Effective state directory

Resolved by `exyonq_control_api::state::resolve_state_dir`, in order:

1. `EXYONQ_STATE_DIR` — explicit, must be absolute (set by the shipped unit and
   by tests);
2. `STATE_DIRECTORY` — first entry; systemd sets it for `StateDirectory=`;
3. `/var/lib/exyonq` — when the process can create/write it (hardened
   production placement);
4. the canonical config directory — non-root/dev fallback.

The directory must be a real directory (a symlink is rejected), must not be
group- or world-writable, and must be writable by the process. When the product
creates it, the mode is `0750`; a pre-existing directory keeps its mode.

## Files

All files are keyed by a stable 64-bit FNV-1a tag of the canonical config path,
so independent ExyonQ instances can share `/var/lib/exyonq` without sharing a
lock or a revision counter (for example the `exyonq-http` / `exyonq-sites`
double-unit deployment). FNV is change detection and naming only, never a
security boundary.

| File | Mode | Purpose |
| --- | --- | --- |
| `control-api-<key>.lock` | `0600` | `flock(2)` target for the cross-process transaction lock |
| `control-api-<key>.json` | `0600` | revision counter + base fingerprint + journal (single document) |
| `control-api-<key>.backup.toml` | `0600` | last-good effective config for rollback |
| `control-api-<key>.effective.toml` | `0600` | managed config the runtime reloads |

`0640` is deliberately not produced: the state contains no artifact an
intentional group should read. Operator configuration keeps its own mode.

## Transaction and commit point

```
lock(flock) -> in-process mutex
  verify canonical base fingerprint (refuse if the operator edited the base)
  write backup (fsync) -> persist journal stage=staged (fsync)
  write effective config: tmp fsync -> rename -> parent fsync
  persist journal stage=reload_pending
  request_reload(effective)          <- live generation
  on reject: restore backup + reload old + clear journal; return 409
  COMMIT = atomic replace of control-api-<key>.json with journal=null and
           revision+1 (fsync file + parent)
  on commit write failure: re-read the document; if the commit landed, treat it
  as committed; otherwise roll the config and the live generation back
unlock
```

The journal shares one document with the revision counter, so the commit point
is a single atomic `rename`; there is no window where the revision is bumped but
the journal still says "pending" (or vice versa) on a stable filesystem.

## Startup recovery

`ControlService::start` takes the lock, then `recover_and_sync`:

| Journal on disk | Recovery action |
| --- | --- |
| `staged` / `reload_pending` | verify the backup fingerprint, atomically restore the backup, clear the journal, keep `revision_before` |
| none, base fingerprint matches | keep the committed effective config |
| none, base fingerprint differs (operator edited the base) | rebuild the effective config from the base (relative `include` paths made absolute), keep the revision monotonic, drop older API mutations with a warning |
| none, effective missing while the fingerprint expects it | fail closed; require operator action |
| corrupt JSON / symlinked state file | fail closed; the control API does not start |

If the committed effective config differs from the base, the product reloads it
before the first API request (`restore_active`), so committed API state survives
a restart. A failure there aborts control-API startup instead of exposing a
disk-vs-active mismatch.

## Crash matrix (process crash / SIGKILL, fsync acknowledged)

| Killed at | Disk after restart | Observable result |
| --- | --- | --- |
| before journal write | old effective config | old revision, change absent |
| after backup+journal, before config replace | old effective config | old revision, change absent |
| after config replace, before reload returns | new effective config | journal rolls it back: old revision, change absent, old route |
| reload succeeded, before commit replace | new effective config | journal rolls it back: old revision, change absent, old route |
| after commit replace | new effective config, revision+1 | change present exactly once, route active |

This is **process-crash** durability. It is not a power-loss claim: no barrier
beyond `fsync` is issued and the storage stack is trusted to honor it.

## Cross-process lock

The transaction holds a non-blocking exclusive `flock` on the lock file (via
`exyonq_linux_ffi::try_flock_exclusive`; safe wrapper, no new `unsafe`). The lock
is acquired before reading the committed state and released after the commit
point. Contention is reported as `409` with `EXY-CTRL-0009`; it is never queued or
ignored. `flock` is released by the kernel when the process dies, so a `SIGKILL`
does not leave a stale lock — the journal, not the lock, is the recovery record.

## Disk vs active semantics

- **Base** (`EXYONQ_CONFIG`): operator-managed, authoritative, never written by
  the product.
- **Disk state**: effective config + revision + journal in the state directory.
  `GET /api/v1/config` and the revision/ETag read this committed state.
- **Active**: the last generation published by a successful reload. Mutations
  commit only after the reload succeeds, so through the API disk and active
  agree by construction; between the reload and the commit replace they can
  differ for the duration of one transaction (the journal covers a crash).
- **Operator edits the base at runtime**: the next mutation returns `409`
  `EXY-CTRL-0009` instead of clobbering the edit; a restart rebases the managed
  state onto the new base and logs that previous API mutations were dropped.
- **Restart**: committed API state is reloaded into the new generation before the
  control API serves.

## Errors and status mapping

| Condition | HTTP | Code |
| --- | --- | --- |
| write/fsync/rename/state-document failure | `500` | `EXY-CTRL-0005` |
| lock held by another process | `409` | `EXY-CTRL-0009` |
| canonical base changed on disk | `409` | `EXY-CTRL-0009` |
| reload rejected | `409` | upstream `EXY-RELOAD-*` code |
| state file is a symlink / journal escapes the dir | `500` | `EXY-CTRL-0005` |

Success is only reported after the commit replace. A write failure never returns
`2xx`.

## Configuration and packaging

- `ControlApiSpawnConfig` grows `state_dir: Option<PathBuf>`; `core/src/server/mod.rs`
  passes `EXYONQ_STATE_DIR` when set (control-API config plumbing only).
- `packaging/systemd/exyonq.service` exports `EXYONQ_STATE_DIR=/var/lib/exyonq`
  next to the existing `StateDirectory=exyonq`, and keeps `/etc/exyonq`
  read-only.
- `packaging/tmpfiles.d/exyonq.conf` documents the `0750` state directory and the
  owner-only state files.

## Tests

Unit (`cargo test -p exyonq-control-api`): explicit modes `0750`/`0600`, state
directory resolution (absolute override, env precedence, fallback), commit and
journal rollback across reopen, revision monotonicity, corrupt-document fail
closed, symlinked state/effective rejection, journal path-escape rejection,
two lock holders in one process, write failure leaving no partial file,
read-only directory failure, `include` absolutization, legacy revision import,
base-change rebase, restart restore and reload-target assertions.

Real-process E2E (`scripts/e2e/fix07-control-api-state-e2e.py`): apply + modes,
graceful restart persistence, `SIGKILL` at `after_config_write`, `before_commit`
and `after_commit` with recovery, a separate process holding the `flock`
(409, no false success), lock-path write failure and symlinked state document,
read-only canonical base, and optional real `systemd-run` hardening
(`EXYONQ_FIX07_SYSTEMD=1`, `StateDirectory=` + `ReadOnlyPaths=`) and competing
`exyonq` in a netns (`EXYONQ_FIX07_NETNS=1`). `scripts/e2e/f10-control-api-e2e.sh`
asserts the state modes and that the canonical base is not rewritten.

## Limits

- `include` rewriting covers the root file's `include` entries; fragments stay
  next to the base and are resolved by the merge layer.
- The revision is monotonic but not tied to content: an operator rebase keeps it
  so an ETag is never reused for different state; it does not bump on rebase.
- A base edit is detected at the next mutation or restart; there is no live
  watch and no automatic overlay merge.
- A manual reload of the canonical base (`SIGHUP` / `exyonqctl reload`) makes the
  live generation follow the base until the next API mutation, which reloads
  the committed effective state again. Restarting is the supported way to
  rebase or to discard API state.
- Multi-writer semantics are one lock holder per config path; two processes with
  *different* config paths may share a directory but not a transaction.
- No rollback endpoint or `Idempotency-Key`; ADM-06 now records the verified
  token actor in the hash-chained audit log. Jobs/202 and SSE/webhooks remain
  pending (`docs/control-api/ADMIN-API-V2.md`).
- `fsync` on a directory is accepted as a no-op where the platform rejects it
  (`EINVAL`); the atomic rename still applies.
