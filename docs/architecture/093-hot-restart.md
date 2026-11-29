# 093 — Hot restart: blue-green binary upgrade with `SIGUSR2`

Status: **implemented in 0.9.4 (OL-07)** — code, two real E2E journeys and the
supervisor procedure are in the tree. Native Linux/systemd-in-production run is
still pending (see *Limits*).

```text
SIGNAL = SIGUSR2
MEANING = drain admitted work, close listeners, exit when idle
NEW CONNECTIONS = successor process (SO_REUSEPORT, same addresses)
GRACE = unbounded in-process; the supervisor kill timeout is the hard backstop
```

## Contract

`SIGUSR2` is the hot-restart signal; `SIGTERM`/`SIGINT` keep their existing
meaning (shutdown with the 30 s grace window):

1. **Stop accepting.** The process sets the lifecycle to draining *and* closes
   every listening socket. With `SO_REUSEPORT` already enabled by the bind path,
   the successor started on the same addresses owns all new connections — there
   is no window where new clients land on the old process and get a 503.
2. **Finish admitted work.** In-flight HTTP requests complete. A Hyper
   WebSocket tunnel is counted separately through
   `LifecycleState::extend_for_upgraded_tunnel`, so a live tunnel keeps
   `drain_complete()` false until it is torn down (Cap031 accounting).
3. **Exit when idle.** When the last admitted connection/tunnel is released the
   process requests shutdown and exits `0`; `drain_exit` is written to the audit
   stream (`action="drain_exit"`, `detail="drain_without_deadline"`).
4. **Fail closed.** If the successor fails to start, the old process was never
   signalled and keeps serving. If the successor fails between bind and health,
   the supervisor restarts the old unit; the old process only exits after its
   own work is done, never on a timer.

Existing `drain`/`shutdown` behaviour is unchanged: on those paths the
listeners stay open on purpose so `/live` and `/ready` can answer the 503
boundary (KF-P16-014).

## Supervisor procedure (systemd)

```ini
# exyonq.service — one generation
[Service]
Type=notify
ExecStart=/usr/local/bin/exyonq serve --config /etc/exyonq/exyonq.toml
# KillMode=control-group (default) is fine: the successor is a separate unit
# start, not a child re-exec.
```

Upgrade:

```bash
# 1. install the new binary at the same path (atomic rename)
systemctl start exyonq-next.service          # same config, same listen addrs
systemctl is-active --quiet exyonq-next.service   # fail closed if not healthy
# 2. stop accepting on the old generation; it exits when its work is done
systemctl kill --signal=SIGUSR2 exyonq.service
# 3. the old unit's ExecStop/TimeoutStopSec is the hard backstop
timeout 300 bash -c 'while systemctl is-active --quiet exyonq.service; do sleep 1; done'
# 4. rename exyonq-next.service -> exyonq.service for the next generation
```

`SO_REUSEPORT` is set in `bind_tuned` (`core/src/server/mod.rs`) on Unix; both
instances must declare the same `[[server]] listen` set. TLS listeners follow
the same path (the socket is shared, not the TLS session state; sessions are
renegotiated by the successor). `exyonqctl` control (`drain`, `shutdown`) keeps
its bounded semantics; the unbounded upgrade path is the signal, deliberately,
so a supervisor owns the kill timeout.

## Verification (this increment)

| Evidence | Command | Result |
| --- | --- | --- |
| HTTP blue-green journey | `python3 scripts/e2e/ol07-hot-restart-e2e.py` | `OL07_E2E=PASS` — in-flight `/slow` returned `200 slow-ok` **after** `SIGUSR2`; successor bound the same port and served; old exited `0` after draining |
| Live WebSocket journey | `python3 scripts/e2e/ol07-websocket-drain-e2e.py` | `OL07_WS_E2E=PASS` — echo before drain, echo **after** `SIGUSR2` on the same tunnel, new tunnel through the successor, old exited `0` only after its tunnel closed |
| Lifecycle accounting | `cargo test -p exyonq-core --lib lifecycle` | 20 passed — `drain_and_exit_waits_for_live_tunnels_and_closes_listeners`, `stop_accepting_wakes_every_listener_waiter` |
| Old log trail | `EXYONQ_CONTROL_SOCKET=… exyonq serve` | `signal="SIGUSR2"` → `action=drain_exit` → `shutdown requested` → `drain complete active_connections=0` |

Both E2E scripts run the real `exyonq` binary from this tree, a real TCP
backend and the real HTTP/WebSocket wire protocol on loopback; they print `PASS`
only when every assertion held and clean up their processes and temp dirs.

## Limits

- **Linux native and production systemd run: NOT EXECUTED.** The live evidence
  above is macOS arm64. `core/src/server/mod.rs` compiles the `SO_REUSEPORT`
  path on Unix and CI's Linux cross-check builds it, but no Linux instance was
  run for this increment.
- The WebSocket E2E uses a minimal real RFC 6455 echo server, not Home
  Assistant/n8n; the application-level WebSocket suites
  (`scripts/e2e/ws-real-apps-e2e.sh`) still need a running deployment.
- No zero-downtime claim for TLS session resumption or HTTP/3 (`QUIC` sockets
  are not covered by `SO_REUSEPORT` in this design).
- `exyonqctl` does not grow an `upgrade` verb; the supervisor drives the signal.
