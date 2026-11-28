# 090 — Multiple TCP listeners: every distinct `listen` gets its own socket

Status: bug fixed in 0.9.4 (2026-11-28). Host/route scoping per listener remains
open (see §4).

## The bug

`run()` (the production entry point) called `run_on(listen, config)`, and
`run_on` applies `pin_listen`: it rewrites **every** `[[server]].listen` to the
primary address. That helper exists for tests — a fixture's placeholder address
must not bind a real port — but it was on the product path, so a config with two
listeners started one socket and the second virtual server was unreachable. The
runtime already had the machinery for the extra listeners (`NG-25`:
`config.listen_addrs()`, one `accept_loop` per address, tuned bind for the
primary); only the pinning collapsed it.

## The fix

`run()` now calls `run_on_impl(listen, None, config)` directly: the primary
address keeps the tuned accept backend and every other distinct address gets its
own socket and accept loop. `run_on`/`run_on_with_listener` keep pinning for
tests, which is what they were written for.

TLS on a non-primary listener was also broken, because the TLS acceptor was
built from the **primary** listen group only. 0.9.4 adds
`prepare_tls_acceptor_for_listen` plus a per-listener acceptor registry
(`core/src/reload/mod.rs`), so each listener carries the certificates configured
for its own group and a reload/certificate publication refreshes all of them.

HTTP/3 was already per effective address (see
`docs/architecture/086-http3-shared-listeners.md`), so listeners now line up
across TCP, TLS and QUIC.

## Evidence

`scripts/e2e/multi-listen-e2e.sh` (netcup, native Linux amd64, release binary):

```
PASS multi_listen: all three configured listeners are bound
PASS multi_listen: each listener serves its own host/route (A/B/C)
PASS multi_listen: three distinct listening sockets
RESULT=PASS MULTI_LISTEN_E2E
```

The config has a plain listener, a TLS listener with its own certificate and a
third plain listener; the TLS one is exercised with a real TLS handshake, not a
plaintext request.

## 4. Open: listener isolation

Request→route matching still depends on `Host` and, when a route pins it,
`listen_port`. A host configured on listener A can therefore answer on listener
B (global `Host` lookup). nginx scopes virtual servers per `listen`. Closing
this needs the router/selection to filter candidates by the connection's local
port; tracked as **P8** in `docs/architecture/085-nginx-feature-parity.md`. Until
then, treat every listener as having the same virtual-host set, and use
`listen_port` in route matches when two listeners must diverge.
