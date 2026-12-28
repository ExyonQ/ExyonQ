# 087 — L4 stream hardening: per-IP cap and access policy

Status: implemented in 0.9.4 (2026-11-28). Closes rows 4.4–4.6 of
`docs/architecture/085-nginx-feature-parity.md` (the top gap it listed: a
`[[stream]]` to MySQL/Redis was open to any peer that could reach the port).

## Surface

```toml
[[stream]]
name = "mysql"
listen = "127.0.0.1:3306"
upstream = "mysql-pool"
max_connections_per_ip = 32     # absent = unlimited; 0 is rejected

[stream.access]
# Same AP-05 vocabulary as [[route]].access: deny wins for the list form, a
# non-empty allow is an allowlist, entries are `all`, `country:ES` or IP/CIDR.
deny = ["0.0.0.0/8", "169.254.0.0/16"]
# rules = [{ effect = "allow", source = "10.0.0.0/8" }]
[[upstream]]
name = "mysql-pool"

[[upstream.endpoints]]
id = "mysql-a"
address = "127.0.0.1"
port = 3307
```

- `max_connections_per_ip` counts **concurrent** connections from one remote
  IP per listener (TCP connections for `tcp`, live sessions for `udp`). It is
  enforced when the connection is accepted, before a relay task exists, and the
  slot is returned by a guard (`PerIpPermit`) on every exit path — normal close,
  relay error, idle timeout, shutdown — so it cannot leak.
- `[stream.access]` reuses the exact route ACL implementation
  (`CompiledAccessPolicy`), so the decision logic and the `country:XX` rules are
  the same code as HTTP. Country rules require `[geoip] enabled = true` and a
  database; validation fails closed otherwise. The compiled `RuntimePlan` (the
  same MMDB snapshot HTTP uses) is passed to `start_streams_with_country` at
  startup — FIX-01/BUG-01 fixed the previous `None`, which made every
  country-scoped listener fail to start even with a loaded database.
  `methods` is rejected: an L4 listener has no HTTP method.
- Rejection is observable: the peer gets EOF (or a reset) before any relay byte
  and the backend never sees a connection.

## What is NOT included

- No L4 *variables*, maps or rewrite conditions (nginx `if`/`map` on the stream
  module). Row 4.5 stays PARTIAL: per-address decisions exist, per-address
  expressions do not.
- No per-listener global connection cap beyond the existing UDP `max_sessions`.

## Evidence

- FIX-01 regression: `core/tests/fix01_l4_country_startup.rs` (real MMDB plan,
  real bind, and the fail-closed error without `[geoip]`);
  `scripts/e2e/fix01-l4-country-startup-e2e.py` (real binary: country-scoped L4
  starts, negative case exits with the clear error).
- Unit (real config parse/validation): `config/ir/src/stream.rs` tests
  (`access_rejects_*`, `per_ip_cap_must_be_positive`,
  `bind_time_validation_repeats_the_shape_rules`).
- Integration (real listener, real sockets, real echo backend):
  `core/tests/l4_hardening_test.rs`
  - `tcp_per_ip_cap_rejects_second_concurrent_connection`: with
    `max_connections_per_ip = 1` the first connection relays, the second is
    closed with EOF and never reaches the backend, and closing the first
    releases the slot (new connection relays).
  - `tcp_access_deny_closes_before_relay`: `deny = ["127.0.0.1/32"]` closes the
    connection and the backend sees zero connections.
- Commands (Linux, netcup): `cargo test -p exyonq-core --test
  l4_hardening_test` → 2 passed; `cargo test -p exyonq-config-ir` → 228 passed.
