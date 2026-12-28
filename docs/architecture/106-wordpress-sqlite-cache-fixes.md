# 106 — WordPress image: SQLite exposure, cache, compression, purge and canonical host

Status: **IMPLEMENTED locally (2026-12-06)**. Image `exyonq/exyonq-wordpress:0.9.3`.
No publication is claimed.

## 1. SQLite outside the document root and denied (P0)

Root cause: `/var/www/html/wp-content/database/db.sqlite` was inside the
`wp-content` static route. `.htaccess` is an overlay only on the `/` PHP route,
so it never applied to the static prefix; `Static` served the file with the
route's 30-day immutable cache header. The sensitive-extension list did not
include SQLite names.

Fix (defence in depth):

1. The default `DB_PATH` is `/var/lib/exyonq/wordpress/db.sqlite`, outside the
   document root, on the declared `VOLUME /var/lib/exyonq`.
2. A terminal route `wp-content-database-deny` matches `/wp-content/database`
   before the static `wp-content` route and denies it (`403`), covering the
   legacy location, `-wal`/`-shm`/`-journal`, dumps and backups.
3. `crates/exyonq-mod-static/src/sensitive.rs` denies `sqlite`, `sqlite3`,
   `sqlite-wal`, `sqlite-shm`, `sqlite-journal`, `db*`, `sql`, `dump`, `bak`,
   `backup`, `old`, `orig`, `swp` as a second layer.

Upgrade of an existing 0.9.3 volume: the entrypoint reads the persisted
`DB_PATH`; if it is the legacy location it creates a consistent snapshot with
`VACUUM INTO` (`db-migrate.php`), verifies `PRAGMA integrity_check`, renames it
with mode 0600, updates `DB_PATH` atomically, and **keeps the old file** as the
rollback copy. If a previous interrupted migration left `DB_PATH` on the new
path but the file only in the legacy location, it recovers from that copy. If
neither exists, it exits non-zero instead of creating an empty site.

## 2. Cache plugin activation

The plugin remains a normal plugin, not a must-use plugin. A small mu-plugin
`exyonq-cache-autoload.php` calls WordPress' `activate_plugin()` once after
`is_blog_installed()`, records `exyonq_cache_autoload_done`, and never rewrites
`active_plugins`. An intentional deactivation after that marker is preserved.
Fresh installs and 0.9.3-volume upgrades are both covered. Explicit opt-out:
`EXYONQ_WP_CACHE_AUTOLOAD=0` (writes `/run/exyonq/cache-autoload-optout`).

## 3. Compression

`packaging/release/conf/wordpress.toml` enables `[modules.compression]`; HTML,
JS, CSS, JSON and XML are negotiated as gzip, Brotli or zstd depending on
`Accept-Encoding`. `Vary: Accept-Encoding` is preserved; no cache key is
changed. Identity responses remain available.

## 4. Purge of an absent URL

`not_found` used to be an audit `failure` and the plugin persisted it as a
failed/empty outcome, producing WARN lines. `CachePurgeOutcome` now has
`not_found: bool`; the operation is `ok:true`, `purged_entries:0`, and the JSON
response carries `not_found:true`. The plugin records `empty`, the audit line is
`result=success` with zero entries, and no WARN is emitted.

## 5. Canonical host

Root cause: WordPress core `redirect_canonical` builds a redirect from the
requested Host. With the persisted `home` on another origin, a non-canonical
Host redirects to the same Host/port, so following it repeats.

`mu-plugins/exyonq-canonical.php` compares `HTTP_HOST` and scheme with the
persisted `home` option (or `WP_HOME`) at `template_redirect` priority 0; a
mismatch gets one 301 to the canonical origin preserving path/query, and an
already-canonical request is left alone. No host is hardcoded. Cost: one PHP
request for the non-canonical 301 (the redirect is evaluated before templates);
a server-level ExyonQ canonical redirect is a future optimisation, not a
correctness requirement. `X-Forwarded-*` is never trusted for this decision.

## Verification

- Fresh install (`wp-c4`, port 18086): plugin active after install; `/`
  MISS→HIT; publish via `wp_insert_post` → MISS with new marker → HIT; SQLite
  and sidecars 403; HTML/JS gzip/br/zstd decode byte-identically; non-canonical
  Host 301 to the persisted origin; absent purge `ok:true,not_found:true`, audit
  success, no WARN.
- Clean 0.9.3-volume upgrade (`wp-legacy-up`, port 18090): DB migrated to
  `/var/lib/exyonq/wordpress/db.sqlite`, integrity checked, old copy kept,
  `DB_PATH` updated, home retains the legacy marker, plugin active, mu-plugins
  refreshed into the volume, legacy DB route 403.
- Published 0.9.3 image before fix: `/wp-content/database/db.sqlite` was `200`,
  `SQLite format 3`, `cache-control: public, max-age=2592000, immutable`.

## Final pinned-base build

The earlier Chainguard R2 timeout was transient. On 2026-12-07 the pinned base
`cgr.dev/chainguard/wolfi-base:latest@sha256:5172a213d2bba8b1c9ca11957db65562b52b0f9844583a0347318ea5fd8e3aa5`
pulled successfully and the real Dockerfile built end to end:

- image `exyonq-wordpress:wp-fix-final`
  `sha256:23fb3e5465f1515a204bfc069e4c9ebdec60d815158118310c7de514a6121dd1`
  (arm64);
- image `exyonq-wordpress:wp-fix-final-amd64`
  `sha256:7d497fbc417aa9cfae59658bd79b794c3091c4d9aef66f9ac226928bfedf45a1`
  (amd64, built natively on the Netcup x86_64 host);
- the fetcher and runtime stages both use the pinned Wolfi digest;
- PHP 8.5.13, WordPress 7.1.4, sqlite-database-integration 3.1.3,
  `exyonq 0.9.3`;
- fresh install: cache active, DB at `/var/lib/exyonq/wordpress/db.sqlite`,
  SQLite paths 403, gzip/br/zstd decode byte-identically, canonical 301,
  absent purge success/no WARN, WAF SQLi/XSS 403, login `[200 × 11, 429 × 4]`,
  assets `[200 × 15]`;
- clean 0.9.3 volume upgrade: DB migrated and integrity-checked, old copy kept,
  `DB_PATH` updated, legacy marker preserved, old DB 403, plugin active;
- the same fresh-install and upgrade checks ran on the native amd64 image:
  SQLite 403, WAF SQLi/XSS 403, admin body 302, comments 403, canonical 301,
  login `[200 × 11, 429 × 4]`, assets `[200 × 15]`, gzip/br/zstd, and
  `Legacy AMD64 Marker 13579` preserved across the 0.9.3 volume upgrade.

## Limits

Both arm64 and native amd64 images built; no publication and no multi-arch
index was assembled. Canonical handshake/proxy scheme (`X-Forwarded-Proto`) is not
trusted; HTTPS behind a proxy requires a canonical `WP_HOME` and the existing
trusted-proxy configuration.
