/*
 * Copyright 2026 Antonio Cantallops Alba
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
use exyonq_compat_nginx::{migrate_source, MigrateOptions, MigrateProfile};

fn opts() -> MigrateOptions {
    MigrateOptions {
        profile: MigrateProfile::ReverseProxyMvp,
        ..MigrateOptions::default()
    }
}

#[test]
fn accept_prefix_proxy_emits_upstream_ir() {
    let src = r#"
server {
    listen 127.0.0.1:18080;
    server_name proxy-mvp.local;
    location /api/ {
        proxy_pass http://127.0.0.1:19000/;
    }
}
"#;
    let out = migrate_source("proxy-accept.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        0
    );
    assert!(!out.config.trim().is_empty());
    assert!(out.config.contains("[[upstream]]"));
    assert!(out.config.contains("target = \"http://127.0.0.1:19000\""));
    assert!(out.config.contains("path = \"/api/\"") || out.config.contains("path = \"/api\""));
}

#[test]
fn reject_https_proxy_pass() {
    let src = r#"
server {
    listen 80;
    location / {
        proxy_pass https://127.0.0.1:3000;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

#[test]
fn reject_upstream_block() {
    let src = r#"
upstream backend { server 127.0.0.1:3000; }
server {
    listen 80;
    location / {
        proxy_pass http://backend;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

#[test]
fn reject_proxy_set_header() {
    let src = r#"
server {
    listen 80;
    location / {
        proxy_set_header Host $host;
        proxy_pass http://127.0.0.1:3000;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

#[test]
fn reject_include() {
    let src = r#"
server {
    listen 80;
    include mime.types;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

#[test]
fn reject_variable_in_proxy_pass() {
    let src = r#"
server {
    listen 80;
    location / {
        proxy_pass http://$host:3000;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

#[test]
fn reject_unknown_directive() {
    let src = r#"
server {
    listen 80;
    gzip on;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
"#;
    let out = migrate_source("rej.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        1
    );
    assert!(out.config.trim().is_empty());
}

/// EXQ-24: the reverse-proxy profile used to refuse a `proxy_pass` with a URI
/// part. It is representable now, so the profile accepts it and emits the
/// prefix rewrite nginx performs.
#[test]
fn accept_uri_bearing_proxy_pass() {
    let src = r#"
server {
    listen 80;
    location / {
        proxy_pass http://127.0.0.1:3000/app;
    }
}
"#;
    let out = migrate_source("acc.conf", src, &opts()).expect("migrate");
    assert_eq!(
        out.exit_code_for_profile(MigrateProfile::ReverseProxyMvp, false),
        0
    );
    assert!(
        out.config.contains("^/(.*)$") && out.config.contains("/app/$1"),
        "URI part must be kept as a rewrite:\n{}",
        out.config
    );
}

/// EXQ-24: nginx replaces the matched location prefix with the `proxy_pass`
/// URI part; the migrated IR must carry that rewrite (flag `break`, so the
/// request keeps this route and is forwarded with the rewritten path).
#[test]
fn proxy_pass_uri_part_strips_the_location_prefix() {
    let src = r#"
server {
    listen 127.0.0.1:18080;
    location /api/ {
        proxy_pass http://127.0.0.1:9101/v1/;
    }
}
"#;
    let out = migrate_source("strip.conf", src, &opts()).expect("migrate");
    assert!(
        out.config.contains("rewrite"),
        "proxy_pass URI part must become a rewrite:\n{}",
        out.config
    );
    assert!(
        out.config.contains("^/api/(.*)$"),
        "rewrite pattern must keep the location prefix:\n{}",
        out.config
    );
    assert!(
        out.config.contains("/v1/$1"),
        "rewrite replacement must keep the proxy_pass URI and the remainder:\n{}",
        out.config
    );
    assert!(
        out.config.contains("flag = \"break\"") || out.config.contains("flag = \"Break\""),
        "the prefix strip must not rematch another route:\n{}",
        out.config
    );
}

/// A `proxy_pass` without a URI part keeps nginx's "forward the original URI"
/// behaviour: no rewrite is emitted.
#[test]
fn proxy_pass_without_uri_part_has_no_rewrite() {
    let src = r#"
server {
    listen 127.0.0.1:18080;
    location /api/ {
        proxy_pass http://127.0.0.1:9101;
    }
}
"#;
    let out = migrate_source("nourl.conf", src, &opts()).expect("migrate");
    assert!(
        !out.config.contains("rewrite"),
        "no URI part means no rewrite:\n{}",
        out.config
    );
}
