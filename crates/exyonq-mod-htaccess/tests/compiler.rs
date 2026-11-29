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
//! Compiler and inheritance tests.

use exyonq_mod_htaccess::{
    compile_from_discovered, compile_vhost_overlay, DiscoveredFile, OverlayPublisher,
};
use exyonq_module_api::{lookup_overlay, lookup_overlay_access, lookup_overlay_auth};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn redirect_compiles_and_lookup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::write(root.join(".htaccess"), "Redirect 301 /old /new\n").expect("write");
    let out = compile_vhost_overlay("site-a", root, 1).expect("compile");
    let result = lookup_overlay("/old", &out.overlay);
    assert!(matches!(
        result,
        exyonq_module_api::OverlayLookupResult::Redirect { status: 301, .. }
    ));
}

#[test]
fn subdir_inheritance_override() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir(root.join("admin")).expect("mkdir");
    std::fs::write(root.join(".htaccess"), "Redirect 301 /old /root-new\n").expect("write");
    std::fs::write(
        root.join("admin/.htaccess"),
        "Redirect 301 /admin-only /admin-new\n",
    )
    .expect("write");
    let out = compile_vhost_overlay("site-a", root, 1).expect("compile");
    assert!(out
        .overlay
        .entries
        .iter()
        .any(|e| e.directory.0 == "/admin/"));
}

#[test]
fn invalid_redirect_rejected_in_report() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "Redirect 999 /a /b\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(!out.report.errors.is_empty());
}

#[test]
fn require_all_denied_compiles_as_access_deny() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "Require all denied\nRedirect 301 /old /new\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.is_empty(),
        "errors={:?}",
        out.report.errors
    );
    let access = lookup_overlay_access("/", &out.overlay).expect("compiled access policy");
    assert!(!access.allows("192.0.2.1".parse().unwrap(), "GET"));
}

#[test]
fn q03_header_and_expires_fail_closed() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "Header set X-Frame-Options SAMEORIGIN\nExpiresActive On\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(out
        .report
        .errors
        .iter()
        .any(|e| { e.contains("EXY-HTACCESS-0002") && e.to_ascii_lowercase().contains("header") }));
    assert!(out.report.errors.iter().any(|e| {
        e.contains("EXY-HTACCESS-0002") && e.to_ascii_lowercase().contains("expires")
    }));
}

#[test]
fn q03_filesmatch_container_fail_closed() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "<FilesMatch \"\\.env$\">\nRequire all denied\n</FilesMatch>\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.iter().any(|e| {
            e.contains("EXY-HTACCESS-0002") && e.to_ascii_lowercase().contains("filesmatch")
        }),
        "errors={:?}",
        out.report.errors
    );
}

#[test]
fn publish_accepts_require_all_denied() {
    use exyonq_mod_htaccess::{compile_and_publish, HtaccessSite};
    let publisher = Arc::new(OverlayPublisher::new(1));
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join(".htaccess"), "Redirect 301 /old /new\n").expect("write");
    let site = HtaccessSite {
        site_id: "site-a".into(),
        document_root: tmp.path().to_path_buf(),
    };
    compile_and_publish(&site, &publisher).expect("good publish");
    let gen_ok = publisher.overlay_generation();
    std::fs::write(
        tmp.path().join(".htaccess"),
        "Require all denied\nRedirect 301 /old /new\n",
    )
    .expect("write");
    let gen_new = compile_and_publish(&site, &publisher).expect("ACL publish");
    assert!(gen_new > gen_ok);
    let overlay = publisher.get("site-a").expect("published overlay");
    let access = lookup_overlay_access("/", &overlay).expect("published access policy");
    assert!(!access.allows("192.0.2.1".parse().unwrap(), "GET"));
}

#[test]
fn publish_fail_closed_keeps_previous_generation() {
    let publisher = Arc::new(OverlayPublisher::new(1));
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join(".htaccess"), "Redirect 301 /old /new\n").expect("write");
    let good = compile_vhost_overlay("site-a", tmp.path(), 1).expect("compile");
    publisher
        .publish(exyonq_module_api::RuntimePatchVhostOverlay {
            site_id: "site-a".into(),
            plan_generation: 1,
            overlay: good.overlay,
        })
        .expect("publish");
    let gen1 = publisher.overlay_generation();
    publisher.record_compile_failure();
    assert_eq!(publisher.overlay_generation(), gen1);
}

#[test]
fn directory_index_inheritance_and_override() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir(root.join("admin")).expect("mkdir");
    std::fs::write(root.join(".htaccess"), "DirectoryIndex index.html\n").expect("write");
    std::fs::write(root.join("admin/.htaccess"), "DirectoryIndex admin.html\n").expect("write");
    let out = compile_vhost_overlay("site-a", root, 1).expect("compile");
    let admin_entry = out
        .overlay
        .entries
        .iter()
        .find(|e| e.directory.0 == "/admin/")
        .expect("admin entry");
    assert_eq!(
        admin_entry.directory_index.as_ref().map(|v| v[0].as_str()),
        Some("admin.html")
    );
    let root_lookup = lookup_overlay("/blog/", &out.overlay);
    if let exyonq_module_api::OverlayLookupResult::Continue {
        directory_index, ..
    } = root_lookup
    {
        assert_eq!(
            directory_index.as_ref().map(|v| v[0].as_str()),
            Some("index.html")
        );
    } else {
        panic!("expected continue at /blog/");
    }
}

#[test]
fn directory_index_invalid_candidate_rejected() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "DirectoryIndex ../escape\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(!out.report.errors.is_empty());
}

#[test]
fn directory_index_candidate_limit_enforced() {
    let args = (0..33)
        .map(|i| format!("index{i}.html"))
        .collect::<Vec<_>>();
    let content = format!("DirectoryIndex {}\n", args.join(" "));
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content,
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(!out.report.errors.is_empty());
}

#[test]
fn directory_index_order_preserved() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "DirectoryIndex a.html b.html c.html\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    let entry = &out.overlay.entries[0];
    let list = entry.directory_index.as_ref().expect("list");
    assert_eq!(list[0], "a.html");
    assert_eq!(list[1], "b.html");
    assert_eq!(list[2], "c.html");
}

#[test]
fn traversal_path_rejected_at_compile() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "Redirect 301 /../escape /x\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(!out.report.errors.is_empty());
}

#[test]
fn basic_auth_compiles_and_inherits_to_subdirectories() {
    let files = vec![
        DiscoveredFile {
            absolute: PathBuf::from("/virtual/.htaccess"),
            relative_directory: "/".into(),
            content: "AuthType Basic\nAuthName \"Restricted\"\nAuthUserFile /srv/.htpasswd\nRequire valid-user\n"
                .into(),
        },
        DiscoveredFile {
            absolute: PathBuf::from("/virtual/admin/.htaccess"),
            relative_directory: "/admin/".into(),
            content: "DirectoryIndex index.html\n".into(),
        },
    ];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.is_empty(),
        "errors={:?}",
        out.report.errors
    );

    let root = lookup_overlay_auth("/secret.txt", &out.overlay).expect("root auth");
    assert_eq!(root.realm, "Restricted");
    assert_eq!(root.user_file, "/srv/.htpasswd");
    let inherited = lookup_overlay_auth("/admin/secret.txt", &out.overlay).expect("inherited");
    assert_eq!(inherited, root);
}

#[test]
fn basic_auth_without_user_file_fails_closed() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "AuthType Basic\nAuthName \"Restricted\"\nRequire valid-user\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report
            .errors
            .iter()
            .any(|e| e.contains("EXY-HTACCESS-0003") && e.contains("AuthUserFile")),
        "errors={:?}",
        out.report.errors
    );
}

#[test]
fn require_ip_and_method_compile_to_access_policy() {
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: "Require ip 192.0.2.0/24\nRequire method GET\n".into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.is_empty(),
        "errors={:?}",
        out.report.errors
    );
    let access = lookup_overlay_access("/", &out.overlay).expect("compiled access policy");
    assert!(access.allows("192.0.2.10".parse().unwrap(), "GET"));
    assert!(!access.allows("198.51.100.1".parse().unwrap(), "GET"));
    assert!(!access.allows("192.0.2.10".parse().unwrap(), "POST"));
}

/// EXQ-22: Apache writes `RewriteRule` flags inside brackets. `[L]` is the
/// most common flag in the wild and used to be rejected as
/// `unsupported RewriteRule flag`, which discarded the whole overlay.
#[test]
fn standard_bracket_flags_compile_without_error() {
    let files = vec![
        DiscoveredFile {
            absolute: PathBuf::from("/virtual/.htaccess"),
            relative_directory: "/".into(),
            content: "RewriteEngine On\nRewriteRule ^a$ /b [L]\nRewriteRule ^c$ /d [R=301,L]\n"
                .into(),
        },
        DiscoveredFile {
            absolute: PathBuf::from("/virtual/secret/.htaccess"),
            relative_directory: "/secret/".into(),
            content: "Require all denied\n".into(),
        },
    ];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.is_empty(),
        "bracket flags must not fail the overlay: {:?}",
        out.report.errors
    );
    // The `[R=301]` rule is a literal redirect and compiles; the `[L]` rule is
    // an internal rewrite outside the literal compiler and stays parsed-only
    // (reported, not an error that would discard the ACL below).
    assert!(
        out.report.executed >= 2,
        "executed={:?}",
        out.report.diagnostics
    );
    let access = lookup_overlay_access("/secret/", &out.overlay)
        .expect("nested Require all denied must survive the [L] rewrite");
    assert!(!access.allows("192.0.2.1".parse().unwrap(), "GET"));
}

/// The stock WordPress `.htaccess` is the reference for EXQ-22: the ACLs of
/// the document root must survive it, so it has to compile (the `<IfModule>`
/// wrapper is transparent because the module is emulated).
#[test]
fn stock_wordpress_htaccess_compiles() {
    let content = "# BEGIN WordPress\n\
<IfModule mod_rewrite.c>\n\
RewriteEngine On\n\
RewriteBase /\n\
RewriteRule ^index\\.php$ - [L]\n\
RewriteCond %{REQUEST_FILENAME} !-f\n\
RewriteCond %{REQUEST_FILENAME} !-d\n\
RewriteRule . /index.php [L]\n\
</IfModule>\n\
# END WordPress\n";
    let files = vec![DiscoveredFile {
        absolute: PathBuf::from("/virtual/.htaccess"),
        relative_directory: "/".into(),
        content: content.into(),
    }];
    let out = compile_from_discovered("site", Path::new("/virtual"), 1, files).expect("compile");
    assert!(
        out.report.errors.is_empty(),
        "stock WordPress .htaccess must compile: {:?}",
        out.report.errors
    );
    assert!(
        out.overlay
            .entries
            .iter()
            .any(|entry| entry.front_controller.is_some()),
        "the catch-all rule must compile to a front controller"
    );
}
