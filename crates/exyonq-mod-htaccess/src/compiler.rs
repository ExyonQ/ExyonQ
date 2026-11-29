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
//! Offline semantic analysis and compilation to [`VhostOverlay`].

use crate::ast::{DirectiveSupport, ParsedDirective, ParsedFile};
use crate::discovery::{discover_htaccess_files, DiscoveredFile, DiscoveryError};
use crate::parser::{parse_htaccess, ParseError};
use crate::report::CompileReport;
use exyonq_module_api::{
    validate_directory_index_candidate, validate_front_controller_target, CompiledAccessPolicy,
    CompiledBasicAuth, CompiledFrontController, CompiledRedirectRule, CompiledRewriteRedirect,
    NormalizedDirectory, OverlayEntry, VhostOverlay, MAX_AUTH_REALM_LEN, MAX_AUTH_USER_FILE_LEN,
    MAX_DIRECTORY_INDEX_CANDIDATES, MAX_DIRECTORY_INDEX_CANDIDATE_LEN,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("discovery failed: {0}")]
    Discovery(#[from] DiscoveryError),
    #[error("parse failed: {0}")]
    Parse(#[from] ParseError),
    #[error("compile failed: {0}")]
    Message(String),
}

#[derive(Debug, Clone, Default)]
struct PendingRewriteConds {
    require_not_file: bool,
    require_not_directory: bool,
    poisoned: bool,
}

#[derive(Debug, Clone, Default)]
struct AuthDraft {
    auth_type: Option<String>,
    realm: Option<String>,
    user_file: Option<String>,
    require_valid_user: bool,
}

#[derive(Debug, Clone, Default)]
struct AccessDraft {
    allow: Vec<String>,
    deny: Vec<String>,
    methods: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct DirState {
    directory_index: Option<Vec<String>>,
    redirects: Vec<CompiledRedirectRule>,
    rewrite_redirects: Vec<CompiledRewriteRedirect>,
    indexes_disabled: bool,
    rewrite_engine: bool,
    pending_rewrite_conds: PendingRewriteConds,
    front_controller: Option<CompiledFrontController>,
    auth: AuthDraft,
    access: AccessDraft,
}

pub struct CompileOutput {
    pub overlay: VhostOverlay,
    pub report: CompileReport,
}

pub fn compile_vhost_overlay(
    site_id: &str,
    document_root: &Path,
    generation: u64,
) -> Result<CompileOutput, CompileError> {
    let discovered = discover_htaccess_files(document_root)?;
    compile_from_discovered(site_id, document_root, generation, discovered)
}

pub fn compile_from_discovered(
    site_id: &str,
    document_root: &Path,
    generation: u64,
    discovered: Vec<DiscoveredFile>,
) -> Result<CompileOutput, CompileError> {
    let mut report = CompileReport::default();
    let mut per_dir: BTreeMap<String, DirState> = BTreeMap::new();

    for file in discovered {
        let parsed = parse_htaccess(&file.absolute.display().to_string(), &file.content)?;
        let dir_key = normalize_directory_key(&file.relative_directory);
        let state = per_dir.entry(dir_key).or_default();
        apply_file(state, &parsed, &mut report);
    }

    let merged = merge_inheritance(&per_dir);
    let mut entries: Vec<OverlayEntry> = Vec::with_capacity(merged.len());
    for (directory, state) in merged {
        let auth = match compile_auth(&directory, &state.auth) {
            Ok(auth) => auth,
            Err(err) => {
                report.errors.push(err);
                None
            }
        };
        let access = match compile_access(&directory, &state.access) {
            Ok(access) => access,
            Err(err) => {
                report.errors.push(err);
                None
            }
        };
        entries.push(OverlayEntry {
            directory: NormalizedDirectory(directory),
            directory_index: state
                .directory_index
                .map(|v| Arc::<[String]>::from(v.into_boxed_slice())),
            redirect_rules: Arc::from(state.redirects.into_boxed_slice()),
            rewrite_redirects: Arc::from(state.rewrite_redirects.into_boxed_slice()),
            indexes_disabled: state.indexes_disabled,
            front_controller: state.front_controller,
            auth,
            access,
        });
    }
    entries.sort_by_key(|e| std::cmp::Reverse(e.directory.0.len()));

    report.executed = report
        .diagnostics
        .iter()
        .filter(|d| d.starts_with("executed:"))
        .count();
    report.parsed_only = report
        .diagnostics
        .iter()
        .filter(|d| d.starts_with("parsed:"))
        .count();
    report.unknown = report
        .diagnostics
        .iter()
        .filter(|d| d.starts_with("unknown:"))
        .count();

    Ok(CompileOutput {
        overlay: VhostOverlay {
            generation,
            site_id: site_id.to_string(),
            document_root: document_root.display().to_string(),
            entries: Arc::from(entries.into_boxed_slice()),
        },
        report,
    })
}

fn normalize_directory_key(dir: &str) -> String {
    let mut s = dir.replace('\\', "/");
    if !s.starts_with('/') {
        s.insert(0, '/');
    }
    if s != "/" && !s.ends_with('/') {
        s.push('/');
    }
    s
}

fn apply_file(state: &mut DirState, file: &ParsedFile, report: &mut CompileReport) {
    for directive in &file.directives {
        match classify_and_apply(state, directive, report) {
            Ok(DirectiveSupport::Executed) => {
                report.push_diag(format!(
                    "executed:{}:{}:{}",
                    directive.loc.file, directive.loc.line, directive.name
                ));
            }
            Ok(DirectiveSupport::ParsedOnly) => {
                report.push_diag(format!(
                    "parsed:{}:{}:{}",
                    directive.loc.file, directive.loc.line, directive.name
                ));
            }
            Ok(DirectiveSupport::Unknown) => {
                report.push_diag(format!(
                    "unknown:{}:{}:{}",
                    directive.loc.file, directive.loc.line, directive.name
                ));
            }
            Err(msg) => report.errors.push(msg),
        }
    }
}

fn classify_and_apply(
    state: &mut DirState,
    d: &ParsedDirective,
    report: &mut CompileReport,
) -> Result<DirectiveSupport, String> {
    match d.name.as_str() {
        "directoryindex" => {
            if d.args.is_empty() {
                return Err(format!(
                    "{}:{} DirectoryIndex missing args",
                    d.loc.file, d.loc.line
                ));
            }
            let validated = validate_directory_index_list(&d.args)?;
            state.directory_index = Some(validated);
            Ok(DirectiveSupport::Executed)
        }
        "redirect" => {
            let (status, from, to) = parse_redirect_args(d)?;
            validate_literal_path(&from)?;
            validate_redirect_target(&to)?;
            state.redirects.push(CompiledRedirectRule {
                from_path: from,
                status,
                location: to,
            });
            Ok(DirectiveSupport::Executed)
        }
        "redirectmatch" => {
            let _ = d.args.len();
            report.push_diag(format!(
                "parsed:{}:{} RedirectMatch not executed in v0",
                d.loc.file, d.loc.line
            ));
            Ok(DirectiveSupport::ParsedOnly)
        }
        "rewriteengine" => {
            let mode = d.args.first().map(|s| s.to_ascii_lowercase());
            state.rewrite_engine = matches!(mode.as_deref(), Some(s) if s == "on");
            Ok(DirectiveSupport::Executed)
        }
        "rewritebase" => {
            report.push_diag(format!(
                "parsed:{}:{} RewriteBase not executed in v0",
                d.loc.file, d.loc.line
            ));
            Ok(DirectiveSupport::ParsedOnly)
        }
        "rewriterule" => {
            if !state.rewrite_engine {
                return Ok(DirectiveSupport::ParsedOnly);
            }
            if is_noop_rewrite_rule(d) {
                state.pending_rewrite_conds = PendingRewriteConds::default();
                return Ok(DirectiveSupport::ParsedOnly);
            }
            if let Some(fc) = compile_front_controller_rule(&state.pending_rewrite_conds, d)? {
                state.front_controller = Some(fc);
                state.pending_rewrite_conds = PendingRewriteConds::default();
                Ok(DirectiveSupport::Executed)
            } else if let Some(rule) = compile_safe_rewrite_redirect(d)? {
                state.pending_rewrite_conds = PendingRewriteConds::default();
                state.rewrite_redirects.push(rule);
                Ok(DirectiveSupport::Executed)
            } else {
                state.pending_rewrite_conds = PendingRewriteConds::default();
                Ok(DirectiveSupport::ParsedOnly)
            }
        }
        "rewritecond" => {
            if !state.rewrite_engine {
                return Ok(DirectiveSupport::ParsedOnly);
            }
            match parse_front_controller_cond(d) {
                Some(kind) => {
                    if !state.pending_rewrite_conds.poisoned {
                        match kind {
                            RewriteCondKind::NotFile => {
                                state.pending_rewrite_conds.require_not_file = true;
                            }
                            RewriteCondKind::NotDirectory => {
                                state.pending_rewrite_conds.require_not_directory = true;
                            }
                        }
                    }
                }
                None => {
                    state.pending_rewrite_conds = PendingRewriteConds {
                        poisoned: true,
                        ..PendingRewriteConds::default()
                    };
                    report.push_diag(format!(
                        "parsed:{}:{} RewriteCond unsupported for front controller",
                        d.loc.file, d.loc.line
                    ));
                }
            }
            Ok(DirectiveSupport::ParsedOnly)
        }
        "errordocument" => Ok(DirectiveSupport::ParsedOnly),
        "options" => {
            for arg in &d.args {
                if arg.eq_ignore_ascii_case("-indexes") {
                    state.indexes_disabled = true;
                } else if arg.eq_ignore_ascii_case("+indexes") {
                    return Err(format!(
                        "{}:{} Options +Indexes unsupported",
                        d.loc.file, d.loc.line
                    ));
                } else {
                    report.push_diag(format!(
                        "parsed:{}:{} Options `{}` not executed",
                        d.loc.file, d.loc.line, arg
                    ));
                }
            }
            Ok(DirectiveSupport::Executed)
        }
        "authtype" => {
            if d.args.len() != 1 {
                return Err(format!(
                    "{}:{} AuthType expects one argument",
                    d.loc.file, d.loc.line
                ));
            }
            if !d.args[0].eq_ignore_ascii_case("basic") {
                return Err(format!(
                    "EXY-HTACCESS-0003 {}:{} `AuthType` — only Basic is supported; ACL is AP-05",
                    d.loc.file, d.loc.line
                ));
            }
            state.auth.auth_type = Some("basic".into());
            Ok(DirectiveSupport::Executed)
        }
        "authname" => {
            if d.args.len() != 1 || d.args[0].trim().is_empty() {
                return Err(format!(
                    "{}:{} AuthName expects one non-empty realm",
                    d.loc.file, d.loc.line
                ));
            }
            if d.args[0].len() > MAX_AUTH_REALM_LEN || d.args[0].chars().any(char::is_control) {
                return Err(format!(
                    "{}:{} AuthName realm is invalid or too long",
                    d.loc.file, d.loc.line
                ));
            }
            state.auth.realm = Some(d.args[0].clone());
            Ok(DirectiveSupport::Executed)
        }
        "authuserfile" => {
            if d.args.len() != 1 || d.args[0].trim().is_empty() {
                return Err(format!(
                    "{}:{} AuthUserFile expects one non-empty path",
                    d.loc.file, d.loc.line
                ));
            }
            let path = &d.args[0];
            if path.len() > MAX_AUTH_USER_FILE_LEN
                || path.contains('\0')
                || !Path::new(path).is_absolute()
            {
                return Err(format!(
                    "{}:{} AuthUserFile must be an absolute bounded path",
                    d.loc.file, d.loc.line
                ));
            }
            state.auth.user_file = Some(path.clone());
            Ok(DirectiveSupport::Executed)
        }
        "require" => {
            let Some(kind) = d.args.first().map(|s| s.to_ascii_lowercase()) else {
                return Err(format!(
                    "EXY-HTACCESS-0003 {}:{} `Require` expects an argument",
                    d.loc.file, d.loc.line
                ));
            };
            match kind.as_str() {
                "valid-user" if d.args.len() == 1 => {
                    state.auth.require_valid_user = true;
                }
                "ip" if d.args.len() >= 2 => {
                    state.access.allow.extend(d.args[1..].iter().cloned());
                }
                "method" if d.args.len() >= 2 => {
                    state.access.methods.extend(d.args[1..].iter().cloned());
                }
                "not" if d.args.len() == 3 && d.args[1].eq_ignore_ascii_case("ip") => {
                    state.access.deny.push(d.args[2].clone());
                }
                "all" if d.args.len() == 2 && d.args[1].eq_ignore_ascii_case("granted") => {
                    // Explicitly public: no restriction to compile.
                }
                "all" if d.args.len() == 2 && d.args[1].eq_ignore_ascii_case("denied") => {
                    state.access.deny.push("all".into());
                }
                _ => {
                    return Err(format!(
                        "EXY-HTACCESS-0003 {}:{} `Require` — supported: valid-user, ip, method, all granted/denied, not ip",
                        d.loc.file, d.loc.line
                    ));
                }
            }
            Ok(DirectiveSupport::Executed)
        }
        "allow" | "deny" | "order" | "satisfy" => Err(format!(
            "EXY-HTACCESS-0003 {}:{} `{other}` — legacy Allow/Deny/Order/Satisfy is not applied; use `Require ip`/`Require method` or [[route]] access",
            d.loc.file,
            d.loc.line,
            other = d.name
        )),
        // EXQ-22: `<IfModule mod_rewrite.c>` is the standard wrapper of the
        // stock WordPress `.htaccess` and the module it tests for is the one
        // this overlay emulates, so the wrapper is transparent: the inner
        // directives are compiled normally. A negated condition (`!mod_x`)
        // means the opposite and cannot be honoured — fail closed.
        "<ifmodule" | "<ifdefine" => {
            let raw = d.args.first().map(String::as_str).unwrap_or("");
            if raw.contains('!') {
                return Err(format!(
                    "EXY-HTACCESS-0003 {}:{} `{}` — negated container conditions are not supported",
                    d.loc.file, d.loc.line, d.name
                ));
            }
            // `apply_file` emits the `parsed:` diagnostic for ParsedOnly.
            Ok(DirectiveSupport::ParsedOnly)
        }
        other => {
            if let Some(msg) = q03_fail_closed_error(d.loc.file.as_str(), d.loc.line, other) {
                return Err(msg);
            }
            report.push_diag(format!("unknown:{}:{}:{}", d.loc.file, d.loc.line, other));
            Ok(DirectiveSupport::Unknown)
        }
    }
}

/// Q-03 / ADR-055: security / header / expires / container directives must fail compile.
fn q03_fail_closed_error(file: &str, line: u32, name: &str) -> Option<String> {
    let n = name.trim_start_matches('<').to_ascii_lowercase();
    let (code, alt) = match n.as_str() {
        "deny" | "allow" | "order" | "satisfy" | "allowoverride" | "authgroupfile" => (
            "EXY-HTACCESS-0003",
            "use WAF ip_filter / [[route]] access (F6) — overlay never enforces ACL",
        ),
        "php_value" | "php_flag" => (
            "EXY-HTACCESS-0003",
            "set PHP options in the FPM pool / app — not applied by ExyonQ overlay",
        ),
        "header" => (
            "EXY-HTACCESS-0002",
            "set response headers in the app or wait for F5 add_header (F1-R19) — not applied",
        ),
        "expiresactive" | "expiresbytype" | "expiresdefault" => (
            "EXY-HTACCESS-0002",
            "use [[cache_policy]] / F5 cache_headers — Expires* not applied by overlay",
        ),
        "filesmatch" | "files" | "directory" | "ifmodule" | "limit" | "limitexcept"
        | "ifdefine" | "else" | "elseif" => (
            "EXY-HTACCESS-0002",
            "container directives are not executed — move rules to IR routes / WAF",
        ),
        _ => return None,
    };
    Some(format!("{code} {file}:{line} `{name}` — {alt}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RewriteCondKind {
    NotFile,
    NotDirectory,
}

fn parse_front_controller_cond(d: &ParsedDirective) -> Option<RewriteCondKind> {
    if d.args.len() < 2 {
        return None;
    }
    let test = d.args[0].as_str();
    let negate = d.args[1].eq_ignore_ascii_case("!-f")
        || d.args[1].eq_ignore_ascii_case("!-d")
        || d.args[1].eq_ignore_ascii_case("!f")
        || d.args[1].eq_ignore_ascii_case("!d");
    if !negate {
        return None;
    }
    if test != "%{REQUEST_FILENAME}" {
        return None;
    }
    if d.args[1].eq_ignore_ascii_case("!-f") || d.args[1].eq_ignore_ascii_case("!f") {
        return Some(RewriteCondKind::NotFile);
    }
    if d.args[1].eq_ignore_ascii_case("!-d") || d.args[1].eq_ignore_ascii_case("!d") {
        return Some(RewriteCondKind::NotDirectory);
    }
    None
}

fn is_noop_rewrite_rule(d: &ParsedDirective) -> bool {
    d.args.len() >= 2 && (d.args[1] == "-" || d.args[1] == "/dev/null")
}

fn compile_front_controller_rule(
    pending: &PendingRewriteConds,
    d: &ParsedDirective,
) -> Result<Option<CompiledFrontController>, String> {
    if pending.poisoned {
        return Ok(None);
    }
    if !pending.require_not_file || !pending.require_not_directory {
        return Ok(None);
    }
    if d.args.len() < 2 {
        return Ok(None);
    }
    let pattern = d.args[0].as_str();
    let replacement = d.args[1].as_str();
    let flags = d.args.get(2).map(String::as_str).unwrap_or("");
    if !is_catch_all_rewrite_pattern(pattern) {
        return Ok(None);
    }
    if replacement.contains('$') || replacement.contains('%') {
        return Ok(None);
    }
    if !parse_internal_rewrite_flags(flags)? {
        return Ok(None);
    }
    let target = normalize_internal_rewrite_target(replacement)?;
    if !validate_front_controller_target(&target) {
        return Err(format!(
            "{}:{} invalid front-controller target `{target}`",
            d.loc.file, d.loc.line
        ));
    }
    Ok(Some(CompiledFrontController {
        target_uri: Arc::from(target),
        require_not_file: true,
        require_not_directory: true,
        preserve_query: true,
    }))
}

fn is_catch_all_rewrite_pattern(pattern: &str) -> bool {
    matches!(pattern, "." | "^" | "^.*$" | "^.*" | ".*")
}

fn normalize_internal_rewrite_target(replacement: &str) -> Result<String, String> {
    if replacement.starts_with("http://") || replacement.starts_with("https://") {
        return Err("external front-controller target unsupported".into());
    }
    let path = if replacement.starts_with('/') {
        replacement.to_string()
    } else {
        format!("/{replacement}")
    };
    Ok(path)
}

fn parse_internal_rewrite_flags(flags: &str) -> Result<bool, String> {
    let flags = flags.trim();
    let inner = flags
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(flags);
    if inner.is_empty() {
        return Ok(true);
    }
    for flag in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if flag.eq_ignore_ascii_case("l") || flag.eq_ignore_ascii_case("last") {
            continue;
        }
        if flag.eq_ignore_ascii_case("nc") {
            continue;
        }
        if flag.starts_with('R') || flag.starts_with('r') {
            return Ok(false);
        }
        if flag.eq_ignore_ascii_case("qsa")
            || flag.eq_ignore_ascii_case("qsd")
            || flag.eq_ignore_ascii_case("qsl")
            || flag.eq_ignore_ascii_case("p")
            || flag.eq_ignore_ascii_case("n")
            || flag.eq_ignore_ascii_case("s")
            || flag.eq_ignore_ascii_case("c")
            || flag.eq_ignore_ascii_case("e")
            || flag.eq_ignore_ascii_case("t")
            || flag.eq_ignore_ascii_case("break")
        {
            return Ok(false);
        }
        return Err(format!("unsupported RewriteRule flag `{flag}`"));
    }
    Ok(true)
}

fn parse_redirect_args(d: &ParsedDirective) -> Result<(u16, String, String), String> {
    if d.args.len() != 3 {
        return Err(format!(
            "{}:{} Redirect requires status from to",
            d.loc.file, d.loc.line
        ));
    }
    let status: u16 = d.args[0]
        .parse()
        .map_err(|_| format!("{}:{} invalid Redirect status", d.loc.file, d.loc.line))?;
    if status != 301 && status != 302 {
        return Err(format!(
            "{}:{} Redirect status must be 301 or 302",
            d.loc.file, d.loc.line
        ));
    }
    Ok((status, normalize_uri(&d.args[1]), d.args[2].clone()))
}

fn compile_safe_rewrite_redirect(
    d: &ParsedDirective,
) -> Result<Option<CompiledRewriteRedirect>, String> {
    if d.args.len() < 2 {
        return Err(format!(
            "{}:{} RewriteRule missing pattern/replacement",
            d.loc.file, d.loc.line
        ));
    }
    let pattern = &d.args[0];
    let replacement = &d.args[1];
    let flags = d.args.get(2).map(String::as_str).unwrap_or("");
    let Some((status, has_redirect)) = parse_rewrite_flags(flags)? else {
        return Ok(None);
    };
    if !has_redirect {
        return Ok(None);
    }
    let Some(from) = literal_from_pattern(pattern) else {
        return Ok(None);
    };
    if replacement.contains('$') {
        return Ok(None);
    }
    validate_literal_path(&from)?;
    validate_redirect_target(replacement)?;
    Ok(Some(CompiledRewriteRedirect {
        from_path: from,
        status,
        location: replacement.clone(),
    }))
}

/// Parse the `[flags]` argument of `RewriteRule` for the literal-redirect
/// compiler.
///
/// Apache writes flags inside brackets (`[L]`, `[R=301,L]`, `[NC,QSA]`); the
/// previous version split the raw argument on commas, so `[L]` was rejected as
/// `unsupported RewriteRule flag \`[L]\`` and, with the whole overlay discarded
/// on compile errors, a single standard `.htaccess` silently disabled every ACL
/// of the document root (EXQ-22). Brackets are stripped here.
///
/// Returns `Ok(None)` when the flags are valid Apache but outside the subset
/// this literal-redirect compiler can honour (`[NC]`, `[QSA]`, `[F]`, …). The
/// caller then reports the rule as parsed-only instead of aborting the site:
/// an unsupported *action* is a scope gap, not a malformed rules file. Only a
/// syntactically invalid flag or redirect code is an error.
fn parse_rewrite_flags(flags: &str) -> Result<Option<(u16, bool)>, String> {
    let flags = flags.trim();
    let inner = flags
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(flags);
    let mut status = 302u16;
    let mut has_redirect = false;
    for flag in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if flag.eq_ignore_ascii_case("l")
            || flag.eq_ignore_ascii_case("last")
            || flag.eq_ignore_ascii_case("end")
        {
            continue;
        }
        if let Some(code) = flag.strip_prefix('R').or_else(|| flag.strip_prefix('r')) {
            // Apache spells the status `R=301`; bare `R` means 302.
            let code = code.strip_prefix('=').unwrap_or(code);
            has_redirect = true;
            if code.is_empty() {
                status = 302;
            } else if let Ok(n) = code.parse::<u16>() {
                if n != 301 && n != 302 {
                    return Err(format!("unsupported redirect code {n}"));
                }
                status = n;
            } else {
                return Err(format!("invalid RewriteRule flag `{flag}`"));
            }
            continue;
        }
        if flag.eq_ignore_ascii_case("break") {
            return Ok(Some((302, false)));
        }
        // Valid Apache flags this literal compiler cannot honour without
        // changing the outcome (case-insensitive matching, query handling,
        // forbidden/proxy actions, …): compile nothing, report parsed-only.
        return Ok(None);
    }
    Ok(Some((status, has_redirect)))
}

fn literal_from_pattern(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    if inner.contains('(') || inner.contains('$') || inner.contains('*') || inner.contains('?') {
        return None;
    }
    if inner.is_empty() || !inner.starts_with('/') {
        return None;
    }
    Some(inner.to_string())
}

fn normalize_uri(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn validate_literal_path(path: &str) -> Result<(), String> {
    if path.contains("..") || path.contains('\0') {
        return Err(format!("invalid path `{path}`"));
    }
    if !path.starts_with('/') {
        return Err(format!("path must be absolute `{path}`"));
    }
    Ok(())
}

fn validate_redirect_target(target: &str) -> Result<(), String> {
    if target.contains('\0') {
        return Err("invalid redirect target".into());
    }
    if target.starts_with("http://") || target.starts_with("https://") {
        return Ok(());
    }
    validate_literal_path(target)
}

fn merge_inheritance(per_dir: &BTreeMap<String, DirState>) -> BTreeMap<String, DirState> {
    let mut out = BTreeMap::new();
    for (dir, local) in per_dir {
        let mut merged = DirState::default();
        let mut ancestors: Vec<String> = per_dir
            .keys()
            .filter(|p| p.as_str() != dir.as_str() && dir.starts_with(p.as_str()))
            .cloned()
            .collect();
        ancestors.sort_by_key(|p| p.len());
        for anc in &ancestors {
            merge_state(&mut merged, &per_dir[anc]);
        }
        merge_state(&mut merged, local);
        out.insert(dir.clone(), merged);
    }
    out
}

fn merge_state(dst: &mut DirState, src: &DirState) {
    if let Some(idx) = &src.directory_index {
        dst.directory_index = Some(idx.clone());
    }
    dst.redirects.extend(src.redirects.clone());
    dst.rewrite_redirects.extend(src.rewrite_redirects.clone());
    if src.indexes_disabled {
        dst.indexes_disabled = true;
    }
    dst.rewrite_engine = src.rewrite_engine || dst.rewrite_engine;
    if let Some(fc) = &src.front_controller {
        dst.front_controller = Some(fc.clone());
    }
    if src.auth.auth_type.is_some() {
        dst.auth.auth_type = src.auth.auth_type.clone();
    }
    if src.auth.realm.is_some() {
        dst.auth.realm = src.auth.realm.clone();
    }
    if src.auth.user_file.is_some() {
        dst.auth.user_file = src.auth.user_file.clone();
    }
    dst.auth.require_valid_user |= src.auth.require_valid_user;
    dst.access.allow.extend(src.access.allow.iter().cloned());
    dst.access.deny.extend(src.access.deny.iter().cloned());
    dst.access
        .methods
        .extend(src.access.methods.iter().cloned());
}

fn compile_access(
    directory: &str,
    access: &AccessDraft,
) -> Result<Option<CompiledAccessPolicy>, String> {
    if access.allow.is_empty() && access.deny.is_empty() && access.methods.is_empty() {
        return Ok(None);
    }
    CompiledAccessPolicy::from_parts(&access.allow, &access.deny, &access.methods)
        .map(Some)
        .map_err(|err| format!("EXY-HTACCESS-0003 directory `{directory}` — {err}"))
}

fn compile_auth(directory: &str, auth: &AuthDraft) -> Result<Option<CompiledBasicAuth>, String> {
    let seen = auth.auth_type.is_some()
        || auth.realm.is_some()
        || auth.user_file.is_some()
        || auth.require_valid_user;
    if !seen {
        return Ok(None);
    }
    if !auth
        .auth_type
        .as_deref()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("basic"))
    {
        return Err(format!(
            "EXY-HTACCESS-0003 directory `{directory}` — AuthType Basic is required"
        ));
    }
    let Some(realm) = auth
        .realm
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(format!(
            "EXY-HTACCESS-0003 directory `{directory}` — AuthName is required"
        ));
    };
    let Some(user_file) = auth
        .user_file
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(format!(
            "EXY-HTACCESS-0003 directory `{directory}` — AuthUserFile is required"
        ));
    };
    if !auth.require_valid_user {
        return Err(format!(
            "EXY-HTACCESS-0003 directory `{directory}` — Require valid-user is required"
        ));
    }
    if !Path::new(user_file).is_absolute() {
        return Err(format!(
            "EXY-HTACCESS-0003 directory `{directory}` — AuthUserFile must be absolute"
        ));
    }
    Ok(Some(CompiledBasicAuth {
        realm: realm.to_string(),
        user_file: user_file.to_string(),
    }))
}

fn validate_directory_index_list(args: &[String]) -> Result<Vec<String>, String> {
    if args.len() > MAX_DIRECTORY_INDEX_CANDIDATES {
        return Err(format!(
            "DirectoryIndex exceeds max {MAX_DIRECTORY_INDEX_CANDIDATES} candidates"
        ));
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if arg.len() > MAX_DIRECTORY_INDEX_CANDIDATE_LEN {
            return Err(format!(
                "DirectoryIndex candidate exceeds max {MAX_DIRECTORY_INDEX_CANDIDATE_LEN} bytes"
            ));
        }
        if !validate_directory_index_candidate(arg) {
            return Err(format!("invalid DirectoryIndex candidate `{arg}`"));
        }
        out.push(arg.clone());
    }
    Ok(out)
}
