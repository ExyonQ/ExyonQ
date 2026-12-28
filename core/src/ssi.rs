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
//! NG-22 — nginx-compatible Server Side Includes for static responses.
//!
//! Supported directives (the nginx `ssi` module set): `include virtual`,
//! `include file`, `echo` (`var`, `default`, `encoding`), `set`, `if`/`elif`/
//! `else`/`endif` with `$var`, `$var = value`, `$var != value`, `$var = /re/`,
//! `$var != /re/`, `config errmsg/timefmt` and `block`/`endblock`.
//!
//! The processor works on the materialized static body, is bounded by
//! `max_output_bytes`, confines every include to the route root, caps recursion
//! with `max_include_depth` and replaces failures with the configured `errmsg`
//! (status stays 200, as in nginx).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use exyonq_config_ir::SsiRouteConfig;
use time::{Month, OffsetDateTime, UtcOffset, Weekday};

/// Maximum bytes accepted inside one `<!--# ... -->` directive.
const MAX_DIRECTIVE_BYTES: usize = 4096;

/// Request context needed to expand SSI variables and resolve includes.
pub(crate) struct SsiRequest {
    pub document_root: PathBuf,
    pub file_path: PathBuf,
    pub uri: String,
    pub query: String,
    pub method: String,
    pub server_name: String,
    pub server_port: u16,
    pub remote_addr: String,
    pub headers: Vec<(String, String)>,
    pub last_modified: Option<SystemTime>,
}

#[derive(Debug)]
pub(crate) enum SsiFailure {
    /// The processed document would exceed `max_output_bytes`.
    OutputLimit,
    /// Internal failure (unreadable root, invalid request context).
    Internal(String),
}

/// Process one static document. Never panics on document content.
pub(crate) fn process(
    config: &SsiRouteConfig,
    request: &SsiRequest,
    body: &[u8],
) -> Result<Vec<u8>, SsiFailure> {
    let mut context = Context::new(config, request)?;
    // Feed in fixed-size slices so directives split across read buffers are
    // exercised by production code, not only by tests.
    for chunk in body.chunks(4096) {
        context.feed(chunk)?;
    }
    context.finish()?;
    Ok(context.output)
}

struct Frame {
    parent_active: bool,
    taken: bool,
    active: bool,
    seen_else: bool,
}

struct Context<'a> {
    config: &'a SsiRouteConfig,
    docroot: PathBuf,
    vars: HashMap<String, String>,
    errmsg: String,
    timefmt: String,
    depth: u32,
    output: Vec<u8>,
    file: PathBuf,
    uri: String,
    query: String,
    frames: Vec<Frame>,
    block_depth: usize,
    pending: Vec<u8>,
    _request: &'a SsiRequest,
}

impl<'a> Context<'a> {
    fn new(config: &'a SsiRouteConfig, request: &'a SsiRequest) -> Result<Self, SsiFailure> {
        let docroot = request.document_root.canonicalize().map_err(|err| {
            SsiFailure::Internal(format!(
                "cannot canonicalize document root {}: {err}",
                request.document_root.display()
            ))
        })?;
        let vars = base_vars(request, config.timefmt());
        Ok(Self {
            config,
            docroot,
            vars,
            errmsg: config.errmsg().to_string(),
            timefmt: config.timefmt().to_string(),
            depth: 0,
            output: Vec::new(),
            file: request.file_path.clone(),
            uri: request.uri.clone(),
            query: request.query.clone(),
            frames: Vec::new(),
            block_depth: 0,
            pending: Vec::new(),
            _request: request,
        })
    }

    fn is_active(&self) -> bool {
        self.block_depth == 0 && self.frames.last().is_none_or(|frame| frame.active)
    }

    fn emit(&mut self, bytes: &[u8]) -> Result<(), SsiFailure> {
        if self.output.len().saturating_add(bytes.len()) > self.config.max_output_bytes {
            return Err(SsiFailure::OutputLimit);
        }
        self.output.extend_from_slice(bytes);
        Ok(())
    }

    fn emit_error(&mut self) -> Result<(), SsiFailure> {
        let message = self.errmsg.clone();
        self.emit(message.as_bytes())
    }

    /// Feed one slice of the document. A directive split across two calls is
    /// buffered until its closing `-->` arrives.
    fn feed(&mut self, chunk: &[u8]) -> Result<(), SsiFailure> {
        self.pending.extend_from_slice(chunk);
        self.process_pending(false)
    }

    /// Flush the remaining document at end of input.
    fn finish(&mut self) -> Result<(), SsiFailure> {
        self.process_pending(true)
    }

    fn process_pending(&mut self, final_chunk: bool) -> Result<(), SsiFailure> {
        let mut pos = 0usize;
        while let Some(offset) = find(&self.pending[pos..], b"<!--#") {
            let start = pos + offset;
            let after = start + 5;
            let Some(end_offset) = find(&self.pending[after..], b"-->") else {
                if !final_chunk {
                    if self.is_active() {
                        let literal = self.pending[pos..start].to_vec();
                        self.emit(&literal)?;
                    }
                    self.pending.drain(..start);
                    return Ok(());
                }
                if self.is_active() {
                    let literal = self.pending[pos..start].to_vec();
                    self.emit(&literal)?;
                }
                self.emit_error()?;
                self.pending.clear();
                return Ok(());
            };
            if self.is_active() {
                let literal = self.pending[pos..start].to_vec();
                self.emit(&literal)?;
            }
            let end = after + end_offset;
            let raw = &self.pending[after..end];
            if raw.len() > MAX_DIRECTIVE_BYTES {
                self.emit_error()?;
            } else {
                let text = String::from_utf8_lossy(raw).into_owned();
                self.handle_directive(&text)?;
            }
            pos = end + 3;
        }
        if final_chunk {
            if self.is_active() {
                let literal = self.pending[pos..].to_vec();
                self.emit(&literal)?;
            }
            self.pending.clear();
            return Ok(());
        }
        let keep = partial_prefix_len(&self.pending[pos..]);
        let emit_end = self.pending.len() - keep;
        if emit_end > pos && self.is_active() {
            let literal = self.pending[pos..emit_end].to_vec();
            self.emit(&literal)?;
        }
        self.pending.drain(..emit_end);
        Ok(())
    }

    fn handle_directive(&mut self, text: &str) -> Result<(), SsiFailure> {
        let Some(directive) = parse_directive(text) else {
            if self.is_active() {
                self.emit_error()?;
            }
            return Ok(());
        };
        let name = directive.name.as_str();

        if self.block_depth > 0 {
            match name {
                "block" => self.block_depth += 1,
                "endblock" => self.block_depth -= 1,
                _ => {}
            }
            return Ok(());
        }

        match name {
            "if" => self.begin_if(&directive),
            "elif" => self.el_if(&directive),
            "else" => self.else_branch(),
            "endif" => {
                if self.frames.pop().is_none() {
                    self.emit_error()?;
                }
                Ok(())
            }
            _ if !self.is_active() => Ok(()),
            "include" => self.include(&directive),
            "echo" => self.echo(&directive),
            "set" => self.set(&directive),
            "config" => self.configure(&directive),
            "block" => {
                self.block_depth = 1;
                Ok(())
            }
            "endblock" => self.emit_error(),
            _ => self.emit_error(),
        }
    }

    fn begin_if(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        let parent_active = self.is_active();
        let condition = if parent_active {
            match directive
                .param("expr")
                .and_then(|expr| self.eval_expr(expr))
            {
                Some(value) => value,
                None => {
                    self.emit_error()?;
                    false
                }
            }
        } else {
            false
        };
        self.frames.push(Frame {
            parent_active,
            taken: condition,
            active: parent_active && condition,
            seen_else: false,
        });
        Ok(())
    }

    fn el_if(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        let Some(frame) = self.frames.last() else {
            return self.emit_error();
        };
        if frame.seen_else {
            return self.emit_error();
        }
        let evaluate = frame.parent_active && !frame.taken;
        let condition = if evaluate {
            match directive
                .param("expr")
                .and_then(|expr| self.eval_expr(expr))
            {
                Some(value) => value,
                None => {
                    self.emit_error()?;
                    false
                }
            }
        } else {
            false
        };
        let frame = self.frames.last_mut().expect("checked above");
        frame.active = frame.parent_active && !frame.taken && condition;
        frame.taken = frame.taken || condition;
        Ok(())
    }

    fn else_branch(&mut self) -> Result<(), SsiFailure> {
        let Some(frame) = self.frames.last_mut() else {
            return self.emit_error();
        };
        if frame.seen_else {
            return self.emit_error();
        }
        frame.seen_else = true;
        if frame.parent_active && !frame.taken {
            frame.active = true;
            frame.taken = true;
        } else {
            frame.active = false;
        }
        Ok(())
    }

    fn include(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        let virtual_path = directive.param("virtual");
        let file_path = directive.param("file");
        if virtual_path.is_some() == file_path.is_some() {
            return self.emit_error();
        }
        let (target, include_uri, include_query) = if let Some(virtual_path) = virtual_path {
            let (path, query) = match virtual_path.split_once('?') {
                Some((path, query)) => (path, query),
                None => (virtual_path, ""),
            };
            if !path.starts_with('/')
                || path.contains('\0')
                || path.contains('%')
                || path.contains('\\')
                || path.split('/').any(|part| part == "..")
            {
                return self.emit_error();
            }
            let relative = path.trim_start_matches('/');
            let candidate = self.docroot.join(relative);
            (candidate, Some(path.to_string()), Some(query.to_string()))
        } else {
            let Some(file_path) = file_path else {
                return self.emit_error();
            };
            let candidate = self.file.parent().unwrap_or(Path::new(".")).join(file_path);
            (candidate, None, None)
        };

        if self.depth >= self.config.max_include_depth {
            return self.emit_error();
        }
        let canonical = match target.canonicalize() {
            Ok(path) if path.starts_with(&self.docroot) && path.is_file() => path,
            _ => return self.emit_error(),
        };
        // Check the file size before reading so a huge include cannot allocate
        // past the documented bound; the SSE output limit alone is too late.
        let size = match std::fs::metadata(&canonical) {
            Ok(metadata) if metadata.is_file() => metadata.len(),
            _ => return self.emit_error(),
        };
        if size > self.config.max_output_bytes as u64 {
            return self.emit_error();
        }
        let bytes = match std::fs::read(&canonical) {
            Ok(bytes) if bytes.len() <= self.config.max_output_bytes => bytes,
            _ => return self.emit_error(),
        };
        let mut child = Context {
            config: self.config,
            docroot: self.docroot.clone(),
            vars: self.vars.clone(),
            errmsg: self.errmsg.clone(),
            timefmt: self.timefmt.clone(),
            depth: self.depth + 1,
            output: Vec::new(),
            file: canonical,
            uri: include_uri.clone().unwrap_or_else(|| self.uri.clone()),
            query: include_query.clone().unwrap_or_else(|| self.query.clone()),
            frames: Vec::new(),
            block_depth: 0,
            pending: Vec::new(),
            _request: self._request,
        };
        if let (Some(uri), Some(query)) = (include_uri, include_query) {
            child.vars.insert("DOCUMENT_URI".to_string(), uri.clone());
            child.vars.insert("QUERY_STRING".to_string(), query.clone());
            let request_uri = if query.is_empty() {
                uri
            } else {
                format!("{uri}?{query}")
            };
            child.vars.insert("REQUEST_URI".to_string(), request_uri);
        }
        for chunk in bytes.chunks(4096) {
            child.feed(chunk)?;
        }
        child.finish()?;
        let output = child.output;
        self.emit(&output)
    }

    fn echo(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        let Some(name) = directive.param("var") else {
            return self.emit_error();
        };
        // DATE_* are formatted at echo time so a preceding `config timefmt`
        // applies, exactly as in nginx.
        let dynamic = match name {
            "DATE_LOCAL" => Some(format_time(local_now(), &self.timefmt)),
            "DATE_GMT" => Some(format_time(OffsetDateTime::now_utc(), &self.timefmt)),
            "LAST_MODIFIED" => self
                ._request
                .last_modified
                .map(|modified| format_time(OffsetDateTime::from(modified), &self.timefmt)),
            _ => None,
        };
        let value = match dynamic.or_else(|| self.vars.get(name).cloned()) {
            Some(value) => value,
            None => match directive.param("default") {
                Some(default) => default.to_string(),
                None => "(none)".to_string(),
            },
        };
        let encoded = match directive.param("encoding").unwrap_or("none") {
            "none" => value,
            "url" => percent_encode(value.as_bytes()),
            "entity" => html_escape(&value),
            _ => return self.emit_error(),
        };
        self.emit(encoded.as_bytes())
    }

    fn set(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        let (Some(name), Some(value)) = (directive.param("var"), directive.param("value")) else {
            return self.emit_error();
        };
        let expanded = self.expand_vars(value);
        self.vars.insert(name.to_string(), expanded);
        Ok(())
    }

    fn configure(&mut self, directive: &Directive) -> Result<(), SsiFailure> {
        if let Some(errmsg) = directive.param("errmsg") {
            self.errmsg = errmsg.to_string();
        }
        if let Some(timefmt) = directive.param("timefmt") {
            self.timefmt = timefmt.to_string();
        }
        Ok(())
    }

    fn expand_vars(&self, value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        let bytes = value.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'$' {
                let start = index + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let name = &value[start..end];
                    if let Some(found) = self.vars.get(name) {
                        out.push_str(found);
                    }
                    index = end;
                    continue;
                }
            }
            let Some(ch) = value[index..].chars().next() else {
                break;
            };
            out.push(ch);
            index += ch.len_utf8();
        }
        out
    }

    fn eval_expr(&self, expr: &str) -> Option<bool> {
        let expr = expr.trim();
        for (operator, negate) in [(" != ", true), (" = ", false)] {
            if let Some(position) = expr.find(operator) {
                let left = expr[..position].trim();
                let right = expr[position + operator.len()..].trim();
                let name = left.strip_prefix('$')?;
                if name.is_empty() {
                    return None;
                }
                let value = self.vars.get(name).map(String::as_str).unwrap_or("");
                if right.len() >= 2 && right.starts_with('/') && right.ends_with('/') {
                    let pattern = &right[1..right.len() - 1];
                    let regex = regex::Regex::new(pattern).ok()?;
                    let matched = regex.is_match(value);
                    return Some(if negate { !matched } else { matched });
                }
                let equal = value == right;
                return Some(if negate { !equal } else { equal });
            }
        }
        let name = expr.strip_prefix('$')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        let value = self.vars.get(name).map(String::as_str).unwrap_or("");
        Some(!value.is_empty() && value != "0")
    }
}

struct Directive {
    name: String,
    params: Vec<(String, String)>,
}

impl Directive {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn parse_directive(text: &str) -> Option<Directive> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let name = text[..index].to_ascii_lowercase();
    let mut params = Vec::new();
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let key_start = index;
        while index < bytes.len() && bytes[index] != b'=' {
            if bytes[index].is_ascii_whitespace() {
                return None;
            }
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            return None;
        }
        let key = &text[key_start..index];
        if key.is_empty() {
            return None;
        }
        index += 1;
        if index >= bytes.len() || bytes[index] != b'"' {
            return None;
        }
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != b'"' {
            if bytes[index] == b'\\' && index + 1 < bytes.len() {
                index += 1;
            }
            index += 1;
        }
        if index >= bytes.len() {
            return None;
        }
        let value = &text[value_start..index];
        index += 1;
        params.push((key.to_ascii_lowercase(), value.to_string()));
    }
    Some(Directive { name, params })
}

fn base_vars(request: &SsiRequest, timefmt: &str) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    vars.insert("DOCUMENT_URI".to_string(), request.uri.clone());
    vars.insert("QUERY_STRING".to_string(), request.query.clone());
    let request_uri = if request.query.is_empty() {
        request.uri.clone()
    } else {
        format!("{}?{}", request.uri, request.query)
    };
    vars.insert("REQUEST_URI".to_string(), request_uri);
    vars.insert("REQUEST_METHOD".to_string(), request.method.clone());
    vars.insert("SERVER_PROTOCOL".to_string(), "HTTP/1.1".to_string());
    vars.insert(
        "SERVER_SOFTWARE".to_string(),
        format!("exyonq/{}", env!("CARGO_PKG_VERSION")),
    );
    vars.insert("SERVER_NAME".to_string(), request.server_name.clone());
    vars.insert("SERVER_PORT".to_string(), request.server_port.to_string());
    vars.insert("REMOTE_ADDR".to_string(), request.remote_addr.clone());
    vars.insert("DATE_LOCAL".to_string(), format_time(local_now(), timefmt));
    vars.insert(
        "DATE_GMT".to_string(),
        format_time(OffsetDateTime::now_utc(), timefmt),
    );
    if let Some(modified) = request.last_modified {
        vars.insert(
            "LAST_MODIFIED".to_string(),
            format_time(OffsetDateTime::from(modified), timefmt),
        );
    }
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-type" {
            vars.insert("CONTENT_TYPE".to_string(), value.clone());
        } else if lower == "content-length" {
            vars.insert("CONTENT_LENGTH".to_string(), value.clone());
        }
        let mut key = String::from("HTTP_");
        for byte in name.bytes() {
            if byte == b'-' {
                key.push('_');
            } else {
                key.push(byte.to_ascii_uppercase() as char);
            }
        }
        vars.entry(key).or_insert_with(|| value.clone());
    }
    vars
}

fn local_now() -> OffsetDateTime {
    // `time` refuses `now_local` when the process environment is unsound for
    // local-time lookup; UTC is the deterministic fallback for DATE_LOCAL.
    OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc())
}

fn weekday_name(weekday: Weekday, full: bool) -> &'static str {
    match (weekday, full) {
        (Weekday::Monday, true) => "Monday",
        (Weekday::Tuesday, true) => "Tuesday",
        (Weekday::Wednesday, true) => "Wednesday",
        (Weekday::Thursday, true) => "Thursday",
        (Weekday::Friday, true) => "Friday",
        (Weekday::Saturday, true) => "Saturday",
        (Weekday::Sunday, true) => "Sunday",
        (Weekday::Monday, false) => "Mon",
        (Weekday::Tuesday, false) => "Tue",
        (Weekday::Wednesday, false) => "Wed",
        (Weekday::Thursday, false) => "Thu",
        (Weekday::Friday, false) => "Fri",
        (Weekday::Saturday, false) => "Sat",
        (Weekday::Sunday, false) => "Sun",
    }
}

fn month_name(month: Month, full: bool) -> &'static str {
    match (month, full) {
        (Month::January, true) => "January",
        (Month::February, true) => "February",
        (Month::March, true) => "March",
        (Month::April, true) => "April",
        (Month::May, true) => "May",
        (Month::June, true) => "June",
        (Month::July, true) => "July",
        (Month::August, true) => "August",
        (Month::September, true) => "September",
        (Month::October, true) => "October",
        (Month::November, true) => "November",
        (Month::December, true) => "December",
        (Month::January, false) => "Jan",
        (Month::February, false) => "Feb",
        (Month::March, false) => "Mar",
        (Month::April, false) => "Apr",
        (Month::May, false) => "May",
        (Month::June, false) => "Jun",
        (Month::July, false) => "Jul",
        (Month::August, false) => "Aug",
        (Month::September, false) => "Sep",
        (Month::October, false) => "Oct",
        (Month::November, false) => "Nov",
        (Month::December, false) => "Dec",
    }
}

fn offset_text(offset: UtcOffset, colon: bool) -> String {
    let minutes = offset.whole_hours() * 60 + offset.minutes_past_hour();
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    let (hours, mins) = (minutes / 60, minutes % 60);
    if colon {
        format!("{sign}{hours:02}:{mins:02}")
    } else {
        format!("{sign}{hours:02}{mins:02}")
    }
}

/// nginx `timefmt` (strftime subset) applied to a concrete date. Unknown
/// specifiers are emitted verbatim, which keeps a typo visible instead of
/// panicking.
fn format_time(value: OffsetDateTime, timefmt: &str) -> String {
    let mut out = String::with_capacity(timefmt.len().saturating_add(16));
    let mut chars = timefmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(specifier) = chars.next() else {
            out.push('%');
            break;
        };
        let day = value.day();
        let hour = value.hour();
        let month = value.month();
        match specifier {
            'A' => out.push_str(weekday_name(value.weekday(), true)),
            'a' => out.push_str(weekday_name(value.weekday(), false)),
            'B' => out.push_str(month_name(month, true)),
            'b' => out.push_str(month_name(month, false)),
            'C' => out.push_str(&format!("{:02}", value.year() / 100)),
            'd' => out.push_str(&format!("{day:02}")),
            'e' => out.push_str(&format!("{day:2}")),
            'H' => out.push_str(&format!("{hour:02}")),
            'I' => {
                let hour12 = match hour % 12 {
                    0 => 12,
                    other => other,
                };
                out.push_str(&format!("{hour12:02}"));
            }
            'j' => out.push_str(&format!("{:03}", value.ordinal())),
            'm' => out.push_str(&format!("{:02}", u8::from(month))),
            'M' => out.push_str(&format!("{:02}", value.minute())),
            'p' => out.push_str(if hour < 12 { "AM" } else { "PM" }),
            'S' => out.push_str(&format!("{:02}", value.second())),
            's' => out.push_str(&value.unix_timestamp().to_string()),
            'U' => {
                let yday = value.ordinal() as i64;
                let wday = value.weekday().number_days_from_sunday() as i64;
                out.push_str(&format!("{:02}", ((yday + 6 - wday) / 7).max(0)));
            }
            'W' => {
                let yday = value.ordinal() as i64;
                let wday = value.weekday().number_days_from_monday() as i64;
                out.push_str(&format!("{:02}", ((yday + 6 - wday) / 7).max(0)));
            }
            'w' => out.push_str(&value.weekday().number_days_from_sunday().to_string()),
            'Y' => out.push_str(&value.year().to_string()),
            'y' => out.push_str(&format!("{:02}", value.year().rem_euclid(100))),
            'Z' => {
                if value.offset() == UtcOffset::UTC {
                    out.push_str("UTC");
                } else {
                    out.push_str(&offset_text(value.offset(), true));
                }
            }
            'z' => out.push_str(&offset_text(value.offset(), false)),
            '%' => out.push('%'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

/// Length (0..=4) of the longest tail that is a prefix of the SSI opener
/// `<!--#`, so the opener itself may be split across feed boundaries.
fn partial_prefix_len(bytes: &[u8]) -> usize {
    const OPENER: &[u8] = b"<!--#";
    let max = bytes.len().min(OPENER.len() - 1);
    for keep in (1..=max).rev() {
        if bytes[bytes.len() - keep..] == OPENER[..keep] {
            return keep;
        }
    }
    0
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn percent_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SsiRouteConfig {
        SsiRouteConfig {
            types: vec!["text/html".to_string()],
            errmsg: None,
            timefmt: None,
            max_include_depth: 32,
            max_output_bytes: 1024 * 1024,
        }
    }

    fn request(root: &Path, uri: &str, query: &str) -> SsiRequest {
        SsiRequest {
            document_root: root.to_path_buf(),
            file_path: root.join(uri.trim_start_matches('/')),
            uri: uri.to_string(),
            query: query.to_string(),
            method: "GET".to_string(),
            server_name: String::new(),
            server_port: 80,
            remote_addr: "127.0.0.1".to_string(),
            headers: vec![("Host".to_string(), "example.test".to_string())],
            last_modified: None,
        }
    }

    fn process_chunks(
        config: &SsiRouteConfig,
        request: &SsiRequest,
        body: &[u8],
        chunk: usize,
    ) -> Result<Vec<u8>, SsiFailure> {
        let mut context = Context::new(config, request)?;
        for slice in body.chunks(chunk.max(1)) {
            context.feed(slice)?;
        }
        context.finish()?;
        Ok(context.output)
    }

    fn write(root: &Path, name: &str, body: &str) {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(path, body).expect("write fixture");
    }

    #[test]
    fn includes_virtual_and_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "sub/inc.html", "INC\n");
        write(
            root,
            "page/outer.html",
            "A<!--#include virtual=\"/sub/inc.html\" -->B<!--#include file=\"local.html\" -->C",
        );
        write(root, "page/local.html", "LOCAL\n");
        let body = std::fs::read(root.join("page/outer.html")).expect("read");
        let out =
            process(&config(), &request(root, "/page/outer.html", ""), &body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "AINC\nBLOCAL\nC");
    }

    #[test]
    fn set_echo_and_conditionals() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let body = b"A<!--#set var=\"x\" value=\"hello\" --><!--#echo var=\"x\" -->|<!--#if expr=\"$QUERY_STRING = yes\" -->Y<!--#elif expr=\"$QUERY_STRING = /^m/\" -->M<!--#else -->N<!--#endif -->|<!--#if expr=\"$QUERY_STRING != yes\" -->NY<!--#endif -->|<<!--#echo var=\"QUERY_STRING\" -->";
        let out = process(&config(), &request(root, "/x.html", "yes"), body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "Ahello|Y||<yes");
        let out = process(&config(), &request(root, "/x.html", "maybe"), body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "Ahello|M|NY|<maybe");
        let out = process(&config(), &request(root, "/x.html", "no"), body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "Ahello|N|NY|<no");
    }

    #[test]
    fn config_errmsg_and_unknown_directive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let body = b"a<!--#config errmsg=\"MY_ERR\" --><!--#bogus -->b";
        let out = process(&config(), &request(root, "/x.html", ""), body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "aMY_ERRb");
    }

    #[test]
    fn traversal_is_rejected_without_reading_outside() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            "www/page.html",
            "P<!--#include file=\"../../secret.txt\" -->Q",
        );
        std::fs::write(dir.path().join("secret.txt"), "SECRET").expect("secret");
        let body = std::fs::read(root.join("www/page.html")).expect("read");
        let out = process(
            &config(),
            &request(root.join("www").as_path(), "/page.html", ""),
            &body,
        )
        .expect("process");
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains("SECRET"), "{text}");
        assert!(
            text.contains("[an error occurred while processing the directive]"),
            "{text}"
        );
    }

    #[test]
    fn recursion_is_bounded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            "loop.html",
            "X<!--#include virtual=\"/loop.html\" -->",
        );
        let body = std::fs::read(root.join("loop.html")).expect("read");
        let mut cfg = config();
        cfg.max_include_depth = 3;
        let out = process(&cfg, &request(root, "/loop.html", ""), &body).expect("process");
        let text = String::from_utf8(out).expect("utf8");
        assert!(
            text.contains("[an error occurred while processing the directive]"),
            "{text}"
        );
        assert!(
            text.len() < 200,
            "recursion must be bounded: {}",
            text.len()
        );
    }

    #[test]
    fn block_body_is_not_emitted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let body = b"a<!--#block name=\"b\" -->HIDDEN<!--#endblock -->b";
        let out = process(&config(), &request(root, "/x.html", ""), body).expect("process");
        assert_eq!(String::from_utf8(out).expect("utf8"), "ab");
    }

    #[test]
    fn directive_split_across_every_chunk_boundary_is_stable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "inc.html", "INC");
        let body = b"start<!--#include virtual=\"/inc.html\" -->mid<!--#echo var=\"QUERY_STRING\" -->end<!--#if expr=\"$QUERY_STRING = yes\" -->Y<!--#endif -->";
        let reference = process_chunks(
            &config(),
            &request(root, "/x.html", "yes"),
            body,
            body.len(),
        )
        .expect("reference");
        assert_eq!(
            String::from_utf8(reference.clone()).expect("utf8"),
            "startINCmidyesendY"
        );
        for chunk in 1..=body.len() {
            let out = process_chunks(&config(), &request(root, "/x.html", "yes"), body, chunk)
                .expect("chunked");
            assert_eq!(out, reference, "chunk size {chunk} changed output");
        }
    }

    #[test]
    fn output_limit_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let mut cfg = config();
        cfg.max_output_bytes = 1024;
        let body = vec![b'x'; 2048];
        let error = process(&cfg, &request(root, "/x.html", ""), &body).expect_err("limit");
        assert!(matches!(error, SsiFailure::OutputLimit));
    }

    #[test]
    fn date_format_follows_timefmt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let body = b"<!--#config timefmt=\"%Y\" --><!--#echo var=\"DATE_LOCAL\" -->";
        let out = process(&config(), &request(root, "/x.html", ""), body).expect("process");
        let text = String::from_utf8(out).expect("utf8");
        let year = local_now().year().to_string();
        assert_eq!(text, year);
    }

    #[test]
    fn echo_default_and_encoding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let body = b"<!--#echo var=\"NOPE\" default=\"fallback\" -->|<!--#echo var=\"QUERY_STRING\" encoding=\"url\" -->|<!--#echo var=\"QUERY_STRING\" encoding=\"entity\" -->";
        let out = process(&config(), &request(root, "/x.html", "a b<&"), body).expect("process");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "fallback|a%20b%3C%26|a b&lt;&amp;"
        );
    }
}
