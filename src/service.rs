// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Sign-in and ciphertext storage through the y4y0 Cloud service.
//!
//! The app never talks to R2 directly and holds no storage
//! credentials. It signs in with the account username + password
//! (`login`, or `register` on the first sign-in with an unused
//! username), stores the returned session token locally
//! (`config::save_session`), and sends it as a Bearer token on every
//! storage request. The service maps each request into the signed-in
//! user's own prefix (`users/<username>/...`) in the shared bucket,
//! so this client only names short keys: `manifest.enc` and
//! `files/<file-sha256-hex>/<index>`. Bodies are ciphertext only (see
//! `delta.rs`); the sync passphrase never leaves this machine.
//!
//! HTTP is hand-rolled JSON over ureq (system TLS): small request and
//! response helpers instead of a JSON dependency, for the size budget.

use std::io::Read;
use std::time::Duration;

use crate::config::{load_session, save_session, Config, Session};
use crate::prompt;
use crate::util::{now_unix, Res};

/// One object in a cloud listing: its client-visible key and size.
#[derive(Clone, Debug, PartialEq)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
}

/// Minimal object storage delta sync needs: put/get one whole object,
/// list the signed-in user's objects, and delete one object (cleanup).
/// Chunk objects are at most one 1 MiB file chunk plus tag; the manifest is small.
pub trait ObjectStore {
    fn put(&self, key: &str, bytes: &[u8]) -> Res<()>;
    fn get(&self, key: &str) -> Res<Vec<u8>>;
    /// Every object under the signed-in user's prefix, following the
    /// service's list pagination.
    fn list(&self) -> Res<Vec<ListedObject>>;
    /// Delete one object; deleting an absent key is not an error.
    fn delete(&self, key: &str) -> Res<()>;
}

/// Percent-encode one path segment (RFC 3986 unreserved characters pass through).
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Encode a possibly multi-segment object key, keeping '/' separators.
fn encode_key(key: &str) -> String {
    key.split('/')
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Every agent carries the system-TLS connector explicitly: with
/// ureq's `native-tls` feature alone, HTTPS requests fail with "no
/// TLS backend is configured" (that feature only provides the
/// `TlsConnector` impl; the rustls default is what we avoid for size).
/// HTTP (localhost development) needs no connector.
fn agent_with_timeouts(connect: u64, read: u64, write: u64) -> ureq::Agent {
    let builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(connect))
        .timeout_read(Duration::from_secs(read))
        .timeout_write(Duration::from_secs(write));
    let builder = match native_tls::TlsConnector::new() {
        Ok(connector) => builder.tls_connector(std::sync::Arc::new(connector)),
        Err(_) => builder,
    };
    builder.build()
}

fn auth_agent() -> ureq::Agent {
    agent_with_timeouts(10, 15, 15)
}

fn store_agent() -> ureq::Agent {
    agent_with_timeouts(30, 300, 300)
}

fn http_error(e: ureq::Error, what: &str) -> String {
    match e {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            // Prefer the service's own {"error": "..."} message; it
            // never contains credentials or request data.
            let detail = json_string_field(&body, "error")
                .unwrap_or_else(|| body.trim().chars().take(300).collect());
            // The service's per-user storage quota rejection gets its
            // own clear wording, not a generic upload failure.
            if code == 413 && detail.to_ascii_lowercase().contains("storage quota exceeded") {
                return format!(
                    "{what} failed: storage limit exceeded \
                     (HTTP {code} from the y4y0 Cloud service: {detail})"
                );
            }
            if detail.is_empty() {
                format!("{what} failed: HTTP {code} from the y4y0 Cloud service (no error body)")
            } else {
                format!("{what} failed: HTTP {code} from the y4y0 Cloud service: {detail}")
            }
        }
        ureq::Error::Transport(t) => {
            format!(
                "{what} failed: network/TLS error ({})",
                t.message().unwrap_or("unknown transport error")
            )
        }
    }
}

/// Escape a string for inclusion inside a JSON string literal.
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The string value of `"key": "..."` in a flat JSON object body.
pub(crate) fn json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = body.find(&needle)?;
    let rest = &body[at + needle.len()..];
    let colon = rest.find(':')?;
    let chars: Vec<char> = rest[colon + 1..].chars().collect();
    let mut i = 0;
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    if chars.get(i) != Some(&'"') {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < chars.len() {
        match chars[i] {
            '"' => return Some(out),
            '\\' => {
                i += 1;
                match chars.get(i) {
                    Some(&e) => {
                        i += 1;
                        match e {
                            '"' | '\\' | '/' => out.push(e),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            'b' => out.push('\u{0008}'),
                            'f' => out.push('\u{000c}'),
                            'u' => {
                                let hex: String = chars.iter().skip(i).take(4).collect();
                                i = (i + 4).min(chars.len());
                                let code = u32::from_str_radix(&hex, 16).ok()?;
                                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                            }
                            other => out.push(other),
                        }
                    }
                    None => return None,
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    None
}

/// The unsigned-integer value of `"key": 123` in a flat JSON body.
pub(crate) fn json_number_field(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let at = body.find(&needle)?;
    let rest = &body[at + needle.len()..];
    let colon = rest.find(':')?;
    let mut value: Option<u64> = None;
    for c in rest[colon + 1..].chars() {
        if c.is_whitespace() && value.is_none() {
            continue;
        }
        if let Some(d) = c.to_digit(10) {
            value = Some(value.unwrap_or(0) * 10 + d as u64);
        } else {
            break;
        }
    }
    value
}

/// Index in `body` just past `"key" :` searching from `from`.
fn json_value_start(body: &str, from: usize, key: &str) -> Res<usize> {
    let needle = format!("\"{key}\"");
    let at = body[from..]
        .find(&needle)
        .map(|i| from + i)
        .ok_or_else(|| format!("corrupt object list (missing \"{key}\")"))?;
    let rest = &body[at + needle.len()..];
    let colon = rest
        .find(':')
        .ok_or_else(|| format!("corrupt object list (missing ':' after \"{key}\")"))?;
    let mut i = at + needle.len() + colon + 1;
    while i < body.len() && body.as_bytes()[i].is_ascii_whitespace() {
        i += 1;
    }
    Ok(i)
}

/// Scan a JSON string starting at the opening quote `start`.
fn scan_json_string(body: &str, start: usize) -> Res<(String, usize)> {
    let bytes = body.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return Err("corrupt object list (expected a JSON string)".into());
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                let e = *bytes
                    .get(i + 1)
                    .ok_or_else(|| "corrupt object list (unterminated escape)".to_string())?;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        let hex = body
                            .get(i + 2..i + 6)
                            .ok_or_else(|| "corrupt object list (bad \\u escape)".to_string())?;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| "corrupt object list (bad \\u escape)".to_string())?;
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        i += 6;
                        continue;
                    }
                    other => {
                        return Err(format!(
                            "corrupt object list (bad escape \\{} in a string)",
                            other as char
                        ))
                    }
                }
                i += 2;
            }
            _ => {
                let ch = body[i..].chars().next().unwrap_or('\u{fffd}');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err("corrupt object list (unterminated JSON string)".into())
}

/// Parse one `GET /objects` page: `{"objects":[{"key":..,"size":..},..],
/// "truncated":bool,"cursor":".."}` into (objects, truncated, cursor).
fn parse_object_list(body: &str) -> Res<(Vec<ListedObject>, bool, Option<String>)> {
    let objects_at = json_value_start(body, 0, "objects")?;
    if body.as_bytes().get(objects_at) != Some(&b'[') {
        return Err("corrupt object list (\"objects\" is not an array)".into());
    }
    let mut out = Vec::new();
    let mut pos = objects_at + 1;
    loop {
        // The array ends at the next ']' that precedes any further entry.
        let close = body[pos..].find(']').map(|i| pos + i);
        let key_at = match body[pos..].find("\"key\"") {
            Some(i) => pos + i,
            None => break,
        };
        if let Some(close) = close {
            if close < key_at {
                break;
            }
        }
        let key_start = json_value_start(body, key_at, "key")?;
        let (key, after_key) = scan_json_string(body, key_start)?;
        let size_start = json_value_start(body, after_key, "size")?;
        let mut end = size_start;
        for &b in body.as_bytes()[size_start..].iter() {
            if b.is_ascii_digit() {
                end += 1;
            } else {
                break;
            }
        }
        if end == size_start {
            return Err("corrupt object list (\"size\" is not a number)".into());
        }
        let size: u64 = body[size_start..end]
            .parse()
            .map_err(|_| "corrupt object list (\"size\" is not a number)".to_string())?;
        out.push(ListedObject { key, size });
        pos = end;
    }
    let truncated = match json_value_start(body, pos, "truncated") {
        Ok(s) => body[s..].starts_with("true"),
        Err(_) => false,
    };
    let cursor = match json_value_start(body, 0, "cursor") {
        Ok(s) if body.as_bytes().get(s) == Some(&b'"') => {
            Some(scan_json_string(body, s)?.0)
        }
        _ => None,
    };
    Ok((out, truncated, cursor))
}

/// A signed-in account as returned by the service. The token is a
/// credential from here on: never log it.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthSession {
    pub username: String,
    pub token: String,
    pub expires_at: u64,
}

fn service_url(base_url: &str, path: &str) -> String {
    format!("{}{path}", base_url.trim_end_matches('/'))
}

fn parse_auth_session(body: &str, fallback_username: &str) -> Res<AuthSession> {
    let token = json_string_field(body, "token")
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "the service returned no session token".to_string())?;
    Ok(AuthSession {
        username: json_string_field(body, "username")
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| fallback_username.to_string()),
        token,
        expires_at: json_number_field(body, "expiresAt").unwrap_or(0),
    })
}

fn post_credentials(
    base_url: &str,
    path: &str,
    username: &str,
    password: &str,
) -> Res<AuthSession> {
    let what = if path.ends_with("/login") {
        "sign-in"
    } else {
        "registration"
    };
    let body = format!(
        "{{\"username\":\"{}\",\"password\":\"{}\"}}",
        json_escape(username),
        json_escape(password)
    );
    let resp = auth_agent()
        .post(&service_url(base_url, path))
        .set("Content-Type", "application/json")
        .send_string(&body)
        .map_err(|e| http_error(e, what))?;
    let text = resp
        .into_string()
        .map_err(|e| format!("cannot read the service response: {e}"))?;
    parse_auth_session(&text, username)
}

/// Sign in with an existing account. Errors carry the HTTP status
/// (for example `HTTP 401`) but never the password.
pub fn login(base_url: &str, username: &str, password: &str) -> Res<AuthSession> {
    post_credentials(base_url, "/auth/login", username, password)
}

/// Create a new account and sign in to it in one step.
pub fn register(base_url: &str, username: &str, password: &str) -> Res<AuthSession> {
    post_credentials(base_url, "/auth/register", username, password)
}

/// Revoke a session token on the service (sign-out).
pub fn logout(base_url: &str, token: &str) -> Res<()> {
    auth_agent()
        .post(&service_url(base_url, "/auth/logout"))
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|e| http_error(e, "sign-out"))?;
    Ok(())
}

fn persist_session(cfg: &Config, auth: AuthSession) -> Res<Session> {
    let session = Session {
        username: auth.username,
        service_url: cfg.service_url.clone(),
        token: auth.token,
        expires_at: auth.expires_at,
    };
    save_session(&cfg.session_path, &session)?;
    Ok(session)
}

/// The stored session when it is for this service URL and unexpired.
fn valid_stored_session(cfg: &Config) -> Option<Session> {
    match load_session(&cfg.session_path) {
        Some(stored)
            if stored.service_url == cfg.service_url && stored.expires_at > now_unix() =>
        {
            Some(stored)
        }
        _ => None,
    }
}

/// Sign in with explicit credentials and store the session (a valid
/// stored session is reused as-is). A failed login (HTTP 401:
/// unknown username or wrong password — the service does not say
/// which) falls back to registration: an unused username creates its
/// account on first sign-in, while a taken username with a wrong
/// password surfaces as a plain invalid-credentials error.
pub fn ensure_session_with(cfg: &Config, username: &str, password: &str) -> Res<Session> {
    if let Some(stored) = valid_stored_session(cfg) {
        return Ok(stored);
    }
    match login(&cfg.service_url, username, password) {
        Ok(auth) => persist_session(cfg, auth),
        Err(e) if e.contains("HTTP 401") => match register(&cfg.service_url, username, password)
        {
            Ok(auth) => persist_session(cfg, auth),
            Err(re) if re.contains("HTTP 409") => {
                Err("sign-in failed: invalid username or password".into())
            }
            Err(re) => Err(re),
        },
        Err(e) => Err(e),
    }
}

/// The stored session when it is for this service URL and unexpired;
/// otherwise prompt for account credentials, sign in (registering an
/// unused username), and store the new session.
pub fn ensure_session(cfg: &Config) -> Res<Session> {
    if let Some(stored) = valid_stored_session(cfg) {
        return Ok(stored);
    }
    let (username, password) = prompt::get_account_credentials()?;
    ensure_session_with(cfg, &username, &password)
}

/// [`ObjectStore`] backed by the y4y0 Cloud service API: objects are
/// addressed as `{service_url}/objects/<key>` and authenticated with
/// the session token. The service stores them under the signed-in
/// user's prefix; the token is never logged.
pub struct ServiceStore {
    base_url: String,
    token: String,
}

impl ServiceStore {
    pub fn new(base_url: &str, token: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
        }
    }

    fn object_url(&self, key: &str) -> String {
        format!("{}/objects/{}", self.base_url, encode_key(key))
    }

    fn require_token(&self) -> Res<String> {
        if self.token.is_empty() {
            return Err("not signed in: no session token (sign in first)".into());
        }
        Ok(format!("Bearer {}", self.token))
    }
}

impl ObjectStore for ServiceStore {
    fn put(&self, key: &str, bytes: &[u8]) -> Res<()> {
        let authorization = self.require_token()?;
        store_agent()
            .put(&self.object_url(key))
            .set("Authorization", &authorization)
            .set("Content-Type", "application/octet-stream")
            .set("Content-Length", &bytes.len().to_string())
            .send(bytes)
            .map_err(|e| http_error(e, &format!("upload of {key} to the service")))?;
        Ok(())
    }

    fn get(&self, key: &str) -> Res<Vec<u8>> {
        let authorization = self.require_token()?;
        let resp = match store_agent()
            .get(&self.object_url(key))
            .set("Authorization", &authorization)
            .call()
        {
            Ok(resp) => resp,
            Err(ureq::Error::Status(404, _)) => {
                return Err(format!("object {key} not found (HTTP 404)"))
            }
            Err(e) => {
                return Err(http_error(
                    e,
                    &format!("download of {key} from the service"),
                ))
            }
        };
        let mut buf = Vec::new();
        resp.into_reader()
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read the downloaded {key} object: {e}"))?;
        Ok(buf)
    }

    fn list(&self) -> Res<Vec<ListedObject>> {
        let authorization = self.require_token()?;
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut url = format!("{}/objects?limit=1000", self.base_url);
            if let Some(c) = &cursor {
                url.push_str("&cursor=");
                url.push_str(&encode_segment(c));
            }
            let resp = store_agent()
                .get(&url)
                .set("Authorization", &authorization)
                .call()
                .map_err(|e| http_error(e, "listing objects from the service"))?;
            let body = resp
                .into_string()
                .map_err(|e| format!("cannot read the object list response: {e}"))?;
            let (page, truncated, next_cursor) = parse_object_list(&body)?;
            out.extend(page);
            if !truncated {
                return Ok(out);
            }
            cursor = Some(next_cursor.filter(|c| !c.is_empty()).ok_or_else(|| {
                "corrupt object list (truncated without a cursor)".to_string()
            })?);
        }
    }

    fn delete(&self, key: &str) -> Res<()> {
        let authorization = self.require_token()?;
        match store_agent()
            .delete(&self.object_url(key))
            .set("Authorization", &authorization)
            .call()
        {
            Ok(_) => Ok(()),
            // Already gone is the goal cleanup is aiming for.
            Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(e) => Err(http_error(
                e,
                &format!("delete of {key} from the service"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_session;
    use crate::crypto::sha256_hex;
    use crate::delta::{restore_filesystem_with, sync_filesystem_with};
    use crate::manifest::CHUNK_SIZE;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    const MOCK_TOKEN: &str = "mock-token-1";

    /// A tiny HTTP stand-in for the service API on a loopback port:
    /// username -> password accounts, one fixed session token, and an
    /// in-memory object map keyed by the client-visible object key.
    /// PUT order is recorded so delta tests can prove only changed
    /// chunks were uploaded through real HTTP requests.
    struct MockService {
        url: String,
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        puts: Arc<Mutex<Vec<String>>>,
        quota: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockService {
        fn start(users: HashMap<String, String>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let objects = Arc::new(Mutex::new(HashMap::new()));
            let puts = Arc::new(Mutex::new(Vec::new()));
            let users = Arc::new(Mutex::new(users));
            let quota = Arc::new(AtomicBool::new(false));
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread = {
                let objects = Arc::clone(&objects);
                let puts = Arc::clone(&puts);
                let users = Arc::clone(&users);
                let quota = Arc::clone(&quota);
                let shutdown = Arc::clone(&shutdown);
                std::thread::spawn(move || {
                    while !shutdown.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                handle_conn(stream, &objects, &users, &puts, &quota);
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                })
            };
            Self {
                url: format!("http://{addr}"),
                objects,
                puts,
                quota,
                shutdown,
                handle: Some(thread),
            }
        }

        fn stop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }

        fn put_count(&self) -> usize {
            self.puts.lock().unwrap().len()
        }

        fn set_quota(&self, on: bool) {
            self.quota.store(on, Ordering::SeqCst);
        }
    }

    impl Drop for MockService {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn auth_json(username: &str) -> Vec<u8> {
        format!(
            "{{\"username\":\"{}\",\"token\":\"{}\",\"expiresAt\":{}}}",
            json_escape(username),
            MOCK_TOKEN,
            crate::util::now_unix() + 30 * 86_400
        )
        .into_bytes()
    }

    fn error_json(message: &str) -> Vec<u8> {
        format!("{{\"error\":\"{}\"}}", json_escape(message)).into_bytes()
    }

    /// Handle one HTTP request: parse the request line, headers, and
    /// Content-Length body, route it like the real service (Bearer
    /// token checked on object routes), and reply with
    /// `Connection: close` so ureq never reuses the socket.
    fn handle_conn(
        stream: TcpStream,
        objects: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
        users: &Arc<Mutex<HashMap<String, String>>>,
        puts: &Arc<Mutex<Vec<String>>>,
        quota: &Arc<AtomicBool>,
    ) {
        let mut writer = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).is_err() {
            return;
        }
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    let line = line.trim_end_matches(['\r', '\n']);
                    if line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(
                            name.trim().to_ascii_lowercase(),
                            value.trim().to_string(),
                        );
                    }
                }
            }
        }
        // Body: Content-Length bytes, or chunked transfer coding
        // (ureq falls back to chunked when no length is known).
        let mut body = Vec::new();
        let chunked = headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if chunked {
            loop {
                let mut size_line = String::new();
                if reader.read_line(&mut size_line).is_err() {
                    return;
                }
                let size_str = size_line.trim().split(';').next().unwrap_or("0");
                let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
                if size == 0 {
                    loop {
                        let mut trailer = String::new();
                        match reader.read_line(&mut trailer) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if trailer.trim().is_empty() {
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
                let mut chunk = vec![0u8; size + 2];
                if reader.read_exact(&mut chunk).is_err() {
                    return;
                }
                body.extend_from_slice(&chunk[..size]);
            }
        } else {
            let content_length: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            body = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut body).is_err() {
                return;
            }
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let authorized = headers.get("authorization").map(|v| v.as_str())
            == Some(&format!("Bearer {MOCK_TOKEN}")[..]);
        let body_text = String::from_utf8_lossy(&body).into_owned();

        let (status, content_type, payload): (u16, &str, Vec<u8>) = match (method, path) {
            ("POST", "/auth/login") => {
                let username = json_string_field(&body_text, "username").unwrap_or_default();
                let password = json_string_field(&body_text, "password").unwrap_or_default();
                if users.lock().unwrap().get(&username) == Some(&password) {
                    (200, "application/json", auth_json(&username))
                } else {
                    (401, "application/json", error_json("invalid username or password"))
                }
            }
            ("POST", "/auth/register") => {
                let username = json_string_field(&body_text, "username").unwrap_or_default();
                let password = json_string_field(&body_text, "password").unwrap_or_default();
                let mut users = users.lock().unwrap();
                if users.contains_key(&username) {
                    (409, "application/json", error_json("username is taken"))
                } else {
                    users.insert(username.clone(), password);
                    (201, "application/json", auth_json(&username))
                }
            }
            ("POST", "/auth/logout") => {
                if authorized {
                    (200, "application/json", b"{}".to_vec())
                } else {
                    (401, "application/json", error_json("authentication required"))
                }
            }
            ("PUT", p) if p.starts_with("/objects/") && quota.load(Ordering::SeqCst) => {
                if !authorized {
                    (401, "application/json", error_json("authentication required"))
                } else {
                    (
                        413,
                        "application/json",
                        error_json("storage quota exceeded: 11 GB limit"),
                    )
                }
            }
            ("PUT", p) if p.starts_with("/objects/") => {
                if !authorized {
                    (401, "application/json", error_json("authentication required"))
                } else {
                    let key = p["/objects/".len()..].to_string();
                    puts.lock().unwrap().push(key.clone());
                    objects.lock().unwrap().insert(key, body);
                    (200, "application/json", b"{\"ok\":true}".to_vec())
                }
            }
            ("GET", p) if p == "/objects" || p.starts_with("/objects?") => {
                if !authorized {
                    (401, "application/json", error_json("authentication required"))
                } else {
                    // Pages of at most 2 (like a service with a small
                    // page cap) so client cursor loops are exercised.
                    let query = p.split_once('?').map(|(_, q)| q).unwrap_or("");
                    let mut offset = 0usize;
                    for pair in query.split('&') {
                        if let Some(v) = pair.strip_prefix("cursor=") {
                            offset = v.parse().unwrap_or(0);
                        }
                        let _ = pair.strip_prefix("limit=");
                    }
                    let mut all: Vec<(String, usize)> = objects
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(k, v)| (k.clone(), v.len()))
                        .collect();
                    all.sort();
                    let page: Vec<&(String, usize)> =
                        all.iter().skip(offset).take(2).collect();
                    let next = offset + page.len();
                    let truncated = next < all.len();
                    let entries: Vec<String> = page
                        .iter()
                        .map(|(k, s)| {
                            format!("{{\"key\":\"{}\",\"size\":{}}}", json_escape(k), s)
                        })
                        .collect();
                    let mut payload = format!(
                        "{{\"objects\":[{}],\"truncated\":{}",
                        entries.join(","),
                        truncated
                    );
                    if truncated {
                        payload.push_str(&format!(",\"cursor\":\"{next}\""));
                    }
                    payload.push('}');
                    (200, "application/json", payload.into_bytes())
                }
            }
            ("DELETE", p) if p.starts_with("/objects/") => {
                if !authorized {
                    (401, "application/json", error_json("authentication required"))
                } else {
                    let key = &p["/objects/".len()..];
                    match objects.lock().unwrap().remove(key) {
                        Some(_) => (200, "application/json", b"{\"ok\":true}".to_vec()),
                        None => (404, "application/json", error_json("not found")),
                    }
                }
            }
            ("GET", p) if p.starts_with("/objects/") => {
                if !authorized {
                    (401, "application/json", error_json("authentication required"))
                } else {
                    let key = &p["/objects/".len()..];
                    match objects.lock().unwrap().get(key) {
                        Some(bytes) => (200, "application/octet-stream", bytes.clone()),
                        None => (404, "application/json", error_json("not found")),
                    }
                }
            }
            _ => (404, "application/json", error_json("not found")),
        };

        let reason = match status {
            200 => "OK",
            201 => "Created",
            401 => "Unauthorized",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Payload Too Large",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = writer.write_all(head.as_bytes());
        let _ = writer.write_all(&payload);
        let _ = writer.flush();
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("y4y0-service-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mock_cfg(dir: &Path, url: &str) -> Config {
        // Metadata sits directly under `dir` (the walked test root),
        // so the default metadata ignores must exclude `manifest.json`
        // from the walk exactly as in production.
        Config {
            service_url: url.to_string(),
            snapshot_path: dir.join("snapshot.y4y0snap"),
            ignore_path: dir.join(".y4y0ignore"),
            settings_path: dir.join("home/user/.config/y4y0/settings.json"),
            manifest_path: dir.join("manifest.json"),
            config_path: dir.join("config.txt"),
            state_path: dir.join("state.txt"),
            session_path: dir.join("session.txt"),
        }
    }

    fn put_guest(root: &Path, guest: &str, bytes: &[u8]) {
        let path = root.join(guest);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }

    #[test]
    fn json_helpers_escape_and_parse() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let body = "{\"token\":\"t\\\"ok\",\"expiresAt\":42,\"error\":null}";
        assert_eq!(json_string_field(body, "token").as_deref(), Some("t\"ok"));
        assert_eq!(json_string_field(body, "missing"), None);
        assert_eq!(json_number_field(body, "expiresAt"), Some(42));
        assert_eq!(json_number_field(body, "missing"), None);
        let session = parse_auth_session(body, "fallback").unwrap();
        assert_eq!(session.token, "t\"ok");
        assert_eq!(session.username, "fallback");
        assert_eq!(session.expires_at, 42);
        assert!(parse_auth_session("{\"username\":\"x\"}", "x").is_err());
    }

    #[test]
    fn login_register_logout_against_mock_service() {
        let mut mock = MockService::start(HashMap::new());
        let base = mock.url.clone();
        let session = register(&base, "alice", "alice-password-1").unwrap();
        assert_eq!(session.username, "alice");
        assert_eq!(session.token, MOCK_TOKEN);
        assert!(session.expires_at > now_unix());

        let logged_in = login(&base, "alice", "alice-password-1").unwrap();
        assert_eq!(logged_in.token, MOCK_TOKEN);

        let wrong = login(&base, "alice", "wrong-password").unwrap_err();
        assert!(wrong.contains("HTTP 401"), "got: {wrong}");
        assert!(wrong.contains("invalid username or password"), "got: {wrong}");
        let unknown = login(&base, "nobody", "alice-password-1").unwrap_err();
        assert!(unknown.contains("HTTP 401"), "got: {unknown}");

        let dup = register(&base, "alice", "alice-password-1").unwrap_err();
        assert!(dup.contains("HTTP 409"), "got: {dup}");

        assert!(logout(&base, MOCK_TOKEN).is_ok());
        let bad = logout(&base, "bogus-token").unwrap_err();
        assert!(bad.contains("HTTP 401"), "got: {bad}");
        mock.stop();
    }

    #[test]
    fn ensure_session_registers_on_first_sign_in_and_reuses_stored() {
        let dir = tempdir("ensure-new");
        let mut mock = MockService::start(HashMap::new());
        let cfg = mock_cfg(&dir, &mock.url.clone());
        // Unknown username: login 401s, registration creates the account.
        let session = ensure_session_with(&cfg, "newuser", "new-password-1").unwrap();
        assert_eq!(session.username, "newuser");
        assert_eq!(session.token, MOCK_TOKEN);
        let stored = load_session(&cfg.session_path).expect("session stored");
        assert_eq!(stored.username, "newuser");
        assert_eq!(stored.token, MOCK_TOKEN);
        assert_eq!(stored.service_url, cfg.service_url);

        // A stored, unexpired session is reused even with wrong
        // credentials supplied: no sign-in attempt happens.
        let again = ensure_session_with(&cfg, "newuser", "WRONG-password").unwrap();
        assert_eq!(again.token, MOCK_TOKEN);

        // No stored session + taken username + wrong password is a
        // plain invalid-credentials error (register answers 409).
        let dir2 = tempdir("ensure-wrong");
        let cfg2 = mock_cfg(&dir2, &mock.url.clone());
        let err = ensure_session_with(&cfg2, "newuser", "wrong-password").unwrap_err();
        assert!(err.contains("invalid username or password"), "got: {err}");
        assert!(load_session(&cfg2.session_path).is_none());

        mock.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn delta_sync_and_restore_via_service_mock() {
        let dir = tempdir("delta-http");
        let mut mock = MockService::start(HashMap::new());
        let cfg = mock_cfg(&dir, &mock.url.clone());
        let store = ServiceStore::new(&mock.url, MOCK_TOKEN);
        // One small file and one file larger than one 1 MiB chunk,
        // written directly in the walked test root (no snapshot file).
        let big: Vec<u8> = (0..(CHUNK_SIZE + 123)).map(|i| (i % 251) as u8).collect();
        put_guest(&dir, "notes.txt", b"alpha");
        put_guest(&dir, "big.bin", &big);

        let rep1 = sync_filesystem_with(&store, &cfg, "pw", 1_000, &dir).unwrap();
        assert_eq!(rep1.uploaded_files, 2);
        assert_eq!(rep1.uploaded_chunks, 3, "1 notes chunk + 2 big chunks");
        assert_eq!(mock.put_count(), 4, "3 file chunks + manifest over HTTP");
        assert!(
            mock.objects
                .lock()
                .unwrap()
                .keys()
                .any(|k| k.starts_with("files/") && k.ends_with("/1")),
            "big file's second chunk stored under files/<file-hash>/1"
        );

        put_guest(&dir, "notes.txt", b"alpha!");
        let rep2 = sync_filesystem_with(&store, &cfg, "pw", 1_000, &dir).unwrap();
        assert_eq!(rep2.uploaded_files, 1, "second sync uploads only the changed file");
        assert_eq!(rep2.uploaded_chunks, 1);
        assert_eq!(mock.put_count(), 6, "one chunk + manifest more");
        // Automatic cleanup after the sync deleted the changed file's
        // old chunk over HTTP (list + DELETE through the real client).
        assert_eq!(rep2.cleanup_deleted_objects, 1);
        assert!(!rep2.cleanup_skipped);
        let old_notes_key = format!("files/{}/0", sha256_hex(b"alpha"));
        assert!(
            !mock.objects.lock().unwrap().contains_key(&old_notes_key),
            "orphaned old chunk deleted by auto-cleanup"
        );

        let dir2 = tempdir("delta-http-restore");
        let cfg2 = Config {
            manifest_path: dir2.join("manifest.json"),
            ignore_path: dir2.join(".y4y0ignore"),
            settings_path: dir2.join("home/user/.config/y4y0/settings.json"),
            ..cfg.clone()
        };
        restore_filesystem_with(&store, &cfg2, "pw", &dir2).unwrap();
        assert_eq!(
            std::fs::read(dir2.join("notes.txt")).unwrap(),
            b"alpha!",
            "restore over HTTP writes the file directly"
        );
        assert_eq!(std::fs::read(dir2.join("big.bin")).unwrap(), big);
        let _ = std::fs::remove_dir_all(&dir2);
        assert!(
            mock.objects.lock().unwrap().contains_key("manifest.enc"),
            "manifest object stored by the mock service"
        );

        // A bogus token never reaches storage; a fresh account's
        // manifest reads as 404, exactly like an empty prefix.
        let bogus = ServiceStore::new(&mock.url, "bogus-token");
        let err = bogus.put("manifest.enc", b"x").unwrap_err();
        assert!(err.contains("HTTP 401"), "got: {err}");
        let mut empty_mock = MockService::start(HashMap::new());
        let fresh = ServiceStore::new(&empty_mock.url, MOCK_TOKEN);
        let err = fresh.get("manifest.enc").unwrap_err();
        assert!(err.contains("HTTP 404"), "got: {err}");

        mock.stop();
        empty_mock.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quota_rejection_is_reported_as_storage_limit() {
        let dir = tempdir("quota-http");
        let mut mock = MockService::start(HashMap::new());
        let cfg = mock_cfg(&dir, &mock.url.clone());
        let store = ServiceStore::new(&mock.url, MOCK_TOKEN);
        put_guest(&dir, "notes.txt", b"alpha");

        // A normal upload succeeds first.
        store.put("manifest.enc", b"x").unwrap();

        // The service's quota rejection (413) surfaces as a clear
        // storage-limit error, at both the store and the sync layer.
        mock.set_quota(true);
        let err = store.put("manifest.enc", b"x").unwrap_err();
        assert!(err.contains("storage limit exceeded"), "got: {err}");
        assert!(err.contains("storage quota exceeded: 11 GB limit"), "got: {err}");
        assert!(err.contains("HTTP 413"), "got: {err}");

        let err = match sync_filesystem_with(&store, &cfg, "pw", 1_000, &dir) {
            Ok(_) => panic!("sync under quota must fail"),
            Err(e) => e,
        };
        assert!(err.contains("storage limit exceeded"), "got: {err}");
        assert!(err.contains("HTTP 413"), "got: {err}");
        // The failed sync never wrote its local manifest.
        assert!(!cfg.manifest_path.exists());

        mock.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_store_list_and_delete_over_mock_with_pagination() {
        let mut mock = MockService::start(HashMap::new());
        let store = ServiceStore::new(&mock.url, MOCK_TOKEN);
        let a_key = format!("files/{}/0", sha256_hex(b"alpha"));
        let b_key = format!("files/{}/0", sha256_hex(b"bravo"));
        store.put("manifest.enc", b"123456").unwrap();
        store.put(&a_key, b"abcd").unwrap();
        store.put(&b_key, b"xy").unwrap();

        // The mock pages at 2 objects, so list() must follow cursors
        // over real HTTP and still return every key with its size.
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 3);
        let manifest_key = "manifest.enc".to_string();
        for (key, size) in [(&a_key, 4), (&b_key, 2), (&manifest_key, 6)] {
            assert!(
                listed.iter().any(|o| &o.key == key && o.size == size),
                "missing {key} ({size} bytes) in {listed:?}"
            );
        }

        store.delete(&a_key).unwrap();
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert!(!listed.iter().any(|o| o.key == a_key));
        // Deleting an absent key is success (cleanup is idempotent).
        store.delete(&a_key).unwrap();
        store.delete("files/does-not-exist/9").unwrap();

        let bogus = ServiceStore::new(&mock.url, "bogus-token");
        let err = bogus.list().unwrap_err();
        assert!(err.contains("HTTP 401"), "got: {err}");
        let err = bogus.delete("manifest.enc").unwrap_err();
        assert!(err.contains("HTTP 401"), "got: {err}");

        mock.stop();
    }
}
