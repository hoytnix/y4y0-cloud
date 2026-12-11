// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! The file-level sync manifest: one JSON object listing every synced
//! file on the guest filesystem with ONE SHA-256 hash per file (of the
//! whole file contents), plus a mirror of the page settings JSON.
//!
//! Via the service the manifest object is `manifest.enc` (stored
//! server-side under `users/<username>/manifest.enc`): the 61-byte
//! `crypto` header (which carries a fresh per-manifest salt and base
//! nonce, so restore can re-derive the manifest key before decrypting
//! anything) followed by the XChaCha20-Poly1305 ciphertext of this JSON.
//! The JSON repeats `salt_hex` / `nonce_hex` / `iterations` for the
//! manifest key; restore checks they match the header. A plaintext copy
//! of the same JSON sits at `~/y4y0-cloud/manifest.json`
//! so sync knows which file hashes are already in the cloud without
//! downloading anything.
//!
//! Layout (version 2; field order is written by `to_json` and relied on
//! by the scoped parser below — `files` comes before `settings`):
//!
//! ```json
//! {"version":2,"salt_hex":"...","nonce_hex":"...",
//!  "chunk_salt_hex":"...","chunk_base_nonce_hex":"...",
//!  "chunk_key_check_hex":"...","iterations":600000,"chunk_size":1048576,
//!  "files":[{"path":"/home/user/notes.txt","size":123,
//!             "sha256":"<64 lowercase hex of the whole file>",
//!             "chunks":1,"chunk_size":1048576,"mode":420}],
//!  "settings":{...page settings...},"settings_hex":"<same bytes, hex>"}
//! ```
//!
//! `path` is the file's absolute guest path (`/...`); manifests from
//! the earlier snapshot-file era carry relative paths (no leading
//! `/`), which restore still accepts (read as `/` + path). `size` is
//! in bytes; `sha256` is the file's single hash; `chunks` is
//! ceil(size / chunk_size) (0 for an empty file); `mode` is permission
//! bits (0..=0o7777) or `null` when unavailable. `settings` mirrors
//! the page settings file (`~/.config/y4y0/settings.json`, itself
//! synced as a regular file) for compatibility; `settings_hex`
//! carries the same bytes losslessly and restore prefers it.
//!
//! File chunks use a separate stable key: `chunk_salt_hex` /
//! `chunk_base_nonce_hex` are generated once (first sync) and carried in
//! every manifest. Each chunk's nonce is derived from its file hash and
//! chunk index (see `delta.rs`), so a chunk stays decryptable across
//! syncs that do not re-upload it — a fresh key per sync could not
//! decrypt chunks uploaded by earlier syncs. Both keys still cost one
//! PBKDF2 derivation per sync (never per chunk). `chunk_key_check_hex`
//! fingerprints the chunk key so a passphrase change forces a full
//! re-upload instead of silently keeping undecryptable chunks.
//!
//! Chunk objects live at `files/<file-sha256-hex>/<index>` (server-side:
//! `users/<username>/files/<file-sha256-hex>/<index>`) and hold only
//! ciphertext. Chunks are sequential fixed-size transfer pieces of one
//! file; they are not content-addressed by their own hash and are not
//! deduplicated across files. The JSON is hand-rolled (no serde
//! dependency, for the size budget), as before. Parsing runs on
//! authenticated plaintext only (a decrypted manifest, or the local
//! copy the app itself wrote), never on unauthenticated cloud input.

use std::collections::HashSet;

use crate::service::json_escape;
use crate::util::{hex_decode, hex_encode, Res};

/// Highest permission-bits value (setuid/setgid/sticky + rwxrwxrwx).
pub const MODE_MAX: u32 = 0o7777;
/// Longest accepted guest file path, in bytes.
pub const MAX_PATH_LEN: usize = 8192;

/// A manifest file path must name a file inside the guest filesystem:
/// absolute (`/home/user/notes.txt`, current form) or relative
/// (`home/user/notes.txt`, legacy snapshot-era form, read as
/// `/` + path) — but never empty, NUL-bearing, trailing-slash, or
/// carrying an empty, `.` or `..` segment, so a restored path can
/// never escape the filesystem root it is written under.
pub fn validate_guest_path(path: &str) -> Res<()> {
    if path.is_empty() {
        return Err("file path is empty".into());
    }
    if path.len() > MAX_PATH_LEN {
        return Err(format!("file path is too long ({} bytes)", path.len()));
    }
    if path.contains('\0') {
        return Err("file path contains a NUL byte".into());
    }
    if path.ends_with('/') {
        return Err(format!("file path {path:?} is not a file path"));
    }
    let body = path.strip_prefix('/').unwrap_or(path);
    if body.is_empty() {
        return Err(format!("file path {path:?} is not a file path"));
    }
    for segment in body.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("file path {path:?} is not a file path"));
        }
    }
    Ok(())
}

/// Number of `chunk_size` transfer chunks needed for `size` bytes
/// (0 for an empty file: it has no chunk objects).
pub fn chunk_count(size: u64, chunk_size: u64) -> u64 {
    if chunk_size == 0 {
        return 0;
    }
    size.div_ceil(chunk_size)
}

/// Byte length of file chunk `index` (full chunks except possibly the last).
pub fn file_chunk_len(size: u64, chunk_size: u64, index: u64) -> Res<u64> {
    if chunk_size == 0 {
        return Err("chunk size must be positive".into());
    }
    let start = index
        .checked_mul(chunk_size)
        .ok_or_else(|| "file chunk index overflow".to_string())?;
    if start >= size {
        return Err("file chunk index out of range".into());
    }
    Ok(chunk_size.min(size - start))
}

pub const CHUNK_SIZE: u64 = 1 << 20;
pub const MANIFEST_KEY: &str = "manifest.enc";
pub const FILE_PREFIX: &str = "files/";
pub const MANIFEST_VERSION: u64 = 2;
/// Reserved chunk-nonce counter for the manifest object itself. The
/// manifest base nonce is fresh per sync and file-chunk nonces are
/// hash-derived, so manifest and chunk nonces do not collide.
pub const MANIFEST_NONCE_COUNTER: u64 = u64::MAX;

/// One synced file: its guest path and single hash.
#[derive(Clone, Debug, PartialEq)]
pub struct FileEntry {
    /// Absolute guest path (`/home/user/notes.txt`); legacy manifests
    /// may carry the relative form (`home/user/notes.txt`).
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// ONE SHA-256 of the whole file contents, lowercase hex.
    pub sha256: String,
    /// Number of transfer chunks: ceil(size / chunk_size); 0 when empty.
    pub chunks: u64,
    /// Transfer chunk size in bytes (1 MiB; fits the service object cap).
    pub chunk_size: u64,
    /// Permission bits (0..=0o7777) where available.
    pub mode: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    /// Manifest-object salt/base nonce (fresh per sync, also in the header).
    pub salt: [u8; 16],
    pub base_nonce: [u8; 24],
    /// Stable chunk-encryption salt/base nonce, generated on first sync.
    pub chunk_salt: [u8; 16],
    pub chunk_base_nonce: [u8; 24],
    /// First 8 bytes of SHA-256(chunk key); empty in the earliest manifests.
    pub chunk_key_check: Vec<u8>,
    pub iterations: u32,
    pub chunk_size: u64,
    pub settings: Vec<u8>,
    /// Every synced file, in walk (path-sorted) order.
    pub files: Vec<FileEntry>,
}

impl Manifest {
    /// Cloud key for one transfer chunk of one file.
    pub fn file_chunk_key(file_hash: &str, index: u64) -> String {
        format!("{FILE_PREFIX}{file_hash}/{index}")
    }

    /// Serialize to the manifest JSON bytes (see module docs for the layout).
    pub fn to_json(&self) -> Res<Vec<u8>> {
        let settings_part: String = if self.settings.is_empty() {
            "null".to_string()
        } else {
            match std::str::from_utf8(&self.settings) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    return Err(
                        "the settings file is not valid UTF-8 JSON; cannot embed it \
                         in the sync manifest"
                            .into(),
                    )
                }
            }
        };
        let mut files = String::new();
        for (i, f) in self.files.iter().enumerate() {
            if i > 0 {
                files.push(',');
            }
            let mode = match f.mode {
                Some(m) => m.to_string(),
                None => "null".to_string(),
            };
            files.push_str(&format!(
                "{{\"path\":\"{}\",\"size\":{},\"sha256\":\"{}\",\"chunks\":{},\
                 \"chunk_size\":{},\"mode\":{}}}",
                json_escape(&f.path),
                f.size,
                f.sha256,
                f.chunks,
                f.chunk_size,
                mode,
            ));
        }
        let json = format!(
            "{{\"version\":{MANIFEST_VERSION},\"salt_hex\":\"{}\",\"nonce_hex\":\"{}\",\
             \"chunk_salt_hex\":\"{}\",\"chunk_base_nonce_hex\":\"{}\",\
             \"chunk_key_check_hex\":\"{}\",\"iterations\":{},\
             \"chunk_size\":{},\"files\":[{}],\"settings\":{},\"settings_hex\":\"{}\"}}\n",
            hex_encode(&self.salt),
            hex_encode(&self.base_nonce),
            hex_encode(&self.chunk_salt),
            hex_encode(&self.chunk_base_nonce),
            hex_encode(&self.chunk_key_check),
            self.iterations,
            self.chunk_size,
            files,
            settings_part,
            hex_encode(&self.settings),
        );
        Ok(json.into_bytes())
    }

    /// Parse manifest JSON written by [`Manifest::to_json`].
    pub fn from_json(bytes: &[u8]) -> Res<Manifest> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "corrupt manifest (not valid UTF-8 JSON)".to_string())?;
        let version = number_field(text, "version")?;
        if version != MANIFEST_VERSION {
            return Err(format!(
                "unsupported cloud manifest version {version} (expected {MANIFEST_VERSION}, file-level)"
            ));
        }
        let salt_hex = string_field(text, "salt_hex")?;
        let salt_bytes = hex_decode(&salt_hex)
            .map_err(|e| format!("corrupt manifest (salt_hex: {e})"))?;
        let mut salt = [0u8; 16];
        if salt_bytes.len() != 16 {
            return Err("corrupt manifest (salt_hex is not 16 bytes)".into());
        }
        salt.copy_from_slice(&salt_bytes);
        let nonce_hex = string_field(text, "nonce_hex")?;
        let nonce_bytes = hex_decode(&nonce_hex)
            .map_err(|e| format!("corrupt manifest (nonce_hex: {e})"))?;
        let mut base_nonce = [0u8; 24];
        if nonce_bytes.len() != 24 {
            return Err("corrupt manifest (nonce_hex is not 24 bytes)".into());
        }
        base_nonce.copy_from_slice(&nonce_bytes);
        // Stable chunk-key material; generated on first sync and carried
        // in every manifest after that.
        let mut chunk_salt = salt;
        if let Ok(hex) = string_field(text, "chunk_salt_hex") {
            let bytes = hex_decode(&hex)
                .map_err(|e| format!("corrupt manifest (chunk_salt_hex: {e})"))?;
            if bytes.len() != 16 {
                return Err("corrupt manifest (chunk_salt_hex is not 16 bytes)".into());
            }
            chunk_salt.copy_from_slice(&bytes);
        }
        let mut chunk_base_nonce = base_nonce;
        if let Ok(hex) = string_field(text, "chunk_base_nonce_hex") {
            let bytes = hex_decode(&hex)
                .map_err(|e| format!("corrupt manifest (chunk_base_nonce_hex: {e})"))?;
            if bytes.len() != 24 {
                return Err("corrupt manifest (chunk_base_nonce_hex is not 24 bytes)".into());
            }
            chunk_base_nonce.copy_from_slice(&bytes);
        }
        let chunk_key_check = match string_field(text, "chunk_key_check_hex") {
            Ok(hex) if !hex.is_empty() => hex_decode(&hex)
                .map_err(|e| format!("corrupt manifest (chunk_key_check_hex: {e})"))?,
            _ => Vec::new(),
        };
        let iterations = u32::try_from(number_field(text, "iterations")?)
            .map_err(|_| "corrupt manifest (iterations out of range)".to_string())?;
        if iterations == 0 || iterations > 10_000_000 {
            return Err(format!("corrupt manifest (implausible iterations {iterations})"));
        }
        let chunk_size = number_field(text, "chunk_size")?;
        // `files` is parsed before `settings`; the tail search below starts
        // after the files array so a path can never shadow a settings key.
        let (files, files_end) = files_field(text)?;
        let tail = &text[files_end.min(text.len())..];
        let settings_hex = string_field(tail, "settings_hex").unwrap_or_default();
        let settings = if !settings_hex.is_empty() {
            hex_decode(&settings_hex)
                .map_err(|e| format!("corrupt manifest (settings_hex: {e})"))?
        } else {
            settings_value(tail)?
        };
        Ok(Manifest {
            salt,
            base_nonce,
            chunk_salt,
            chunk_base_nonce,
            chunk_key_check,
            iterations,
            chunk_size,
            settings,
            files,
        })
    }
}

/// Index in `text` just past `"key" :` (whitespace tolerated), for `key`.
fn value_start(text: &str, key: &str) -> Res<usize> {
    let needle = format!("\"{key}\"");
    let at = text
        .find(&needle)
        .ok_or_else(|| format!("corrupt manifest (missing \"{key}\")"))?;
    let rest = &text[at + needle.len()..];
    let colon = rest
        .find(':')
        .ok_or_else(|| format!("corrupt manifest (missing ':' after \"{key}\")"))?;
    let mut i = at + needle.len() + colon + 1;
    let bytes = text.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    Ok(i)
}

/// Scan a JSON string starting at the opening quote `start`; returns the
/// unescaped contents and the index just past the closing quote.
fn scan_string(text: &str, start: usize) -> Res<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return Err("corrupt manifest (expected a JSON string)".into());
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                let e = *bytes
                    .get(i + 1)
                    .ok_or_else(|| "corrupt manifest (unterminated escape)".to_string())?;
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
                        let (cp, next) = scan_unicode_escape(text, i + 2)?;
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        i = next;
                        continue;
                    }
                    other => {
                        return Err(format!(
                            "corrupt manifest (bad escape \\{} in a string)",
                            other as char
                        ))
                    }
                }
                i += 2;
            }
            _ => {
                let ch_len = utf8_len(bytes[i]);
                let end = (i + ch_len).min(bytes.len());
                out.push_str(&text[i..end]);
                i = end;
            }
        }
    }
    Err("corrupt manifest (unterminated JSON string)".into())
}

/// Parse the 4 hex digits of a `\uXXXX` escape at `start` (just past the
/// 'u'), resolving a surrogate pair when one follows. Returns the code
/// point and the index just past the escape(s).
fn scan_unicode_escape(text: &str, start: usize) -> Res<(u32, usize)> {
    let read4 = |at: usize| -> Res<u32> {
        let hex = text
            .get(at..at + 4)
            .ok_or_else(|| "corrupt manifest (unterminated \\u escape)".to_string())?;
        u32::from_str_radix(hex, 16)
            .map_err(|_| "corrupt manifest (bad \\u escape)".to_string())
    };
    let first = read4(start)?;
    let next = start + 4;
    if (0xD800..0xDC00).contains(&first) {
        // High surrogate: a `\uDC00`..`\uDFFF` low surrogate should follow.
        if text.as_bytes().get(next) == Some(&b'\\')
            && text.as_bytes().get(next + 1) == Some(&b'u')
        {
            if let Ok(low) = read4(next + 2) {
                if (0xDC00..0xE000).contains(&low) {
                    let cp = 0x1_0000 + ((first - 0xD800) << 10) + (low - 0xDC00);
                    return Ok((cp, next + 6));
                }
            }
        }
        return Ok((0xFFFD, next));
    }
    Ok((first, next))
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

fn string_field(text: &str, key: &str) -> Res<String> {
    let start = value_start(text, key)?;
    scan_string(text, start).map(|(s, _)| s)
}

fn number_field(text: &str, key: &str) -> Res<u64> {
    let start = value_start(text, key)?;
    let mut end = start;
    for &b in text.as_bytes()[start..].iter() {
        if b.is_ascii_digit() {
            end += 1;
        } else {
            break;
        }
    }
    if end == start {
        return Err(format!("corrupt manifest (\"{key}\" is not a number)"));
    }
    text[start..end]
        .parse::<u64>()
        .map_err(|_| format!("corrupt manifest (\"{key}\" is not a number)"))
}

/// The raw `settings` JSON value bytes (`null` means empty settings).
/// Only used when `settings_hex` is absent or empty.
fn settings_value(text: &str) -> Res<Vec<u8>> {
    let start = value_start(text, "settings")?;
    let bytes = text.as_bytes();
    match bytes.get(start) {
        Some(b'n') => Ok(Vec::new()),
        Some(b'{') | Some(b'[') => {
            let mut depth: i32 = 0;
            let mut in_string = false;
            let mut escaped = false;
            for (off, &b) in bytes[start..].iter().enumerate() {
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_string = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(bytes[start..start + off + 1].to_vec());
                        }
                        if depth < 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            Err("corrupt manifest (unterminated settings value)".into())
        }
        Some(b'"') => {
            let (_, end) = scan_string(text, start)?;
            Ok(bytes[start..end].to_vec())
        }
        _ => Err("corrupt manifest (unsupported settings value)".into()),
    }
}

/// Index just past the JSON object opening at `start` ('{'), respecting
/// strings and escapes. File entries are flat, but the scan stays honest.
fn scan_object(text: &str, start: usize) -> Res<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'{') {
        return Err("corrupt manifest (expected a file object)".into());
    }
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escaped = false;
    for (off, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(start + off + 1);
                }
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    Err("corrupt manifest (unterminated file object)".into())
}

/// The `mode` field of one file object: `null` or absent means unknown.
fn mode_field(obj: &str) -> Res<Option<u32>> {
    let start = match value_start(obj, "mode") {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    if obj[start..].starts_with("null") {
        return Ok(None);
    }
    let mode = u32::try_from(number_field(obj, "mode")?)
        .map_err(|_| "corrupt manifest (mode out of range)".to_string())?;
    if mode > MODE_MAX {
        return Err(format!("corrupt manifest (mode {mode} is not permission bits)"));
    }
    Ok(Some(mode))
}

/// Parse one file object. `path` is the first field `to_json` writes, so
/// it is read first and every later field is searched for only in the
/// remainder — a path containing `"size"` etc. can never shadow a field.
fn parse_file_entry(obj: &str) -> Res<FileEntry> {
    let path_start = value_start(obj, "path")?;
    let (path, after_path) = scan_string(obj, path_start)?;
    validate_guest_path(&path).map_err(|e| format!("corrupt manifest ({e})"))?;
    let rest = &obj[after_path..];
    let size = number_field(rest, "size")?;
    let sha256 = string_field(rest, "sha256")?;
    let chunks = number_field(rest, "chunks")?;
    let chunk_size = number_field(rest, "chunk_size")?;
    let mode = mode_field(rest)?;
    if sha256.len() != 64 || hex_decode(&sha256).map(|v| v.len()) != Ok(32) {
        return Err(format!("corrupt manifest (bad file hash for {path:?})"));
    }
    if chunk_size == 0 {
        return Err(format!("corrupt manifest (zero chunk size for {path:?})"));
    }
    if chunks != chunk_count(size, chunk_size) {
        return Err(format!(
            "corrupt manifest (chunk count {chunks} does not match size {size} \
             and chunk size {chunk_size} for {path:?})"
        ));
    }
    Ok(FileEntry {
        path,
        size,
        sha256,
        chunks,
        chunk_size,
        mode,
    })
}

/// The `files` array and the index just past its ']'.
fn files_field(text: &str) -> Res<(Vec<FileEntry>, usize)> {
    let start = value_start(text, "files")?;
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return Err("corrupt manifest (\"files\" is not an array)".into());
    }
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut i = start + 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err("corrupt manifest (unterminated files array)".into());
        }
        if bytes[i] == b']' {
            return Ok((out, i + 1));
        }
        let end = scan_object(text, i)?;
        let entry = parse_file_entry(&text[i..end])?;
        if !seen.insert(entry.path.clone()) {
            return Err(format!(
                "corrupt manifest (duplicate file path {:?})",
                entry.path
            ));
        }
        out.push(entry);
        i = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;

    fn sample() -> Manifest {
        Manifest {
            salt: [3u8; 16],
            base_nonce: [4u8; 24],
            chunk_salt: [5u8; 16],
            chunk_base_nonce: [6u8; 24],
            chunk_key_check: vec![1, 2, 3],
            iterations: 600_000,
            chunk_size: CHUNK_SIZE,
            settings: b"{\"note\":\"brace } and \\\"quote\\\"\",\"n\":[1,{\"x\":2}]}".to_vec(),
            files: vec![
                FileEntry {
                    path: "/home/user/notes.txt".to_string(),
                    size: 5,
                    sha256: sha256_hex(b"hello"),
                    chunks: 1,
                    chunk_size: CHUNK_SIZE,
                    mode: Some(0o644),
                },
                FileEntry {
                    path: "/data/big.bin".to_string(),
                    size: 2 * CHUNK_SIZE + 7,
                    sha256: sha256_hex(b"big"),
                    chunks: 3,
                    chunk_size: CHUNK_SIZE,
                    mode: None,
                },
                FileEntry {
                    path: "/empty".to_string(),
                    size: 0,
                    sha256: sha256_hex(b""),
                    chunks: 0,
                    chunk_size: CHUNK_SIZE,
                    mode: Some(0o600),
                },
            ],
        }
    }

    #[test]
    fn json_roundtrip_preserves_everything() {
        let m = sample();
        let json = m.to_json().unwrap();
        let text = String::from_utf8(json.clone()).unwrap();
        assert!(text.contains("\"version\":2"), "{text}");
        assert!(text.contains("\"chunk_size\":1048576"), "{text}");
        assert!(text.contains("\"path\":\"/home/user/notes.txt\""), "{text}");
        assert!(text.contains("\"sha256\":\""), "{text}");
        assert!(text.contains("\"chunks\":3"), "{text}");
        assert!(text.contains("\"mode\":420"), "{text}");
        assert!(text.contains("\"mode\":null"), "{text}");
        assert!(!text.contains("\"chunks\":["), "no disk chunk array: {text}");
        assert!(!text.contains("disk_size"), "no disk size: {text}");
        let back = Manifest::from_json(&json).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn settings_whitespace_and_empty_survive() {
        let mut m = sample();
        m.settings = b"  {\"a\":1}\n".to_vec();
        assert_eq!(Manifest::from_json(&m.to_json().unwrap()).unwrap(), m);
        m.settings = Vec::new();
        m.files = Vec::new();
        assert_eq!(Manifest::from_json(&m.to_json().unwrap()).unwrap(), m);
    }

    #[test]
    fn quoted_and_unicode_paths_roundtrip() {
        let mut m = sample();
        m.files[0].path = "/usér/\"size\" notes.txt".to_string();
        assert_eq!(Manifest::from_json(&m.to_json().unwrap()).unwrap(), m);
    }

    #[test]
    fn corrupt_manifests_fail() {
        let good = sample().to_json().unwrap();
        let text = String::from_utf8(good).unwrap();
        // Bad file hash.
        let bad = text.replace(&sha256_hex(b"hello"), "zz");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Missing salt.
        let bad = text.replace("salt_hex", "salt_hez");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Old version 1 manifest.
        let bad = text.replace("\"version\":2", "\"version\":1");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Chunk count that does not match size.
        let bad = text.replace("\"chunks\":3", "\"chunks\":4");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Mode above permission bits.
        let bad = text.replace("\"mode\":420", "\"mode\":33188");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Escaping path.
        let bad = text.replace("/home/user/notes.txt", "../escape.txt");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Legacy relative paths (snapshot era) still parse.
        let legacy = text.replace("/home/user/notes.txt", "home/user/notes.txt");
        assert!(Manifest::from_json(legacy.as_bytes()).is_ok());
        // Not JSON at all.
        assert!(Manifest::from_json(b"not json").is_err());
        assert!(Manifest::from_json(b"").is_err());
    }

    #[test]
    fn duplicate_paths_fail() {
        let mut m = sample();
        m.files.push(m.files[0].clone());
        assert!(Manifest::from_json(&m.to_json().unwrap()).is_err());
    }

    #[test]
    fn file_chunk_keys_are_file_hash_plus_index() {
        let hash = sha256_hex(b"abc");
        assert_eq!(
            Manifest::file_chunk_key(&hash, 0),
            "files/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad/0"
        );
        assert_eq!(
            Manifest::file_chunk_key(&hash, 12),
            format!("files/{hash}/12")
        );
    }
}
