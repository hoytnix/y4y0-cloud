// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! The delta-sync manifest: one JSON object listing every disk chunk's
//! SHA-256 hash in disk order, plus disk/chunk sizes and the page settings.
//!
//! Via the service the manifest object is `manifest.enc` (stored
//! server-side under `users/<username>/manifest.enc`): the 61-byte `crypto` header
//! (which carries a fresh per-manifest salt and base nonce, so restore can
//! re-derive the manifest key before decrypting anything) followed by the
//! XChaCha20-Poly1305 ciphertext of this JSON. The JSON repeats `salt_hex` /
//! `nonce_hex` / `iterations` for the manifest key; restore checks they
//! match the header.
//!
//! Disk chunks use a separate stable key: `chunk_salt_hex` /
//! `chunk_base_nonce_hex` are generated once (first sync) and carried in
//! every manifest, and each chunk's nonce counter is derived from its own
//! hash. A chunk therefore stays decryptable across syncs that do not
//! re-upload it — a fresh key per sync could not decrypt chunks uploaded
//! by earlier syncs. Both keys still cost one PBKDF2 derivation per sync
//! (never per chunk). `chunk_key_check_hex` fingerprints the chunk key so
//! a passphrase change forces a full re-upload instead of silently
//! keeping undecryptable chunks.
//! A plaintext copy of the same JSON sits next to the local snapshot
//! (`manifest.json`) so sync knows which chunk hashes are already in the
//! cloud without downloading anything.
//!
//! Chunk objects live at `chunks/<sha256-hex>` (server-side:
//! `users/<username>/chunks/<sha256-hex>`) and hold only ciphertext.
//! The JSON is hand-rolled (no serde dependency, for the size budget):
//! `settings` is embedded verbatim, and `settings_hex` carries the exact
//! same bytes losslessly (restore prefers the hex form). Parsing runs on
//! authenticated plaintext only (a decrypted manifest, or the local copy
//! the app itself wrote), never on unauthenticated cloud input.

use crate::util::{hex_decode, hex_encode, Res};

pub const CHUNK_SIZE: u64 = 1 << 20;
pub const MANIFEST_KEY: &str = "manifest.enc";
pub const CHUNK_PREFIX: &str = "chunks/";
/// Reserved chunk-nonce counter for the manifest object itself. The
/// manifest base nonce is fresh per sync and disk chunk counters are
/// hash-derived, so manifest and chunk nonces do not collide.
pub const MANIFEST_NONCE_COUNTER: u64 = u64::MAX;

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    /// Manifest-object salt/base nonce (fresh per sync, also in the header).
    pub salt: [u8; 16],
    pub base_nonce: [u8; 24],
    /// Stable chunk-encryption salt/base nonce, generated on first sync.
    pub chunk_salt: [u8; 16],
    pub chunk_base_nonce: [u8; 24],
    /// First 8 bytes of SHA-256(chunk key); empty in pre-delta-key manifests.
    pub chunk_key_check: Vec<u8>,
    pub iterations: u32,
    pub chunk_size: u64,
    pub disk_size: u64,
    pub settings: Vec<u8>,
    /// SHA-256 hex digest per disk chunk, in disk order (duplicates repeat).
    pub chunks: Vec<String>,
}

impl Manifest {
    /// Cloud key for one content-addressed chunk object.
    pub fn chunk_key(hash: &str) -> String {
        format!("{CHUNK_PREFIX}{hash}")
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
                        "snapshot settings are not valid UTF-8 JSON; cannot embed them \
                         in the sync manifest"
                            .into(),
                    )
                }
            }
        };
        let mut chunks = String::with_capacity(self.chunks.len() * 68);
        for (i, h) in self.chunks.iter().enumerate() {
            if i > 0 {
                chunks.push(',');
            }
            chunks.push('"');
            chunks.push_str(h);
            chunks.push('"');
        }
        let json = format!(
            "{{\"version\":1,\"salt_hex\":\"{}\",\"nonce_hex\":\"{}\",\
             \"chunk_salt_hex\":\"{}\",\"chunk_base_nonce_hex\":\"{}\",\
             \"chunk_key_check_hex\":\"{}\",\"iterations\":{},\
             \"chunk_size\":{},\"disk_size\":{},\"settings\":{},\"settings_hex\":\"{}\",\
             \"chunks\":[{}]}}\n",
            hex_encode(&self.salt),
            hex_encode(&self.base_nonce),
            hex_encode(&self.chunk_salt),
            hex_encode(&self.chunk_base_nonce),
            hex_encode(&self.chunk_key_check),
            self.iterations,
            self.chunk_size,
            self.disk_size,
            settings_part,
            hex_encode(&self.settings),
            chunks,
        );
        Ok(json.into_bytes())
    }

    /// Parse manifest JSON written by [`Manifest::to_json`].
    pub fn from_json(bytes: &[u8]) -> Res<Manifest> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "corrupt manifest (not valid UTF-8 JSON)".to_string())?;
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
        // Stable chunk-key material; absent in the earliest manifests, where
        // it fell back to the header salt/nonce.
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
        let disk_size = number_field(text, "disk_size")?;
        let settings_hex = string_field(text, "settings_hex").unwrap_or_default();
        let settings = if !settings_hex.is_empty() {
            hex_decode(&settings_hex)
                .map_err(|e| format!("corrupt manifest (settings_hex: {e})"))?
        } else {
            settings_value(text)?
        };
        let chunks = chunks_field(text)?;
        for h in &chunks {
            if h.len() != 64 || hex_decode(h).map(|v| v.len()) != Ok(32) {
                return Err(format!("corrupt manifest (bad chunk hash {h:?})"));
            }
        }
        Ok(Manifest {
            salt,
            base_nonce,
            chunk_salt,
            chunk_base_nonce,
            chunk_key_check,
            iterations,
            chunk_size,
            disk_size,
            settings,
            chunks,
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
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    other => out.push(other as char),
                }
                i += 2;
            }
            _ => {
                // Copy one UTF-8 char verbatim.
                let ch_len = utf8_len(bytes[i]);
                let end = (i + ch_len).min(bytes.len());
                out.push_str(&text[i..end]);
                i = end;
            }
        }
    }
    Err("corrupt manifest (unterminated JSON string)".into())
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

fn chunks_field(text: &str) -> Res<Vec<String>> {
    let start = value_start(text, "chunks")?;
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return Err("corrupt manifest (\"chunks\" is not an array)".into());
    }
    let mut out = Vec::new();
    let mut i = start + 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err("corrupt manifest (unterminated chunks array)".into());
        }
        if bytes[i] == b']' {
            return Ok(out);
        }
        let (s, next) = scan_string(text, i)?;
        out.push(s);
        i = next;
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
            disk_size: 999,
            settings: b"{\"note\":\"brace } and \\\"quote\\\"\",\"n\":[1,{\"x\":2}]}".to_vec(),
            chunks: vec![sha256_hex(b"a"), sha256_hex(b"b"), sha256_hex(b"a")],
        }
    }

    #[test]
    fn json_roundtrip_preserves_everything() {
        let m = sample();
        let json = m.to_json().unwrap();
        let text = String::from_utf8(json.clone()).unwrap();
        assert!(text.contains("\"chunk_size\":1048576"), "{text}");
        assert!(text.contains("\"disk_size\":999"), "{text}");
        assert!(text.contains(&sha256_hex(b"a")), "{text}");
        let back = Manifest::from_json(&json).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn settings_whitespace_and_empty_survive() {
        let mut m = sample();
        m.settings = b"  {\"a\":1}\n".to_vec();
        assert_eq!(Manifest::from_json(&m.to_json().unwrap()).unwrap(), m);
        m.settings = Vec::new();
        m.chunks = Vec::new();
        m.disk_size = 0;
        assert_eq!(Manifest::from_json(&m.to_json().unwrap()).unwrap(), m);
    }

    #[test]
    fn corrupt_manifests_fail() {
        let good = sample().to_json().unwrap();
        let text = String::from_utf8(good).unwrap();
        // Bad chunk hash.
        let bad = text.replace(&sha256_hex(b"a"), "zz");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Missing salt.
        let bad = text.replace("salt_hex", "salt_hez");
        assert!(Manifest::from_json(bad.as_bytes()).is_err());
        // Not JSON at all.
        assert!(Manifest::from_json(b"not json").is_err());
        assert!(Manifest::from_json(b"").is_err());
    }

    #[test]
    fn chunk_keys_are_content_addressed() {
        assert_eq!(
            Manifest::chunk_key(&sha256_hex(b"abc")),
            "chunks/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
