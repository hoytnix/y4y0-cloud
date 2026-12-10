// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Passphrase encryption for the snapshot at rest in the cloud.
//!
//! Format of the encrypted cloud object ("Y4Y0ENC1"):
//!   magic   8 bytes  "Y4Y0ENC1"
//!   version 1 byte   1
//!   iters   u32 BE   PBKDF2-HMAC-SHA256 iteration count
//!   salt    16 bytes random, per object
//!   nonce   24 bytes random XChaCha20 base nonce, per object
//!   plain   u64 BE   plaintext (snapshot) length in bytes
//!   chunks  repeated until EOF: u32 BE ciphertext length (plaintext + 16 byte tag),
//!           then the XChaCha20-Poly1305 ciphertext of one chunk.
//!
//! The 61-byte header is the AEAD additional data, so any header tampering
//! fails decryption. Chunk nonces are the base nonce with their counter XORed
//! into the first 8 bytes, so an encrypted stream never needs its chunk
//! nonces stored. Encryption and decryption stream in 1 MiB chunks, so a
//! multi-gigabyte data disk is never held in memory.
//!
//! Delta sync (see `delta.rs`) reuses this header and PBKDF2, but derives
//! keys once per sync and encrypts each 1 MiB file chunk and the manifest
//! as separate objects with [`encrypt_with_key`]; file-chunk nonces are
//! derived from the file's single hash plus the chunk index.

use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::util::{random_bytes, Res};

pub const MAGIC: &[u8; 8] = b"Y4Y0ENC1";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 61;
pub const CHUNK: usize = 1 << 20;
pub const TAG_LEN: usize = 16;
/// OWASP-recommended PBKDF2-HMAC-SHA256 work factor for new hashes.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u32 = 10_000_000;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// PBKDF2-HMAC-SHA256 (RFC 2898), implemented on hmac+sha2 to avoid a
/// separate pbkdf2 dependency.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index: u32 = 1;
    let mut offset = 0;
    while offset < out.len() {
        let mut first = Vec::with_capacity(salt.len() + 4);
        first.extend_from_slice(salt);
        first.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &first);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index += 1;
    }
}

pub struct Header {
    pub iterations: u32,
    pub salt: [u8; 16],
    pub base_nonce: [u8; 24],
    pub plain_len: u64,
}

pub(crate) fn build_header(h: &Header) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..8].copy_from_slice(MAGIC);
    out[8] = VERSION;
    out[9..13].copy_from_slice(&h.iterations.to_be_bytes());
    out[13..29].copy_from_slice(&h.salt);
    out[29..53].copy_from_slice(&h.base_nonce);
    out[53..61].copy_from_slice(&h.plain_len.to_be_bytes());
    out
}

pub(crate) fn parse_header(bytes: &[u8; HEADER_LEN]) -> Res<Header> {
    if &bytes[0..8] != MAGIC {
        return Err("not an encrypted y4y0 cloud object (bad magic)".into());
    }
    if bytes[8] != VERSION {
        return Err(format!("unsupported encrypted object version {}", bytes[8]));
    }
    let iterations = u32::from_be_bytes(bytes[9..13].try_into().unwrap());
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(format!("implausible PBKDF2 iteration count {iterations}"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[13..29]);
    let mut base_nonce = [0u8; 24];
    base_nonce.copy_from_slice(&bytes[29..53]);
    let plain_len = u64::from_be_bytes(bytes[53..61].try_into().unwrap());
    Ok(Header {
        iterations,
        salt,
        base_nonce,
        plain_len,
    })
}

pub(crate) fn chunk_nonce(base: &[u8; 24], counter: u64) -> [u8; 24] {
    let mut nonce = *base;
    let c = u64::from_le_bytes(nonce[0..8].try_into().unwrap()) ^ counter;
    nonce[0..8].copy_from_slice(&c.to_le_bytes());
    nonce
}

pub(crate) fn derive_key(passphrase: &str, salt: &[u8; 16], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations, &mut key);
    key
}

/// Exact encrypted size for a plaintext of `plain_len` bytes (for Content-Length).
#[allow(dead_code)]
pub fn ciphertext_len(plain_len: u64) -> u64 {
    let chunks = if plain_len == 0 {
        1
    } else {
        (plain_len + CHUNK as u64 - 1) / CHUNK as u64
    };
    HEADER_LEN as u64 + plain_len + chunks * (4 + TAG_LEN as u64)
}

/// SHA-256 of `data` as lowercase hex (one hash per file, snapshot checks).
pub fn sha256_hex(data: &[u8]) -> String {
    crate::util::hex_encode(&Sha256::digest(data))
}

/// Encrypt one in-memory object (a disk chunk or the manifest JSON) with an
/// already-derived key. Returns ciphertext plus the 16-byte Poly1305 tag.
/// Delta sync derives the key once per sync and calls this per object with a
/// distinct nonce per object, so PBKDF2 never runs per chunk.
pub fn encrypt_with_key(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg: plain, aad })
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-range input")
}

/// Decrypt one object produced by [`encrypt_with_key`].
pub fn decrypt_with_key(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Res<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: ciphertext, aad })
        .map_err(|_| "decryption failed: wrong passphrase or the cloud object is corrupted".to_string())
}

/// Streaming encryptor: wraps a plaintext reader and yields header + chunk
/// records as described in the module docs. The caller must know the
/// plaintext length up front (from file metadata) for the header.
pub struct EncryptReader<R: Read> {
    src: Option<R>,
    cipher: XChaCha20Poly1305,
    aad: Vec<u8>,
    base_nonce: [u8; 24],
    counter: u64,
    chunks_emitted: u64,
    header_pending: Option<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

#[allow(dead_code)]
impl<R: Read> EncryptReader<R> {
    pub fn new(
        src: R,
        passphrase: &str,
        plain_len: u64,
        salt: [u8; 16],
        base_nonce: [u8; 24],
    ) -> Self {
        Self::with_iterations(src, passphrase, plain_len, salt, base_nonce, PBKDF2_ITERATIONS)
    }

    fn with_iterations(
        src: R,
        passphrase: &str,
        plain_len: u64,
        salt: [u8; 16],
        base_nonce: [u8; 24],
        iterations: u32,
    ) -> Self {
        let header = Header {
            iterations,
            salt,
            base_nonce,
            plain_len,
        };
        let header_bytes = build_header(&header);
        let key = derive_key(passphrase, &salt, header.iterations);
        Self {
            src: Some(src),
            cipher: XChaCha20Poly1305::new((&key).into()),
            aad: header_bytes.to_vec(),
            base_nonce,
            counter: 0,
            chunks_emitted: 0,
            header_pending: Some(header_bytes.to_vec()),
            buf: Vec::new(),
            pos: 0,
            done: false,
        }
    }

    fn encrypt_record(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = chunk_nonce(&self.base_nonce, self.counter);
        self.counter += 1;
        self.chunks_emitted += 1;
        let ct = self
            .cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: &self.aad,
                },
            )
            .expect("XChaCha20-Poly1305 encryption cannot fail for in-range input");
        let mut record = Vec::with_capacity(4 + ct.len());
        record.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        record.extend_from_slice(&ct);
        record
    }

    fn refill(&mut self) -> Res<()> {
        self.buf.clear();
        self.pos = 0;
        if let Some(header) = self.header_pending.take() {
            self.buf = header;
            return Ok(());
        }
        if self.done {
            return Ok(());
        }
        let Some(src) = self.src.as_mut() else {
            self.done = true;
            return Ok(());
        };
        let mut plain = vec![0u8; CHUNK];
        let mut filled = 0;
        while filled < CHUNK {
            match src.read(&mut plain[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("cannot read snapshot: {e}")),
            }
        }
        if filled == 0 {
            self.done = true;
            self.src = None;
            if self.chunks_emitted == 0 {
                // Empty snapshot: still emit one (empty) chunk record.
                self.buf = self.encrypt_record(&[]);
            }
            return Ok(());
        }
        plain.truncate(filled);
        self.buf = self.encrypt_record(&plain);
        if filled < CHUNK {
            self.done = true;
            self.src = None;
        }
        Ok(())
    }
}

impl<R: Read> Read for EncryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            self.refill().map_err(std::io::Error::other)?;
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_chunk_len<R: Read>(src: &mut R) -> Res<Option<u32>> {
    let mut len_bytes = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match src.read(&mut len_bytes[got..4]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read encrypted object: {e}")),
        }
    }
    if got == 0 {
        Ok(None)
    } else if got < 4 {
        Err("truncated encrypted object (partial chunk header)".into())
    } else {
        Ok(Some(u32::from_be_bytes(len_bytes)))
    }
}

/// Decrypt a whole encrypted stream to `dst`, returning the plaintext length.
/// Verifies the header plaintext length at the end.
#[allow(dead_code)]
pub fn decrypt_stream<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    passphrase: &str,
) -> Res<u64> {
    let mut header_bytes = [0u8; HEADER_LEN];
    src.read_exact(&mut header_bytes)
        .map_err(|_| "truncated or empty encrypted object (bad header)".to_string())?;
    let header = parse_header(&header_bytes)?;
    let key = derive_key(passphrase, &header.salt, header.iterations);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut counter: u64 = 0;
    let mut total: u64 = 0;
    while let Some(ct_len) = read_chunk_len(src)? {
        let ct_len = ct_len as usize;
        if ct_len < TAG_LEN || ct_len > CHUNK + TAG_LEN {
            return Err(format!("corrupt encrypted object (chunk length {ct_len})"));
        }
        let mut ct = vec![0u8; ct_len];
        src.read_exact(&mut ct)
            .map_err(|_| "truncated encrypted object (partial chunk)".to_string())?;
        let nonce = chunk_nonce(&header.base_nonce, counter);
        counter += 1;
        let plain = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ct,
                    aad: &header_bytes,
                },
            )
            .map_err(|_| {
                "decryption failed: wrong passphrase or the cloud object is corrupted"
                    .to_string()
            })?;
        dst.write_all(&plain)
            .map_err(|e| format!("cannot write restored snapshot: {e}"))?;
        total += plain.len() as u64;
    }
    dst.flush()
        .map_err(|e| format!("cannot finish restored snapshot: {e}"))?;
    if total != header.plain_len {
        return Err(format!(
            "corrupt encrypted object (length mismatch: header says {} bytes, decoded {total})",
            header.plain_len
        ));
    }
    Ok(total)
}

/// Random salt + base nonce for a new encrypted object.
pub fn new_salt_and_nonce() -> Res<([u8; 16], [u8; 24])> {
    let salt_bytes = random_bytes(16)?;
    let nonce_bytes = random_bytes(24)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_bytes);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    Ok((salt, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn roundtrip(data: &[u8]) -> Vec<u8> {
        let salt = [7u8; 16];
        let nonce = [9u8; 24];
        let mut enc = EncryptReader::with_iterations(
            Cursor::new(data.to_vec()),
            "correct horse battery staple",
            data.len() as u64,
            salt,
            nonce,
            1_000,
        );
        let mut ciphertext = Vec::new();
        enc.read_to_end(&mut ciphertext).unwrap();
        assert_eq!(ciphertext.len() as u64, ciphertext_len(data.len() as u64));
        assert!(!ciphertext.windows(8).any(|w| data.len() >= 8 && *w == data[..8]));
        let mut dec_src = Cursor::new(ciphertext);
        let mut out = Vec::new();
        let n = decrypt_stream(&mut dec_src, &mut out, "correct horse battery staple").unwrap();
        assert_eq!(n, data.len() as u64);
        out
    }

    #[test]
    fn empty_roundtrip() {
        assert!(roundtrip(&[]).is_empty());
    }

    #[test]
    fn small_roundtrip() {
        let data = b"Y4Y0SNAP fake snapshot contents with secrets";
        assert_eq!(roundtrip(data), data);
    }

    #[test]
    fn multi_chunk_roundtrip() {
        let data: Vec<u8> = (0..(CHUNK + 12345))
            .map(|i| (i % 251) as u8)
            .collect();
        assert_eq!(roundtrip(&data), data);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let data = b"secret snapshot";
        let mut enc = EncryptReader::with_iterations(
            Cursor::new(data.to_vec()),
            "right passphrase",
            data.len() as u64,
            [1u8; 16],
            [2u8; 24],
            1_000,
        );
        let mut ciphertext = Vec::new();
        enc.read_to_end(&mut ciphertext).unwrap();
        let mut src = Cursor::new(ciphertext);
        let mut out = Vec::new();
        let err = decrypt_stream(&mut src, &mut out, "wrong passphrase").unwrap_err();
        assert!(err.contains("wrong passphrase"), "got: {err}");
    }

    #[test]
    fn tamper_fails() {
        let data = b"secret snapshot tamper target";
        let mut enc = EncryptReader::with_iterations(
            Cursor::new(data.to_vec()),
            "passphrase",
            data.len() as u64,
            [3u8; 16],
            [4u8; 24],
            1_000,
        );
        let mut ciphertext = Vec::new();
        enc.read_to_end(&mut ciphertext).unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 1;
        let mut src = Cursor::new(ciphertext);
        let mut out = Vec::new();
        assert!(decrypt_stream(&mut src, &mut out, "passphrase").is_err());
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn with_key_roundtrip_and_wrong_key_fails() {
        let key = derive_key("passphrase", &[5u8; 16], 1_000);
        let nonce = chunk_nonce(&[9u8; 24], 7);
        let ct = encrypt_with_key(&key, &nonce, b"aad", b"chunk bytes");
        assert_eq!(ct.len(), b"chunk bytes".len() + TAG_LEN);
        assert_eq!(
            decrypt_with_key(&key, &nonce, b"aad", &ct).unwrap(),
            b"chunk bytes"
        );
        let wrong = derive_key("other passphrase", &[5u8; 16], 1_000);
        assert!(decrypt_with_key(&wrong, &nonce, b"aad", &ct).is_err());
        assert!(decrypt_with_key(&key, &nonce, b"other aad", &ct).is_err());
    }

    #[test]
    fn pbkdf2_known_vector() {
        // RFC 7914 PBKDF2-HMAC-SHA256 test vector: P="password", S="salt", c=1, dkLen=32.
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out);
        assert_eq!(
            crate::util::hex_encode(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }
}
