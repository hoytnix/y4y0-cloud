// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Cloudflare R2 access through its S3-compatible API, with hand-rolled
//! SigV4 signing and a small blocking HTTP client (ureq over the system
//! TLS stack). No AWS SDK, no async runtime.
//!
//! Objects are addressed path-style: `https://<account>.r2.cloudflarestorage.com/<bucket>/<key>`.
//! Uploads use `UNSIGNED-PAYLOAD` over HTTPS so the plaintext can stream
//! through the encryptor without hashing the whole snapshot first; the
//! payload is still confidential and authenticated end to end (TLS plus the
//! AEAD tag inside the encrypted object).

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::crypto::{ciphertext_len, decrypt_stream, new_salt_and_nonce, EncryptReader};
use crate::util::{amz_dates, hex_encode, now_unix, Res};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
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

/// Compute the SigV4 `Authorization` header value.
///
/// `headers` are (lowercase-name, value) pairs that will actually be sent;
/// they are sorted here for canonicalization. `payload_hash` is a hex
/// SHA-256 digest or the literal `UNSIGNED-PAYLOAD`.
pub fn sigv4_authorization(
    method: &str,
    canonical_uri: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    let mut sorted: Vec<(String, String)> = headers.to_vec();
    sorted.sort();
    sorted.dedup();
    let canonical_headers: String = sorted
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers = sorted
        .iter()
        .map(|(k, _)| k.clone())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let date_stamp = &amz_date[..8.min(amz_date.len())];
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_encode(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

struct SignedTarget {
    url: String,
    host_header: String,
    canonical_uri: String,
}

/// Split the configured endpoint base into request URL prefix, Host header,
/// and canonical URI path for `<bucket>/<key>`.
fn target(cfg: &Config) -> Res<SignedTarget> {
    let base = cfg.endpoint_base.trim_end_matches('/');
    if base.is_empty() {
        return Err(cfg.missing_message());
    }
    let (origin, prefix) = match base.split_once("://") {
        Some((scheme, rest)) => match rest.find('/') {
            Some(i) => (format!("{scheme}://{}", &rest[..i]), rest[i..].to_string()),
            None => (base.to_string(), String::new()),
        },
        None => (base.to_string(), String::new()),
    };
    let host_header = origin
        .split_once("://")
        .map(|(_, authority)| authority.to_string())
        .unwrap_or_else(|| origin.clone());
    let path = format!(
        "{prefix}/{}/{}",
        encode_segment(&cfg.bucket),
        encode_key(&cfg.object_key)
    );
    Ok(SignedTarget {
        url: format!("{origin}{path}"),
        canonical_uri: path,
        host_header,
    })
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(300))
        .timeout_write(Duration::from_secs(300))
        .build()
}

fn http_error(e: ureq::Error, what: &str) -> String {
    match e {
        ureq::Error::Status(code, resp) => {
            let body = resp
                .into_string()
                .unwrap_or_default();
            let body = body.trim();
            let snippet: String = body.chars().take(300).collect();
            if snippet.is_empty() {
                format!("{what} failed: HTTP {code} from R2 (no error body)")
            } else {
                format!("{what} failed: HTTP {code} from R2: {snippet}")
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

fn sign_request(
    cfg: &Config,
    method: &str,
    target: &SignedTarget,
    extra_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let (amz_date, _) = amz_dates(now_unix());
    let mut headers: Vec<(String, String)> = vec![
        ("host".to_string(), target.host_header.clone()),
        (
            "x-amz-content-sha256".to_string(),
            "UNSIGNED-PAYLOAD".to_string(),
        ),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    headers.extend_from_slice(extra_headers);
    let authorization = sigv4_authorization(
        method,
        &target.canonical_uri,
        "",
        &headers,
        "UNSIGNED-PAYLOAD",
        &amz_date,
        &cfg.region,
        "s3",
        &cfg.access_key_id,
        &cfg.secret_access_key,
    );
    headers.push(("authorization".to_string(), authorization));
    headers
}

fn apply_headers(
    mut req: ureq::Request,
    headers: &[(String, String)],
) -> ureq::Request {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            continue; // ureq derives Host from the URL; signing used the same value.
        }
        req = req.set(name, value);
    }
    req
}

/// Encrypt the snapshot file and upload it as the single cloud object
/// (overwriting any previous cloud copy). Returns the plaintext length.
pub fn upload_snapshot(cfg: &Config, passphrase: &str) -> Res<u64> {
    if !cfg.is_configured() {
        return Err(cfg.missing_message());
    }
    let file = File::open(&cfg.snapshot_path).map_err(|e| {
        format!(
            "cannot read the snapshot at {}: {e}. Export it from the y4y0 page first \
             (see README, \"page companion\").",
            cfg.snapshot_path.display()
        )
    })?;
    let plain_len = file
        .metadata()
        .map_err(|e| format!("cannot stat the snapshot: {e}"))?
        .len();
    let (salt, nonce) = new_salt_and_nonce()?;
    let reader = EncryptReader::new(file, passphrase, plain_len, salt, nonce);
    let content_length = ciphertext_len(plain_len);

    let target = target(cfg)?;
    let headers = sign_request(
        cfg,
        "PUT",
        &target,
        &[(
            "content-length".to_string(),
            content_length.to_string(),
        )],
    );
    let req = apply_headers(agent().put(&target.url), &headers);
    // send() owns and drives the encrypting reader to EOF on this thread.
    req.send(reader)
        .map_err(|e| http_error(e, "upload to cloud"))?;
    Ok(plain_len)
}

/// Download the cloud object, decrypt it, and atomically replace the local
/// snapshot file. Returns the plaintext (snapshot) length.
pub fn download_snapshot(cfg: &Config, passphrase: &str) -> Res<u64> {
    if !cfg.is_configured() {
        return Err(cfg.missing_message());
    }
    let target = target(cfg)?;
    let headers = sign_request(cfg, "GET", &target, &[]);
    let req = apply_headers(agent().get(&target.url), &headers);
    let resp = req.call().map_err(|e| http_error(e, "download from cloud"))?;

    if let Some(parent) = cfg.snapshot_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let tmp_path = tmp_path_for(&cfg.snapshot_path);
    let plain_len = {
        let mut src = resp.into_reader();
        let mut tmp = File::create(&tmp_path)
            .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
        match decrypt_stream(&mut src, &mut tmp, passphrase) {
            Ok(n) => n,
            Err(e) => {
                drop(tmp);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
    };
    std::fs::rename(&tmp_path, &cfg.snapshot_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "cannot install restored snapshot at {}: {e}",
            cfg.snapshot_path.display()
        )
    })?;
    Ok(plain_len)
}

fn tmp_path_for(snapshot: &Path) -> std::path::PathBuf {
    let mut name = snapshot
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "snapshot.y4y0snap".to_string());
    name.push_str(".tmp");
    match snapshot.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => std::path::PathBuf::from(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_aws_documentation_vector() {
        // AWS SigV4 documentation example (IAM ListUsers, 2015-08-30).
        // Expected signature from the AWS docs proves the signer matches the spec:
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
        let headers = vec![
            (
                "content-type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            ),
            ("host".to_string(), "iam.amazonaws.com".to_string()),
            ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        ];
        let auth = sigv4_authorization(
            "GET",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20150830T123600Z",
            "us-east-1",
            "iam",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        );
        assert!(
            auth.ends_with(
                "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
            ),
            "got: {auth}"
        );
    }

    #[test]
    fn key_encoding() {
        assert_eq!(encode_key("snapshot.enc"), "snapshot.enc");
        assert_eq!(encode_key("a/b c+d"), "a/b%20c%2Bd");
        assert_eq!(encode_segment("y4y0-cloud"), "y4y0-cloud");
    }
}
