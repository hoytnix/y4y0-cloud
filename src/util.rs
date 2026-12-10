// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Small std-only helpers: UTC time formatting (no chrono), hex, paths,
//! and secure random bytes from the operating system.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub type Res<T> = Result<T, String>;

/// Seconds since the Unix epoch (UTC), or 0 before the epoch.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Break Unix seconds into a UTC civil date-time: (year, month, day, hour, minute, second).
/// Uses Howard Hinnant's civil-from-days algorithm.
pub fn breakdown_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (hour, minute, second) = (
        (tod / 3600) as u32,
        ((tod % 3600) / 60) as u32,
        (tod % 60) as u32,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], Mar=0 .. Feb=11
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

/// SigV4 timestamps: ("YYYYMMDDTHHMMSSZ", "YYYYMMDD"), both UTC.
pub fn amz_dates(secs: u64) -> (String, String) {
    let (y, mo, d, h, mi, s) = breakdown_utc(secs);
    (
        format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z"),
        format!("{y:04}{mo:02}{d:02}"),
    )
}

/// Human status-line timestamp: "2026-12-10 12:34 UTC".
pub fn fmt_status_time(secs: u64) -> String {
    let (y, mo, d, h, mi, _) = breakdown_utc(secs);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} UTC")
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// The user's home directory from the environment (no dirs crate).
pub fn hex_decode(s: &str) -> Res<Vec<u8>> {
    fn nibble(c: u8) -> Res<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex character '{}'", c as char)),
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("hex string has odd length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

pub fn home_dir() -> Option<PathBuf> {
    for var in ["HOME", "USERPROFILE"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return Some(PathBuf::from(v.trim()));
            }
        }
    }
    None
}

/// Expand a leading "~" or "~/..." against the home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" || path.starts_with("~/") {
        if let Some(home) = home_dir() {
            if path == "~" {
                return home;
            }
            return home.join(&path[2..]);
        }
    }
    PathBuf::from(path)
}

/// Cryptographically secure random bytes from the OS (`/dev/urandom` on Unix).
/// Fails closed where no OS random source is available.
#[cfg(unix)]
pub fn random_bytes(n: usize) -> Res<Vec<u8>> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open /dev/urandom for secure random bytes: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    Ok(buf)
}

#[cfg(not(unix))]
pub fn random_bytes(_n: usize) -> Res<Vec<u8>> {
    Err("no secure OS random source on this platform (macOS/Linux expected)".into())
}

/// "1.2 GiB" style size for status messages.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(breakdown_utc(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(breakdown_utc(951_782_400), (2000, 2, 29, 0, 0, 0));
        assert_eq!(breakdown_utc(1_709_164_800), (2024, 2, 29, 0, 0, 0));
        assert_eq!(breakdown_utc(1_735_689_600), (2025, 1, 1, 0, 0, 0));
        assert_eq!(breakdown_utc(1_735_689_600 + 3661), (2025, 1, 1, 1, 1, 1));
    }

    #[test]
    fn amz_format() {
        assert_eq!(
            amz_dates(0),
            ("19700101T000000Z".to_string(), "19700101".to_string())
        );
        assert_eq!(fmt_status_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1 << 20), "1.0 MiB");
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(hex_encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex_decode("deadBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
