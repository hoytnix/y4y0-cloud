// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! The `.y4y0snap` snapshot file: page settings JSON header plus the raw
//! (uncompressed) y4y0 data disk image.
//!
//! ```text
//! offset  size  contents
//! 0       8     magic "Y4Y0SNAP"
//! 8       1     version (1)
//! 9       4     settings length in bytes, big-endian u32
//! 13      N     page settings JSON (the localStorage kw.settings export)
//! 13+N    rest  y4y0 data disk image bytes, to end of file
//! ```
//!
//! The disk portion is the raw image, never a gzip stream: gzip shifts bytes
//! after any early change, which would defeat delta chunking. Producing this
//! file (page Export) and consuming it (page Import) is the page companion
//! piece, not in this repo; this module only parses and reassembles it.
//! Disk chunks are hashed and read by seeking, so multi-gigabyte disks are
//! never held in memory whole.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::sha256_hex;
use crate::util::Res;

pub const MAGIC: &[u8; 8] = b"Y4Y0SNAP";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: u64 = 13;

/// Where the disk image sits inside one snapshot file.
pub struct SnapshotInfo {
    pub settings: Vec<u8>,
    pub disk_offset: u64,
    pub disk_size: u64,
    #[allow(dead_code)]
    pub total_len: u64,
}

fn open_snapshot(path: &Path) -> Res<File> {
    File::open(path).map_err(|e| {
        format!(
            "cannot read the snapshot at {}: {e}. Export it from the y4y0 page first \
             (see README, \"page companion\").",
            path.display()
        )
    })
}

/// Parse the settings header of the snapshot at `path` (disk bytes untouched).
pub fn parse_snapshot(path: &Path) -> Res<SnapshotInfo> {
    let mut file = open_snapshot(path)?;
    let total_len = file
        .metadata()
        .map_err(|e| format!("cannot stat the snapshot: {e}"))?
        .len();
    if total_len < HEADER_LEN {
        return Err("snapshot is truncated (shorter than its 13-byte header)".into());
    }
    let mut head = [0u8; 13];
    file.read_exact(&mut head)
        .map_err(|e| format!("cannot read the snapshot header: {e}"))?;
    if &head[0..8] != MAGIC {
        return Err("not a .y4y0snap snapshot (bad magic)".into());
    }
    if head[8] != VERSION {
        return Err(format!("unsupported snapshot version {}", head[8]));
    }
    let settings_len = u32::from_be_bytes(head[9..13].try_into().unwrap()) as u64;
    let disk_offset = HEADER_LEN + settings_len;
    if disk_offset > total_len {
        return Err("snapshot is truncated (settings length runs past end of file)".into());
    }
    let mut settings = vec![0u8; settings_len as usize];
    file.read_exact(&mut settings)
        .map_err(|e| format!("cannot read the snapshot settings: {e}"))?;
    Ok(SnapshotInfo {
        settings,
        disk_offset,
        disk_size: total_len - disk_offset,
        total_len,
    })
}

/// Write the settings header (magic, version, length, settings JSON) to `w`.
pub fn write_snapshot_header<W: Write>(w: &mut W, settings: &[u8]) -> Res<()> {
    let len = u32::try_from(settings.len())
        .map_err(|_| "page settings are too large for a snapshot header".to_string())?;
    let mut head = [0u8; 13];
    head[0..8].copy_from_slice(MAGIC);
    head[8] = VERSION;
    head[9..13].copy_from_slice(&len.to_be_bytes());
    w.write_all(&head)
        .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
    w.write_all(settings)
        .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
    Ok(())
}

/// Number of `chunk_size` chunks needed for `disk_size` bytes (0 when empty).
pub fn chunk_count(disk_size: u64, chunk_size: u64) -> u64 {
    if chunk_size == 0 {
        return 0;
    }
    disk_size.div_ceil(chunk_size)
}

/// Byte length of disk chunk `index` (full chunks except possibly the last).
pub fn disk_chunk_len(disk_size: u64, chunk_size: u64, index: u64) -> Res<u64> {
    if chunk_size == 0 {
        return Err("chunk size must be positive".into());
    }
    let start = index
        .checked_mul(chunk_size)
        .ok_or_else(|| "disk chunk index overflow".to_string())?;
    if start >= disk_size {
        return Err("disk chunk index out of range".into());
    }
    Ok(chunk_size.min(disk_size - start))
}

/// SHA-256 hex digest of every disk chunk, in disk order, streaming the file.
pub fn hash_disk_chunks(path: &Path, info: &SnapshotInfo, chunk_size: u64) -> Res<Vec<String>> {
    if chunk_size == 0 {
        return Err("chunk size must be positive".into());
    }
    let mut file = open_snapshot(path)?;
    file.seek(SeekFrom::Start(info.disk_offset))
        .map_err(|e| format!("cannot seek in the snapshot: {e}"))?;
    let mut hashes = Vec::new();
    let mut remaining = info.disk_size;
    let mut buf = vec![0u8; chunk_size as usize];
    while remaining > 0 {
        let take = chunk_size.min(remaining) as usize;
        file.read_exact(&mut buf[..take])
            .map_err(|e| format!("cannot read the snapshot disk: {e}"))?;
        hashes.push(sha256_hex(&buf[..take]));
        remaining -= take as u64;
    }
    Ok(hashes)
}

/// Read disk chunk `index` (0-based) as bytes, by seeking to it in the file.
pub fn read_disk_chunk(
    path: &Path,
    info: &SnapshotInfo,
    index: u64,
    chunk_size: u64,
) -> Res<Vec<u8>> {
    let len = disk_chunk_len(info.disk_size, chunk_size, index)?;
    let start = info.disk_offset + index * chunk_size;
    let mut file = open_snapshot(path)?;
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("cannot seek in the snapshot: {e}"))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("cannot read the snapshot disk: {e}"))?;
    Ok(buf)
}

/// Whole snapshot bytes for `settings` + `disk` (tests and synthetic files).
#[cfg(test)]
pub fn build_snapshot_bytes(settings: &[u8], disk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + settings.len() + disk.len());
    write_snapshot_header(&mut out, settings).expect("writing to a Vec cannot fail");
    out.extend_from_slice(disk);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("y4y0-snap-test-{}-{name}", std::process::id()))
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn parse_hash_and_read_chunks() {
        let path = temp_path("chunks.y4y0snap");
        let settings = b"{\"distro\":\"alpine\"}";
        write_file(&path, &build_snapshot_bytes(settings, b"0123456789ab"));
        let info = parse_snapshot(&path).unwrap();
        assert_eq!(info.settings, settings);
        assert_eq!(info.disk_size, 12);
        assert_eq!(info.total_len, 13 + settings.len() as u64 + 12);
        // 4-byte chunks: "0123", "4567", "89ab"
        let hashes = hash_disk_chunks(&path, &info, 4).unwrap();
        assert_eq!(hashes.len(), 3);
        assert_eq!(hashes[0], sha256_hex(b"0123"));
        assert_eq!(hashes[2], sha256_hex(b"89ab"));
        assert_eq!(read_disk_chunk(&path, &info, 1, 4).unwrap(), b"4567");
        // Short final chunk.
        let hashes3 = hash_disk_chunks(&path, &info, 5).unwrap();
        assert_eq!(hashes3.len(), 3);
        assert_eq!(read_disk_chunk(&path, &info, 2, 5).unwrap(), b"ab");
        assert!(read_disk_chunk(&path, &info, 3, 4).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn known_sha256_of_abc() {
        let path = temp_path("abc.y4y0snap");
        write_file(&path, &build_snapshot_bytes(b"{}", b"abc"));
        let info = parse_snapshot(&path).unwrap();
        let hashes = hash_disk_chunks(&path, &info, 1 << 20).unwrap();
        assert_eq!(
            hashes,
            vec!["ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string()]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn empty_disk_has_no_chunks() {
        let path = temp_path("empty.y4y0snap");
        write_file(&path, &build_snapshot_bytes(b"{}", b""));
        let info = parse_snapshot(&path).unwrap();
        assert_eq!(info.disk_size, 0);
        assert!(hash_disk_chunks(&path, &info, 4).unwrap().is_empty());
        assert!(read_disk_chunk(&path, &info, 0, 4).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bad_magic_and_truncation_fail() {
        let path = temp_path("bad.y4y0snap");
        write_file(&path, b"NOTASNAP!rest");
        assert!(parse_snapshot(&path)
            .err()
            .expect("bad magic must fail")
            .contains("bad magic"));
        // Settings length runs past EOF.
        let mut bytes = build_snapshot_bytes(b"{}", b"disk");
        bytes[9..13].copy_from_slice(&9999u32.to_be_bytes());
        write_file(&path, &bytes);
        assert!(parse_snapshot(&path).is_err());
        write_file(&path, b"short");
        assert!(parse_snapshot(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn chunk_count_edges() {
        assert_eq!(chunk_count(0, 4), 0);
        assert_eq!(chunk_count(1, 4), 1);
        assert_eq!(chunk_count(8, 4), 2);
        assert_eq!(chunk_count(9, 4), 3);
        assert_eq!(disk_chunk_len(9, 4, 2).unwrap(), 1);
    }
}
