// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! The `.y4y0snap` snapshot file (version 2): the file-level snapshot the
//! page produces and consumes. The host app treats it as files plus a
//! manifest; it never parses ext4 and never rebuilds a disk image. The
//! filesystem knowledge lives where the filesystem lives (the page/guest
//! enumerates the files); this module only reads and writes the container.
//!
//! ```text
//! offset  size  contents
//! 0       8     magic "Y4Y0SNAP"
//! 8       1     version (2)
//! 9       4     settings length in bytes, big-endian u32
//! 13      N     page settings JSON (the localStorage kw.settings export)
//! then, per file, in order until end of file:
//! +0      4     path length in bytes, big-endian u32 (must be 1..=8192)
//! +4      8     file size in bytes, big-endian u64
//! +12     4     mode: permission bits (0..=0o7777), or 0xFFFF_FFFF when
//!               the page cannot provide a mode
//! +16     P     file path bytes (UTF-8, relative POSIX: no leading '/',
//!               no empty, '.' or '..' segment), then the file contents
//! ```
//!
//! Version 1 was one raw disk image after the settings header; it is
//! rejected with a re-export prompt, never misread as files. File hashes
//! and chunks are read by seeking, so large files are never held whole.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::util::{hex_encode, Res};

pub const MAGIC: &[u8; 8] = b"Y4Y0SNAP";
pub const VERSION: u8 = 2;
pub const HEADER_LEN: u64 = 13;
/// Per-file entry header before the path bytes: path_len + size + mode.
pub const ENTRY_HEADER_LEN: u64 = 16;
pub const MAX_PATH_LEN: u32 = 8192;
/// Mode sentinel in the container when the page provides no mode.
pub const MODE_UNKNOWN: u32 = u32::MAX;
/// Highest permission-bits value (setuid/setgid/sticky + rwxrwxrwx).
pub const MODE_MAX: u32 = 0o7777;

/// Where one file's contents sit inside the snapshot file.
#[derive(Clone, Debug, PartialEq)]
pub struct FileEntryInfo {
    pub path: String,
    pub size: u64,
    /// Permission bits where the page provided them (`0..=0o7777`).
    pub mode: Option<u32>,
    pub content_offset: u64,
}

#[derive(Debug)]
pub struct SnapshotInfo {
    pub settings: Vec<u8>,
    pub files: Vec<FileEntryInfo>,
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

/// A snapshot path must be a relative POSIX path to a file: no leading
/// '/', no trailing '/', and no empty, '.' or '..' segment, so a restored
/// path can never escape the guest file tree it is placed into.
pub fn validate_relative_path(path: &str) -> Res<()> {
    if path.is_empty() {
        return Err("file path is empty".into());
    }
    if path.len() as u64 > MAX_PATH_LEN as u64 {
        return Err(format!("file path is too long ({} bytes)", path.len()));
    }
    if path.contains('\0') {
        return Err("file path contains a NUL byte".into());
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(format!("file path {path:?} is not a relative file path"));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("file path {path:?} is not a relative file path"));
        }
    }
    Ok(())
}

/// Parse the settings header and every file entry of the snapshot at
/// `path` (file contents are skipped by seeking, never read here).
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
        if head[8] == 1 {
            return Err(
                "unsupported snapshot version 1 (raw disk image); \
                 re-export the file-level snapshot from the y4y0 page"
                    .into(),
            );
        }
        return Err(format!("unsupported snapshot version {}", head[8]));
    }
    let settings_len = u32::from_be_bytes(head[9..13].try_into().unwrap()) as u64;
    let mut pos = HEADER_LEN + settings_len;
    if pos > total_len {
        return Err("snapshot is truncated (settings length runs past end of file)".into());
    }
    let mut settings = vec![0u8; settings_len as usize];
    file.read_exact(&mut settings)
        .map_err(|e| format!("cannot read the snapshot settings: {e}"))?;

    let mut files = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    while pos < total_len {
        if total_len - pos < ENTRY_HEADER_LEN {
            return Err("snapshot is truncated (short file entry header)".into());
        }
        let mut entry_head = [0u8; ENTRY_HEADER_LEN as usize];
        file.read_exact(&mut entry_head)
            .map_err(|e| format!("cannot read a file entry header: {e}"))?;
        let path_len = u32::from_be_bytes(entry_head[0..4].try_into().unwrap());
        let size = u64::from_be_bytes(entry_head[4..12].try_into().unwrap());
        let mode_raw = u32::from_be_bytes(entry_head[12..16].try_into().unwrap());
        let mode = if mode_raw == MODE_UNKNOWN {
            None
        } else if mode_raw > MODE_MAX {
            return Err(format!(
                "corrupt snapshot (mode {mode_raw} is not permission bits or unknown)"
            ));
        } else {
            Some(mode_raw)
        };
        if path_len == 0 || path_len > MAX_PATH_LEN {
            return Err(format!("corrupt snapshot (file path length {path_len})"));
        }
        let mut path_bytes = vec![0u8; path_len as usize];
        file.read_exact(&mut path_bytes)
            .map_err(|e| format!("cannot read a file path: {e}"))?;
        let path = String::from_utf8(path_bytes)
            .map_err(|_| "corrupt snapshot (file path is not valid UTF-8)".to_string())?;
        validate_relative_path(&path)
            .map_err(|e| format!("corrupt snapshot ({e})"))?;
        if !seen.insert(path.clone()) {
            return Err(format!("corrupt snapshot (duplicate file path {path:?})"));
        }
        let content_offset = pos + ENTRY_HEADER_LEN + path_len as u64;
        let content_end = content_offset
            .checked_add(size)
            .ok_or_else(|| "corrupt snapshot (file size overflow)".to_string())?;
        if content_end > total_len {
            return Err(format!(
                "snapshot is truncated (file {path:?} runs past end of file)"
            ));
        }
        files.push(FileEntryInfo {
            path,
            size,
            mode,
            content_offset,
        });
        file.seek(SeekFrom::Start(content_end))
            .map_err(|e| format!("cannot seek in the snapshot: {e}"))?;
        pos = content_end;
    }
    Ok(SnapshotInfo {
        settings,
        files,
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

/// Write one file entry header (path length, size, mode, path bytes). The
/// file contents follow immediately; the caller writes them next.
pub fn write_file_entry_header<W: Write>(
    w: &mut W,
    path: &str,
    size: u64,
    mode: Option<u32>,
) -> Res<()> {
    validate_relative_path(path)?;
    let mode_raw = match mode {
        Some(m) if m > MODE_MAX => {
            return Err(format!("file mode {m} is not permission bits (0..={MODE_MAX})"))
        }
        Some(m) => m,
        None => MODE_UNKNOWN,
    };
    let mut head = [0u8; ENTRY_HEADER_LEN as usize];
    head[0..4].copy_from_slice(&(path.len() as u32).to_be_bytes());
    head[4..12].copy_from_slice(&size.to_be_bytes());
    head[12..16].copy_from_slice(&mode_raw.to_be_bytes());
    w.write_all(&head)
        .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
    w.write_all(path.as_bytes())
        .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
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

/// The ONE SHA-256 of a file's whole contents, as lowercase hex, streamed
/// from the snapshot container (the file is never held whole in memory).
pub fn hash_file(path: &Path, entry: &FileEntryInfo) -> Res<String> {
    let mut file = open_snapshot(path)?;
    file.seek(SeekFrom::Start(entry.content_offset))
        .map_err(|e| format!("cannot seek in the snapshot: {e}"))?;
    let mut hasher = Sha256::new();
    let mut remaining = entry.size;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let take = buf.len().min(remaining as usize);
        file.read_exact(&mut buf[..take])
            .map_err(|e| format!("cannot read file {:?} in the snapshot: {e}", entry.path))?;
        hasher.update(&buf[..take]);
        remaining -= take as u64;
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Read file chunk `index` (0-based) of `entry` as bytes, by seeking to it.
pub fn read_file_chunk(
    path: &Path,
    entry: &FileEntryInfo,
    index: u64,
    chunk_size: u64,
) -> Res<Vec<u8>> {
    let len = file_chunk_len(entry.size, chunk_size, index)?;
    let start = entry
        .content_offset
        .checked_add(index.checked_mul(chunk_size).ok_or("file chunk index overflow")?)
        .ok_or("file chunk offset overflow")?;
    let mut file = open_snapshot(path)?;
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("cannot seek in the snapshot: {e}"))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("cannot read file {:?} in the snapshot: {e}", entry.path))?;
    Ok(buf)
}

/// Whole snapshot bytes for `settings` + `files` (tests and synthetics).
/// Each file is `(path, mode, contents)`; `mode` is `None` for unknown.
#[cfg(test)]
pub fn build_snapshot_bytes(
    settings: &[u8],
    files: &[(&str, Option<u32>, &[u8])],
) -> Vec<u8> {
    let mut out = Vec::new();
    write_snapshot_header(&mut out, settings).expect("writing to a Vec cannot fail");
    for (path, mode, contents) in files {
        write_file_entry_header(&mut out, path, contents.len() as u64, *mode)
            .expect("writing to a Vec cannot fail");
        out.extend_from_slice(contents);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("y4y0-snap-test-{}-{name}", std::process::id()))
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn parse_hash_and_read_file_chunks() {
        let path = temp_path("files.y4y0snap");
        let settings = b"{\"distro\":\"alpine\"}";
        write_file(
            &path,
            &build_snapshot_bytes(
                settings,
                &[
                    ("home/user/notes.txt", Some(0o644), b"0123456789ab"),
                    ("data/blob.bin", None, b"xyz"),
                    ("empty", Some(0o600), b""),
                ],
            ),
        );
        let info = parse_snapshot(&path).unwrap();
        assert_eq!(info.settings, settings);
        assert_eq!(info.files.len(), 3);
        assert_eq!(info.files[0].path, "home/user/notes.txt");
        assert_eq!(info.files[0].size, 12);
        assert_eq!(info.files[0].mode, Some(0o644));
        assert_eq!(info.files[1].mode, None);
        assert_eq!(info.files[2].size, 0);
        // One hash per file, of the whole contents.
        assert_eq!(hash_file(&path, &info.files[0]).unwrap(), sha256_hex(b"0123456789ab"));
        assert_eq!(hash_file(&path, &info.files[1]).unwrap(), sha256_hex(b"xyz"));
        assert_eq!(hash_file(&path, &info.files[2]).unwrap(), sha256_hex(b""));
        // 4-byte transfer chunks: "0123", "4567", "89ab"; chunks are not hashed.
        assert_eq!(read_file_chunk(&path, &info.files[0], 1, 4).unwrap(), b"4567");
        assert_eq!(read_file_chunk(&path, &info.files[0], 2, 5).unwrap(), b"ab");
        assert!(read_file_chunk(&path, &info.files[0], 3, 4).is_err());
        assert!(read_file_chunk(&path, &info.files[2], 0, 4).is_err());
        assert_eq!(chunk_count(0, 4), 0);
        assert_eq!(chunk_count(12, 4), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn known_sha256_of_abc_file() {
        let path = temp_path("abc.y4y0snap");
        write_file(&path, &build_snapshot_bytes(b"{}", &[("a.txt", None, b"abc")]));
        let info = parse_snapshot(&path).unwrap();
        assert_eq!(
            hash_file(&path, &info.files[0]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn empty_snapshot_has_no_files() {
        let path = temp_path("empty.y4y0snap");
        write_file(&path, &build_snapshot_bytes(b"{}", &[]));
        let info = parse_snapshot(&path).unwrap();
        assert!(info.files.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bad_magic_version1_and_truncation_fail() {
        let path = temp_path("bad.y4y0snap");
        write_file(&path, b"NOTASNAP!rest");
        assert!(parse_snapshot(&path)
            .err()
            .expect("bad magic must fail")
            .contains("bad magic"));
        // Version 1 (raw disk image) is rejected as version 1, not misread.
        let mut v1 = build_snapshot_bytes(b"{}", &[]);
        v1[8] = 1;
        v1.extend_from_slice(b"raw disk bytes");
        write_file(&path, &v1);
        let err = parse_snapshot(&path).unwrap_err();
        assert!(err.contains("version 1"), "got: {err}");
        // Settings length runs past EOF.
        let mut bytes = build_snapshot_bytes(b"{}", &[("a", None, b"x")]);
        bytes[9..13].copy_from_slice(&9999u32.to_be_bytes());
        write_file(&path, &bytes);
        assert!(parse_snapshot(&path).is_err());
        // File contents run past EOF.
        let mut bytes = build_snapshot_bytes(b"{}", &[("a", None, b"xy")]);
        bytes.truncate(bytes.len() - 1);
        write_file(&path, &bytes);
        assert!(parse_snapshot(&path).is_err());
        write_file(&path, b"short");
        assert!(parse_snapshot(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unsafe_duplicate_and_bad_mode_paths_fail() {
        let path = temp_path("unsafe.y4y0snap");
        for bad in ["/etc/passwd", "../escape", "a/../b", "a//b", "./a", "a/", ""] {
            // Build the container by hand: build_snapshot_bytes itself
            // refuses unsafe paths, so write the entry header directly.
            let mut bytes = Vec::new();
            write_snapshot_header(&mut bytes, b"{}").unwrap();
            bytes.extend_from_slice(&(bad.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&1u64.to_be_bytes());
            bytes.extend_from_slice(&MODE_UNKNOWN.to_be_bytes());
            bytes.extend_from_slice(bad.as_bytes());
            bytes.extend_from_slice(b"x");
            write_file(&path, &bytes);
            assert!(parse_snapshot(&path).is_err(), "path {bad:?} must fail");
        }
        // Duplicate path.
        write_file(
            &path,
            &build_snapshot_bytes(b"{}", &[("a", None, b"1"), ("a", None, b"2")]),
        );
        // (build_snapshot_bytes does not check duplicates; parse must.)
        assert!(parse_snapshot(&path).is_err());
        // Mode above permission bits (and not the unknown sentinel).
        let mut bytes = Vec::new();
        write_snapshot_header(&mut bytes, b"{}").unwrap();
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&0o100644u32.to_be_bytes());
        bytes.extend_from_slice(b"a");
        bytes.extend_from_slice(b"x");
        write_file(&path, &bytes);
        assert!(parse_snapshot(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn chunk_count_edges() {
        assert_eq!(chunk_count(0, 4), 0);
        assert_eq!(chunk_count(1, 4), 1);
        assert_eq!(chunk_count(8, 4), 2);
        assert_eq!(chunk_count(9, 4), 3);
        assert_eq!(file_chunk_len(9, 4, 2).unwrap(), 1);
    }
}
