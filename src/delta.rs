// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! File-level sync and restore directly against the live filesystem:
//! one hash per file, upload only changed files.
//!
//! The app runs inside the guest, so there is no snapshot file and no
//! export/import step: sync walks the filesystem under `/`
//! recursively (minus the ignore rules in `ignore.rs` — built-in
//! defaults plus `~/.y4y0ignore`), computes ONE SHA-256 per file over
//! its whole contents, and compares it with the local manifest from
//! the last sync (`~/y4y0-cloud/manifest.json`). A file whose hash
//! (and size) is already known is skipped entirely. A new or changed
//! file is split into fixed-size transfer chunks (1 MiB, sized to fit
//! the service's per-object cap) and each chunk is uploaded at
//! `files/<file-sha256-hex>/<index>`, then the encrypted manifest at
//! `manifest.enc` is uploaded, the local manifest copy updated, and
//! cloud objects the new manifest no longer references deleted
//! (cleanup). Chunks are NOT hashed individually for change detection
//! and are NOT content-addressed by their own hash: a chunk belongs
//! to one file and is named by that file's single hash plus its
//! index. Unreadable files are skipped with a warning rather than
//! failing the sync. A file that changes while its chunks upload is
//! likewise skipped this round (its previously synced version, if
//! any, is dropped from the new manifest) and syncs next time. Those
//! are the client-visible keys: the service stores them under
//! `users/<username>/...` for the signed-in account (see
//! `service.rs`).
//!
//! Page settings travel as a regular file: the page keeps
//! `~/.config/y4y0/settings.json` current in the guest filesystem
//! (see the README), sync covers it in the walk, and its bytes are
//! also mirrored into the manifest `settings` field for
//! compatibility with snapshot-era manifests (restore writes the
//! mirror back to that path when a manifest carries settings but no
//! settings file entry).
//!
//! Keys are derived once per sync with PBKDF2-HMAC-SHA256 (600,000
//! iterations), never per chunk: the manifest object uses a fresh salt
//! per sync (carried in its 61-byte header and repeated in the manifest
//! JSON, AAD = header, nonce counter reserved), while file chunks use
//! a stable salt generated on first sync and carried in every manifest,
//! with each chunk's nonce derived from its file hash and chunk index
//! (AAD = `files/<file-hash>/<index>`). The stable chunk key is what
//! lets chunks uploaded by earlier syncs stay decryptable when later
//! syncs upload only the changed files; a fresh key per sync could not
//! decrypt them. Restore downloads the manifest, then each file's
//! chunks by file hash + index in order, concatenates them, verifies
//! the reassembled file's single SHA-256 and size against the manifest,
//! and writes the file directly to its guest path (temp sibling in the
//! same directory, then rename; a file that cannot be written — say a
//! root-owned OS-image path when running as the guest user — is
//! skipped with a warning and the restore continues with the rest).

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::crypto::{
    build_header, chunk_nonce, decrypt_with_key, derive_key, encrypt_with_key, new_salt_and_nonce,
    parse_header, sha256_hex, Header, PBKDF2_ITERATIONS, HEADER_LEN as ENC_HEADER_LEN,
};
use crate::ignore::{parse_ignore_text, IgnoreSet};
use crate::manifest::{
    chunk_count, file_chunk_len, FileEntry, Manifest, CHUNK_SIZE, MANIFEST_KEY,
    MANIFEST_NONCE_COUNTER, MODE_MAX,
};
use crate::service::ObjectStore;
use crate::util::{hex_decode, hex_encode, human_bytes, Res};

pub struct SyncReport {
    /// Sum of every synced file's size.
    pub total_bytes: u64,
    pub total_files: usize,
    /// Files whose chunks were uploaded this sync (new or changed).
    pub uploaded_files: usize,
    /// Files skipped because their single hash was already in the cloud.
    pub unchanged_files: usize,
    /// Files skipped this sync (unreadable, or changed while uploading).
    pub skipped_files: usize,
    pub total_chunks: usize,
    pub uploaded_chunks: usize,
    /// Ciphertext bytes uploaded (changed file chunks plus the manifest).
    pub bytes_uploaded: u64,
    /// Orphaned objects deleted by the automatic post-sync cleanup.
    pub cleanup_deleted_objects: usize,
    /// Their total ciphertext size, freed from the user's quota.
    pub cleanup_freed_bytes: u64,
    /// True when post-sync cleanup could not run (see cleanup_reason);
    /// sync itself still succeeded.
    pub cleanup_skipped: bool,
    pub cleanup_reason: String,
}

impl SyncReport {
    pub fn message(&self, who: &str) -> String {
        let cleanup = if self.cleanup_skipped {
            format!(" Cleanup skipped ({}).", self.cleanup_reason)
        } else if self.cleanup_deleted_objects > 0 {
            format!(
                " Cleanup freed {} from {} orphaned objects.",
                human_bytes(self.cleanup_freed_bytes),
                self.cleanup_deleted_objects
            )
        } else {
            " Cleanup: nothing to free.".to_string()
        };
        let skipped = if self.skipped_files > 0 {
            format!(
                " ({} file(s) skipped: unreadable or changed during sync)",
                self.skipped_files
            )
        } else {
            String::new()
        };
        format!(
            "Synced via the y4y0 Cloud service ({who}): uploaded {} of {} — {} of {} files unchanged ({} uploaded, {} of {} chunks uploaded).{skipped}{cleanup}",
            human_bytes(self.bytes_uploaded),
            human_bytes(self.total_bytes),
            self.unchanged_files,
            self.total_files,
            self.uploaded_files,
            self.uploaded_chunks,
            self.total_chunks
        )
    }
}

pub struct RestoreReport {
    /// Sum of every restored file's size.
    pub total_bytes: u64,
    pub total_files: usize,
    pub total_chunks: usize,
    /// Files that could not be written (unwritable location, missing
    /// or corrupt chunk) and were skipped with a warning. Every file
    /// that was placed verified against its manifest hash.
    pub skipped_files: usize,
    /// True when the settings mirror was written to the settings file
    /// (the manifest carried settings but no settings file entry).
    pub settings_restored: bool,
}

impl RestoreReport {
    pub fn message(&self, who: &str) -> String {
        let settings = if self.settings_restored {
            " Page settings restored."
        } else {
            ""
        };
        let skipped = if self.skipped_files > 0 {
            format!(
                " ({} file(s) could not be written — see warnings; run \
                 `doas/sudo y4y0-cloud --restore` to write root-owned paths)",
                self.skipped_files
            )
        } else {
            String::new()
        };
        format!(
            "Restored {} via the y4y0 Cloud service ({who}) ({} files, {} bytes, {} chunks).{skipped}{settings}",
            "files to the filesystem",
            self.total_files,
            human_bytes(self.total_bytes),
            self.total_chunks
        )
    }
}

pub struct CleanupReport {
    pub deleted_objects: usize,
    pub freed_bytes: u64,
    /// Listed objects the manifest references (kept, incl. the manifest).
    pub kept_objects: usize,
    /// True when cleanup deleted nothing because the cloud manifest
    /// could not be read (see reason). Cleanup never deletes blind.
    pub skipped: bool,
    pub reason: String,
}

impl CleanupReport {
    pub fn skipped(reason: String) -> Self {
        Self {
            deleted_objects: 0,
            freed_bytes: 0,
            kept_objects: 0,
            skipped: true,
            reason,
        }
    }

    pub fn message(&self, who: &str) -> String {
        if self.skipped {
            format!(
                "Cleanup skipped via the y4y0 Cloud service ({who}): {} — nothing was deleted.",
                self.reason
            )
        } else {
            format!(
                "Cleaned up via the y4y0 Cloud service ({who}): freed {} from {} orphaned objects ({} objects kept).",
                human_bytes(self.freed_bytes),
                self.deleted_objects,
                self.kept_objects
            )
        }
    }
}

fn tmp_sibling(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "manifest.json".to_string());
    name.push_str(".tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// The local plaintext manifest copy, if present and parseable. A missing
/// or corrupt copy (including a pre-file-level one) means "nothing known
/// in the cloud": sync re-uploads every file, which is wasteful but safe.
fn load_local_manifest(path: &Path) -> Option<Manifest> {
    let bytes = std::fs::read(path).ok()?;
    Manifest::from_json(&bytes).ok()
}

/// Write the local manifest copy atomically (temp file, then rename).
fn save_local_manifest(path: &Path, json: &[u8]) -> Res<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let tmp = tmp_sibling(path);
    std::fs::write(&tmp, json)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot install {}: {e}", path.display())
    })
}

/// Nonce for one file chunk, derived from the file's single hash and the
/// chunk index: SHA-256(domain || file-hash digest || index BE), first
/// 24 bytes XOR the stable chunk base nonce. The same file chunk always
/// gets the same nonce under the stable chunk key, whatever sync uploads
/// it; different (file, index) pairs get unrelated nonces.
fn file_chunk_nonce(base: &[u8; 24], file_hash: &str, index: u64) -> [u8; 24] {
    let digest = hex_decode(file_hash).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"y4y0-file-chunk-v1\0");
    hasher.update(&digest);
    hasher.update(index.to_be_bytes());
    let derived = hasher.finalize();
    let mut nonce = *base;
    for i in 0..24 {
        nonce[i] ^= derived[i];
    }
    nonce
}

/// Fingerprint of the chunk key (first 8 bytes of its SHA-256), stored in
/// the manifest so a passphrase change is detected at sync time.
fn key_check(chunk_key: &[u8; 32]) -> Vec<u8> {
    hex_decode(&sha256_hex(chunk_key)[..16]).unwrap_or_default()
}

/// Download and decrypt the cloud manifest, returning it with its exact
/// JSON bytes and the derived stable chunk key. Shared by restore and
/// cleanup; every failure here (missing object, wrong passphrase,
/// corruption) is an error the caller handles — cleanup treats it as
/// "do not delete anything".
fn download_manifest(
    store: &dyn ObjectStore,
    passphrase: &str,
) -> Res<(Manifest, Vec<u8>, [u8; 32])> {
    if passphrase.is_empty() {
        return Err("empty passphrase".into());
    }
    let obj = store
        .get(MANIFEST_KEY)
        .map_err(|e| format!("cannot download the cloud manifest: {e}"))?;
    if obj.len() < ENC_HEADER_LEN {
        return Err("corrupt cloud manifest (truncated header)".into());
    }
    let mut header_bytes = [0u8; ENC_HEADER_LEN];
    header_bytes.copy_from_slice(&obj[..ENC_HEADER_LEN]);
    let header = parse_header(&header_bytes)?;
    let key = derive_key(passphrase, &header.salt, header.iterations);
    let manifest_nonce = chunk_nonce(&header.base_nonce, MANIFEST_NONCE_COUNTER);
    let json = decrypt_with_key(&key, &manifest_nonce, &header_bytes, &obj[ENC_HEADER_LEN..])?;
    if json.len() as u64 != header.plain_len {
        return Err("corrupt cloud manifest (length mismatch)".into());
    }
    let manifest = Manifest::from_json(&json)?;
    if manifest.salt != header.salt
        || manifest.base_nonce != header.base_nonce
        || manifest.iterations != header.iterations
    {
        return Err("corrupt cloud manifest (salt/nonce mismatch with its header)".into());
    }
    if manifest.chunk_size != CHUNK_SIZE {
        return Err(format!(
            "unsupported cloud manifest chunk size {} (expected {CHUNK_SIZE})",
            manifest.chunk_size
        ));
    }
    for f in &manifest.files {
        if f.chunk_size != CHUNK_SIZE {
            return Err(format!(
                "unsupported chunk size {} for file {:?} (expected {CHUNK_SIZE})",
                f.chunk_size, f.path
            ));
        }
    }
    let chunk_key = derive_key(passphrase, &manifest.chunk_salt, manifest.iterations);
    if !manifest.chunk_key_check.is_empty() && manifest.chunk_key_check != key_check(&chunk_key) {
        return Err(
            "decryption failed: wrong passphrase or the cloud object is corrupted".into(),
        );
    }
    Ok((manifest, json, chunk_key))
}

/// The authoritative referenced set for cleanup: the manifest itself
/// plus every chunk key of every file it lists.
fn referenced_keys(manifest: &Manifest) -> HashSet<String> {
    let mut keys = HashSet::new();
    keys.insert(MANIFEST_KEY.to_string());
    for f in &manifest.files {
        for index in 0..f.chunks {
            keys.insert(Manifest::file_chunk_key(&f.sha256, index));
        }
    }
    keys
}

/// Delete cloud objects the current manifest no longer references
/// (old chunks of changed files, chunks of deleted files, legacy
/// disk chunks), freeing their bytes from the user's 11 GB quota.
/// The service cannot do this itself — the manifest is ciphertext to
/// it — so the app reads the manifest and drives DELETEs.
///
/// Safety: if the manifest cannot be downloaded or decrypted, cleanup
/// deletes nothing and returns a skipped report (never blind). A
/// referenced object and `manifest.enc` itself are never deleted.
/// Individual delete failures do not stop the sweep; they are reported
/// as an error naming how much was still freed.
pub fn cleanup_cloud(store: &dyn ObjectStore, passphrase: &str) -> Res<CleanupReport> {
    let (manifest, _json, _chunk_key) = match download_manifest(store, passphrase) {
        Ok(downloaded) => downloaded,
        Err(e) => return Ok(CleanupReport::skipped(format!("cannot read the cloud manifest: {e}"))),
    };
    let referenced = referenced_keys(&manifest);
    let listed = store.list()?;
    let mut deleted_objects = 0usize;
    let mut freed_bytes: u64 = 0;
    let mut kept_objects = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for object in &listed {
        if object.key == MANIFEST_KEY || referenced.contains(&object.key) {
            kept_objects += 1;
            continue;
        }
        match store.delete(&object.key) {
            Ok(()) => {
                deleted_objects += 1;
                freed_bytes += object.size;
            }
            Err(e) => failures.push(format!("{}: {e}", object.key)),
        }
    }
    if failures.is_empty() {
        Ok(CleanupReport {
            deleted_objects,
            freed_bytes,
            kept_objects,
            skipped: false,
            reason: String::new(),
        })
    } else {
        Err(format!(
            "cleanup freed {} ({deleted_objects} objects) but {} deletion(s) failed, first: {}",
            human_bytes(freed_bytes),
            failures.len(),
            failures[0]
        ))
    }
}

/// The guest absolute path for a filesystem path under `root`
/// (`root` = `/` in production, so this is the path itself; tests
/// walk a temporary root standing in for `/`). Paths outside `root`
/// are returned unchanged (they simply never match a walked path).
fn guest_path_for(root: &Path, fs_path: &Path) -> String {
    if let Ok(rel) = fs_path.strip_prefix(root) {
        if rel.as_os_str().is_empty() {
            return "/".to_string();
        }
        return format!("/{}", rel.to_string_lossy());
    }
    fs_path.to_string_lossy().into_owned()
}

/// Normalise a manifest path to absolute guest form (legacy relative
/// paths read as `/` + path).
fn normalize_guest_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Filesystem path of `guest` under `root`.
fn fs_path_for(root: &Path, guest: &str) -> PathBuf {
    root.join(guest.trim_start_matches('/'))
}

/// The page settings file on the filesystem under `root`.
fn settings_fs_for(root: &Path, cfg: &Config) -> PathBuf {
    fs_path_for(root, &guest_path_for(root, &cfg.settings_path))
}

/// Built-in default ignores (with y4y0-cloud's own metadata files
/// excluded by their guest paths) plus the user's ignore file at
/// `cfg.ignore_path`. A missing ignore file means defaults only; an
/// unreadable one warns and falls back to defaults only.
fn load_ignore_set(cfg: &Config, root: &Path) -> IgnoreSet {
    let metadata: Vec<String> = [
        &cfg.manifest_path,
        &cfg.state_path,
        &cfg.session_path,
        &cfg.config_path,
        &cfg.snapshot_path,
    ]
    .iter()
    .map(|p| guest_path_for(root, p))
    .collect();
    let mut set = IgnoreSet::defaults(&metadata);
    match std::fs::read_to_string(&cfg.ignore_path) {
        Ok(text) => set.extend(parse_ignore_text(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!(
            "y4y0-cloud: warning: cannot read the ignore file {} ({e}); using only the built-in defaults",
            cfg.ignore_path.display()
        ),
    }
    set
}

/// One regular file found by the walk, with its single hash.
struct WalkedFile {
    fs_path: PathBuf,
    guest_path: String,
    size: u64,
    sha256: String,
    mode: Option<u32>,
}

/// Stream one file's size and single SHA-256 (the file is never held
/// whole in memory).
fn hash_file_fs(path: &Path) -> Res<(u64, String)> {
    let mut file = File::open(path).map_err(|e| format!("cannot read {path:?}: {e}"))?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {path:?}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hex_encode(&hasher.finalize())))
}

/// Permission bits of `path` (0..=0o7777) on Unix, `None` elsewhere.
fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .map(|m| m.mode() & MODE_MAX)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Walk every regular file under `root` recursively, minus ignored
/// paths. Symlinks are not followed and are skipped silently (their
/// targets are walked at their real paths, and a link can never loop
/// the walk); non-regular files (fifos, sockets, devices) are skipped
/// silently too. Files whose names are not valid UTF-8 and files that
/// cannot be read are skipped with a warning string each (the caller
/// reports them); directories that cannot be listed likewise. An
/// ignored directory is not descended into unless a negation rule
/// could re-include something under it.
fn walk_filesystem(root: &Path, ignore: &IgnoreSet) -> Res<(Vec<WalkedFile>, Vec<String>)> {
    if !root.is_dir() {
        return Err(format!(
            "cannot read the filesystem root {} (not a readable directory)",
            root.display()
        ));
    }
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    // (filesystem dir, guest dir prefix; "" for the root itself)
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, guest_dir)) = stack.pop() {
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!(
                    "skipping unreadable directory {dir:?}: {e}"
                ));
                continue;
            }
        };
        let mut entries: Vec<_> = read.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        // Push subdirectories in reverse so the walk stays in name
        // order (files are sorted by guest path at the end regardless).
        let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
        for entry in entries {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                warnings.push(format!(
                    "skipping file with a non-UTF-8 name in {dir:?}"
                ));
                continue;
            };
            let guest_path = format!("{guest_dir}/{name}");
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    warnings.push(format!("skipping {guest_path} (cannot stat: {e})"));
                    continue;
                }
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if ignore.is_ignored(&guest_path, true)
                    && !ignore.may_contain_unignored(&guest_path)
                {
                    continue;
                }
                subdirs.push((entry.path(), guest_path));
            } else if ft.is_file() {
                if ignore.is_ignored(&guest_path, false) {
                    continue;
                }
                let fs_path = entry.path();
                match hash_file_fs(&fs_path) {
                    Ok((size, sha256)) => files.push(WalkedFile {
                        fs_path,
                        guest_path,
                        size,
                        sha256,
                        mode: file_mode(&entry.path()),
                    }),
                    Err(e) => warnings.push(format!("skipping unreadable file {guest_path}: {e}")),
                }
            }
            // Other types (fifo/socket/device): skipped silently.
        }
        subdirs.reverse();
        stack.extend(subdirs);
    }
    files.sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
    Ok((files, warnings))
}

/// Upload one walked file's chunks under `files/<file-sha256>/<index>`,
/// re-hashing while streaming: if the file changed since the walk,
/// the reassembled hash will not match and this fails before the
/// caller includes the file in the new manifest (any chunks already
/// put are orphans the post-sync cleanup removes).
fn upload_file_chunks(
    store: &dyn ObjectStore,
    chunk_key: &[u8; 32],
    chunk_base_nonce: &[u8; 24],
    file: &WalkedFile,
    entry: &FileEntry,
    uploaded_chunks: &mut usize,
    chunk_bytes_uploaded: &mut u64,
) -> Res<()> {
    let mut source = File::open(&file.fs_path)
        .map_err(|e| format!("cannot read {}: {e}", file.guest_path))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    for index in 0..entry.chunks {
        let want = file_chunk_len(entry.size, CHUNK_SIZE, index)? as usize;
        source
            .read_exact(&mut buf[..want])
            .map_err(|e| format!("cannot read {}: {e}", file.guest_path))?;
        hasher.update(&buf[..want]);
        let nonce = file_chunk_nonce(chunk_base_nonce, &entry.sha256, index);
        let aad = Manifest::file_chunk_key(&entry.sha256, index);
        let ct = encrypt_with_key(chunk_key, &nonce, aad.as_bytes(), &buf[..want]);
        store
            .put(&aad, &ct)
            .map_err(|e| format!("cannot upload a chunk of {}: {e}", file.guest_path))?;
        *uploaded_chunks += 1;
        *chunk_bytes_uploaded += ct.len() as u64;
    }
    if hex_encode(&hasher.finalize()) != entry.sha256 {
        return Err(format!(
            "file {} changed during sync",
            file.guest_path
        ));
    }
    Ok(())
}

/// Sync the live filesystem under `root` (`/` in production) to the
/// cloud, uploading only the files whose single hash differs from the
/// last synced manifest.
pub fn sync_snapshot(store: &dyn ObjectStore, cfg: &Config, passphrase: &str) -> Res<SyncReport> {
    sync_filesystem_with(
        store,
        cfg,
        passphrase,
        PBKDF2_ITERATIONS,
        Path::new("/"),
    )
}

pub(crate) fn sync_filesystem_with(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
    iterations: u32,
    root: &Path,
) -> Res<SyncReport> {
    if passphrase.is_empty() {
        return Err("empty passphrase".into());
    }
    let ignore = load_ignore_set(cfg, root);
    let (walked, warnings) = walk_filesystem(root, &ignore)?;
    for w in &warnings {
        eprintln!("y4y0-cloud: warning: {w}");
    }
    let mut skipped_files = warnings.len();
    let total_bytes: u64 = walked.iter().map(|f| f.size).sum();
    let local = load_local_manifest(&cfg.manifest_path);
    // Stable chunk key material: generated on first sync, carried in every
    // manifest afterwards so chunks uploaded by earlier syncs stay
    // decryptable. Derived once per sync here, never per chunk.
    let (chunk_salt, chunk_base_nonce) = match &local {
        Some(m) => (m.chunk_salt, m.chunk_base_nonce),
        None => new_salt_and_nonce()?,
    };
    let chunk_key = derive_key(passphrase, &chunk_salt, iterations);
    let chunk_key_check = key_check(&chunk_key);
    // A different passphrase derives a different chunk key: previously
    // uploaded chunks would not decrypt under it, so treat nothing as
    // known and re-upload every file under the new key. Known files are
    // matched by (single file hash, size): the hash is the identity of
    // the file's chunks in the cloud.
    let known: HashSet<(String, u64)> = match &local {
        Some(m) if m.chunk_key_check == chunk_key_check => {
            m.files.iter().map(|f| (f.sha256.clone(), f.size)).collect()
        }
        _ => HashSet::new(),
    };

    // The manifest object itself gets a fresh salt per sync (its header
    // carries it, so restore can bootstrap), derived once like the chunk key.
    let (salt, base_nonce) = new_salt_and_nonce()?;
    let key = derive_key(passphrase, &salt, iterations);

    let mut entries: Vec<FileEntry> = Vec::new();
    let mut uploaded_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut uploaded_chunks = 0usize;
    let mut chunk_bytes_uploaded: u64 = 0;
    // Content uploaded earlier in this same sync (two files, one content):
    // their chunks under files/<hash>/<index> are already in the cloud.
    let mut uploaded_this_sync: HashSet<(String, u64)> = HashSet::new();
    for file in &walked {
        let entry = FileEntry {
            path: file.guest_path.clone(),
            size: file.size,
            sha256: file.sha256.clone(),
            chunks: chunk_count(file.size, CHUNK_SIZE),
            chunk_size: CHUNK_SIZE,
            mode: file.mode,
        };
        let identity = (entry.sha256.clone(), entry.size);
        if known.contains(&identity) || uploaded_this_sync.contains(&identity) {
            unchanged_files += 1;
            entries.push(entry);
            continue;
        }
        match upload_file_chunks(
            store,
            &chunk_key,
            &chunk_base_nonce,
            file,
            &entry,
            &mut uploaded_chunks,
            &mut chunk_bytes_uploaded,
        ) {
            Ok(()) => {
                uploaded_files += 1;
                uploaded_this_sync.insert(identity);
                entries.push(entry);
            }
            Err(e)
                if e.contains("changed during sync")
                    || e.starts_with("cannot read ") =>
            {
                eprintln!("y4y0-cloud: warning: skipping {e}; it will sync next time");
                skipped_files += 1;
            }
            Err(e) => return Err(e),
        }
    }
    let total_chunks: usize = entries.iter().map(|e| e.chunks as usize).sum();

    // Mirror the page settings file into the manifest (it also travels
    // as a regular walked file unless the user ignores it).
    let settings_fs = settings_fs_for(root, cfg);
    let settings = if settings_fs.is_file() {
        match std::fs::read(&settings_fs) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!(
                    "y4y0-cloud: warning: cannot read the settings file {} ({e}); syncing without the settings mirror",
                    settings_fs.display()
                );
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    let manifest = Manifest {
        salt,
        base_nonce,
        chunk_salt,
        chunk_base_nonce,
        chunk_key_check,
        iterations,
        chunk_size: CHUNK_SIZE,
        settings,
        files: entries,
    };
    let json = manifest.to_json()?;
    let header = Header {
        iterations,
        salt,
        base_nonce,
        plain_len: json.len() as u64,
    };
    let header_bytes = build_header(&header);
    let manifest_nonce = chunk_nonce(&base_nonce, MANIFEST_NONCE_COUNTER);
    let mut manifest_obj = header_bytes.to_vec();
    manifest_obj.extend_from_slice(&encrypt_with_key(
        &key,
        &manifest_nonce,
        &header_bytes,
        &json,
    ));
    store
        .put(MANIFEST_KEY, &manifest_obj)
        .map_err(|e| format!("cannot upload the manifest: {e}"))?;
    let bytes_uploaded = chunk_bytes_uploaded + manifest_obj.len() as u64;

    // Only now that the cloud manifest is in place: update the local copy.
    save_local_manifest(&cfg.manifest_path, &json)?;
    // Automatic cleanup, right after the new manifest is uploaded: the
    // just-uploaded manifest is authoritative, so chunks it no longer
    // references (changed/deleted files) are orphans. Cleanup problems
    // never fail the sync that already succeeded.
    let cleanup = match cleanup_cloud(store, passphrase) {
        Ok(report) => report,
        Err(e) => CleanupReport::skipped(format!("cleanup failed: {e}")),
    };
    Ok(SyncReport {
        total_bytes,
        total_files: manifest.files.len(),
        uploaded_files,
        unchanged_files,
        skipped_files,
        total_chunks,
        uploaded_chunks,
        bytes_uploaded,
        cleanup_deleted_objects: cleanup.deleted_objects,
        cleanup_freed_bytes: cleanup.freed_bytes,
        cleanup_skipped: cleanup.skipped,
        cleanup_reason: cleanup.reason,
    })
}

/// Download the cloud manifest and each file's chunks, verify every
/// file's single SHA-256 and size, and write the files directly to
/// their guest paths under `root` (`/` in production).
pub fn restore_snapshot(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
) -> Res<RestoreReport> {
    restore_filesystem_with(store, cfg, passphrase, Path::new("/"))
}

pub(crate) fn restore_filesystem_with(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
    root: &Path,
) -> Res<RestoreReport> {
    let (manifest, json, chunk_key) = download_manifest(store, passphrase)?;
    let pid = std::process::id();
    let mut total_bytes: u64 = 0;
    let mut skipped_files = 0usize;
    for (i, entry) in manifest.files.iter().enumerate() {
        let guest = normalize_guest_path(&entry.path);
        let dest = fs_path_for(root, &guest);
        let parent = match dest.parent() {
            Some(p) => p,
            None => {
                eprintln!(
                    "y4y0-cloud: warning: skipping restored file {guest} (bad path)"
                );
                skipped_files += 1;
                continue;
            }
        };
        // Per-file failures (an unwritable root-owned directory, a
        // missing or corrupt chunk) skip that file with a warning
        // instead of aborting the restore: every other file still
        // lands, and each placed file verified its hash. OS-image
        // files restored as the guest user commonly cannot be written
        // (they already match the image; `doas y4y0-cloud --restore`
        // writes them). A failure to read the manifest itself (wrong
        // passphrase, no cloud copy) still aborts above, before any
        // file is touched.
        let attempt = (|| -> Res<u64> {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            let tmp = parent.join(format!(".y4y0-cloud-restore-{pid}-{i}.tmp"));
            let written = match restore_one_file(store, &manifest, &chunk_key, entry, &tmp) {
                Ok(n) => n,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            std::fs::rename(&tmp, &dest).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("cannot install restored file at {}: {e}", dest.display())
            })?;
            Ok(written)
        })();
        let written = match attempt {
            Ok(n) => n,
            Err(e) => {
                eprintln!("y4y0-cloud: warning: skipping restored file {guest}: {e}");
                skipped_files += 1;
                continue;
            }
        };
        if let Some(mode) = entry.mode {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = std::fs::set_permissions(
                    &dest,
                    std::fs::Permissions::from_mode(mode & MODE_MAX),
                ) {
                    eprintln!(
                        "y4y0-cloud: warning: cannot set the mode of {} ({e})",
                        dest.display()
                    );
                }
            }
            #[cfg(not(unix))]
            {
                let _ = mode;
            }
        }
        total_bytes += written;
    }

    // Settings mirror: an older manifest may carry the page settings
    // only in the manifest `settings` field (no settings file entry).
    // Write it to the settings file so the page reads it on next boot.
    let mut settings_restored = false;
    if !manifest.settings.is_empty() {
        let settings_guest = guest_path_for(root, &cfg.settings_path);
        let have_file = manifest
            .files
            .iter()
            .any(|f| normalize_guest_path(&f.path) == settings_guest);
        if !have_file {
            let dest = fs_path_for(root, &settings_guest);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("cannot create {}: {e}", parent.display())
                })?;
                let tmp = parent.join(format!(".y4y0-cloud-restore-{pid}-settings.tmp"));
                let write = File::create(&tmp)
                    .map_err(|e| format!("cannot write {}: {e}", tmp.display()))
                    .and_then(|mut f| {
                        f.write_all(&manifest.settings)
                            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))
                    });
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                std::fs::rename(&tmp, &dest).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    format!("cannot install the settings file at {}: {e}", dest.display())
                })?;
                settings_restored = true;
            }
        }
    }

    // The restored files are known to be in the cloud; remember them locally
    // so the next sync stays delta-sized. Best effort: the restore succeeded.
    if let Err(e) = save_local_manifest(&cfg.manifest_path, &json) {
        eprintln!("y4y0-cloud: warning: cannot save the local manifest: {e}");
    }
    Ok(RestoreReport {
        total_bytes,
        total_files: manifest.files.len(),
        total_chunks: manifest.files.iter().map(|f| f.chunks as usize).sum(),
        skipped_files,
        settings_restored,
    })
}

/// Download, decrypt, and reassemble one file into `tmp`, verifying its
/// single SHA-256 and size against the manifest entry.
fn restore_one_file(
    store: &dyn ObjectStore,
    manifest: &Manifest,
    chunk_key: &[u8; 32],
    entry: &FileEntry,
    tmp: &Path,
) -> Res<u64> {
    let mut out = File::create(tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    for index in 0..entry.chunks {
        let key = Manifest::file_chunk_key(&entry.sha256, index);
        let ct = store
            .get(&key)
            .map_err(|e| format!("cannot download chunk {index} of {}: {e}", entry.path))?;
        let nonce = file_chunk_nonce(&manifest.chunk_base_nonce, &entry.sha256, index);
        let plain = decrypt_with_key(chunk_key, &nonce, key.as_bytes(), &ct)
            .map_err(|e| format!("cannot decrypt chunk {index} of {}: {e}", entry.path))?;
        let want = file_chunk_len(entry.size, entry.chunk_size, index)?;
        if plain.len() as u64 != want {
            return Err(format!(
                "corrupt cloud chunk {index} of {} (size {} bytes, expected {want})",
                entry.path,
                plain.len()
            ));
        }
        hasher.update(&plain);
        out.write_all(&plain)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        written += plain.len() as u64;
    }
    out.flush()
        .map_err(|e| format!("cannot finish {}: {e}", tmp.display()))?;
    // The reassembled file must match the manifest's ONE hash and size.
    if written != entry.size {
        return Err(format!(
            "corrupt cloud manifest (size mismatch for {})",
            entry.path
        ));
    }
    if hex_encode(&hasher.finalize()) != entry.sha256 {
        return Err(format!(
            "corrupt cloud file {} (hash mismatch)",
            entry.path
        ));
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::ListedObject;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// In-memory cloud: records every PUT key in order, like a mock S3 log.
    struct MemoryStore {
        objects: Mutex<HashMap<String, Vec<u8>>>,
        puts: Mutex<Vec<String>>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                objects: Mutex::new(HashMap::new()),
                puts: Mutex::new(Vec::new()),
            }
        }
        fn puts_since(&self, mark: usize) -> Vec<String> {
            self.puts.lock().unwrap()[mark..].to_vec()
        }
        fn put_count(&self) -> usize {
            self.puts.lock().unwrap().len()
        }
        fn has(&self, key: &str) -> bool {
            self.objects.lock().unwrap().contains_key(key)
        }
        fn corrupt(&self, key: &str) {
            let mut map = self.objects.lock().unwrap();
            if let Some(bytes) = map.get_mut(key) {
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
            }
        }
    }

    impl ObjectStore for MemoryStore {
        fn put(&self, bytes_key: &str, bytes: &[u8]) -> Res<()> {
            self.puts.lock().unwrap().push(bytes_key.to_string());
            self.objects
                .lock()
                .unwrap()
                .insert(bytes_key.to_string(), bytes.to_vec());
            Ok(())
        }
        fn get(&self, key: &str) -> Res<Vec<u8>> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| format!("object {key} not found (HTTP 404)"))
        }
        fn list(&self) -> Res<Vec<ListedObject>> {
            let map = self.objects.lock().unwrap();
            let mut out: Vec<ListedObject> = map
                .iter()
                .map(|(k, v)| ListedObject {
                    key: k.clone(),
                    size: v.len() as u64,
                })
                .collect();
            out.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(out)
        }
        fn delete(&self, key: &str) -> Res<()> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("y4y0-delta-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Test config whose metadata lives under `dir/home/user/y4y0-cloud`
    /// (guest `/home/user/y4y0-cloud` when `dir` is the walked root),
    /// with the settings file at the usual guest location. The legacy
    /// snapshot path is never created: sync must not need it.
    fn test_cfg(dir: &Path) -> Config {
        let meta = dir.join("home/user/y4y0-cloud");
        Config {
            service_url: "http://127.0.0.1:9".to_string(),
            snapshot_path: meta.join("snapshot.y4y0snap"),
            ignore_path: dir.join("home/user/.y4y0ignore"),
            settings_path: dir.join("home/user/.config/y4y0/settings.json"),
            manifest_path: meta.join("manifest.json"),
            config_path: meta.join("config.txt"),
            state_path: meta.join("state.txt"),
            session_path: meta.join("session.txt"),
        }
    }

    /// Write one guest file (`guest` is relative to the root, e.g.
    /// `home/user/notes.txt`), making parent directories.
    fn put(root: &Path, guest: &str, bytes: &[u8]) {
        let path = root.join(guest);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }

    fn read(root: &Path, guest: &str) -> Vec<u8> {
        std::fs::read(root.join(guest)).unwrap()
    }

    /// A file larger than one chunk: 2 full chunks + a 999-byte tail.
    fn big_file() -> Vec<u8> {
        (0..(2 * CHUNK_SIZE + 999)).map(|i| (i % 251) as u8).collect()
    }

    // Low PBKDF2 iterations keep unit tests fast; production sync uses
    // PBKDF2_ITERATIONS (600,000) and restore reads the count from the
    // manifest header, so the test manifests stay honest.
    const TEST_ITERS: u32 = 1_000;

    fn sync_root(store: &MemoryStore, cfg: &Config, root: &Path, pw: &str) -> SyncReport {
        sync_filesystem_with(store, cfg, pw, TEST_ITERS, root).unwrap()
    }

    fn restore_root(store: &MemoryStore, cfg: &Config, root: &Path, pw: &str) -> RestoreReport {
        restore_filesystem_with(store, cfg, pw, root).unwrap()
    }

    fn manifest_paths(cfg: &Config) -> Vec<String> {
        let m = Manifest::from_json(&std::fs::read(&cfg.manifest_path).unwrap()).unwrap();
        m.files.iter().map(|f| f.path.clone()).collect()
    }

    #[test]
    fn first_sync_then_changing_one_file_uploads_only_that_file() {
        let dir = tempdir("two-sync-files");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        let big = big_file();
        let notes: &[u8] = b"hello notes";
        put(&dir, "home/user/notes.txt", notes);
        put(&dir, "data/big.bin", &big);
        put(&dir, "empty", b"");
        assert!(!cfg.snapshot_path.exists(), "no snapshot file involved");

        let rep1 = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep1.total_files, 3);
        assert_eq!(rep1.uploaded_files, 3);
        assert_eq!(rep1.unchanged_files, 0);
        assert_eq!(rep1.skipped_files, 0);
        assert_eq!(rep1.total_chunks, 4, "1 notes chunk + 3 big chunks + 0 empty");
        assert_eq!(rep1.uploaded_chunks, 4);
        assert_eq!(rep1.total_bytes, notes.len() as u64 + big.len() as u64);
        assert_eq!(store.put_count(), 5, "4 file chunks + manifest");
        assert!(store.has(MANIFEST_KEY));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(notes), 0)));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(&big), 2)));
        assert!(!store.has(&Manifest::file_chunk_key(&sha256_hex(b""), 0)));
        assert!(!store.has("snapshot.enc"), "no whole-snapshot object");
        assert!(
            !store.objects.lock().unwrap().keys().any(|k| k.starts_with("chunks/")),
            "no disk chunk objects"
        );
        let local = Manifest::from_json(&std::fs::read(&cfg.manifest_path).unwrap()).unwrap();
        assert_eq!(local.files.len(), 3);
        assert_eq!(
            local.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
            ["/data/big.bin", "/empty", "/home/user/notes.txt"]
        );
        let big_entry = &local.files[0];
        assert_eq!(big_entry.sha256, sha256_hex(&big));
        assert_eq!(big_entry.chunks, 3);
        assert_eq!(big_entry.chunk_size, CHUNK_SIZE);
        assert!(big_entry.mode.is_some());
        let empty_entry = &local.files[1];
        assert_eq!(empty_entry.chunks, 0);
        assert_eq!(empty_entry.sha256, sha256_hex(b""));
        assert!(local.settings.is_empty(), "no settings file present");

        // Change one small file only.
        let changed_notes: &[u8] = b"hello notes!";
        put(&dir, "home/user/notes.txt", changed_notes);
        let mark = store.put_count();
        let rep2 = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep2.uploaded_files, 1);
        assert_eq!(rep2.unchanged_files, 2);
        assert_eq!(rep2.uploaded_chunks, 1);
        let new_puts = store.puts_since(mark);
        assert_eq!(new_puts.len(), 2, "one file chunk + manifest: {new_puts:?}");
        assert_eq!(
            new_puts[0],
            Manifest::file_chunk_key(&sha256_hex(changed_notes), 0)
        );
        assert_eq!(new_puts[1], MANIFEST_KEY);
        assert!(
            rep2.bytes_uploaded < 2 * CHUNK_SIZE,
            "second sync uploaded {} bytes",
            rep2.bytes_uploaded
        );
        assert!(
            rep2.message("y4y0-cloud").contains("2 of 3 files unchanged"),
            "{}",
            rep2.message("y4y0-cloud")
        );

        // Restore into a fresh root: files land at their guest paths,
        // byte-identical, with no snapshot file anywhere.
        let dir2 = tempdir("two-sync-restore");
        let cfg2 = test_cfg(&dir2);
        let rep = restore_root(&store, &cfg2, &dir2, "pw");
        assert_eq!(rep.total_files, 3);
        assert_eq!(rep.total_chunks, 4);
        assert_eq!(read(&dir2, "home/user/notes.txt"), changed_notes);
        assert_eq!(read(&dir2, "data/big.bin"), big);
        assert_eq!(read(&dir2, "empty"), b"");
        assert!(cfg2.manifest_path.exists());
        assert!(!cfg2.snapshot_path.exists());
        // The restored files hash to the manifest's single hashes.
        assert_eq!(hash_file_fs(&dir2.join("data/big.bin")).unwrap().1, sha256_hex(&big));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn unchanged_second_sync_uploads_only_the_manifest() {
        let dir = tempdir("no-change-files");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "a.txt", b"alpha");
        put(&dir, "b.txt", b"beta");
        sync_root(&store, &cfg, &dir, "pw");
        let mark = store.put_count();
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.uploaded_files, 0);
        assert_eq!(rep.unchanged_files, 2);
        assert_eq!(rep.uploaded_chunks, 0);
        assert_eq!(store.puts_since(mark), vec![MANIFEST_KEY.to_string()]);
        // A rename with identical contents also uploads no chunks: the
        // file hash already names the content in the cloud.
        std::fs::rename(dir.join("a.txt"), dir.join("renamed.txt")).unwrap();
        let mark = store.put_count();
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.uploaded_chunks, 0);
        assert_eq!(store.puts_since(mark), vec![MANIFEST_KEY.to_string()]);
        assert_eq!(
            manifest_paths(&cfg),
            ["/b.txt", "/renamed.txt"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_file_splits_and_reassembles_byte_identical() {
        let dir = tempdir("large-file");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        let big = big_file();
        put(&dir, "big.bin", &big);
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.total_chunks, 3);
        assert_eq!(rep.uploaded_chunks, 3);
        for i in 0..3 {
            assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(&big), i)));
        }
        let dir2 = tempdir("large-file-restore");
        let cfg2 = test_cfg(&dir2);
        restore_root(&store, &cfg2, &dir2, "pw");
        assert_eq!(read(&dir2, "big.bin"), big);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn identical_files_upload_their_content_once() {
        let dir = tempdir("dup-files");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "one.txt", b"same");
        put(&dir, "dir/two.txt", b"same");
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.total_files, 2);
        assert_eq!(rep.uploaded_files, 1);
        assert_eq!(rep.uploaded_chunks, 1);
        assert_eq!(store.put_count(), 2, "one chunk object + manifest");
        let dir2 = tempdir("dup-restore");
        let cfg2 = test_cfg(&dir2);
        restore_root(&store, &cfg2, &dir2, "pw");
        assert_eq!(read(&dir2, "one.txt"), b"same");
        assert_eq!(read(&dir2, "dir/two.txt"), b"same");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn wrong_passphrase_restore_preserves_the_local_file() {
        let dir = tempdir("wrong-pw-files");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "a.txt", b"alpha");
        sync_root(&store, &cfg, &dir, "right");
        let dir2 = tempdir("wrong-pw-restore");
        let cfg2 = test_cfg(&dir2);
        put(&dir2, "a.txt", b"sentinel");
        let err = restore_filesystem_with(&store, &cfg2, "wrong", &dir2)
            .err()
            .expect("restore with a wrong passphrase must fail");
        assert!(err.contains("wrong passphrase"), "got: {err}");
        assert_eq!(read(&dir2, "a.txt"), b"sentinel");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn file_chunk_nonce_is_stable_per_file_and_index() {
        let base = [9u8; 24];
        let a = sha256_hex(b"file a");
        let b = sha256_hex(b"file b");
        assert_eq!(file_chunk_nonce(&base, &a, 0), file_chunk_nonce(&base, &a, 0));
        assert_ne!(file_chunk_nonce(&base, &a, 0), file_chunk_nonce(&base, &a, 1));
        assert_ne!(file_chunk_nonce(&base, &a, 0), file_chunk_nonce(&base, &b, 0));
    }

    #[test]
    fn passphrase_change_reuploads_every_file_chunk() {
        let dir = tempdir("pw-change-files");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "a.txt", b"alpha");
        put(&dir, "empty", b"");
        sync_root(&store, &cfg, &dir, "first passphrase");
        // Same files, new passphrase: the chunk key changes, so nothing may
        // be treated as already-in-cloud; every chunk re-uploads.
        let rep = sync_filesystem_with(&store, &cfg, "second passphrase", TEST_ITERS, &dir).unwrap();
        assert_eq!(rep.uploaded_chunks, 1);
        assert_eq!(rep.unchanged_files, 0);
        // Restore works with the new passphrase, not the old one.
        let dir2 = tempdir("pw-change-restore");
        let cfg2 = test_cfg(&dir2);
        restore_root(&store, &cfg2, &dir2, "second passphrase");
        assert_eq!(read(&dir2, "a.txt"), b"alpha");
        let dir3 = tempdir("pw-change-old");
        let cfg3 = test_cfg(&dir3);
        assert!(restore_filesystem_with(&store, &cfg3, "first passphrase", &dir3).is_err());
        assert!(!dir3.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
    }

    #[test]
    fn tampered_chunk_restore_skips_without_placing() {
        let dir = tempdir("tamper-file");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "a.txt", b"alpha");
        put(&dir, "b.txt", b"bravo");
        sync_root(&store, &cfg, &dir, "pw");
        let key = Manifest::file_chunk_key(&sha256_hex(b"alpha"), 0);
        store.corrupt(&key);
        let dir2 = tempdir("tamper-restore");
        let cfg2 = test_cfg(&dir2);
        // The tampered file is skipped (never placed); the intact one lands.
        let rep = restore_root(&store, &cfg2, &dir2, "pw");
        assert_eq!(rep.skipped_files, 1);
        assert!(!dir2.join("a.txt").exists());
        assert_eq!(read(&dir2, "b.txt"), b"bravo");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn auto_cleanup_after_sync_deletes_changed_and_deleted_file_orphans() {
        let dir = tempdir("auto-cleanup");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "a.txt", b"alpha-v1");
        put(&dir, "b.txt", b"bravo");
        put(&dir, "c.txt", b"charlie");
        let rep1 = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep1.cleanup_deleted_objects, 0);
        assert_eq!(rep1.cleanup_freed_bytes, 0);
        assert!(!rep1.cleanup_skipped);
        let old_a = Manifest::file_chunk_key(&sha256_hex(b"alpha-v1"), 0);
        let c_key = Manifest::file_chunk_key(&sha256_hex(b"charlie"), 0);
        assert!(store.has(&old_a) && store.has(&c_key));

        // Change a.txt and delete c.txt: both old chunks are orphaned by
        // the new manifest and the automatic cleanup deletes them.
        put(&dir, "a.txt", b"alpha-v2-longer");
        std::fs::remove_file(dir.join("c.txt")).unwrap();
        let rep2 = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep2.cleanup_deleted_objects, 2);
        assert!(!rep2.cleanup_skipped);
        assert!(!store.has(&old_a));
        assert!(!store.has(&c_key));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"alpha-v2-longer"), 0)));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"bravo"), 0)));
        assert!(store.has(MANIFEST_KEY));
        assert_eq!(manifest_paths(&cfg), ["/a.txt", "/b.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_ignores_exclude_os_dirs_and_own_metadata() {
        let dir = tempdir("default-ignores");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        // Files under every default-excluded directory.
        for p in [
            "usr/bin/sh",
            "bin/sh",
            "sbin/init",
            "lib/libc.so",
            "proc/self/status",
            "sys/kernel/x",
            "dev/null",
            "run/x.pid",
            "tmp/scratch",
            "var/run/x",
            "var/tmp/x",
            "var/cache/apt/x",
        ] {
            put(&dir, p, b"must not sync");
        }
        // y4y0-cloud's own metadata (pre-existing junk at the real paths).
        put(&dir, "home/user/y4y0-cloud/manifest.json", b"junk");
        put(&dir, "home/user/y4y0-cloud/state.txt", b"junk");
        put(&dir, "home/user/y4y0-cloud/session.txt", b"junk");
        put(&dir, "home/user/y4y0-cloud/config.txt", b"junk");
        put(&dir, "home/user/y4y0-cloud/snapshot.y4y0snap", b"junk");
        // Kept files.
        put(&dir, "etc/hosts", b"127.0.0.1 localhost");
        put(&dir, "home/user/keep.txt", b"keep me");
        put(&dir, "data/blob.bin", b"blob");
        put(&dir, "var/lib/kw/y4y0-cloud.log", b"log");

        sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(
            manifest_paths(&cfg),
            [
                "/data/blob.bin",
                "/etc/hosts",
                "/home/user/keep.txt",
                "/var/lib/kw/y4y0-cloud.log"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_ignore_file_is_honoured_with_negation() {
        let dir = tempdir("user-ignore");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "home/user/cache/big.bin", b"big");
        put(&dir, "home/user/cache/keep.txt", b"keep");
        put(&dir, "home/user/junk.log", b"junk");
        put(&dir, "home/user/keep.log", b"keep log");
        put(&dir, "home/user/notes.txt", b"notes");
        std::fs::write(
            &cfg.ignore_path,
            "# my ignores\n/home/user/cache/\n!/home/user/cache/keep.txt\n*.log\n!keep.log\n",
        )
        .unwrap();

        sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(
            manifest_paths(&cfg),
            [
                "/home/user/.y4y0ignore",
                "/home/user/cache/keep.txt",
                "/home/user/keep.log",
                "/home/user/notes.txt",
            ],
            "the ignore file itself syncs as a regular file; junk stays out"
        );

        // Restore honours the same set: the ignored files never arrive.
        let dir2 = tempdir("user-ignore-restore");
        let cfg2 = test_cfg(&dir2);
        restore_root(&store, &cfg2, &dir2, "pw");
        assert_eq!(read(&dir2, "home/user/cache/keep.txt"), b"keep");
        assert!(!dir2.join("home/user/cache/big.bin").exists());
        assert!(!dir2.join("home/user/junk.log").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_is_skipped_with_a_warning() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir("unreadable");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "ok.txt", b"ok");
        put(&dir, "secret.txt", b"secret");
        std::fs::set_permissions(
            dir.join("secret.txt"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.skipped_files, 1);
        assert_eq!(manifest_paths(&cfg), ["/ok.txt"]);
        assert!(rep.message("x").contains("1 file(s) skipped"), "{}", rep.message("x"));
        std::fs::set_permissions(
            dir.join("secret.txt"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        // Next sync picks it up.
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.skipped_files, 0);
        assert_eq!(manifest_paths(&cfg), ["/ok.txt", "/secret.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn default_ignored_unreadable_paths_produce_no_warnings() {
        // A guest-shaped tree whose root-only files and directories
        // cannot be read as the normal user: built-in defaults must
        // skip them silently (never attempted, no warning), while
        // ordinary files under /home and /data still sync.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir("root-only-defaults");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "home/user/notes.txt", b"notes");
        put(&dir, "data/blob.bin", b"blob");
        for rel in [
            "var/lib/dpkg/lock",
            "etc/shadow",
            "var/log/btmp",
            "data/distros/debian/upper/var/lib/dpkg/lock",
            "data/distros/debian/upper/etc/shadow",
        ] {
            put(&dir, rel, b"secret");
            std::fs::set_permissions(dir.join(rel), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        for rel in [
            "root",
            "etc/ssl/private",
            "data/distros/debian/work",
            "data/lost+found",
        ] {
            put(&dir, &format!("{rel}/inside.txt"), b"secret");
            std::fs::set_permissions(dir.join(rel), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.skipped_files, 0, "default-ignored paths must not warn");
        let paths = manifest_paths(&cfg);
        assert!(paths.contains(&"/home/user/notes.txt".to_string()), "{paths:?}");
        assert!(paths.contains(&"/data/blob.bin".to_string()), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.contains("shadow")
                || p.contains("dpkg/lock")
                || p.contains("/root/")
                || p.contains("lost+found")
                || p.contains("/work/")
                || p.contains("/private/")
                || p.contains("btmp")),
            "{paths:?}"
        );
        // Restore permissions so cleanup can remove the tree.
        for rel in [
            "var/lib/dpkg/lock",
            "etc/shadow",
            "var/log/btmp",
            "data/distros/debian/upper/var/lib/dpkg/lock",
            "data/distros/debian/upper/etc/shadow",
        ] {
            let _ = std::fs::set_permissions(
                dir.join(rel),
                std::fs::Permissions::from_mode(0o644),
            );
        }
        for rel in [
            "root",
            "etc/ssl/private",
            "data/distros/debian/work",
            "data/lost+found",
        ] {
            let _ = std::fs::set_permissions(
                dir.join(rel),
                std::fs::Permissions::from_mode(0o755),
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed_or_synced() {
        let dir = tempdir("symlinks");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        put(&dir, "real.txt", b"real");
        std::os::unix::fs::symlink("real.txt", dir.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(".", dir.join("loop")).unwrap();
        let rep = sync_root(&store, &cfg, &dir, "pw");
        assert_eq!(rep.total_files, 1);
        assert_eq!(manifest_paths(&cfg), ["/real.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_file_travels_as_a_file_and_as_the_mirror() {
        let dir = tempdir("settings-travel");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        let settings: &[u8] = b"{\"mem\":\"512\",\"distro\":\"alpine\"}";
        put(&dir, "home/user/.config/y4y0/settings.json", settings);
        put(&dir, "home/user/notes.txt", b"notes");
        sync_root(&store, &cfg, &dir, "pw");
        let local = Manifest::from_json(&std::fs::read(&cfg.manifest_path).unwrap()).unwrap();
        assert_eq!(local.settings, settings, "mirror carries the settings bytes");
        assert!(
            local.files.iter().any(|f| f.path == "/home/user/.config/y4y0/settings.json"),
            "settings also travel as a regular file"
        );

        let dir2 = tempdir("settings-restore");
        let cfg2 = test_cfg(&dir2);
        let rep = restore_root(&store, &cfg2, &dir2, "pw");
        assert!(!rep.settings_restored, "the file entry already placed it");
        assert_eq!(read(&dir2, "home/user/.config/y4y0/settings.json"), settings);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn settings_mirror_restores_when_the_file_was_not_synced() {
        // Snapshot-era shape: settings only in the manifest field.
        // Produced here by ignoring the settings file at sync time
        // (the mirror still reads it), then restoring without it.
        let dir = tempdir("settings-mirror");
        let cfg = test_cfg(&dir);
        let store = MemoryStore::new();
        let settings: &[u8] = b"{\"mem\":\"1024\"}";
        put(&dir, "home/user/.config/y4y0/settings.json", settings);
        put(&dir, "home/user/notes.txt", b"notes");
        std::fs::write(&cfg.ignore_path, "/home/user/.config/y4y0/settings.json\n").unwrap();
        sync_root(&store, &cfg, &dir, "pw");
        let local = Manifest::from_json(&std::fs::read(&cfg.manifest_path).unwrap()).unwrap();
        assert_eq!(local.settings, settings);
        assert!(
            !local.files.iter().any(|f| f.path.ends_with("settings.json")),
            "the ignored settings file has no file entry"
        );

        let dir2 = tempdir("settings-mirror-restore");
        let cfg2 = test_cfg(&dir2);
        let rep = restore_root(&store, &cfg2, &dir2, "pw");
        assert!(rep.settings_restored);
        assert_eq!(read(&dir2, "home/user/.config/y4y0/settings.json"), settings);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn restore_preserves_file_modes() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempdir("modes");
            let cfg = test_cfg(&dir);
            let store = MemoryStore::new();
            put(&dir, "script.sh", b"#!/bin/sh\n");
            std::fs::set_permissions(
                dir.join("script.sh"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            sync_root(&store, &cfg, &dir, "pw");
            let dir2 = tempdir("modes-restore");
            let cfg2 = test_cfg(&dir2);
            restore_root(&store, &cfg2, &dir2, "pw");
            let mode = std::fs::metadata(dir2.join("script.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o755);
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&dir2);
        }
    }
}
