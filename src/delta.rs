// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! File-level sync and restore: one hash per file, upload only changed
//! files.
//!
//! Sync reads the file-level snapshot (`snapshot.rs`: settings plus
//! files), computes ONE SHA-256 per file over its whole contents, and
//! compares it with the local manifest from the last sync
//! (`manifest.json`). A file whose hash (and size) is already known is
//! skipped entirely. A new or changed file is split into fixed-size
//! transfer chunks (1 MiB, sized to fit the service's per-object cap)
//! and each chunk is uploaded at `files/<file-sha256-hex>/<index>`,
//! then the encrypted manifest at `manifest.enc` is uploaded and the
//! local manifest copy updated. Chunks are NOT hashed individually for
//! change detection and are NOT content-addressed by their own hash:
//! a chunk belongs to one file and is named by that file's single hash
//! plus its index. There is no whole-snapshot cloud object and no disk
//! image anywhere in this flow. Those are the client-visible keys: the
//! service stores them under `users/<username>/...` for the signed-in
//! account (see `service.rs`).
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
//! and installs the snapshot atomically (temp file, then rename; any
//! failure leaves the current snapshot untouched and places no files).

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::crypto::{
    build_header, chunk_nonce, decrypt_with_key, derive_key, encrypt_with_key, new_salt_and_nonce,
    parse_header, sha256_hex, Header, PBKDF2_ITERATIONS, HEADER_LEN as ENC_HEADER_LEN,
};
use crate::manifest::{FileEntry, Manifest, CHUNK_SIZE, MANIFEST_KEY, MANIFEST_NONCE_COUNTER};
use crate::service::ObjectStore;
use crate::snapshot::{
    chunk_count, file_chunk_len, hash_file, parse_snapshot, read_file_chunk,
    write_file_entry_header, write_snapshot_header,
};
use crate::util::{hex_decode, hex_encode, human_bytes, Res};

pub struct SyncReport {
    /// Sum of every file's size in the snapshot.
    pub total_bytes: u64,
    pub total_files: usize,
    /// Files whose chunks were uploaded this sync (new or changed).
    pub uploaded_files: usize,
    /// Files skipped because their single hash was already in the cloud.
    pub unchanged_files: usize,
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
        format!(
            "Synced via the y4y0 Cloud service ({who}): uploaded {} of {} — {} of {} files unchanged ({} uploaded, {} of {} chunks uploaded).{cleanup}",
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
    pub snapshot_len: u64,
    /// Sum of every restored file's size.
    pub total_bytes: u64,
    pub total_files: usize,
    pub total_chunks: usize,
}

impl RestoreReport {
    pub fn message(&self, who: &str) -> String {
        format!(
            "Restored {} snapshot via the y4y0 Cloud service ({who}) ({} files, {} bytes, {} chunks).",
            human_bytes(self.snapshot_len),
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
        .unwrap_or_else(|| "snapshot.y4y0snap".to_string());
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

/// Sync the local file-level snapshot to the cloud, uploading only the
/// files whose single hash differs from the last synced manifest.
pub fn sync_snapshot(store: &dyn ObjectStore, cfg: &Config, passphrase: &str) -> Res<SyncReport> {
    sync_with_iterations(store, cfg, passphrase, PBKDF2_ITERATIONS)
}

pub(crate) fn sync_with_iterations(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
    iterations: u32,
) -> Res<SyncReport> {
    if passphrase.is_empty() {
        return Err("empty passphrase".into());
    }
    let info = parse_snapshot(&cfg.snapshot_path)?;
    // One hash per file, computed over the whole file contents.
    let mut entries: Vec<FileEntry> = Vec::with_capacity(info.files.len());
    for f in &info.files {
        let sha256 = hash_file(&cfg.snapshot_path, f)?;
        entries.push(FileEntry {
            path: f.path.clone(),
            size: f.size,
            sha256,
            chunks: chunk_count(f.size, CHUNK_SIZE),
            chunk_size: CHUNK_SIZE,
            mode: f.mode,
        });
    }
    let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
    let total_chunks: usize = entries.iter().map(|e| e.chunks as usize).sum();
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

    let mut uploaded_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut uploaded_chunks = 0usize;
    let mut chunk_bytes_uploaded: u64 = 0;
    // Content uploaded earlier in this same sync (two files, one content):
    // their chunks under files/<hash>/<index> are already in the cloud.
    let mut uploaded_this_sync: HashSet<(String, u64)> = HashSet::new();
    for (snap_file, entry) in info.files.iter().zip(entries.iter()) {
        let identity = (entry.sha256.clone(), entry.size);
        if known.contains(&identity) || uploaded_this_sync.contains(&identity) {
            unchanged_files += 1;
            continue;
        }
        uploaded_files += 1;
        if entry.chunks > 0 {
            // Re-hash while reading the chunks for upload: if the snapshot
            // changed under us, the reassembled hash will not match the
            // file's single hash and sync aborts before the manifest.
            let mut hasher = Sha256::new();
            for index in 0..entry.chunks {
                let plain = read_file_chunk(&cfg.snapshot_path, snap_file, index, CHUNK_SIZE)?;
                hasher.update(&plain);
                let nonce = file_chunk_nonce(&chunk_base_nonce, &entry.sha256, index);
                let aad = Manifest::file_chunk_key(&entry.sha256, index);
                let ct = encrypt_with_key(&chunk_key, &nonce, aad.as_bytes(), &plain);
                store
                    .put(&aad, &ct)
                    .map_err(|e| format!("cannot upload a chunk of {}: {e}", entry.path))?;
                uploaded_chunks += 1;
                chunk_bytes_uploaded += ct.len() as u64;
            }
            if hex_encode(&hasher.finalize()) != entry.sha256 {
                return Err(
                    "the snapshot changed during sync; run sync again".to_string(),
                );
            }
        }
        uploaded_this_sync.insert(identity);
    }

    let manifest = Manifest {
        salt,
        base_nonce,
        chunk_salt,
        chunk_base_nonce,
        chunk_key_check,
        iterations,
        chunk_size: CHUNK_SIZE,
        settings: info.settings.clone(),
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
        total_chunks,
        uploaded_chunks,
        bytes_uploaded,
        cleanup_deleted_objects: cleanup.deleted_objects,
        cleanup_freed_bytes: cleanup.freed_bytes,
        cleanup_skipped: cleanup.skipped,
        cleanup_reason: cleanup.reason,
    })
}

/// Download the cloud manifest and each file's chunks, reassemble every
/// file (verifying its single SHA-256 and size), and atomically replace
/// the local snapshot (temp file, rename on success; any failure leaves
/// the current snapshot untouched and places no restored files).
pub fn restore_snapshot(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
) -> Res<RestoreReport> {
    let (manifest, json, chunk_key) = download_manifest(store, passphrase)?;

    if let Some(parent) = cfg.snapshot_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let tmp_path = tmp_sibling(&cfg.snapshot_path);
    let assembled = restore_files(store, &manifest, &chunk_key, &tmp_path);
    let total_bytes = match assembled {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    let snapshot_len = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
    std::fs::rename(&tmp_path, &cfg.snapshot_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "cannot install restored snapshot at {}: {e}",
            cfg.snapshot_path.display()
        )
    })?;
    // The restored files are known to be in the cloud; remember them locally
    // so the next sync stays delta-sized. Best effort: the restore succeeded.
    if let Err(e) = save_local_manifest(&cfg.manifest_path, &json) {
        eprintln!("y4y0-cloud: warning: cannot save the local manifest: {e}");
    }
    Ok(RestoreReport {
        snapshot_len,
        total_bytes,
        total_files: manifest.files.len(),
        total_chunks: manifest.files.iter().map(|f| f.chunks as usize).sum(),
    })
}

fn restore_files(
    store: &dyn ObjectStore,
    manifest: &Manifest,
    chunk_key: &[u8; 32],
    tmp_path: &Path,
) -> Res<u64> {
    let mut out = File::create(tmp_path)
        .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
    write_snapshot_header(&mut out, &manifest.settings)?;
    let mut total: u64 = 0;
    for entry in &manifest.files {
        write_file_entry_header(&mut out, &entry.path, entry.size, entry.mode)?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        for index in 0..entry.chunks {
            let key = Manifest::file_chunk_key(&entry.sha256, index);
            let ct = store
                .get(&key)
                .map_err(|e| {
                    format!(
                        "cannot download chunk {index} of {}: {e}",
                        entry.path
                    )
                })?;
            let nonce = file_chunk_nonce(&manifest.chunk_base_nonce, &entry.sha256, index);
            let plain = decrypt_with_key(chunk_key, &nonce, key.as_bytes(), &ct).map_err(|e| {
                format!("cannot decrypt chunk {index} of {}: {e}", entry.path)
            })?;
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
                .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
            written += plain.len() as u64;
        }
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
        total += written;
    }
    out.flush()
        .map_err(|e| format!("cannot finish the restored snapshot: {e}"))?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::ListedObject;
    use crate::snapshot::{build_snapshot_bytes, parse_snapshot, read_file_chunk};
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
        fn put(&self, key: &str, bytes: &[u8]) -> Res<()> {
            self.puts.lock().unwrap().push(key.to_string());
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), bytes.to_vec());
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

    fn test_cfg(dir: &Path, snapshot_name: &str, manifest_name: &str) -> Config {
        Config {
            service_url: "http://127.0.0.1:9".to_string(),
            snapshot_path: dir.join(snapshot_name),
            manifest_path: dir.join(manifest_name),
            config_path: dir.join("config.txt"),
            state_path: dir.join("state.txt"),
            session_path: dir.join("session.txt"),
        }
    }

    type Files<'a> = [(&'a str, Option<u32>, &'a [u8])];

    fn write_snapshot(cfg: &Config, settings: &[u8], files: &Files) {
        std::fs::write(&cfg.snapshot_path, build_snapshot_bytes(settings, files)).unwrap();
    }

    /// A file larger than one chunk: 2 full chunks + a 999-byte tail.
    fn big_file() -> Vec<u8> {
        (0..(2 * CHUNK_SIZE + 999)).map(|i| (i % 251) as u8).collect()
    }

    fn concat(chunks: &[Vec<u8>]) -> Vec<u8> {
        chunks.iter().flat_map(|c| c.iter().copied()).collect()
    }

    // Low PBKDF2 iterations keep unit tests fast; production sync uses
    // PBKDF2_ITERATIONS (600,000) and restore reads the count from the
    // manifest header, so the test manifests stay honest.
    const TEST_ITERS: u32 = 1_000;

    #[test]
    fn first_sync_then_changing_one_file_uploads_only_that_file() {
        let dir = tempdir("two-sync-files");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        let settings = b"{\"distro\":\"alpine\",\"memory\":512}";
        let big = big_file();
        let notes: &[u8] = b"hello notes";
        write_snapshot(
            &cfg,
            settings,
            &[
                ("home/user/notes.txt", Some(0o644), notes),
                ("data/big.bin", Some(0o600), &big),
                ("empty", None, b""),
            ],
        );

        let rep1 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep1.total_files, 3);
        assert_eq!(rep1.uploaded_files, 3);
        assert_eq!(rep1.unchanged_files, 0);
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
        assert_eq!(local.files[0].sha256, sha256_hex(notes));
        assert_eq!(local.files[0].mode, Some(0o644));
        assert_eq!(local.files[1].chunks, 3);
        assert_eq!(local.files[1].chunk_size, CHUNK_SIZE);
        assert_eq!(local.files[2].chunks, 0);
        assert_eq!(local.files[2].sha256, sha256_hex(b""));
        assert_eq!(local.settings, settings);

        // Change one small file only.
        let changed_notes: &[u8] = b"hello notes!";
        write_snapshot(
            &cfg,
            settings,
            &[
                ("home/user/notes.txt", Some(0o644), changed_notes),
                ("data/big.bin", Some(0o600), &big),
                ("empty", None, b""),
            ],
        );
        let mark = store.put_count();
        let rep2 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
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

        // Restore to a fresh path; the container is byte-identical and
        // each reassembled file verifies against its single hash.
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        let rep = restore_snapshot(&store, &cfg2, "pw").unwrap();
        assert_eq!(rep.total_files, 3);
        assert_eq!(rep.total_chunks, 4);
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        assert!(cfg2.manifest_path.exists());
        let restored = parse_snapshot(&cfg2.snapshot_path).unwrap();
        assert_eq!(hash_file(&cfg2.snapshot_path, &restored.files[1]).unwrap(), sha256_hex(&big));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchanged_second_sync_uploads_only_the_manifest() {
        let dir = tempdir("no-change-files");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(
            &cfg,
            b"{}",
            &[("a.txt", None, b"alpha"), ("b.txt", None, b"beta")],
        );
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        let mark = store.put_count();
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.uploaded_files, 0);
        assert_eq!(rep.unchanged_files, 2);
        assert_eq!(rep.uploaded_chunks, 0);
        assert_eq!(store.puts_since(mark), vec![MANIFEST_KEY.to_string()]);
        // A rename with identical contents also uploads no chunks: the
        // file hash already names the content in the cloud.
        write_snapshot(
            &cfg,
            b"{}",
            &[("renamed.txt", None, b"alpha"), ("b.txt", None, b"beta")],
        );
        let mark = store.put_count();
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.uploaded_chunks, 0);
        assert_eq!(store.puts_since(mark), vec![MANIFEST_KEY.to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_file_splits_and_reassembles_byte_identical() {
        let dir = tempdir("large-file");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        let big = big_file();
        write_snapshot(&cfg, b"{}", &[("big.bin", None, &big)]);
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.total_chunks, 3);
        assert_eq!(rep.uploaded_chunks, 3);
        for i in 0..3 {
            assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(&big), i)));
        }
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "pw").unwrap();
        let restored = parse_snapshot(&cfg2.snapshot_path).unwrap();
        assert_eq!(restored.files.len(), 1);
        assert_eq!(
            hash_file(&cfg2.snapshot_path, &restored.files[0]).unwrap(),
            sha256_hex(&big)
        );
        let parts: Vec<Vec<u8>> = (0..3)
            .map(|i| read_file_chunk(&cfg2.snapshot_path, &restored.files[0], i, CHUNK_SIZE).unwrap())
            .collect();
        assert_eq!(parts[2].len(), 999);
        assert_eq!(concat(&parts), big);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_files_upload_their_content_once() {
        let dir = tempdir("dup-files");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(
            &cfg,
            b"{}",
            &[("one.txt", None, b"same"), ("dir/two.txt", None, b"same")],
        );
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.total_files, 2);
        assert_eq!(rep.uploaded_files, 1);
        assert_eq!(rep.uploaded_chunks, 1);
        assert_eq!(store.put_count(), 2, "one chunk object + manifest");
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "pw").unwrap();
        let restored = parse_snapshot(&cfg2.snapshot_path).unwrap();
        assert_eq!(restored.files.len(), 2);
        for f in &restored.files {
            assert_eq!(hash_file(&cfg2.snapshot_path, f).unwrap(), sha256_hex(b"same"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_passphrase_restore_preserves_the_local_file() {
        let dir = tempdir("wrong-pw-files");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &[("a.txt", None, b"alpha")]);
        sync_with_iterations(&store, &cfg, "right", TEST_ITERS).unwrap();
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        std::fs::write(&cfg2.snapshot_path, b"sentinel").unwrap();
        let err = restore_snapshot(&store, &cfg2, "wrong")
            .err()
            .expect("restore with a wrong passphrase must fail");
        assert!(err.contains("wrong passphrase"), "got: {err}");
        assert_eq!(std::fs::read(&cfg2.snapshot_path).unwrap(), b"sentinel");
        let _ = std::fs::remove_dir_all(&dir);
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
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(
            &cfg,
            b"{}",
            &[("a.txt", None, b"alpha"), ("empty", None, b"")],
        );
        sync_with_iterations(&store, &cfg, "first passphrase", TEST_ITERS).unwrap();
        // Same files, new passphrase: the chunk key changes, so nothing may
        // be treated as already-in-cloud; every chunk re-uploads.
        let rep = sync_with_iterations(&store, &cfg, "second passphrase", TEST_ITERS).unwrap();
        assert_eq!(rep.uploaded_chunks, 1);
        assert_eq!(rep.unchanged_files, 0);
        // Restore works with the new passphrase, not the old one.
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "second passphrase").unwrap();
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        let cfg3 = test_cfg(&dir, "old-pw.y4y0snap", "old-pw-manifest.json");
        assert!(restore_snapshot(&store, &cfg3, "first passphrase").is_err());
        assert!(!cfg3.snapshot_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_chunk_restore_fails_without_placing() {
        let dir = tempdir("tamper-file");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &[("a.txt", None, b"alpha")]);
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        let key = Manifest::file_chunk_key(&sha256_hex(b"alpha"), 0);
        store.corrupt(&key);
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        assert!(restore_snapshot(&store, &cfg2, "pw").is_err());
        assert!(!cfg2.snapshot_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_cleanup_after_sync_deletes_changed_and_deleted_file_orphans() {
        let dir = tempdir("auto-cleanup");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(
            &cfg,
            b"{}",
            &[
                ("a.txt", None, b"alpha-v1"),
                ("b.txt", None, b"bravo"),
                ("c.txt", None, b"charlie"),
            ],
        );
        let rep1 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep1.cleanup_deleted_objects, 0);
        assert_eq!(rep1.cleanup_freed_bytes, 0);
        assert!(!rep1.cleanup_skipped);
        let old_a = Manifest::file_chunk_key(&sha256_hex(b"alpha-v1"), 0);
        let c_key = Manifest::file_chunk_key(&sha256_hex(b"charlie"), 0);
        assert!(store.has(&old_a) && store.has(&c_key));

        // Change a.txt and delete c.txt: both old chunks are orphaned by
        // the new manifest and the automatic cleanup must free them:
        // (8 + 16 tag) + (7 + 16 tag) = 47 ciphertext bytes.
        write_snapshot(
            &cfg,
            b"{}",
            &[("a.txt", None, b"alpha-v2-longer"), ("b.txt", None, b"bravo")],
        );
        let rep2 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep2.cleanup_deleted_objects, 2);
        assert_eq!(rep2.cleanup_freed_bytes, 47);
        assert!(!rep2.cleanup_skipped);
        assert!(
            rep2.message("y4y0-cloud")
                .contains("Cleanup freed 47 B from 2 orphaned objects"),
            "{}",
            rep2.message("y4y0-cloud")
        );
        assert!(!store.has(&old_a), "changed file's old chunk deleted");
        assert!(!store.has(&c_key), "deleted file's chunk deleted");
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"alpha-v2-longer"), 0)));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"bravo"), 0)));
        assert!(store.has(MANIFEST_KEY), "manifest itself is never deleted");

        // What cleanup kept is exactly what restore needs.
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "pw").unwrap();
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_cloud_deletes_only_unreferenced_objects() {
        let dir = tempdir("manual-cleanup");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(
            &cfg,
            b"{}",
            &[("a.txt", None, b"alpha"), ("b.txt", None, b"bravo")],
        );
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        // Planted orphans: a file chunk nothing references and a legacy
        // pre-file-level disk chunk.
        let orphan = Manifest::file_chunk_key(&sha256_hex(b"orphan"), 0);
        let legacy = format!("chunks/{}", sha256_hex(b"legacy"));
        store.put(&orphan, &vec![9u8; 100]).unwrap();
        store.put(&legacy, &vec![8u8; 12]).unwrap();

        let rep = cleanup_cloud(&store, "pw").unwrap();
        assert!(!rep.skipped);
        assert_eq!(rep.deleted_objects, 2);
        assert_eq!(rep.freed_bytes, 112);
        assert_eq!(rep.kept_objects, 3, "manifest + a chunk + b chunk");
        assert!(!store.has(&orphan) && !store.has(&legacy));
        assert!(store.has(MANIFEST_KEY));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"alpha"), 0)));
        assert!(store.has(&Manifest::file_chunk_key(&sha256_hex(b"bravo"), 0)));
        assert!(
            rep.message("y4y0-cloud").contains("freed 112 B from 2 orphaned objects"),
            "{}",
            rep.message("y4y0-cloud")
        );

        // Idempotent: a second sweep finds nothing to free.
        let rep2 = cleanup_cloud(&store, "pw").unwrap();
        assert_eq!(rep2.deleted_objects, 0);
        assert_eq!(rep2.freed_bytes, 0);
        assert_eq!(rep2.kept_objects, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_cloud_skips_without_deleting_when_manifest_unreadable() {
        let dir = tempdir("cleanup-skip");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &[("a.txt", None, b"alpha")]);
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        let orphan = Manifest::file_chunk_key(&sha256_hex(b"orphan"), 0);
        store.put(&orphan, &vec![9u8; 50]).unwrap();
        let before = store.objects.lock().unwrap().len();

        // Wrong passphrase: manifest cannot be decrypted, so cleanup
        // must delete nothing at all — not even the obvious orphan.
        let rep = cleanup_cloud(&store, "wrong passphrase").unwrap();
        assert!(rep.skipped);
        assert_eq!(rep.deleted_objects, 0);
        assert!(rep.reason.contains("cannot read the cloud manifest"), "{}", rep.reason);
        assert!(rep.reason.contains("wrong passphrase"), "{}", rep.reason);
        assert_eq!(store.objects.lock().unwrap().len(), before);
        assert!(store.has(&orphan));

        // No manifest at all (fresh account): also a safe skip.
        let empty = MemoryStore::new();
        empty.put(&orphan, &vec![9u8; 50]).unwrap();
        let rep = cleanup_cloud(&empty, "pw").unwrap();
        assert!(rep.skipped);
        assert_eq!(rep.deleted_objects, 0);
        assert!(rep.reason.contains("cannot download the cloud manifest"), "{}", rep.reason);
        assert!(empty.has(&orphan));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
