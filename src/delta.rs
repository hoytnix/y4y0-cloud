// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Delta sync and restore over content-addressed chunks plus a manifest.
//!
//! Sync splits the snapshot's raw disk image into 1 MiB chunks, SHA-256
//! hashes each chunk, and uploads only chunks whose hash is absent from the
//! local manifest copy (known to already be in the cloud). Each chunk is
//! stored at `chunks/<sha256-hex>`; the encrypted manifest at
//! `manifest.enc` lists every hash in disk order plus the disk size, chunk
//! size, and page settings JSON. There is no whole-snapshot cloud object.
//!
//! Keys are derived once per sync with PBKDF2-HMAC-SHA256 (600,000
//! iterations), never per chunk: the manifest object uses a fresh salt per
//! sync (carried in its 61-byte header and repeated in the manifest JSON,
//! AAD = header, nonce counter reserved), while disk chunks use a stable
//! salt generated on first sync and carried in every manifest, with each
//! chunk's nonce counter derived from its own hash (AAD = hash). The stable
//! chunk key is what lets chunks uploaded by earlier syncs stay decryptable
//! when later syncs upload only the changed ones; a fresh key per sync
//! could not decrypt them. Restore reverses this, verifies every chunk's
//! hash, and installs the snapshot atomically (temp file, then rename).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::crypto::{
    build_header, chunk_nonce, decrypt_with_key, derive_key, encrypt_with_key, new_salt_and_nonce,
    parse_header, sha256_hex, Header, PBKDF2_ITERATIONS, HEADER_LEN as ENC_HEADER_LEN,
};
use crate::manifest::{Manifest, CHUNK_SIZE, MANIFEST_NONCE_COUNTER};
use crate::r2::ObjectStore;
use crate::snapshot::{
    chunk_count, disk_chunk_len, hash_disk_chunks, parse_snapshot, read_disk_chunk,
    write_snapshot_header,
};
use crate::util::{hex_decode, human_bytes, Res};

pub struct SyncReport {
    pub disk_size: u64,
    pub total_chunks: usize,
    pub uploaded_chunks: usize,
    /// Chunk positions whose hash was already known in the cloud.
    pub unchanged_chunks: usize,
    /// Ciphertext bytes uploaded (changed chunks plus the manifest object).
    pub bytes_uploaded: u64,
}

impl SyncReport {
    pub fn message(&self, bucket: &str) -> String {
        format!(
            "Synced to R2 bucket \"{bucket}\": uploaded {} of {} — {} of {} chunks unchanged ({} uploaded).",
            human_bytes(self.bytes_uploaded),
            human_bytes(self.disk_size),
            self.unchanged_chunks,
            self.total_chunks,
            self.uploaded_chunks
        )
    }
}

pub struct RestoreReport {
    pub snapshot_len: u64,
    pub disk_size: u64,
    pub total_chunks: usize,
}

impl RestoreReport {
    pub fn message(&self, bucket: &str) -> String {
        format!(
            "Restored {} snapshot from R2 bucket \"{bucket}\" ({} disk, {} chunks).",
            human_bytes(self.snapshot_len),
            human_bytes(self.disk_size),
            self.total_chunks
        )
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

/// The local plaintext manifest copy, if present and parseable. A missing or
/// corrupt copy means "nothing known in the cloud": sync re-uploads chunks,
/// which is wasteful but always safe.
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

/// Nonce counter for one chunk, derived from its own hash (first 8 digest
/// bytes) so the same chunk always gets the same nonce under the stable
/// chunk key, whatever sync uploads it and wherever it sits in the disk.
fn chunk_counter(hash: &str) -> u64 {
    let digest = hex_decode(hash).unwrap_or_default();
    let mut bytes = [0u8; 8];
    let take = digest.len().min(8);
    bytes[..take].copy_from_slice(&digest[..take]);
    u64::from_le_bytes(bytes)
}

/// Fingerprint of the chunk key (first 8 bytes of its SHA-256), stored in
/// the manifest so a passphrase change is detected at sync time.
fn key_check(chunk_key: &[u8; 32]) -> Vec<u8> {
    hex_decode(&sha256_hex(chunk_key)[..16]).unwrap_or_default()
}

/// Sync the local snapshot to the cloud, uploading only changed chunks.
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
    let hashes = hash_disk_chunks(&cfg.snapshot_path, &info, CHUNK_SIZE)?;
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
    // known and re-upload every chunk under the new key.
    let known: HashSet<String> = match &local {
        Some(m) if m.chunk_key_check == chunk_key_check => {
            m.chunks.iter().cloned().collect()
        }
        _ => HashSet::new(),
    };
    let unchanged_chunks = hashes.iter().filter(|h| known.contains(*h)).count();
    let mut first_index: HashMap<&str, u64> = HashMap::new();
    for (i, h) in hashes.iter().enumerate() {
        first_index.entry(h.as_str()).or_insert(i as u64);
    }

    // The manifest object itself gets a fresh salt per sync (its header
    // carries it, so restore can bootstrap), derived once like the chunk key.
    let (salt, base_nonce) = new_salt_and_nonce()?;
    let key = derive_key(passphrase, &salt, iterations);

    let mut uploaded_chunks = 0usize;
    let mut chunk_bytes_uploaded: u64 = 0;
    let mut seen: HashSet<&str> = HashSet::new();
    for hash in &hashes {
        if !seen.insert(hash.as_str()) || known.contains(hash) {
            continue;
        }
        let plain = read_disk_chunk(
            &cfg.snapshot_path,
            &info,
            first_index[hash.as_str()],
            CHUNK_SIZE,
        )?;
        if sha256_hex(&plain) != *hash {
            return Err(
                "the snapshot changed during sync; run sync again".to_string(),
            );
        }
        let nonce = chunk_nonce(&chunk_base_nonce, chunk_counter(hash));
        let ct = encrypt_with_key(&chunk_key, &nonce, hash.as_bytes(), &plain);
        store
            .put(&Manifest::chunk_key(hash), &ct)
            .map_err(|e| format!("cannot upload a disk chunk: {e}"))?;
        uploaded_chunks += 1;
        chunk_bytes_uploaded += ct.len() as u64;
    }

    let manifest = Manifest {
        salt,
        base_nonce,
        chunk_salt,
        chunk_base_nonce,
        chunk_key_check,
        iterations,
        chunk_size: CHUNK_SIZE,
        disk_size: info.disk_size,
        settings: info.settings.clone(),
        chunks: hashes.clone(),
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
        .put(&cfg.manifest_key, &manifest_obj)
        .map_err(|e| format!("cannot upload the manifest: {e}"))?;
    let bytes_uploaded = chunk_bytes_uploaded + manifest_obj.len() as u64;

    // Only now that the cloud manifest is in place: update the local copy.
    save_local_manifest(&cfg.manifest_path, &json)?;
    Ok(SyncReport {
        disk_size: info.disk_size,
        total_chunks: hashes.len(),
        uploaded_chunks,
        unchanged_chunks,
        bytes_uploaded,
    })
}

/// Download the cloud manifest and chunks, reassemble the snapshot, and
/// atomically replace the local snapshot file (temp file, rename on success;
/// any failure leaves the current snapshot untouched).
pub fn restore_snapshot(
    store: &dyn ObjectStore,
    cfg: &Config,
    passphrase: &str,
) -> Res<RestoreReport> {
    if passphrase.is_empty() {
        return Err("empty passphrase".into());
    }
    let obj = store
        .get(&cfg.manifest_key)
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
    let want_chunks = chunk_count(manifest.disk_size, manifest.chunk_size);
    if want_chunks as usize != manifest.chunks.len() {
        return Err("corrupt cloud manifest (chunk count does not match disk size)".into());
    }
    let chunk_key = derive_key(passphrase, &manifest.chunk_salt, manifest.iterations);
    if !manifest.chunk_key_check.is_empty() && manifest.chunk_key_check != key_check(&chunk_key) {
        return Err(
            "decryption failed: wrong passphrase or the cloud object is corrupted".into(),
        );
    }

    if let Some(parent) = cfg.snapshot_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let tmp_path = tmp_sibling(&cfg.snapshot_path);
    let assembled = restore_chunks(store, &manifest, &chunk_key, &tmp_path);
    let disk_size = match assembled {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    std::fs::rename(&tmp_path, &cfg.snapshot_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "cannot install restored snapshot at {}: {e}",
            cfg.snapshot_path.display()
        )
    })?;
    // The restored chunks are known to be in the cloud; remember them locally
    // so the next sync stays delta-sized. Best effort: the restore succeeded.
    if let Err(e) = save_local_manifest(&cfg.manifest_path, &json) {
        eprintln!("y4y0-cloud: warning: cannot save the local manifest: {e}");
    }
    Ok(RestoreReport {
        snapshot_len: 13 + manifest.settings.len() as u64 + disk_size,
        disk_size,
        total_chunks: manifest.chunks.len(),
    })
}

fn restore_chunks(
    store: &dyn ObjectStore,
    manifest: &Manifest,
    chunk_key: &[u8; 32],
    tmp_path: &Path,
) -> Res<u64> {
    let mut out = File::create(tmp_path)
        .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
    write_snapshot_header(&mut out, &manifest.settings)?;
    let mut total: u64 = 0;
    for (i, hash) in manifest.chunks.iter().enumerate() {
        let ct = store
            .get(&Manifest::chunk_key(hash))
            .map_err(|e| format!("cannot download disk chunk {}: {e}", i + 1))?;
        let nonce = chunk_nonce(&manifest.chunk_base_nonce, chunk_counter(hash));
        let plain = decrypt_with_key(chunk_key, &nonce, hash.as_bytes(), &ct)
            .map_err(|e| format!("cannot decrypt disk chunk {}: {e}", i + 1))?;
        let want = disk_chunk_len(manifest.disk_size, manifest.chunk_size, i as u64)?;
        if plain.len() as u64 != want {
            return Err(format!(
                "corrupt cloud chunk {} (size {} bytes, expected {want})",
                i + 1,
                plain.len()
            ));
        }
        if sha256_hex(&plain) != *hash {
            return Err(format!(
                "corrupt cloud chunk {} (hash mismatch)",
                i + 1
            ));
        }
        out.write_all(&plain)
            .map_err(|e| format!("cannot write the restored snapshot: {e}"))?;
        total += plain.len() as u64;
    }
    out.flush()
        .map_err(|e| format!("cannot finish the restored snapshot: {e}"))?;
    if total != manifest.disk_size {
        return Err("corrupt cloud manifest (disk size mismatch)".into());
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::MANIFEST_KEY;
    use crate::snapshot::build_snapshot_bytes;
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
            account_id: "test-account".to_string(),
            access_key_id: "test-key".to_string(),
            secret_access_key: "test-secret".to_string(),
            bucket: "y4y0-cloud".to_string(),
            region: "auto".to_string(),
            endpoint_base: "http://127.0.0.1:9".to_string(),
            object_key: "snapshot.enc".to_string(),
            manifest_key: MANIFEST_KEY.to_string(),
            snapshot_path: dir.join(snapshot_name),
            manifest_path: dir.join(manifest_name),
            config_path: dir.join("config.txt"),
            state_path: dir.join("state.txt"),
        }
    }

    fn filled(byte: u8) -> Vec<u8> {
        vec![byte; CHUNK_SIZE as usize]
    }

    fn write_snapshot(cfg: &Config, settings: &[u8], disk: &[u8]) {
        std::fs::write(&cfg.snapshot_path, build_snapshot_bytes(settings, disk)).unwrap();
    }

    fn concat(chunks: &[Vec<u8>]) -> Vec<u8> {
        chunks.iter().flat_map(|c| c.iter().copied()).collect()
    }

    // Low PBKDF2 iterations keep unit tests fast; production sync uses
    // PBKDF2_ITERATIONS (600,000) and restore reads the count from the
    // manifest header, so the test manifests stay honest.
    const TEST_ITERS: u32 = 1_000;

    #[test]
    fn two_syncs_upload_only_the_changed_chunk() {
        let dir = tempdir("two-sync");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        let settings = b"{\"distro\":\"alpine\",\"memory\":512}";
        write_snapshot(&cfg, settings, &concat(&[filled(1), filled(2), filled(3)]));

        let rep1 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep1.disk_size, 3 * CHUNK_SIZE);
        assert!(rep1.bytes_uploaded > 3 * CHUNK_SIZE);
        assert_eq!(rep1.total_chunks, 3);
        assert_eq!(rep1.uploaded_chunks, 3);
        assert_eq!(rep1.unchanged_chunks, 0);
        assert_eq!(store.put_count(), 4, "3 chunks + manifest");
        assert!(store.has(MANIFEST_KEY));
        assert!(!store.has("snapshot.enc"), "no whole-snapshot object");
        let local = Manifest::from_json(&std::fs::read(&cfg.manifest_path).unwrap()).unwrap();
        assert_eq!(local.chunks.len(), 3);
        assert_eq!(local.disk_size, 3 * CHUNK_SIZE);
        assert_eq!(local.settings, settings);

        // Change a few bytes in chunk 1 (the second chunk) only.
        let mut changed = filled(2);
        changed[10] = 9;
        changed[11] = 9;
        changed[12] = 9;
        write_snapshot(&cfg, settings, &concat(&[filled(1), changed.clone(), filled(3)]));
        let mark = store.put_count();
        let rep2 = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep2.uploaded_chunks, 1);
        assert_eq!(rep2.unchanged_chunks, 2);
        let new_puts = store.puts_since(mark);
        assert_eq!(new_puts.len(), 2, "one chunk + manifest: {new_puts:?}");
        assert_eq!(new_puts[0], Manifest::chunk_key(&sha256_hex(&changed)));
        assert_eq!(new_puts[1], MANIFEST_KEY);
        assert!(
            rep2.bytes_uploaded < 2 * CHUNK_SIZE,
            "second sync uploaded {} bytes",
            rep2.bytes_uploaded
        );
        assert!(
            rep2.message("y4y0-cloud").contains("2 of 3 chunks unchanged"),
            "{}",
            rep2.message("y4y0-cloud")
        );

        // Restore to a fresh path; byte-identical to the current snapshot.
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        let rep = restore_snapshot(&store, &cfg2, "pw").unwrap();
        assert_eq!(rep.total_chunks, 3);
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        assert!(cfg2.manifest_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchanged_second_sync_uploads_only_the_manifest() {
        let dir = tempdir("no-change");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &concat(&[filled(4), filled(5)]));
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        let mark = store.put_count();
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.uploaded_chunks, 0);
        assert_eq!(rep.unchanged_chunks, 2);
        assert_eq!(store.puts_since(mark), vec![MANIFEST_KEY.to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_chunks_upload_once_and_restore() {
        let dir = tempdir("dup");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &concat(&[filled(7), filled(7), filled(8)]));
        let rep = sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        assert_eq!(rep.total_chunks, 3);
        assert_eq!(rep.uploaded_chunks, 2);
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "pw").unwrap();
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_passphrase_restore_preserves_the_local_file() {
        let dir = tempdir("wrong-pw");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &filled(6));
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
    fn chunk_counter_is_stable_per_hash() {
        let a = sha256_hex(b"chunk a");
        let b = sha256_hex(b"chunk b");
        assert_eq!(chunk_counter(&a), chunk_counter(&a));
        assert_ne!(chunk_counter(&a), chunk_counter(&b));
    }

    #[test]
    fn passphrase_change_reuploads_every_chunk() {
        let dir = tempdir("pw-change");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &concat(&[filled(1), filled(2)]));
        sync_with_iterations(&store, &cfg, "first passphrase", TEST_ITERS).unwrap();
        // Same disk, new passphrase: the chunk key changes, so nothing may
        // be treated as already-in-cloud; all chunks re-upload.
        let rep = sync_with_iterations(&store, &cfg, "second passphrase", TEST_ITERS).unwrap();
        assert_eq!(rep.uploaded_chunks, 2);
        assert_eq!(rep.unchanged_chunks, 0);
        // Restore works with the new passphrase, not the old one.
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        restore_snapshot(&store, &cfg2, "second passphrase").unwrap();
        assert_eq!(
            std::fs::read(&cfg2.snapshot_path).unwrap(),
            std::fs::read(&cfg.snapshot_path).unwrap()
        );
        let cfg3 = test_cfg(&dir, "old-pw.y4y0snap", "old-pw-manifest.json");
        assert!(restore_snapshot(&store, &cfg3, "first passphrase").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_chunk_restore_fails_without_placing() {
        let dir = tempdir("tamper");
        let cfg = test_cfg(&dir, "snapshot.y4y0snap", "manifest.json");
        let store = MemoryStore::new();
        write_snapshot(&cfg, b"{}", &filled(6));
        sync_with_iterations(&store, &cfg, "pw", TEST_ITERS).unwrap();
        let key = Manifest::chunk_key(&sha256_hex(&filled(6)));
        store.corrupt(&key);
        let cfg2 = test_cfg(&dir, "restored.y4y0snap", "restored-manifest.json");
        assert!(restore_snapshot(&store, &cfg2, "pw").is_err());
        assert!(!cfg2.snapshot_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

