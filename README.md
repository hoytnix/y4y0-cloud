<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Michael Hoyt -->

# y4y0 Cloud

A plain Rust desktop app that lives in the system tray and manually syncs
your y4y0 state to the cloud. No Tauri, no webview, no JavaScript runtime,
no background or automatic sync: you click, it syncs.

The state that follows you between machines has two parts, both carried in
one snapshot file:

- the y4y0 data disk (the guest's ext4 disk image), and
- the page settings (the `kw.settings` JSON from localStorage: distro,
  memory, CPUs, network, display, sound).

This app moves that snapshot file to and from a separate **private**
Cloudflare R2 bucket, encrypted with a passphrase you supply. The cloud
copy never holds the disk raw: only ciphertext is uploaded, because the
disk contains secrets (API keys, config, models). Do not use the public
`y4y0-mirror` release bucket for this.

## Tray menu

Clicking the tray icon (a cloud glyph in the macOS menu bar) opens:

- `Last sync: …` — status line for the last successful sync/restore (or `never`)
- `Sync to cloud` — delta sync: upload only the disk chunks that changed,
  then the manifest (the result reports bytes uploaded vs. disk size)
- `Restore from cloud` — download the manifest and its chunks, decrypt
  them, and replace the local snapshot for the page to import
- `Quit y4y0 Cloud`

Sync actions are manual only. While a transfer runs, the status line shows
progress (`Syncing to cloud…`); failures appear as a dialog with the exact
reason, and a missing R2 configuration dialog lists what to set up.

## Build

Requires Rust 1.92 or newer (for the `tray-icon` crate line used here).

```sh
cargo build --release
./target/release/y4y0-cloud        # tray app
```

The release profile is size-first (`opt-level = "z"`, fat LTO,
`panic = "abort"`, stripped, single codegen unit). The stripped binary is
894,992 bytes (874 KiB, under the 1 MiB budget): blocking I/O only, with `tray-icon`
(native tray + `muda` menus), `ureq` over the system TLS stack (no
`reqwest`, no Rustls/ring), hand-rolled SigV4 signing for R2 (no AWS SDK,
no async runtime), and `chacha20poly1305` + `sha2`/`hmac` for encryption.
On macOS the app finishes launching `NSApplication` (accessory policy, no
Dock icon) and pumps the AppKit event queue (`nextEventMatchingMask`,
`sendEvent`, `updateWindows`) in 100 ms slices instead of pulling in a
windowing toolkit's event loop. Spinning the bare `NSRunLoop` alone is not
enough: status-item clicks are only delivered through the application event
queue, so with the bare run loop the icon showed but clicking it (left or
right) never opened the menu.

There are also terminal flags running the same operations (useful for
setup checks and scripts):

```sh
./target/release/y4y0-cloud --check     # resolved settings, secrets hidden
./target/release/y4y0-cloud --sync      # upload now
./target/release/y4y0-cloud --restore   # download now
./target/release/y4y0-cloud --help
```

## Configure R2 (manual, one time)

Credentials are never hardcoded or committed. Either export environment
variables before launching, or create `~/y4y0-cloud/config.txt` (keep it
`chmod 600`; it is covered by this repo's `.gitignore`).

1. In Cloudflare, create a **private** R2 bucket named `y4y0-cloud` and an
   API token with **Object Read & Write** for it. Creating that token via
   the Cloudflare API needs a login with token-creation permission (the
   wrangler OAuth login does not have it), so create the token in the
   dashboard (R2 → API tokens) scoped to this bucket.
2. Provide the three settings (environment shown; config file keys in
   parentheses):

   ```sh
   export R2_ACCOUNT_ID=<your-account-id>            # account_id=
   export R2_ACCESS_KEY_ID=<token-access-key-id>     # access_key_id=
   export R2_SECRET_ACCESS_KEY=<token-secret>        # secret_access_key=
   ```

   Or `~/y4y0-cloud/config.txt`:

   ```ini
   account_id=<your-account-id>
   access_key_id=<token-access-key-id>
   secret_access_key=<token-secret>
   ```

3. Verify with `./target/release/y4y0-cloud --check`, then launch the tray app.

Optional settings (environment / config key / default):

| Setting | Env var(s) | Config key | Default |
| --- | --- | --- | --- |
| Bucket | `R2_BUCKET`, `Y4Y0_CLOUD_BUCKET` | `bucket` | `y4y0-cloud` |
| Endpoint | `R2_ENDPOINT`, `Y4Y0_R2_ENDPOINT` | `endpoint` | `https://<account>.r2.cloudflarestorage.com` |
| Region (SigV4) | `R2_REGION` | `region` | `auto` |
| Manifest key (cloud) | `Y4Y0_CLOUD_MANIFEST_KEY` | `manifest_key` | `manifest.enc` |
| Snapshot file | `Y4Y0_SNAPSHOT_PATH`, `Y4Y0_CLOUD_SNAPSHOT_PATH` | `snapshot_path` | `~/y4y0-cloud/snapshot.y4y0snap` |
| Local manifest copy | `Y4Y0_CLOUD_MANIFEST_PATH` | `manifest_path` | `manifest.json` next to the snapshot |
| Config file | `Y4Y0_CLOUD_CONFIG` | — | `~/y4y0-cloud/config.txt` |

Cloud layout (delta sync; there is no whole-snapshot cloud object):

- `chunks/<sha256-hex>` — one encrypted object per distinct 1 MiB disk
  chunk, content-addressed by the chunk's SHA-256 hash.
- `manifest.enc` — the encrypted manifest: every chunk hash in disk order,
  plus disk size, chunk size (1 MiB), and the page settings JSON.

Each sync re-hashes the raw disk, uploads only chunks whose hash is absent
from the local manifest copy (already known to be in the cloud), then
uploads the new manifest and updates the local copy (`manifest.json` next
to the snapshot). Restore downloads the manifest and all its chunks,
verifies each chunk hash, reassembles disk + settings, and replaces the
local snapshot atomically (decrypt to a `.tmp` file, rename on success),
so a wrong passphrase or a truncated download never clobbers your current
snapshot. The sync result reports the saving, e.g. "uploaded 1.0 MiB of
1.0 GiB — 1023 of 1024 chunks unchanged (1 uploaded)".

## Snapshot file: page companion spec

This app treats the snapshot as an opaque file. Producing and consuming it
is the page-side companion piece (not in this repo). The agreed format:

```
offset  size  contents
0       8     magic "Y4Y0SNAP"
8       1     version (1)
9       4     settings length in bytes, big-endian u32
13      N     page settings JSON (the localStorage kw.settings export:
              distro, memory, CPUs, net, display, sound)
13+N    rest  y4y0 data disk image bytes (RAW, uncompressed), to end of file
```

The disk portion must be the raw image, never a gzip stream: gzip shifts
every byte after an early change, so chunk hashes would all change and
delta sync would save nothing. (The page's current Export downloads a
`.gz` image; the page companion must produce this raw `.y4y0snap` format
instead — see *Still open*.)

- Page **export** writes this file to the agreed snapshot path; the tray
  app's *Sync to cloud* then delta-syncs it.
- Page **import** reads the snapshot the tray app restored to the same
  path and restores both the disk and the settings.
- The sync state (`last_sync`, `last_action`) lives in `state.txt` next to
  the snapshot and drives the tray status line. It is not part of the
  snapshot and is never uploaded. The local manifest copy (`manifest.json`,
  plaintext JSON) also lives next to the snapshot; its encrypted form is
  the cloud `manifest.enc` object.

## Encryption

Keys are derived with PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte key —
once per sync for each key below, never per chunk — and objects are
XChaCha20-Poly1305 ciphertext+tag:

- Manifest object: a fresh salt and base nonce per sync, carried in its
  61-byte `Y4Y0ENC1` header (magic, version, iterations, salt, nonce,
  plaintext length — the header is the AEAD additional data, so header
  tampering also fails decryption), followed by the ciphertext of the
  manifest JSON. The salt and base nonce repeat inside the JSON
  (`salt_hex`, `nonce_hex`) so restore can re-derive the manifest key.
- Disk chunks: a separate stable salt/base nonce generated on the first
  sync and carried in every manifest (`chunk_salt_hex`,
  `chunk_base_nonce_hex`). Each chunk's nonce reuses the chunk-nonce
  pattern with a counter derived from the chunk's own hash, and the hash
  is the AAD. Stability is what lets chunks uploaded by earlier syncs
  stay decryptable when a later sync uploads only the changed ones; a
  fresh key per sync could not decrypt them. A key fingerprint in the
  manifest (`chunk_key_check_hex`) makes a passphrase change re-upload
  every chunk under the new key.

Chunk and manifest objects are handled one at a time (at most one 1 MiB
chunk in memory), so multi-gigabyte disks are never loaded whole.

Prompts: on macOS a hidden-input dialog (works when launched from
Finder); sync asks twice so a typo cannot lock the only cloud copy away.
For scripted CLI use, set `Y4Y0_CLOUD_PASSPHRASE` (or
`Y4Y0_PASSPHRASE`) — it is read from the environment only, never stored.
A forgotten passphrase means the cloud copy is unrecoverable; that is
the point of client-side encryption.

## Verification done

- `cargo test` (32 tests): PBKDF2 against the RFC 7914 vector; SigV4
  against the AWS documentation example signature; SHA-256 known vectors;
  snapshot parsing and chunk hashing/reading at chunk boundaries (short
  final chunk, empty disk, bad magic, truncation); manifest JSON
  roundtrips (settings with braces/quotes/whitespace, corrupt manifests)
  and content-addressed chunk keys; delta two-sync against an in-memory
  store (second sync uploads only the changed chunk object plus the
  manifest, no `snapshot.enc` ever written), unchanged re-sync,
  duplicate chunks, passphrase change, tampered chunk, and
  wrong-passphrase restore preserving the local file; UTC date math.
- End-to-end delta roundtrip of the release binary against a local mock
  S3 endpoint: first sync uploaded 3 chunk objects + `manifest.enc`;
  after changing 3 bytes in one chunk, the second sync uploaded only
  that chunk object + manifest (1,049,421 bytes of a 2,109,497-byte
  disk); restore after deleting the local snapshot and manifest
  reproduced the snapshot byte-identically (matching SHA-256);
  wrong-passphrase restore failed without touching the local file.
- Stripped release binary: 894,992 bytes, under 1 MiB (see build notes
  above; check with `stat -f%z target/release/y4y0-cloud` on macOS).

## Still open

- **Live R2 token**: the private `y4y0-cloud` bucket exists (created via
  wrangler), but creating its API token through the Cloudflare API failed
  with `9109: Unauthorized to access requested resource` — the wrangler
  OAuth login lacks token-creation permission. Create an Object Read &
  Write token for the bucket in the dashboard, put its credentials in
  `~/y4y0-cloud/config.txt` (chmod 600), then run `--check` and a
  synthetic-snapshot `--sync`/`--restore` to prove the live roundtrip.
- **Page companion**: export/import of the raw `.y4y0snap` format above
  in the y4y0 page (separate piece, not in this repo). The page must
  produce the raw disk image, not the current gzip Export, or delta
  sync cannot work.
- **Platforms**: macOS is the primary target (menu-bar tray via AppKit).
  Other platforms build and run the same sync logic with a polling loop
  where the native tray backend requires no run loop; treat them as
  best-effort.

## License

GPL-2.0-or-later, following the y4y0 convention for new files. See
[LICENSE](LICENSE). Copyright (C) 2026 Michael Hoyt.
