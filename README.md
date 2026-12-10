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
- `Sync to cloud` — encrypt the current snapshot and upload it
- `Restore from cloud` — download the latest cloud copy, decrypt it, and
  replace the local snapshot for the page to import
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
878,272 bytes (858 KiB, under the 1 MiB budget): blocking I/O only, with `tray-icon`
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
   API token with **Object Read & Write** for it.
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
| Object key | `Y4Y0_CLOUD_OBJECT_KEY` | `object_key` | `snapshot.enc` |
| Snapshot file | `Y4Y0_SNAPSHOT_PATH`, `Y4Y0_CLOUD_SNAPSHOT_PATH` | `snapshot_path` | `~/y4y0-cloud/snapshot.y4y0snap` |
| Config file | `Y4Y0_CLOUD_CONFIG` | — | `~/y4y0-cloud/config.txt` |

A single cloud object (`snapshot.enc`) holds the latest copy; each sync
overwrites it. Restore replaces the local snapshot atomically (decrypt to
a `.tmp` file, rename on success), so a wrong passphrase or a truncated
download never clobbers your current snapshot.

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
13+N    rest  y4y0 data disk image bytes, to end of file
```

- Page **export** writes this file to the agreed snapshot path; the tray
  app's *Sync to cloud* then uploads it.
- Page **import** reads the snapshot the tray app restored to the same
  path and restores both the disk and the settings.
- The sync state (`last_sync`, `last_action`) lives in `state.txt` next to
  the snapshot and drives the tray status line. It is not part of the
  snapshot and is never uploaded.

## Encryption

Each upload generates a fresh random salt and nonce:

- Key: PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte key.
- Cipher: XChaCha20-Poly1305 over 1 MiB chunks (the 61-byte object header
  — magic, version, iterations, salt, nonce, plaintext length — is the
  AEAD additional data, so header tampering also fails decryption).
- Cloud object layout: `Y4Y0ENC1` header, then per chunk a big-endian
  u32 ciphertext length followed by ciphertext+tag. Streaming both ways,
  so multi-gigabyte disks are never loaded into memory.

Prompts: on macOS a hidden-input dialog (works when launched from
Finder); sync asks twice so a typo cannot lock the only cloud copy away.
For scripted CLI use, set `Y4Y0_CLOUD_PASSPHRASE` (or
`Y4Y0_PASSPHRASE`) — it is read from the environment only, never stored.
A forgotten passphrase means the cloud copy is unrecoverable; that is
the point of client-side encryption.

## Verification done

- `cargo test`: PBKDF2 against the RFC 7914 vector; SigV4 against the AWS
  documentation example signature; crypto roundtrips (empty, small, and
  multi-chunk) plus wrong-passphrase and tamper failures; UTC date math.
- End-to-end upload/download against a local mock S3 endpoint:
  SHA-256 checksum of the restored snapshot identical to the original,
  wrong-passphrase restore fails without touching the local file.
- Stripped release binary: under 1 MiB (see build notes above; check with
  `stat -f%z target/release/y4y0-cloud` on macOS).

## Still open

- **Live R2**: create the private bucket and token as above; no
  credentials were present when this was built, so the live cloud
  roundtrip is the remaining manual check.
- **Page companion**: export/import of the snapshot format above in the
  y4y0 page (separate piece, not in this repo).
- **Platforms**: macOS is the primary target (menu-bar tray via AppKit).
  Other platforms build and run the same sync logic with a polling loop
  where the native tray backend requires no run loop; treat them as
  best-effort.

## License

GPL-2.0-or-later, following the y4y0 convention for new files. See
[LICENSE](LICENSE). Copyright (C) 2026 Michael Hoyt.
