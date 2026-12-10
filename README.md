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

This app moves that snapshot file to and from the **y4y0 Cloud
service** (`~/Dev/y4y0-cloud-service`: a Cloudflare Worker with D1
accounts), encrypted with a passphrase you supply. You sign in with an
account username and password; the service holds the storage access
server-side through its R2 binding to the existing **private**
`y4y0-cloud` bucket, and mediates every object into your own prefix
(`users/<username>/…`) — this app holds no R2 credentials and never
talks to R2 directly. The cloud copy never holds the disk raw: only
ciphertext is uploaded, because the disk contains secrets (API keys,
config, models). Do not use the public `y4y0-mirror` release bucket
for this. The account password and the sync passphrase are different
secrets: the first signs you in, the second (known only to you)
encrypts the snapshot data; the service never sees it.

## Tray menu

Clicking the tray icon (a cloud glyph in the macOS menu bar) opens:

- `Last sync: … — <username>` — status line for the last successful
  sync/restore (or `never`), plus the signed-in account (or
  `not signed in`)
- `Sync to cloud` — delta sync: upload only the disk chunks that changed,
  then the manifest (the result reports bytes uploaded vs. disk size)
- `Restore from cloud` — download the manifest and its chunks, decrypt
  them, and replace the local snapshot for the page to import
- `Sign out` — revoke the session on the service and delete the local
  session token (the next sync prompts for sign-in again)
- `Quit y4y0 Cloud`

Sync actions are manual only. The first operation after launch (or
after sign-out/expiry) prompts for the account username and password;
an unused username creates its account on that first sign-in. While a
transfer runs, the status line shows progress (`Syncing to cloud…`);
failures appear as a dialog with the exact reason.

## Build

Requires Rust 1.92 or newer (for the `tray-icon` crate line used here).

```sh
cargo build --release
./target/release/y4y0-cloud        # tray app
```

The release profile is size-first (`opt-level = "z"`, fat LTO,
`panic = "abort"`, stripped, single codegen unit). The stripped binary is
914,384 bytes (893 KiB, under the 1 MiB budget): blocking I/O only, with `tray-icon`
(native tray + `muda` menus), `ureq` over the system TLS stack (no
`reqwest`, no Rustls/ring; the service API is HTTPS + Bearer token,
with the `native-tls` connector passed explicitly), hand-rolled JSON
(no serde, no async runtime, no AWS SDK, no request signing), and
`chacha20poly1305` + `sha2`/`hmac` for encryption.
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
./target/release/y4y0-cloud --check     # service sign-in state + settings, secrets hidden
./target/release/y4y0-cloud --login     # sign in now (stores the session token)
./target/release/y4y0-cloud --logout    # revoke the session and sign out
./target/release/y4y0-cloud --sync      # upload now
./target/release/y4y0-cloud --restore   # download now
./target/release/y4y0-cloud --help
```

## Sign in (accounts)

There is nothing to configure for storage access: the service URL has
a built-in default (the deployed service). Sign in with an account
username and password — in the tray, the first Sync/Restore after
launch prompts for them; in a terminal, `--login` does the same. Pick
any unused username (3–32 chars: a-z, 0-9, `-`, `_`) and a password:
if the username has no account yet, that first sign-in creates it.
Later operations reuse the stored session token (30-day expiry)
without prompting until it expires, is revoked, or you choose
**Sign out**.

The session token lives in `session.txt` next to `config.txt`
(`~/y4y0-cloud/` by default), written with mode 0600. It is covered by
this repo's `.gitignore`: never commit or share it — anyone holding it
can use your cloud prefix until it expires or you sign out. The
account password itself is never stored on this machine.

For scripts, provide the credentials through the environment instead
of the prompts (both variables together):

```sh
export Y4Y0_CLOUD_USERNAME=<username>
export Y4Y0_CLOUD_PASSWORD=<account-password>
```

Verify with `./target/release/y4y0-cloud --check` (exit 0 only when
signed in), then launch the tray app.

Optional settings (environment / config key / default; the config file
is `~/y4y0-cloud/config.txt` unless `Y4Y0_CLOUD_CONFIG` points
elsewhere):

| Setting | Env var(s) | Config key | Default |
| --- | --- | --- | --- |
| Service URL | `Y4Y0_CLOUD_SERVICE_URL` | `service_url` | `https://y4y0-cloud-service.michael-hoyt.workers.dev` |
| Snapshot file | `Y4Y0_SNAPSHOT_PATH`, `Y4Y0_CLOUD_SNAPSHOT_PATH` | `snapshot_path` | `~/y4y0-cloud/snapshot.y4y0snap` |
| Local manifest copy | `Y4Y0_CLOUD_MANIFEST_PATH` | `manifest_path` | `manifest.json` next to the snapshot |
| Config file | `Y4Y0_CLOUD_CONFIG` | — | `~/y4y0-cloud/config.txt` |
| Session file | `Y4Y0_CLOUD_SESSION_PATH` | — | `session.txt` next to the config file |

An old `config.txt` may still hold R2 keys (`account_id=`, …) from
before the service existed; they are ignored now, and the file can be
deleted or kept only for the settings above. The service itself is in
`~/Dev/y4y0-cloud-service` (Worker + D1; see its README for endpoints,
schema, and deploy steps).

Cloud layout (delta sync; there is no whole-snapshot cloud object).
The keys below are what this app sends to the service; the service
stores them under `users/<username>/…` for the signed-in account (so
the bucket holds `users/<username>/manifest.enc` and
`users/<username>/chunks/<sha256-hex>`), and a session token can only
ever reach its own prefix:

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
The separate account sign-in prompts for a username in a plain dialog
and the account password in a hidden one (for scripts,
`Y4Y0_CLOUD_USERNAME` and `Y4Y0_CLOUD_PASSWORD`, see *Sign in*).
A forgotten passphrase means the cloud copy is unrecoverable; that is
the point of client-side encryption.

## Verification done

- `cargo test` (34 tests): PBKDF2 against the RFC 7914 vector; SHA-256
  known vectors; snapshot parsing and chunk hashing/reading at chunk
  boundaries (short final chunk, empty disk, bad magic, truncation);
  manifest JSON roundtrips (settings with braces/quotes/whitespace,
  corrupt manifests) and content-addressed chunk keys; delta two-sync
  against an in-memory store (second sync uploads only the changed chunk
  object plus the manifest, no `snapshot.enc` ever written), unchanged
  re-sync, duplicate chunks, passphrase change, tampered chunk, and
  wrong-passphrase restore preserving the local file; UTC date math;
  service-URL normalization; session-file save/load/clear including the
  mode-0600 check on Unix; hand-rolled JSON escape/parse; and the
  service client against a loopback mock of the service API over real
  HTTP (register, login, wrong password 401, duplicate register 409,
  logout, first-sign-in auto-registration, stored-session reuse,
  bogus-token 401) with delta sync and restore through that mock. The
  old SigV4 tests are gone with request signing itself.
- Service suite in `~/Dev/y4y0-cloud-service` (`node --test`, 13 tests
  against in-memory D1/R2 fakes): PBKDF2 verify including the chained
  passes above the deployed 100,000-per-call cap; register, login
  (wrong password and unknown user both 401), logout revocation,
  expired sessions; 401 without a token; ciphertext roundtrip under
  `users/<username>/`; cross-user isolation (the other user's reads
  404 and writes stay in their own prefix); key allowlist; 4 MiB cap.
- End-to-end with the release binary against the deployed service and
  the real `y4y0-cloud` bucket (throwaway accounts, cleaned up
  afterwards with the bucket prefix and D1 rows verified deleted):
  `--check` reported not-signed-in (exit 1); `--login` created the
  account and stored a mode-0600 session; `--check` then reported
  signed-in (exit 0); first sync uploaded 3 chunks + manifest
  (2.0 MiB of a 2,109,497-byte disk); after changing 3 bytes in one
  chunk, the second sync uploaded only that chunk + manifest
  ("2 of 3 chunks unchanged (1 uploaded)"); restore after deleting the
  local snapshot and manifest reproduced the snapshot byte-identically
  (matching SHA-256); wrong-passphrase restore failed without placing
  a file; a second account's restore got a manifest 404 (prefix
  isolation); `--logout` removed the local session. A local
  `wrangler dev` smoke test (health/register/login/put/get/isolation)
  also passed — and live testing is what surfaced two bugs already
  fixed here: the deployed runtime caps PBKDF2 at 100,000 iterations
  per call (the service now chains passes to reach 600,000), and ureq
  needs the `native-tls` connector passed explicitly for HTTPS.
- Stripped release binary: 914,384 bytes, under 1 MiB (see build notes
  above; check with `stat -f%z target/release/y4y0-cloud` on macOS).

## Still open

- **Service accounts (v1 limits)**: the service is deployed and the
  live roundtrip above passed, so no R2 API token is needed any more
  (the old blocker — the wrangler OAuth login cannot create bucket
  tokens — is moot: the Worker reaches the bucket by binding). Still
  open on the service side: no password reset or account recovery,
  and no in-Worker rate limiting on `/auth/*` (see the service
  README's *Known limits*).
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
