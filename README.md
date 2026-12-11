<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Michael Hoyt -->

# y4y0 Cloud

A plain Rust desktop app that lives in the system tray and manually syncs
your y4y0 state to the cloud. No Tauri, no webview, no JavaScript runtime,
no background or automatic sync: you click, it syncs.

The app runs **inside the guest**, so it syncs the live filesystem
directly — there is no snapshot file and no page export/import step.
`--sync` walks every file under `/` (minus the ignore rules, see
*Ignore file* below), and `--restore` writes the files back to their
paths. The page settings (`kw.settings` from localStorage: distro,
memory, CPUs, network, display, sound) travel as an ordinary file in
that walk (see *Page settings* below).

Sync is file-level: the app computes one SHA-256 hash per file and uploads
only the files whose hash changed. A large file may be split into chunks
for transfer and storage, but chunks are not individually hashed for
change detection — there is one hash per file. The app does not parse
ext4 and does not rebuild disk images; it reads and writes the guest's
own files in place.

This app moves those files to and from the **y4y0 Cloud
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
encrypts the synced data; the service never sees it.

## Tray menu

Clicking the tray icon (a cloud glyph in the macOS menu bar) opens:

- `Last sync: … — <username>` — status line for the last successful
  sync/restore (or `never`), plus the signed-in account (or
  `not signed in`)
- `Sync to cloud` — file-level delta sync: upload only the files whose
  single hash changed (split into chunks for transfer), then the manifest
  (the result reports bytes uploaded vs. total file size)
- `Restore from cloud` — download the manifest and each file's chunks,
  decrypt and reassemble them (verifying each file's single hash), and
  write the files directly back to their paths on the filesystem
- `Clean up cloud storage` — delete cloud objects the current manifest
  no longer references (orphaned old chunks), freeing quota; also runs
  automatically right after each successful sync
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
947,680 bytes (925 KiB, under the 1 MiB budget): blocking I/O only, with `tray-icon`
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
./target/release/y4y0-cloud --cleanup   # delete orphaned cloud objects now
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

Inside a y4y0 guest (the page's Debian/Alpine, where the first-launch
script installs this app), the built-in default service URL is the
plain-HTTP form of the same service,
`http://y4y0-cloud-service.michael-hoyt.workers.dev`. The guest's
network path (the Wisp Worker) cannot open TCP to the
Cloudflare-hosted service, so the page answers that host name itself
and proxies the requests over HTTPS to the real service: the
plain-HTTP leg ends at the page inside your own browser/guest, the
page-to-service leg is HTTPS, and sync bodies stay ciphertext. (The
service sends no CORS headers, which is why the page server proxies
it instead of fetching it directly.) An explicit
`Y4Y0_CLOUD_SERVICE_URL` or `service_url=` overrides the default
everywhere, guest included; on a host the default stays HTTPS.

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
| Local manifest copy | `Y4Y0_CLOUD_MANIFEST_PATH` | `manifest_path` | `~/y4y0-cloud/manifest.json` |
| Ignore file | `Y4Y0_CLOUD_IGNORE_PATH` | — | `~/.y4y0ignore` |
| Page settings file | `Y4Y0_CLOUD_SETTINGS_PATH` | — | `~/.config/y4y0/settings.json` |
| Config file | `Y4Y0_CLOUD_CONFIG` | — | `~/y4y0-cloud/config.txt` |
| Session file | `Y4Y0_CLOUD_SESSION_PATH` | — | `session.txt` next to the config file |

An old `config.txt` may still hold R2 keys (`account_id=`, …) from
before the service existed; they are ignored now, and the file can be
deleted or kept only for the settings above. The service itself is in
`~/Dev/y4y0-cloud-service` (Worker + D1; see its README for endpoints,
schema, and deploy steps).

Cloud layout (file-level delta sync; there is no whole-snapshot cloud
object and no disk image). The keys below are what this app sends to the
service; the service stores them under `users/<username>/…` for the
signed-in account (so the bucket holds `users/<username>/manifest.enc`
and `users/<username>/files/<file-sha256-hex>/<index>`), and a session
token can only ever reach its own prefix:

- `files/<file-sha256-hex>/<index>` — one encrypted transfer chunk of one
  file. `<file-sha256-hex>` is the file's single SHA-256 hash (of the
  whole file, from the manifest) and `<index>` is the decimal chunk index
  (0, 1, 2, …). Chunks are sequential fixed-size (1 MiB) pieces of the
  file; the last chunk may be smaller. They are not content-addressed by
  their own hash — a chunk belongs to one file and is named by that
  file's hash plus its index (files with different hashes never share a
  chunk object, even when chunk bytes coincide). An empty file
  has zero chunks and therefore no objects.
- `manifest.enc` — the encrypted manifest: one entry per file (absolute
  guest path, size, the file's single SHA-256, chunk count, chunk size,
  and mode), plus the global chunk size and a mirror of the page
  settings JSON. See *Manifest* below for the exact manifest JSON.

Each sync walks the filesystem, computes every file's one SHA-256,
uploads the chunks of only the files whose hash is absent from the
local manifest copy (already known to be in the cloud — including a
renamed file with identical contents, and a second file with identical
contents), then uploads the new manifest, updates the local copy
(`~/y4y0-cloud/manifest.json`), and deletes cloud objects the new
manifest no longer references (files that changed or were deleted).
A mode-only or settings-only change uploads no file chunks except the
settings file's own chunk when it changed, only the manifest. Restore
downloads the manifest and, for each file, its chunks by file hash +
index in order, concatenates them, verifies the reassembled file's
SHA-256 matches the manifest's single hash and its size, and writes
the file directly to its guest path (a hidden temp file in the same
directory, renamed on success). A file that cannot be written — for
example a root-owned OS-image path when restore runs as the guest
user, whose copy already matches the image — is skipped with a
warning and the restore continues with the remaining files; run
`doas y4y0-cloud --restore` to write root-owned paths too. The sync
result reports the saving, e.g. "uploaded 12 KiB
of 1.0 GiB — 41 of 42 files unchanged (1 uploaded, 1 of 57 chunks
uploaded)". Unreadable files (and files that change while uploading)
are skipped with a plain warning on stderr instead of failing the
sync; the result line counts them.

After each successful sync (and on demand via the tray's *Clean up cloud
storage* or `--cleanup`), the app garbage-collects: it lists the user's
cloud objects (`GET /objects` on the service, paginated), reads the
current manifest, and DELETEs every object the manifest does not
reference — old chunks of changed files and chunks of deleted files —
reporting how many objects and bytes were freed. The manifest itself
and every referenced chunk are always kept, and if the manifest cannot
be read (for example a wrong passphrase) cleanup deletes nothing and
reports that it skipped. Freed objects stop counting toward the 11 GB
quota immediately (the service subtracts each delete from its usage
record).

## Syncing the filesystem directly

The app runs inside the guest, so sync needs no snapshot file and no
page export step: `y4y0-cloud --sync` in a guest terminal walks the
live filesystem under `/` recursively (minus the ignore rules below),
hashes every regular file, uploads the changed files' chunks, and
updates the local manifest at `~/y4y0-cloud/manifest.json` (the last
synced state). `--restore` downloads the manifest and chunks and
writes every file back to its guest path, verifying size and SHA-256
as it goes. Symlinks are not followed or synced (their targets sync at
their real paths); directories that cannot be listed and files that
cannot be read are skipped with a warning, never a failed sync.

Because the whole guest filesystem is small (tens of MiB), every file
participates — there is no include list to maintain. The defaults in
the next section keep the read-only OS image, the virtual
filesystems, the ephemeral tmpfs directories, and y4y0-cloud's own
metadata out of the walk.

## Ignore file (`~/.y4y0ignore`)

Sync excludes paths matching the ignore rules: built-in defaults,
plus the user's `~/.y4y0ignore` (override the path with
`Y4Y0_CLOUD_IGNORE_PATH`). A missing ignore file means defaults only.
Patterns are matched against guest absolute paths, `.gitignore`-style:

- one pattern per line; blank lines and `#` comments are ignored;
  trailing whitespace is trimmed;
- `pattern` ignores matching files and directories (and everything
  under a matched directory);
- `pattern/` matches directories only (and therefore everything under
  them);
- `!pattern` re-includes: a later negation overrides an earlier
  ignore, including a built-in default. `\!` and `\#` at the start
  of a line are literal;
- a pattern with no `/` (other than a trailing one) matches the file
  or directory name at any depth: `*.log` ignores every `*.log` file
  anywhere;
- a pattern with a `/` is anchored at the filesystem root and matched
  against the whole absolute path; a leading `/` is optional
  (`home/user/cache/` means `/home/user/cache/`);
- globs: `*` matches any run of characters except `/`; `?` matches
  one character except `/`; `**` as a whole path segment matches any
  number of path segments (including zero), so `a/**/b` matches
  `a/b`, `a/x/b` and `a/x/y/b`, and a trailing `/**` matches
  everything under a directory. Character classes (`[...]`) are not
  supported and match literally.

When several patterns match, the last one wins (built-in defaults
first, then the user file top to bottom). Examples:

```gitignore
# everything under ~/cache except one file I care about
/home/user/cache/
!/home/user/cache/keep.txt

# junk everywhere, but keep the logs in one place
*.log
!/home/user/logs/*.log
```

Built-in defaults (always applied unless a `!` negation in the user
file overrides them): the read-only OS image directories `/usr`,
`/bin`, `/sbin`, `/lib`; the virtual filesystems `/proc`, `/sys`,
`/dev`; the ephemeral tmpfs dirs `/run`, `/tmp`, `/var/run`,
`/var/tmp`, `/var/cache`; root-only system files the normal user
cannot read — package locks (`lock`, `lock-frontend`,
`triggers/Lock`, `.pwd.lock`), `/etc/shadow`, `/etc/gshadow`,
`/etc/passwd-`, `/etc/security/opasswd`, `/etc/sudoers`,
`/etc/sudoers.d/`, `/etc/ssl/private/`, the debconf passwords file
under `/var/cache/debconf/` — plus the whole `/var/log/` tree and
`/root/`; the same files in a distro overlay upper layer under
`/data/distros/*/upper/`; overlayfs internals
(`/data/distros/*/work/`, `/data/lost+found`); and y4y0-cloud's own
metadata (`~/y4y0-cloud/manifest.json`, `state.txt`, `session.txt`,
`config.txt`, and the legacy snapshot-file location), so a sync never
uploads its own metadata. Note `/home/user/.y4y0ignore` itself is not
ignored: it syncs as a regular file, so your ignore rules travel with
the sync.

## Page settings

The page settings (`kw.settings` in localStorage) travel with the
sync as a regular file at `~/.config/y4y0/settings.json` in the guest
(override with `Y4Y0_CLOUD_SETTINGS_PATH`):

- the **page writes** the settings JSON to that guest file whenever
  the settings change while the guest is running (and once after
  boot, so the file is current for the next sync);
- **y4y0-cloud syncs** that file like any other file under `/`, and
  also mirrors its bytes into the manifest `settings` field;
- **on restore**, y4y0-cloud writes the file back like any other (a
  manifest that carries settings only in the mirror field — the
  snapshot-era shape — has the mirror written to the settings file);
- the **page reads** the guest file after boot and adopts it into
  localStorage when it differs (for example after a restore in the
  guest), so the restored settings apply from the next boot.

localStorage stays authoritative inside the page itself; the guest
file is the travelling copy. Changing settings and immediately
running `--sync` is fine because the page's write to the guest file
happens as part of the settings change.

### Manifest (cloud `manifest.enc` plaintext; local copy `manifest.json`)

One JSON object (version 2). Every file entry carries exactly one
hash — the SHA-256 of the whole file contents:

```json
{"version":2,"salt_hex":"…","nonce_hex":"…",
 "chunk_salt_hex":"…","chunk_base_nonce_hex":"…",
 "chunk_key_check_hex":"…","iterations":600000,"chunk_size":1048576,
 "files":[{"path":"/home/user/notes.txt","size":123,
            "sha256":"<64 lowercase hex, whole file>",
            "chunks":1,"chunk_size":1048576,"mode":420}],
 "settings":{…page settings…},"settings_hex":"<same settings bytes, hex>"}
```

- `path` — the file's absolute guest path; `size` — bytes;
  `sha256` — the file's single hash; `chunks` — number of transfer
  chunks, `ceil(size / chunk_size)` (0 for an empty file);
  `chunk_size` — 1048576 (1 MiB, sized to fit the service's 4 MiB
  per-object cap); `mode` — permission bits (decimal; 420 = 0o644) or
  `null` where unavailable. Manifests from the snapshot-file era
  carry relative paths (no leading `/`); restore still accepts those,
  reading them as `/` + path.
- The top-level crypto fields (`salt_hex`, `nonce_hex`,
  `chunk_salt_hex`, `chunk_base_nonce_hex`, `chunk_key_check_hex`,
  `iterations`) are the app's encryption bookkeeping (see
  *Encryption*); `settings` mirrors the settings file's bytes (see
  *Page settings*) and `settings_hex` the same bytes hex-encoded.
- The sync state (`last_sync`, `last_action`) lives in `state.txt`
  next to the config file and drives the tray status line. It is not
  synced. The local manifest copy (`~/y4y0-cloud/manifest.json`,
  plaintext JSON) exists only on this machine; its encrypted form is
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
- File chunks: a separate stable salt/base nonce generated on the first
  sync and carried in every manifest (`chunk_salt_hex`,
  `chunk_base_nonce_hex`). Each chunk's nonce is derived from its file's
  single hash plus the chunk index (SHA-256 of a domain string, the file
  hash digest, and the index, XORed into the base nonce), and the chunk
  key `files/<file-sha256>/<index>` is the AAD, so chunks cannot be
  swapped between files or positions. Stability is what lets chunks
  uploaded by earlier syncs stay decryptable when a later sync uploads
  only the changed files; a fresh key per sync could not decrypt them.
  A key fingerprint in the manifest (`chunk_key_check_hex`) makes a
  passphrase change re-upload every file chunk under the new key.

Chunk and manifest objects are handled one at a time (at most one 1 MiB
file chunk in memory; file hashing streams), so large files are never
loaded whole.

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

- `cargo test` (58 tests): PBKDF2 against the RFC 7914 vector; SHA-256
  known vectors; the ignore matcher (built-in defaults excluding the OS
  image dirs, virtual filesystems, tmpfs dirs, and y4y0-cloud's own
  metadata; directory exclusion, `*`/`**`/`?` globs, basename vs
  anchored patterns, `!` negation overriding defaults, last-match-wins,
  walk pruning decisions); manifest JSON roundtrips (settings with
  braces/quotes/whitespace, quoted/unicode paths, corrupt manifests,
  legacy relative paths, one hash per file) and
  `files/<file-hash>/<index>` keys; direct-filesystem two-sync against
  an in-memory store (first sync uploads every file's chunks +
  manifest; changing one file uploads only that file's chunks plus the
  manifest, no `snapshot.enc` and no `chunks/` object ever written; no
  snapshot file anywhere), unchanged re-sync (manifest only, including
  after a rename), identical files, a file larger than one chunk
  splitting into 3 chunks and reassembling byte-identical at its guest
  path with its single SHA-256 verified, passphrase change, tampered
  chunk skipped without placing, wrong-passphrase restore preserving
  the local file, default-excluded OS/metadata paths absent from the
  manifest, a user `~/.y4y0ignore` honoured (directory exclusion +
  negation), an unreadable file skipped with a warning, symlinks
  skipped, file modes restored, and the page settings file travelling
  both as a regular file and as the manifest mirror (including mirror
  restore when the file itself was not synced); UTC date math;
  service-URL normalization; session-file save/load/clear including the
  mode-0600 check on Unix; hand-rolled JSON escape/parse; and the
  service client against a loopback mock of the service API over real
  HTTP (register, login, wrong password 401, duplicate register 409,
  logout, first-sign-in auto-registration, stored-session reuse,
  bogus-token 401, and a 413 storage-quota rejection reported as a
  storage-limit error) with delta sync and restore through that mock. The
  old SigV4 tests are gone with request signing itself.
- Service suite in `~/Dev/y4y0-cloud-service` (`node --test`, 19 tests
  against in-memory D1/R2 fakes): PBKDF2 verify including the chained
  passes above the deployed 100,000-per-call cap; register, login
  (wrong password and unknown user both 401), logout revocation,
  expired sessions; 401 without a token; ciphertext roundtrip under
  `users/<username>/`; cross-user isolation (the other user's reads
  404 and writes stay in their own prefix); key allowlist; 4 MiB cap;
  and the 11 GB per-user storage quota (413 with nothing stored,
  overwrite deltas, deletes freeing space, usage matching stored bytes)
  plus the paginated object list used by cleanup.
- End-to-end in a real guest boot (the Alpine image on the base bundle
  via `guest/tools/vm-run.ts`'s Node SDK, the locally built musl
  binary streamed into the guest, throwaway accounts against the
  deployed service, cleaned up afterwards — every uploaded object
  deleted and the D1 account rows verified gone, 0 remaining):
  with **no snapshot file present**, `y4y0-cloud --sync` run as the
  guest user walked `/` and uploaded the filesystem directly (67
  files synced; the manifest held `/home/...`, `/etc/...` and
  `/data/...` paths and no `/usr`, `/bin`, `/sbin`, `/lib`, `/proc`,
  `/sys`, `/dev`, `/run` or `/tmp` paths; unreadable root-only files
  were skipped with warnings); a second sync after appending to one
  file uploaded only that file (11.3 KiB of 6.6 MiB — 66 of 67 files
  unchanged, 1 chunk uploaded, the changed file's orphaned chunk
  freed by the automatic cleanup); after deleting the changed file,
  the settings file, and a `/data` blob, `--restore` wrote them back
  byte-identically (SHA-256 verified; the settings file's contents
  intact), skipped the root-owned OS-image files it cannot write as
  the guest user with warnings, and a third sync was again
  delta-sized. A user ignore pattern (`/home/user/cache/`) kept its
  file out of the sync and out of the restore. The page settings
  push/pull guest file paths (`~/.config/y4y0/settings.json`, written
  atomically through the page's `vm.spawn` stdin path and read back
  through `vm.exec`) were also exercised in a guest boot. (Earlier
  live testing also surfaced the deployed runtime's
  100,000-iteration PBKDF2 cap, worked around by chained passes in
  the service, and ureq's need for the explicit `native-tls`
  connector for HTTPS.)
- Garbage-collection end-to-end against the deployed service and real
  bucket (throwaway account, cleaned up afterwards, 0 objects and
  0 account rows remaining): after a first sync, a planted 100-byte
  orphan and then a sync that changed one file and deleted another,
  the automatic post-sync cleanup freed 147 bytes from 3 orphaned
  objects (the changed file's old chunk, the deleted file's chunk,
  and the planted orphan), the D1 usage record matched the listed
  stored bytes at every step (1057 -> 797 bytes), a wrong-passphrase
  `--cleanup` skipped without deleting anything, and a correct
  on-demand `--cleanup` freed a further planted 50-byte orphan.
- Stripped release binary: 947,680 bytes, under 1 MiB (see build notes
  above; check with `stat -f%z target/release/y4y0-cloud` on macOS).

## Still open

- **Service accounts (v1 limits)**: the service is deployed and the
  live roundtrip above passed, so no R2 API token is needed any more
  (the old blocker — the wrangler OAuth login cannot create bucket
  tokens — is moot: the Worker reaches the bucket by binding). Still
  open on the service side: no password reset or account recovery,
  and no in-Worker rate limiting on `/auth/*` (see the service
  README's *Known limits*).
- **Platforms**: macOS is the primary target (menu-bar tray via AppKit).
  Other platforms build and run the same sync logic with a polling loop
  where the native tray backend requires no run loop; treat them as
  best-effort.

## License

GPL-2.0-or-later, following the y4y0 convention for new files. See
[LICENSE](LICENSE). Copyright (C) 2026 Michael Hoyt.
