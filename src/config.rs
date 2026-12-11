// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Configuration resolution for the y4y0 Cloud service URL, manifest
//! path, ignore file, settings file, and sign-in session file.
//!
//! Priority: environment variables, then the local config file, then
//! defaults. No storage credentials live here any more: the app signs
//! in to the service with a username and account password and stores
//! only the returned session token, in `session.txt` next to the
//! config file (mode 0600, see [`save_session`]). Legacy R2 keys in an
//! old config file (`account_id`, `access_key_id`, ...) are ignored.
//! The sync passphrase is likewise never stored (see `prompt.rs`).
//!
//! Environment variables (first non-empty wins):
//!   service:  Y4Y0_CLOUD_SERVICE_URL        (config key: service_url)
//!   manifest: Y4Y0_CLOUD_MANIFEST_PATH      (local copy; manifest_path)
//!   config:   Y4Y0_CLOUD_CONFIG             (default ~/y4y0-cloud/config.txt)
//!   session:  Y4Y0_CLOUD_SESSION_PATH       (default session.txt next
//!             to the config file)
//!   ignore:   Y4Y0_CLOUD_IGNORE_PATH        (default ~/.y4y0ignore)
//!   settings: Y4Y0_CLOUD_SETTINGS_PATH      (default
//!             ~/.config/y4y0/settings.json, the page settings file)
//!
//! Config file keys mirror those names: service_url, manifest_path.
//! A relative manifest_path in the config file is relative to the
//! config file's folder. The legacy `snapshot_path` key (and the
//! Y4Y0_SNAPSHOT_PATH / Y4Y0_CLOUD_SNAPSHOT_PATH variables) are still
//! parsed for compatibility but no longer used: sync reads the live
//! filesystem and restore writes it directly; there is no snapshot
//! file any more. The old snapshot location is still excluded from
//! sync as metadata.
//!
//! The one exception to "explicit wins": with no service URL set at
//! all, the built-in default is the plain-HTTP form of the same
//! service inside a y4y0 guest ([`in_y4y0_guest`]), where the page
//! answers that host name itself and proxies to the HTTPS service —
//! the guest's Wisp path cannot open TCP to the Cloudflare-hosted
//! service, and the service sends no CORS headers for a direct page
//! fetch. The plain-HTTP leg ends at the page inside the user's own
//! browser/guest; the page-to-service leg is HTTPS. An explicit
//! `Y4Y0_CLOUD_SERVICE_URL` / `service_url=` always stands as given.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::util::{expand_tilde, home_dir, Res};

/// The deployed y4y0 Cloud service. Override with
/// `Y4Y0_CLOUD_SERVICE_URL` or `service_url=` in the config file
/// (for example `http://127.0.0.1:8787` against local `wrangler dev`).
pub const DEFAULT_SERVICE_URL: &str = "https://y4y0-cloud-service.michael-hoyt.workers.dev";
/// The same service over plain HTTP, for inside a y4y0 guest: the page
/// routes this host name to its own `/cloud-service` proxy (which
/// fetches the HTTPS service), so the request never takes the guest's
/// Wisp TCP path to Cloudflare. Used only as the built-in default
/// (no env/config URL set) and only in a guest ([`in_y4y0_guest`]).
pub const GUEST_SERVICE_URL: &str = "http://y4y0-cloud-service.michael-hoyt.workers.dev";
/// Files that exist only inside a y4y0 guest: the distro images' distro
/// id (`/usr/lib/kw-distro`, read by the first-launch script) and the
/// base initramfs's boot marker (`/run/kw-base`).
const GUEST_MARKERS: [&str; 2] = ["/usr/lib/kw-distro", "/run/kw-base"];
pub const SNAPSHOT_FILENAME: &str = "snapshot.y4y0snap";
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const CONFIG_FILENAME: &str = "config.txt";
pub const SESSION_FILENAME: &str = "session.txt";
pub const STATE_FILENAME: &str = "state.txt";

#[derive(Clone)]
pub struct Config {
    /// Base URL of the y4y0 Cloud service, no trailing slash.
    pub service_url: String,
    /// Legacy snapshot-file location. Unused by sync/restore (they
    /// read and write the live filesystem); kept so old config files
    /// keep parsing, and excluded from sync as metadata.
    pub snapshot_path: PathBuf,
    /// User ignore file (`~/.y4y0ignore` unless overridden).
    pub ignore_path: PathBuf,
    /// Page settings file (`~/.config/y4y0/settings.json` unless
    /// overridden): synced as a regular file, mirrored in the
    /// manifest `settings` field.
    pub settings_path: PathBuf,
    /// Local plaintext copy of the last synced/restored manifest JSON.
    pub manifest_path: PathBuf,
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    /// Stored sign-in session (username + token); never commit this file.
    pub session_path: PathBuf,
}

fn first_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(v) = std::env::var(name) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn parse_config_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_string();
        let mut value = value.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        if !key.is_empty() && !value.is_empty() {
            map.insert(key, value);
        }
    }
    map
}

fn pick(env_names: &[&str], file: &HashMap<String, String>, file_key: &str) -> String {
    if let Some(v) = first_env(env_names) {
        v
    } else if let Some(v) = file.get(file_key) {
        v.clone()
    } else {
        String::new()
    }
}

/// Trim whitespace and any trailing `/`, and add a scheme when the
/// value has none (`https://` generally, `http://` for localhost).
/// Empty stays empty, so `resolve` can fall back to the default.
pub fn normalize_service_url(raw: &str) -> String {
    let raw = raw.trim().trim_end_matches('/');
    if raw.is_empty() || raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else if raw.starts_with("localhost") || raw.starts_with("127.0.0.1") {
        format!("http://{raw}")
    } else {
        format!("https://{raw}")
    }
}

fn in_guest_markers(markers: &[&str]) -> bool {
    markers.iter().any(|m| Path::new(m).exists())
}

/// Inside a y4y0 guest (a distro image or the base shell)? Hosts never
/// carry the markers, so the tray app and host CLI are unaffected.
pub fn in_y4y0_guest() -> bool {
    in_guest_markers(&GUEST_MARKERS)
}

/// The service URL to use: an explicit one (env or config file, already
/// normalized; `None` when neither set one) stands as given; the
/// built-in default is plain HTTP in a guest and HTTPS elsewhere.
fn resolve_service_url(explicit: Option<String>, in_guest: bool) -> String {
    match explicit {
        Some(url) => url,
        None if in_guest => GUEST_SERVICE_URL.to_string(),
        None => DEFAULT_SERVICE_URL.to_string(),
    }
}

fn default_dir() -> PathBuf {
    match home_dir() {
        Some(h) => h.join("y4y0-cloud"),
        None => PathBuf::from("y4y0-cloud"),
    }
}

fn sibling_in_config_dir(config_path: &Path, filename: &str) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(filename),
        _ => default_dir().join(filename),
    }
}

impl Config {
    pub fn resolve() -> Config {
        let config_path = match first_env(&["Y4Y0_CLOUD_CONFIG"]) {
            Some(p) => expand_tilde(&p),
            None => default_dir().join(CONFIG_FILENAME),
        };
        let file = parse_config_file(&config_path);

        let picked =
            normalize_service_url(&pick(&["Y4Y0_CLOUD_SERVICE_URL"], &file, "service_url"));
        let service_url = resolve_service_url(
            if picked.is_empty() { None } else { Some(picked) },
            in_y4y0_guest(),
        );

        let snapshot_path = if let Some(p) =
            first_env(&["Y4Y0_SNAPSHOT_PATH", "Y4Y0_CLOUD_SNAPSHOT_PATH"])
        {
            expand_tilde(&p)
        } else if let Some(p) = file.get("snapshot_path") {
            let p = expand_tilde(p);
            if p.is_absolute() {
                p
            } else {
                match config_path.parent() {
                    Some(dir) => dir.join(p),
                    None => p,
                }
            }
        } else {
            default_dir().join(SNAPSHOT_FILENAME)
        };

        let state_path = match snapshot_path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(STATE_FILENAME),
            _ => default_dir().join(STATE_FILENAME),
        };

        let manifest_path = if let Some(p) = first_env(&["Y4Y0_CLOUD_MANIFEST_PATH"]) {
            expand_tilde(&p)
        } else if let Some(p) = file.get("manifest_path") {
            let p = expand_tilde(p);
            if p.is_absolute() {
                p
            } else {
                match config_path.parent() {
                    Some(dir) => dir.join(p),
                    None => p,
                }
            }
        } else {
            match state_path.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir.join(MANIFEST_FILENAME),
                _ => default_dir().join(MANIFEST_FILENAME),
            }
        };

        let session_path = match first_env(&["Y4Y0_CLOUD_SESSION_PATH"]) {
            Some(p) => expand_tilde(&p),
            None => sibling_in_config_dir(&config_path, SESSION_FILENAME),
        };

        let ignore_path = match first_env(&["Y4Y0_CLOUD_IGNORE_PATH"]) {
            Some(p) => expand_tilde(&p),
            None => match home_dir() {
                Some(h) => h.join(".y4y0ignore"),
                None => PathBuf::from(".y4y0ignore"),
            },
        };

        let settings_path = match first_env(&["Y4Y0_CLOUD_SETTINGS_PATH"]) {
            Some(p) => expand_tilde(&p),
            None => match home_dir() {
                Some(h) => h.join(".config").join("y4y0").join("settings.json"),
                None => PathBuf::from(".config/y4y0/settings.json"),
            },
        };

        Config {
            service_url,
            snapshot_path,
            ignore_path,
            settings_path,
            manifest_path,
            config_path,
            state_path,
            session_path,
        }
    }

    /// Names of the settings still needed before the service can be
    /// used. Empty means fully configured (with the built-in default
    /// service URL this is unreachable, but the check stays honest).
    pub fn missing(&self) -> Vec<&'static str> {
        if self.service_url.is_empty() {
            vec!["Y4Y0_CLOUD_SERVICE_URL"]
        } else {
            Vec::new()
        }
    }

    pub fn is_configured(&self) -> bool {
        self.missing().is_empty()
    }

    /// Exact remediation text shown when no service URL is configured.
    /// Contains no secrets.
    pub fn missing_message(&self) -> String {
        format!(
            "No y4y0 Cloud service URL is configured.\n\n\
             Set service_url=<url> in {} or export Y4Y0_CLOUD_SERVICE_URL=<url> \
             (built-in default: {}). See the README for details.",
            self.config_path.display(),
            DEFAULT_SERVICE_URL
        )
    }
}

/// A stored sign-in session: who is signed in, to which service, with
/// which Bearer token, until when (Unix seconds). The account password
/// is never stored; sign-out deletes this record and revokes the token
/// on the service.
#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub username: String,
    pub service_url: String,
    pub token: String,
    pub expires_at: u64,
}

pub fn load_session(path: &Path) -> Option<Session> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut username = String::new();
    let mut service_url = String::new();
    let mut token = String::new();
    let mut expires_at: Option<u64> = None;
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            match k.trim() {
                "username" => username = v.trim().to_string(),
                "service_url" => service_url = v.trim().to_string(),
                "token" => token = v.trim().to_string(),
                "expires_at" => expires_at = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    let expires_at = expires_at?;
    if username.is_empty() || service_url.is_empty() || token.is_empty() {
        return None;
    }
    Some(Session {
        username,
        service_url,
        token,
        expires_at,
    })
}

/// Write the session file with mode 0600 on Unix (the token inside is
/// a usable credential until it expires or is revoked).
pub fn save_session(path: &Path, session: &Session) -> Res<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let content = format!(
        "username={}\nservice_url={}\ntoken={}\nexpires_at={}\n",
        session.username, session.service_url, session.token, session.expires_at
    );
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        // A pre-existing file keeps its old mode despite `mode`, so
        // tighten it explicitly.
        let _ = std::fs::set_permissions(
            path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        );
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn clear_session(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Last successful sync/restore, persisted next to the config file.
pub struct LastSync {
    pub unix: u64,
    pub action: String, // "sync" or "restore"
}

pub fn load_state(path: &Path) -> Option<LastSync> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut unix = None;
    let mut action = String::new();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            match k.trim() {
                "last_sync" => unix = v.trim().parse().ok(),
                "last_action" => action = v.trim().to_string(),
                _ => {}
            }
        }
    }
    unix.map(|u| LastSync {
        unix: u,
        action,
    })
}

pub fn save_state(path: &Path, unix: u64, action: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("last_sync={unix}\nlast_action={action}\n"));
}

/// Tray status-line text for the last sync state.
pub fn status_text(last: Option<&LastSync>) -> String {
    match last {
        None => "Last sync: never".to_string(),
        Some(l) => {
            let what = match l.action.as_str() {
                "sync" => "to cloud",
                "restore" => "from cloud",
                other => other,
            };
            format!(
                "Last sync: {} ({what})",
                crate::util::fmt_status_time(l.unix)
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_url_normalization() {
        assert_eq!(normalize_service_url(""), "");
        assert_eq!(normalize_service_url("  "), "");
        assert_eq!(
            normalize_service_url("https://example.workers.dev/"),
            "https://example.workers.dev"
        );
        assert_eq!(
            normalize_service_url("example.workers.dev"),
            "https://example.workers.dev"
        );
        assert_eq!(
            normalize_service_url("localhost:8787"),
            "http://localhost:8787"
        );
        assert_eq!(
            normalize_service_url(" 127.0.0.1:8787/ "),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            normalize_service_url(DEFAULT_SERVICE_URL),
            DEFAULT_SERVICE_URL
        );
    }

    #[test]
    fn guest_default_service_url() {
        // No explicit URL: plain HTTP in a guest, HTTPS on a host.
        assert_eq!(resolve_service_url(None, true), GUEST_SERVICE_URL);
        assert_eq!(resolve_service_url(None, false), DEFAULT_SERVICE_URL);
        assert!(GUEST_SERVICE_URL.starts_with("http://"));
        assert_eq!(
            GUEST_SERVICE_URL.strip_prefix("http://"),
            DEFAULT_SERVICE_URL.strip_prefix("https://"),
            "the guest default is the same service, plain HTTP"
        );
        // An explicit URL always stands, in a guest too.
        for url in [
            "https://custom.example",
            "http://127.0.0.1:8787",
            DEFAULT_SERVICE_URL,
        ] {
            assert_eq!(resolve_service_url(Some(url.to_string()), true), url);
            assert_eq!(resolve_service_url(Some(url.to_string()), false), url);
        }
    }

    #[test]
    fn guest_marker_detection() {
        let dir = std::env::temp_dir().join(format!("y4y0-guest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let present = dir.join("kw-distro");
        std::fs::write(&present, "debian\n").unwrap();
        let absent = dir.join("kw-base");
        let present_s = present.to_str().unwrap();
        let absent_s = absent.to_str().unwrap();
        assert!(in_guest_markers(&[present_s]));
        assert!(in_guest_markers(&[absent_s, present_s]));
        assert!(!in_guest_markers(&[absent_s]));
        assert!(!in_guest_markers(&[]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_text_rendering() {
        assert_eq!(status_text(None), "Last sync: never");
        let l = LastSync {
            unix: 0,
            action: "sync".to_string(),
        };
        assert_eq!(status_text(Some(&l)), "Last sync: 1970-01-01 00:00 UTC (to cloud)");
    }

    #[test]
    fn session_roundtrip_and_clear() {
        let dir = std::env::temp_dir()
            .join(format!("y4y0-session-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nested").join("session.txt");
        let session = Session {
            username: "alice".to_string(),
            service_url: DEFAULT_SERVICE_URL.to_string(),
            token: "ab".repeat(32),
            expires_at: 1_800_000_000,
        };
        assert!(load_session(&path).is_none());
        save_session(&path, &session).unwrap();
        assert_eq!(load_session(&path), Some(session));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "session file must be chmod 600");
        }
        // Re-saving over a widened file tightens the mode again.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            save_session(&path, &load_session(&path).unwrap()).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        clear_session(&path);
        assert!(load_session(&path).is_none());
        // A file without a token is not a session.
        std::fs::write(&path, "username=alice\nexpires_at=123\n").unwrap();
        assert!(load_session(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
