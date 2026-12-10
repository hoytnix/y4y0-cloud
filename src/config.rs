// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Configuration resolution for R2 credentials, bucket, and snapshot path.
//!
//! Priority: environment variables, then the local config file, then
//! defaults. Credentials are never hardcoded and never logged. The config
//! file (`~/y4y0-cloud/config.txt` by default) holds `key=value` lines and
//! must be kept private (`chmod 600`); environment variables are preferred
//! for the secret key on shared setups.
//!
//! Environment variables (first non-empty wins):
//!   account:  R2_ACCOUNT_ID, CLOUDFLARE_ACCOUNT_ID, Y4Y0_R2_ACCOUNT_ID
//!   access:   R2_ACCESS_KEY_ID, Y4Y0_R2_ACCESS_KEY_ID
//!   secret:   R2_SECRET_ACCESS_KEY, Y4Y0_R2_SECRET_ACCESS_KEY
//!   bucket:   R2_BUCKET, Y4Y0_CLOUD_BUCKET        (default "y4y0-cloud")
//!   endpoint: R2_ENDPOINT, Y4Y0_R2_ENDPOINT       (default https://<account>.r2.cloudflarestorage.com)
//!   region:   R2_REGION                           (default "auto", as R2 expects)
//!   snapshot: Y4Y0_SNAPSHOT_PATH, Y4Y0_CLOUD_SNAPSHOT_PATH
//!   manifest: Y4Y0_CLOUD_MANIFEST_PATH (local copy; default manifest.json
//!             next to the snapshot), Y4Y0_CLOUD_MANIFEST_KEY (cloud key,
//!             default "manifest.enc")
//!   object:   Y4Y0_CLOUD_OBJECT_KEY               (legacy, unused: delta
//!             sync replaced the single snapshot.enc object)
//!   config:   Y4Y0_CLOUD_CONFIG                   (default ~/y4y0-cloud/config.txt)
//!
//! Config file keys mirror the bare names: account_id, access_key_id,
//! secret_access_key, bucket, endpoint, region, object_key, snapshot_path,
//! manifest_key, manifest_path. A relative snapshot_path or manifest_path
//! in the config file is relative to the config file's folder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::util::{expand_tilde, home_dir};

pub const DEFAULT_BUCKET: &str = "y4y0-cloud";
pub const DEFAULT_OBJECT_KEY: &str = "snapshot.enc";
pub const DEFAULT_MANIFEST_KEY: &str = crate::manifest::MANIFEST_KEY;
pub const SNAPSHOT_FILENAME: &str = "snapshot.y4y0snap";
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const CONFIG_FILENAME: &str = "config.txt";
pub const STATE_FILENAME: &str = "state.txt";

#[derive(Clone)]
pub struct Config {
    pub account_id: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub bucket: String,
    pub region: String,
    /// Base URL without trailing slash, e.g. https://<account>.r2.cloudflarestorage.com
    pub endpoint_base: String,
    /// Legacy single-object key, kept only so old config files still parse.
    #[allow(dead_code)]
    pub object_key: String,
    /// Cloud key of the delta-sync manifest (default "manifest.enc").
    pub manifest_key: String,
    pub snapshot_path: PathBuf,
    /// Local plaintext copy of the last synced/restored manifest JSON.
    pub manifest_path: PathBuf,
    pub config_path: PathBuf,
    pub state_path: PathBuf,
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

fn normalize_endpoint(raw: &str, account_id: &str) -> String {
    let raw = raw.trim().trim_end_matches('/');
    if raw.is_empty() {
        if account_id.is_empty() {
            String::new()
        } else {
            format!("https://{account_id}.r2.cloudflarestorage.com")
        }
    } else if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    }
}

fn default_dir() -> PathBuf {
    match home_dir() {
        Some(h) => h.join("y4y0-cloud"),
        None => PathBuf::from("y4y0-cloud"),
    }
}

impl Config {
    pub fn resolve() -> Config {
        let config_path = match first_env(&["Y4Y0_CLOUD_CONFIG"]) {
            Some(p) => expand_tilde(&p),
            None => default_dir().join(CONFIG_FILENAME),
        };
        let file = parse_config_file(&config_path);

        let account_id = pick(
            &["R2_ACCOUNT_ID", "CLOUDFLARE_ACCOUNT_ID", "Y4Y0_R2_ACCOUNT_ID"],
            &file,
            "account_id",
        );
        let access_key_id = pick(
            &["R2_ACCESS_KEY_ID", "Y4Y0_R2_ACCESS_KEY_ID"],
            &file,
            "access_key_id",
        );
        let secret_access_key = pick(
            &["R2_SECRET_ACCESS_KEY", "Y4Y0_R2_SECRET_ACCESS_KEY"],
            &file,
            "secret_access_key",
        );
        let mut bucket = pick(&["R2_BUCKET", "Y4Y0_CLOUD_BUCKET"], &file, "bucket");
        if bucket.is_empty() {
            bucket = DEFAULT_BUCKET.to_string();
        }
        let mut region = pick(&["R2_REGION"], &file, "region");
        if region.is_empty() {
            region = "auto".to_string();
        }
        let endpoint_raw = pick(&["R2_ENDPOINT", "Y4Y0_R2_ENDPOINT"], &file, "endpoint");
        let endpoint_base = normalize_endpoint(&endpoint_raw, &account_id);

        let mut object_key = pick(&["Y4Y0_CLOUD_OBJECT_KEY"], &file, "object_key");
        if object_key.is_empty() {
            object_key = DEFAULT_OBJECT_KEY.to_string();
        }
        let mut manifest_key = pick(&["Y4Y0_CLOUD_MANIFEST_KEY"], &file, "manifest_key");
        if manifest_key.is_empty() {
            manifest_key = DEFAULT_MANIFEST_KEY.to_string();
        }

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

        Config {
            account_id,
            access_key_id,
            secret_access_key,
            bucket,
            region,
            endpoint_base,
            object_key,
            manifest_key,
            snapshot_path,
            manifest_path,
            config_path,
            state_path,
        }
    }

    /// Names of the settings still needed before R2 can be used.
    /// Empty means fully configured.
    pub fn missing(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.account_id.is_empty() && self.endpoint_base.is_empty() {
            missing.push("R2_ACCOUNT_ID");
        }
        if self.access_key_id.is_empty() {
            missing.push("R2_ACCESS_KEY_ID");
        }
        if self.secret_access_key.is_empty() {
            missing.push("R2_SECRET_ACCESS_KEY");
        }
        missing
    }

    pub fn is_configured(&self) -> bool {
        self.missing().is_empty()
    }

    /// Exact remediation text shown when R2 is not configured. Contains no secrets.
    pub fn missing_message(&self) -> String {
        let missing = self.missing().join(", ");
        format!(
            "R2 is not configured. Missing: {missing}.\n\n\
             To enable cloud sync:\n\
             1. In Cloudflare, create a private R2 bucket named \"{}\" with an API token \
             that has Object Read & Write.\n\
             2. Either export R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY \
             in the environment, or put account_id / access_key_id / secret_access_key \
             lines in {} (keep that file chmod 600).\n\
             3. Relaunch y4y0 Cloud (or use --check). See the README for details.",
            self.bucket,
            self.config_path.display()
        )
    }
}

/// Last successful sync/restore, persisted next to the snapshot.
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
    fn endpoint_normalization() {
        assert_eq!(
            normalize_endpoint("", "abc123"),
            "https://abc123.r2.cloudflarestorage.com"
        );
        assert_eq!(normalize_endpoint("", ""), "");
        assert_eq!(
            normalize_endpoint("https://acct.r2.cloudflarestorage.com/", ""),
            "https://acct.r2.cloudflarestorage.com"
        );
        assert_eq!(
            normalize_endpoint("acct.r2.cloudflarestorage.com", ""),
            "https://acct.r2.cloudflarestorage.com"
        );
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
}
