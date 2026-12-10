// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Passphrase entry and user-visible error reporting.
//!
//! The passphrase comes from `Y4Y0_CLOUD_PASSPHRASE` / `Y4Y0_PASSPHRASE`
//! when set (handy for scripted CLI use), otherwise from a hidden-input
//! dialog (`osascript` on macOS, so a tray launch from Finder still works,
//! or `/dev/tty` elsewhere). It is never written to disk and never logged.
//! Sync asks twice so a typo cannot lock the only cloud copy away.

#[cfg(not(target_os = "macos"))]
use std::io::{BufRead, Write};

use crate::util::Res;

fn env_passphrase() -> Option<String> {
    for name in ["Y4Y0_CLOUD_PASSPHRASE", "Y4Y0_PASSPHRASE"] {
        if let Ok(v) = std::env::var(name) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn escape_applescript(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', " ")
}

/// Show a hidden-input dialog via osascript and return the typed text.
#[cfg(target_os = "macos")]
fn dialog_passphrase(prompt_text: &str) -> Res<String> {
    let script = format!(
        "display dialog \"{}\" with hidden answer default answer \"\" \
         buttons {{\"Cancel\", \"OK\"}} default button \"OK\"",
        escape_applescript(prompt_text)
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(|e| format!("cannot launch the passphrase dialog: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("User canceled") || err.contains("user canceled") {
            return Err("cancelled".into());
        }
        return Err(format!("passphrase dialog failed: {err}"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let raw = text
        .trim_end_matches(['\r', '\n'])
        .strip_prefix("text returned:")
        .unwrap_or(text.trim_end())
        .split(", button returned:")
        .next()
        .unwrap_or("")
        .to_string();
    Ok(raw)
}

/// Read/passphrase prompt for non-macOS: `/dev/tty`, line based.
#[cfg(not(target_os = "macos"))]
fn dialog_passphrase(prompt_text: &str) -> Res<String> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("cannot open /dev/tty for the passphrase prompt: {e}"))?;
    let mut writer = tty
        .try_clone()
        .map_err(|e| format!("cannot open /dev/tty for the passphrase prompt: {e}"))?;
    write!(writer, "{prompt_text} ").map_err(|e| format!("cannot prompt: {e}"))?;
    let _ = writer.flush();
    let mut reader = std::io::BufReader::new(tty);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the passphrase: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Get the snapshot passphrase. With `confirm` (sync/encryption), the user
/// must type it twice via the interactive prompt; an environment-supplied
/// passphrase is taken as-is.
pub fn get_passphrase(confirm: bool) -> Res<String> {
    if let Some(p) = env_passphrase() {
        return Ok(p);
    }
    let first = dialog_passphrase("Enter your y4y0 Cloud passphrase:")?;
    if first.is_empty() {
        return Err("empty passphrase".into());
    }
    if confirm {
        let second = dialog_passphrase("Enter the same passphrase again to confirm:")?;
        if second != first {
            return Err("passphrases did not match; sync cancelled".into());
        }
    }
    Ok(first)
}

/// Show an error to the user: native alert dialog on macOS, stderr elsewhere.
pub fn show_error(title: &str, message: &str) {
    eprintln!("y4y0-cloud: {message}");
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display alert \"{}\" message \"{}\" as critical buttons {{\"OK\"}} default button \"OK\"",
            escape_applescript(title),
            escape_applescript(message)
        );
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .status();
    }
}

/// Brief success notification on macOS; stderr log line everywhere.
pub fn show_success(message: &str) {
    eprintln!("y4y0-cloud: {message}");
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display notification \"{}\" with title \"y4y0 Cloud\"",
            escape_applescript(message)
        );
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .status();
    }
}
