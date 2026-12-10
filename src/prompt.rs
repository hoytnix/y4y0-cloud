// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! Account sign-in, passphrase entry, and user-visible error reporting.
//!
//! The sync passphrase comes from `Y4Y0_CLOUD_PASSPHRASE` /
//! `Y4Y0_PASSPHRASE` when set (handy for scripted CLI use), otherwise
//! from a hidden-input dialog (`osascript` on macOS, so a tray launch
//! from Finder still works, or `/dev/tty` elsewhere). It is never
//! written to disk and never logged; sync asks twice so a typo cannot
//! lock the only cloud copy away.
//!
//! The separate ACCOUNT password (service sign-in) comes from
//! `Y4Y0_CLOUD_USERNAME` + `Y4Y0_CLOUD_PASSWORD` when both are set,
//! otherwise from a username dialog plus a hidden password dialog.
//! The account password is sent to the service at sign-in and is
//! never written to disk (only the returned session token is stored,
//! by `config::save_session`).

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

/// AppleScript for the input dialog. It returns only the typed text
/// (`text returned of (...)`), never the whole dialog record, so the
/// result does not depend on how osascript prints a record. `hidden`
/// masks the answer, for passwords and passphrases.
#[cfg(target_os = "macos")]
fn dialog_script(prompt_text: &str, hidden: bool) -> String {
    let hidden_part = if hidden { "with hidden answer " } else { "" };
    format!(
        "text returned of (display dialog \"{}\" {hidden_part}default answer \"\" \
         buttons {{\"Cancel\", \"OK\"}} default button \"OK\")",
        escape_applescript(prompt_text)
    )
}

/// Typed text from osascript stdout: the text plus a trailing newline.
#[cfg(target_os = "macos")]
fn dialog_output(stdout: &str) -> String {
    stdout.trim_end_matches(['\r', '\n']).to_string()
}

/// Show an input dialog via osascript and return the typed text
/// (`hidden` masks the answer, for passwords and passphrases).
#[cfg(target_os = "macos")]
fn dialog_text(prompt_text: &str, hidden: bool) -> Res<String> {
    let script = dialog_script(prompt_text, hidden);
    let out = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(|e| format!("cannot launch the input dialog: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("User canceled") || err.contains("user canceled") {
            return Err("cancelled".into());
        }
        return Err(format!("input dialog failed: {err}"));
    }
    Ok(dialog_output(&String::from_utf8_lossy(&out.stdout)))
}

/// Read an input line for non-macOS: `/dev/tty`, line based. The
/// terminal still echoes a "hidden" answer here (no termios games);
/// the macOS dialog is the masked one.
#[cfg(not(target_os = "macos"))]
fn dialog_text(prompt_text: &str, _hidden: bool) -> Res<String> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("cannot open /dev/tty for the prompt: {e}"))?;
    let mut writer = tty
        .try_clone()
        .map_err(|e| format!("cannot open /dev/tty for the prompt: {e}"))?;
    write!(writer, "{prompt_text} ").map_err(|e| format!("cannot prompt: {e}"))?;
    let _ = writer.flush();
    let mut reader = std::io::BufReader::new(tty);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the input: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn dialog_passphrase(prompt_text: &str) -> Res<String> {
    dialog_text(prompt_text, true)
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

fn env_account_credentials() -> Option<(String, String)> {
    let username = std::env::var("Y4Y0_CLOUD_USERNAME").ok()?;
    let username = username.trim().to_string();
    let password = std::env::var("Y4Y0_CLOUD_PASSWORD").ok()?;
    if username.is_empty() || password.is_empty() {
        return None;
    }
    Some((username, password))
}

/// Get the account username + password for service sign-in. Both come
/// from the environment when set (scripted CLI use), otherwise the
/// username is asked in a plain dialog and the password in a hidden
/// one. This is the ACCOUNT password, not the sync passphrase: it
/// authenticates to the service and is never stored locally.
pub fn get_account_credentials() -> Res<(String, String)> {
    if let Some(creds) = env_account_credentials() {
        return Ok(creds);
    }
    let username = dialog_text("Enter your y4y0 Cloud username:", false)?
        .trim()
        .to_string();
    if username.is_empty() {
        return Err("empty username".into());
    }
    let password = dialog_passphrase("Enter your y4y0 Cloud account password:")?;
    if password.is_empty() {
        return Err("empty account password".into());
    }
    Ok((username, password))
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

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn dialog_script_returns_only_the_typed_text() {
        let script = dialog_script("Enter your y4y0 Cloud username:", false);
        assert!(
            script.starts_with("text returned of (display dialog "),
            "got: {script}"
        );
        assert!(
            script.ends_with("default button \"OK\")"),
            "got: {script}"
        );
        assert!(!script.contains("with hidden answer"), "got: {script}");
    }

    #[test]
    fn dialog_script_hidden_masks_the_answer() {
        let script = dialog_script("Enter your y4y0 Cloud passphrase:", true);
        assert!(
            script.starts_with("text returned of (display dialog "),
            "got: {script}"
        );
        assert!(
            script.contains("with hidden answer default answer"),
            "got: {script}"
        );
    }

    #[test]
    fn dialog_output_is_the_typed_text_verbatim() {
        assert_eq!(dialog_output("oloty\n"), "oloty");
        // Record fragments inside the typed text stay part of the text.
        assert_eq!(
            dialog_output("a, button returned:b\n"),
            "a, button returned:b"
        );
        assert_eq!(dialog_output("text returned:x\n"), "text returned:x");
        assert_eq!(dialog_output("\n"), "");
        assert_eq!(dialog_output("  spaced  \r\n"), "  spaced  ");
    }
}
