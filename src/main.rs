// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! y4y0 Cloud: a plain Rust system-tray app (no Tauri, no webview) that
//! manually syncs the live filesystem — every file under `/` minus the
//! ignore rules (`~/.y4y0ignore` plus built-in defaults), including the
//! page settings file — through the y4y0 Cloud service, encrypted with
//! a passphrase. The app runs inside the guest and reads/writes the
//! filesystem directly; there is no snapshot file and no page
//! export/import step. The service (username/password accounts, Worker + D1 in
//! `~/Dev/y4y0-cloud-service`) mediates access to the shared private R2
//! bucket server-side; this app never holds R2 credentials and only
//! ever sends ciphertext. Sync is manual only: "Sync to cloud" uploads
//! (then cleans up orphaned chunks), "Restore from cloud" downloads and
//! writes the files back, and "Clean up cloud storage" frees orphaned
//! chunks on demand. There is no background sync.
//!
//! Run with no arguments for the tray icon. The `--sync`, `--restore`,
//! `--cleanup`, `--login`, `--logout`, and `--check` flags run the same operations
//! from a terminal (useful for setup checks and scripts); they change
//! nothing about the tray behavior.

mod config;
mod crypto;
mod delta;
mod ignore;
mod manifest;
mod prompt;
mod service;
mod util;

use std::path::PathBuf;
use std::sync::mpsc;
#[cfg(not(target_os = "macos"))]
use std::time::Duration;

use config::{clear_session, load_session, load_state, save_state, status_text, Config};
use delta::{cleanup_cloud, restore_snapshot, sync_snapshot, CleanupReport, RestoreReport, SyncReport};
use service::{ensure_session, ServiceStore};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};
use util::{now_unix, Res};

const VERSION: &str = "0.1.6";
const USAGE: &str = "\
y4y0-cloud — manual tray sync of the live filesystem via the y4y0 Cloud service

USAGE:
  y4y0-cloud            Run in the system tray (menu: Sync / Restore / Clean up / Sign out / Quit)
  y4y0-cloud --sync     Walk / and upload only the files that changed (file-level delta sync), then clean up orphans
  y4y0-cloud --restore  Download the manifest and file chunks, write the files back to their paths
  y4y0-cloud --cleanup  Delete cloud objects the manifest no longer references (frees quota)
  y4y0-cloud --login    Sign in to the service and store the session token
  y4y0-cloud --logout   Revoke the stored session and sign out locally
  y4y0-cloud --check    Show service sign-in state and sync settings (secrets hidden)
  y4y0-cloud --version  Print the version
  y4y0-cloud --help     Show this help

CONFIGURATION:
  Sign in with a y4y0 Cloud account username and password (the first
  sign-in with an unused username creates the account). The session token
  is stored in session.txt next to config.txt (chmod 600). The service URL
  comes from Y4Y0_CLOUD_SERVICE_URL or service_url= in the config file,
  with a built-in default (see README). Sync reads the live filesystem
  under / directly (no snapshot file), minus the ignore rules in
  ~/.y4y0ignore plus built-in defaults (see README, \"Ignore file\"); the
  local manifest of the last sync is ~/y4y0-cloud/manifest.json. The
  separate sync passphrase (encryption) is prompted for, or read from
  Y4Y0_CLOUD_PASSPHRASE when set; account credentials for scripts come
  from Y4Y0_CLOUD_USERNAME and Y4Y0_CLOUD_PASSWORD.
";

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Sync,
    Restore,
    Cleanup,
    SignOut,
}

impl Op {
    fn state_action(self) -> &'static str {
        match self {
            Op::Sync => "sync",
            Op::Restore => "restore",
            Op::Cleanup => "cleanup",
            Op::SignOut => "signout",
        }
    }
    fn busy_status(self) -> &'static str {
        match self {
            Op::Sync => "Syncing to cloud…",
            Op::Restore => "Restoring from cloud…",
            Op::Cleanup => "Cleaning up cloud storage…",
            Op::SignOut => "Signing out…",
        }
    }
    fn success_message(self, result: &OpResult, who: &str) -> String {
        match result {
            OpResult::Sync(report) => report.message(who),
            OpResult::Restore(report) => report.message(who),
            OpResult::Cleanup(report) => report.message(who),
            OpResult::SignedOut(username) => {
                if username.is_empty() {
                    "Signed out of the y4y0 Cloud service.".to_string()
                } else {
                    format!("Signed out of the y4y0 Cloud service ({username}).")
                }
            }
        }
    }
}

enum OpResult {
    Sync(SyncReport),
    Restore(RestoreReport),
    Cleanup(CleanupReport),
    /// The account that was signed out (empty when none was stored).
    SignedOut(String),
}

/// The signed-in username for display (empty when not signed in).
fn signed_in_username(cfg: &Config) -> String {
    match load_session(&cfg.session_path) {
        Some(s) if s.service_url == cfg.service_url => s.username,
        _ => String::new(),
    }
}

/// Tray status line: last-sync text plus the signed-in account.
fn status_with_account(cfg: &Config) -> String {
    let username = signed_in_username(cfg);
    let who = if username.is_empty() {
        "not signed in"
    } else {
        username.as_str()
    };
    format!(
        "{} — {who}",
        status_text(load_state(&cfg.state_path).as_ref())
    )
}

/// Sign out: revoke the stored token on the service (best effort)
/// and delete the local session either way, so the next operation
/// prompts for sign-in again.
fn run_sign_out(cfg: &Config) -> Res<OpResult> {
    let username = signed_in_username(cfg);
    if !username.is_empty() {
        if let Some(stored) = load_session(&cfg.session_path) {
            if let Err(e) = service::logout(&cfg.service_url, &stored.token) {
                eprintln!("y4y0-cloud: warning: could not revoke the session on the service ({e}); it expires on its own");
            }
        }
    }
    clear_session(&cfg.session_path);
    Ok(OpResult::SignedOut(username))
}

/// One full manual operation: sign in if needed, prompt, transfer.
/// Runs on a worker thread in tray mode (blocking I/O, no async runtime).
fn run_op(op: Op, cfg: &Config) -> Res<OpResult> {
    if !cfg.is_configured() {
        return Err(cfg.missing_message());
    }
    if op == Op::SignOut {
        return run_sign_out(cfg);
    }
    // Account sign-in first, so a failed login never asks for the
    // sync passphrase. A stored session is reused without prompting.
    let session = ensure_session(cfg)?;
    let passphrase = prompt::get_passphrase(op == Op::Sync)?;
    let store = ServiceStore::new(&cfg.service_url, &session.token);
    let result = match op {
        Op::Sync => sync_snapshot(&store, cfg, &passphrase).map(OpResult::Sync),
        Op::Restore => restore_snapshot(&store, cfg, &passphrase).map(OpResult::Restore),
        Op::Cleanup => cleanup_cloud(&store, &passphrase).map(OpResult::Cleanup),
        Op::SignOut => unreachable!("sign-out handled above"),
    };
    match result {
        Err(e) if e.contains("HTTP 401") => {
            // Expired or revoked token: drop it so the next attempt
            // prompts for sign-in instead of failing the same way.
            clear_session(&cfg.session_path);
            Err(format!(
                "{e} (your sign-in session is no longer valid; sign in again and retry)"
            ))
        }
        other => other,
    }
}

fn cli_op(op: Op) -> i32 {
    let cfg = Config::resolve();
    match run_op(op, &cfg) {
        Ok(result) => {
            if op != Op::SignOut {
                save_state(&cfg.state_path, now_unix(), op.state_action());
            }
            let username = signed_in_username(&cfg);
            let who = if username.is_empty() {
                cfg.service_url.clone()
            } else {
                username
            };
            println!("{}", op.success_message(&result, &who));
            0
        }
        Err(e) => {
            eprintln!("y4y0-cloud: {e}");
            1
        }
    }
}

fn cli_login() -> i32 {
    let cfg = Config::resolve();
    if !cfg.is_configured() {
        eprintln!("y4y0-cloud: {}", cfg.missing_message());
        return 1;
    }
    match ensure_session(&cfg) {
        Ok(session) => {
            println!(
                "Signed in to the y4y0 Cloud service as {}.",
                session.username
            );
            0
        }
        Err(e) => {
            eprintln!("y4y0-cloud: {e}");
            1
        }
    }
}

fn cli_logout() -> i32 {
    let cfg = Config::resolve();
    match run_sign_out(&cfg) {
        Ok(OpResult::SignedOut(username)) => {
            if username.is_empty() {
                println!("Signed out (was not signed in).");
            } else {
                println!("Signed out of the y4y0 Cloud service ({username}).");
            }
            0
        }
        Ok(_) => 0,
        Err(e) => {
            eprintln!("y4y0-cloud: {e}");
            1
        }
    }
}

fn cli_check() -> i32 {
    let cfg = Config::resolve();
    println!("y4y0-cloud {VERSION} configuration check");
    println!("  config file:   {}", cfg.config_path.display());
    println!(
        "  config exists: {}",
        if cfg.config_path.exists() { "yes" } else { "no" }
    );
    println!("  sync root:     / (the live filesystem, read directly)");
    println!(
        "  ignore file:   {} ({})",
        cfg.ignore_path.display(),
        if cfg.ignore_path.exists() {
            "exists"
        } else {
            "missing (built-in defaults only)"
        }
    );
    println!(
        "  settings file: {} ({})",
        cfg.settings_path.display(),
        if cfg.settings_path.exists() {
            "exists"
        } else {
            "missing"
        }
    );
    println!("  state file:    {}", cfg.state_path.display());
    println!(
        "  last sync:     {}",
        status_text(load_state(&cfg.state_path).as_ref())
    );
    let local_manifest_status = match std::fs::read(&cfg.manifest_path) {
        Ok(bytes) => match manifest::Manifest::from_json(&bytes) {
            Ok(m) => format!("{} files known in cloud", m.files.len()),
            Err(_) => "unreadable (sync will re-upload every file)".to_string(),
        },
        Err(_) => "missing (first sync uploads every file)".to_string(),
    };
    println!(
        "  local manifest: {} ({})",
        cfg.manifest_path.display(),
        local_manifest_status
    );
    println!("  service URL:   {}", cfg.service_url);
    println!(
        "  session file:  {} ({})",
        cfg.session_path.display(),
        if cfg.session_path.exists() { "exists" } else { "missing" }
    );
    let signed_in = match load_session(&cfg.session_path) {
        Some(s) if s.service_url == cfg.service_url => {
            println!("  signed in as:  {}", s.username);
            println!("  token:         <set>");
            let expired_note = if s.expires_at <= now_unix() {
                " (EXPIRED — sign in again)"
            } else {
                ""
            };
            println!(
                "  session until: {}{}",
                crate::util::fmt_status_time(s.expires_at),
                expired_note
            );
            s.expires_at > now_unix()
        }
        Some(s) => {
            println!(
                "  signed in as:  {} (stored for a different service URL; sign in again for this one)",
                s.username
            );
            println!("  token:         <set>");
            false
        }
        None => {
            println!("  signed in as:  <not signed in>");
            println!("  token:         <missing>");
            false
        }
    };
    println!(
        "  account:       {}",
        if std::env::var_os("Y4Y0_CLOUD_USERNAME").is_some()
            && std::env::var_os("Y4Y0_CLOUD_PASSWORD").is_some()
        {
            "<set via environment>"
        } else {
            "<prompted at sign-in>"
        }
    );
    println!(
        "  passphrase:    {}",
        if std::env::var_os("Y4Y0_CLOUD_PASSPHRASE").is_some()
            || std::env::var_os("Y4Y0_PASSPHRASE").is_some()
        {
            "<set via environment>"
        } else {
            "<prompted at sync time>"
        }
    );
    if signed_in {
        println!("  status:        signed in to the y4y0 Cloud service");
        0
    } else if !cfg.is_configured() {
        println!(
            "  status:        NOT configured (missing: {})",
            cfg.missing().join(", ")
        );
        eprintln!("\n{}", cfg.missing_message());
        1
    } else {
        println!("  status:        not signed in");
        eprintln!(
            "\nNot signed in. Run `y4y0-cloud --login` (or use Sync/Restore in the tray) \
             and enter your account username and password; the first sign-in with an \
             unused username creates the account. The sync passphrase is separate and \
             is only asked for at sync/restore time."
        );
        1
    }
}

/// Draw a simple cloud glyph as 32x32 RGBA with 3x3 supersampling for smooth edges.
/// No image asset or decoder dependency needed.
fn cloud_icon_rgba() -> (Vec<u8>, u32, u32) {
    const S: u32 = 32;
    const SS: u32 = 3;
    let circles: [(f32, f32, f32); 3] = [(10.5, 20.0, 5.5), (16.0, 14.5, 7.0), (22.0, 20.0, 5.5)];
    let inside = |x: f32, y: f32| -> bool {
        circles
            .iter()
            .any(|&(cx, cy, r)| (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r)
            || (8.0..=24.0).contains(&x) && (17.0..=25.0).contains(&y)
    };
    let mut rgba = vec![0u8; (S * S * 4) as usize];
    for py in 0..S {
        for px in 0..S {
            let mut hits = 0u32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = px as f32 + (sx as f32 + 0.5) / SS as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / SS as f32;
                    if inside(x, y) {
                        hits += 1;
                    }
                }
            }
            let alpha = (hits * 255 / (SS * SS)) as u8;
            let i = ((py * S + px) * 4) as usize;
            rgba[i] = 240;
            rgba[i + 1] = 244;
            rgba[i + 2] = 255;
            rgba[i + 3] = alpha;
        }
    }
    (rgba, S, S)
}

struct OpOutcome {
    op: Op,
    result: Res<OpResult>,
    state_path: PathBuf,
    /// Signed-in username after the operation (empty when signed out).
    account: String,
    service_url: String,
}

/// Message shown when no system tray can be created (headless host
/// with no desktop session): point at the CLI flags instead of
/// surfacing the tray backend error.
fn no_tray_message() -> String {
    format!(
        "y4y0-cloud: no system tray is available in this environment, so the \
         tray icon was not created. Use the command-line flags instead:\n\n{USAGE}"
    )
}

/// Run the tray app until Quit. On macOS this finishes launching the
/// NSApplication and pumps its event queue in 100 ms slices (the same
/// nextEventMatchingMask/sendEvent/updateWindows cycle `[NSApp run]` uses)
/// so status-item clicks are delivered and muda menu actions fire, without
/// pulling in a windowing crate's event loop; other platforms poll the
/// same channels.
fn tray_main() -> i32 {
    #[cfg(target_os = "macos")]
    let mac_app = crate::platform::setup_macos();

    let cfg = Config::resolve();
    let status_item = MenuItem::builder()
        .id(MenuId::new("status"))
        .text(status_with_account(&cfg))
        .enabled(false)
        .build();
    let sync_item = MenuItem::builder()
        .id(MenuId::new("sync"))
        .text("Sync to cloud")
        .enabled(true)
        .build();
    let restore_item = MenuItem::builder()
        .id(MenuId::new("restore"))
        .text("Restore from cloud")
        .enabled(true)
        .build();
    let cleanup_item = MenuItem::builder()
        .id(MenuId::new("cleanup"))
        .text("Clean up cloud storage")
        .enabled(true)
        .build();
    let signout_item = MenuItem::builder()
        .id(MenuId::new("signout"))
        .text("Sign out")
        .enabled(true)
        .build();
    let quit_item = MenuItem::builder()
        .id(MenuId::new("quit"))
        .text("Quit y4y0 Cloud")
        .enabled(true)
        .build();

    let menu = Menu::new();
    let sep = PredefinedMenuItem::separator();
    for item in [&status_item, &sync_item, &restore_item, &cleanup_item, &signout_item] {
        if let Err(e) = menu.append(item) {
            eprintln!("y4y0-cloud: cannot build the tray menu: {e}");
            return 1;
        }
    }
    if let Err(e) = menu.append(&sep) {
        eprintln!("y4y0-cloud: cannot build the tray menu: {e}");
        return 1;
    }
    if let Err(e) = menu.append(&quit_item) {
        eprintln!("y4y0-cloud: cannot build the tray menu: {e}");
        return 1;
    }

    let (rgba, w, h) = cloud_icon_rgba();
    let icon = match Icon::from_rgba(rgba, w, h) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("y4y0-cloud: cannot create the tray icon: {e}");
            return 1;
        }
    };
    // Template icons are macOS-only in tray-icon; other platforms use the plain icon.
    let builder = TrayIconBuilder::new().with_menu(Box::new(menu));
    #[cfg(target_os = "macos")]
    let builder = builder.with_icon_templated(icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.with_icon(icon);
    let mut _tray = match builder
        .with_tooltip("y4y0 Cloud")
        .with_menu_on_left_click(true)
        .with_menu_on_right_click(true)
        .build()
    {
        Ok(t) => t,
        Err(_) => {
            // No tray here (e.g. a headless guest with no D-Bus session
            // bus): the CLI flags are the interface, so show usage
            // instead of failing on the tray backend error.
            eprintln!("{}", no_tray_message());
            return 0;
        }
    };
    #[cfg(target_os = "macos")]
    {
        // Run one event-pump slice now that launching has finished, then
        // refresh the tray click view's frame: tray-icon sizes that subview
        // from the status button frame at creation time, before the first
        // display cycle has laid the button out. Re-setting the (unchanged)
        // tooltip makes tray-icon resync the frame to the laid-out button.
        crate::platform::pump_macos(&mac_app);
        let _ = _tray.set_tooltip(Some("y4y0 Cloud"));
        crate::platform::log_tray_geometry(&_tray);
    }
    eprintln!("y4y0-cloud: tray icon ready (right-click or click for Sync / Restore / Sign out / Quit)");

    let (tx, rx) = mpsc::channel::<OpOutcome>();
    let mut busy = false;

    loop {
        #[cfg(target_os = "macos")]
        crate::platform::pump_macos(&mac_app);
        #[cfg(not(target_os = "macos"))]
        std::thread::sleep(Duration::from_millis(100));

        // Tray clicks (diagnostic: proves whether clicks reach the tray icon
        // at all; the menu itself is opened by the tray-icon crate).
        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button,
                button_state,
                ..
            } = event
            {
                eprintln!("y4y0-cloud: tray click {button:?} ({button_state:?})");
            }
        }

        // Menu commands.
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            eprintln!("y4y0-cloud: menu event {}", event.id().0);
            match event.id().0.as_str() {
                "quit" => return 0,
                "sync" | "restore" | "cleanup" | "signout" => {
                    let op = match event.id().0.as_str() {
                        "sync" => Op::Sync,
                        "cleanup" => Op::Cleanup,
                        "signout" => Op::SignOut,
                        _ => Op::Restore,
                    };
                    if busy {
                        status_item.set_text("Sync already in progress…");
                        continue;
                    }
                    let cfg_now = Config::resolve();
                    if !cfg_now.is_configured() {
                        status_item.set_text(status_with_account(&cfg_now));
                        prompt::show_error("y4y0 Cloud", &cfg_now.missing_message());
                        eprintln!("y4y0-cloud: {}", cfg_now.missing_message());
                        continue;
                    }
                    status_item.set_text(op.busy_status());
                    busy = true;
                    let tx = tx.clone();
                    let state_path = cfg_now.state_path.clone();
                    std::thread::spawn(move || {
                        let result = run_op(op, &cfg_now);
                        let account = signed_in_username(&cfg_now);
                        let service_url = cfg_now.service_url.clone();
                        let _ = tx.send(OpOutcome {
                            op,
                            result,
                            state_path,
                            account,
                            service_url,
                        });
                    });
                }
                _ => {}
            }
        }

        // Worker completions.
        while let Ok(outcome) = rx.try_recv() {
            busy = false;
            let account_label = if outcome.account.is_empty() {
                "not signed in".to_string()
            } else {
                outcome.account.clone()
            };
            let outcome_status = format!(
                "{} — {account_label}",
                status_text(load_state(&outcome.state_path).as_ref())
            );
            match outcome.result {
                Ok(result) => {
                    if outcome.op != Op::SignOut {
                        save_state(&outcome.state_path, now_unix(), outcome.op.state_action());
                    }
                    status_item.set_text(&outcome_status);
                    let who = if outcome.account.is_empty() {
                        outcome.service_url.clone()
                    } else {
                        outcome.account.clone()
                    };
                    let msg = outcome.op.success_message(&result, &who);
                    prompt::show_success(&msg);
                }
                Err(e) => {
                    status_item.set_text(&outcome_status);
                    prompt::show_error("y4y0 Cloud", &e);
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSEventMask, NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::{NSDate, NSDefaultRunLoopMode};

    /// Make this a menu-bar accessory app (no Dock icon), finish launching
    /// it, and return the application.
    ///
    /// Finishing launch is not optional: creating the shared NSApplication
    /// and an NSStatusItem is enough for the icon to appear in the menu
    /// bar, but mouse events for the status item are only pulled off the
    /// AppKit event queue and delivered to the status item view once the
    /// application has finished launching and its event loop is being
    /// pumped (see `pump_macos`). That was the bug: the icon showed, but
    /// left- and right-clicks reached no handler, so tray-icon's click
    /// view never opened the menu.
    pub fn setup_macos() -> objc2::rc::Retained<NSApplication> {
        let mtm = MainThreadMarker::new().expect("tray must start on the main thread");
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        app.finishLaunching();
        app
    }

    /// Pump the AppKit event queue for ~100 ms: pull events with
    /// `nextEventMatchingMask` (which also spins the run loop until the
    /// deadline) and dispatch each with `sendEvent`, updating windows
    /// after each one. This is the cycle `[NSApp run]` performs;
    /// reproducing it in short slices lets tray clicks (including the
    /// nested menu-tracking loop tray-icon starts from its mouseDown
    /// handler) be delivered while the caller still polls its channels
    /// between slices. Spinning the bare NSRunLoop alone does not deliver
    /// status-item mouse events.
    pub fn pump_macos(app: &objc2::rc::Retained<NSApplication>) {
        let deadline = NSDate::dateWithTimeIntervalSinceNow(0.1);
        // SAFETY: NSDefaultRunLoopMode is a process-lifetime constant string.
        let mode = unsafe { NSDefaultRunLoopMode };
        while let Some(event) = app.nextEventMatchingMask_untilDate_inMode_dequeue(
            NSEventMask::all(),
            Some(&deadline),
            mode,
            true,
        ) {
            app.sendEvent(&event);
            app.updateWindows();
        }
        app.updateWindows();
    }

    /// Log the status item button geometry once at startup. The tray-icon
    /// crate sizes its click-receiving subview from the button frame at
    /// creation time, so a sane size and window here rule out "the click
    /// view has no area to receive clicks".
    pub fn log_tray_geometry(tray: &tray_icon::TrayIcon) {
        let mtm = MainThreadMarker::new().expect("tray must start on the main thread");
        match tray.ns_status_item() {
            Some(item) => match item.button(mtm) {
                Some(button) => {
                    let frame = button.frame();
                    eprintln!(
                        "y4y0-cloud: tray button frame {:.0}x{:.0} at ({:.0},{:.0}), \
                         window: {}",
                        frame.size.width,
                        frame.size.height,
                        frame.origin.x,
                        frame.origin.y,
                        button.window().is_some(),
                    );
                }
                None => eprintln!("y4y0-cloud: tray status item has no button"),
            },
            None => eprintln!("y4y0-cloud: tray has no status item"),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [] => tray_main(),
        [a] if a == "--sync" => cli_op(Op::Sync),
        [a] if a == "--restore" => cli_op(Op::Restore),
        [a] if a == "--cleanup" => cli_op(Op::Cleanup),
        [a] if a == "--login" => cli_login(),
        [a] if a == "--logout" => cli_logout(),
        [a] if a == "--check" => cli_check(),
        [a] if a == "--help" || a == "-h" => {
            print!("{USAGE}");
            0
        }
        [a] if a == "--version" || a == "-V" => {
            println!("y4y0-cloud {VERSION}");
            0
        }
        _ => {
            eprintln!("unknown argument(s): {}\n\n{USAGE}", args.join(" "));
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tray_message_points_at_cli_flags_without_dbus_error() {
        let text = no_tray_message();
        assert!(text.contains("no system tray is available in this environment"));
        for flag in ["--sync", "--restore", "--check", "--login", "--logout"] {
            assert!(text.contains(flag), "missing {flag}");
        }
        assert!(!text.contains("cannot create the system tray icon"));
        assert!(!text.contains("D-Bus connection error"));
    }
}
