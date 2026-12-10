// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! y4y0 Cloud: a plain Rust system-tray app (no Tauri, no webview) that
//! manually syncs the y4y0 snapshot file — data disk image plus page
//! settings JSON — to a private Cloudflare R2 bucket, encrypted with a
//! passphrase. Sync is manual only: "Sync to cloud" uploads, "Restore from
//! cloud" downloads. There is no background or automatic sync.
//!
//! Run with no arguments for the tray icon. The `--sync`, `--restore`, and
//! `--check` flags run the same operations from a terminal (useful for
//! setup checks and scripts); they change nothing about the tray behavior.

mod config;
mod crypto;
mod delta;
mod manifest;
mod prompt;
mod r2;
mod snapshot;
mod util;

use std::path::PathBuf;
use std::sync::mpsc;
#[cfg(not(target_os = "macos"))]
use std::time::Duration;

use config::{load_state, save_state, status_text, Config};
use delta::{restore_snapshot, sync_snapshot, RestoreReport, SyncReport};
use r2::R2Store;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};
use util::{human_bytes, now_unix, Res};

const VERSION: &str = "0.1.0";
const USAGE: &str = "\
y4y0-cloud — manual tray sync of the y4y0 snapshot to private R2 storage

USAGE:
  y4y0-cloud            Run in the system tray (menu: Sync / Restore / Quit)
  y4y0-cloud --sync     Upload only the disk chunks that changed (delta sync)
  y4y0-cloud --restore  Download the manifest and chunks, reassemble the snapshot
  y4y0-cloud --check    Show resolved R2/snapshot settings (secrets hidden)
  y4y0-cloud --version  Print the version
  y4y0-cloud --help     Show this help

CONFIGURATION:
  Environment variables R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY
  (see README for the full list), or ~/y4y0-cloud/config.txt. The snapshot
  defaults to ~/y4y0-cloud/snapshot.y4y0snap. The encryption passphrase is
  prompted for, or read from Y4Y0_CLOUD_PASSPHRASE when set.
";

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Sync,
    Restore,
}

impl Op {
    fn state_action(self) -> &'static str {
        match self {
            Op::Sync => "sync",
            Op::Restore => "restore",
        }
    }
    fn busy_status(self) -> &'static str {
        match self {
            Op::Sync => "Syncing to cloud…",
            Op::Restore => "Restoring from cloud…",
        }
    }
    fn success_message(self, result: &OpResult, bucket: &str) -> String {
        match result {
            OpResult::Sync(report) => report.message(bucket),
            OpResult::Restore(report) => report.message(bucket),
        }
    }
}

enum OpResult {
    Sync(SyncReport),
    Restore(RestoreReport),
}

/// One full manual operation: resolve config, prompt, transfer.
/// Runs on a worker thread in tray mode (blocking I/O, no async runtime).
fn run_op(op: Op, cfg: &Config) -> Res<OpResult> {
    if !cfg.is_configured() {
        return Err(cfg.missing_message());
    }
    let passphrase = prompt::get_passphrase(op == Op::Sync)?;
    let store = R2Store::new(cfg);
    match op {
        Op::Sync => Ok(OpResult::Sync(sync_snapshot(&store, cfg, &passphrase)?)),
        Op::Restore => Ok(OpResult::Restore(restore_snapshot(
            &store,
            cfg,
            &passphrase,
        )?)),
    }
}

fn cli_op(op: Op) -> i32 {
    let cfg = Config::resolve();
    match run_op(op, &cfg) {
        Ok(result) => {
            save_state(&cfg.state_path, now_unix(), op.state_action());
            println!("{}", op.success_message(&result, &cfg.bucket));
            0
        }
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
    println!("  snapshot file: {}", cfg.snapshot_path.display());
    println!(
        "  snapshot size: {}",
        match std::fs::metadata(&cfg.snapshot_path) {
            Ok(m) => human_bytes(m.len()),
            Err(_) => "missing (export it from the y4y0 page first)".to_string(),
        }
    );
    println!("  state file:    {}", cfg.state_path.display());
    println!(
        "  last sync:     {}",
        status_text(load_state(&cfg.state_path).as_ref())
    );
    let local_manifest_status = match std::fs::read(&cfg.manifest_path) {
        Ok(bytes) => match manifest::Manifest::from_json(&bytes) {
            Ok(m) => format!("{} chunks known in cloud", m.chunks.len()),
            Err(_) => "unreadable (sync will re-upload every chunk)".to_string(),
        },
        Err(_) => "missing (first sync uploads every chunk)".to_string(),
    };
    println!("  bucket:        {}", cfg.bucket);
    println!("  manifest key:  {}", cfg.manifest_key);
    println!(
        "  local manifest: {} ({})",
        cfg.manifest_path.display(),
        local_manifest_status
    );
    println!("  region:        {}", cfg.region);
    println!("  endpoint:      {}", cfg.endpoint_base);
    println!(
        "  account id:    {}",
        if cfg.account_id.is_empty() { "<missing>" } else { &cfg.account_id }
    );
    println!(
        "  access key:    {}",
        if cfg.access_key_id.is_empty() { "<missing>" } else { "<set>" }
    );
    println!(
        "  secret key:    {}",
        if cfg.secret_access_key.is_empty() { "<missing>" } else { "<set>" }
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
    if cfg.is_configured() {
        println!("  status:        R2 configured");
        0
    } else {
        println!("  status:        R2 NOT configured (missing: {})", cfg.missing().join(", "));
        eprintln!("\n{}", cfg.missing_message());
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
    bucket: String,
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
        .text(status_text(load_state(&cfg.state_path).as_ref()))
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
    let quit_item = MenuItem::builder()
        .id(MenuId::new("quit"))
        .text("Quit y4y0 Cloud")
        .enabled(true)
        .build();

    let menu = Menu::new();
    let sep = PredefinedMenuItem::separator();
    for item in [&status_item, &sync_item, &restore_item] {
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
    let mut _tray = match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_icon_templated(icon)
        .with_tooltip("y4y0 Cloud")
        .with_menu_on_left_click(true)
        .with_menu_on_right_click(true)
        .build()
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("y4y0-cloud: cannot create the system tray icon: {e}");
            return 1;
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
    eprintln!("y4y0-cloud: tray icon ready (right-click or click for Sync / Restore / Quit)");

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
                "sync" | "restore" => {
                    let op = if event.id().0 == "sync" { Op::Sync } else { Op::Restore };
                    if busy {
                        status_item.set_text("Sync already in progress…");
                        continue;
                    }
                    let cfg_now = Config::resolve();
                    if !cfg_now.is_configured() {
                        status_item
                            .set_text(status_text(load_state(&cfg_now.state_path).as_ref()));
                        prompt::show_error("y4y0 Cloud", &cfg_now.missing_message());
                        eprintln!("y4y0-cloud: {}", cfg_now.missing_message());
                        continue;
                    }
                    status_item.set_text(op.busy_status());
                    busy = true;
                    let tx = tx.clone();
                    let state_path = cfg_now.state_path.clone();
                    std::thread::spawn(move || {
                        let bucket = cfg_now.bucket.clone();
                        let result = run_op(op, &cfg_now);
                        let _ = tx.send(OpOutcome {
                            op,
                            result,
                            state_path,
                            bucket,
                        });
                    });
                }
                _ => {}
            }
        }

        // Worker completions.
        while let Ok(outcome) = rx.try_recv() {
            busy = false;
            match outcome.result {
                Ok(result) => {
                    save_state(&outcome.state_path, now_unix(), outcome.op.state_action());
                    status_item.set_text(status_text(
                        load_state(&outcome.state_path).as_ref(),
                    ));
                    let msg = outcome
                        .op
                        .success_message(&result, &outcome.bucket.clone());
                    prompt::show_success(&msg);
                }
                Err(e) => {
                    status_item
                        .set_text(status_text(load_state(&outcome.state_path).as_ref()));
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
