//! Feather AV desktop app.
//!
//! A tray-resident Win32 shell around the `fengine` scanner. It stays in
//! shadow mode on purpose: Windows Defender remains the registered
//! anti-malware provider, and this app only reports what it finds.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod events;
mod gfx;
mod live;
mod quarantine;
mod scanjob;
mod settings;
mod status;
// Mirrors docs/ui/tokens.json one-for-one; the GUI consumes a subset of the tokens.
#[allow(dead_code)]
mod theme;
mod ui;
// Hand-written Win32 bindings shared with `feather-wsc`; each binary uses a subset.
#[allow(dead_code)]
mod win32;

fn main() {
    let code = ui::run();
    std::process::exit(code);
}
