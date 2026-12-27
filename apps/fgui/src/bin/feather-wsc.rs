//! Console helper for opt-in Windows Security Center (WSC) registration tests.
//!
//! This is a separate binary from `feather-app` so warnings and the typed
//! confirmation run in a normal console (the GUI binary is a Windows-subsystem
//! executable and has no console). It shares the `win32` bindings and the
//! `wsc` module with the rest of the app; the GUI itself never calls it and
//! shadow mode remains the default.

#[allow(dead_code)]
#[path = "../win32.rs"]
mod win32;

#[path = "../wsc.rs"]
mod wsc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = wsc::run_cli(&args);
    std::process::exit(code);
}
