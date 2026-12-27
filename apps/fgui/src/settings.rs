//! Registry-backed settings and on-disk locations.
//!
//! Everything Feather AV writes lives under `HKCU`, so the app needs no
//! administrator rights. Machine-wide keys are only ever *read* to display the
//! state of Windows Defender, Windows Firewall and SmartScreen; nothing under
//! `HKLM` is modified.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use crate::win32::{
    wide, Hkey, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ,
};

const APP_KEY: &str = "Software\\FeatherAV";
const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "FeatherAV";
const ALLOW_EMPTY_VALUE: &str = "AllowEmptyDb";
const LIVE_ENABLED_VALUE: &str = "LiveEnabled";

/// Directory for the database, the last scan log and the live log.
pub fn data_dir() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(base) if !base.is_empty() => PathBuf::from(base).join("FeatherAV"),
        _ => match std::env::current_exe() {
            Ok(exe) => exe
                .parent()
                .map(|parent| parent.join("FeatherAV"))
                .unwrap_or_else(|| PathBuf::from("FeatherAV")),
            Err(_) => PathBuf::from("FeatherAV"),
        },
    }
}

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("hashes.txt")
}

pub fn live_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("live-log.txt")
}

/// Directory for YARA-style detection rules. Scans and real-time protection
/// enable the rules and PE heuristics when this directory exists.
pub fn rules_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("rules")
}

pub fn allow_empty() -> bool {
    read_dword(APP_KEY, ALLOW_EMPTY_VALUE).unwrap_or(0) != 0
}

pub fn set_allow_empty(enabled: bool) -> Result<(), String> {
    write_dword(APP_KEY, ALLOW_EMPTY_VALUE, enabled as u32)
}

/// Real-time protection is on by default; the watcher idles until signatures
/// exist.
pub fn live_enabled() -> bool {
    read_dword(APP_KEY, LIVE_ENABLED_VALUE)
        .map(|value| value != 0)
        .unwrap_or(true)
}

pub fn set_live_enabled(enabled: bool) -> Result<(), String> {
    write_dword(APP_KEY, LIVE_ENABLED_VALUE, enabled as u32)
}

/// True when the `Run` value exists and points at this executable.
///
/// A stale value left behind by a moved installation is reported as off: it
/// would not start this copy of the app.
pub fn autostart_enabled() -> bool {
    let Some(value) = read_string(RUN_KEY, RUN_VALUE) else {
        return false;
    };
    match std::env::current_exe() {
        Ok(exe) => run_value_targets_exe(&value, &exe),
        Err(_) => true,
    }
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|err| err.to_string())?;
        write_string(RUN_KEY, RUN_VALUE, &quote_for_run(&exe))
    } else {
        delete_value(RUN_KEY, RUN_VALUE)
    }
}

/// Quote an executable path for the `Run` key. Windows passes the raw command
/// line to `CreateProcess`, so an unquoted path with spaces would be split.
pub fn quote_for_run(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// Compare a `Run` value with the expected executable path.
pub fn run_value_targets_exe(value: &str, exe: &Path) -> bool {
    let value = value.trim();
    let candidate = if let Some(rest) = value.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        // Unquoted values cannot contain spaces; take the first token.
        value.split_whitespace().next().unwrap_or(value)
    };
    candidate.eq_ignore_ascii_case(&exe.display().to_string())
}

// Machine-wide reads used by the protection-status page. These never write.
pub fn read_machine_dword(sub_key: &str, value_name: &str) -> Option<u32> {
    read_dword_at(HKEY_LOCAL_MACHINE, sub_key, value_name)
}

pub fn read_machine_string(sub_key: &str, value_name: &str) -> Option<String> {
    read_string_at(HKEY_LOCAL_MACHINE, sub_key, value_name)
}

pub fn read_user_dword(sub_key: &str, value_name: &str) -> Option<u32> {
    read_dword_at(HKEY_CURRENT_USER, sub_key, value_name)
}

fn open_key(root: Hkey, sub_key: &str, sam: u32) -> Result<Hkey, i32> {
    let sub_key = wide(sub_key);
    let mut key: Hkey = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, sub_key.as_ptr(), 0, sam, &mut key) };
    if rc == ERROR_SUCCESS {
        Ok(key)
    } else {
        Err(rc)
    }
}

fn create_key(sub_key: &str) -> Result<Hkey, i32> {
    let sub_key = wide(sub_key);
    let mut key: Hkey = std::ptr::null_mut();
    let mut disposition = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            std::ptr::null_mut::<c_void>(),
            &mut key,
            &mut disposition,
        )
    };
    if rc == ERROR_SUCCESS {
        Ok(key)
    } else {
        Err(rc)
    }
}

fn close_key(key: Hkey) {
    unsafe {
        RegCloseKey(key);
    }
}

fn read_string(sub_key: &str, value_name: &str) -> Option<String> {
    read_string_at(HKEY_CURRENT_USER, sub_key, value_name)
}

fn read_string_at(root: Hkey, sub_key: &str, value_name: &str) -> Option<String> {
    let key = open_key(root, sub_key, KEY_QUERY_VALUE).ok()?;
    let value_name = wide(value_name);

    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buffer.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    close_key(key);

    if rc != ERROR_SUCCESS || kind != REG_SZ {
        return None;
    }

    let units = (size as usize / 2).min(buffer.len());
    let end = buffer[..units]
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

fn read_dword(sub_key: &str, value_name: &str) -> Option<u32> {
    read_dword_at(HKEY_CURRENT_USER, sub_key, value_name)
}

fn read_dword_at(root: Hkey, sub_key: &str, value_name: &str) -> Option<u32> {
    let key = open_key(root, sub_key, KEY_QUERY_VALUE).ok()?;
    let value_name = wide(value_name);

    let mut value = 0u32;
    let mut size = 4u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            &mut value as *mut u32 as *mut u8,
            &mut size,
        )
    };
    close_key(key);

    if rc == ERROR_SUCCESS && kind == REG_DWORD && size == 4 {
        Some(value)
    } else {
        None
    }
}

fn write_string(sub_key: &str, value_name: &str, value: &str) -> Result<(), String> {
    let key = create_key(sub_key).map_err(|rc| format!("registry error {rc}"))?;
    let value_name = wide(value_name);
    let value = wide(value);

    let rc = unsafe {
        RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            REG_SZ,
            value.as_ptr() as *const u8,
            (value.len() * 2) as u32,
        )
    };
    close_key(key);

    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("registry error {rc}"))
    }
}

fn write_dword(sub_key: &str, value_name: &str, value: u32) -> Result<(), String> {
    let key = create_key(sub_key).map_err(|rc| format!("registry error {rc}"))?;
    let value_name = wide(value_name);

    let rc = unsafe {
        RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            4,
        )
    };
    close_key(key);

    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("registry error {rc}"))
    }
}

fn delete_value(sub_key: &str, value_name: &str) -> Result<(), String> {
    let key = match open_key(HKEY_CURRENT_USER, sub_key, KEY_SET_VALUE) {
        Ok(key) => key,
        // Nothing to remove: the feature was already off.
        Err(ERROR_FILE_NOT_FOUND) => return Ok(()),
        Err(rc) => return Err(format!("registry error {rc}")),
    };
    let value_name = wide(value_name);

    let rc = unsafe { RegDeleteValueW(key, value_name.as_ptr()) };
    close_key(key);

    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("registry error {rc}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_value_quotes_paths_with_spaces() {
        let path = Path::new(r"C:\Program Files\Feather\feather-app.exe");
        assert_eq!(
            quote_for_run(path),
            "\"C:\\Program Files\\Feather\\feather-app.exe\""
        );
    }

    #[test]
    fn database_lives_in_the_data_folder() {
        let dir = Path::new(r"C:\Users\test\AppData\Local\FeatherAV");
        assert_eq!(db_path(dir), dir.join("hashes.txt"));
        assert_eq!(live_log_path(dir), dir.join("live-log.txt"));
        assert_eq!(rules_dir(dir), dir.join("rules"));
    }

    #[test]
    fn run_value_must_point_at_this_executable() {
        let exe = Path::new(r"C:\Tools\Feather\feather-app.exe");
        assert!(run_value_targets_exe(
            "\"C:\\Tools\\Feather\\feather-app.exe\"",
            exe
        ));
        assert!(run_value_targets_exe(
            "c:\\tools\\feather\\FEATHER-APP.EXE",
            exe
        ));
        assert!(!run_value_targets_exe("\"C:\\Old\\feather-app.exe\"", exe));
        assert!(!run_value_targets_exe("", exe));
    }
}
