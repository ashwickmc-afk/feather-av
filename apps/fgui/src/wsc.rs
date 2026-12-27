//! Opt-in Windows Security Center (WSC) provider registration for test VMs.
//!
//! Feather AV stays in shadow mode by default. This module is used only by the
//! `feather-wsc` console helper: `status` is read-only, while `register` and
//! `unregister` ask for elevation (UAC), print a warning and require a typed
//! confirmation before touching the provider key:
//!
//! `HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av\{GUID}`
//!
//! Only that provider key is written (and `unregister` removes only that key).
//! `RegCreateKeyExW` may additionally create missing parent keys along
//! `SOFTWARE\Microsoft\Security Center\Provider\Av` if they do not exist; on a
//! normal Windows installation they already exist.
//!
//! Windows can put Microsoft Defender Antivirus into passive mode when a
//! third-party antivirus provider reports healthy. That is why this is a
//! test-VM tool, not part of the app's default behavior. The record stores a
//! static state; nothing here keeps it updated while Feather AV runs or stops.

use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::win32::{
    is_user_an_admin, shell_execute_runas, wide, wsc_provider_health, Hkey, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
    KEY_WOW64_64KEY, REG_DWORD, REG_SZ,
};

/// Stable identifier for Feather AV's test provider record. Change this only
/// together with [`PROVIDER_SUBKEY`].
pub const PROVIDER_GUID: &str = "{CD172D2A-03C7-4B81-9827-55703C1E20EE}";
pub const PROVIDER_SUBKEY: &str =
    "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{CD172D2A-03C7-4B81-9827-55703C1E20EE}";
const DEFENDER_SUBKEY: &str =
    "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";
pub const DISPLAY_NAME: &str = "Feather AV (test)";
/// Packed provider state observed on a healthy Defender record on this machine
/// (`STATE` = 0x61100). The bit layout is not publicly documented, so the
/// helper writes the observed healthy pattern and labels the registration
/// test-only. It is never updated automatically.
pub const HEALTHY_STATE: u32 = 0x0006_1100;
pub const CONFIRM_REGISTER: &str = "REGISTER WSC";
pub const CONFIRM_UNREGISTER: &str = "UNREGISTER WSC";
pub const PRODUCT_EXE_NAME: &str = "feather-app.exe";
const HELPER_EXE_NAME: &str = "feather-wsc.exe";

const VALUE_GUID: &str = "GUID";
const VALUE_DISPLAY_NAME: &str = "DISPLAYNAME";
const VALUE_PRODUCT_EXE: &str = "PRODUCTEXE";
const VALUE_REPORTING_EXE: &str = "REPORTINGEXE";
const VALUE_STATE: &str = "STATE";

const DEFENDER_POLICY: &str =
    "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
const DEFENDER_LOCAL: &str = "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
const WSC_SECURITY_PROVIDER_ANTIVIRUS: u32 = 0x0004;
/// `REG_CREATED_NEW_KEY` / `REG_OPENED_EXISTING_KEY` dispositions returned by
/// `RegCreateKeyExW`.
const REG_CREATED_NEW_KEY: u32 = 1;
const REG_OPENED_EXISTING_KEY: u32 = 2;
const MAX_REG_STRING_UNITS: usize = 2048;

const HELP: &str = "\
feather-wsc - opt-in Windows Security Center (WSC) test helper for Feather AV

Usage:
  feather-wsc status       Show WSC health, provider record and Defender state (read-only)
  feather-wsc register     Request elevation, confirm, then register Feather AV (test)
  feather-wsc unregister   Request elevation, confirm, then remove the provider record
  feather-wsc help         Show this text

Aliases: --wsc-status, --wsc-register, --wsc-unregister, --status, --register, --unregister

Exit codes:
  0  success (help/status printed, or register/unregister completed when elevated)
  1  failed (UAC request failed, registration/unregistration failed, or the helper
     could not locate its own executable)
  2  confirmation missing, declined or did not match, or bad arguments
  3  elevated helper launched through UAC; awaiting confirmation in the elevated
     window; this parent process changed nothing

Only the provider key below (plus any missing parent keys) is ever written, and only
after UAC and a typed confirmation:
  HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{CD172D2A-03C7-4B81-9827-55703C1E20EE}

`register` points PRODUCTEXE/REPORTINGEXE at the sibling feather-app.exe. If that file
is not beside the helper, it falls back to the helper's own path and prints a warning;
\"Open app\" and reporting will not work as intended in that case.

Default app behavior is unchanged: Feather AV stays in shadow mode and never touches
Windows Defender, Windows Security Center or this key on its own. Registering can make
Windows put Defender into passive mode, so use this only in a virtual machine you can
restore. `status` is read-only and needs no elevation.";

const REGISTER_WARNING: &str = "\
WARNING - TEST VIRTUAL MACHINE USE ONLY.

Registering Feather AV as an antivirus provider in Windows Security Center can make
Windows put Microsoft Defender Antivirus into passive mode. Feather AV is user-mode,
post-write protection only: it does not block a file before it executes, has no AMSI,
behaviour monitoring, cloud reputation or update service, and keeps its signature
database in a user-writable folder. Windows may show a green security state while real
protection is weaker.

This helper writes one provider record with a static STATE value and does not update it
later, even if Feather AV stops running. Only continue in a VM you can restore, and use
`feather-wsc unregister` to remove it.";

const REGISTER_SUCCESS_NOTE: &str = "\
Windows may now treat Feather AV as an antivirus provider. Run `feather-wsc status` and
check Windows Security. Run `feather-wsc unregister` to undo this.";

const UNREGISTER_WARNING: &str = "\
This removes the Feather AV (test) provider record from Windows Security Center.
Windows should re-enable Microsoft Defender Antivirus on its own. Verify with
`feather-wsc status` and Windows Security after continuing.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Status,
    Register,
    Unregister,
    Help,
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    match args {
        [] => Ok(Command::Help),
        [arg] => match arg.as_str() {
            "status" | "--status" | "--wsc-status" => Ok(Command::Status),
            "register" | "--register" | "--wsc-register" => Ok(Command::Register),
            "unregister" | "--unregister" | "--wsc-unregister" => Ok(Command::Unregister),
            "help" | "--help" | "-h" | "/?" => Ok(Command::Help),
            other => Err(format!(
                "unknown command '{other}' (expected status, register, unregister or help)"
            )),
        },
        _ => Err("expected exactly one command (status, register, unregister or help)".to_string()),
    }
}

pub fn confirm_matches(answer: &str, phrase: &str) -> bool {
    answer.trim().eq_ignore_ascii_case(phrase)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRecord {
    pub guid: String,
    pub display_name: String,
    pub product_exe: String,
    pub reporting_exe: String,
    pub state: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Sz(String),
    Dword(u32),
}

pub fn build_record(product_exe: &Path) -> ProviderRecord {
    let exe = product_exe.display().to_string();
    ProviderRecord {
        guid: PROVIDER_GUID.to_string(),
        display_name: DISPLAY_NAME.to_string(),
        product_exe: exe.clone(),
        reporting_exe: exe,
        state: HEALTHY_STATE,
    }
}

pub fn provider_values(record: &ProviderRecord) -> Vec<(&'static str, RegValue)> {
    vec![
        (VALUE_GUID, RegValue::Sz(record.guid.clone())),
        (
            VALUE_DISPLAY_NAME,
            RegValue::Sz(record.display_name.clone()),
        ),
        (VALUE_PRODUCT_EXE, RegValue::Sz(record.product_exe.clone())),
        (
            VALUE_REPORTING_EXE,
            RegValue::Sz(record.reporting_exe.clone()),
        ),
        (VALUE_STATE, RegValue::Dword(record.state)),
    ]
}

/// Resolve the GUI executable a registration should point at: the sibling
/// `feather-app.exe` when present, otherwise the helper itself. Pure apart from
/// one `is_file` check so tests can exercise both branches.
pub fn resolve_product_exe(helper_exe: &Path) -> PathBuf {
    let sibling = helper_exe.with_file_name(PRODUCT_EXE_NAME);
    if sibling.is_file() {
        sibling
    } else {
        helper_exe.to_path_buf()
    }
}

pub trait ProviderStore {
    fn read_own(&self) -> Result<Option<ProviderRecord>, String>;
    fn read_defender(&self) -> Option<ProviderRecord>;
    fn write_own(&self, record: &ProviderRecord) -> Result<(), String>;
    /// Returns `true` when a record was removed and `false` when none existed.
    fn delete_own(&self) -> Result<bool, String>;
    fn defender_realtime(&self) -> Option<bool>;
    fn antivirus_health(&self) -> Option<u32>;
}

pub fn register(store: &dyn ProviderStore, product_exe: &Path) -> Result<String, String> {
    if !product_exe.is_absolute() {
        return Err("product executable path must be absolute".to_string());
    }
    let record = build_record(product_exe);
    let helper_fallback = product_exe
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case(HELPER_EXE_NAME))
        .unwrap_or(false);
    let existed = store.read_own()?.is_some();
    store.write_own(&record)?;

    let verified = match store.read_own() {
        Ok(Some(saved)) if saved == record => Ok(()),
        Ok(Some(_)) => Err("verification after write failed: stored values differ".to_string()),
        Ok(None) => Err("verification after write failed: provider key not found".to_string()),
        Err(err) => Err(format!("verification after write failed: {err}")),
    };

    match verified {
        Ok(()) => {
            if helper_fallback {
                Ok(format!(
                    "Registered \"{}\" under HKLM\\{PROVIDER_SUBKEY}\n\
                     Warning: PRODUCTEXE points at feather-wsc.exe itself because feather-app.exe was not found beside it; \"Open app\" and reporting will not work as intended.",
                    record.display_name
                ))
            } else {
                Ok(format!(
                    "Registered \"{}\" under HKLM\\{PROVIDER_SUBKEY}",
                    record.display_name
                ))
            }
        }
        Err(err) => {
            if existed {
                Err(err)
            } else {
                match store.delete_own() {
                    Ok(_) => Err(err),
                    Err(rollback) => Err(format!(
                        "{err}; rollback delete failed: {rollback}. Run `feather-wsc status` to see the current record."
                    )),
                }
            }
        }
    }
}

pub fn unregister(store: &dyn ProviderStore) -> Result<String, String> {
    if store.delete_own()? {
        Ok(format!("Removed HKLM\\{PROVIDER_SUBKEY}"))
    } else {
        Ok("Feather AV (test) was not registered; nothing to remove.".to_string())
    }
}

pub fn health_label(code: u32) -> &'static str {
    match code {
        0 => "Good",
        1 => "Not monitored",
        2 => "Poor",
        3 => "Snooze",
        _ => "Unknown",
    }
}

pub fn render_status(store: &dyn ProviderStore, expected_exe: &Path) -> String {
    let mut out = String::new();
    out.push_str("Feather AV - Windows Security Center (WSC) test status\n\n");

    let health = store.antivirus_health();
    match health {
        Some(code) => out.push_str(&format!(
            "WSC antivirus health : {} ({code})\n",
            health_label(code)
        )),
        None => out.push_str(
            "WSC antivirus health : Unavailable (WSC service not running or call failed)\n",
        ),
    }

    let defender_rtp = match store.defender_realtime() {
        Some(true) => "On",
        Some(false) => "Off",
        None => "Unknown (tamper protection may block registry reads)",
    };
    out.push_str(&format!("Defender RTP registry : {defender_rtp}\n"));

    match store.read_own() {
        Ok(Some(record)) => {
            out.push_str(
                "Feather WSC provider : registered (TEST RECORD; Defender may be passive)\n",
            );
            out.push_str(&format!("  Key       : HKLM\\{PROVIDER_SUBKEY}\n"));
            out.push_str(&format!("  Display   : {}\n", record.display_name));
            out.push_str(&format!("  STATE     : 0x{:08X}\n", record.state));
            out.push_str(&format!("  Product   : {}\n", record.product_exe));
            out.push_str(&format!("  Reporting : {}\n", record.reporting_exe));
            let expected = expected_exe.display().to_string();
            if !record.product_exe.eq_ignore_ascii_case(&expected) {
                out.push_str(&format!(
                    "  Note      : this helper copy would register {expected}\n"
                ));
            }
            if !record.reporting_exe.eq_ignore_ascii_case(&expected) {
                out.push_str(&format!(
                    "  Note      : REPORTINGEXE differs from this helper copy's reporting path {expected}\n"
                ));
            }
            out.push_str(
                "  Note      : STATE is static; nothing updates it when the app starts or stops.\n",
            );
            if health == Some(0) {
                out.push_str(
                    "  Warning   : \"Good\" reflects the static test record; it does not prove Defender is active.\n",
                );
            }
        }
        Ok(None) => out.push_str("Feather WSC provider : not registered (shadow mode)\n"),
        Err(err) => out.push_str(&format!("Feather WSC provider : unreadable ({err})\n")),
    }

    match store.read_defender() {
        Some(record) => out.push_str(&format!(
            "Defender provider    : {} (STATE 0x{:08X})\n",
            record.display_name, record.state
        )),
        None => out.push_str("Defender provider    : not found or unreadable\n"),
    }

    out.push_str(
        "\nRegistering as a WSC antivirus provider can make Windows put Defender into passive mode.\n",
    );
    out.push_str(
        "Use only in a restorable test VM; remove the record with `feather-wsc unregister`.\n",
    );
    out
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RegistryStore;

impl RegistryStore {
    pub fn system() -> Self {
        RegistryStore
    }

    fn read_provider(&self, subkey: &str) -> Result<Option<ProviderRecord>, String> {
        let key = match open_machine_key(subkey, KEY_QUERY_VALUE) {
            Ok(key) => key,
            Err(ERROR_FILE_NOT_FOUND) => return Ok(None),
            Err(code) => return Err(registry_error_message("open provider key", code)),
        };
        let fallback_guid = subkey.rsplit('\\').next().unwrap_or_default().to_string();
        let record = ProviderRecord {
            guid: read_reg_string(key, VALUE_GUID).unwrap_or(fallback_guid),
            display_name: read_reg_string(key, VALUE_DISPLAY_NAME).unwrap_or_default(),
            product_exe: read_reg_string(key, VALUE_PRODUCT_EXE).unwrap_or_default(),
            reporting_exe: read_reg_string(key, VALUE_REPORTING_EXE).unwrap_or_default(),
            state: read_reg_dword(key, VALUE_STATE).unwrap_or(0),
        };
        unsafe {
            RegCloseKey(key);
        }
        Ok(Some(record))
    }
}

impl ProviderStore for RegistryStore {
    fn read_own(&self) -> Result<Option<ProviderRecord>, String> {
        self.read_provider(PROVIDER_SUBKEY)
    }

    fn read_defender(&self) -> Option<ProviderRecord> {
        self.read_provider(DEFENDER_SUBKEY).ok().flatten()
    }

    fn write_own(&self, record: &ProviderRecord) -> Result<(), String> {
        let subkey = wide(PROVIDER_SUBKEY);
        let mut key: Hkey = std::ptr::null_mut();
        let mut disposition = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                std::ptr::null_mut::<c_void>(),
                &mut key,
                &mut disposition,
            )
        };
        if rc != ERROR_SUCCESS || key.is_null() {
            let code = if rc == ERROR_SUCCESS { 5 } else { rc };
            return Err(registry_error_message("create provider key", code));
        }

        let mut failure: Option<String> = None;
        for (name, value) in provider_values(record) {
            let name_wide = wide(name);
            let rc = match &value {
                RegValue::Sz(text) => {
                    let data = wide(text);
                    unsafe {
                        RegSetValueExW(
                            key,
                            name_wide.as_ptr(),
                            0,
                            REG_SZ,
                            data.as_ptr() as *const u8,
                            (data.len() * 2) as u32,
                        )
                    }
                }
                RegValue::Dword(number) => unsafe {
                    RegSetValueExW(
                        key,
                        name_wide.as_ptr(),
                        0,
                        REG_DWORD,
                        std::ptr::from_ref(number).cast::<u8>(),
                        4,
                    )
                },
            };
            if rc != ERROR_SUCCESS {
                failure = Some(registry_error_message(&format!("write {name}"), rc));
                break;
            }
        }
        unsafe {
            RegCloseKey(key);
        }

        if let Some(message) = failure {
            if disposition == REG_CREATED_NEW_KEY {
                return match self.delete_own() {
                    Ok(_) => Err(message),
                    Err(rollback) => Err(format!(
                        "{message}; rollback delete of the newly created key failed: {rollback}. Run `feather-wsc status` to see the current record."
                    )),
                };
            }
            if disposition == REG_OPENED_EXISTING_KEY {
                return Err(format!(
                    "{message}; the existing provider key may be partially updated (values written before the failure keep the new data, later values keep the old data). Run `feather-wsc status` to see the current record."
                ));
            }
            return Err(message);
        }
        Ok(())
    }

    fn delete_own(&self) -> Result<bool, String> {
        let subkey = wide(PROVIDER_SUBKEY);
        let rc =
            unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), KEY_WOW64_64KEY, 0) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            code => Err(registry_error_message("delete provider key", code)),
        }
    }

    fn defender_realtime(&self) -> Option<bool> {
        if let Some(value) = read_machine_dword(DEFENDER_POLICY, "DisableRealtimeMonitoring") {
            return Some(value == 0);
        }
        read_machine_dword(DEFENDER_LOCAL, "DisableRealtimeMonitoring").map(|value| value == 0)
    }

    fn antivirus_health(&self) -> Option<u32> {
        wsc_provider_health(WSC_SECURITY_PROVIDER_ANTIVIRUS)
    }
}

fn open_machine_key(subkey: &str, sam: u32) -> Result<Hkey, i32> {
    let subkey = wide(subkey);
    let mut key: Hkey = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            sam | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if rc == ERROR_SUCCESS && !key.is_null() {
        Ok(key)
    } else if rc == ERROR_SUCCESS {
        Err(5)
    } else {
        Err(rc)
    }
}

fn read_reg_string(key: Hkey, name: &str) -> Option<String> {
    let name = wide(name);
    let mut buffer = vec![0u16; MAX_REG_STRING_UNITS];
    let mut size = (buffer.len() * 2) as u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buffer.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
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

fn read_reg_dword(key: Hkey, name: &str) -> Option<u32> {
    let name = wide(name);
    let mut value = 0u32;
    let mut size = 4u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            &mut value as *mut u32 as *mut u8,
            &mut size,
        )
    };
    if rc == ERROR_SUCCESS && kind == REG_DWORD && size == 4 {
        Some(value)
    } else {
        None
    }
}

fn read_machine_dword(subkey: &str, name: &str) -> Option<u32> {
    let key = open_machine_key(subkey, KEY_QUERY_VALUE).ok()?;
    let value = read_reg_dword(key, name);
    unsafe {
        RegCloseKey(key);
    }
    value
}

fn registry_error_message(action: &str, code: i32) -> String {
    let hint = match code {
        5 if action.contains("delete") => " (access denied, or the key has subkeys; run elevated)",
        5 => " (access denied; run elevated)",
        2 => " (not found)",
        _ => "",
    };
    format!("{action} failed: registry error {code}{hint}")
}

pub trait Host {
    fn is_elevated(&self) -> bool;
    fn relaunch_elevated(&mut self, command: &str) -> Result<(), String>;
    fn confirm(&mut self, prompt: &str) -> Result<String, String>;
    fn out(&mut self, text: &str);
}

struct SystemHost;

impl Host for SystemHost {
    fn is_elevated(&self) -> bool {
        is_user_an_admin()
    }

    fn relaunch_elevated(&mut self, command: &str) -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|err| format!("cannot locate current executable: {err}"))?;
        shell_execute_runas(&exe.display().to_string(), command).map_err(|code| match code {
            5 => "elevation was cancelled or denied (ShellExecuteW code 5)".to_string(),
            0 => "ShellExecuteW returned no handle".to_string(),
            other => format!("ShellExecuteW failed (code {other})"),
        })
    }

    fn confirm(&mut self, prompt: &str) -> Result<String, String> {
        let mut stdout = std::io::stdout();
        write!(stdout, "{prompt}").map_err(|err| err.to_string())?;
        stdout.flush().map_err(|err| err.to_string())?;
        let mut line = String::new();
        let read = std::io::stdin()
            .read_line(&mut line)
            .map_err(|err| err.to_string())?;
        if read == 0 {
            return Err("no input on stdin".to_string());
        }
        Ok(line)
    }

    fn out(&mut self, text: &str) {
        let _ = writeln!(std::io::stdout(), "{text}");
    }
}

pub fn execute(
    command: Command,
    store: &dyn ProviderStore,
    host: &mut dyn Host,
    product_exe: &Path,
) -> i32 {
    match command {
        Command::Help => {
            host.out(HELP);
            0
        }
        Command::Status => {
            host.out(&render_status(store, product_exe));
            0
        }
        Command::Register => {
            if let Some(code) = ensure_elevated("register", host) {
                return code;
            }
            host.out(REGISTER_WARNING);
            if !confirmed(host, CONFIRM_REGISTER) {
                return 2;
            }
            match register(store, product_exe) {
                Ok(summary) => {
                    host.out(&summary);
                    host.out(REGISTER_SUCCESS_NOTE);
                    0
                }
                Err(err) => {
                    host.out(&format!("Registration failed: {err}"));
                    host.out(
                        "Registration was not completed. Run `feather-wsc status` to see the current record.",
                    );
                    1
                }
            }
        }
        Command::Unregister => {
            if let Some(code) = ensure_elevated("unregister", host) {
                return code;
            }
            host.out(UNREGISTER_WARNING);
            if !confirmed(host, CONFIRM_UNREGISTER) {
                return 2;
            }
            match unregister(store) {
                Ok(summary) => {
                    host.out(&summary);
                    host.out(
                        "Windows should re-enable Microsoft Defender Antivirus. Verify with `feather-wsc status`.",
                    );
                    0
                }
                Err(err) => {
                    host.out(&format!("Unregister failed: {err}"));
                    1
                }
            }
        }
    }
}

fn ensure_elevated(command: &str, host: &mut dyn Host) -> Option<i32> {
    if host.is_elevated() {
        return None;
    }
    match host.relaunch_elevated(command) {
        Ok(()) => {
            host.out(
                "Requested administrator rights (UAC). An elevated feather-wsc helper was launched and is waiting for your warning and typed confirmation in the elevated window.",
            );
            host.out(
                "Nothing has been changed by this parent process (exit code 3: elevated helper launched).",
            );
            Some(3)
        }
        Err(err) => {
            host.out(&format!("Could not request administrator rights: {err}"));
            host.out("Nothing was changed.");
            Some(1)
        }
    }
}

fn confirmed(host: &mut dyn Host, phrase: &str) -> bool {
    let prompt = format!("Type {phrase} to continue: ");
    match host.confirm(&prompt) {
        Ok(answer) if confirm_matches(&answer, phrase) => true,
        Ok(_) => {
            host.out("Confirmation did not match. Nothing was changed.");
            false
        }
        Err(err) => {
            host.out(&format!("Could not read confirmation: {err}"));
            host.out("Nothing was changed.");
            false
        }
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let command = match parse_args(args) {
        Ok(command) => command,
        Err(message) => {
            let _ = writeln!(std::io::stdout(), "feather-wsc: {message}\n");
            let _ = writeln!(std::io::stdout(), "{HELP}");
            return 2;
        }
    };
    let product_exe = match command {
        Command::Help => PathBuf::new(),
        Command::Status | Command::Register | Command::Unregister => {
            match std::env::current_exe() {
                Ok(exe) => resolve_product_exe(&exe),
                Err(err) => {
                    let _ = writeln!(
                        std::io::stdout(),
                        "feather-wsc: cannot locate the current executable: {err}"
                    );
                    return 1;
                }
            }
        }
    };
    let store = RegistryStore::system();
    let mut host = SystemHost;
    execute(command, &store, &mut host, &product_exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::fs;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    struct MemoryStore {
        record: RefCell<Option<ProviderRecord>>,
        defender: Option<ProviderRecord>,
        defender_rtp: Option<bool>,
        health: Option<u32>,
        write_error: Option<String>,
        delete_error: Option<String>,
        read_error: Option<String>,
        corrupt_write: bool,
        writes: Cell<u32>,
        deletes: Cell<u32>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                record: RefCell::new(None),
                defender: Some(ProviderRecord {
                    guid: "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}".to_string(),
                    display_name: "Microsoft Defender Antivirus".to_string(),
                    product_exe: "windowsdefender://".to_string(),
                    reporting_exe: "%ProgramFiles%\\Windows Defender\\MsMpEng.exe".to_string(),
                    state: HEALTHY_STATE,
                }),
                defender_rtp: Some(true),
                health: Some(0),
                write_error: None,
                delete_error: None,
                read_error: None,
                corrupt_write: false,
                writes: Cell::new(0),
                deletes: Cell::new(0),
            }
        }
    }

    impl ProviderStore for MemoryStore {
        fn read_own(&self) -> Result<Option<ProviderRecord>, String> {
            if let Some(err) = &self.read_error {
                return Err(err.clone());
            }
            Ok(self.record.borrow().clone())
        }

        fn read_defender(&self) -> Option<ProviderRecord> {
            self.defender.clone()
        }

        fn write_own(&self, record: &ProviderRecord) -> Result<(), String> {
            self.writes.set(self.writes.get() + 1);
            if let Some(err) = &self.write_error {
                return Err(err.clone());
            }
            let mut slot = self.record.borrow_mut();
            if self.corrupt_write {
                // Simulate a failed/partial write: a new key gets corrupted
                // values, while an existing key keeps its old values.
                if slot.is_none() {
                    let mut stored = record.clone();
                    stored.state ^= 0x1000;
                    *slot = Some(stored);
                }
                return Ok(());
            }
            *slot = Some(record.clone());
            Ok(())
        }

        fn delete_own(&self) -> Result<bool, String> {
            self.deletes.set(self.deletes.get() + 1);
            if let Some(err) = &self.delete_error {
                return Err(err.clone());
            }
            Ok(self.record.borrow_mut().take().is_some())
        }

        fn defender_realtime(&self) -> Option<bool> {
            self.defender_rtp
        }

        fn antivirus_health(&self) -> Option<u32> {
            self.health
        }
    }

    struct FakeHost {
        elevated: bool,
        relaunch_error: bool,
        answer: Option<String>,
        read_error: bool,
        relaunches: Vec<String>,
        prompts: Vec<String>,
        output: Vec<String>,
    }

    impl FakeHost {
        fn new(elevated: bool) -> Self {
            Self {
                elevated,
                relaunch_error: false,
                answer: None,
                read_error: false,
                relaunches: Vec::new(),
                prompts: Vec::new(),
                output: Vec::new(),
            }
        }

        fn text(&self) -> String {
            self.output.join("\n")
        }
    }

    impl Host for FakeHost {
        fn is_elevated(&self) -> bool {
            self.elevated
        }

        fn relaunch_elevated(&mut self, command: &str) -> Result<(), String> {
            self.relaunches.push(command.to_string());
            if self.relaunch_error {
                Err("elevation was cancelled or denied (ShellExecuteW code 5)".to_string())
            } else {
                Ok(())
            }
        }

        fn confirm(&mut self, prompt: &str) -> Result<String, String> {
            self.prompts.push(prompt.to_string());
            if self.read_error {
                return Err("no input on stdin".to_string());
            }
            Ok(self.answer.clone().unwrap_or_default())
        }

        fn out(&mut self, text: &str) {
            self.output.push(text.to_string());
        }
    }

    fn test_exe() -> &'static Path {
        Path::new(r"C:\Feather\feather-app.exe")
    }

    #[test]
    fn parse_args_accepts_known_commands_and_aliases() {
        assert_eq!(parse_args(&[]), Ok(Command::Help));
        for alias in ["status", "--status", "--wsc-status"] {
            assert_eq!(parse_args(&args(&[alias])), Ok(Command::Status));
        }
        for alias in ["register", "--register", "--wsc-register"] {
            assert_eq!(parse_args(&args(&[alias])), Ok(Command::Register));
        }
        for alias in ["unregister", "--unregister", "--wsc-unregister"] {
            assert_eq!(parse_args(&args(&[alias])), Ok(Command::Unregister));
        }
        for alias in ["help", "--help", "-h", "/?"] {
            assert_eq!(parse_args(&args(&[alias])), Ok(Command::Help));
        }
        assert!(parse_args(&args(&["bogus"])).is_err());
        assert!(parse_args(&args(&["status", "extra"])).is_err());
    }

    #[test]
    fn confirmation_requires_the_phrase_ignoring_case_and_padding() {
        assert!(confirm_matches("  register wsc \r\n", CONFIRM_REGISTER));
        assert!(confirm_matches("UNREGISTER WSC", CONFIRM_UNREGISTER));
        assert!(!confirm_matches("yes", CONFIRM_REGISTER));
        assert!(!confirm_matches("", CONFIRM_REGISTER));
        assert!(!confirm_matches("REGISTER WSC!", CONFIRM_REGISTER));
        assert!(!confirm_matches(CONFIRM_REGISTER, CONFIRM_UNREGISTER));
    }

    #[test]
    fn provider_record_and_values_match_the_registration_contract() {
        let record = build_record(test_exe());
        assert_eq!(record.guid, PROVIDER_GUID);
        assert_eq!(record.display_name, "Feather AV (test)");
        assert_eq!(record.product_exe, test_exe().display().to_string());
        assert_eq!(record.reporting_exe, record.product_exe);
        assert_eq!(record.state, 0x0006_1100);

        let values = provider_values(&record);
        let names: Vec<&str> = values.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            vec!["GUID", "DISPLAYNAME", "PRODUCTEXE", "REPORTINGEXE", "STATE"]
        );
        assert_eq!(values[0].1, RegValue::Sz(PROVIDER_GUID.to_string()));
        assert_eq!(values[4].1, RegValue::Dword(HEALTHY_STATE));
    }

    #[test]
    fn provider_key_is_the_single_expected_machine_key() {
        assert_eq!(
            PROVIDER_SUBKEY,
            format!("SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{PROVIDER_GUID}")
        );
        assert!(
            PROVIDER_SUBKEY.starts_with("SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{")
        );
        assert!(PROVIDER_SUBKEY.ends_with('}'));
        assert!(HELP.contains(PROVIDER_SUBKEY));
        assert!(HELP.contains("status"));
        assert!(HELP.contains("register"));
        assert!(HELP.contains("unregister"));
    }

    #[test]
    fn resolve_product_exe_prefers_a_sibling_gui_binary() {
        let dir = std::env::temp_dir().join(format!("feather-wsc-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let helper = dir.join("feather-wsc.exe");
        let gui = dir.join(PRODUCT_EXE_NAME);
        assert_eq!(resolve_product_exe(&helper), helper);

        fs::write(&gui, b"placeholder").unwrap();
        assert_eq!(resolve_product_exe(&helper), gui);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_writes_verifies_and_unregister_removes() {
        let store = MemoryStore::new();
        let summary = register(&store, test_exe()).unwrap();
        assert!(summary.contains("Registered"));
        assert!(!summary.contains("Warning: PRODUCTEXE"));
        assert_eq!(store.read_own().unwrap(), Some(build_record(test_exe())));
        assert_eq!(store.writes.get(), 1);
        assert_eq!(store.deletes.get(), 0);

        let removed = unregister(&store).unwrap();
        assert!(removed.contains("Removed"));
        assert!(store.read_own().unwrap().is_none());

        let again = unregister(&store).unwrap();
        assert!(again.contains("not registered"));
    }

    #[test]
    fn register_propagates_write_errors_without_leaving_a_record() {
        let mut store = MemoryStore::new();
        store.write_error = Some(
            "create provider key failed: registry error 5 (access denied; run elevated)".into(),
        );
        let err = register(&store, test_exe()).unwrap_err();
        assert!(err.contains("access denied"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 1);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn register_rolls_back_a_new_key_when_read_back_differs() {
        let mut store = MemoryStore::new();
        store.corrupt_write = true;
        let err = register(&store, test_exe()).unwrap_err();
        assert!(err.contains("verification after write failed"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 1);
        assert_eq!(store.deletes.get(), 1);
    }

    #[test]
    fn register_with_a_pre_existing_record_and_corrupt_write_keeps_it_without_deleting() {
        let mut store = MemoryStore::new();
        let old = build_record(Path::new(r"C:\Old\feather-app.exe"));
        *store.record.borrow_mut() = Some(old.clone());
        store.corrupt_write = true;

        let err = register(&store, test_exe()).unwrap_err();
        assert!(err.contains("verification after write failed"));
        assert_eq!(store.read_own().unwrap(), Some(old));
        assert_eq!(store.writes.get(), 1);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn register_reports_a_failed_rollback_of_a_new_key() {
        let mut store = MemoryStore::new();
        store.corrupt_write = true;
        store.delete_error = Some(
            "delete provider key failed: registry error 5 (access denied, or the key has subkeys; run elevated)"
                .to_string(),
        );
        let err = register(&store, test_exe()).unwrap_err();
        assert!(err.contains("verification after write failed"));
        assert!(err.contains("rollback delete failed"));
        assert!(err.contains("registry error 5"));
        assert!(err.contains("feather-wsc status"));
        assert!(store.read_own().unwrap().is_some());
        assert_eq!(store.writes.get(), 1);
        assert_eq!(store.deletes.get(), 1);
    }

    #[test]
    fn register_rejects_a_relative_product_exe_before_any_store_write() {
        let store = MemoryStore::new();
        let err = register(&store, Path::new("feather-app.exe")).unwrap_err();
        assert!(err.contains("product executable path must be absolute"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn register_warns_when_product_exe_falls_back_to_the_helper_binary() {
        let store = MemoryStore::new();
        let helper = Path::new(r"C:\Tools\feather-wsc.exe");
        let summary = register(&store, helper).unwrap();
        assert!(summary.contains("Registered"));
        assert!(summary.contains(
            "Warning: PRODUCTEXE points at feather-wsc.exe itself because feather-app.exe was not found beside it; \"Open app\" and reporting will not work as intended."
        ));
        assert_eq!(
            store.read_own().unwrap().unwrap().product_exe,
            r"C:\Tools\feather-wsc.exe"
        );
    }

    #[test]
    fn status_rendering_reports_registration_health_and_defender() {
        let store = MemoryStore::new();
        let text = render_status(&store, test_exe());
        assert!(text.contains("WSC antivirus health : Good (0)"));
        assert!(text.contains("Defender RTP registry : On"));
        assert!(text.contains("Feather WSC provider : not registered (shadow mode)"));
        assert!(
            text.contains("Defender provider    : Microsoft Defender Antivirus (STATE 0x00061100)")
        );
        assert!(text.contains("passive mode"));
        assert!(!text.contains("Warning   :"));
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);

        register(&store, test_exe()).unwrap();
        let writes_after_register = store.writes.get();
        let deletes_after_register = store.deletes.get();
        let text = render_status(&store, test_exe());
        assert!(text
            .contains("Feather WSC provider : registered (TEST RECORD; Defender may be passive)"));
        assert!(text.contains("Display   : Feather AV (test)"));
        assert!(text.contains("STATE     : 0x00061100"));
        assert!(text.contains(&format!("Product   : {}", test_exe().display())));
        assert!(text.contains("STATE is static"));
        assert!(text.contains(
            "Warning   : \"Good\" reflects the static test record; it does not prove Defender is active."
        ));
        assert!(!text.contains("would register"));
        assert!(!text.contains("REPORTINGEXE differs"));
        assert_eq!(store.writes.get(), writes_after_register);
        assert_eq!(store.deletes.get(), deletes_after_register);

        let other = Path::new(r"D:\Other\feather-app.exe");
        let text = render_status(&store, other);
        assert!(text.contains("would register D:\\Other\\feather-app.exe"));
        assert!(text.contains("REPORTINGEXE differs"));
        assert_eq!(store.writes.get(), writes_after_register);
        assert_eq!(store.deletes.get(), deletes_after_register);
    }

    #[test]
    fn status_warning_requires_good_health_and_a_provider_record() {
        let mut store = MemoryStore::new();
        let text = render_status(&store, test_exe());
        assert!(!text.contains("Warning   :"));

        register(&store, test_exe()).unwrap();
        store.health = Some(2);
        let text = render_status(&store, test_exe());
        assert!(text.contains("WSC antivirus health : Poor (2)"));
        assert!(!text.contains("Warning   :"));
    }

    #[test]
    fn status_rendering_handles_unavailable_probes() {
        let mut store = MemoryStore::new();
        store.health = None;
        store.defender_rtp = None;
        store.defender = None;
        let text = render_status(&store, test_exe());
        assert!(text.contains(
            "WSC antivirus health : Unavailable (WSC service not running or call failed)"
        ));
        assert!(text.contains(
            "Defender RTP registry : Unknown (tamper protection may block registry reads)"
        ));
        assert!(text.contains("Defender provider    : not found"));

        store.defender_rtp = Some(false);
        let text = render_status(&store, test_exe());
        assert!(text.contains("Defender RTP registry : Off"));
    }

    #[test]
    fn status_rendering_handles_an_unreadable_provider_key_without_panicking() {
        let mut store = MemoryStore::new();
        store.read_error = Some("open provider key failed: registry error 5".to_string());
        let text = render_status(&store, test_exe());
        assert!(text.contains(
            "Feather WSC provider : unreadable (open provider key failed: registry error 5)"
        ));
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn health_labels_cover_known_values() {
        assert_eq!(health_label(0), "Good");
        assert_eq!(health_label(1), "Not monitored");
        assert_eq!(health_label(2), "Poor");
        assert_eq!(health_label(3), "Snooze");
        assert_eq!(health_label(42), "Unknown");
    }

    #[test]
    fn registry_errors_have_actionable_hints() {
        assert!(registry_error_message("create", 5).contains("access denied"));
        assert!(registry_error_message("open", 2).contains("not found"));
        let delete_denied = registry_error_message("delete provider key", 5);
        assert!(delete_denied.contains("access denied"));
        assert!(delete_denied.contains("subkeys"));
        let other = registry_error_message("delete", 1234);
        assert!(other.contains("1234"));
        assert!(!other.contains("access denied"));
    }

    #[test]
    fn status_command_is_read_only_and_never_relaunches() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(false);
        let code = execute(Command::Status, &store, &mut host, test_exe());
        assert_eq!(code, 0);
        assert!(host.relaunches.is_empty());
        assert!(host.prompts.is_empty());
        assert!(host.text().contains("Feather AV - Windows Security Center"));
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);

        register(&store, test_exe()).unwrap();
        let writes = store.writes.get();
        let deletes = store.deletes.get();
        let mut host = FakeHost::new(true);
        assert_eq!(execute(Command::Status, &store, &mut host, test_exe()), 0);
        assert!(host.relaunches.is_empty());
        assert!(host.prompts.is_empty());
        assert_eq!(store.writes.get(), writes);
        assert_eq!(store.deletes.get(), deletes);
    }

    #[test]
    fn register_without_elevation_requests_uac_before_changing_anything() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(false);
        let code = execute(Command::Register, &store, &mut host, test_exe());
        assert_eq!(code, 3);
        assert_eq!(host.relaunches, vec!["register"]);
        assert!(host.prompts.is_empty());
        assert!(host.text().contains("Requested administrator rights"));
        assert!(host
            .text()
            .contains("elevated feather-wsc helper was launched"));
        assert!(host
            .text()
            .contains("Nothing has been changed by this parent process"));
        assert!(!host.text().contains("WARNING - TEST VIRTUAL MACHINE"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn register_reports_uac_failure_without_changes() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(false);
        host.relaunch_error = true;
        let code = execute(Command::Register, &store, &mut host, test_exe());
        assert_eq!(code, 1);
        assert!(host
            .text()
            .contains("Could not request administrator rights"));
        assert!(host.text().contains("Nothing was changed."));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn elevated_register_requires_the_confirmation_phrase() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(true);
        host.answer = Some("yes\n".to_string());
        let code = execute(Command::Register, &store, &mut host, test_exe());
        assert_eq!(code, 2);
        assert!(host.text().contains("WARNING - TEST VIRTUAL MACHINE"));
        assert!(host.text().contains("passive mode"));
        assert!(host.text().contains("Confirmation did not match"));
        assert_eq!(host.prompts.len(), 1);
        assert_eq!(host.prompts[0], "Type REGISTER WSC to continue: ");
        assert!(!host.prompts[0].contains("exactly"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }

    #[test]
    fn elevated_register_with_confirmation_writes_the_record() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(true);
        host.answer = Some("  register wsc\r\n".to_string());
        let code = execute(Command::Register, &store, &mut host, test_exe());
        assert_eq!(code, 0);
        assert!(host.relaunches.is_empty());
        assert!(store.read_own().unwrap().is_some());
        assert!(host.text().contains("Registered \"Feather AV (test)\""));
        assert!(host.text().contains("feather-wsc unregister"));
    }

    #[test]
    fn unregister_without_elevation_requests_uac_and_keeps_the_record() {
        let store = MemoryStore::new();
        register(&store, test_exe()).unwrap();
        let writes = store.writes.get();
        let deletes = store.deletes.get();
        let mut host = FakeHost::new(false);
        let code = execute(Command::Unregister, &store, &mut host, test_exe());
        assert_eq!(code, 3);
        assert_eq!(host.relaunches, vec!["unregister"]);
        assert!(host.prompts.is_empty());
        assert!(host
            .text()
            .contains("elevated feather-wsc helper was launched"));
        assert!(store.read_own().unwrap().is_some());
        assert_eq!(store.writes.get(), writes);
        assert_eq!(store.deletes.get(), deletes);
    }

    #[test]
    fn elevated_unregister_requires_confirmation_and_removes_the_record() {
        let store = MemoryStore::new();
        register(&store, test_exe()).unwrap();

        let mut host = FakeHost::new(true);
        host.answer = Some("no\n".to_string());
        assert_eq!(
            execute(Command::Unregister, &store, &mut host, test_exe()),
            2
        );
        assert!(store.read_own().unwrap().is_some());
        assert!(host.text().contains("Confirmation did not match"));

        let mut host = FakeHost::new(true);
        host.answer = Some("UNREGISTER WSC\n".to_string());
        assert_eq!(
            execute(Command::Unregister, &store, &mut host, test_exe()),
            0
        );
        assert!(store.read_own().unwrap().is_none());
        assert!(host.text().contains("Removed HKLM"));
    }

    #[test]
    fn unregister_failure_is_reported_and_keeps_the_record() {
        let mut store = MemoryStore::new();
        register(&store, test_exe()).unwrap();
        store.delete_error = Some(
            "delete provider key failed: registry error 5 (access denied, or the key has subkeys; run elevated)"
                .to_string(),
        );
        let mut host = FakeHost::new(true);
        host.answer = Some("UNREGISTER WSC\n".to_string());
        let code = execute(Command::Unregister, &store, &mut host, test_exe());
        assert_eq!(code, 1);
        assert!(host.text().contains("Unregister failed"));
        assert!(store.read_own().unwrap().is_some());
    }

    #[test]
    fn closed_stdin_aborts_register_without_changes() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(true);
        host.read_error = true;
        assert_eq!(execute(Command::Register, &store, &mut host, test_exe()), 2);
        assert!(host.text().contains("Could not read confirmation"));
        assert!(store.read_own().unwrap().is_none());
    }

    #[test]
    fn help_command_prints_usage_without_touching_the_store() {
        let store = MemoryStore::new();
        let mut host = FakeHost::new(false);
        assert_eq!(execute(Command::Help, &store, &mut host, test_exe()), 0);
        assert!(host.text().contains("feather-wsc status"));
        assert!(host.text().contains("feather-wsc register"));
        assert!(host.text().contains("feather-wsc unregister"));
        assert!(host.text().contains("Exit codes"));
        assert!(host.text().contains("3  elevated helper launched"));
        assert!(store.read_own().unwrap().is_none());
        assert_eq!(store.writes.get(), 0);
        assert_eq!(store.deletes.get(), 0);
    }
}
