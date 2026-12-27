//! Read-only view of the protection Windows already provides.
//!
//! Feather AV never changes these settings. They are read so the dashboard can
//! show what is actually protecting the machine, instead of claiming coverage
//! the app does not have.

use crate::settings;

const DEFENDER_POLICY: &str =
    "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
const DEFENDER_LOCAL: &str = "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
const FIREWALL_DOMAIN: &str =
    "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile";
const FIREWALL_PRIVATE: &str =
    "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile";
const FIREWALL_PUBLIC: &str =
    "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile";
const SMARTSCREEN_POLICY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows\\System";
const SMARTSCREEN_LOCAL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer";
const APPHOST: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\AppHost";

/// Tri-state so "off" and "cannot read" never collapse into the same claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    On,
    Off,
    Unknown,
}

impl Protection {
    pub fn from_bool(value: Option<bool>) -> Self {
        match value {
            Some(true) => Protection::On,
            Some(false) => Protection::Off,
            None => Protection::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Protection::On => "On",
            Protection::Off => "Off",
            Protection::Unknown => "Unknown",
        }
    }

    pub fn is_on(self) -> bool {
        self == Protection::On
    }
}

#[derive(Debug, Clone)]
pub struct WindowsStatus {
    pub defender_rtp: Protection,
    pub firewall: [Protection; 3],
    pub smart_screen_apps: Protection,
    pub smart_screen_web: Protection,
}

impl WindowsStatus {
    pub fn read() -> Self {
        Self {
            defender_rtp: Protection::from_bool(read_defender_rtp()),
            firewall: [
                Protection::from_bool(read_firewall(FIREWALL_DOMAIN)),
                Protection::from_bool(read_firewall(FIREWALL_PRIVATE)),
                Protection::from_bool(read_firewall(FIREWALL_PUBLIC)),
            ],
            smart_screen_apps: Protection::from_bool(read_smart_screen_apps()),
            smart_screen_web: Protection::from_bool(read_smart_screen_web()),
        }
    }

    pub fn firewall_on_count(&self) -> usize {
        self.firewall.iter().filter(|state| state.is_on()).count()
    }

    pub fn smart_screen_summary(&self) -> &'static str {
        match (self.smart_screen_apps, self.smart_screen_web) {
            (Protection::On, Protection::On) => "SmartScreen is on",
            (Protection::Off, Protection::Off) => "SmartScreen is off",
            (Protection::Unknown, Protection::Unknown) => "Status unknown",
            _ => "Partially on",
        }
    }
}

fn read_defender_rtp() -> Option<bool> {
    // A policy value, when present, is authoritative. Otherwise the local
    // setting is used. Tamper protection can deny reads; that is Unknown, not
    // "off".
    if let Some(value) = settings::read_machine_dword(DEFENDER_POLICY, "DisableRealtimeMonitoring")
    {
        return Some(value == 0);
    }
    settings::read_machine_dword(DEFENDER_LOCAL, "DisableRealtimeMonitoring")
        .map(|value| value == 0)
}

fn read_firewall(sub_key: &str) -> Option<bool> {
    settings::read_machine_dword(sub_key, "EnableFirewall").map(|value| value != 0)
}

fn read_smart_screen_apps() -> Option<bool> {
    if let Some(value) = settings::read_machine_dword(SMARTSCREEN_POLICY, "EnableSmartScreen") {
        return Some(value != 0);
    }
    parse_smart_screen_setting(settings::read_machine_string(
        SMARTSCREEN_LOCAL,
        "SmartScreenEnabled",
    ))
}

fn parse_smart_screen_setting(value: Option<String>) -> Option<bool> {
    let value = value?;
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        None
    } else if value == "off" {
        Some(false)
    } else {
        Some(true)
    }
}

fn read_smart_screen_web() -> Option<bool> {
    settings::read_user_dword(APPHOST, "EnableWebContentEvaluation").map(|value| value != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_labels_are_explicit() {
        assert_eq!(Protection::On.label(), "On");
        assert_eq!(Protection::Off.label(), "Off");
        assert_eq!(Protection::Unknown.label(), "Unknown");
        assert!(Protection::On.is_on());
        assert!(!Protection::Unknown.is_on());
    }

    #[test]
    fn smart_screen_string_only_off_is_off() {
        assert_eq!(
            parse_smart_screen_setting(Some("Off".to_string())),
            Some(false)
        );
        assert_eq!(
            parse_smart_screen_setting(Some("Warn".to_string())),
            Some(true)
        );
        assert_eq!(
            parse_smart_screen_setting(Some("RequireAdmin".to_string())),
            Some(true)
        );
        assert_eq!(parse_smart_screen_setting(Some("   ".to_string())), None);
        assert_eq!(parse_smart_screen_setting(None), None);
    }

    #[test]
    fn firewall_counting_does_not_count_unknown_as_on() {
        let status = WindowsStatus {
            defender_rtp: Protection::On,
            firewall: [Protection::On, Protection::Unknown, Protection::Off],
            smart_screen_apps: Protection::On,
            smart_screen_web: Protection::Unknown,
        };
        assert_eq!(status.firewall_on_count(), 1);
        assert_eq!(status.smart_screen_summary(), "Partially on");
    }
}
