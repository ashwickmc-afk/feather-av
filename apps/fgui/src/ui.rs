//! Feather AV main window: "Calm Teal" redesign of the desktop shell.
//!
//! Owns the Win32 window, the custom-painted application shell (sidebar,
//! header, page cards, footer), the page layouts, owner-drawn controls and
//! the three motion keyframes (`navIndicatorSlide`, `pageEnterFade`,
//! `scanPulse`). Geometry follows `docs/ui/layout.md`; every color, radius,
//! type style and duration comes from [`crate::theme`].
//!
//! Rendering is double buffered: chrome is painted into a [`gfx::BackBuffer`]
//! through [`gfx::Painter`] and blitted once; native EDITs stay above the
//! painted surface and owner-drawn buttons are rendered in `WM_DRAWITEM`.
//!
//! Threading rules:
//! - Scans run on a worker thread and report one [`Outcome`] over a channel.
//! - Real-time protection runs on its own watcher thread and reports
//!   [`LiveEvent`]s over the same channel.
//! - All Win32 calls happen on the UI thread.
//! - Modal calls (`MessageBoxW`, `TrackPopupMenu`) are never made from inside
//!   `wndproc`. They are queued in [`App::pending`] and executed by the main
//!   loop after `DispatchMessageW` returns, so a nested message loop cannot
//!   alias `&mut App`.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant, SystemTime};

use fsig::SignatureDb;

use crate::events::{DbReport, UiEvent};
use crate::gfx::{Animations, BackBuffer, Painter};
use crate::live::{self, LiveEvent, LiveResponse};
use crate::scanjob::{self, Job, Outcome, Target};
use crate::settings;
use crate::status::{Protection, WindowsStatus};
use crate::theme as t;
use crate::win32::*;

// ---------------------------------------------------------------------------
// Compatibility constants
// ---------------------------------------------------------------------------

pub const CLASS_NAME: &str = "FeatherAvMainWindow";
const WINDOW_TITLE: &str = "Feather AV \u{2014} Shadow mode";
const TRAY_ID: u32 = 1;
const TIMER_ID: usize = 1;
const TIMER_MS: u32 = 250;
const TIMER_ANIM: usize = 2;
const STATUS_REFRESH: Duration = Duration::from_secs(5);
const MAX_LOG_BYTES: usize = 200_000;

const WM_TRAY: u32 = WM_APP + 1;
const WM_PENDING: u32 = WM_APP + 2;

pub(crate) const ID_TARGET: u32 = 2001;
pub(crate) const ID_QUICK: u32 = 2002;
pub(crate) const ID_SCAN: u32 = 2003;
pub(crate) const ID_ALLOW_EMPTY: u32 = 2004;
pub(crate) const ID_LOG: u32 = 2005;
pub(crate) const ID_AUTOSTART: u32 = 2006;
pub(crate) const ID_LIVE: u32 = 2007;
pub(crate) const ID_DB_PATH: u32 = 2008;
pub(crate) const ID_OPEN_DATA: u32 = 2009;
pub(crate) const ID_OPEN_FIREWALL: u32 = 2010;
pub(crate) const ID_OPEN_SECURITY: u32 = 2011;

const MENU_OPEN: i32 = 1;
const MENU_SCAN: i32 = 2;
const MENU_EXIT: i32 = 3;

const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;

const ALLOW_EMPTY_LABEL: &str =
    "Allow scans with an empty signature database (blind coverage test)";
const AUTOSTART_LABEL: &str = "Start with Windows";
const LIVE_LABEL: &str = "Real-time protection (Desktop, Downloads, Documents)";

const LIVE_DETAIL: &str = "New and changed files in Desktop, Downloads and Documents are checked after write; matches move to a recoverable quarantine. User-mode only; nothing is deleted.";

// ---------------------------------------------------------------------------
// Layout constants (96-DPI DIPs, from docs/ui/layout.md)
// ---------------------------------------------------------------------------

const SIDEBAR_W: i32 = 232;
const NAV_FIRST_Y: i32 = 104;
const NAV_ITEM_H: i32 = 44;
const NAV_VISUAL_LEFT: i32 = 16;
const NAV_VISUAL_RIGHT: i32 = 216;
const NAV_VISUAL_H: i32 = 36;
const NAV_RAIL_W: i32 = 3;
const NAV_ICON_X: i32 = 24;
const NAV_LABEL_X: i32 = 48;

const PAGE_GUTTER: i32 = 32;
const CONTENT_MAX: i32 = 1200;
const HEADER_TOP: i32 = 24;
const TITLE_H: i32 = 28;
const SUBTITLE_TOP: i32 = 56;
const SUBTITLE_H: i32 = 18;
const CONTENT_TOP: i32 = 88;
const FOOTER_H: i32 = 40;
const CONTENT_BOTTOM_PAD: i32 = 16;
const COMPACT_MAX_H: i32 = 639;

const CARD_GAP: i32 = 16;
const CARD_RADIUS: i32 = 10;
const HERO_RADIUS: i32 = 14;
const CONTROL_H: i32 = 40;
const CHECK_ROW_H: i32 = 32;
const CHECK_BOX: i32 = 16;
const BTN_SM: i32 = 128;
const BTN_MD: i32 = 200;
const BTN_LG: i32 = 220;
const HERO_ICON: i32 = 64;
const STATUS_DOT: i32 = 8;
const PILL_H: i32 = 28;
const PILL_W: i32 = 112;
const FOOTER_NOTE_W: i32 = 280;

// Height arrays are `[compact, comfortable]`.
const HERO_H: [i32; 2] = [128, 144];
const METRIC_H: [i32; 2] = [104, 112];
const LIVE_H: [i32; 2] = [112, 120];
const LAST_H: [i32; 2] = [56, 64];
const PROFILE_H: [i32; 2] = [112, 120];
const NOTE_H: [i32; 2] = [144, 152];
const SETTINGS_H: [i32; 3] = [128, 128, 136];
const SETTINGS_TOP: [i32; 3] = [88, 232, 376];

const DEFAULT_W: i32 = 1080;
const DEFAULT_H: i32 = 720;
const MIN_W: i32 = 960;
const MIN_H: i32 = 640;

// ---------------------------------------------------------------------------
// Pages and database state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Virus,
    Firewall,
    Apps,
    Settings,
}

impl Page {
    pub const ALL: [Page; 5] = [
        Page::Home,
        Page::Virus,
        Page::Firewall,
        Page::Apps,
        Page::Settings,
    ];

    fn index(self) -> usize {
        match self {
            Page::Home => 0,
            Page::Virus => 1,
            Page::Firewall => 2,
            Page::Apps => 3,
            Page::Settings => 4,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Page::Home => "Home",
            Page::Virus => "Virus & threat protection",
            Page::Firewall => "Firewall & network protection",
            Page::Apps => "App & browser control",
            Page::Settings => "Settings",
        }
    }

    pub fn nav_label(self) -> &'static str {
        match self {
            Page::Home => "Home",
            Page::Virus => "Virus & threat",
            Page::Firewall => "Firewall & network",
            Page::Apps => "App & browser",
            Page::Settings => "Settings",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Page::Home => "A snapshot of what is protecting this device.",
            Page::Virus => {
                "On-demand scans report only. Real-time protection quarantines matches in watched folders."
            }
            Page::Firewall => "Windows Firewall's own state. Feather AV does not filter traffic.",
            Page::Apps => "SmartScreen is owned by Windows; this page only reports it.",
            Page::Settings => "Start-up, real-time protection and the signature database.",
        }
    }
}

#[derive(Debug, Clone)]
pub enum DbState {
    Loading,
    Loaded(DbReport),
    Failed(String),
}

impl DbState {
    pub fn value(&self) -> String {
        match self {
            DbState::Loading => "Loading...".to_string(),
            DbState::Loaded(_) if !self.is_usable() => "Empty database".to_string(),
            DbState::Loaded(report) => {
                format!(
                    "{} signature(s)",
                    scanjob::format_count(report.count as u64)
                )
            }
            DbState::Failed(_) => "Unavailable".to_string(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            DbState::Loading => "Reading from hashes.txt.".to_string(),
            DbState::Loaded(report) if report.count == 0 => {
                "Add SHA-256 digests to hashes.txt to enable detection.".to_string()
            }
            DbState::Loaded(report) => {
                if report.duplicates > 0 {
                    format!(
                        "Loaded from hashes.txt. Changes are re-read before each scan. {} duplicate line(s) ignored.",
                        scanjob::format_count(report.duplicates as u64)
                    )
                } else {
                    "Loaded from hashes.txt. Changes are re-read before each scan.".to_string()
                }
            }
            DbState::Failed(error) => format!("Could not read hashes.txt: {error}"),
        }
    }

    pub fn is_usable(&self) -> bool {
        matches!(self, DbState::Loaded(report) if report.count > 0)
    }
}

// ---------------------------------------------------------------------------
// Pure layout geometry (input coordinates in 96-DPI DIPs unless noted)
// ---------------------------------------------------------------------------

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Rect {
    Rect {
        left,
        top,
        right,
        bottom,
    }
}

fn px(dpi: i32, value: i32) -> i32 {
    t::scale_px(value, dpi)
}

fn srect(dpi: i32, r: Rect) -> Rect {
    rect(
        px(dpi, r.left),
        px(dpi, r.top),
        px(dpi, r.right),
        px(dpi, r.bottom),
    )
}

fn inset(r: Rect, dx: i32, dy: i32) -> Rect {
    rect(r.left + dx, r.top + dy, r.right - dx, r.bottom - dy)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShellMetrics {
    w: i32,
    h: i32,
    compact: bool,
    content_left: i32,
    content_right: i32,
    content_w: i32,
    content_top: i32,
    content_bottom: i32,
    footer_top: i32,
}

fn to_dip(px_value: i32, dpi: i32) -> i32 {
    if dpi <= 0 {
        return px_value;
    }
    let scaled = (i64::from(px_value) * 96 + i64::from(dpi) / 2) / i64::from(dpi);
    scaled.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

fn shell_metrics(client: Rect, dpi: i32) -> ShellMetrics {
    let w = to_dip(client.right.saturating_sub(client.left), dpi).max(1);
    let h = to_dip(client.bottom.saturating_sub(client.top), dpi).max(1);
    let compact = h <= COMPACT_MAX_H;
    let avail = w.saturating_sub(SIDEBAR_W).saturating_sub(PAGE_GUTTER * 2);
    let content_w = avail.clamp(0, CONTENT_MAX);
    let content_left = SIDEBAR_W + PAGE_GUTTER + (avail - content_w) / 2;
    ShellMetrics {
        w,
        h,
        compact,
        content_left,
        content_right: content_left + content_w,
        content_w,
        content_top: CONTENT_TOP,
        content_bottom: h - FOOTER_H - CONTENT_BOTTOM_PAD,
        footer_top: h - FOOTER_H,
    }
}

fn pad_index(m: &ShellMetrics) -> usize {
    if m.compact {
        0
    } else {
        1
    }
}

fn card_pad(m: &ShellMetrics) -> i32 {
    if m.compact {
        t::space::MD
    } else {
        t::space::LG
    }
}

fn col3_w(m: &ShellMetrics) -> i32 {
    (m.content_w - 2 * CARD_GAP) / 3
}

fn col3_x(m: &ShellMetrics, i: i32) -> i32 {
    m.content_left + i * (col3_w(m) + CARD_GAP)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HomeRects {
    hero: Rect,
    metrics: [Rect; 3],
    live: Rect,
    last_scan: Rect,
}

fn home_rects(m: &ShellMetrics) -> HomeRects {
    let k = pad_index(m);
    let hero = rect(
        m.content_left,
        m.content_top,
        m.content_right,
        m.content_top + HERO_H[k],
    );
    let metrics_top = hero.bottom + CARD_GAP;
    let w = col3_w(m);
    let mut metrics = [rect(0, 0, 0, 0); 3];
    let mut i = 0;
    while i < 3 {
        let left = col3_x(m, i as i32);
        let right = if i == 2 { m.content_right } else { left + w };
        metrics[i] = rect(left, metrics_top, right, metrics_top + METRIC_H[k]);
        i += 1;
    }
    let live = rect(
        m.content_left,
        metrics_top + METRIC_H[k] + CARD_GAP,
        m.content_right,
        metrics_top + METRIC_H[k] + CARD_GAP + LIVE_H[k],
    );
    let last_scan = rect(
        m.content_left,
        live.bottom + CARD_GAP,
        m.content_right,
        live.bottom + CARD_GAP + LAST_H[k],
    );
    HomeRects {
        hero,
        metrics,
        live,
        last_scan,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VirusRects {
    label: Rect,
    field_card: Rect,
    target: Rect,
    quick: Rect,
    scan: Rect,
    allow: Rect,
    log_label: Rect,
    log: Rect,
}

fn virus_rects(m: &ShellMetrics) -> VirusRects {
    let control_y = 130;
    let input_w = (m.content_w - 304).max(80);
    let allow_w = m.content_w.clamp(120, 560);
    VirusRects {
        label: rect(m.content_left, 88, m.content_right, 106),
        field_card: rect(m.content_left, 114, m.content_right, 186),
        target: rect(
            m.content_left + 16,
            control_y,
            m.content_left + 16 + input_w,
            control_y + CONTROL_H,
        ),
        quick: rect(
            m.content_right - 280,
            control_y,
            m.content_right - 280 + BTN_SM,
            control_y + CONTROL_H,
        ),
        scan: rect(
            m.content_right - 144,
            control_y,
            m.content_right - 144 + BTN_SM,
            control_y + CONTROL_H,
        ),
        allow: rect(
            m.content_left,
            202,
            m.content_left + allow_w,
            202 + CHECK_ROW_H,
        ),
        log_label: rect(m.content_left, 250, m.content_right, 268),
        log: rect(
            m.content_left,
            276,
            m.content_right,
            m.content_bottom.max(276),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FirewallRects {
    profiles: [Rect; 3],
    note: Rect,
    open_firewall: Rect,
}

fn firewall_rects(m: &ShellMetrics) -> FirewallRects {
    let k = pad_index(m);
    let w = col3_w(m);
    let mut profiles = [rect(0, 0, 0, 0); 3];
    let mut i = 0;
    while i < 3 {
        let left = col3_x(m, i as i32);
        let right = if i == 2 { m.content_right } else { left + w };
        profiles[i] = rect(left, 88, right, 88 + PROFILE_H[k]);
        i += 1;
    }
    let note_top = 88 + PROFILE_H[k] + CARD_GAP;
    let note = rect(
        m.content_left,
        note_top,
        m.content_right,
        note_top + NOTE_H[k],
    );
    FirewallRects {
        profiles,
        note,
        open_firewall: rect(
            m.content_left + 16,
            note_top + NOTE_H[k] - 56,
            m.content_left + 16 + BTN_MD,
            note_top + NOTE_H[k] - 16,
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AppsRects {
    smart: [Rect; 2],
    note: Rect,
    open_security: Rect,
}

fn apps_rects(m: &ShellMetrics) -> AppsRects {
    let k = pad_index(m);
    let col2 = (m.content_w - CARD_GAP) / 2;
    let smart = [
        rect(m.content_left, 88, m.content_left + col2, 88 + PROFILE_H[k]),
        rect(
            m.content_left + col2 + CARD_GAP,
            88,
            m.content_right,
            88 + PROFILE_H[k],
        ),
    ];
    let note_top = 88 + PROFILE_H[k] + CARD_GAP;
    let note = rect(
        m.content_left,
        note_top,
        m.content_right,
        note_top + NOTE_H[k],
    );
    AppsRects {
        smart,
        note,
        open_security: rect(
            m.content_left + 16,
            note_top + NOTE_H[k] - 56,
            m.content_left + 16 + BTN_LG,
            note_top + NOTE_H[k] - 16,
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SettingsRects {
    startup_card: Rect,
    autostart: Rect,
    live_card: Rect,
    live_toggle: Rect,
    db_card: Rect,
    db_path: Rect,
    open_data: Rect,
}

fn settings_rects(m: &ShellMetrics) -> SettingsRects {
    let card = |i: usize| {
        rect(
            m.content_left,
            SETTINGS_TOP[i],
            m.content_right,
            SETTINGS_TOP[i] + SETTINGS_H[i],
        )
    };
    let db_right = (m.content_right - 216 - 8).max(m.content_left + 16 + 80);
    SettingsRects {
        startup_card: card(0),
        autostart: rect(
            m.content_left + 16,
            168,
            m.content_right - 16,
            168 + CHECK_ROW_H,
        ),
        live_card: card(1),
        live_toggle: rect(
            m.content_left + 16,
            312,
            m.content_right - 16,
            312 + CHECK_ROW_H,
        ),
        db_card: card(2),
        db_path: rect(m.content_left + 16, 456, db_right, 456 + CONTROL_H),
        open_data: rect(
            m.content_right - 216,
            456,
            m.content_right - 216 + BTN_MD,
            456 + CONTROL_H,
        ),
    }
}

fn nav_band(i: usize) -> Rect {
    let top = NAV_FIRST_Y + NAV_ITEM_H * i as i32;
    rect(0, top, SIDEBAR_W, top + NAV_ITEM_H)
}

fn nav_visual(i: usize) -> Rect {
    let band = nav_band(i);
    let top = band.top.saturating_add(4);
    rect(
        NAV_VISUAL_LEFT,
        top,
        NAV_VISUAL_RIGHT,
        top.saturating_add(NAV_VISUAL_H),
    )
}

fn nav_page_at(y: i32, dpi: i32) -> Option<Page> {
    let first = px(dpi, NAV_FIRST_Y);
    let item = px(dpi, NAV_ITEM_H).max(1);
    if y < first {
        return None;
    }
    let index = ((y - first) / item) as usize;
    if index < Page::ALL.len() && y < first + item * Page::ALL.len() as i32 {
        Page::ALL.get(index).copied()
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Status helpers
// ---------------------------------------------------------------------------

fn aggregate(states: &[Protection]) -> Protection {
    if !states.is_empty() && states.iter().all(|state| *state == Protection::On) {
        Protection::On
    } else if !states.is_empty() && states.iter().all(|state| *state == Protection::Off) {
        Protection::Off
    } else {
        Protection::Unknown
    }
}

fn firewall_summary(status: &WindowsStatus) -> String {
    let on = status.firewall_on_count();
    if on == 3 {
        "All profiles on".to_string()
    } else if status
        .firewall
        .iter()
        .all(|state| *state == Protection::Unknown)
    {
        "Status unknown".to_string()
    } else {
        format!("{on} of 3 profiles on")
    }
}

fn protection_color(state: Protection) -> u32 {
    match state {
        Protection::On => t::colors::SUCCESS,
        Protection::Off => t::colors::DANGER,
        Protection::Unknown => t::colors::WARNING,
    }
}

fn short_status(note: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let line = note.lines().next().unwrap_or("").trim();
    let count = line.chars().count();
    if count <= max_chars {
        return line.to_string();
    }
    if max_chars == 1 {
        return "\u{2026}".to_string();
    }
    let mut out: String = line.chars().take(max_chars - 1).collect();
    out.push('\u{2026}');
    out
}

/// Short, honest status for the Real-time protection row. An idle or failed
/// state recorded in `note` is never reported as green "On".
fn live_status_text(
    enabled: bool,
    active: bool,
    folders: usize,
    quarantined: usize,
    failed: usize,
    note: Option<&str>,
) -> (String, Protection) {
    if !enabled {
        return ("Off - enable it in Settings".to_string(), Protection::Off);
    }
    if let Some(note) = note {
        let trimmed = note.lines().next().unwrap_or("").trim();
        let lower = trimmed.to_ascii_lowercase();
        if !trimmed.is_empty() {
            let text =
                if lower.starts_with("real-time protection is idle") || lower.starts_with("idle") {
                    let detail = trimmed
                        .split_once(':')
                        .map(|(_, rest)| rest.trim())
                        .filter(|rest| !rest.is_empty());
                    match detail {
                        Some(detail) => short_status(&format!("Idle - {detail}"), 72),
                        None => "Idle - see log".to_string(),
                    }
                } else {
                    short_status(&format!("Needs attention - {trimmed}"), 72)
                };
            return (text, Protection::Unknown);
        }
    }
    if active && folders > 0 {
        let mut value = format!("Watching {folders} folder(s)");
        if quarantined > 0 {
            value.push_str(&format!(" \u{2014} {quarantined} quarantined"));
        }
        if failed > 0 {
            value.push_str(&format!(" \u{2014} {failed} failed"));
        }
        return (short_status(&value, 72), Protection::On);
    }
    if active {
        return ("Starting.".to_string(), Protection::Unknown);
    }
    ("Not running".to_string(), Protection::Off)
}

fn sync_check(control: Hwnd, checked: bool) {
    if control.is_null() {
        return;
    }
    let state = if checked { BST_CHECKED } else { 0 };
    unsafe {
        SendMessageW(control, BM_SETCHECK, state as Wparam, 0);
    }
}

fn scaled_alpha(page_alpha: f32, base: u8) -> u8 {
    let a = t::motion::clamp01(page_alpha) * f32::from(base);
    (a.round() as i32).clamp(0, 255) as u8
}

fn blend_over(page_alpha: f32, fg: u32, bg: u32) -> u32 {
    let a = t::motion::clamp01(page_alpha);
    if a >= 0.999 {
        return fg;
    }
    let mix = |shift: u32| -> u32 {
        let f = ((fg >> shift) & 0xFF) as f32;
        let b = ((bg >> shift) & 0xFF) as f32;
        (b + (f - b) * a).round().clamp(0.0, 255.0) as u32
    };
    mix(0) | (mix(8) << 8) | (mix(16) << 16)
}

fn dropdown_text(state: &DbState) -> String {
    format!("{} \u{2014} {}", state.value(), state.detail())
}

// ---------------------------------------------------------------------------
// Fonts and brushes
// ---------------------------------------------------------------------------

/// True only when the Windows 11 Segoe UI Variable face file is installed.
fn variable_fonts_available() -> bool {
    let Some(windir) = std::env::var_os("WINDIR") else {
        return false;
    };
    std::path::Path::new(&windir)
        .join("Fonts")
        .join("SegoeUIVF.ttf")
        .is_file()
}

fn make_font(style: t::type_scale::TextStyle, dpi: i32, variable: bool) -> Hfont {
    let face = wide(style.face(variable));
    unsafe {
        CreateFontW(
            style.gdi_height(dpi),
            0,
            0,
            0,
            style.weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH,
            face.as_ptr(),
        )
    }
}

/// One GDI font per type-scale token, sized for the current DPI.
pub struct Fonts {
    pub h1: Hfont,
    pub h2: Hfont,
    pub h3: Hfont,
    pub body: Hfont,
    pub body_strong: Hfont,
    pub small: Hfont,
    pub small_strong: Hfont,
    pub label: Hfont,
    pub caption: Hfont,
    pub mono: Hfont,
    pub mono_small: Hfont,
}

impl Fonts {
    fn new(dpi: i32) -> Self {
        let variable = variable_fonts_available();
        Self {
            h1: make_font(t::type_scale::H1, dpi, variable),
            h2: make_font(t::type_scale::H2, dpi, variable),
            h3: make_font(t::type_scale::H3, dpi, variable),
            body: make_font(t::type_scale::BODY, dpi, variable),
            body_strong: make_font(t::type_scale::BODY_STRONG, dpi, variable),
            small: make_font(t::type_scale::SMALL, dpi, variable),
            small_strong: make_font(t::type_scale::SMALL_STRONG, dpi, variable),
            label: make_font(t::type_scale::LABEL, dpi, variable),
            caption: make_font(t::type_scale::CAPTION, dpi, variable),
            mono: make_font(t::type_scale::MONO, dpi, variable),
            mono_small: make_font(t::type_scale::MONO_SMALL, dpi, variable),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for font in [
            self.h1,
            self.h2,
            self.h3,
            self.body,
            self.body_strong,
            self.small,
            self.small_strong,
            self.label,
            self.caption,
            self.mono,
            self.mono_small,
        ] {
            if !font.is_null() {
                unsafe {
                    DeleteObject(font);
                }
            }
        }
    }
}

/// Solid brushes for the native EDIT background and the painted shell.
pub struct Brushes {
    pub input: Hbrush,
    pub app: Hbrush,
}

impl Brushes {
    fn new() -> Self {
        unsafe {
            Self {
                input: CreateSolidBrush(t::colors::BG_INPUT),
                app: CreateSolidBrush(t::colors::BG_APP),
            }
        }
    }
}

impl Drop for Brushes {
    fn drop(&mut self) {
        for brush in [self.input, self.app] {
            if !brush.is_null() {
                unsafe {
                    DeleteObject(brush);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Control handles and queued modal work
// ---------------------------------------------------------------------------

/// Child window handles in command-ID order (`ID_TARGET` .. `ID_OPEN_SECURITY`).
pub struct Controls {
    pub target: Hwnd,
    pub quick: Hwnd,
    pub scan: Hwnd,
    pub allow_empty: Hwnd,
    pub log: Hwnd,
    pub autostart: Hwnd,
    pub live_toggle: Hwnd,
    pub db_path: Hwnd,
    pub open_data: Hwnd,
    pub open_firewall: Hwnd,
    pub open_security: Hwnd,
}

impl Controls {
    fn new() -> Self {
        Self {
            target: null_mut(),
            quick: null_mut(),
            scan: null_mut(),
            allow_empty: null_mut(),
            log: null_mut(),
            autostart: null_mut(),
            live_toggle: null_mut(),
            db_path: null_mut(),
            open_data: null_mut(),
            open_firewall: null_mut(),
            open_security: null_mut(),
        }
    }

    pub fn all_created(&self) -> bool {
        self.handles().iter().all(|handle| !handle.is_null())
    }

    pub fn handles(&self) -> [Hwnd; 11] {
        [
            self.target,
            self.quick,
            self.scan,
            self.allow_empty,
            self.log,
            self.autostart,
            self.live_toggle,
            self.db_path,
            self.open_data,
            self.open_firewall,
            self.open_security,
        ]
    }

    pub fn index_of(&self, hwnd: Hwnd) -> Option<usize> {
        if hwnd.is_null() {
            return None;
        }
        self.handles()
            .iter()
            .position(|handle| std::ptr::eq(*handle, hwnd))
    }
}

/// Modal work queued by `wndproc` and run after `DispatchMessageW` returns.
pub enum Pending {
    Message {
        text: String,
        caption: String,
        kind: u32,
    },
    TrayMenu,
}

// ---------------------------------------------------------------------------
// Owner-drawn control state and transitions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct ControlState {
    pub hover: bool,
    pub hover_since: Option<Instant>,
    pub pressed: bool,
    pub press_since: Option<Instant>,
    pub focused: bool,
    pub focus_since: Option<Instant>,
    pub checked: bool,
    pub toggle_since: Option<Instant>,
}

impl ControlState {
    fn new(checked: bool) -> Self {
        Self {
            hover: false,
            hover_since: None,
            pressed: false,
            press_since: None,
            focused: false,
            focus_since: None,
            checked,
            toggle_since: None,
        }
    }
}

fn elapsed_ms(since: Instant, now: Instant) -> u64 {
    let millis = now.saturating_duration_since(since).as_millis();
    millis.min(u128::from(u64::MAX)) as u64
}

/// Fade a 0..1 state: rises towards 1 while `active`, falls back to 0 when not.
fn control_fade_t(since: Option<Instant>, active: bool, now: Instant, duration_ms: u32) -> f32 {
    let progress = match since {
        Some(start) => {
            t::motion::ease_out_cubic(t::motion::progress_ms(elapsed_ms(start, now), duration_ms))
        }
        None => 1.0,
    };
    if active {
        progress
    } else {
        1.0 - progress
    }
}

fn in_flight(since: Option<Instant>, now: Instant, duration_ms: u32) -> bool {
    since.is_some_and(|start| elapsed_ms(start, now) < u64::from(duration_ms))
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

pub struct App {
    hwnd: Hwnd,
    dpi: i32,
    fonts: Fonts,
    brushes: Brushes,
    icon: Hicon,
    page: Page,
    controls: Controls,
    data_dir: PathBuf,
    db_path: PathBuf,
    db: DbState,
    allow_empty: bool,
    autostart: bool,
    live_enabled: bool,
    live_active: bool,
    live_folders: usize,
    live_detections: usize,
    live_failed: usize,
    live_note: Option<String>,
    status: WindowsStatus,
    status_refreshed: Instant,
    scanning: bool,
    scan_started: Option<Instant>,
    status_text: String,
    last_scan: Option<String>,
    last_scan_at: Option<String>,
    last_detections: Option<usize>,
    log_bytes: usize,
    tx: Sender<UiEvent>,
    rx: Receiver<UiEvent>,
    live: Option<live::LiveHandle>,
    tray_added: bool,
    tray_hint_shown: bool,
    pending: Option<Pending>,
    gdiplus: Option<GdiplusSession>,
    animations: Animations,
    anim_timer_on: bool,
    states: [ControlState; 11],
    old_procs: [isize; 11],
    nav_hover: Option<usize>,
    nav_hover_since: Option<Instant>,
}

impl App {
    fn new(icon: Hicon) -> Self {
        let dpi = get_dpi();
        let data_dir = settings::data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        let db_path = settings::db_path(&data_dir);
        let (tx, rx) = channel();
        let reduced = !client_area_animation_enabled();
        let allow_empty = settings::allow_empty();
        let autostart = settings::autostart_enabled();
        let live_enabled = settings::live_enabled();
        let states: [ControlState; 11] = std::array::from_fn(|index| {
            let checked = match index {
                3 => allow_empty,
                5 => autostart,
                6 => live_enabled,
                _ => false,
            };
            ControlState::new(checked)
        });

        let mut app = Self {
            hwnd: null_mut(),
            dpi,
            fonts: Fonts::new(dpi),
            brushes: Brushes::new(),
            icon,
            page: Page::Home,
            controls: Controls::new(),
            data_dir,
            db_path,
            db: DbState::Loading,
            allow_empty,
            autostart,
            live_enabled,
            live_active: false,
            live_folders: 0,
            live_detections: 0,
            live_failed: 0,
            live_note: None,
            status: WindowsStatus::read(),
            status_refreshed: Instant::now(),
            scanning: false,
            scan_started: None,
            status_text: "Ready. Detections are reported, never removed.".to_string(),
            last_scan: None,
            last_scan_at: None,
            last_detections: None,
            log_bytes: 0,
            tx,
            rx,
            live: None,
            tray_added: false,
            tray_hint_shown: false,
            pending: None,
            gdiplus: GdiplusSession::start(),
            animations: Animations::new(reduced, px(dpi, NAV_ITEM_H)),
            anim_timer_on: false,
            states,
            old_procs: [0isize; 11],
            nav_hover: None,
            nav_hover_since: None,
        };
        app.refresh_db();
        app
    }

    pub fn hover_t(&self, index: usize, now: Instant) -> f32 {
        match self.states.get(index) {
            Some(state) => control_fade_t(state.hover_since, state.hover, now, t::motion::FAST_MS),
            None => 0.0,
        }
    }

    pub fn press_t(&self, index: usize, now: Instant) -> f32 {
        match self.states.get(index) {
            Some(state) => {
                control_fade_t(state.press_since, state.pressed, now, t::motion::PRESS_MS)
            }
            None => 0.0,
        }
    }

    pub fn press_scale(&self, index: usize, now: Instant) -> f32 {
        1.0 - 0.02 * self.press_t(index, now)
    }

    pub fn focus_t(&self, index: usize, now: Instant) -> f32 {
        match self.states.get(index) {
            Some(state) => {
                control_fade_t(state.focus_since, state.focused, now, t::motion::FAST_MS)
            }
            None => 0.0,
        }
    }

    pub fn toggle_t(&self, index: usize, now: Instant) -> f32 {
        match self.states.get(index) {
            Some(state) => {
                control_fade_t(state.toggle_since, state.checked, now, t::motion::BASE_MS)
            }
            None => 0.0,
        }
    }

    pub fn set_toggle(&mut self, index: usize, checked: bool, now: Instant) {
        if let Some(state) = self.states.get_mut(index) {
            if state.checked != checked {
                state.checked = checked;
                state.toggle_since = Some(now);
            }
        }
    }

    pub fn transition_active(&self, now: Instant) -> bool {
        if self.animations.is_animating(now) {
            return true;
        }
        for state in &self.states {
            if in_flight(state.hover_since, now, t::motion::FAST_MS)
                || in_flight(state.press_since, now, t::motion::PRESS_MS)
                || in_flight(state.focus_since, now, t::motion::FAST_MS)
                || in_flight(state.toggle_since, now, t::motion::BASE_MS)
            {
                return true;
            }
        }
        in_flight(self.nav_hover_since, now, t::motion::FAST_MS)
    }

    pub fn ensure_anim_timer(&mut self, now: Instant) {
        if self.transition_active(now) {
            if !self.anim_timer_on && !self.hwnd.is_null() {
                unsafe {
                    SetTimer(self.hwnd, TIMER_ANIM, t::motion::FRAME_MS, null_mut());
                }
                self.anim_timer_on = true;
            }
        } else if self.anim_timer_on {
            self.anim_timer_on = false;
            if !self.hwnd.is_null() {
                unsafe {
                    KillTimer(self.hwnd, TIMER_ANIM);
                }
            }
        }
    }

    pub fn invalidate(&self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
        }
    }

    pub fn redraw(&mut self, now: Instant) {
        self.ensure_anim_timer(now);
        self.invalidate();
    }
}

// ---------------------------------------------------------------------------
// Native control creation, layout and page visibility
// ---------------------------------------------------------------------------

// Control indices shown per page: Home, Virus, Firewall, Apps, Settings.
const PAGE_VISIBLE: [&[usize]; 5] = [&[], &[0, 1, 2, 3, 4], &[9], &[10], &[5, 6, 7, 8]];

fn place_control(dpi: i32, hwnd: Hwnd, bounds: Rect) {
    let scaled = srect(dpi, bounds);
    move_control(
        hwnd,
        scaled.left,
        scaled.top,
        scaled.right.saturating_sub(scaled.left),
        scaled.bottom.saturating_sub(scaled.top),
    );
}

unsafe fn create_control(
    parent: Hwnd,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    id: u32,
) -> Hwnd {
    let class = wide(class);
    let text = wide(text);
    CreateWindowExW(
        ex_style,
        class.as_ptr(),
        text.as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        0,
        0,
        0,
        0,
        parent,
        id as usize as Hmenu,
        GetModuleHandleW(null()),
        null_mut(),
    )
}

fn move_control(hwnd: Hwnd, x: i32, y: i32, width: i32, height: i32) {
    if hwnd.is_null() {
        return;
    }
    unsafe {
        MoveWindow(hwnd, x, y, width.max(1), height.max(1), 1);
    }
}

impl App {
    fn create_controls(&mut self) -> bool {
        let target_default = match std::env::var("USERPROFILE") {
            Ok(value) if !value.is_empty() => value,
            _ => "C:\\".to_string(),
        };
        let db_text = self.db_path.display().to_string();

        unsafe {
            self.controls.target =
                create_control(self.hwnd, "EDIT", &target_default, WS_TABSTOP, 0, ID_TARGET);
            self.controls.quick = create_control(
                self.hwnd,
                "BUTTON",
                "Quick scan",
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_QUICK,
            );
            self.controls.scan = create_control(
                self.hwnd,
                "BUTTON",
                "Scan path",
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_SCAN,
            );
            self.controls.allow_empty = create_control(
                self.hwnd,
                "BUTTON",
                ALLOW_EMPTY_LABEL,
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_ALLOW_EMPTY,
            );
            self.controls.log = create_control(
                self.hwnd,
                "EDIT",
                "",
                ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL | WS_TABSTOP,
                0,
                ID_LOG,
            );
            self.controls.autostart = create_control(
                self.hwnd,
                "BUTTON",
                AUTOSTART_LABEL,
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_AUTOSTART,
            );
            self.controls.live_toggle = create_control(
                self.hwnd,
                "BUTTON",
                LIVE_LABEL,
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_LIVE,
            );
            self.controls.db_path = create_control(
                self.hwnd,
                "EDIT",
                &db_text,
                ES_READONLY | WS_TABSTOP,
                0,
                ID_DB_PATH,
            );
            self.controls.open_data = create_control(
                self.hwnd,
                "BUTTON",
                "Open data folder",
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_OPEN_DATA,
            );
            self.controls.open_firewall = create_control(
                self.hwnd,
                "BUTTON",
                "Open Windows Firewall",
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_OPEN_FIREWALL,
            );
            self.controls.open_security = create_control(
                self.hwnd,
                "BUTTON",
                "Open App & browser control",
                BS_OWNERDRAW | WS_TABSTOP,
                0,
                ID_OPEN_SECURITY,
            );
        }

        if !self.controls.all_created() {
            return false;
        }

        unsafe {
            SendMessageW(
                self.controls.target,
                WM_SETFONT,
                self.fonts.body as usize,
                1,
            );
            SendMessageW(
                self.controls.quick,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.scan,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.allow_empty,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(self.controls.log, WM_SETFONT, self.fonts.mono as usize, 1);
            SendMessageW(
                self.controls.autostart,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.live_toggle,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.db_path,
                WM_SETFONT,
                self.fonts.mono_small as usize,
                1,
            );
            SendMessageW(
                self.controls.open_data,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.open_firewall,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );
            SendMessageW(
                self.controls.open_security,
                WM_SETFONT,
                self.fonts.small_strong as usize,
                1,
            );

            SendMessageW(self.controls.log, EM_SETLIMITTEXT, 0x7FFF_FFFE, 0);
            for control in [
                self.controls.target,
                self.controls.log,
                self.controls.db_path,
            ] {
                SendMessageW(
                    control,
                    EM_SETMARGINS,
                    EC_LEFTMARGIN | EC_RIGHTMARGIN,
                    (16 | (16 << 16)) as isize,
                );
            }

            for index in [1usize, 2, 3, 5, 6, 8, 9, 10] {
                let Some(control) = self.controls.handles().get(index).copied() else {
                    continue;
                };
                if control.is_null() {
                    continue;
                }
                let proc: WndProc = control_proc;
                let old = SetWindowLongPtrW(control, GWLP_WNDPROC, proc as usize as isize);
                if let Some(slot) = self.old_procs.get_mut(index) {
                    *slot = old;
                }
            }
        }

        self.apply_page_visibility();
        self.layout();
        self.add_tray();
        unsafe {
            SetTimer(self.hwnd, TIMER_ID, TIMER_MS, null_mut());
        }

        sync_check(
            self.controls.allow_empty,
            matches!(self.states.get(3), Some(state) if state.checked),
        );
        sync_check(
            self.controls.autostart,
            matches!(self.states.get(5), Some(state) if state.checked),
        );
        sync_check(
            self.controls.live_toggle,
            matches!(self.states.get(6), Some(state) if state.checked),
        );

        if self.live_enabled {
            self.start_live();
        }

        self.controls.all_created()
    }

    fn apply_page_visibility(&self) {
        let Some(visible) = PAGE_VISIBLE.get(self.page.index()) else {
            return;
        };
        let visible = *visible;
        for (index, handle) in self.controls.handles().iter().enumerate() {
            if handle.is_null() {
                continue;
            }
            let show = if visible.contains(&index) {
                SW_SHOW
            } else {
                SW_HIDE
            };
            unsafe {
                ShowWindow(*handle, show);
            }
        }
    }

    fn layout(&mut self) {
        let mut client = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe {
            GetClientRect(self.hwnd, &mut client);
        }
        if client.right <= 0 || client.bottom <= 0 {
            return;
        }

        let metrics = shell_metrics(client, self.dpi);
        let virus = virus_rects(&metrics);
        let firewall = firewall_rects(&metrics);
        let apps = apps_rects(&metrics);
        let settings_page = settings_rects(&metrics);

        place_control(self.dpi, self.controls.target, virus.target);
        place_control(self.dpi, self.controls.quick, virus.quick);
        place_control(self.dpi, self.controls.scan, virus.scan);
        place_control(self.dpi, self.controls.allow_empty, virus.allow);
        place_control(self.dpi, self.controls.log, virus.log);
        place_control(self.dpi, self.controls.autostart, settings_page.autostart);
        place_control(
            self.dpi,
            self.controls.live_toggle,
            settings_page.live_toggle,
        );
        place_control(self.dpi, self.controls.db_path, settings_page.db_path);
        place_control(self.dpi, self.controls.open_data, settings_page.open_data);
        place_control(
            self.dpi,
            self.controls.open_firewall,
            firewall.open_firewall,
        );
        place_control(self.dpi, self.controls.open_security, apps.open_security);

        self.invalidate();
    }

    fn set_page(&mut self, page: Page) {
        if page == self.page {
            return;
        }
        let old = self.page.index();
        self.page = page;
        let now = Instant::now();
        self.animations.start_page(old, page.index(), now);
        self.apply_page_visibility();
        self.layout();
        self.redraw(now);
    }

    fn set_status(&mut self, text: String) {
        self.status_text = text;
        self.invalidate();
    }

    fn clear_log(&mut self) {
        set_window_text(self.controls.log, "");
        self.log_bytes = 0;
    }

    fn append_log(&mut self, text: &str) {
        if self.controls.log.is_null() {
            return;
        }
        if self.log_bytes.saturating_add(text.len()) > MAX_LOG_BYTES {
            self.clear_log();
            self.append_log("(log trimmed)\r\n");
        }
        let text_wide = wide(text);
        unsafe {
            let length = SendMessageW(self.controls.log, WM_GETTEXTLENGTH, 0, 0).max(0) as usize;
            SendMessageW(self.controls.log, EM_SETSEL, length, length as isize);
            SendMessageW(self.controls.log, EM_SETREADONLY, 0, 0);
            SendMessageW(
                self.controls.log,
                EM_REPLACESEL,
                0,
                text_wide.as_ptr() as isize,
            );
            SendMessageW(self.controls.log, EM_SETREADONLY, 1, 0);
            SendMessageW(self.controls.log, EM_SCROLLCARET, 0, 0);
        }
        self.log_bytes = self.log_bytes.saturating_add(text.len());
        self.invalidate();
    }

    fn set_scanning(&mut self, scanning: bool) {
        let now = Instant::now();
        self.scanning = scanning;
        self.scan_started = if scanning { Some(now) } else { None };
        let enabled = if scanning { 0 } else { 1 };
        unsafe {
            if !self.controls.quick.is_null() {
                EnableWindow(self.controls.quick, enabled);
            }
            if !self.controls.scan.is_null() {
                EnableWindow(self.controls.scan, enabled);
            }
        }
        self.animations.set_scanning(scanning, now);
        self.ensure_anim_timer(now);
        self.invalidate();
    }

    fn start_quick_scan(&mut self) {
        if self.scanning {
            return;
        }
        let targets = scanjob::quick_targets();
        if targets.is_empty() {
            self.request_message(
                "No quick-scan folders were found. Use \"Scan path\" instead.".to_string(),
                "Feather AV",
                MB_ICONWARNING,
            );
            return;
        }
        self.begin_scan_targets(targets);
    }

    fn start_path_scan(&mut self) {
        if self.scanning {
            return;
        }
        let text = get_window_text(self.controls.target);
        let trimmed = text.trim().trim_matches('"');
        if trimmed.is_empty() {
            self.request_message(
                "Enter a file or folder to scan.".to_string(),
                "Feather AV",
                MB_ICONINFORMATION,
            );
            return;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(r"\\.\")
            || lower.starts_with(r"\??\")
            || lower.starts_with(r"\\?\globalroot")
        {
            self.request_message(
                "Device paths are not supported. Choose a file or folder path.".to_string(),
                "Feather AV",
                MB_ICONWARNING,
            );
            return;
        }

        let path = PathBuf::from(trimmed);
        if !path.is_absolute() {
            self.request_message(
                "Enter a full path, for example C:\\Users\\you\\Downloads.".to_string(),
                "Feather AV",
                MB_ICONWARNING,
            );
            return;
        }
        if !path.exists() {
            self.request_message(
                format!("The path does not exist:\n\n{}", path.display()),
                "Feather AV",
                MB_ICONWARNING,
            );
            return;
        }

        self.begin_scan(Target {
            label: "Custom scan".to_string(),
            path,
            max_depth: fengine::WalkOptions::default().max_depth,
        });
    }

    fn begin_scan(&mut self, target: Target) {
        self.begin_scan_targets(vec![target]);
    }

    fn begin_scan_targets(&mut self, targets: Vec<Target>) {
        if self.scanning {
            return;
        }

        self.set_page(Page::Virus);
        let _ = settings::set_allow_empty(self.allow_empty);
        let job = Job {
            targets,
            db_path: self.db_path.clone(),
            allow_empty: self.allow_empty,
            data_dir: self.data_dir.clone(),
        };
        let sender = self.tx.clone();

        self.set_scanning(true);
        self.clear_log();
        let header = format!(
            "Feather AV {} \u{2014} shadow mode\r\nDatabase: {}\r\n\r\n",
            env!("CARGO_PKG_VERSION"),
            self.db_path.display()
        );
        self.append_log(&header);
        self.set_status("Scanning\u{2026}".to_string());

        std::thread::spawn(move || {
            let outcome = scanjob::run(job);
            let _ = sender.send(UiEvent::ScanDone(outcome));
        });
    }

    fn poll(&mut self, now: Instant) {
        loop {
            match self.rx.try_recv() {
                Ok(UiEvent::ScanDone(outcome)) => self.finish(outcome),
                Ok(UiEvent::Live(event)) => self.on_live(event),
                Ok(UiEvent::DbState(result)) => self.on_db(result),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }

        if self.scanning {
            if let Some(started) = self.scan_started {
                let elapsed = now.saturating_duration_since(started).as_secs();
                self.status_text = format!("Scanning\u{2026} {elapsed}s");
                self.invalidate();
            }
        }

        if now.saturating_duration_since(self.status_refreshed) >= STATUS_REFRESH {
            self.status = WindowsStatus::read();
            self.status_refreshed = now;
            self.invalidate();
        }

        self.ensure_anim_timer(now);
        if self.transition_active(now) || self.scanning {
            self.invalidate();
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        self.set_scanning(false);

        match outcome {
            Outcome::Finished {
                lines,
                summary,
                log_path,
            } => {
                for line in &lines {
                    self.append_log(line);
                    self.append_log("\r\n");
                }
                self.append_log("\r\n");
                let summary_text = scanjob::summary_line(&summary);
                self.append_log(&summary_text);
                self.append_log("\r\n");
                self.set_status(summary_text.clone());
                self.last_scan = Some(summary_text);
                self.last_scan_at = Some(scanjob::format_timestamp(SystemTime::now()));
                self.last_detections = Some(summary.detections);
                self.refresh_db();

                if summary.detections > 0 {
                    let mut text = format!(
                        "{} detection(s). Nothing was removed; open Feather AV to review.",
                        summary.detections
                    );
                    if let Some(path) = &log_path {
                        text.push_str(&format!("\nFull log: {}", path.display()));
                    }
                    self.balloon("Feather AV", &text, NIIF_WARNING);
                }
            }
            Outcome::Failed(message) => {
                self.append_log(&format!("ERROR  {message}\r\n"));
                self.set_status("Scan failed.".to_string());
                self.request_message(message, "Feather AV", MB_ICONERROR);
            }
        }

        self.invalidate();
    }

    fn on_live(&mut self, event: LiveEvent) {
        match event {
            LiveEvent::Started { folders } => {
                self.live_active = true;
                self.live_folders = folders;
                self.live_note = None;
                self.append_log(&format!(
                    "Real-time protection: watching {folders} folder(s).\r\n"
                ));
            }
            LiveEvent::Resumed => {
                self.live_note = None;
                self.append_log("Real-time protection resumed.\r\n");
            }
            LiveEvent::Stopped => {
                if self.live.is_none() {
                    self.live_active = false;
                }
                self.append_log("Real-time protection stopped.\r\n");
            }
            LiveEvent::Idle(note) => {
                self.live_note = Some(note.clone());
                self.append_log(&format!("{note}\r\n"));
            }
            LiveEvent::Detection {
                path,
                label,
                digest,
                response,
            } => match response {
                LiveResponse::Quarantined { destination } => {
                    self.live_detections = self.live_detections.saturating_add(1);
                    let line = format!(
                        "LIVE QUARANTINED  {}  {}  [{}] -> {}\r\n",
                        path.display(),
                        label,
                        digest,
                        destination.display()
                    );
                    self.append_log(&line);
                    let body = format!("{label} was quarantined.");
                    self.balloon("Feather AV", &body, NIIF_WARNING);
                }
                LiveResponse::Failed { error } => {
                    self.live_failed = self.live_failed.saturating_add(1);
                    let line = format!(
                        "LIVE FAILED  {}  {}  [{}]  {}\r\n",
                        path.display(),
                        label,
                        digest,
                        error
                    );
                    self.append_log(&line);
                    self.live_note = Some(format!("Quarantine failed: {error}"));
                    let body = format!("{label} could not be quarantined: {error}");
                    self.balloon("Feather AV", &body, NIIF_WARNING);
                }
            },
            LiveEvent::Error(error) => {
                self.live_note = Some(error.clone());
                self.append_log(&format!("LIVE ERROR  {error}\r\n"));
            }
            LiveEvent::Notice(message) => {
                self.append_log(&format!("{message}\r\n"));
            }
        }
        self.invalidate();
    }

    fn on_db(&mut self, result: Result<DbReport, String>) {
        self.db = match result {
            Ok(report) => DbState::Loaded(report),
            Err(error) => DbState::Failed(error),
        };
        self.invalidate();
    }

    fn refresh_db(&mut self) {
        let path = self.db_path.clone();
        let sender = self.tx.clone();
        std::thread::spawn(move || {
            let result = SignatureDb::load_from_path(&path)
                .map(|db| DbReport {
                    count: db.len(),
                    duplicates: db.duplicates(),
                })
                .map_err(|error| error.to_string());
            let _ = sender.send(UiEvent::DbState(result));
        });
    }

    fn start_live(&mut self) {
        if self.live.is_some() || !self.live_enabled {
            return;
        }
        let folders = live::default_folders();
        if folders.is_empty() {
            self.live_note =
                Some("No Desktop, Downloads or Documents folder was found.".to_string());
            self.append_log("Live monitoring: no folders to watch.\r\n");
            self.invalidate();
            return;
        }

        self.live = Some(live::start(
            self.db_path.clone(),
            self.data_dir.clone(),
            folders,
            self.tx.clone(),
        ));
        self.live_active = true;
        self.live_folders = 0;
        self.append_log("Live monitoring starting\u{2026}\r\n");
        self.invalidate();
    }

    fn stop_live(&mut self) {
        if let Some(mut handle) = self.live.take() {
            handle.stop();
        }
        self.live_active = false;
        self.live_folders = 0;
        self.live_note = None;
        self.append_log("Live monitoring stopping\u{2026}\r\n");
        self.invalidate();
    }

    fn toggle_allow_empty(&mut self) {
        let now = Instant::now();
        let next = !self.allow_empty;
        match settings::set_allow_empty(next) {
            Ok(()) => {
                self.allow_empty = next;
                self.set_toggle(3, next, now);
                sync_check(self.controls.allow_empty, next);
                self.redraw(now);
            }
            Err(error) => {
                self.request_message(
                    format!("Could not update the empty-database setting:\n\n{error}"),
                    "Feather AV",
                    MB_ICONERROR,
                );
            }
        }
    }

    fn toggle_autostart(&mut self) {
        let now = Instant::now();
        let next = !self.autostart;
        match settings::set_autostart(next) {
            Ok(()) => {
                self.autostart = next;
                self.set_toggle(5, next, now);
                sync_check(self.controls.autostart, next);
                self.redraw(now);
            }
            Err(error) => {
                self.request_message(
                    format!("Could not update the start-up setting:\n\n{error}"),
                    "Feather AV",
                    MB_ICONERROR,
                );
            }
        }
    }

    fn toggle_live(&mut self) {
        let now = Instant::now();
        let next = !self.live_enabled;
        match settings::set_live_enabled(next) {
            Ok(()) => {
                self.live_enabled = next;
                self.set_toggle(6, next, now);
                sync_check(self.controls.live_toggle, next);
                if next {
                    self.start_live();
                } else {
                    self.stop_live();
                }
                self.redraw(now);
            }
            Err(error) => {
                self.request_message(
                    format!("Could not update the real-time protection setting:\n\n{error}"),
                    "Feather AV",
                    MB_ICONERROR,
                );
            }
        }
    }

    fn open_data_folder(&mut self) {
        let _ = std::fs::create_dir_all(&self.data_dir);
        let operation = wide("open");
        let target = self.data_dir.display().to_string();
        let path = wide(&target);
        let result = unsafe {
            ShellExecuteW(
                self.hwnd,
                operation.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize <= 32 {
            self.request_message(
                format!(
                    "Could not open the data folder:\n\n{}",
                    self.data_dir.display()
                ),
                "Feather AV",
                MB_ICONERROR,
            );
        }
    }

    fn open_windows_target(&mut self, target: &str, label: &str) {
        let operation = wide("open");
        let file = wide(target);
        let result = unsafe {
            ShellExecuteW(
                self.hwnd,
                operation.as_ptr(),
                file.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize <= 32 {
            self.request_message(
                format!("Could not open {label} on this system."),
                "Feather AV",
                MB_ICONERROR,
            );
        }
    }

    fn request_message(&mut self, text: String, caption: &str, kind: u32) {
        self.pending = Some(Pending::Message {
            text,
            caption: caption.to_string(),
            kind,
        });
        unsafe {
            PostMessageW(self.hwnd, WM_PENDING, 0, 0);
        }
    }

    fn request_tray_menu(&mut self) {
        self.pending = Some(Pending::TrayMenu);
        unsafe {
            PostMessageW(self.hwnd, WM_PENDING, 0, 0);
        }
    }

    fn add_tray(&mut self) {
        if self.tray_added {
            return;
        }

        let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
        data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        data.hwnd = self.hwnd;
        data.u_id = TRAY_ID;
        data.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.u_callback_message = WM_TRAY;
        data.h_icon = self.icon;
        copy_wide(&mut data.sz_tip, "Feather AV");

        if unsafe { Shell_NotifyIconW(NIM_ADD, &mut data) } != 0 {
            self.tray_added = true;
        }
    }

    fn remove_tray(&mut self) {
        if !self.tray_added {
            return;
        }

        let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
        data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        data.hwnd = self.hwnd;
        data.u_id = TRAY_ID;
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &mut data);
        }
        self.tray_added = false;
    }

    fn balloon(&self, title: &str, body: &str, kind: u32) {
        if !self.tray_added {
            return;
        }

        let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
        data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        data.hwnd = self.hwnd;
        data.u_id = TRAY_ID;
        data.u_flags = NIF_INFO;
        copy_wide(&mut data.sz_info_title, title);
        copy_wide(&mut data.sz_info, body);
        data.dw_info_flags = kind;
        data.u_timeout_or_version = 10_000;

        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &mut data);
        }
    }

    fn show_window(&mut self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            ShowWindow(self.hwnd, SW_SHOW);
            SetForegroundWindow(self.hwnd);
        }
        self.invalidate();
    }

    fn hide_to_tray(&mut self) {
        if !self.tray_added {
            unsafe {
                DestroyWindow(self.hwnd);
            }
            return;
        }
        unsafe {
            ShowWindow(self.hwnd, SW_HIDE);
        }
        if !self.tray_hint_shown {
            self.tray_hint_shown = true;
            self.balloon(
                "Feather AV is still running",
                "Right-click the tray icon to open it or exit.",
                NIIF_INFO,
            );
        }
    }

    fn on_tray(&mut self, lparam: Lparam) {
        match loword(lparam as usize) {
            WM_LBUTTONDBLCLK => self.show_window(),
            WM_RBUTTONUP | WM_CONTEXTMENU => self.request_tray_menu(),
            _ => {}
        }
    }
}

unsafe fn app_ptr(hwnd: Hwnd) -> *mut App {
    GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App
}

unsafe fn show_tray_menu(hwnd: Hwnd) -> i32 {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return 0;
    }

    let open = wide("Open Feather AV");
    let scan = wide("Quick scan");
    let exit = wide("Exit");
    AppendMenuW(menu, MF_STRING, MENU_OPEN as usize, open.as_ptr());
    AppendMenuW(menu, MF_STRING, MENU_SCAN as usize, scan.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, null());
    AppendMenuW(menu, MF_STRING, MENU_EXIT as usize, exit.as_ptr());

    let mut point = Point { x: 0, y: 0 };
    GetCursorPos(&mut point);
    SetForegroundWindow(hwnd);

    let command = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN,
        point.x,
        point.y,
        0,
        hwnd,
        null(),
    );
    DestroyMenu(menu);
    // Required by the shell: without it the menu can stay on screen.
    PostMessageW(hwnd, WM_NULL, 0, 0);
    command
}

unsafe fn handle_pending(app: *mut App) {
    if app.is_null() {
        return;
    }

    loop {
        let pending = (*app).pending.take();
        let Some(pending) = pending else {
            return;
        };

        match pending {
            Pending::Message {
                text,
                caption,
                kind,
            } => {
                message_box((*app).hwnd, &text, &caption, kind);
            }
            Pending::TrayMenu => {
                let command = show_tray_menu((*app).hwnd);
                match command {
                    MENU_OPEN => (*app).show_window(),
                    MENU_SCAN => {
                        (*app).show_window();
                        (*app).set_page(Page::Virus);
                        (*app).start_quick_scan();
                    }
                    MENU_EXIT => {
                        DestroyWindow((*app).hwnd);
                        return;
                    }
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PAINT layer: icons, drawing helpers and App::paint
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Home,
    Shield,
    ShieldCheck,
    Scan,
    Firewall,
    Apps,
    Settings,
    Check,
    Alert,
    Info,
}

#[derive(Clone, Copy)]
enum IconCmd {
    M(f32, f32),
    L(f32, f32),
    C(f32, f32, f32, f32, f32, f32),
    Z,
}

const ICON_HOME: &[&[IconCmd]] = &[
    &[
        IconCmd::M(2.75, 9.6),
        IconCmd::L(10.0, 3.25),
        IconCmd::L(17.25, 9.6),
    ],
    &[
        IconCmd::M(4.75, 8.5),
        IconCmd::L(4.75, 15.5),
        IconCmd::C(4.75, 16.1, 5.2, 16.6, 5.8, 16.6),
        IconCmd::L(14.2, 16.6),
        IconCmd::C(14.8, 16.6, 15.25, 16.1, 15.25, 15.5),
        IconCmd::L(15.25, 8.5),
    ],
    &[
        IconCmd::M(8.25, 16.6),
        IconCmd::L(8.25, 12.5),
        IconCmd::L(11.75, 12.5),
        IconCmd::L(11.75, 16.6),
    ],
];

const ICON_SHIELD_OUTLINE: &[IconCmd] = &[
    IconCmd::M(10.0, 2.75),
    IconCmd::L(16.25, 5.1),
    IconCmd::L(16.25, 9.5),
    IconCmd::C(16.25, 13.35, 13.7, 16.05, 10.0, 17.25),
    IconCmd::C(6.3, 16.05, 3.75, 13.35, 3.75, 9.5),
    IconCmd::L(3.75, 5.1),
    IconCmd::Z,
];
const ICON_SHIELD: &[&[IconCmd]] = &[ICON_SHIELD_OUTLINE];
const ICON_SHIELD_CHECK: &[&[IconCmd]] = &[
    ICON_SHIELD_OUTLINE,
    &[
        IconCmd::M(7.1, 10.05),
        IconCmd::L(9.2, 12.15),
        IconCmd::L(13.05, 8.0),
    ],
];

const ICON_SCAN: &[&[IconCmd]] = &[&[IconCmd::M(10.0, 10.0), IconCmd::L(14.77, 5.23)]];
const ICON_FIREWALL: &[&[IconCmd]] = &[
    &[IconCmd::M(6.6, 5.0), IconCmd::L(13.4, 5.0)],
    &[IconCmd::M(5.51, 6.84), IconCmd::L(8.99, 13.16)],
    &[IconCmd::M(14.49, 6.84), IconCmd::L(11.01, 13.16)],
];
const ICON_SETTINGS: &[&[IconCmd]] = &[
    &[IconCmd::M(2.75, 5.5), IconCmd::L(17.25, 5.5)],
    &[IconCmd::M(2.75, 10.0), IconCmd::L(17.25, 10.0)],
    &[IconCmd::M(2.75, 14.5), IconCmd::L(17.25, 14.5)],
];
const ICON_CHECK: &[&[IconCmd]] = &[&[
    IconCmd::M(4.25, 10.4),
    IconCmd::L(8.2, 14.35),
    IconCmd::L(15.9, 5.9),
]];
const ICON_ALERT: &[&[IconCmd]] = &[
    &[
        IconCmd::M(10.0, 3.25),
        IconCmd::L(17.3, 16.1),
        IconCmd::C(17.65, 16.7, 17.25, 17.3, 16.55, 17.3),
        IconCmd::L(3.45, 17.3),
        IconCmd::C(2.75, 17.3, 2.35, 16.7, 2.7, 16.1),
        IconCmd::Z,
    ],
    &[IconCmd::M(10.0, 8.1), IconCmd::L(10.0, 12.2)],
];
const ICON_INFO: &[&[IconCmd]] = &[&[IconCmd::M(10.0, 9.25), IconCmd::L(10.0, 13.75)]];

const ELL_SCAN: &[(f32, f32, f32, f32)] = &[(10.0, 10.0, 6.75, 6.75), (10.0, 10.0, 2.4, 2.4)];
const ELL_FIREWALL: &[(f32, f32, f32, f32)] = &[
    (4.5, 5.0, 2.1, 2.1),
    (15.5, 5.0, 2.1, 2.1),
    (10.0, 15.0, 2.1, 2.1),
];
const ELL_INFO: &[(f32, f32, f32, f32)] = &[(10.0, 10.0, 6.75, 6.75)];

const RR_APPS: &[(f32, f32, f32, f32, f32)] = &[
    (2.75, 2.75, 6.5, 6.5, 1.75),
    (10.75, 2.75, 6.5, 6.5, 1.75),
    (2.75, 10.75, 6.5, 6.5, 1.75),
    (10.75, 10.75, 6.5, 6.5, 1.75),
];

const FILL_SCAN: &[(f32, f32, f32)] = &[(14.32, 11.57, 0.9)];
const FILL_ALERT: &[(f32, f32, f32)] = &[(10.0, 14.5, 0.95)];
const FILL_INFO: &[(f32, f32, f32)] = &[(10.0, 6.55, 0.95)];

const KNOB_SETTINGS: &[(f32, f32, f32)] = &[(13.0, 5.5, 1.9), (7.0, 10.0, 1.9), (14.5, 14.5, 1.9)];

fn icon_strokes(kind: IconKind) -> &'static [&'static [IconCmd]] {
    match kind {
        IconKind::Home => ICON_HOME,
        IconKind::Shield => ICON_SHIELD,
        IconKind::ShieldCheck => ICON_SHIELD_CHECK,
        IconKind::Scan => ICON_SCAN,
        IconKind::Firewall => ICON_FIREWALL,
        IconKind::Apps => &[],
        IconKind::Settings => ICON_SETTINGS,
        IconKind::Check => ICON_CHECK,
        IconKind::Alert => ICON_ALERT,
        IconKind::Info => ICON_INFO,
    }
}

fn icon_ellipses(kind: IconKind) -> &'static [(f32, f32, f32, f32)] {
    match kind {
        IconKind::Scan => ELL_SCAN,
        IconKind::Firewall => ELL_FIREWALL,
        IconKind::Info => ELL_INFO,
        _ => &[],
    }
}

fn icon_rounded_rects(kind: IconKind) -> &'static [(f32, f32, f32, f32, f32)] {
    match kind {
        IconKind::Apps => RR_APPS,
        _ => &[],
    }
}

fn icon_fills(kind: IconKind) -> &'static [(f32, f32, f32)] {
    match kind {
        IconKind::Scan => FILL_SCAN,
        IconKind::Alert => FILL_ALERT,
        IconKind::Info => FILL_INFO,
        _ => &[],
    }
}

fn icon_knobs(kind: IconKind) -> &'static [(f32, f32, f32)] {
    match kind {
        IconKind::Settings => KNOB_SETTINGS,
        _ => &[],
    }
}

fn icon_argb(colorref: u32, alpha: u8) -> u32 {
    let red = (colorref & 0xFF) as u8;
    let green = ((colorref >> 8) & 0xFF) as u8;
    let blue = ((colorref >> 16) & 0xFF) as u8;
    t::argb(alpha, red, green, blue)
}

fn icon_stroke_at_20(kind: IconKind) -> f32 {
    match kind {
        IconKind::Check => t::icons::STROKE_CHECK,
        IconKind::ShieldCheck => t::icons::STROKE_SHIELD_CHECK,
        _ => t::icons::STROKE_PX,
    }
}

fn icon_box_origin(box_rect: Rect) -> Option<(f32, f32, i32)> {
    let w = box_rect.right.saturating_sub(box_rect.left);
    let h = box_rect.bottom.saturating_sub(box_rect.top);
    let size = w.min(h);
    if size <= 0 {
        return None;
    }
    let ox = box_rect.left.saturating_add((w - size) / 2);
    let oy = box_rect.top.saturating_add((h - size) / 2);
    Some((ox as f32, oy as f32, size))
}

fn gp_draw_subpath(
    session: &GdiplusSession,
    g: GdipGraphics,
    pen: GdipPen,
    cmds: &[IconCmd],
    ox: f32,
    oy: f32,
    scale: f32,
) {
    let Some(path) = session.path() else {
        return;
    };
    let mut cur = (0.0f32, 0.0f32);
    let mut start = (0.0f32, 0.0f32);
    let mut have = false;
    for cmd in cmds {
        match *cmd {
            IconCmd::M(x, y) => {
                cur = (x, y);
                start = cur;
                have = true;
            }
            IconCmd::L(x, y) => {
                if have {
                    session.path_add_line(
                        path,
                        ox + cur.0 * scale,
                        oy + cur.1 * scale,
                        ox + x * scale,
                        oy + y * scale,
                    );
                    cur = (x, y);
                }
            }
            IconCmd::C(x1, y1, x2, y2, x, y) => {
                if have {
                    let c0 = cur;
                    let steps = 12i32;
                    let mut i = 1i32;
                    while i <= steps {
                        let tt = i as f32 / steps as f32;
                        let mt = 1.0 - tt;
                        let a = mt * mt * mt;
                        let b = 3.0 * mt * mt * tt;
                        let c = 3.0 * mt * tt * tt;
                        let d = tt * tt * tt;
                        let nx = a * c0.0 + b * x1 + c * x2 + d * x;
                        let ny = a * c0.1 + b * y1 + c * y2 + d * y;
                        session.path_add_line(
                            path,
                            ox + cur.0 * scale,
                            oy + cur.1 * scale,
                            ox + nx * scale,
                            oy + ny * scale,
                        );
                        cur = (nx, ny);
                        i += 1;
                    }
                    cur = (x, y);
                }
            }
            IconCmd::Z => {
                if have {
                    session.path_add_line(
                        path,
                        ox + cur.0 * scale,
                        oy + cur.1 * scale,
                        ox + start.0 * scale,
                        oy + start.1 * scale,
                    );
                    session.path_close(path);
                    cur = start;
                }
            }
        }
    }
    session.draw_path(g, pen, path);
    session.delete_path(path);
}

#[allow(clippy::too_many_arguments)]
fn gp_draw_round_rect(
    session: &GdiplusSession,
    g: GdipGraphics,
    pen: GdipPen,
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    radius: f32,
) {
    let Some(path) = session.path() else {
        return;
    };
    let r = radius.max(0.0).min(width * 0.5).min(height * 0.5);
    let right = left + width;
    let bottom = top + height;
    if r <= 0.0 {
        session.path_add_line(path, left, top, right, top);
        session.path_add_line(path, right, top, right, bottom);
        session.path_add_line(path, right, bottom, left, bottom);
        session.path_add_line(path, left, bottom, left, top);
        session.path_close(path);
    } else {
        let d = r * 2.0;
        session.path_add_arc(path, left, top, d, d, 180.0, 90.0);
        session.path_add_arc(path, right - d, top, d, d, 270.0, 90.0);
        session.path_add_arc(path, right - d, bottom - d, d, d, 0.0, 90.0);
        session.path_add_arc(path, left, bottom - d, d, d, 90.0, 90.0);
        session.path_close(path);
    }
    session.draw_path(g, pen, path);
    session.delete_path(path);
}

#[allow(clippy::too_many_arguments)]
fn draw_icon_gp(
    session: &GdiplusSession,
    g: GdipGraphics,
    kind: IconKind,
    box_rect: Rect,
    color: u32,
    alpha: u8,
    surface: u32,
) {
    if g.is_null() || alpha == 0 {
        return;
    }
    let Some((ox, oy, size)) = icon_box_origin(box_rect) else {
        return;
    };
    let scale = size as f32 / 20.0;
    let stroke_px = (icon_stroke_at_20(kind) * scale).max(0.75);
    let Some(pen) = session.pen(icon_argb(color, alpha), stroke_px) else {
        return;
    };
    for sub in icon_strokes(kind) {
        gp_draw_subpath(session, g, pen, sub, ox, oy, scale);
    }
    for ellipse in icon_ellipses(kind) {
        let (cx, cy, rx, ry) = *ellipse;
        session.draw_ellipse(
            g,
            pen,
            ox + (cx - rx) * scale,
            oy + (cy - ry) * scale,
            rx * 2.0 * scale,
            ry * 2.0 * scale,
        );
    }
    for round in icon_rounded_rects(kind) {
        let (x, y, w, h, r) = *round;
        gp_draw_round_rect(
            session,
            g,
            pen,
            ox + x * scale,
            oy + y * scale,
            w * scale,
            h * scale,
            r * scale,
        );
    }
    for fill in icon_fills(kind) {
        let (cx, cy, r) = *fill;
        if let Some(brush) = session.solid_brush(icon_argb(color, alpha)) {
            session.fill_ellipse(
                g,
                brush,
                ox + (cx - r) * scale,
                oy + (cy - r) * scale,
                r * 2.0 * scale,
                r * 2.0 * scale,
            );
            session.delete_brush(brush);
        }
    }
    let knobs = icon_knobs(kind);
    if !knobs.is_empty() {
        let fade = f32::from(alpha) / 255.0;
        let surfaced = blend_over(fade, surface, t::colors::BG_APP);
        if let Some(brush) = session.solid_brush(icon_argb(surfaced, 255)) {
            for knob in knobs {
                let (cx, cy, r) = *knob;
                session.fill_ellipse(
                    g,
                    brush,
                    ox + (cx - r) * scale,
                    oy + (cy - r) * scale,
                    r * 2.0 * scale,
                    r * 2.0 * scale,
                );
            }
            session.delete_brush(brush);
        }
        for knob in knobs {
            let (cx, cy, r) = *knob;
            session.draw_ellipse(
                g,
                pen,
                ox + (cx - r) * scale,
                oy + (cy - r) * scale,
                r * 2.0 * scale,
                r * 2.0 * scale,
            );
        }
    }
    session.delete_pen(pen);
}

fn gdi_icon_width(kind: IconKind, size: i32) -> i32 {
    let override_glyph = matches!(kind, IconKind::Check | IconKind::ShieldCheck);
    if override_glyph {
        t::icons::FALLBACK_STROKE_MD_LG
    } else if size <= t::icons::SIZE_SM + 2 {
        t::icons::FALLBACK_STROKE_SM
    } else {
        t::icons::FALLBACK_STROKE_MD_LG
    }
}

fn gdi_flatten_subpath(cmds: &[IconCmd], ox: f32, oy: f32, scale: f32) -> Vec<Point> {
    let mut pts: Vec<Point> = Vec::new();
    let mut cur = (0.0f32, 0.0f32);
    let mut have = false;
    let mut closed = false;
    for cmd in cmds {
        match *cmd {
            IconCmd::M(x, y) => {
                cur = (x, y);
                have = true;
                pts.push(Point {
                    x: (ox + x * scale).round() as i32,
                    y: (oy + y * scale).round() as i32,
                });
            }
            IconCmd::L(x, y) => {
                if have {
                    pts.push(Point {
                        x: (ox + x * scale).round() as i32,
                        y: (oy + y * scale).round() as i32,
                    });
                    cur = (x, y);
                }
            }
            IconCmd::C(x1, y1, x2, y2, x, y) => {
                if have {
                    let c0 = cur;
                    let steps = 12i32;
                    let mut i = 1i32;
                    while i <= steps {
                        let tt = i as f32 / steps as f32;
                        let mt = 1.0 - tt;
                        let a = mt * mt * mt;
                        let b = 3.0 * mt * mt * tt;
                        let c = 3.0 * mt * tt * tt;
                        let d = tt * tt * tt;
                        let nx = a * c0.0 + b * x1 + c * x2 + d * x;
                        let ny = a * c0.1 + b * y1 + c * y2 + d * y;
                        pts.push(Point {
                            x: (ox + nx * scale).round() as i32,
                            y: (oy + ny * scale).round() as i32,
                        });
                        i += 1;
                    }
                    cur = (x, y);
                }
            }
            IconCmd::Z => {
                if have {
                    closed = true;
                }
            }
        }
    }
    if closed {
        if let Some(first) = pts.first().copied() {
            pts.push(first);
        }
    }
    pts
}

fn gdi_ellipse_points(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    ox: f32,
    oy: f32,
    scale: f32,
) -> Vec<Point> {
    let mut pts: Vec<Point> = Vec::new();
    let steps = 40i32;
    let mut i = 0i32;
    while i <= steps {
        let ang = (i as f32 / steps as f32) * std::f32::consts::TAU;
        let x = cx + rx * ang.cos();
        let y = cy + ry * ang.sin();
        pts.push(Point {
            x: (ox + x * scale).round() as i32,
            y: (oy + y * scale).round() as i32,
        });
        i += 1;
    }
    pts
}

fn draw_icon_gdi(hdc: Hdc, kind: IconKind, box_rect: Rect, color: u32, surface: u32) {
    if hdc.is_null() {
        return;
    }
    let Some((ox, oy, size)) = icon_box_origin(box_rect) else {
        return;
    };
    let scale = size as f32 / 20.0;
    let width = gdi_icon_width(kind, size);
    let mut painter = Painter::new(None, hdc);
    for sub in icon_strokes(kind) {
        let pts = gdi_flatten_subpath(sub, ox, oy, scale);
        if pts.len() >= 2 {
            painter.polyline(&pts, color, width, 255);
        }
    }
    for ellipse in icon_ellipses(kind) {
        let (cx, cy, rx, ry) = *ellipse;
        let d_x = (rx * 2.0 * scale).round().max(1.0) as i32;
        let d_y = (ry * 2.0 * scale).round().max(1.0) as i32;
        let icx = (ox + cx * scale).round() as i32;
        let icy = (oy + cy * scale).round() as i32;
        if (d_x - d_y).abs() <= 1 {
            let d = d_x.max(d_y).max(1);
            painter.stroke_circle(icx, icy, d, color, width, 255);
        } else {
            let pts = gdi_ellipse_points(cx, cy, rx, ry, ox, oy, scale);
            painter.polyline(&pts, color, width, 255);
        }
    }
    for round in icon_rounded_rects(kind) {
        let (x, y, w, h, r) = *round;
        let left = (ox + x * scale).round() as i32;
        let top = (oy + y * scale).round() as i32;
        let right = (ox + (x + w) * scale).round() as i32;
        let bottom = (oy + (y + h) * scale).round() as i32;
        let radius = (r * scale).round().max(1.0) as i32;
        painter.stroke_round_rect(rect(left, top, right, bottom), radius, color, width, 255);
    }
    for fill in icon_fills(kind) {
        let (cx, cy, r) = *fill;
        let icx = (ox + cx * scale).round() as i32;
        let icy = (oy + cy * scale).round() as i32;
        let d = (r * 2.0 * scale).round().max(1.0) as i32;
        painter.fill_circle(icx, icy, d, color, 255);
    }
    let knobs = icon_knobs(kind);
    if !knobs.is_empty() {
        for knob in knobs {
            let (cx, cy, r) = *knob;
            let icx = (ox + cx * scale).round() as i32;
            let icy = (oy + cy * scale).round() as i32;
            let d = (r * 2.0 * scale).round().max(2.0) as i32;
            painter.fill_circle(icx, icy, d, surface, 255);
        }
        for knob in knobs {
            let (cx, cy, r) = *knob;
            let icx = (ox + cx * scale).round() as i32;
            let icy = (oy + cy * scale).round() as i32;
            let d = (r * 2.0 * scale).round().max(2.0) as i32;
            painter.stroke_circle(icx, icy, d, color, width, 255);
        }
    }
    painter.finish();
}

fn draw_icon(
    hdc: Hdc,
    gdiplus: Option<&GdiplusSession>,
    kind: IconKind,
    box_rect: Rect,
    color: u32,
    alpha: u8,
) {
    if hdc.is_null() || alpha == 0 {
        return;
    }
    if icon_box_origin(box_rect).is_none() {
        return;
    }
    if let Some(session) = gdiplus {
        if let Some(g) = session.graphics_from_hdc(hdc) {
            session.set_quality(g);
            draw_icon_gp(session, g, kind, box_rect, color, alpha, t::colors::BG_CARD);
            session.delete_graphics(g);
            return;
        }
    }
    draw_icon_gdi(hdc, kind, box_rect, color, t::colors::BG_CARD);
}

const PT_TXT_LEFT: u32 = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS;
const PT_TXT_RIGHT: u32 = DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS;
const PT_TXT_CENTER: u32 = DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
const PT_TXT_WRAP: u32 = DT_LEFT | DT_WORDBREAK | DT_NOPREFIX;
const PT_TXT_WRAP_ELLIPSIS: u32 = DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_END_ELLIPSIS;

fn draw_text(hdc: Hdc, font: Hfont, color: u32, text: &str, r: Rect, format: u32) {
    if hdc.is_null() || font.is_null() || text.is_empty() || r.right <= r.left || r.bottom <= r.top
    {
        return;
    }
    let units = wide(text);
    if units.len() <= 1 {
        return;
    }
    let count = (units.len() - 1).min(i32::MAX as usize) as i32;
    let mut local = r;
    unsafe {
        let old = SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, color);
        DrawTextW(hdc, units.as_ptr(), count, &mut local, format);
        if !old.is_null() {
            SelectObject(hdc, old);
        }
    }
}

fn pt_alpha(value: f32) -> u8 {
    (t::motion::clamp01(value) * 255.0)
        .round()
        .clamp(0.0, 255.0) as u8
}

fn pt_shift(r: Rect, dy: i32) -> Rect {
    rect(
        r.left,
        r.top.saturating_add(dy),
        r.right,
        r.bottom.saturating_add(dy),
    )
}

fn pt_expand(r: Rect, d: i32) -> Rect {
    rect(
        r.left.saturating_sub(d),
        r.top.saturating_sub(d),
        r.right.saturating_add(d),
        r.bottom.saturating_add(d),
    )
}

#[allow(clippy::too_many_arguments)]
fn pt_text(
    hdc: Hdc,
    font: Hfont,
    color: u32,
    text: &str,
    dpi: i32,
    dip: Rect,
    dy: i32,
    flags: u32,
) {
    let px_rect = pt_shift(srect(dpi, dip), dy);
    draw_text(hdc, font, color, text, px_rect, flags);
}

fn paint_card(painter: &mut Painter, r: Rect, radius: i32, page_alpha: f32) {
    if r.right <= r.left || r.bottom <= r.top {
        return;
    }
    let fill = scaled_alpha(page_alpha, 255);
    if fill == 0 {
        return;
    }
    painter.fill_round_rect(r, radius, t::colors::BG_CARD, fill);
    let highlight = scaled_alpha(page_alpha, t::alpha::HIGHLIGHT);
    if highlight > 0 {
        painter.fill_round_rect_v(r, radius, t::colors::WHITE, t::colors::BG_CARD, highlight);
    }
    painter.stroke_round_rect(r, radius, t::colors::BORDER, 1, fill);
}

fn paint_edit_frame(
    painter: &mut Painter,
    edit: Rect,
    radius: i32,
    focus_t: f32,
    page_alpha: f32,
    dpi: i32,
) {
    let base = scaled_alpha(page_alpha, 255);
    if base == 0 || edit.right <= edit.left || edit.bottom <= edit.top {
        return;
    }
    let outer = pt_expand(edit, 1);
    painter.fill_round_rect(outer, radius, t::colors::BG_INPUT, base);
    painter.stroke_round_rect(outer, radius, t::colors::BORDER, 1, base);
    let ft = pt_alpha(focus_t);
    if ft > 0 {
        let ring = pt_expand(edit, 2);
        let ring_radius = radius.saturating_add(2);
        painter.stroke_round_rect(
            ring,
            ring_radius,
            t::colors::BORDER_FOCUS,
            px(dpi, 2).max(1),
            ft,
        );
    }
}

fn paint_dot(painter: &mut Painter, x: i32, y: i32, diameter: i32, color: u32, alpha: u8) {
    let d = diameter.max(2);
    let cx = x.saturating_add(d / 2);
    let cy = y.saturating_add(d / 2);
    painter.fill_circle(cx, cy, d, color, alpha);
}

fn nav_icon_kind(i: usize) -> IconKind {
    match Page::ALL.get(i).copied() {
        Some(Page::Home) => IconKind::Home,
        Some(Page::Virus) => IconKind::Shield,
        Some(Page::Firewall) => IconKind::Firewall,
        Some(Page::Apps) => IconKind::Apps,
        Some(Page::Settings) => IconKind::Settings,
        None => IconKind::Home,
    }
}

fn page_icon_kind(page: Page) -> IconKind {
    match page {
        Page::Home => IconKind::Home,
        Page::Virus => IconKind::Scan,
        Page::Firewall => IconKind::Firewall,
        Page::Apps => IconKind::Apps,
        Page::Settings => IconKind::Settings,
    }
}

impl App {
    fn paint(&mut self) {
        let now = Instant::now();
        let hwnd = self.hwnd;
        let mut ps: PaintStruct = unsafe { std::mem::zeroed() };
        let paint_hdc = unsafe { BeginPaint(hwnd, &mut ps) };
        if paint_hdc.is_null() {
            unsafe {
                EndPaint(hwnd, &ps);
            }
            return;
        }
        let mut client = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe {
            GetClientRect(hwnd, &mut client);
        }
        let cw = client.right.max(1);
        let ch = client.bottom.max(1);
        let Some(mut bb) = BackBuffer::new(paint_hdc, cw, ch) else {
            unsafe {
                EndPaint(hwnd, &ps);
            }
            return;
        };
        let dpi = self.dpi;
        let m = shell_metrics(client, dpi);
        let page_anim = self.animations.page(now);
        let nav_anim = self.animations.nav(now);
        let scan_anim = self.animations.scan(now);
        let page_alpha = t::motion::clamp01(page_anim.alpha);
        let content_dy = px(dpi, page_anim.offset_y);
        let page_alpha_u8 = pt_alpha(page_alpha);
        let page_idx = self.page.index();
        let nav_count = Page::ALL.len();
        let nav_target = if nav_anim.running {
            nav_anim.to.min(nav_count.saturating_sub(1))
        } else {
            page_idx
        };
        let nav_sel_alpha = if nav_anim.running {
            pt_alpha(nav_anim.opacity)
        } else {
            255u8
        };
        let hr = home_rects(&m);
        let vr = virus_rects(&m);
        let fr = firewall_rects(&m);
        let ar = apps_rects(&m);
        let sr = settings_rects(&m);
        let pad_dip = card_pad(&m);
        let pad = px(dpi, pad_dip);
        let bg_app = t::colors::BG_APP;
        let bg_card = t::colors::BG_CARD;
        let bg_alt = t::colors::BG_CARD_ALT;
        let bg_sidebar = t::colors::BG_SIDEBAR;

        // ----- Phase A: shapes and surfaces -----
        {
            let mut painter = Painter::new(self.gdiplus.as_ref(), bb.hdc());
            painter.fill_rect(rect(0, 0, cw, ch), bg_app, 255);
            let sb_w = px(dpi, SIDEBAR_W);
            painter.fill_rect(rect(0, 0, sb_w, ch), t::colors::BG_SIDEBAR, 255);
            painter.fill_rect(
                rect(sb_w, 0, sb_w.saturating_add(1), ch),
                t::colors::BORDER,
                255,
            );

            let brand_tile = srect(dpi, rect(24, 24, 56, 56));
            painter.fill_round_rect(
                brand_tile,
                px(dpi, t::radii::MD),
                t::colors::ACCENT_SOFT,
                255,
            );

            let mut i = 0usize;
            while i < nav_count {
                if self.nav_hover == Some(i) && i != nav_target {
                    let ht = control_fade_t(self.nav_hover_since, true, now, t::motion::FAST_MS);
                    let hover_alpha = pt_alpha(ht);
                    if hover_alpha > 0 {
                        let visual = srect(dpi, nav_visual(i));
                        painter.fill_round_rect(
                            visual,
                            px(dpi, t::radii::MD),
                            t::colors::BG_HOVER,
                            hover_alpha,
                        );
                    }
                }
                i += 1;
            }

            let (pill_left, pill_right, pill_top, pill_height) = if nav_anim.running {
                let to_raw = nav_visual(nav_target);
                let from_raw = nav_visual(nav_anim.from.min(nav_count.saturating_sub(1)));
                let top = t::motion::lerp_i32(from_raw.top, to_raw.top, nav_anim.progress);
                let full_h = to_raw.bottom.saturating_sub(to_raw.top).max(1);
                let scaled_h = ((full_h as f32) * t::motion::clamp01(nav_anim.scale_y))
                    .round()
                    .clamp(1.0, full_h as f32) as i32;
                let inset_y = (full_h - scaled_h) / 2;
                (
                    to_raw.left,
                    to_raw.right,
                    top.saturating_add(inset_y),
                    scaled_h,
                )
            } else {
                let raw = nav_visual(nav_target);
                (
                    raw.left,
                    raw.right,
                    raw.top,
                    raw.bottom.saturating_sub(raw.top).max(1),
                )
            };
            if nav_sel_alpha > 0 {
                let pill = srect(
                    dpi,
                    rect(
                        pill_left,
                        pill_top,
                        pill_right,
                        pill_top.saturating_add(pill_height),
                    ),
                );
                painter.fill_round_rect(
                    pill,
                    px(dpi, t::radii::MD),
                    t::colors::BG_SELECTED,
                    nav_sel_alpha,
                );
                let rail_w = px(dpi, NAV_RAIL_W).max(1);
                let rail_left = pill.left.saturating_add(px(dpi, 4));
                let rail = rect(
                    rail_left,
                    pill.top.saturating_add(px(dpi, 8)),
                    rail_left.saturating_add(rail_w),
                    pill.bottom.saturating_sub(px(dpi, 8)),
                );
                if rail.bottom > rail.top {
                    painter.fill_round_rect(
                        rail,
                        px(dpi, 2).max(1),
                        t::colors::ACCENT,
                        nav_sel_alpha,
                    );
                }
            }

            let status_top = m.h.saturating_sub(80);
            let status_card = srect(dpi, rect(16, status_top, 216, m.h.saturating_sub(24)));
            paint_card(&mut painter, status_card, px(dpi, CARD_RADIUS), 1.0);
            let dot_rect = srect(
                dpi,
                rect(
                    32,
                    status_top.saturating_add(16),
                    40,
                    status_top.saturating_add(24),
                ),
            );
            let dot_d = px(dpi, STATUS_DOT).max(2);
            let dot_cx = dot_rect
                .left
                .saturating_add(dot_rect.right.saturating_sub(dot_rect.left) / 2);
            let dot_cy = dot_rect
                .top
                .saturating_add(dot_rect.bottom.saturating_sub(dot_rect.top) / 2);
            painter.fill_circle(dot_cx, dot_cy, dot_d, t::colors::ACCENT, 255);

            let rule_top = px(dpi, m.h.saturating_sub(FOOTER_H));
            let rule = rect(
                px(dpi, m.content_left),
                rule_top,
                px(dpi, m.content_right),
                rule_top.saturating_add(1),
            );
            painter.fill_rect(rule, t::colors::BORDER, 255);

            let header_tile = pt_shift(
                srect(
                    dpi,
                    rect(m.content_left, 20, m.content_left.saturating_add(40), 60),
                ),
                content_dy,
            );
            painter.fill_round_rect(
                header_tile,
                px(dpi, t::radii::MD),
                t::colors::ACCENT_SOFT,
                page_alpha_u8,
            );
            if scan_anim.ring_alpha > 0.001 {
                let cx = header_tile
                    .left
                    .saturating_add(header_tile.right.saturating_sub(header_tile.left) / 2);
                let cy = header_tile
                    .top
                    .saturating_add(header_tile.bottom.saturating_sub(header_tile.top) / 2);
                let ring_d = (px(dpi, 40) as f32 * scan_anim.ring_scale)
                    .round()
                    .max(1.0)
                    .clamp(1.0, i32::MAX as f32) as i32;
                painter.stroke_circle(
                    cx,
                    cy,
                    ring_d,
                    t::colors::ACCENT,
                    px(dpi, 2).max(1),
                    pt_alpha(scan_anim.ring_alpha),
                );
                painter.fill_circle(
                    cx,
                    cy,
                    px(dpi, 8).max(2),
                    t::colors::ACCENT,
                    pt_alpha(scan_anim.core_alpha),
                );
            }

            match self.page {
                Page::Home => {
                    let hero = pt_shift(srect(dpi, hr.hero), content_dy);
                    paint_card(&mut painter, hero, px(dpi, HERO_RADIUS), page_alpha);
                    let hero_h = hr.hero.bottom.saturating_sub(hr.hero.top);
                    let tile_top = hr
                        .hero
                        .top
                        .saturating_add(hero_h.saturating_sub(HERO_ICON) / 2);
                    let tile_left = hr.hero.left.saturating_add(24);
                    let tile_dip = rect(
                        tile_left,
                        tile_top,
                        tile_left.saturating_add(HERO_ICON),
                        tile_top.saturating_add(HERO_ICON),
                    );
                    let tile = pt_shift(srect(dpi, tile_dip), content_dy);
                    painter.fill_round_rect(
                        tile,
                        px(dpi, t::radii::XL),
                        t::colors::ACCENT_SOFT,
                        page_alpha_u8,
                    );
                    let pill_dip = rect(
                        hr.hero.right.saturating_sub(24 + PILL_W),
                        hr.hero.top.saturating_add(24),
                        hr.hero.right.saturating_sub(24),
                        hr.hero.top.saturating_add(24 + PILL_H),
                    );
                    let pill = pt_shift(srect(dpi, pill_dip), content_dy);
                    painter.fill_round_rect(
                        pill,
                        t::radii::PILL,
                        t::colors::BG_CARD_ALT,
                        page_alpha_u8,
                    );
                    for (i, card_dip) in hr.metrics.iter().enumerate() {
                        let card = pt_shift(srect(dpi, *card_dip), content_dy);
                        paint_card(&mut painter, card, px(dpi, CARD_RADIUS), page_alpha);
                        let metric_state = match i {
                            0 => self.status.defender_rtp,
                            1 => aggregate(&self.status.firewall),
                            2 => aggregate(&[
                                self.status.smart_screen_apps,
                                self.status.smart_screen_web,
                            ]),
                            _ => Protection::Unknown,
                        };
                        let value_top = card.top.saturating_add(pad).saturating_add(px(dpi, 26));
                        paint_dot(
                            &mut painter,
                            card.left.saturating_add(pad),
                            value_top.saturating_add(px(dpi, 6)),
                            px(dpi, STATUS_DOT),
                            protection_color(metric_state),
                            page_alpha_u8,
                        );
                    }
                    let live = pt_shift(srect(dpi, hr.live), content_dy);
                    paint_card(&mut painter, live, px(dpi, CARD_RADIUS), page_alpha);
                    let (_, live_state) = live_status_text(
                        self.live_enabled,
                        self.live_active,
                        self.live_folders,
                        self.live_detections,
                        self.live_failed,
                        self.live_note.as_deref(),
                    );
                    let live_value_top = live.top.saturating_add(pad).saturating_add(px(dpi, 26));
                    paint_dot(
                        &mut painter,
                        live.left.saturating_add(pad),
                        live_value_top.saturating_add(px(dpi, 6)),
                        px(dpi, STATUS_DOT),
                        protection_color(live_state),
                        page_alpha_u8,
                    );
                    let last = pt_shift(srect(dpi, hr.last_scan), content_dy);
                    paint_card(&mut painter, last, px(dpi, CARD_RADIUS), page_alpha);
                }
                Page::Virus => {
                    let field = pt_shift(srect(dpi, vr.field_card), content_dy);
                    paint_card(&mut painter, field, px(dpi, CARD_RADIUS), page_alpha);
                }
                Page::Firewall => {
                    for (i, card_dip) in fr.profiles.iter().enumerate() {
                        let card = pt_shift(srect(dpi, *card_dip), content_dy);
                        paint_card(&mut painter, card, px(dpi, CARD_RADIUS), page_alpha);
                        let state = self
                            .status
                            .firewall
                            .get(i)
                            .copied()
                            .unwrap_or(Protection::Unknown);
                        let value_top = card.top.saturating_add(pad).saturating_add(px(dpi, 26));
                        paint_dot(
                            &mut painter,
                            card.left.saturating_add(pad),
                            value_top.saturating_add(px(dpi, 6)),
                            px(dpi, STATUS_DOT),
                            protection_color(state),
                            page_alpha_u8,
                        );
                    }
                    let note = pt_shift(srect(dpi, fr.note), content_dy);
                    paint_card(&mut painter, note, px(dpi, CARD_RADIUS), page_alpha);
                }
                Page::Apps => {
                    let smart_states =
                        [self.status.smart_screen_apps, self.status.smart_screen_web];
                    for (i, card_dip) in ar.smart.iter().enumerate() {
                        let card = pt_shift(srect(dpi, *card_dip), content_dy);
                        paint_card(&mut painter, card, px(dpi, CARD_RADIUS), page_alpha);
                        let state = smart_states.get(i).copied().unwrap_or(Protection::Unknown);
                        let value_top = card.top.saturating_add(pad).saturating_add(px(dpi, 26));
                        paint_dot(
                            &mut painter,
                            card.left.saturating_add(pad),
                            value_top.saturating_add(px(dpi, 6)),
                            px(dpi, STATUS_DOT),
                            protection_color(state),
                            page_alpha_u8,
                        );
                    }
                    let note = pt_shift(srect(dpi, ar.note), content_dy);
                    paint_card(&mut painter, note, px(dpi, CARD_RADIUS), page_alpha);
                }
                Page::Settings => {
                    for card_dip in [sr.startup_card, sr.live_card, sr.db_card] {
                        let card = pt_shift(srect(dpi, card_dip), content_dy);
                        paint_card(&mut painter, card, px(dpi, CARD_RADIUS), page_alpha);
                    }
                }
            }

            match self.page {
                Page::Virus => {
                    let target_rect = srect(dpi, vr.target);
                    paint_edit_frame(
                        &mut painter,
                        target_rect,
                        px(dpi, t::radii::SM),
                        self.focus_t(0, now),
                        page_alpha,
                        dpi,
                    );
                    let log_rect = srect(dpi, vr.log);
                    paint_edit_frame(
                        &mut painter,
                        log_rect,
                        px(dpi, t::radii::MD),
                        self.focus_t(4, now),
                        page_alpha,
                        dpi,
                    );
                }
                Page::Settings => {
                    let db_rect = srect(dpi, sr.db_path);
                    paint_edit_frame(
                        &mut painter,
                        db_rect,
                        px(dpi, t::radii::SM),
                        self.focus_t(7, now),
                        page_alpha,
                        dpi,
                    );
                }
                _ => {}
            }
            painter.finish();
        }

        // ----- Phase B: icons on one GDI+ graphics (GDI fallback otherwise) -----
        {
            let session_opt = self.gdiplus.as_ref();
            let bb_hdc = bb.hdc();
            let mut gp: Option<GdipGraphics> = None;
            if let Some(session) = session_opt {
                if let Some(g) = session.graphics_from_hdc(bb_hdc) {
                    session.set_quality(g);
                    gp = Some(g);
                }
            }
            {
                let draw_icon_here =
                    move |kind: IconKind, box_rect: Rect, color: u32, alpha: u8, surface: u32| {
                        if let (Some(session), Some(g)) = (session_opt, gp) {
                            draw_icon_gp(session, g, kind, box_rect, color, alpha, surface);
                        } else {
                            draw_icon_gdi(bb_hdc, kind, box_rect, color, surface);
                        }
                    };
                let brand_box = srect(dpi, rect(30, 30, 50, 50));
                draw_icon_here(
                    IconKind::ShieldCheck,
                    brand_box,
                    t::colors::ACCENT,
                    255,
                    bg_sidebar,
                );

                let nav_icon_px = px(dpi, 20).max(1);
                let nav_icon_x = px(dpi, NAV_ICON_X);
                let mut i = 0usize;
                while i < nav_count {
                    let visual = srect(dpi, nav_visual(i));
                    let visual_h = visual.bottom.saturating_sub(visual.top);
                    let top = visual
                        .top
                        .saturating_add(visual_h.saturating_sub(nav_icon_px) / 2);
                    let box_rect = rect(
                        nav_icon_x,
                        top,
                        nav_icon_x.saturating_add(nav_icon_px),
                        top.saturating_add(nav_icon_px),
                    );
                    let (color, alpha) = if i == nav_target {
                        (t::colors::ACCENT, 255u8)
                    } else if self.nav_hover == Some(i) {
                        (t::colors::TEXT_PRIMARY, 255u8)
                    } else {
                        (t::colors::TEXT_MUTED, 255u8)
                    };
                    if alpha > 0 {
                        draw_icon_here(nav_icon_kind(i), box_rect, color, alpha, bg_sidebar);
                    }
                    i += 1;
                }

                let header_left = m.content_left.saturating_add(8);
                let header_box = pt_shift(
                    srect(
                        dpi,
                        rect(header_left, 28, header_left.saturating_add(24), 52),
                    ),
                    content_dy,
                );
                draw_icon_here(
                    page_icon_kind(self.page),
                    header_box,
                    t::colors::ACCENT,
                    pt_alpha(page_anim.alpha),
                    bg_app,
                );

                if self.page == Page::Home {
                    let hero_h = hr.hero.bottom.saturating_sub(hr.hero.top);
                    let tile_top = hr
                        .hero
                        .top
                        .saturating_add(hero_h.saturating_sub(HERO_ICON) / 2);
                    let tile_left = hr.hero.left.saturating_add(24);
                    let box_left = tile_left.saturating_add(16);
                    let box_top = tile_top.saturating_add(16);
                    let hero_box = pt_shift(
                        srect(
                            dpi,
                            rect(
                                box_left,
                                box_top,
                                box_left.saturating_add(32),
                                box_top.saturating_add(32),
                            ),
                        ),
                        content_dy,
                    );
                    let (hero_kind, hero_color) = match self.status.defender_rtp {
                        Protection::On => (IconKind::ShieldCheck, t::colors::ACCENT),
                        Protection::Off => (IconKind::Alert, t::colors::DANGER),
                        Protection::Unknown => (IconKind::Info, t::colors::WARNING),
                    };
                    draw_icon_here(
                        hero_kind,
                        hero_box,
                        hero_color,
                        pt_alpha(page_anim.alpha),
                        bg_card,
                    );
                }
            }
            if let (Some(session), Some(g)) = (session_opt, gp) {
                session.delete_graphics(g);
            }
        }

        // ----- Phase C: GDI text -----
        {
            let hdc = bb.hdc();
            let f = &self.fonts;
            pt_text(
                hdc,
                f.h3,
                t::colors::TEXT_PRIMARY,
                "Feather AV",
                dpi,
                rect(72, 24, 224, 44),
                0,
                PT_TXT_LEFT,
            );
            pt_text(
                hdc,
                f.small,
                t::colors::TEXT_MUTED,
                "Shadow mode",
                dpi,
                rect(72, 48, 224, 64),
                0,
                PT_TXT_LEFT,
            );

            let mut i = 0usize;
            while i < nav_count {
                let vis = nav_visual(i);
                let label_rect = rect(NAV_LABEL_X, vis.top, 208, vis.bottom);
                let selected = i == nav_target;
                let hovered = self.nav_hover == Some(i);
                let font = if selected { f.body_strong } else { f.body };
                let color = if selected || hovered {
                    t::colors::TEXT_PRIMARY
                } else {
                    t::colors::TEXT_MUTED
                };
                if let Some(page) = Page::ALL.get(i) {
                    pt_text(
                        hdc,
                        font,
                        color,
                        page.nav_label(),
                        dpi,
                        label_rect,
                        0,
                        PT_TXT_LEFT,
                    );
                }
                i += 1;
            }

            let status_top = m.h.saturating_sub(80);
            pt_text(
                hdc,
                f.small_strong,
                t::colors::TEXT_PRIMARY,
                "Shadow mode",
                dpi,
                rect(
                    48,
                    status_top.saturating_add(12),
                    208,
                    status_top.saturating_add(30),
                ),
                0,
                PT_TXT_LEFT,
            );
            pt_text(
                hdc,
                f.small,
                t::colors::TEXT_MUTED,
                "Defender remains active",
                dpi,
                rect(
                    48,
                    status_top.saturating_add(32),
                    208,
                    status_top.saturating_add(48),
                ),
                0,
                PT_TXT_LEFT,
            );

            let footer_top = m.h.saturating_sub(FOOTER_H);
            let footer_color = if self.scanning {
                t::colors::ACCENT
            } else {
                t::colors::TEXT_MUTED
            };
            pt_text(
                hdc,
                f.small,
                footer_color,
                self.status_text.as_str(),
                dpi,
                rect(
                    m.content_left,
                    footer_top,
                    m.content_right.saturating_sub(FOOTER_NOTE_W),
                    m.h,
                ),
                0,
                PT_TXT_LEFT,
            );
            pt_text(
                hdc,
                f.small,
                t::colors::TEXT_MUTED,
                "Shadow mode \u{2014} Defender remains active",
                dpi,
                rect(
                    m.content_right.saturating_sub(FOOTER_NOTE_W),
                    footer_top,
                    m.content_right,
                    m.h,
                ),
                0,
                PT_TXT_RIGHT,
            );

            pt_text(
                hdc,
                f.h1,
                blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_app),
                self.page.title(),
                dpi,
                rect(
                    m.content_left.saturating_add(52),
                    HEADER_TOP,
                    m.content_right,
                    HEADER_TOP.saturating_add(TITLE_H),
                ),
                content_dy,
                PT_TXT_LEFT,
            );
            pt_text(
                hdc,
                f.small,
                blend_over(page_alpha, t::colors::TEXT_MUTED, bg_app),
                self.page.subtitle(),
                dpi,
                rect(
                    m.content_left.saturating_add(52),
                    SUBTITLE_TOP,
                    m.content_right,
                    SUBTITLE_TOP.saturating_add(SUBTITLE_H),
                ),
                content_dy,
                PT_TXT_LEFT,
            );

            match self.page {
                Page::Home => {
                    let (heading, body) = match self.status.defender_rtp {
                        Protection::On => (
                            "You're protected",
                            "Windows Defender real-time protection is on. Feather AV adds on-demand scans and user-mode quarantine in shadow mode.",
                        ),
                        Protection::Off => (
                            "Real-time protection is off",
                            "Windows Defender real-time protection is off. Turn it on in Windows Security to stay protected between scans.",
                        ),
                        Protection::Unknown => (
                            "Protection status unavailable",
                            "Windows did not report real-time protection status. Check Windows Security directly.",
                        ),
                    };
                    let pill_left = hr.hero.right.saturating_sub(24 + PILL_W);
                    pt_text(
                        hdc,
                        f.h2,
                        blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                        heading,
                        dpi,
                        rect(
                            hr.hero.left.saturating_add(112),
                            hr.hero.top.saturating_add(24),
                            pill_left.saturating_sub(16),
                            hr.hero.top.saturating_add(52),
                        ),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.small,
                        blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                        body,
                        dpi,
                        rect(
                            hr.hero.left.saturating_add(112),
                            hr.hero.top.saturating_add(60),
                            hr.hero.right.saturating_sub(24),
                            hr.hero.top.saturating_add(100),
                        ),
                        content_dy,
                        PT_TXT_WRAP,
                    );
                    pt_text(
                        hdc,
                        f.small_strong,
                        blend_over(page_alpha, t::colors::ACCENT, bg_alt),
                        "Shadow mode",
                        dpi,
                        rect(
                            pill_left,
                            hr.hero.top.saturating_add(24),
                            hr.hero.right.saturating_sub(24),
                            hr.hero.top.saturating_add(24 + PILL_H),
                        ),
                        content_dy,
                        PT_TXT_CENTER,
                    );

                    let labels = [
                        "Virus & threat protection",
                        "Firewall & network protection",
                        "App & browser control",
                    ];
                    let details = [
                        "Defender real-time status.",
                        "Windows Firewall state.",
                        "Managed by Windows.",
                    ];
                    let values = [
                        self.status.defender_rtp.label().to_string(),
                        firewall_summary(&self.status),
                        self.status.smart_screen_summary().to_string(),
                    ];
                    for (i, card_dip) in hr.metrics.iter().enumerate() {
                        let label = labels.get(i).copied().unwrap_or("");
                        let value = values.get(i).map(String::as_str).unwrap_or("");
                        let detail = details.get(i).copied().unwrap_or("");
                        let left = card_dip.left.saturating_add(pad_dip);
                        let right = card_dip.right.saturating_sub(pad_dip);
                        let top = card_dip.top.saturating_add(pad_dip);
                        pt_text(
                            hdc,
                            f.small,
                            blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                            label,
                            dpi,
                            rect(left, top, right, top.saturating_add(18)),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.h3,
                            blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                            value,
                            dpi,
                            rect(
                                left.saturating_add(16),
                                top.saturating_add(26),
                                right,
                                top.saturating_add(46),
                            ),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.small,
                            blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                            detail,
                            dpi,
                            rect(left, top.saturating_add(52), right, top.saturating_add(70)),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                    }

                    let (live_text, _) = live_status_text(
                        self.live_enabled,
                        self.live_active,
                        self.live_folders,
                        self.live_detections,
                        self.live_failed,
                        self.live_note.as_deref(),
                    );
                    let lleft = hr.live.left.saturating_add(pad_dip);
                    let lright = hr.live.right.saturating_sub(pad_dip);
                    let ltop = hr.live.top.saturating_add(pad_dip);
                    pt_text(
                        hdc,
                        f.small_strong,
                        blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                        "Real-time protection",
                        dpi,
                        rect(lleft, ltop, lright, ltop.saturating_add(18)),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.body_strong,
                        blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                        live_text.as_str(),
                        dpi,
                        rect(
                            lleft.saturating_add(16),
                            ltop.saturating_add(26),
                            lright,
                            ltop.saturating_add(46),
                        ),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.small,
                        blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                        LIVE_DETAIL,
                        dpi,
                        rect(
                            lleft,
                            ltop.saturating_add(52),
                            lright,
                            ltop.saturating_add(84),
                        ),
                        content_dy,
                        PT_TXT_WRAP,
                    );

                    let slabel_y = if m.compact { 8 } else { 12 };
                    let sdetail_y = if m.compact { 30 } else { 34 };
                    let sleft = hr.last_scan.left.saturating_add(16);
                    let sright = hr.last_scan.right.saturating_sub(16);
                    pt_text(
                        hdc,
                        f.small_strong,
                        blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                        "Last scan",
                        dpi,
                        rect(
                            sleft,
                            hr.last_scan.top.saturating_add(slabel_y),
                            sright,
                            hr.last_scan.top.saturating_add(slabel_y).saturating_add(18),
                        ),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    let last_line = match (self.last_scan_at.as_deref(), self.last_scan.as_deref())
                    {
                        (Some(at), Some(line)) => format!("{at}  {line}"),
                        (None, Some(line)) => line.to_string(),
                        (Some(at), None) => at.to_string(),
                        (None, None) => "No scan has been run from this window yet.".to_string(),
                    };
                    pt_text(
                        hdc,
                        f.small,
                        blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                        last_line.as_str(),
                        dpi,
                        rect(
                            sleft,
                            hr.last_scan.top.saturating_add(sdetail_y),
                            sright,
                            hr.last_scan
                                .top
                                .saturating_add(sdetail_y)
                                .saturating_add(18),
                        ),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                }

                Page::Virus => {
                    let fg = blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_app);
                    pt_text(
                        hdc,
                        f.small_strong,
                        fg,
                        "Scan target",
                        dpi,
                        vr.label,
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.small_strong,
                        fg,
                        "Activity log",
                        dpi,
                        vr.log_label,
                        content_dy,
                        PT_TXT_LEFT,
                    );
                }
                Page::Firewall => {
                    let labels = ["Domain network", "Private network", "Public network"];
                    for (i, card_dip) in fr.profiles.iter().enumerate() {
                        let state = self
                            .status
                            .firewall
                            .get(i)
                            .copied()
                            .unwrap_or(Protection::Unknown);
                        let label = labels.get(i).copied().unwrap_or("");
                        let detail = match state {
                            Protection::On => "Windows Firewall is enabled for this profile.",
                            Protection::Off => "Windows Firewall is disabled for this profile.",
                            Protection::Unknown => "Windows did not report this profile.",
                        };
                        let left = card_dip.left.saturating_add(pad_dip);
                        let right = card_dip.right.saturating_sub(pad_dip);
                        let top = card_dip.top.saturating_add(pad_dip);
                        pt_text(
                            hdc,
                            f.small_strong,
                            blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                            label,
                            dpi,
                            rect(left, top, right, top.saturating_add(18)),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.h3,
                            blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                            state.label(),
                            dpi,
                            rect(
                                left.saturating_add(16),
                                top.saturating_add(26),
                                right,
                                top.saturating_add(46),
                            ),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.small,
                            blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                            detail,
                            dpi,
                            rect(left, top.saturating_add(52), right, top.saturating_add(84)),
                            content_dy,
                            PT_TXT_WRAP,
                        );
                    }
                    let nleft = fr.note.left.saturating_add(pad_dip);
                    let nright = fr.note.right.saturating_sub(pad_dip);
                    let ntop = fr.note.top.saturating_add(pad_dip);
                    pt_text(
                        hdc,
                        f.body_strong,
                        blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                        "Windows Firewall is the firewall",
                        dpi,
                        rect(nleft, ntop, nright, ntop.saturating_add(20)),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.small,
                        blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                        "Feather AV does not filter network traffic and installs no filtering driver. This page reads Windows Firewall's state; use the button below to open the real settings.",
                        dpi,
                        rect(nleft, ntop.saturating_add(24), nright, ntop.saturating_add(56)),
                        content_dy,
                        PT_TXT_WRAP,
                    );
                }
                Page::Apps => {
                    let labels = ["Check apps and files", "Microsoft Edge SmartScreen"];
                    let states = [self.status.smart_screen_apps, self.status.smart_screen_web];
                    let details = [
                        "SmartScreen checks unrecognized apps and files from the web.",
                        "Web content evaluation in Microsoft Edge.",
                    ];
                    for (i, card_dip) in ar.smart.iter().enumerate() {
                        let state = states.get(i).copied().unwrap_or(Protection::Unknown);
                        let label = labels.get(i).copied().unwrap_or("");
                        let detail = details.get(i).copied().unwrap_or("");
                        let left = card_dip.left.saturating_add(pad_dip);
                        let right = card_dip.right.saturating_sub(pad_dip);
                        let top = card_dip.top.saturating_add(pad_dip);
                        pt_text(
                            hdc,
                            f.small_strong,
                            blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                            label,
                            dpi,
                            rect(left, top, right, top.saturating_add(18)),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.h3,
                            blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                            state.label(),
                            dpi,
                            rect(
                                left.saturating_add(16),
                                top.saturating_add(26),
                                right,
                                top.saturating_add(46),
                            ),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        pt_text(
                            hdc,
                            f.small,
                            blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                            detail,
                            dpi,
                            rect(left, top.saturating_add(52), right, top.saturating_add(84)),
                            content_dy,
                            PT_TXT_WRAP,
                        );
                    }
                    let nleft = ar.note.left.saturating_add(pad_dip);
                    let nright = ar.note.right.saturating_sub(pad_dip);
                    let ntop = ar.note.top.saturating_add(pad_dip);
                    pt_text(
                        hdc,
                        f.body_strong,
                        blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                        "App & browser control belongs to Windows Security",
                        dpi,
                        rect(nleft, ntop, nright, ntop.saturating_add(20)),
                        content_dy,
                        PT_TXT_LEFT,
                    );
                    pt_text(
                        hdc,
                        f.small,
                        blend_over(page_alpha, t::colors::TEXT_SECONDARY, bg_card),
                        "Feather AV reports SmartScreen's state and opens the real settings. It cannot block downloads or browser content itself.",
                        dpi,
                        rect(nleft, ntop.saturating_add(24), nright, ntop.saturating_add(56)),
                        content_dy,
                        PT_TXT_WRAP,
                    );
                }
                Page::Settings => {
                    let titles = ["Start-up", "Real-time protection", "Signature database"];
                    let descriptions = [
                        "Launch Feather AV in the tray when you sign in.",
                        "Checks new and changed files in Desktop, Downloads and Documents; matches go to a recoverable quarantine. Nothing is deleted or blocked before execution.",
                    ];
                    let cards = [sr.startup_card, sr.live_card, sr.db_card];
                    let db_desc = dropdown_text(&self.db);
                    for (i, card_dip) in cards.iter().enumerate() {
                        let title = titles.get(i).copied().unwrap_or("");
                        let left = card_dip.left.saturating_add(16);
                        let right = card_dip.right.saturating_sub(16);
                        pt_text(
                            hdc,
                            f.body_strong,
                            blend_over(page_alpha, t::colors::TEXT_PRIMARY, bg_card),
                            title,
                            dpi,
                            rect(
                                left,
                                card_dip.top.saturating_add(16),
                                right,
                                card_dip.top.saturating_add(36),
                            ),
                            content_dy,
                            PT_TXT_LEFT,
                        );
                        if i == 2 {
                            pt_text(
                                hdc,
                                f.small,
                                blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                                db_desc.as_str(),
                                dpi,
                                rect(
                                    left,
                                    card_dip.top.saturating_add(40),
                                    right,
                                    card_dip.top.saturating_add(76),
                                ),
                                content_dy,
                                PT_TXT_WRAP_ELLIPSIS,
                            );
                        } else {
                            let desc = descriptions.get(i).copied().unwrap_or("");
                            pt_text(
                                hdc,
                                f.small,
                                blend_over(page_alpha, t::colors::TEXT_MUTED, bg_card),
                                desc,
                                dpi,
                                rect(
                                    left,
                                    card_dip.top.saturating_add(40),
                                    right,
                                    card_dip.top.saturating_add(72),
                                ),
                                content_dy,
                                PT_TXT_WRAP,
                            );
                        }
                    }
                }
            }
        }

        bb.draw(paint_hdc);
        unsafe {
            EndPaint(hwnd, &ps);
        }
    }
}

// ---------------------------------------------------------------------------
// Owner-drawn control painting, subclass/window procs and entry point
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, Ordering};

const WM_SETFOCUS: u32 = 0x0007;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const EN_SETFOCUS: u32 = 0x0100;
const EN_KILLFOCUS: u32 = 0x0200;
#[allow(dead_code)]
const EN_CHANGE: u32 = 0x0300;
const VK_CONTROL: usize = 0x11;
const VK_LCONTROL: usize = 0xA2;
const VK_RCONTROL: usize = 0xA3;

static CTRL_HELD: AtomicBool = AtomicBool::new(false);

fn checkbox_row_bg(index: usize) -> u32 {
    if index == 3 {
        t::colors::BG_APP
    } else {
        t::colors::BG_CARD
    }
}

fn checkbox_row_highlight(index: usize) -> u8 {
    if index == 3 {
        0
    } else {
        t::alpha::HIGHLIGHT
    }
}

/// Returns whether the owner-drawn button at `index` is the viewport's primary CTA.
///
/// The design brief allows at most one primary CTA per viewport, so only
/// `Quick scan` (control index 1, `ID_QUICK`) is primary. `Scan path`
/// (control index 2, `ID_SCAN`) and the secondary buttons stay secondary.
fn button_is_primary(index: usize) -> bool {
    index == 1
}

fn scale_control_rect(r: Rect, scale: f32) -> Rect {
    let w = r.right.saturating_sub(r.left);
    let h = r.bottom.saturating_sub(r.top);
    if w <= 1 || h <= 1 {
        return r;
    }
    let factor = if scale.is_finite() {
        scale.clamp(0.05, 1.0)
    } else {
        1.0
    };
    if (factor - 1.0).abs() < f32::EPSILON {
        return r;
    }
    let nw = ((w as f32) * factor).round().clamp(1.0, i32::MAX as f32) as i32;
    let nh = ((h as f32) * factor).round().clamp(1.0, i32::MAX as f32) as i32;
    let nw = nw.clamp(1, w);
    let nh = nh.clamp(1, h);
    let dx = w.saturating_sub(nw) / 2;
    let dy = h.saturating_sub(nh) / 2;
    let left = r.left.saturating_add(dx);
    let top = r.top.saturating_add(dy);
    rect(left, top, left.saturating_add(nw), top.saturating_add(nh))
}

impl App {
    fn draw_item(&mut self, item: &DrawItemStruct) {
        if item.hdc.is_null() {
            return;
        }
        let Some(index) = self.controls.index_of(item.hwnd_item) else {
            return;
        };
        let now = Instant::now();
        let dpi = self.dpi;
        let hdc = item.hdc;
        let rc = item.rc_item;
        if rc.right <= rc.left || rc.bottom <= rc.top {
            return;
        }
        let disabled = (item.item_state & ODS_DISABLED) != 0
            || unsafe { IsWindowEnabled(item.hwnd_item) == 0 };
        let ods_focus = (item.item_state & ODS_FOCUS) != 0;

        match index {
            3 | 5 | 6 => {
                let mut row_bg = Painter::new(self.gdiplus.as_ref(), hdc);
                row_bg.fill_rect(rc, checkbox_row_bg(index), t::alpha::OPAQUE);
                let highlight = checkbox_row_highlight(index);
                if highlight > 0 {
                    row_bg.fill_rect(rc, t::colors::WHITE, highlight);
                }
                row_bg.finish();
                let label = match index {
                    3 => ALLOW_EMPTY_LABEL,
                    5 => AUTOSTART_LABEL,
                    _ => LIVE_LABEL,
                };
                let row_w = rc.right.saturating_sub(rc.left);
                let row_h = rc.bottom.saturating_sub(rc.top);
                let side = px(dpi, CHECK_BOX).max(1).min(row_w).min(row_h);
                let offset = row_h.saturating_sub(side) / 2;
                let top = rc.top.saturating_add(offset);
                let box_rect = rect(
                    rc.left,
                    top,
                    rc.left.saturating_add(side),
                    top.saturating_add(side),
                );
                let hovered = self.states.get(index).is_some_and(|s| s.hover);
                let pressed = self.states.get(index).is_some_and(|s| s.pressed);
                let on = self.toggle_t(index, now);
                let radius = px(dpi, 4).max(1);
                let base = if pressed && !disabled {
                    t::colors::BG_SELECTED
                } else {
                    t::colors::BG_INPUT
                };
                let fill_color = if disabled {
                    base
                } else {
                    blend_over(on, t::colors::ACCENT, base)
                };
                let border = if disabled || !hovered {
                    t::colors::BORDER
                } else {
                    t::colors::BORDER_STRONG
                };
                let border_color = if disabled {
                    t::colors::BORDER
                } else {
                    blend_over(on, t::colors::ACCENT, border)
                };
                let ft = self.focus_t(index, now);
                let focus_alpha = if ods_focus && ft < 0.01 { 1.0 } else { ft };

                if box_rect.right > box_rect.left && box_rect.bottom > box_rect.top {
                    let mut painter = Painter::new(self.gdiplus.as_ref(), hdc);
                    painter.fill_round_rect(box_rect, radius, fill_color, t::alpha::OPAQUE);
                    painter.stroke_round_rect(
                        box_rect,
                        radius,
                        border_color,
                        px(dpi, 1).max(1),
                        t::alpha::OPAQUE,
                    );
                    if focus_alpha > 0.01 {
                        let ring = pt_expand(box_rect, px(dpi, 2).max(1));
                        painter.stroke_round_rect(
                            ring,
                            px(dpi, 6).max(1),
                            t::colors::BORDER_FOCUS,
                            px(dpi, 2).max(1),
                            pt_alpha(focus_alpha),
                        );
                    }
                    painter.finish();
                }

                if on > 0.01 {
                    draw_icon(
                        hdc,
                        self.gdiplus.as_ref(),
                        IconKind::Check,
                        box_rect,
                        t::colors::TEXT_INVERSE,
                        pt_alpha(on),
                    );
                }

                let label_color = if disabled {
                    t::colors::TEXT_MUTED
                } else {
                    t::colors::TEXT_PRIMARY
                };
                let label_rect = rect(
                    box_rect.right.saturating_add(px(dpi, 8)),
                    rc.top,
                    rc.right,
                    rc.bottom,
                );
                draw_text(
                    hdc,
                    self.fonts.small,
                    label_color,
                    label,
                    label_rect,
                    PT_TXT_LEFT,
                );
            }
            1 | 2 | 8 | 9 | 10 => {
                let primary = button_is_primary(index);
                let label = match index {
                    1 => "Quick scan",
                    2 => "Scan path",
                    8 => "Open data folder",
                    9 => "Open Windows Firewall",
                    _ => "Open App & browser control",
                };
                let hover = self.hover_t(index, now);
                let press = self.press_t(index, now);
                let ft = self.focus_t(index, now);
                let focus_alpha = if ods_focus && ft < 0.01 { 1.0 } else { ft };
                let scale = if disabled {
                    1.0
                } else {
                    self.press_scale(index, now)
                };
                let r = scale_control_rect(rc, scale);
                let radius = px(dpi, 6).max(1);

                let (fill, text_color, border, draw_border) = if primary {
                    if disabled {
                        (
                            t::colors::BG_CARD_ALT,
                            t::colors::TEXT_MUTED,
                            t::colors::BORDER,
                            false,
                        )
                    } else {
                        let hovered = blend_over(hover, t::colors::ACCENT_HOVER, t::colors::ACCENT);
                        let pressed = blend_over(press, t::colors::ACCENT_PRESSED, hovered);
                        (pressed, t::colors::TEXT_INVERSE, 0, false)
                    }
                } else if disabled {
                    (
                        t::colors::BG_CARD_ALT,
                        t::colors::TEXT_MUTED,
                        t::colors::BORDER,
                        true,
                    )
                } else {
                    let hovered = blend_over(hover, t::colors::BG_HOVER, t::colors::BG_CARD_ALT);
                    let pressed = blend_over(press, t::colors::BG_SELECTED, hovered);
                    let border = blend_over(
                        hover.max(press),
                        t::colors::BORDER_STRONG,
                        t::colors::BORDER,
                    );
                    (pressed, t::colors::TEXT_PRIMARY, border, true)
                };

                let mut painter = Painter::new(self.gdiplus.as_ref(), hdc);
                painter.fill_round_rect(r, radius, fill, t::alpha::OPAQUE);
                if draw_border {
                    painter.stroke_round_rect(
                        r,
                        radius,
                        border,
                        px(dpi, 1).max(1),
                        t::alpha::OPAQUE,
                    );
                }
                if focus_alpha > 0.01 {
                    let ring = inset(r, px(dpi, 2).max(1), px(dpi, 2).max(1));
                    if ring.right > ring.left && ring.bottom > ring.top {
                        let ring_radius = radius.saturating_sub(px(dpi, 2)).max(1);
                        painter.stroke_round_rect(
                            ring,
                            ring_radius,
                            t::colors::BORDER_FOCUS,
                            px(dpi, 2).max(1),
                            pt_alpha(focus_alpha),
                        );
                    }
                }
                painter.finish();

                let text_rect = inset(r, px(dpi, 16), 0);
                draw_text(
                    hdc,
                    self.fonts.small_strong,
                    text_color,
                    label,
                    text_rect,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn control_proc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    let parent = GetParent(hwnd);
    let app = if parent.is_null() {
        null_mut()
    } else {
        app_ptr(parent)
    };
    let mut old: isize = 0;
    if !app.is_null() {
        if let Some(index) = (*app).controls.index_of(hwnd) {
            old = (*app).old_procs.get(index).copied().unwrap_or(0);
            let mut dirty = false;
            match msg {
                WM_MOUSEMOVE => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        if !state.hover {
                            state.hover = true;
                            state.hover_since = Some(Instant::now());
                            dirty = true;
                        }
                    }
                    track_mouse_leave(hwnd);
                }
                WM_MOUSELEAVE => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        state.hover = false;
                        state.hover_since = Some(Instant::now());
                        dirty = true;
                    }
                }
                WM_LBUTTONDOWN => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        state.pressed = true;
                        state.press_since = Some(Instant::now());
                        dirty = true;
                    }
                }
                WM_LBUTTONUP => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        state.pressed = false;
                        state.press_since = Some(Instant::now());
                        dirty = true;
                    }
                }
                WM_CAPTURECHANGED => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        if state.pressed {
                            state.pressed = false;
                            state.press_since = Some(Instant::now());
                            dirty = true;
                        }
                    }
                }
                WM_SETFOCUS => {
                    if let Some(state) = (*app).states.get_mut(index) {
                        state.focused = true;
                        state.focus_since = Some(Instant::now());
                        dirty = true;
                    }
                }
                WM_KILLFOCUS => {
                    CTRL_HELD.store(false, Ordering::Relaxed);
                    if let Some(state) = (*app).states.get_mut(index) {
                        state.focused = false;
                        state.focus_since = Some(Instant::now());
                        state.pressed = false;
                        dirty = true;
                    }
                }
                _ => {}
            }
            if dirty {
                (*app).redraw(Instant::now());
            }
        }
    }
    if old != 0 {
        CallWindowProcW(old, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

unsafe extern "system" fn wndproc(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult {
    match msg {
        WM_NCCREATE => {
            let cs = lparam as *const CreateStructW;
            if !cs.is_null() {
                let app = (*cs).lp_create_params as *mut App;
                if !app.is_null() {
                    (*app).hwnd = hwnd;
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, app as isize);
                }
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        WM_CREATE => {
            let app = app_ptr(hwnd);
            if app.is_null() {
                return -1;
            }
            if !(*app).create_controls() {
                return -1;
            }
            return 0;
        }
        WM_NCDESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        WM_ERASEBKGND => return 1,
        _ => {}
    }

    let app = app_ptr(hwnd);
    if app.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    match msg {
        WM_SIZE => {
            (*app).layout();
            0
        }
        WM_GETMINMAXINFO => {
            let mmi = lparam as *mut MinMaxInfo;
            if !mmi.is_null() {
                (*mmi).min_track_size = Point {
                    x: px((*app).dpi, MIN_W),
                    y: px((*app).dpi, MIN_H),
                };
            }
            0
        }
        WM_PAINT => {
            (*app).paint();
            0
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let hdc = wparam as Hdc;
            let control = lparam as Hwnd;
            let is_input = control == (*app).controls.target
                || control == (*app).controls.log
                || control == (*app).controls.db_path;
            if is_input {
                SetBkColor(hdc, t::colors::BG_INPUT);
                SetTextColor(hdc, t::colors::TEXT_PRIMARY);
                (*app).brushes.input as Lresult
            } else {
                SetBkColor(hdc, t::colors::BG_APP);
                SetTextColor(hdc, t::colors::TEXT_MUTED);
                (*app).brushes.app as Lresult
            }
        }
        WM_DRAWITEM => {
            let item = lparam as *const DrawItemStruct;
            if item.is_null() {
                return 0;
            }
            (*app).draw_item(&*item);
            1
        }
        WM_COMMAND => {
            let id = loword(wparam);
            let code = hiword(wparam);
            if code == EN_SETFOCUS || code == EN_KILLFOCUS {
                let control = lparam as Hwnd;
                if !control.is_null() {
                    if let Some(index) = (*app).controls.index_of(control) {
                        let now = Instant::now();
                        if let Some(state) = (*app).states.get_mut(index) {
                            state.focused = code == EN_SETFOCUS;
                            state.focus_since = Some(now);
                        }
                        (*app).redraw(now);
                    }
                }
                return 0;
            }
            if code == BN_CLICKED {
                match id {
                    ID_QUICK => (*app).start_quick_scan(),
                    ID_SCAN => (*app).start_path_scan(),
                    ID_ALLOW_EMPTY => (*app).toggle_allow_empty(),
                    ID_AUTOSTART => (*app).toggle_autostart(),
                    ID_LIVE => (*app).toggle_live(),
                    ID_OPEN_DATA => (*app).open_data_folder(),
                    ID_OPEN_FIREWALL => {
                        (*app).open_windows_target("firewall.cpl", "Windows Firewall")
                    }
                    ID_OPEN_SECURITY => (*app).open_windows_target(
                        "windowsdefender://appbrowser",
                        "App & browser control",
                    ),
                    _ => {}
                }
                return 0;
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_ID {
                (*app).poll(Instant::now());
                return 0;
            }
            if wparam == TIMER_ANIM {
                (*app).redraw(Instant::now());
                return 0;
            }
            0
        }
        WM_SETTINGCHANGE => {
            let reduced = !client_area_animation_enabled();
            if (*app).animations.reduced_motion() != reduced {
                (*app).animations.set_reduced_motion(reduced);
            }
            (*app).redraw(Instant::now());
            0
        }
        WM_KEYDOWN => {
            let key = wparam;
            if key == VK_CONTROL || key == VK_LCONTROL || key == VK_RCONTROL {
                CTRL_HELD.store(true, Ordering::Relaxed);
                return 0;
            }
            if CTRL_HELD.load(Ordering::Relaxed) && (0x31..=0x35).contains(&key) {
                let idx = key.saturating_sub(0x31);
                if let Some(page) = Page::ALL.get(idx) {
                    (*app).set_page(*page);
                    return 0;
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_KEYUP => {
            if wparam == VK_CONTROL || wparam == VK_LCONTROL || wparam == VK_RCONTROL {
                CTRL_HELD.store(false, Ordering::Relaxed);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_KILLFOCUS => {
            CTRL_HELD.store(false, Ordering::Relaxed);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_LBUTTONDOWN => {
            let packed = lparam as usize;
            let x = loword(packed) as u16 as i16 as i32;
            let y = hiword(packed) as u16 as i16 as i32;
            let dpi = (*app).dpi;
            if x < px(dpi, SIDEBAR_W) {
                if let Some(page) = nav_page_at(y, dpi) {
                    (*app).set_page(page);
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            let packed = lparam as usize;
            let x = loword(packed) as u16 as i16 as i32;
            let y = hiword(packed) as u16 as i16 as i32;
            let dpi = (*app).dpi;
            let now = Instant::now();
            let mut on_nav = false;
            if x < px(dpi, SIDEBAR_W) {
                if let Some(page) = nav_page_at(y, dpi) {
                    on_nav = true;
                    let idx = page.index();
                    if (*app).nav_hover != Some(idx) {
                        (*app).nav_hover = Some(idx);
                        (*app).nav_hover_since = Some(now);
                        (*app).redraw(now);
                    }
                }
            }
            if on_nav {
                track_mouse_leave(hwnd);
            } else if (*app).nav_hover.is_some() {
                (*app).nav_hover = None;
                (*app).nav_hover_since = Some(now);
                (*app).redraw(now);
            }
            0
        }
        WM_MOUSELEAVE => {
            if (*app).nav_hover.is_some() {
                (*app).nav_hover = None;
                let now = Instant::now();
                (*app).nav_hover_since = Some(now);
                (*app).redraw(now);
            }
            0
        }
        WM_CLOSE => {
            (*app).hide_to_tray();
            0
        }
        WM_DESTROY => {
            (*app).remove_tray();
            (*app).stop_live();
            KillTimer(hwnd, TIMER_ID);
            KillTimer(hwnd, TIMER_ANIM);
            (*app).anim_timer_on = false;
            PostQuitMessage(0);
            0
        }
        WM_TRAY => {
            (*app).on_tray(lparam);
            0
        }
        WM_PENDING => 0,
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run() -> i32 {
    unsafe {
        SetProcessDPIAware();

        let mutex_name = wide("Local\\FeatherAV.Gui");
        let mutex = CreateMutexW(null_mut(), 0, mutex_name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let class = wide(CLASS_NAME);
            let existing = FindWindowW(class.as_ptr(), null());
            if !existing.is_null() {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return 0;
        }

        let instance = GetModuleHandleW(null());
        let icon = load_shield_icon();
        let class_name = wide(CLASS_NAME);
        let cursor = LoadCursorW(null_mut(), make_int_resource(IDI_APPLICATION));
        let class_brush = CreateSolidBrush(t::colors::BG_APP);
        let class = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wndproc: Some(wndproc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: icon,
            h_cursor: cursor,
            hbr_background: class_brush,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: icon,
        };

        if RegisterClassExW(&class) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            message_box(
                null_mut(),
                "Feather AV could not register its window class.",
                "Feather AV",
                MB_ICONERROR,
            );
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return 1;
        }

        let app = Box::into_raw(Box::new(App::new(icon)));
        let title = wide(WINDOW_TITLE);
        let dpi = get_dpi();
        let width = px(dpi, DEFAULT_W);
        let height = px(dpi, DEFAULT_H);
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            width,
            height,
            null_mut(),
            null_mut(),
            instance,
            app as *mut c_void,
        );

        if hwnd.is_null() {
            drop(Box::from_raw(app));
            message_box(
                null_mut(),
                "Feather AV could not create its window.",
                "Feather AV",
                MB_ICONERROR,
            );
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return 1;
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: Msg = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            let mut consumed = false;
            if msg.message == WM_KEYDOWN {
                let key = msg.wparam;
                if key == VK_CONTROL || key == VK_LCONTROL || key == VK_RCONTROL {
                    CTRL_HELD.store(true, Ordering::Relaxed);
                } else if CTRL_HELD.load(Ordering::Relaxed) && (0x31..=0x35).contains(&key) {
                    if let Some(page) = Page::ALL.get(key.saturating_sub(0x31)) {
                        (*app).set_page(*page);
                    }
                    consumed = true;
                }
            } else if msg.message == WM_KEYUP {
                let key = msg.wparam;
                if key == VK_CONTROL || key == VK_LCONTROL || key == VK_RCONTROL {
                    CTRL_HELD.store(false, Ordering::Relaxed);
                }
            }

            if !consumed && IsDialogMessageW(hwnd, &mut msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            handle_pending(app);
        }

        drop(Box::from_raw(app));
        if !mutex.is_null() {
            CloseHandle(mutex);
        }
        msg.wparam as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_rect(w: i32, h: i32) -> Rect {
        rect(0, 0, w, h)
    }

    fn metrics_at(w: i32, h: i32) -> ShellMetrics {
        shell_metrics(client_rect(w, h), 96)
    }

    fn status_with_firewall(firewall: [Protection; 3]) -> WindowsStatus {
        WindowsStatus {
            defender_rtp: Protection::Unknown,
            firewall,
            smart_screen_apps: Protection::Unknown,
            smart_screen_web: Protection::Unknown,
        }
    }

    fn rects_disjoint(a: Rect, b: Rect) -> bool {
        a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top
    }

    fn controls_for_page(m: &ShellMetrics) -> [Vec<(&'static str, Rect)>; 5] {
        let v = virus_rects(m);
        let f = firewall_rects(m);
        let a = apps_rects(m);
        let s = settings_rects(m);
        [
            Vec::new(),
            vec![
                ("target", v.target),
                ("quick", v.quick),
                ("scan", v.scan),
                ("allow", v.allow),
                ("log", v.log),
            ],
            vec![("open_firewall", f.open_firewall)],
            vec![("open_security", a.open_security)],
            vec![
                ("autostart", s.autostart),
                ("live_toggle", s.live_toggle),
                ("db_path", s.db_path),
                ("open_data", s.open_data),
            ],
        ]
    }

    fn assert_control_inside(page: Page, name: &str, r: Rect, m: &ShellMetrics) {
        assert!(r.right > r.left, "{page:?}/{name} empty width: {r:?}");
        assert!(r.bottom > r.top, "{page:?}/{name} empty height: {r:?}");
        assert!(
            r.left >= m.content_left - 2,
            "{page:?}/{name} left {} < {}",
            r.left,
            m.content_left - 2
        );
        assert!(
            r.right <= m.content_right + 2,
            "{page:?}/{name} right {} > {}",
            r.right,
            m.content_right + 2
        );
        assert!(
            r.top >= CONTENT_TOP,
            "{page:?}/{name} top {} < {}",
            r.top,
            CONTENT_TOP
        );
        assert!(
            r.bottom <= m.content_bottom,
            "{page:?}/{name} bottom {} > {}",
            r.bottom,
            m.content_bottom
        );
    }

    // -- shell_metrics -----------------------------------------------------

    #[test]
    fn shell_metrics_default_window_is_comfortable() {
        let m = metrics_at(1080, 720);
        assert_eq!(m.w, 1080);
        assert_eq!(m.h, 720);
        assert!(!m.compact);
        assert_eq!(m.content_left, 264);
        assert_eq!(m.content_right, 1048);
        assert_eq!(m.content_w, 784);
        assert_eq!(m.content_top, 88);
        assert_eq!(m.content_bottom, 664);
        assert_eq!(m.footer_top, 680);
    }

    #[test]
    fn shell_metrics_compact_client_uses_compact_branch() {
        let m = metrics_at(944, 601);
        assert_eq!(m.w, 944);
        assert_eq!(m.h, 601);
        assert!(m.compact);
        assert_eq!(m.content_left, 264);
        assert_eq!(m.content_right, 912);
        assert_eq!(m.content_w, 648);
        assert_eq!(m.content_top, 88);
        assert_eq!(m.content_bottom, 545);
        assert_eq!(m.footer_top, 561);
    }

    #[test]
    fn shell_metrics_compact_boundary_is_639() {
        assert_eq!(COMPACT_MAX_H, 639);
        assert!(metrics_at(1000, 639).compact);
        assert!(!metrics_at(1000, 640).compact);
    }

    #[test]
    fn shell_metrics_large_window_caps_and_centers_content() {
        let m = metrics_at(1600, 900);
        assert_eq!(m.w, 1600);
        assert_eq!(m.h, 900);
        assert!(!m.compact);
        assert_eq!(m.content_w, 1200);
        assert_eq!(m.content_left, 316);
        assert_eq!(m.content_right, 1516);
        assert_eq!(m.content_bottom, 844);
        assert_eq!(m.footer_top, 860);
    }

    // -- navigation hit testing -------------------------------------------

    #[test]
    fn nav_page_at_boundaries() {
        assert_eq!(nav_page_at(103, 96), None);
        assert_eq!(nav_page_at(104, 96), Some(Page::Home));
        assert_eq!(nav_page_at(147, 96), Some(Page::Home));
        assert_eq!(nav_page_at(148, 96), Some(Page::Virus));
        assert_eq!(nav_page_at(191, 96), Some(Page::Virus));
        assert_eq!(nav_page_at(192, 96), Some(Page::Firewall));
        assert_eq!(nav_page_at(236, 96), Some(Page::Apps));
        assert_eq!(nav_page_at(280, 96), Some(Page::Settings));
        assert_eq!(nav_page_at(323, 96), Some(Page::Settings));
        assert_eq!(nav_page_at(324, 96), None);
        assert_eq!(nav_page_at(0, 96), None);
        assert_eq!(nav_page_at(10_000, 96), None);
    }

    #[test]
    fn nav_page_at_scales_with_dpi() {
        // At 144 DPI: first = 156 px, item = 66 px, five items end at 486 px.
        assert_eq!(nav_page_at(155, 144), None);
        assert_eq!(nav_page_at(156, 144), Some(Page::Home));
        assert_eq!(nav_page_at(221, 144), Some(Page::Home));
        assert_eq!(nav_page_at(222, 144), Some(Page::Virus));
        assert_eq!(nav_page_at(485, 144), Some(Page::Settings));
        assert_eq!(nav_page_at(486, 144), None);
    }

    // -- native control rectangles ----------------------------------------

    #[test]
    fn native_controls_stay_inside_content_bounds() {
        for (w, h) in [(1080, 720), (944, 601)] {
            let m = metrics_at(w, h);
            let rects = controls_for_page(&m);
            assert_eq!(rects.len(), Page::ALL.len());
            for (index, page) in Page::ALL.into_iter().enumerate() {
                assert_eq!(
                    rects[index].len(),
                    PAGE_VISIBLE[index].len(),
                    "{page:?} control count must match PAGE_VISIBLE"
                );
                for (name, r) in &rects[index] {
                    assert_control_inside(page, name, *r, &m);
                }
            }
        }
    }

    #[test]
    fn virus_controls_are_disjoint_and_log_is_tall_enough() {
        for (w, h) in [(1080, 720), (944, 601), (1600, 900)] {
            let m = metrics_at(w, h);
            let v = virus_rects(&m);
            assert!(
                rects_disjoint(v.target, v.quick),
                "{w}x{h}: target overlaps quick"
            );
            assert!(
                rects_disjoint(v.target, v.scan),
                "{w}x{h}: target overlaps scan"
            );
            assert!(
                rects_disjoint(v.quick, v.scan),
                "{w}x{h}: quick overlaps scan"
            );
            assert!(v.target.right <= v.quick.left);
            assert!(v.quick.right <= v.scan.left);
            assert!(v.allow.right <= m.content_right);
            assert!(v.log.bottom > v.log.top);
        }
        let compact = metrics_at(944, 601);
        let v = virus_rects(&compact);
        assert!(
            v.log.bottom - v.log.top >= 160,
            "944x601 log height {} < 160",
            v.log.bottom - v.log.top
        );
    }

    // -- page and control-ID compatibility --------------------------------

    #[test]
    fn page_all_order_and_labels_are_stable() {
        assert_eq!(
            Page::ALL,
            [
                Page::Home,
                Page::Virus,
                Page::Firewall,
                Page::Apps,
                Page::Settings
            ]
        );
        assert_eq!(Page::ALL.map(Page::index), [0, 1, 2, 3, 4]);
        assert_eq!(Page::Home.title(), "Home");
        assert_eq!(Page::Virus.title(), "Virus & threat protection");
        assert_eq!(Page::Firewall.title(), "Firewall & network protection");
        assert_eq!(Page::Apps.title(), "App & browser control");
        assert_eq!(Page::Settings.title(), "Settings");
        for page in Page::ALL {
            assert!(!page.title().is_empty());
            assert!(!page.nav_label().is_empty());
            assert!(!page.subtitle().is_empty());
        }
    }

    #[test]
    fn page_visibility_table_matches_control_indices() {
        let expected: [&[usize]; 5] = [&[], &[0, 1, 2, 3, 4], &[9], &[10], &[5, 6, 7, 8]];
        assert_eq!(PAGE_VISIBLE, expected);
        let mut seen: Vec<usize> = PAGE_VISIBLE
            .iter()
            .flat_map(|indices| indices.iter().copied())
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..11).collect::<Vec<_>>());
    }

    #[test]
    fn control_ids_match_documented_order() {
        let ids = [
            ID_TARGET,
            ID_QUICK,
            ID_SCAN,
            ID_ALLOW_EMPTY,
            ID_LOG,
            ID_AUTOSTART,
            ID_LIVE,
            ID_DB_PATH,
            ID_OPEN_DATA,
            ID_OPEN_FIREWALL,
            ID_OPEN_SECURITY,
        ];
        assert_eq!(
            ids,
            [2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011]
        );
    }

    #[test]
    fn only_quick_scan_is_a_primary_button() {
        for index in 0..=10usize {
            assert_eq!(
                button_is_primary(index),
                index == 1,
                "control index {index} must be primary only when it is Quick scan (index 1)"
            );
        }
    }

    #[test]
    fn compatibility_constants_are_unchanged() {
        assert_eq!(CLASS_NAME, "FeatherAvMainWindow");
        assert_eq!(WINDOW_TITLE, "Feather AV \u{2014} Shadow mode");
        assert_eq!((DEFAULT_W, DEFAULT_H), (1080, 720));
        assert_eq!((MIN_W, MIN_H), (960, 640));
    }

    // -- status helpers ----------------------------------------------------

    #[test]
    fn aggregate_reports_on_or_off_only_when_unanimous() {
        assert_eq!(aggregate(&[Protection::On, Protection::On]), Protection::On);
        assert_eq!(
            aggregate(&[Protection::Off, Protection::Off]),
            Protection::Off
        );
        assert_eq!(
            aggregate(&[Protection::Unknown, Protection::Unknown]),
            Protection::Unknown
        );
        assert_eq!(
            aggregate(&[Protection::On, Protection::Off]),
            Protection::Unknown
        );
        assert_eq!(
            aggregate(&[Protection::On, Protection::Unknown]),
            Protection::Unknown
        );
        assert_eq!(
            aggregate(&[Protection::Off, Protection::Unknown]),
            Protection::Unknown
        );
        assert_eq!(aggregate(&[]), Protection::Unknown);
    }

    #[test]
    fn firewall_summary_describes_profiles_honestly() {
        assert_eq!(
            firewall_summary(&status_with_firewall([
                Protection::On,
                Protection::On,
                Protection::On
            ])),
            "All profiles on"
        );
        assert_eq!(
            firewall_summary(&status_with_firewall([
                Protection::Unknown,
                Protection::Unknown,
                Protection::Unknown
            ])),
            "Status unknown"
        );
        assert_eq!(
            firewall_summary(&status_with_firewall([
                Protection::On,
                Protection::Off,
                Protection::Unknown
            ])),
            "1 of 3 profiles on"
        );
        assert_eq!(
            firewall_summary(&status_with_firewall([
                Protection::On,
                Protection::On,
                Protection::Off
            ])),
            "2 of 3 profiles on"
        );
        assert_eq!(
            firewall_summary(&status_with_firewall([
                Protection::Off,
                Protection::Off,
                Protection::Off
            ])),
            "0 of 3 profiles on"
        );
    }

    #[test]
    fn protection_color_maps_distinct_status_colors() {
        let on = protection_color(Protection::On);
        let off = protection_color(Protection::Off);
        let unknown = protection_color(Protection::Unknown);
        assert_eq!(on, t::colors::SUCCESS);
        assert_eq!(off, t::colors::DANGER);
        assert_eq!(unknown, t::colors::WARNING);
        assert_ne!(on, off);
        assert_ne!(on, unknown);
        assert_ne!(off, unknown);
        assert_ne!(unknown, t::colors::SUCCESS);
    }

    #[test]
    fn short_status_truncates_with_ellipsis() {
        assert_eq!(short_status("hello", 0), "");
        assert_eq!(short_status("hello", 5), "hello");
        assert_eq!(short_status("hello", 10), "hello");
        assert_eq!(short_status("hello", 1), "\u{2026}");
        assert_eq!(short_status("hello", 3), "he\u{2026}");
        assert_eq!(short_status("  hello  \nsecond line", 10), "hello");
        assert_eq!(short_status("first\nsecond", 10), "first");
        assert_eq!(
            short_status("\u{03b1}\u{03b2}\u{03b3}\u{03b4}\u{03b5}", 3),
            "\u{03b1}\u{03b2}\u{2026}"
        );
        let cut = short_status("abcdefghij", 4);
        assert_eq!(cut, "abc\u{2026}");
        assert_eq!(cut.chars().count(), 4);
        assert_eq!(short_status("", 5), "");
        assert_eq!(short_status("", 1), "");
    }

    #[test]
    fn live_status_text_disabled_is_off() {
        assert_eq!(
            live_status_text(false, true, 3, 2, 1, None),
            ("Off - enable it in Settings".to_string(), Protection::Off)
        );
        assert_eq!(
            live_status_text(false, false, 0, 0, 0, Some("idle")),
            ("Off - enable it in Settings".to_string(), Protection::Off)
        );
    }

    #[test]
    fn live_status_text_running_and_starting() {
        assert_eq!(
            live_status_text(true, true, 3, 0, 0, None),
            ("Watching 3 folder(s)".to_string(), Protection::On)
        );
        assert_eq!(
            live_status_text(true, true, 3, 2, 1, None),
            (
                "Watching 3 folder(s) \u{2014} 2 quarantined \u{2014} 1 failed".to_string(),
                Protection::On
            )
        );
        assert_eq!(
            live_status_text(true, true, 0, 0, 0, None),
            ("Starting.".to_string(), Protection::Unknown)
        );
        assert_eq!(
            live_status_text(true, false, 3, 0, 0, None),
            ("Not running".to_string(), Protection::Off)
        );
        assert_eq!(
            live_status_text(true, false, 0, 0, 0, Some("  \nsecond line")),
            ("Not running".to_string(), Protection::Off)
        );
    }

    #[test]
    fn live_status_text_idle_and_failure_notes_never_report_on() {
        assert_eq!(
            live_status_text(
                true,
                true,
                3,
                0,
                0,
                Some("Real-time protection is idle: watcher stopped")
            ),
            ("Idle - watcher stopped".to_string(), Protection::Unknown)
        );
        assert_eq!(
            live_status_text(
                true,
                true,
                3,
                0,
                0,
                Some("  real-time protection is idle: no folders configured  ")
            ),
            (
                "Idle - no folders configured".to_string(),
                Protection::Unknown
            )
        );
        assert_eq!(
            live_status_text(true, false, 0, 0, 0, Some("idle")),
            ("Idle - see log".to_string(), Protection::Unknown)
        );
        assert_eq!(
            live_status_text(true, true, 3, 0, 0, Some("Real-time protection is idle:")),
            ("Idle - see log".to_string(), Protection::Unknown)
        );
        assert_eq!(
            live_status_text(
                true,
                true,
                3,
                0,
                0,
                Some("Watcher failed to start: access denied\nmore detail")
            ),
            (
                "Needs attention - Watcher failed to start: access denied".to_string(),
                Protection::Unknown
            )
        );
        let (text, state) = live_status_text(
            true,
            true,
            2,
            0,
            1,
            Some("Watcher stopped because the volume was removed, unpacking failed repeatedly"),
        );
        assert_eq!(state, Protection::Unknown);
        assert!(text.starts_with("Needs attention - "));
        assert!(text.ends_with('\u{2026}'));
        assert_eq!(text.chars().count(), 72);

        let long_idle = format!("Real-time protection is idle: {}", "x".repeat(80));
        let (text, state) = live_status_text(true, true, 1, 0, 0, Some(&long_idle));
        assert_eq!(state, Protection::Unknown);
        assert!(text.starts_with("Idle - "));
        assert!(text.ends_with('\u{2026}'));
        assert_eq!(text.chars().count(), 72);
    }

    #[test]
    fn scaled_alpha_clamps_and_rounds() {
        assert_eq!(scaled_alpha(0.0, 255), 0);
        assert_eq!(scaled_alpha(1.0, 255), 255);
        assert_eq!(scaled_alpha(0.5, 200), 100);
        assert_eq!(scaled_alpha(0.5, 101), 51);
        assert_eq!(scaled_alpha(1.0, 64), 64);
        assert_eq!(scaled_alpha(2.0, 64), 64);
        assert_eq!(scaled_alpha(-1.0, 64), 0);
        assert_eq!(scaled_alpha(f32::NAN, 255), 0);
        assert_eq!(scaled_alpha(0.5, 0), 0);
    }

    #[test]
    fn blend_over_interpolates_and_clamps() {
        let fg = 0x0011_2233;
        let bg = 0x00AA_BBCC;
        assert_eq!(blend_over(1.0, fg, bg), fg);
        assert_eq!(blend_over(2.0, fg, bg), fg);
        assert_eq!(blend_over(0.0, fg, bg), bg);
        assert_eq!(blend_over(-1.0, fg, bg), bg);
        assert_eq!(blend_over(f32::NAN, fg, bg), bg);
        assert_eq!(blend_over(0.5, 0x00FF_FFFF, 0x0000_0000), 0x0080_8080);
        assert_eq!(blend_over(0.5, fg, bg), 0x005E_6F80);
        let mid = blend_over(0.5, fg, bg);
        for shift in [0u32, 8, 16] {
            let f = (fg >> shift) & 0xFF;
            let b = (bg >> shift) & 0xFF;
            let v = (mid >> shift) & 0xFF;
            assert!(v >= f.min(b) && v <= f.max(b));
        }
    }

    #[test]
    fn db_state_reports_loading_empty_loaded_and_failed() {
        let loading = DbState::Loading;
        assert_eq!(loading.value(), "Loading...");
        assert_eq!(loading.detail(), "Reading from hashes.txt.");
        assert!(!loading.is_usable());

        let empty = DbState::Loaded(DbReport {
            count: 0,
            duplicates: 0,
        });
        assert_eq!(empty.value(), "Empty database");
        assert_eq!(
            empty.detail(),
            "Add SHA-256 digests to hashes.txt to enable detection."
        );
        assert!(!empty.is_usable());

        let empty_dupes = DbState::Loaded(DbReport {
            count: 0,
            duplicates: 4,
        });
        assert_eq!(empty_dupes.value(), "Empty database");
        assert!(!empty_dupes.is_usable());

        let loaded = DbState::Loaded(DbReport {
            count: 1234,
            duplicates: 0,
        });
        assert_eq!(loaded.value(), "1,234 signature(s)");
        assert_eq!(
            loaded.detail(),
            "Loaded from hashes.txt. Changes are re-read before each scan."
        );
        assert!(loaded.is_usable());

        let duplicates = DbState::Loaded(DbReport {
            count: 5,
            duplicates: 1000,
        });
        assert_eq!(duplicates.value(), "5 signature(s)");
        assert_eq!(
            duplicates.detail(),
            "Loaded from hashes.txt. Changes are re-read before each scan. 1,000 duplicate line(s) ignored."
        );
        assert!(duplicates.is_usable());

        let failed = DbState::Failed("permission denied".to_string());
        assert_eq!(failed.value(), "Unavailable");
        assert_eq!(
            failed.detail(),
            "Could not read hashes.txt: permission denied"
        );
        assert!(!failed.is_usable());
    }

    #[test]
    fn dropdown_text_joins_value_and_detail_with_em_dash() {
        let loading = DbState::Loading;
        assert_eq!(
            dropdown_text(&loading),
            "Loading... \u{2014} Reading from hashes.txt."
        );
        let loaded = DbState::Loaded(DbReport {
            count: 7,
            duplicates: 0,
        });
        assert_eq!(
            dropdown_text(&loaded),
            "7 signature(s) \u{2014} Loaded from hashes.txt. Changes are re-read before each scan."
        );
        let failed = DbState::Failed("locked".to_string());
        assert_eq!(
            dropdown_text(&failed),
            "Unavailable \u{2014} Could not read hashes.txt: locked"
        );
    }

    // -- layout geometry invariants ---------------------------------------

    #[test]
    fn nav_band_and_visual_geometry_invariants() {
        for i in 0..Page::ALL.len() {
            let band = nav_band(i);
            let visual = nav_visual(i);
            assert_eq!(band.left, 0);
            assert_eq!(band.right, SIDEBAR_W);
            assert_eq!(band.top, NAV_FIRST_Y + NAV_ITEM_H * i as i32);
            assert_eq!(band.bottom, band.top + NAV_ITEM_H);
            assert!(visual.left >= band.left);
            assert!(visual.right <= band.right);
            assert!(visual.top >= band.top);
            assert!(visual.bottom <= band.bottom);
            assert_eq!(visual.left, NAV_VISUAL_LEFT);
            assert_eq!(visual.right, NAV_VISUAL_RIGHT);
            assert_eq!(visual.bottom - visual.top, NAV_VISUAL_H);
        }
        assert_eq!(SIDEBAR_W, 232);
        assert_eq!(NAV_ITEM_H, 44);
        assert_eq!(NAV_FIRST_Y, 104);
        assert_eq!(NAV_VISUAL_LEFT, 16);
        assert_eq!(NAV_VISUAL_RIGHT, 216);
    }

    #[test]
    fn card_pad_switches_between_compact_and_comfortable() {
        let compact = metrics_at(944, 601);
        let comfortable = metrics_at(1080, 720);
        assert!(compact.compact && !comfortable.compact);
        assert_eq!(card_pad(&compact), t::space::MD);
        assert_eq!(card_pad(&comfortable), t::space::LG);
        assert_eq!(t::space::MD, 16);
        assert_eq!(t::space::LG, 24);
        assert!(card_pad(&compact) < card_pad(&comfortable));
    }

    #[test]
    fn three_column_grid_is_positive_and_fits_content_width() {
        for (w, h) in [(944, 601), (1080, 720), (1600, 900)] {
            let m = metrics_at(w, h);
            let col = col3_w(&m);
            assert!(col > 0, "{w}x{h}: col3_w must be positive");
            assert!(
                3 * col + 2 * CARD_GAP <= m.content_w,
                "{w}x{h}: 3 columns overflow content_w"
            );
            assert_eq!(col3_x(&m, 0), m.content_left);
            assert_eq!(col3_x(&m, 1) - (col3_x(&m, 0) + col), CARD_GAP);
            assert_eq!(col3_x(&m, 2) - (col3_x(&m, 1) + col), CARD_GAP);
            assert!(col3_x(&m, 2) + col <= m.content_right);

            let home = home_rects(&m);
            assert_eq!(home.metrics[0].left, m.content_left);
            assert_eq!(home.metrics[2].right, m.content_right);
            for pair in home.metrics.windows(2) {
                assert!(rects_disjoint(pair[0], pair[1]));
            }

            let fw = firewall_rects(&m);
            assert_eq!(fw.profiles[0].left, m.content_left);
            assert_eq!(fw.profiles[2].right, m.content_right);
            for pair in fw.profiles.windows(2) {
                assert!(rects_disjoint(pair[0], pair[1]));
            }
        }
    }

    #[test]
    fn page_cards_fit_inside_content_area() {
        for (w, h) in [(944, 601), (1080, 720), (1600, 900)] {
            let m = metrics_at(w, h);
            let mut cards: Vec<(&str, Rect)> = Vec::new();
            let home = home_rects(&m);
            cards.push(("home.hero", home.hero));
            for r in home.metrics {
                cards.push(("home.metric", r));
            }
            cards.push(("home.live", home.live));
            cards.push(("home.last_scan", home.last_scan));

            let fw = firewall_rects(&m);
            for r in fw.profiles {
                cards.push(("firewall.profile", r));
            }
            cards.push(("firewall.note", fw.note));

            let apps = apps_rects(&m);
            for r in apps.smart {
                cards.push(("apps.smart", r));
            }
            assert!(rects_disjoint(apps.smart[0], apps.smart[1]));
            cards.push(("apps.note", apps.note));

            let settings = settings_rects(&m);
            cards.push(("settings.startup_card", settings.startup_card));
            cards.push(("settings.live_card", settings.live_card));
            cards.push(("settings.db_card", settings.db_card));

            for (name, r) in cards {
                assert!(r.right > r.left, "{w}x{h} {name} empty width: {r:?}");
                assert!(r.bottom > r.top, "{w}x{h} {name} empty height: {r:?}");
                assert!(r.left >= m.content_left, "{w}x{h} {name} left overflow");
                assert!(r.right <= m.content_right, "{w}x{h} {name} right overflow");
                assert!(r.top >= CONTENT_TOP, "{w}x{h} {name} top overflow");
                assert!(
                    r.bottom <= m.content_bottom,
                    "{w}x{h} {name} bottom {} > {}",
                    r.bottom,
                    m.content_bottom
                );
            }
        }
    }

    #[test]
    fn checkbox_row_backgrounds_match_host_surface() {
        assert_eq!(checkbox_row_bg(3), t::colors::BG_APP);
        assert_eq!(checkbox_row_bg(5), t::colors::BG_CARD);
        assert_eq!(checkbox_row_bg(6), t::colors::BG_CARD);
        assert_ne!(t::colors::BG_APP, t::colors::BG_CARD);
        assert_eq!(checkbox_row_highlight(3), 0);
        assert_eq!(checkbox_row_highlight(5), t::alpha::HIGHLIGHT);
        assert_eq!(checkbox_row_highlight(6), t::alpha::HIGHLIGHT);
    }

    #[test]
    fn dip_scaling_helpers_round_and_guard_dpi() {
        assert_eq!(to_dip(0, 96), 0);
        assert_eq!(to_dip(1080, 96), 1080);
        assert_eq!(to_dip(1920, 144), 1280);
        assert_eq!(to_dip(3, 192), 2);
        assert_eq!(to_dip(100, 0), 100);
        assert_eq!(to_dip(100, -5), 100);
        assert_eq!(px(96, 17), 17);
        assert_eq!(srect(96, rect(1, 2, 3, 4)), rect(1, 2, 3, 4));
        assert_eq!(srect(144, rect(16, 24, 40, 48)), rect(24, 36, 60, 72));
        assert_eq!(inset(rect(10, 20, 110, 220), 4, 6), rect(14, 26, 106, 214));
        let scaled = shell_metrics(rect(0, 0, 2160, 1440), 192);
        assert_eq!((scaled.w, scaled.h), (1080, 720));
        assert_eq!(scaled.content_left, 264);
    }
}
