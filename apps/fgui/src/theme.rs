//! Feather AV design tokens for the "Calm Teal" dark theme.
//!
//! This module is the single Rust source of truth for color, spacing, radii,
//! typography, elevation, icon metrics and motion. Every value mirrors
//! `docs/ui/tokens.json` one-for-one; keep both files in sync when editing.
//!
//! # Usage
//!
//! ```ignore
//! use crate::theme::{self, colors, space, radii, type_scale, motion};
//!
//! let brush = CreateSolidBrush(colors::BG_CARD);         // Win32 COLORREF
//! let argb  = theme::argb_from_colorref(colors::ACCENT); // GDI+ 0xAARRGGBB
//! let pad   = theme::scale_px(space::CARD_PAD, dpi);     // DPI-scaled px
//! let height = type_scale::BODY.gdi_height(dpi);         // negative CreateFontW height
//! let frame  = motion::nav_indicator_frame(elapsed_ms, reduced_motion);
//! ```
//!
//! ## Conventions
//!
//! - Color constants are Win32 `COLORREF` values (`0x00BBGGRR`) built with
//!   [`rgb`]. GDI functions (`CreateSolidBrush`, `SetTextColor`, `CreatePen`)
//!   take them directly. GDI+ expects `ARGB` (`0xAARRGGBB`): convert with
//!   [`argb_from_colorref`] or build directly with [`argb`].
//! - All pixel values are for 96 DPI. Scale with [`scale_px`] before drawing.
//! - The one accent is soft teal (`colors::ACCENT`). Status colors are
//!   `colors::SUCCESS` (on), `colors::DANGER` (off), `colors::WARNING`
//!   (unknown) and `colors::INFO`; the `colors::STATUS_*` aliases mirror the
//!   JSON names.
//! - Everything here is pure data and total math: no I/O, no `unsafe`, no
//!   panics for any input.

/// Minimum DPI accepted by [`scale_px`] (50% scaling).
const MIN_DPI: i32 = 48;
/// Maximum DPI accepted by [`scale_px`] (1000% scaling).
const MAX_DPI: i32 = 960;

/// Pack 8-bit sRGB channels into a Win32 `COLORREF` (`0x00BBGGRR`).
///
/// `red` is the low byte, `green` the middle byte, `blue` the high byte.
#[must_use]
pub const fn rgb(red: u8, green: u8, blue: u8) -> u32 {
    (red as u32) | ((green as u32) << 8) | ((blue as u32) << 16)
}

/// Pack 8-bit channels into a GDI+ `ARGB` value (`0xAARRGGBB`).
#[must_use]
pub const fn argb(alpha: u8, red: u8, green: u8, blue: u8) -> u32 {
    ((alpha as u32) << 24) | ((red as u32) << 16) | ((green as u32) << 8) | (blue as u32)
}

/// Convert a Win32 `COLORREF` (`0x00BBGGRR`) into an opaque GDI+ `ARGB`
/// value (`0xFFRRGGBB`).
///
/// Uses GDI+ `ARGB` (`0xFFRRGGBB`). Any alpha byte already present in
/// `color` is ignored; pass an explicit alpha to [`argb`] when transparency is
/// needed.
#[must_use]
pub const fn argb_from_colorref(color: u32) -> u32 {
    let red = (color & 0xFF) as u8;
    let green = ((color >> 8) & 0xFF) as u8;
    let blue = ((color >> 16) & 0xFF) as u8;
    argb(255, red, green, blue)
}

/// Scale a 96-DPI pixel value to `dpi`, rounding to the nearest pixel.
///
/// `dpi` is clamped to `48..=960`. The result saturates to the `i32` range
/// for extreme inputs, so this function never overflows or panics.
#[must_use]
pub fn scale_px(px: i32, dpi: i32) -> i32 {
    let dpi = dpi.clamp(MIN_DPI, MAX_DPI) as i64;
    let magnitude = (px as i64).abs();
    let scaled = (magnitude * dpi + 48) / 96;
    let signed = if px < 0 { -scaled } else { scaled };
    signed.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Color tokens. All values are Win32 `COLORREF` (`0x00BBGGRR`).
///
/// Hex values in the doc comments are sRGB and match `docs/ui/tokens.json`.
pub mod colors {
    use super::rgb;

    // ---------------------------------------------------------------------
    // Background layers
    // ---------------------------------------------------------------------

    /// `#0E1211`: main content canvas behind cards and the page header.
    pub const BG_APP: u32 = rgb(0x0E, 0x12, 0x11);
    /// `#0A0D0C`: navigation rail; slightly darker than the canvas.
    pub const BG_SIDEBAR: u32 = rgb(0x0A, 0x0D, 0x0C);
    /// `#171D1B`: default card, hero and note-panel surface.
    pub const BG_CARD: u32 = rgb(0x17, 0x1D, 0x1B);
    /// `#1E2523`: raised/hovered card, secondary button fill, popover surface.
    pub const BG_CARD_RAISED: u32 = rgb(0x1E, 0x25, 0x23);
    /// `#1E2523`: compatibility alias for the existing `Brushes.card_alt`.
    pub const BG_CARD_ALT: u32 = BG_CARD_RAISED;
    /// `#101513`: inset wells: log viewport, progress track.
    pub const BG_SUNKEN: u32 = rgb(0x10, 0x15, 0x13);
    /// `#0D1211`: editable text field fill (native EDIT background).
    pub const BG_INPUT: u32 = rgb(0x0D, 0x12, 0x11);
    /// `#1D2422`: hover state for transparent rows and nav items.
    pub const BG_HOVER: u32 = rgb(0x1D, 0x24, 0x22);
    /// `#242C29`: pressed state for rows and neutral buttons.
    pub const BG_PRESSED: u32 = rgb(0x24, 0x2C, 0x29);
    /// `#1A2A25`: selected navigation pill and selected-row tint.
    pub const BG_SELECTED: u32 = rgb(0x1A, 0x2A, 0x25);

    // ---------------------------------------------------------------------
    // Borders and hairlines
    // ---------------------------------------------------------------------

    /// `#1E2523`: decorative hairlines and sidebar/content seam.
    pub const BORDER_SUBTLE: u32 = rgb(0x1E, 0x25, 0x23);
    /// `#2A322F`: standard 1px card and neutral control outline.
    pub const BORDER: u32 = rgb(0x2A, 0x32, 0x2F);
    /// `#3A4541`: raised/popover outline and hovered control outline.
    pub const BORDER_STRONG: u32 = rgb(0x3A, 0x45, 0x41);
    /// `#66726D`: essential 1px boundary for inputs and checkboxes (>= 3:1).
    pub const BORDER_CONTROL: u32 = rgb(0x66, 0x72, 0x6D);
    /// `#8CEBD5`: keyboard focus ring (alias of [`ACCENT_FOCUS`]).
    pub const BORDER_FOCUS: u32 = ACCENT_FOCUS;

    // ---------------------------------------------------------------------
    // Text hierarchy
    // ---------------------------------------------------------------------

    /// `#F3F7F5`: titles, values, selected labels, input text.
    pub const TEXT_PRIMARY: u32 = rgb(0xF3, 0xF7, 0xF5);
    /// `#C3CDC9`: supporting body copy, subtitles.
    pub const TEXT_SECONDARY: u32 = rgb(0xC3, 0xCD, 0xC9);
    /// `#9AA7A2`: descriptions, eyebrow labels, footer, captions.
    pub const TEXT_MUTED: u32 = rgb(0x9A, 0xA7, 0xA2);
    /// `#06120F`: dark text on accent fills (primary buttons, badges).
    pub const TEXT_INVERSE: u32 = rgb(0x06, 0x12, 0x0F);
    /// `#59D1C0`: accent-colored text (alias of [`ACCENT`]).
    pub const TEXT_ACCENT: u32 = ACCENT;
    /// `#7C8883`: disabled labels; still >= 4.5:1 on app and card surfaces.
    pub const TEXT_DISABLED: u32 = rgb(0x7C, 0x88, 0x83);

    // ---------------------------------------------------------------------
    // Accent: the single soft teal
    // ---------------------------------------------------------------------

    /// `#59D1C0`: primary button fill, active nav indicator, links, progress.
    pub const ACCENT: u32 = rgb(0x59, 0xD1, 0xC0);
    /// `#74E2D1`: primary button hover fill and accent text hover.
    pub const ACCENT_HOVER: u32 = rgb(0x74, 0xE2, 0xD1);
    /// `#43B8A7`: primary button pressed fill.
    pub const ACCENT_PRESSED: u32 = rgb(0x43, 0xB8, 0xA7);
    /// `#11332D`: pre-blended accent tint for badges and callouts.
    pub const ACCENT_SOFT: u32 = rgb(0x11, 0x33, 0x2D);
    /// `#164039`: hover state for accent-soft surfaces.
    pub const ACCENT_SOFT_HOVER: u32 = rgb(0x16, 0x40, 0x39);
    /// `#2A5C52`: decorative outline for accent-soft badges.
    pub const ACCENT_BORDER: u32 = rgb(0x2A, 0x5C, 0x52);
    /// `#8CEBD5`: keyboard focus ring; lighter than the accent fill.
    pub const ACCENT_FOCUS: u32 = rgb(0x8C, 0xEB, 0xD5);

    // ---------------------------------------------------------------------
    // Semantic status colors
    // ---------------------------------------------------------------------

    /// `#78D79B`: success / on / protected. Alias: [`STATUS_ON`].
    pub const SUCCESS: u32 = rgb(0x78, 0xD7, 0x9B);
    /// `#143227`: pre-blended success tint.
    pub const SUCCESS_SOFT: u32 = rgb(0x14, 0x32, 0x27);
    /// `#2C5A45`: decorative outline for success-tinted pills.
    pub const SUCCESS_BORDER: u32 = rgb(0x2C, 0x5A, 0x45);

    /// `#F07A83`: danger / off / needs attention. Alias: [`STATUS_OFF`].
    pub const DANGER: u32 = rgb(0xF0, 0x7A, 0x83);
    /// `#3A1E23`: pre-blended danger tint.
    pub const DANGER_SOFT: u32 = rgb(0x3A, 0x1E, 0x23);
    /// `#63343A`: decorative outline for danger-tinted pills.
    pub const DANGER_BORDER: u32 = rgb(0x63, 0x34, 0x3A);

    /// `#E7C46C`: warning / unknown / idle. Alias: [`STATUS_UNKNOWN`].
    pub const WARNING: u32 = rgb(0xE7, 0xC4, 0x6C);
    /// `#342B17`: pre-blended warning tint.
    pub const WARNING_SOFT: u32 = rgb(0x34, 0x2B, 0x17);
    /// `#5C4C28`: decorative outline for warning-tinted pills.
    pub const WARNING_BORDER: u32 = rgb(0x5C, 0x4C, 0x28);

    /// `#7FB9F2`: informational. Alias: [`STATUS_INFO`].
    pub const INFO: u32 = rgb(0x7F, 0xB9, 0xF2);
    /// `#172A3B`: pre-blended info tint.
    pub const INFO_SOFT: u32 = rgb(0x17, 0x2A, 0x3B);
    /// `#2E4C66`: decorative outline for info-tinted pills.
    pub const INFO_BORDER: u32 = rgb(0x2E, 0x4C, 0x66);

    /// Status alias for "on / protected" (same value as [`SUCCESS`]).
    pub const STATUS_ON: u32 = SUCCESS;
    /// Status alias for the "on" tint (same value as [`SUCCESS_SOFT`]).
    pub const STATUS_ON_SOFT: u32 = SUCCESS_SOFT;
    /// Status alias for the "on" pill outline (same value as [`SUCCESS_BORDER`]).
    pub const STATUS_ON_BORDER: u32 = SUCCESS_BORDER;
    /// Status alias for "off / danger" (same value as [`DANGER`]).
    pub const STATUS_OFF: u32 = DANGER;
    /// Status alias for the "off" tint (same value as [`DANGER_SOFT`]).
    pub const STATUS_OFF_SOFT: u32 = DANGER_SOFT;
    /// Status alias for the "off" pill outline (same value as [`DANGER_BORDER`]).
    pub const STATUS_OFF_BORDER: u32 = DANGER_BORDER;
    /// Status alias for "unknown / warning" (same value as [`WARNING`]).
    pub const STATUS_UNKNOWN: u32 = WARNING;
    /// Status alias for the "unknown" tint (same value as [`WARNING_SOFT`]).
    pub const STATUS_UNKNOWN_SOFT: u32 = WARNING_SOFT;
    /// Status alias for the "unknown" pill outline (same value as [`WARNING_BORDER`]).
    pub const STATUS_UNKNOWN_BORDER: u32 = WARNING_BORDER;
    /// Status alias for "info" (same value as [`INFO`]).
    pub const STATUS_INFO: u32 = INFO;
    /// Status alias for the "info" tint (same value as [`INFO_SOFT`]).
    pub const STATUS_INFO_SOFT: u32 = INFO_SOFT;
    /// Status alias for the "info" pill outline (same value as [`INFO_BORDER`]).
    pub const STATUS_INFO_BORDER: u32 = INFO_BORDER;

    // ---------------------------------------------------------------------
    // Base
    // ---------------------------------------------------------------------

    /// `#FFFFFF`: top-edge highlight source and text on arbitrary dark fills.
    pub const WHITE: u32 = rgb(0xFF, 0xFF, 0xFF);
    /// `#000000`: shadow color source.
    pub const BLACK: u32 = rgb(0x00, 0x00, 0x00);
}

/// Spacing scale on an 8px base with a 4px micro-step, plus layout aliases.
///
/// All values are 96-DPI pixels. Values are multiples of [`STEP`].
pub mod space {
    /// No spacing.
    pub const NONE: i32 = 0;
    /// Micro-step: every scale value is a multiple of 4px.
    pub const STEP: i32 = 4;
    /// Base grid unit.
    pub const BASE: i32 = 8;

    /// 4px: tightest gap (icon-to-caption, badge padding).
    pub const XXS: i32 = 4;
    /// 8px: icon-to-label gap, label-to-value gap.
    pub const XS: i32 = 8;
    /// 12px: compact control padding, nav item inner gap.
    pub const SM: i32 = 12;
    /// 16px: card gap, compact card padding.
    pub const MD: i32 = 16;
    /// 24px: default card padding, gap between content blocks.
    pub const LG: i32 = 24;
    /// 32px: page padding, large section gap.
    pub const XL: i32 = 32;
    /// 40px: hero padding.
    pub const XXL: i32 = 40;
    /// 48px: large empty-state spacing.
    pub const XXXL: i32 = 48;
    /// 64px: major vertical rhythm.
    pub const HUGE: i32 = 64;
    /// 80px: rare large offsets.
    pub const GIANT: i32 = 80;

    /// Outer content padding from the sidebar and window edge.
    pub const PAGE_PAD: i32 = XL;
    /// Between major content blocks and page sections.
    pub const SECTION_GAP: i32 = LG;
    /// Between sibling cards in a row or stack.
    pub const CARD_GAP: i32 = MD;
    /// Default inner padding for cards.
    pub const CARD_PAD: i32 = LG;
    /// Inner padding for dense cards and the hero copy block.
    pub const CARD_PAD_COMPACT: i32 = MD;
    /// Between a label and its value, or an icon and its label.
    pub const ROW_GAP: i32 = XS;
    /// Between adjacent controls in a row.
    pub const CONTROL_GAP: i32 = SM;
}

/// Corner radius tokens (96-DPI pixels).
///
/// GDI+ `AddArc`/rounded-rect paths take the radius directly. For GDI
/// `RoundRect` the final two arguments are the corner *diameters*.
pub mod radii {
    /// 4px: checkboxes, tags, nav indicator bar.
    pub const XS: i32 = 4;
    /// 6px: buttons, inputs, nav items.
    pub const SM: i32 = 6;
    /// 8px: nav selection pill, log frame, menu items.
    pub const MD: i32 = 8;
    /// 12px: cards.
    pub const LG: i32 = 12;
    /// 16px: hero card, large callouts, modals.
    pub const XL: i32 = 16;
    /// 999px: pills and badges (clamp to height / 2).
    pub const PILL: i32 = 999;
    /// 9999px: perfect circles (clamp to width / 2).
    pub const FULL: i32 = 9999;
}

/// Border widths and focus-ring geometry (96-DPI pixels).
pub mod borders {
    /// 1px: dividers, footer rule, sidebar seam.
    pub const HAIRLINE: i32 = 1;
    /// 1px: card, button, input and checkbox outlines.
    pub const CONTROL: i32 = 1;
    /// 2px: keyboard focus ring stroke.
    pub const FOCUS: i32 = 2;
    /// 2px: left accent bar inside the selected navigation pill.
    pub const NAV_INDICATOR: i32 = 2;
    /// 2px: gap between the focus ring and the control edge.
    pub const FOCUS_OFFSET: i32 = 2;
    /// 3px: inflate the control rect by this to draw the ring with a
    /// centred 2px pen (`FOCUS_OFFSET + FOCUS / 2`). The visible band then
    /// spans 2px..4px outside the control edge.
    pub const FOCUS_PATH_INFLATE: i32 = 3;
}

/// Alpha-byte tokens (`0..=255`) for GDI+ overlays, shadows and rings.
pub mod alpha {
    /// Fully opaque.
    pub const OPAQUE: u8 = 255;
    /// 4% white: 1px top highlight gradient inside cards.
    pub const HIGHLIGHT: u8 = 10;
    /// Raised shadow layer 1 (dy 1, spread 0): 5.5%.
    pub const RAISED_1: u8 = 14;
    /// Raised shadow layer 2 (dy 4, spread 2): 3.1%.
    pub const RAISED_2: u8 = 8;
    /// Raised shadow layer 3 (dy 10, spread 6): 1.6%.
    pub const RAISED_3: u8 = 4;
    /// Popover shadow layer 1 (dy 2, spread 0): 7.1%.
    pub const POPOVER_1: u8 = 18;
    /// Popover shadow layer 2 (dy 6, spread 2): 4.7%.
    pub const POPOVER_2: u8 = 12;
    /// Popover shadow layer 3 (dy 14, spread 6): 2.7%.
    pub const POPOVER_3: u8 = 7;
    /// Popover shadow layer 4 (dy 26, spread 14): 1.6%.
    pub const POPOVER_4: u8 = 4;
    /// 35%: optional halo ring around a status dot.
    pub const STATUS_RING: u8 = 89;
}

/// Soft-shadow recipes implemented with concentric rounded rectangles.
///
/// GDI+ has no blur filter. For each layer (drawn largest spread first, back
/// to front): inflate the surface rect by `2 * spread` on every side, translate
/// down by `dy`, fill with `SHADOW_COLOR` at `alpha`, corner radius =
/// surface radius + `spread`. Then draw the surface itself. Flat cards use no
/// shadow: outline plus the 1px top highlight only.
pub mod elevation {
    use super::alpha;
    use super::colors;

    /// One shadow layer: vertical offset, blur spread, and alpha byte.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ShadowLayer {
        /// Downward offset in 96-DPI pixels.
        pub dy: i32,
        /// Blur approximation: inflate the rect by `2 * spread` per side.
        pub spread: i32,
        /// Alpha byte (`0..=255`).
        pub alpha: u8,
    }

    /// Shadow color (black).
    pub const SHADOW_COLOR: u32 = colors::BLACK;
    /// Alpha byte for the 1px top highlight ([`alpha::HIGHLIGHT`]).
    pub const HIGHLIGHT_ALPHA: u8 = alpha::HIGHLIGHT;

    /// Flat cards have no drop shadow; they rely on border + top highlight.
    pub const CARD_SHADOW: &[ShadowLayer] = &[];

    /// Raised surfaces: hovered cards, secondary buttons on hover.
    pub const RAISED_SHADOW: &[ShadowLayer] = &[
        ShadowLayer {
            dy: 1,
            spread: 0,
            alpha: alpha::RAISED_1,
        },
        ShadowLayer {
            dy: 4,
            spread: 2,
            alpha: alpha::RAISED_2,
        },
        ShadowLayer {
            dy: 10,
            spread: 6,
            alpha: alpha::RAISED_3,
        },
    ];

    /// Popovers: tray context menu, dialogs, dropdowns.
    pub const POPOVER_SHADOW: &[ShadowLayer] = &[
        ShadowLayer {
            dy: 2,
            spread: 0,
            alpha: alpha::POPOVER_1,
        },
        ShadowLayer {
            dy: 6,
            spread: 2,
            alpha: alpha::POPOVER_2,
        },
        ShadowLayer {
            dy: 14,
            spread: 6,
            alpha: alpha::POPOVER_3,
        },
        ShadowLayer {
            dy: 26,
            spread: 14,
            alpha: alpha::POPOVER_4,
        },
    ];
}

/// Typography tokens: families, weights, and named text styles.
///
/// Sizes are pixels at 96 DPI. `size_pt` equivalents are in
/// `docs/ui/tokens.json` (`display` 21pt, `h1` 18pt, `h2` 13.5pt, `h3`
/// 11.25pt, `body` 10.5pt, `small` 9pt, `label`/`caption` 8.25pt).
pub mod type_scale {
    /// Windows 11 display face (optional upgrade for headings).
    pub const FAMILY_DISPLAY: &str = "Segoe UI Variable Display";
    /// Windows 11 text face (optional upgrade; same metrics as Segoe UI).
    pub const FAMILY_TEXT: &str = "Segoe UI Variable Text";
    /// Guaranteed fallback on Windows 10 and 11.
    pub const FAMILY_FALLBACK: &str = "Segoe UI";
    /// Monospace face for logs, digests and paths.
    pub const FAMILY_MONO: &str = "Consolas";

    /// Regular weight (400).
    pub const WEIGHT_REGULAR: i32 = 400;
    /// Semibold weight (600). The only bold weight used.
    pub const WEIGHT_SEMIBOLD: i32 = 600;

    /// Font family slot for a text style.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FontFamily {
        /// Headline sizes: `Segoe UI Variable Display`, fallback `Segoe UI`.
        Display,
        /// UI and body text: `Segoe UI Variable Text`, fallback `Segoe UI`.
        Text,
        /// Always `Consolas`.
        Mono,
    }

    impl FontFamily {
        /// Face name to try first (Windows 11 variable fonts).
        #[must_use]
        pub const fn variable_name(self) -> &'static str {
            match self {
                FontFamily::Display => FAMILY_DISPLAY,
                FontFamily::Text => FAMILY_TEXT,
                FontFamily::Mono => FAMILY_MONO,
            }
        }

        /// Face name that always exists on Windows 10/11.
        #[must_use]
        pub const fn fallback_name(self) -> &'static str {
            match self {
                FontFamily::Display | FontFamily::Text => FAMILY_FALLBACK,
                FontFamily::Mono => FAMILY_MONO,
            }
        }
    }

    /// A complete text style: size, weight, line height and family slot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TextStyle {
        /// Character height in pixels at 96 DPI.
        pub size_px: i32,
        /// `400` or `600`.
        pub weight: i32,
        /// Baseline-to-baseline line height in pixels at 96 DPI.
        pub line_height_px: i32,
        /// Family slot.
        pub family: FontFamily,
    }

    impl TextStyle {
        /// Face name for `CreateFontW`.
        ///
        /// Pass `true` to use the Windows 11 Segoe UI Variable faces, or
        /// `false` to use the guaranteed `Segoe UI` fallback.
        #[must_use]
        pub const fn face(self, variable_fonts_available: bool) -> &'static str {
            if variable_fonts_available {
                self.family.variable_name()
            } else {
                self.family.fallback_name()
            }
        }

        /// Negative `CreateFontW` height (character height) at `dpi`.
        #[must_use]
        pub fn gdi_height(self, dpi: i32) -> i32 {
            super::scale_px(self.size_px, dpi).saturating_neg()
        }

        /// Line height scaled to `dpi` (for multi-line layout and text rects).
        #[must_use]
        pub fn line_height(self, dpi: i32) -> i32 {
            super::scale_px(self.line_height_px, dpi)
        }
    }

    /// 28px / 36px / 600: Home hero status heading. One per page at most.
    pub const DISPLAY: TextStyle = TextStyle {
        size_px: 28,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 36,
        family: FontFamily::Display,
    };
    /// 24px / 32px / 600: page title in the header.
    pub const H1: TextStyle = TextStyle {
        size_px: 24,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 32,
        family: FontFamily::Display,
    };
    /// 18px / 26px / 600: hero card titles and large section headings.
    pub const H2: TextStyle = TextStyle {
        size_px: 18,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 26,
        family: FontFamily::Display,
    };
    /// 15px / 22px / 600: card titles, status values, Settings row titles.
    pub const H3: TextStyle = TextStyle {
        size_px: 15,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 22,
        family: FontFamily::Text,
    };
    /// 14px / 21px / 400: body copy, input text, checkbox labels.
    pub const BODY: TextStyle = TextStyle {
        size_px: 14,
        weight: WEIGHT_REGULAR,
        line_height_px: 21,
        family: FontFamily::Text,
    };
    /// 14px / 21px / 600: button labels, selected nav label.
    pub const BODY_STRONG: TextStyle = TextStyle {
        size_px: 14,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 21,
        family: FontFamily::Text,
    };
    /// 12px / 18px / 400: descriptions, explanatory paragraphs, footer.
    pub const SMALL: TextStyle = TextStyle {
        size_px: 12,
        weight: WEIGHT_REGULAR,
        line_height_px: 18,
        family: FontFamily::Text,
    };
    /// 12px / 18px / 600: card eyebrow labels (usually painted `TEXT_MUTED`).
    pub const SMALL_STRONG: TextStyle = TextStyle {
        size_px: 12,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 18,
        family: FontFamily::Text,
    };
    /// 11px / 16px / 600: badges, pills, overline labels.
    pub const LABEL: TextStyle = TextStyle {
        size_px: 11,
        weight: WEIGHT_SEMIBOLD,
        line_height_px: 16,
        family: FontFamily::Text,
    };
    /// 11px / 16px / 400: timestamps, metadata, fine print.
    pub const CAPTION: TextStyle = TextStyle {
        size_px: 11,
        weight: WEIGHT_REGULAR,
        line_height_px: 16,
        family: FontFamily::Text,
    };
    /// 12px / 18px / 400 Consolas: activity log, digests, log paths.
    pub const MONO: TextStyle = TextStyle {
        size_px: 12,
        weight: WEIGHT_REGULAR,
        line_height_px: 18,
        family: FontFamily::Mono,
    };
    /// 11px / 16px / 400 Consolas: read-only database path field.
    pub const MONO_SMALL: TextStyle = TextStyle {
        size_px: 11,
        weight: WEIGHT_REGULAR,
        line_height_px: 16,
        family: FontFamily::Mono,
    };
}

/// Icon metrics. Geometry for every icon lives in `docs/ui/tokens.json`
/// (`icons.items`) and `docs/ui/icon-set.md`.
pub mod icons {
    /// Design grid in both axes (20 x 20).
    pub const GRID: i32 = 20;
    /// Live area inside the grid (16 x 16, 2px padding per side).
    pub const LIVE_AREA: i32 = 16;
    /// 16px: inline with 12px text, status rows, checkbox glyph.
    pub const SIZE_SM: i32 = 16;
    /// 20px: default: navigation, buttons, card titles.
    pub const SIZE_MD: i32 = 20;
    /// 24px: page header marks, hero badge, empty states.
    pub const SIZE_LG: i32 = 24;
    /// Default stroke at 20px (round caps and joins). Scales with size.
    pub const STROKE_PX: f32 = 1.5;
    /// Default stroke scaled to the 16px size (`1.5 * 16 / 20`).
    pub const STROKE_SM: f32 = 1.2;
    /// Default stroke scaled to the 24px size (`1.5 * 24 / 20`).
    pub const STROKE_LG: f32 = 1.8;
    /// Stroke override for the `check` glyph at 20px.
    pub const STROKE_CHECK: f32 = 2.0;
    /// Stroke override for chevrons at 20px.
    pub const STROKE_CHEVRON: f32 = 1.75;
    /// Stroke override for the `shieldCheck` glyph at 20px.
    pub const STROKE_SHIELD_CHECK: f32 = 1.75;
    /// GDI fallback pen width at 16px.
    pub const FALLBACK_STROKE_SM: i32 = 1;
    /// GDI fallback pen width at 20px and 24px.
    pub const FALLBACK_STROKE_MD_LG: i32 = 2;
}

/// Status dot sizes and halo ring geometry (96-DPI pixels).
pub mod dots {
    /// 6px: inline with caption-size text.
    pub const INLINE: i32 = 6;
    /// 8px: card status rows and list rows.
    pub const DEFAULT: i32 = 8;
    /// 10px: hero protection summary.
    pub const HERO: i32 = 10;
    /// 2px: halo ring stroke width.
    pub const RING_WIDTH: i32 = 2;
    /// 2px: gap between the dot edge and the halo ring.
    pub const RING_GAP: i32 = 2;
    /// 8px: gap between the dot and its label.
    pub const GAP_TO_LABEL: i32 = 8;
}

/// Motion tokens: durations, total math helpers, easing curves, and the
/// three named keyframe animations.
///
/// Sampling model: `progress` is linear time in `0.0..=1.0` (use
/// [`progress_ms`] for one-shot animations and [`loop_phase_ms`] for loops).
/// Each animation applies its easing curve to `progress`, then linearly
/// interpolates its keyframe fields at the eased time `u`.
///
/// Reduced motion: when `reduced_motion` is `true`, the `*_frame` helpers
/// return the animation's static rest frame (final state for one-shots, peak
/// frame for the scan pulse) and timers need not run.
pub mod motion {
    /// 0ms: instant state changes.
    pub const INSTANT_MS: u32 = 0;
    /// 80ms: pressed feedback.
    pub const PRESS_MS: u32 = 80;
    /// 120ms: hover, focus-ring fade.
    pub const FAST_MS: u32 = 120;
    /// 180ms: toggles and checkbox draw-on.
    pub const BASE_MS: u32 = 180;
    /// 200ms: page enter fade.
    pub const PAGE_ENTER_MS: u32 = 200;
    /// 220ms: navigation indicator slide.
    pub const NAV_SLIDE_MS: u32 = 220;
    /// 320ms: rare larger surface reveals.
    pub const SLOW_MS: u32 = 320;
    /// 2400ms: one full breathing cycle of the scan pulse.
    pub const SCAN_PULSE_MS: u32 = 2400;
    /// 16ms: animation timer tick (~60 fps) while an animation is active.
    pub const FRAME_MS: u32 = 16;
    /// 0ms: duration override when reduced motion is active.
    pub const REDUCED_MOTION_MS: u32 = 0;

    /// The three keyframe animation names, identical to `tokens.json`
    /// (`motion.animations`).
    pub const KEYFRAME_ANIMATIONS: [&str; 3] = ["navIndicatorSlide", "scanPulse", "pageEnterFade"];

    /// Clamp `value` into `0.0..=1.0`. `NaN` maps to `0.0`; infinities clamp.
    #[must_use]
    pub fn clamp01(value: f32) -> f32 {
        if value.is_nan() || value <= 0.0 {
            0.0
        } else if value >= 1.0 {
            1.0
        } else {
            value
        }
    }

    /// Linear easing (identity after clamping).
    #[must_use]
    pub fn linear(t: f32) -> f32 {
        clamp01(t)
    }

    /// Integer interpolation from `from` to `to` with `t` clamped to
    /// `0.0..=1.0`, rounded to the nearest integer.
    ///
    /// Uses 64-bit and floating-point intermediates, then clamps to the range
    /// spanned by `from` and `to`, so extreme inputs such as
    /// `lerp_i32(i32::MIN, i32::MAX, 1.0)` saturate instead of overflowing.
    #[must_use]
    pub fn lerp_i32(from: i32, to: i32, t: f32) -> i32 {
        let t = clamp01(t) as f64;
        let from64 = from as i64;
        let to64 = to as i64;
        let delta = (to64 - from64) as f64;
        let value = from64 as f64 + delta * t;
        // `as i64` saturates for out-of-range floats and maps NaN to 0.
        let rounded = value.round() as i64;
        let low = from64.min(to64);
        let high = from64.max(to64);
        rounded.clamp(low, high) as i32
    }

    /// Floating-point interpolation from `from` to `to` with `t` clamped to
    /// `0.0..=1.0` (`NaN` acts as `0.0`).
    #[must_use]
    pub fn lerp_f32(from: f32, to: f32, t: f32) -> f32 {
        let t = clamp01(t);
        from + (to - from) * t
    }

    /// Normalized progress for a one-shot animation: `elapsed / duration`
    /// clamped to `0.0..=1.0`. A zero duration returns `1.0` (final state).
    #[must_use]
    pub fn progress_ms(elapsed_ms: u64, duration_ms: u32) -> f32 {
        if duration_ms == 0 {
            return 1.0;
        }
        let progress = elapsed_ms as f64 / f64::from(duration_ms);
        clamp01(progress as f32)
    }

    /// Normalized phase for a looping animation: `(elapsed % duration) /
    /// duration` in `0.0..1.0`. A zero duration returns `0.0`.
    #[must_use]
    pub fn loop_phase_ms(elapsed_ms: u64, duration_ms: u32) -> f32 {
        if duration_ms == 0 {
            return 0.0;
        }
        let duration = u64::from(duration_ms);
        let phase = (elapsed_ms % duration) as f64 / duration as f64;
        clamp01(phase as f32)
    }

    /// `easeOutCubic`: `1 - (1 - t)^3`. Fast start, gentle settle.
    #[must_use]
    pub fn ease_out_cubic(t: f32) -> f32 {
        let t = clamp01(t);
        let inv = 1.0 - t;
        1.0 - inv * inv * inv
    }

    /// `easeInOutCubic`: symmetric acceleration and deceleration.
    #[must_use]
    pub fn ease_in_out_cubic(t: f32) -> f32 {
        let t = clamp01(t);
        if t < 0.5 {
            4.0 * t * t * t
        } else {
            let u = -2.0 * t + 2.0;
            1.0 - (u * u * u) / 2.0
        }
    }

    /// `smoothstep`: `t * t * (3 - 2t)`.
    #[must_use]
    pub fn smoothstep(t: f32) -> f32 {
        let t = clamp01(t);
        t * t * (3.0 - 2.0 * t)
    }

    // -----------------------------------------------------------------
    // navIndicatorSlide
    // -----------------------------------------------------------------

    /// One frame of `navIndicatorSlide`.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct NavIndicatorKeyframe {
        /// Eased time at which this frame is reached (`0.0..=1.0`).
        pub at: f32,
        /// Normalized travel: `0.0` = previous item top, `1.0` = new item top.
        pub offset: f32,
        /// Alpha multiplier for the selection pill and indicator bar.
        pub opacity: f32,
        /// Vertical scale around the pill's center.
        pub scale_y: f32,
    }

    /// Nav selection pill slide + fade (220ms, one-shot, easeOutCubic).
    pub const NAV_INDICATOR_SLIDE: [NavIndicatorKeyframe; 3] = [
        NavIndicatorKeyframe {
            at: 0.0,
            offset: 0.0,
            opacity: 0.0,
            scale_y: 0.9,
        },
        NavIndicatorKeyframe {
            at: 0.55,
            offset: 0.82,
            opacity: 1.0,
            scale_y: 1.0,
        },
        NavIndicatorKeyframe {
            at: 1.0,
            offset: 1.0,
            opacity: 1.0,
            scale_y: 1.0,
        },
    ];

    /// Final/rest frame of `navIndicatorSlide` (also the reduced-motion frame).
    pub const NAV_INDICATOR_REST: NavIndicatorKeyframe = NavIndicatorKeyframe {
        at: 1.0,
        offset: 1.0,
        opacity: 1.0,
        scale_y: 1.0,
    };

    /// Sample `navIndicatorSlide` at linear `progress` (`0.0..=1.0`).
    #[must_use]
    pub fn sample_nav_indicator(progress: f32) -> NavIndicatorKeyframe {
        let sampled = sample(
            &NAV_INDICATOR_SLIDE,
            |frame| frame.at,
            |a, b, t| NavIndicatorKeyframe {
                at: lerp_f32(a.at, b.at, t),
                offset: lerp_f32(a.offset, b.offset, t),
                opacity: lerp_f32(a.opacity, b.opacity, t),
                scale_y: lerp_f32(a.scale_y, b.scale_y, t),
            },
            ease_out_cubic(progress),
        );
        match sampled {
            Some(frame) => frame,
            None => NAV_INDICATOR_REST,
        }
    }

    /// `navIndicatorSlide` frame at `elapsed_ms` since selection changed.
    ///
    /// With `reduced_motion` the rest frame is returned immediately.
    #[must_use]
    pub fn nav_indicator_frame(elapsed_ms: u64, reduced_motion: bool) -> NavIndicatorKeyframe {
        if reduced_motion {
            NAV_INDICATOR_REST
        } else {
            sample_nav_indicator(progress_ms(elapsed_ms, NAV_SLIDE_MS))
        }
    }

    // -----------------------------------------------------------------
    // scanPulse
    // -----------------------------------------------------------------

    /// One frame of `scanPulse`.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct ScanPulseKeyframe {
        /// Eased phase at which this frame is reached (`0.0..=1.0`).
        pub at: f32,
        /// Alpha multiplier (`0.0..=1.0`) for the halo ring drawn in `ACCENT`.
        pub ring_alpha: f32,
        /// Diameter scale of the halo ring and core indicator.
        pub ring_scale: f32,
        /// Opacity (`0.0..=1.0`) of the core scan indicator.
        pub core_alpha: f32,
    }

    /// Breathing scan indicator (2400ms, looping, easeInOutCubic).
    /// First and last frames are identical so the loop is seamless.
    pub const SCAN_PULSE: [ScanPulseKeyframe; 3] = [
        ScanPulseKeyframe {
            at: 0.0,
            ring_alpha: 0.16,
            ring_scale: 0.94,
            core_alpha: 0.72,
        },
        ScanPulseKeyframe {
            at: 0.5,
            ring_alpha: 0.34,
            ring_scale: 1.06,
            core_alpha: 1.0,
        },
        ScanPulseKeyframe {
            at: 1.0,
            ring_alpha: 0.16,
            ring_scale: 0.94,
            core_alpha: 0.72,
        },
    ];

    /// Static frame for `scanPulse` under reduced motion (the peak frame).
    pub const SCAN_PULSE_REDUCED: ScanPulseKeyframe = ScanPulseKeyframe {
        at: 0.5,
        ring_alpha: 0.34,
        ring_scale: 1.06,
        core_alpha: 1.0,
    };

    /// Sample `scanPulse` at linear `progress` (`0.0..=1.0`).
    #[must_use]
    pub fn sample_scan_pulse(progress: f32) -> ScanPulseKeyframe {
        let sampled = sample(
            &SCAN_PULSE,
            |frame| frame.at,
            |a, b, t| ScanPulseKeyframe {
                at: lerp_f32(a.at, b.at, t),
                ring_alpha: lerp_f32(a.ring_alpha, b.ring_alpha, t),
                ring_scale: lerp_f32(a.ring_scale, b.ring_scale, t),
                core_alpha: lerp_f32(a.core_alpha, b.core_alpha, t),
            },
            ease_in_out_cubic(progress),
        );
        match sampled {
            Some(frame) => frame,
            None => SCAN_PULSE_REDUCED,
        }
    }

    /// `scanPulse` frame at `elapsed_ms` since scanning started (looping).
    ///
    /// With `reduced_motion` the static peak frame is returned instead.
    #[must_use]
    pub fn scan_pulse_frame(elapsed_ms: u64, reduced_motion: bool) -> ScanPulseKeyframe {
        if reduced_motion {
            SCAN_PULSE_REDUCED
        } else {
            sample_scan_pulse(loop_phase_ms(elapsed_ms, SCAN_PULSE_MS))
        }
    }

    // -----------------------------------------------------------------
    // pageEnterFade
    // -----------------------------------------------------------------

    /// One frame of `pageEnterFade`.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct PageEnterKeyframe {
        /// Eased time at which this frame is reached (`0.0..=1.0`).
        pub at: f32,
        /// Alpha multiplier for the page content.
        pub opacity: f32,
        /// Vertical offset in pixels added to the page content origin.
        pub translate_y: f32,
    }

    /// Subtle page content fade + 6px rise (200ms, one-shot, easeOutCubic).
    pub const PAGE_ENTER_FADE: [PageEnterKeyframe; 3] = [
        PageEnterKeyframe {
            at: 0.0,
            opacity: 0.0,
            translate_y: 6.0,
        },
        PageEnterKeyframe {
            at: 0.6,
            opacity: 0.92,
            translate_y: 1.0,
        },
        PageEnterKeyframe {
            at: 1.0,
            opacity: 1.0,
            translate_y: 0.0,
        },
    ];

    /// Final/rest frame of `pageEnterFade` (also the reduced-motion frame).
    pub const PAGE_ENTER_REST: PageEnterKeyframe = PageEnterKeyframe {
        at: 1.0,
        opacity: 1.0,
        translate_y: 0.0,
    };

    /// Sample `pageEnterFade` at linear `progress` (`0.0..=1.0`).
    #[must_use]
    pub fn sample_page_enter(progress: f32) -> PageEnterKeyframe {
        let sampled = sample(
            &PAGE_ENTER_FADE,
            |frame| frame.at,
            |a, b, t| PageEnterKeyframe {
                at: lerp_f32(a.at, b.at, t),
                opacity: lerp_f32(a.opacity, b.opacity, t),
                translate_y: lerp_f32(a.translate_y, b.translate_y, t),
            },
            ease_out_cubic(progress),
        );
        match sampled {
            Some(frame) => frame,
            None => PAGE_ENTER_REST,
        }
    }

    /// `pageEnterFade` frame at `elapsed_ms` since the page changed.
    ///
    /// With `reduced_motion` the rest frame is returned immediately.
    #[must_use]
    pub fn page_enter_frame(elapsed_ms: u64, reduced_motion: bool) -> PageEnterKeyframe {
        if reduced_motion {
            PAGE_ENTER_REST
        } else {
            sample_page_enter(progress_ms(elapsed_ms, PAGE_ENTER_MS))
        }
    }

    // -----------------------------------------------------------------
    // Generic sampler
    // -----------------------------------------------------------------

    /// Linear keyframe sampler. `u` is the eased time in `0.0..=1.0`.
    /// Returns `None` only for an empty slice.
    fn sample<T: Copy>(
        frames: &[T],
        at: fn(&T) -> f32,
        mix: fn(&T, &T, f32) -> T,
        u: f32,
    ) -> Option<T> {
        let u = clamp01(u);
        let first = frames.first()?;
        if u <= at(first) {
            return Some(*first);
        }
        let mut previous = first;
        for next in frames.iter().skip(1) {
            if u <= at(next) {
                let span = at(next) - at(previous);
                let local = if span > 0.0 {
                    clamp01((u - at(previous)) / span)
                } else {
                    1.0
                };
                if local >= 1.0 {
                    return Some(*next);
                }
                return Some(mix(previous, next, local));
            }
            previous = next;
        }
        match frames.last() {
            Some(last) => Some(*last),
            None => Some(*first),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        alpha, argb, argb_from_colorref, borders, colors, dots, elevation, icons, motion, radii,
        rgb, scale_px, space, type_scale,
    };

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() <= 1e-5
    }

    #[test]
    fn rgb_packs_colorref_as_bgr() {
        assert_eq!(rgb(0x12, 0x34, 0x56), 0x0056_3412);
        assert_eq!(rgb(0x00, 0x00, 0x00), 0);
        assert_eq!(rgb(0xFF, 0xFF, 0xFF), 0x00FF_FFFF);
        let teal = rgb(0x59, 0xD1, 0xC0);
        assert_eq!(teal & 0xFF, 0x59);
        assert_eq!((teal >> 8) & 0xFF, 0xD1);
        assert_eq!((teal >> 16) & 0xFF, 0xC0);
        assert_eq!(teal >> 24, 0);
    }

    #[test]
    fn representative_color_tokens_match_design_hex() {
        // #0E1211 -> COLORREF 0x0011120E
        assert_eq!(colors::BG_APP, rgb(0x0E, 0x12, 0x11));
        assert_eq!(colors::BG_APP, 0x0011_120E);
        // #59D1C0 -> COLORREF 0x00C0D159
        assert_eq!(colors::ACCENT, rgb(0x59, 0xD1, 0xC0));
        assert_eq!(colors::ACCENT, 0x00C0_D159);
        // #F3F7F5 -> COLORREF 0x00F5F7F3
        assert_eq!(colors::TEXT_PRIMARY, rgb(0xF3, 0xF7, 0xF5));
        assert_eq!(colors::TEXT_PRIMARY, 0x00F5_F7F3);
        // #9AA7A2 -> COLORREF 0x00A2A79A
        assert_eq!(colors::TEXT_MUTED, 0x00A2_A79A);
        // #8CEBD5 -> COLORREF 0x00D5EB8C
        assert_eq!(colors::ACCENT_FOCUS, 0x00D5_EB8C);
        assert_eq!(colors::BORDER_FOCUS, colors::ACCENT_FOCUS);
        // #78D79B -> COLORREF 0x009BD778
        assert_eq!(colors::SUCCESS, 0x009B_D778);
        // #F07A83 -> COLORREF 0x00837AF0
        assert_eq!(colors::DANGER, 0x0083_7AF0);
        // #E7C46C -> COLORREF 0x006CC4E7
        assert_eq!(colors::WARNING, 0x006C_C4E7);
        // #7FB9F2 -> COLORREF 0x00F2B97F
        assert_eq!(colors::INFO, 0x00F2_B97F);
        // #66726D -> COLORREF 0x006D7266
        assert_eq!(colors::BORDER_CONTROL, 0x006D_7266);
        assert_eq!(colors::WHITE, 0x00FF_FFFF);
        assert_eq!(colors::BLACK, 0);
    }

    #[test]
    fn argb_helpers_convert_colorref_correctly() {
        assert_eq!(argb(0xFF, 0x59, 0xD1, 0xC0), 0xFF59_D1C0);
        assert_eq!(argb(0x00, 0x59, 0xD1, 0xC0), 0x0059_D1C0);
        assert_eq!(argb_from_colorref(colors::ACCENT), 0xFF59_D1C0);
        assert_eq!(argb_from_colorref(rgb(0x12, 0x34, 0x56)), 0xFF12_3456);
        assert_eq!(argb_from_colorref(colors::BLACK), 0xFF00_0000);
        assert_eq!(argb_from_colorref(colors::WHITE), 0xFFFF_FFFF);
        assert_eq!(argb_from_colorref(colors::BG_CARD), 0xFF17_1D1B);
    }

    #[test]
    fn aliases_reference_primary_tokens() {
        assert_eq!(colors::BG_CARD_ALT, colors::BG_CARD_RAISED);
        assert_eq!(colors::TEXT_ACCENT, colors::ACCENT);
        assert_eq!(colors::BORDER_FOCUS, colors::ACCENT_FOCUS);
        assert_eq!(colors::BORDER_SUBTLE, colors::BG_CARD_RAISED);
        assert_eq!(colors::STATUS_ON, colors::SUCCESS);
        assert_eq!(colors::STATUS_ON_SOFT, colors::SUCCESS_SOFT);
        assert_eq!(colors::STATUS_ON_BORDER, colors::SUCCESS_BORDER);
        assert_eq!(colors::STATUS_OFF, colors::DANGER);
        assert_eq!(colors::STATUS_OFF_SOFT, colors::DANGER_SOFT);
        assert_eq!(colors::STATUS_OFF_BORDER, colors::DANGER_BORDER);
        assert_eq!(colors::STATUS_UNKNOWN, colors::WARNING);
        assert_eq!(colors::STATUS_UNKNOWN_SOFT, colors::WARNING_SOFT);
        assert_eq!(colors::STATUS_UNKNOWN_BORDER, colors::WARNING_BORDER);
        assert_eq!(colors::STATUS_INFO, colors::INFO);
        assert_eq!(colors::STATUS_INFO_SOFT, colors::INFO_SOFT);
        assert_eq!(colors::STATUS_INFO_BORDER, colors::INFO_BORDER);
    }

    #[test]
    fn spacing_scale_is_ordered_on_the_4px_micro_grid() {
        assert_eq!(space::STEP, 4);
        assert_eq!(space::BASE, 8);
        assert_eq!(space::NONE, 0);
        let scale = [
            space::XXS,
            space::XS,
            space::SM,
            space::MD,
            space::LG,
            space::XL,
            space::XXL,
            space::XXXL,
            space::HUGE,
            space::GIANT,
        ];
        assert!(scale.windows(2).all(|pair| matches!(pair, [a, b] if b > a)));
        assert!(scale.iter().all(|value| value % space::STEP == 0));
        assert_eq!(space::XS, space::BASE);
        assert_eq!(space::PAGE_PAD, space::XL);
        assert_eq!(space::SECTION_GAP, space::LG);
        assert_eq!(space::CARD_GAP, space::MD);
        assert_eq!(space::CARD_PAD, space::LG);
        assert_eq!(space::CARD_PAD_COMPACT, space::MD);
        assert_eq!(space::ROW_GAP, space::XS);
        assert_eq!(space::CONTROL_GAP, space::SM);
    }

    #[test]
    fn radii_and_border_tokens_are_ordered_and_sane() {
        let ordered = [
            radii::XS,
            radii::SM,
            radii::MD,
            radii::LG,
            radii::XL,
            radii::PILL,
            radii::FULL,
        ];
        assert!(ordered
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b > a)));
        assert!(ordered.iter().all(|radius| *radius > 0));
        assert_eq!(radii::XS, 4);
        assert_eq!(radii::SM, 6);
        assert_eq!(radii::MD, 8);
        assert_eq!(radii::LG, 12);
        assert_eq!(radii::XL, 16);

        assert_eq!(borders::HAIRLINE, 1);
        assert_eq!(borders::CONTROL, 1);
        const {
            assert!(borders::FOCUS >= 2);
        };
        assert_eq!(borders::NAV_INDICATOR, 2);
        assert_eq!(borders::FOCUS_OFFSET, 2);
        assert_eq!(
            borders::FOCUS_PATH_INFLATE * 2,
            borders::FOCUS_OFFSET * 2 + borders::FOCUS
        );
        assert_eq!(
            borders::FOCUS_PATH_INFLATE,
            borders::FOCUS_OFFSET + borders::FOCUS / 2
        );
    }

    #[test]
    fn alpha_tokens_are_within_byte_range() {
        assert_eq!(alpha::OPAQUE, 255);
        let values = [
            alpha::HIGHLIGHT,
            alpha::RAISED_1,
            alpha::RAISED_2,
            alpha::RAISED_3,
            alpha::POPOVER_1,
            alpha::POPOVER_2,
            alpha::POPOVER_3,
            alpha::POPOVER_4,
            alpha::STATUS_RING,
        ];
        assert!(values
            .iter()
            .all(|value| *value > 0 && *value < alpha::OPAQUE));
        assert_eq!(alpha::HIGHLIGHT, 10);
        assert_eq!(alpha::RAISED_1, 14);
        assert_eq!(alpha::POPOVER_1, 18);
        assert_eq!(alpha::POPOVER_4, 4);
        assert_eq!(alpha::STATUS_RING, 89);
    }

    #[test]
    fn elevation_shadow_recipes_get_larger_and_softer() {
        assert!(elevation::CARD_SHADOW.is_empty());
        assert!(!elevation::RAISED_SHADOW.is_empty());
        assert!(!elevation::POPOVER_SHADOW.is_empty());
        assert!(elevation::RAISED_SHADOW.len() < elevation::POPOVER_SHADOW.len());
        assert_eq!(elevation::SHADOW_COLOR, colors::BLACK);
        assert_eq!(elevation::HIGHLIGHT_ALPHA, alpha::HIGHLIGHT);

        for layer in elevation::RAISED_SHADOW
            .iter()
            .chain(elevation::POPOVER_SHADOW.iter())
        {
            assert!(layer.dy > 0);
            assert!(layer.spread >= 0);
            assert!(layer.alpha > 0 && layer.alpha < alpha::OPAQUE);
        }
        assert!(elevation::RAISED_SHADOW.windows(2).all(
            |pair| matches!(pair, [a, b] if a.alpha > b.alpha && b.dy > a.dy && b.spread > a.spread)
        ));
        assert!(elevation::POPOVER_SHADOW.windows(2).all(
            |pair| matches!(pair, [a, b] if a.alpha > b.alpha && b.dy > a.dy && b.spread > a.spread)
        ));
    }

    #[test]
    fn type_styles_are_well_formed() {
        let styles = [
            type_scale::DISPLAY,
            type_scale::H1,
            type_scale::H2,
            type_scale::H3,
            type_scale::BODY,
            type_scale::BODY_STRONG,
            type_scale::SMALL,
            type_scale::SMALL_STRONG,
            type_scale::LABEL,
            type_scale::CAPTION,
            type_scale::MONO,
            type_scale::MONO_SMALL,
        ];
        for style in styles {
            assert!(style.size_px >= 11);
            assert!(style.line_height_px >= style.size_px);
            assert!(
                style.weight == type_scale::WEIGHT_REGULAR
                    || style.weight == type_scale::WEIGHT_SEMIBOLD
            );
            assert_eq!(style.weight % 100, 0);
        }
        assert_eq!(type_scale::WEIGHT_REGULAR, 400);
        assert_eq!(type_scale::WEIGHT_SEMIBOLD, 600);
        assert_eq!(type_scale::DISPLAY.size_px, 28);
        assert_eq!(type_scale::DISPLAY.line_height_px, 36);
        assert_eq!(type_scale::H1.size_px, 24);
        assert_eq!(type_scale::H3.size_px, 15);
        assert_eq!(type_scale::BODY.size_px, 14);
        assert_eq!(type_scale::BODY.weight, 400);
        assert_eq!(type_scale::BODY_STRONG.weight, 600);
        assert_eq!(type_scale::SMALL.size_px, 12);
        assert_eq!(type_scale::MONO.size_px, 12);
        assert_eq!(type_scale::MONO.family, type_scale::FontFamily::Mono);
        assert_eq!(type_scale::DISPLAY.family, type_scale::FontFamily::Display);
        assert_eq!(type_scale::BODY.family, type_scale::FontFamily::Text);
    }

    #[test]
    fn font_faces_and_dpi_helpers_are_total() {
        assert_eq!(type_scale::BODY.face(false), "Segoe UI");
        assert_eq!(type_scale::H1.face(false), "Segoe UI");
        assert_eq!(type_scale::BODY.face(true), "Segoe UI Variable Text");
        assert_eq!(type_scale::H1.face(true), "Segoe UI Variable Display");
        assert_eq!(type_scale::MONO.face(false), "Consolas");
        assert_eq!(type_scale::MONO.face(true), "Consolas");

        assert_eq!(scale_px(16, 96), 16);
        assert_eq!(scale_px(16, 144), 24);
        assert_eq!(scale_px(15, 120), 19);
        assert_eq!(scale_px(0, 96), 0);
        assert_eq!(scale_px(0, 0), 0);
        assert_eq!(scale_px(10, -50), 5);
        assert_eq!(scale_px(i32::MAX, i32::MAX), i32::MAX);
        assert_eq!(scale_px(i32::MIN, 96), i32::MIN);
        assert_eq!(scale_px(-16, 144), -24);

        assert_eq!(type_scale::BODY.gdi_height(96), -14);
        assert_eq!(type_scale::H1.gdi_height(144), -36);
        assert_eq!(type_scale::H1.gdi_height(96), -24);
        assert_eq!(type_scale::BODY.line_height(96), 21);
        assert_eq!(type_scale::BODY.line_height(144), 32);
        // DPI is clamped to 960 (1000%): 21px * 960 / 96 = 210.
        assert_eq!(type_scale::BODY.line_height(i32::MAX), 210);
        assert_eq!(type_scale::BODY.line_height(i32::MIN), 11);
        assert_eq!(scale_px(i32::MAX, 96), i32::MAX);
        assert_eq!(scale_px(i32::MAX, i32::MAX), i32::MAX);
        assert_eq!(type_scale::H1.gdi_height(i32::MAX), -240);
    }

    #[test]
    fn clamp01_is_bounded_and_nan_safe() {
        assert_eq!(motion::clamp01(-1.0), 0.0);
        assert_eq!(motion::clamp01(0.0), 0.0);
        assert_eq!(motion::clamp01(0.25), 0.25);
        assert_eq!(motion::clamp01(1.0), 1.0);
        assert_eq!(motion::clamp01(2.0), 1.0);
        assert_eq!(motion::clamp01(f32::NAN), 0.0);
        assert_eq!(motion::clamp01(f32::INFINITY), 1.0);
        assert_eq!(motion::clamp01(f32::NEG_INFINITY), 0.0);
        assert_eq!(motion::linear(5.0), 1.0);
        assert_eq!(motion::linear(0.4), 0.4);
    }

    #[test]
    fn lerp_helpers_are_bounded_and_never_overflow() {
        assert_eq!(motion::lerp_i32(0, 100, 0.5), 50);
        assert_eq!(motion::lerp_i32(100, 0, 0.25), 75);
        assert_eq!(motion::lerp_i32(10, 20, -1.0), 10);
        assert_eq!(motion::lerp_i32(10, 20, 2.0), 20);
        assert_eq!(motion::lerp_i32(10, 20, f32::NAN), 10);
        assert_eq!(motion::lerp_i32(10, 20, f32::INFINITY), 20);
        assert_eq!(motion::lerp_i32(i32::MAX, i32::MAX, 0.5), i32::MAX);
        assert_eq!(motion::lerp_i32(i32::MIN, i32::MAX, 1.0), i32::MAX);
        assert_eq!(motion::lerp_i32(i32::MAX, i32::MIN, 0.0), i32::MAX);
        assert_eq!(motion::lerp_i32(i32::MAX, i32::MIN, 1.0), i32::MIN);
        assert_eq!(motion::lerp_i32(i32::MIN, i32::MAX, 0.5), -1);

        assert!(approx(motion::lerp_f32(0.0, 10.0, 0.25), 2.5));
        assert!(approx(motion::lerp_f32(10.0, 0.0, 1.0), 0.0));
        assert!(approx(motion::lerp_f32(10.0, 0.0, 2.0), 0.0));
        assert!(approx(motion::lerp_f32(10.0, 0.0, -1.0), 10.0));
        assert!(approx(motion::lerp_f32(10.0, 20.0, f32::NAN), 10.0));
    }

    #[test]
    fn easing_functions_hit_exact_endpoints_and_are_monotonic() {
        let easings: [fn(f32) -> f32; 3] = [
            motion::ease_out_cubic,
            motion::ease_in_out_cubic,
            motion::smoothstep,
        ];
        for ease in easings {
            assert_eq!(ease(0.0), 0.0);
            assert_eq!(ease(1.0), 1.0);
            assert_eq!(ease(-5.0), 0.0);
            assert_eq!(ease(5.0), 1.0);
            assert_eq!(ease(f32::NAN), 0.0);
            assert_eq!(ease(f32::NEG_INFINITY), 0.0);
            assert_eq!(ease(f32::INFINITY), 1.0);
            let mut previous = 0.0_f32;
            for step in 0..=20 {
                let value = ease(step as f32 / 20.0);
                assert!((0.0..=1.0).contains(&value));
                assert!(value + 1e-6 >= previous);
                previous = value;
            }
        }
        assert!(approx(motion::ease_out_cubic(0.5), 0.875));
        assert!(approx(motion::ease_out_cubic(0.25), 1.0 - 0.75_f32.powi(3)));
        assert!(approx(motion::ease_in_out_cubic(0.5), 0.5));
        assert!(approx(motion::ease_in_out_cubic(0.25), 0.0625));
        assert!(approx(motion::ease_in_out_cubic(0.75), 0.9375));
        assert!(approx(motion::smoothstep(0.5), 0.5));
        assert!(approx(motion::smoothstep(0.25), 0.15625));
    }

    #[test]
    fn progress_helpers_cover_zero_and_extreme_inputs() {
        assert_eq!(motion::progress_ms(0, 200), 0.0);
        assert_eq!(motion::progress_ms(100, 200), 0.5);
        assert_eq!(motion::progress_ms(200, 200), 1.0);
        assert_eq!(motion::progress_ms(500, 200), 1.0);
        assert_eq!(motion::progress_ms(0, 0), 1.0);
        assert_eq!(motion::progress_ms(u64::MAX, 0), 1.0);
        assert_eq!(motion::progress_ms(u64::MAX, 1), 1.0);

        assert_eq!(motion::loop_phase_ms(0, 2400), 0.0);
        assert!(approx(motion::loop_phase_ms(1200, 2400), 0.5));
        assert!(approx(motion::loop_phase_ms(3600, 2400), 0.5));
        assert_eq!(
            motion::loop_phase_ms(2399, 2400),
            motion::loop_phase_ms(2399, 2400)
        );
        assert_eq!(motion::loop_phase_ms(100, 0), 0.0);
        assert_eq!(motion::loop_phase_ms(u64::MAX, 0), 0.0);
        let phase = motion::loop_phase_ms(u64::MAX, 2400);
        assert!((0.0..1.0).contains(&phase));
    }

    #[test]
    fn animation_durations_and_names_are_present() {
        assert_eq!(motion::KEYFRAME_ANIMATIONS.len(), 3);
        assert_eq!(
            motion::KEYFRAME_ANIMATIONS,
            ["navIndicatorSlide", "scanPulse", "pageEnterFade"]
        );
        assert_eq!(motion::INSTANT_MS, 0);
        assert_eq!(motion::PRESS_MS, 80);
        assert_eq!(motion::FAST_MS, 120);
        assert_eq!(motion::BASE_MS, 180);
        assert_eq!(motion::PAGE_ENTER_MS, 200);
        assert_eq!(motion::NAV_SLIDE_MS, 220);
        assert_eq!(motion::SLOW_MS, 320);
        assert_eq!(motion::SCAN_PULSE_MS, 2400);
        assert_eq!(motion::FRAME_MS, 16);
        assert_eq!(motion::REDUCED_MOTION_MS, 0);
        const {
            assert!(motion::PRESS_MS <= motion::FAST_MS);
        };
        const {
            assert!(motion::FAST_MS <= motion::BASE_MS);
        };
        const {
            assert!(motion::BASE_MS <= motion::SLOW_MS);
        };
        const {
            assert!(motion::PAGE_ENTER_MS > 0);
        };
        const {
            assert!(motion::NAV_SLIDE_MS > 0);
        };
        const {
            assert!(motion::SCAN_PULSE_MS > 0);
        };
    }

    #[test]
    fn all_keyframe_values_are_in_range() {
        for frame in motion::NAV_INDICATOR_SLIDE {
            assert!((0.0..=1.0).contains(&frame.at));
            assert!((0.0..=1.0).contains(&frame.offset));
            assert!((0.0..=1.0).contains(&frame.opacity));
            assert!((0.5..=1.0).contains(&frame.scale_y));
        }
        for frame in motion::SCAN_PULSE {
            assert!((0.0..=1.0).contains(&frame.at));
            assert!((0.0..=1.0).contains(&frame.ring_alpha));
            assert!((0.9..=1.1).contains(&frame.ring_scale));
            assert!((0.0..=1.0).contains(&frame.core_alpha));
        }
        for frame in motion::PAGE_ENTER_FADE {
            assert!((0.0..=1.0).contains(&frame.at));
            assert!((0.0..=1.0).contains(&frame.opacity));
            assert!((0.0..=12.0).contains(&frame.translate_y));
        }
    }

    #[test]
    fn keyframe_arrays_are_ordered_and_link_to_rest_frames() {
        let nav = &motion::NAV_INDICATOR_SLIDE;
        assert_eq!(nav.len(), 3);
        assert_eq!(nav.first().map(|frame| frame.at), Some(0.0));
        assert_eq!(nav.last().map(|frame| frame.at), Some(1.0));
        assert!(nav
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b.at > a.at)));
        assert_eq!(nav.first().map(|frame| frame.opacity), Some(0.0));
        assert_eq!(nav.last().copied(), Some(motion::NAV_INDICATOR_REST));

        let pulse = &motion::SCAN_PULSE;
        assert_eq!(pulse.len(), 3);
        assert_eq!(pulse.first().map(|frame| frame.at), Some(0.0));
        assert_eq!(pulse.last().map(|frame| frame.at), Some(1.0));
        assert!(pulse
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b.at > a.at)));
        let start = pulse
            .first()
            .map(|frame| (frame.ring_alpha, frame.ring_scale, frame.core_alpha));
        let end = pulse
            .last()
            .map(|frame| (frame.ring_alpha, frame.ring_scale, frame.core_alpha));
        assert_eq!(start, end);
        assert_eq!(
            pulse.iter().find(|frame| frame.at == 0.5).copied(),
            Some(motion::SCAN_PULSE_REDUCED)
        );

        let page = &motion::PAGE_ENTER_FADE;
        assert_eq!(page.len(), 3);
        assert_eq!(page.first().map(|frame| frame.at), Some(0.0));
        assert_eq!(page.last().copied(), Some(motion::PAGE_ENTER_REST));
        assert!(page
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b.at > a.at)));
        assert!(page
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b.opacity >= a.opacity)));
        assert!(page
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if b.translate_y <= a.translate_y)));
        assert_eq!(page.first().map(|frame| frame.opacity), Some(0.0));
        assert_eq!(page.first().map(|frame| frame.translate_y), Some(6.0));
    }

    #[test]
    fn samplers_hit_keyframes_and_stay_in_range() {
        let nav_start = motion::sample_nav_indicator(0.0);
        assert_eq!(
            Some(nav_start),
            motion::NAV_INDICATOR_SLIDE.first().copied()
        );
        assert_eq!(
            motion::sample_nav_indicator(1.0),
            motion::NAV_INDICATOR_REST
        );
        assert_eq!(
            motion::sample_nav_indicator(7.5),
            motion::NAV_INDICATOR_REST
        );
        assert_eq!(motion::sample_nav_indicator(f32::NAN), nav_start);
        let nav_mid = motion::sample_nav_indicator(0.5);
        assert!(nav_mid.offset > 0.5 && nav_mid.offset <= 1.0);
        assert!((0.0..=1.0).contains(&nav_mid.opacity));
        assert!((0.5..=1.0).contains(&nav_mid.scale_y));

        let pulse_start = motion::sample_scan_pulse(0.0);
        assert_eq!(Some(pulse_start), motion::SCAN_PULSE.first().copied());
        let pulse_peak = motion::sample_scan_pulse(0.5);
        assert_eq!(pulse_peak, motion::SCAN_PULSE_REDUCED);
        assert!(pulse_peak.ring_alpha > pulse_start.ring_alpha);
        assert!(pulse_peak.ring_scale > pulse_start.ring_scale);
        assert!(pulse_peak.core_alpha > pulse_start.core_alpha);
        let pulse_end = motion::sample_scan_pulse(1.0);
        assert!(approx(pulse_end.ring_alpha, pulse_start.ring_alpha));
        assert!(approx(pulse_end.ring_scale, pulse_start.ring_scale));
        assert!(approx(pulse_end.core_alpha, pulse_start.core_alpha));
        let pulse_low = motion::sample_scan_pulse(-3.0);
        assert_eq!(pulse_low, pulse_start);

        let page_start = motion::sample_page_enter(0.0);
        assert_eq!(Some(page_start), motion::PAGE_ENTER_FADE.first().copied());
        assert_eq!(motion::sample_page_enter(1.0), motion::PAGE_ENTER_REST);
        assert_eq!(motion::sample_page_enter(9.0), motion::PAGE_ENTER_REST);
        let page_mid = motion::sample_page_enter(0.25);
        assert!(page_mid.opacity > 0.5 && page_mid.opacity < 1.0);
        assert!(page_mid.translate_y > 0.0 && page_mid.translate_y < 6.0);
        assert!(page_mid.translate_y <= page_start.translate_y);
    }

    #[test]
    fn frame_helpers_respect_reduced_motion_and_looping() {
        // navIndicatorSlide
        assert_eq!(
            motion::nav_indicator_frame(0, true),
            motion::NAV_INDICATOR_REST
        );
        assert_eq!(
            motion::nav_indicator_frame(10_000, true),
            motion::NAV_INDICATOR_REST
        );
        assert_eq!(
            motion::nav_indicator_frame(0, false),
            motion::sample_nav_indicator(0.0)
        );
        assert_eq!(
            motion::nav_indicator_frame(u64::from(motion::NAV_SLIDE_MS), false),
            motion::NAV_INDICATOR_REST
        );
        assert_eq!(
            motion::nav_indicator_frame(u64::MAX, false),
            motion::NAV_INDICATOR_REST
        );

        // scanPulse
        assert_eq!(
            motion::scan_pulse_frame(0, true),
            motion::SCAN_PULSE_REDUCED
        );
        assert_eq!(
            motion::scan_pulse_frame(123_456, true),
            motion::SCAN_PULSE_REDUCED
        );
        let pulse_zero = motion::scan_pulse_frame(0, false);
        assert!(approx(pulse_zero.ring_alpha, 0.16));
        assert!(approx(pulse_zero.ring_scale, 0.94));
        assert!(approx(pulse_zero.core_alpha, 0.72));
        let pulse_half = motion::scan_pulse_frame(u64::from(motion::SCAN_PULSE_MS / 2), false);
        assert!(approx(pulse_half.ring_alpha, 0.34));
        assert!(approx(pulse_half.ring_scale, 1.06));
        assert!(approx(pulse_half.core_alpha, 1.0));
        let pulse_looped = motion::scan_pulse_frame(
            u64::from(motion::SCAN_PULSE_MS) * 3 + u64::from(motion::SCAN_PULSE_MS / 2),
            false,
        );
        assert!(approx(pulse_looped.ring_alpha, pulse_half.ring_alpha));
        assert!(approx(pulse_looped.ring_scale, pulse_half.ring_scale));
        let pulse_cycle_end = motion::scan_pulse_frame(u64::from(motion::SCAN_PULSE_MS), false);
        assert!(approx(pulse_cycle_end.ring_alpha, pulse_zero.ring_alpha));
        assert!(approx(pulse_cycle_end.core_alpha, pulse_zero.core_alpha));
        assert!(approx(
            motion::scan_pulse_frame(u64::MAX, false).ring_alpha,
            motion::sample_scan_pulse(motion::loop_phase_ms(u64::MAX, motion::SCAN_PULSE_MS))
                .ring_alpha
        ));
        let pulse_max = motion::scan_pulse_frame(u64::MAX, false);
        assert!((0.0..=1.0).contains(&pulse_max.ring_alpha));
        assert!((0.9..=1.1).contains(&pulse_max.ring_scale));
        assert!((0.0..=1.0).contains(&pulse_max.core_alpha));

        // pageEnterFade
        assert_eq!(motion::page_enter_frame(0, true), motion::PAGE_ENTER_REST);
        assert_eq!(motion::page_enter_frame(30, true), motion::PAGE_ENTER_REST);
        let page_zero = motion::page_enter_frame(0, false);
        assert_eq!(page_zero.opacity, 0.0);
        assert_eq!(page_zero.translate_y, 6.0);
        assert_eq!(
            motion::page_enter_frame(u64::from(motion::PAGE_ENTER_MS), false),
            motion::PAGE_ENTER_REST
        );
        assert_eq!(
            motion::page_enter_frame(u64::MAX, false),
            motion::PAGE_ENTER_REST
        );
    }

    #[test]
    fn icon_and_dot_metrics_are_consistent() {
        assert_eq!(icons::GRID, 20);
        assert_eq!(icons::LIVE_AREA, 16);
        assert_eq!(icons::LIVE_AREA + 2 + 2, icons::GRID);
        assert_eq!(icons::SIZE_SM, 16);
        assert_eq!(icons::SIZE_MD, 20);
        assert_eq!(icons::SIZE_LG, 24);
        const {
            assert!(icons::SIZE_SM < icons::SIZE_MD);
        };
        const {
            assert!(icons::SIZE_MD < icons::SIZE_LG);
        };
        assert!(approx(icons::STROKE_SM, icons::STROKE_PX * 16.0 / 20.0));
        assert!(approx(icons::STROKE_LG, icons::STROKE_PX * 24.0 / 20.0));
        assert_eq!(icons::STROKE_PX, 1.5);
        const {
            assert!(icons::STROKE_CHECK >= icons::STROKE_PX);
        };
        const {
            assert!(icons::STROKE_CHEVRON >= icons::STROKE_PX);
        };
        const {
            assert!(icons::STROKE_SHIELD_CHECK >= icons::STROKE_PX);
        };
        assert_eq!(icons::FALLBACK_STROKE_SM, 1);
        assert_eq!(icons::FALLBACK_STROKE_MD_LG, 2);

        const {
            assert!(dots::INLINE >= 6);
        };
        const {
            assert!(dots::INLINE < dots::DEFAULT);
        };
        const {
            assert!(dots::DEFAULT < dots::HERO);
        };
        assert_eq!(dots::DEFAULT, 8);
        assert_eq!(dots::HERO, 10);
        assert_eq!(dots::RING_WIDTH, 2);
        assert_eq!(dots::RING_GAP, 2);
        assert_eq!(dots::GAP_TO_LABEL, space::ROW_GAP);
    }
}
