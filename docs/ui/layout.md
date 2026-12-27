# Feather AV layout

Status: implementation-ready proposal. Scope: this file only (`docs/ui/layout.md`).
Visual tokens (colors, type faces, brushes) are owned by `tokens.json` / `theme.rs`; this document
fixes geometry, component structure, states, and semantic token roles.

All coordinates are client-area DIPs at 96 DPI, origin top-left. At runtime multiply every
value by `dpi/96` with `MulDiv` (rounding, not truncation). No non-client/titlebar changes.

## 1. Fixed compatibility

| Invariant | Value |
|---|---|
| Window class / title | `FeatherAvMainWindow` / `Feather AV — Shadow mode` |
| Page order and index | Home 0, Virus 1, Firewall 2, Apps 3, Settings 4 |
| Sidebar width | 232 |
| First nav item top / item height | 104 / 44 |
| Nav hit test | `x < 232 && 104 <= y < 324`; `(y-104)/44` |
| Control IDs | 2001..2011, classes and roles unchanged; new IDs only from 2012 (none proposed) |
| Default window | 1080 × 720 (outer); client ≈ 1064 × 681 at 96 DPI |
| Minimum window | 960 × 640 (track size); client ≈ 944 × 601 at 96 DPI |
| Rendering | Client area only; GDI/User32, no new crates; owner-draw buttons, native EDIT |

The compact layout is sized for the real minimum client (944 × 601), not for 960 × 640.
Do not add controls, pages, titlebar chrome, page scrollbars, or extra accents.

## 2. Design principles

1. **Calm by default.** One soft teal/green accent; state colors are status-only, never decoration.
2. **Report, don't claim.** Firewall and Apps state Windows ownership; `Unknown` never renders as `On`.
3. **Dense but breathable.** 16px between cards, 16/24px padding, 8px text rhythm.
4. **Native-first.** Keep classes, IDs, tab stops, and keyboard behavior; paint only chrome.
5. **Deterministic.** Every rect derives from shell metrics; no per-page magic numbers.
6. **Light brand, keyboard-complete.** Feather mark, restrained chrome, visible focus, Ctrl+1..5.
7. **One primary CTA per viewport.** On the Virus page `Quick scan` is the sole primary action; `Scan path` plus settings/external actions are secondary.

## 3. Spacing, radius, border, size scales

Structural spacing uses only the 8px scale. The 4px step is reserved for text-line gaps and
optical insets. Component sizes (28, 40, 44, 56, 64, 104, and so on) are named sizes, not spacing.

| Token | DIP | Use |
|---|---|---|
| `space.1` | 4 | text-line gap, optical inset |
| `space.2` | 8 | inline gap, dot-to-label |
| `space.3` | 16 | card gap, control gap, compact padding |
| `space.4` | 24 | comfortable padding, hero padding |
| `space.5` | 32 | page gutter |
| `space.6` | 40 | control height, footer height |

| Radius token | DIP | Use |
|---|---|---|
| `radius.xs` | 4 | checkbox box |
| `radius.sm` | 6 | buttons, inputs, native field frames |
| `radius.md` | 8 | nav visual, activity log |
| `radius.lg` | 10 | cards |
| `radius.xl` | 14 | status hero |
| `radius.pill` | 999 | status pills |

Borders: `1px border` for all surfaces/fields; `2px border.focus` for focus; `3px accent` for the
selected nav rail. Elevation is token-owned and rendered per the `elevation` recipes (concentric
rounded-rect layers, no blur): flat cards use `elevation::CARD_SHADOW` (empty layer list;
`border.default` 1px + 4% top highlight), raised surfaces use `elevation::RAISED_SHADOW`
(hovered cards, hovered secondary buttons, segmented thumb), and popovers use
`elevation::POPOVER_SHADOW` (tray context menu, dialogs, dropdowns).

Named sizes: `NAV_H=44`, `NAV_VISUAL_H=36`, `CONTROL_H=40`, `CHECK_ROW_H=32`, `CHECK_BOX=16`,
`HERO_ICON=64`, `STATUS_DOT=8`, `PILL_H=28`, `BTN_SM=128`, `BTN_MD=200`, `BTN_LG=220`.

## 4. Component tree

```text
AppShell
├─ Sidebar
│  ├─ BrandMark (FeatherIcon, Wordmark "Feather AV", Subtitle "Shadow mode")
│  ├─ NavList: NavItem "Home" 0, "Virus & threat" 1, "Firewall & network" 2, "App & browser" 3, "Settings" 4
│  └─ SidebarStatus (StatusDot, "Shadow mode", "Defender remains active")
└─ MainColumn
   ├─ PageHeader (PageTitle, PageSubtitle)
   ├─ PageBody
   │  ├─ HomePage: StatusHeroCard (FeatherIcon, HeroHeading, HeroBody, StatusPill "Shadow mode");
   │  │  MetricGrid [MetricCard "Virus & threat protection", "Firewall & network protection",
   │  │  "App & browser control"] (StatusDot, StatusValue, MetricDetail);
   │  │  LiveProtectionCard (SectionLabel, StatusDot, StatusValue, BodyText);
   │  │  LastScanCard (SectionLabel, ScanSummary)
   │  ├─ VirusPage: FieldLabel "Scan a path"; ScanTargetCard [FieldInput 2001,
   │  │  PrimaryButton "Quick scan" 2002, SecondaryButton "Scan path" 2003];
   │  │  ToggleCheckbox "Allow scans with an empty signature database (blind coverage test)" 2004;
   │  │  FieldLabel "Activity log"; ActivityLogPanel (LogEdit 2005)
   │  ├─ FirewallPage: ProfileGrid [ProfileCard "Domain network", "Private network", "Public network"];
   │  │  ReportNoteCard [NoteTitle "Windows Firewall is the firewall", NoteBody,
   │  │  SecondaryButton "Open Windows Firewall" 2010]
   │  ├─ AppsPage: SmartScreenGrid [SmartScreenCard "Check apps and files", "Microsoft Edge SmartScreen"];
   │  │  ReportNoteCard [NoteTitle "App & browser control belongs to Windows Security", NoteBody,
   │  │  SecondaryButton "Open App & browser control" 2011]
   │  └─ SettingsPage: SettingsCard "Start-up" [ToggleCheckbox "Start with Windows" 2006];
   │     SettingsCard "Real-time protection" [ToggleCheckbox 2007]; SettingsCard "Signature database"
   │     [FieldInput readonly 2008, SecondaryButton "Open data folder" 2009]
   └─ FooterStatusBar (StatusText, ShadowModeNote)
```

## 5. App shell

### 5.1 Shell formulas (96 DPI)

```text
W, H                = client width/height in DIPs
SIDEBAR_W           = 232
PAGE_GUTTER         = 32
CONTENT_MAX         = 1200
HEADER_TOP          = 24
TITLE_H             = 28
SUBTITLE_TOP        = 56
SUBTITLE_H          = 18
CONTENT_TOP         = 88
FOOTER_H            = 40
CONTENT_BOTTOM_PAD  = 16
footer_top          = H - 40
content_bottom      = H - 56
avail               = W - 232 - 64
content_w           = min(1200, avail)
content_left        = 232 + 32 + (avail - content_w) / 2
content_right       = content_left + content_w
compact             = H < 640
```

Worked values: W 944/960/1080/1600 -> content_left 264/264/264/316, content_right
912/928/1048/1516, content_w 648/664/784/1200.

### 5.2 Sidebar, brand, nav

```text
BrandIcon     = (24, 24, 56, 56)         32 × 32
BrandWordmark = (72, 24, 224, 44)        11pt semibold, single line, ellipsis
BrandSubtitle = (72, 48, 224, 64)        9pt muted, single line, ellipsis
NavBand(i)    = (0, 104 + 44i, 232, 104 + 44(i+1))          i = 0..4
NavVisual(i)  = (16, 104 + 44i + 4, 216, 104 + 44i + 40)    200 × 36, radius 8
NavRail       = (24, visual.top + 8, 27, visual.bottom - 8) 3 × 20, radius 2
NavLabel      = (40, visual.top, 208, visual.bottom)        10pt, left, ellipsis
SidebarStatus = (16, H - 80, 216, H - 24)                   200 × 56, radius 10
```

Hit test stays the full 232 × 44 band; visual inset 16..216 does not change `nav_page_at`.
SidebarStatus: dot 8 at (32, top+16); title (48, top+12, 200, top+30); detail (48, top+32, 200, top+48).
Sidebar has a 1px `border` line at x=232, full height.

### 5.3 Header and footer

```text
PageTitle    = (content_left, 24, content_right, 52)     20pt semibold, single line, ellipsis
PageSubtitle = (content_left, 56, content_right, 74)     9pt muted, single line, ellipsis
FooterRule   = y = H - 40, x = content_left .. content_right, 1px border
FooterStatus = (content_left, H - 40, content_right - 280, H)   9pt, ellipsis
FooterNote   = (content_right - 280, H - 40, content_right, H)   right aligned
```

Footer status uses `accent` while scanning, otherwise `fg.muted`. Footer note text is
`Shadow mode — Defender remains active` in `fg.muted`. The footer belongs to MainColumn only.

## 6. Page layouts

### 6.1 Home

Heights: `HERO_H = 128 compact / 144 comfortable`; `METRIC_H = 104 / 112`;
`LIVE_H = 112 / 120`; `LAST_H = 56 / 64`. Stack gap = 16.

```text
hero        = (content_left, 88, content_right, 88 + HERO_H)
metrics_top = hero.bottom + 16
col3_w      = (content_w - 32) / 3
metric[i]   = (content_left + i*(col3_w + 16), metrics_top,
               content_left + i*(col3_w + 16) + col3_w, metrics_top + METRIC_H)
metric[2].right = content_right                 // absorb remainder
live        = (content_left, metrics_top + METRIC_H + 16, content_right, + LIVE_H)
last        = (content_left, live.bottom + 16, content_right, + LAST_H)
```

| content_w | col3_w | metric x positions |
|---|---|---|
| 648 | 205 | 264, 485, 706 (last right 912) |
| 664 | 210 | 264, 490, 716 (last right 928) |
| 784 | 250 | 264, 530, 796 (last right 1048) |

Fit check (content top 88): H=601 compact stack 448, available 457 (spare 9); H=640
comfortable stack 488, available 496 (spare 8); H=681 spare 49; H=720 spare 88.

Hero anatomy: icon `(content_left+24, hero_top+(HERO_H-64)/2, +64, +64)`.
Pill `(content_right-24-112, hero_top+24, +112, +28)`, text `Shadow mode`.
Heading `(content_left+112, hero_top+24, pill.left-16, +28)`, 14pt semibold, ellipsis.
Body `(content_left+112, hero_top+60, content_right-24, +40)`, 9pt, max 2 lines.
Heading/body copy and colors by Defender RTP state:

| State | Heading | Body |
|---|---|---|
| On | `You're protected` | `Windows Defender real-time protection is on. Feather AV adds on-demand scans and user-mode quarantine in shadow mode.` |
| Off | `Real-time protection is off` | `Windows Defender real-time protection is off. Turn it on in Windows Security to stay protected between scans.` |
| Unknown | `Protection status unavailable` | `Windows did not report real-time protection status. Check Windows Security directly.` |

MetricCard: padding 16 compact / 24 comfortable; label at top pad (18 high); value at
`pad+26` (20 high); detail at `pad+52` (18 high, single line, ellipsis); dot 8px at
`(left+pad, value_top+6)`, value text at `left+pad+16`. Details:
`Defender real-time status.`, `Windows Firewall state.`, `Managed by Windows.`
Values: RTP label (`On/Off/Unknown`); firewall summary (`All profiles on`,
`{n} of 3 profiles on`, `Status unknown`); `smart_screen_summary()`.

LiveProtectionCard: padding 16/24; label `Real-time protection`; value row at `pad+26`;
detail at `pad+52`, height 32 (2 lines). Detail copy:
`New and changed files in Desktop, Downloads and Documents are checked after write; matches move to a recoverable quarantine. User-mode only; nothing is deleted.`

LastScanCard: horizontal padding 16; compact label top 8, detail top 30; comfortable label
top 12, detail top 34; detail 18 high, single line, ellipsis. Detail is
`{at}  {line}` or `No scan has been run from this window yet.`

### 6.2 Virus & threat protection

```text
field_label = (content_left, 88, content_right, 106)          18 high
field_card  = (content_left, 114, content_right, 186)         72 high, padding 16
control_y   = 130, control_h = 40
scan_x      = content_right - 144
quick_x     = content_right - 280
input_x     = content_left + 16
input_w     = content_w - 304
allow       = (content_left, 202, content_left + min(content_w,560), 234)
log_label   = (content_left, 250, content_right, 268)
log         = (content_left, 276, content_right, content_bottom)
```

At content_w 648: input 344, quick x 632, scan x 768. At 784: input 480, quick 768, scan 904.
Log height: 269 at H=601, 308 at 640, 388 at 720; the log absorbs all extra height.
Target EDIT is single-line with native horizontal scroll. Checkbox label is single-line
ellipsis. Log is mono 9pt, wraps, vertical scroll only, readonly, 16px text margins.
`Quick scan` is the only primary CTA; `Scan path` uses secondary styling.

### 6.3 Firewall & network protection

`PROFILE_H = 112 / 120`; `NOTE_H = 144 / 152`; gap 16; note top = `88 + PROFILE_H + 16`.

```text
col3_w = (content_w - 32) / 3
profile[i] = (content_left + i*(col3_w+16), 88, ..., 88 + PROFILE_H)
note = (content_left, 88 + PROFILE_H + 16, content_right, note.top + NOTE_H)
open_firewall = (content_left + 16, note.top + NOTE_H - 56, 200, 40)
```

Compact: profiles 88..200, note 216..360, button 304..344; comfortable: 88..208,
224..376, 320..360. ProfileCard anatomy matches MetricCard; detail is 2 lines (32) at `pad+52`.
Details: `Windows Firewall is enabled for this profile.`, `...disabled...`, or
`Windows did not report this profile.` Values are `On/Off/Unknown`.

ReportNoteCard: padding 16/24; title 20 high at pad; body at `pad+24`, 32 high (2 lines);
button bottom-aligned. Copy: title `Windows Firewall is the firewall`; body
`Feather AV does not filter network traffic and installs no filtering driver. This page reads Windows Firewall's state; use the button below to open the real settings.`
No traffic-filtering claim appears anywhere on this page.

### 6.4 App & browser control

`SMART_H = 112 / 120`; `NOTE_H = 144 / 152`; gap 16; note top = `88 + SMART_H + 16`.

```text
col2_w = (content_w - 16) / 2
smart[0] = (content_left, 88, content_left + col2_w, 88 + SMART_H)
smart[1] = (content_left + col2_w + 16, 88, content_right, 88 + SMART_H)
note = (content_left, 88 + SMART_H + 16, content_right, note.top + NOTE_H)
open_security = (content_left + 16, note.top + NOTE_H - 56, 220, 40)
```

Compact: cards 88..200, note 216..360, button 304..344; comfortable: 88..208, 224..376,
320..360. Card details: `SmartScreen checks unrecognized apps and files from the web.` and
`Web content evaluation in Microsoft Edge.` Values are `On/Off/Unknown`.
Note title `App & browser control belongs to Windows Security`; body
`Feather AV reports SmartScreen's state and opens the real settings. It cannot block downloads or browser content itself.`

### 6.5 Settings

Cards are fixed height: 128, 128, 136; gap 16; tops 88, 232, 376; bottoms 216, 360, 512.
No height breakpoint. Card padding 16.

```text
title   = (card.left+16, card.top+16, card.right-16, card.top+36)   11pt semibold
desc    = (card.left+16, card.top+40, card.right-16, card.top+72)   9pt muted, 2 lines max
control = (card.left+16, card.top+80, card.right-16, card.top+112)  checkbox rows
db row  = (card.left+16, card.top+80, card.right-16, card.top+120)  40 high
```

Descriptions: `Launch Feather AV in the tray when you sign in.`;
`Checks new and changed files in Desktop, Downloads and Documents; matches go to a recoverable quarantine. Nothing is deleted or blocked before execution.`;
database line `"{db.value()} — {db.detail()}"`, 2 lines max, clipped with ellipsis.
Controls keep the existing labels: `Start with Windows` and
`Real-time protection (Desktop, Downloads, Documents)`. Stacked cards give the long label the
full 616..752px inner width, so it fits without truncation at minimum size.

## 7. Native control map

Painted rects above are `(left, top, right, bottom)`. Native control rects here are
`(x, y, width, height)`. Keep every class/style/tab stop exactly as created today.

| ID | Class / style | Page | Rect (x, y, w, h) | Role |
|---|---|---|---|---|
| 2001 | `EDIT`, `WS_TABSTOP` | Virus | `(content_left+16, 130, content_w-304, 40)` | scan target path |
| 2002 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Virus | `(content_right-280, 130, 128, 40)` | Quick scan |
| 2003 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Virus | `(content_right-144, 130, 128, 40)` | Scan path (secondary button) |
| 2004 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Virus | `(content_left, 202, min(content_w,560), 32)` | empty-DB opt-in check |
| 2005 | `EDIT`, `ES_MULTILINE\|ES_AUTOVSCROLL\|ES_READONLY\|WS_VSCROLL\|WS_TABSTOP` | Virus | `(content_left, 276, content_w, content_bottom-276)` | activity log |
| 2006 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Settings | `(content_left+16, 168, content_w-32, 32)` | Start with Windows |
| 2007 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Settings | `(content_left+16, 312, content_w-32, 32)` | Real-time protection |
| 2008 | `EDIT`, `ES_READONLY\|WS_TABSTOP` | Settings | `(content_left+16, 456, content_w-240, 40)` | signature DB path |
| 2009 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Settings | `(content_right-216, 456, 200, 40)` | Open data folder |
| 2010 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Firewall | `(content_left+16, note_top+NOTE_H-56, 200, 40)` | Open Windows Firewall |
| 2011 | `BUTTON`, `BS_OWNERDRAW\|WS_TABSTOP` | Apps | `(content_left+16, note_top+NOTE_H-56, 220, 40)` | Open App & browser control |

Hit targets: buttons 128/200/220 × 40; checkbox rows 32 high (full inner width); inputs 40;
log ≥269 at minimum client; nav band 232 × 44. No target is below 32px.

Parent-drawn chrome: native EDITs get a 1px `border` frame drawn 1px outside their rect and a
2px `border.focus` frame 2px outside; the control rect itself is unchanged. Owner-draw buttons
paint their own fill/border. This keeps `MoveWindow` rects deterministic.

## 8. Component anatomy and states

Semantic roles (map to `tokens.json` equivalents): `bg.canvas`, `bg.sidebar`, `bg.card`, `bg.cardAlt`,
`bg.input`, `bg.navHover`, `bg.navSel`, `fg.primary`, `fg.muted`, `fg.onAccent`, `accent`,
`accent.hover`, `accent.pressed`, `state.on`, `state.off`, `state.unknown`, `border`, `border.strong`,
`border.focus`. One accent only; `state.*` is status-only.

| Component | Default | Hover | Pressed | Focus | Disabled | Selected / checked |
|---|---|---|---|---|---|---|
| NavItem | transparent, `fg.muted` | `bg.navHover`, `fg.primary` | `bg.navSel` (page switches on down) | n/a; use Ctrl+1..5 | n/a | `bg.navSel`, `fg.primary`, 3px `accent` rail, semibold |
| PrimaryButton | `accent` fill, `fg.onAccent` | `accent.hover` | `accent.pressed` | 2px `border.focus` inset 2 | `bg.cardAlt`, `fg.muted`, no hover | n/a |
| SecondaryButton | `bg.cardAlt`, 1px `border`, `fg.primary` | `bg.navHover` | `bg.navSel` | 2px `border.focus` inset 2 | `fg.muted`, 1px `border` | n/a |
| ToggleCheckbox | box `bg.input`, 1px `border`; label `fg.primary` | `border.strong` | `bg.navSel` | 2px ring around box, inflated 2, radius 6 | `fg.muted`, `border` | box `accent`, check `fg.onAccent` |
| FieldInput | `bg.input`, 1px `border`, `fg.primary` | `border.strong` | n/a | 2px `border.focus` outside rect | readonly: `fg.muted`, still focusable | n/a |
| ActivityLogPanel | `bg.input`, 1px `border`, mono `fg.primary` | `border.strong` | n/a | 2px `border.focus` outside rect | never disabled | n/a |
| Card | `bg.card`, 1px `border`, radius 10 | none (not clickable) | none | none | none | none |
| StatusPill | `bg.cardAlt`, `accent` text, radius 999 | none | none | n/a | n/a | n/a |
| StatusDot | 8px, `state.*` | none | none | n/a | n/a | n/a |

Anatomy rules:

- **Card:** radius 10 (hero 14); flat cards use `elevation::CARD_SHADOW` (empty layers) with 1px
  `border.default` + 4% top highlight (`alpha::HIGHLIGHT`, 24px gradient). `elevation::RAISED_SHADOW`
  applies to hovered cards, hovered secondary buttons, and segmented thumbs; `elevation::POPOVER_SHADOW`
  to tray menu, dialogs, and dropdowns. Padding: hero 24; metric/profile/smart/live 16 compact, 24
  comfortable; note 16/24; settings/field/last-scan 16.
- **Button:** 40 high, radius 6, 16px horizontal padding, 10pt centered, ellipsis. Primary
  filled; secondary `bg.cardAlt` + border; no press offset.
- **Checkbox:** 32px row; 16px box at row left, radius 4, 2px check; label 8px right, 9pt,
  vertically centered, single line ellipsis. Whole row clickable.
- **Input:** 40 high, radius 6, 1px border; native EDIT with `EM_SETMARGINS` left/right 16;
  single-line edits use native horizontal scrolling, no ellipsis on content.
- **Log:** radius 8, 1px border; native EDIT fills rect; mono 9pt; margins 16; native vertical
  scrollbar; readonly; wraps, no horizontal scroll.
- **Nav:** band 44; visual 200 × 36 at x 16, radius 8; 24px left text padding; 3px rail inset
  8 vertically. The hit area is the full band, not the visual.
- **Status pill / dot:** pill 28 high, radius 999, padding 12, 9pt semibold; dot 8px, no
  border/ring, color only.
- **Focus-visible:** Win32 has no `:focus-visible`; draw the ring on any keyboard focus
  (`ODS_FOCUS`, `EN_SETFOCUS`). A ring after a mouse click is acceptable; contrast ≥3:1.

## 9. Keyboard and tab order

| Page | Tab order |
|---|---|
| Home | none (no interactive controls) |
| Virus | 2001 → 2002 → 2003 → 2004 → 2005 |
| Firewall | 2010 |
| Apps | 2011 |
| Settings | 2006 → 2007 → 2008 → 2009 |

This is already the creation order; hidden pages are skipped by `IsDialogMessageW`.
Shift+Tab reverses. Space toggles checkboxes and activates focused buttons; Enter activates
buttons. Edits use native caret/selection/scroll keys. Ctrl+1..5 switches pages without
moving focus; this is the keyboard equivalent for the mouse-only custom nav. No keyboard trap.

## 10. Motion

Motion is owned by `theme::motion` (`motion::*` in `tokens.json`); sample each frame through its
helper with the reduced-motion flag. The three keyframe animations are required:

- **Page enter (`pageEnterFade`, 200 ms, easeOutCubic, once):** `motion::page_enter_frame` over
  `motion::PAGE_ENTER_FADE` (`PAGE_ENTER_MS`). Page content (header, cards, text, icons) fades
  opacity 0 → 0.92 → 1 and translateY 6 → 1 → 0 px; sidebar and footer stay static. Apply
  translateY/alpha to page-content drawing only (GDI+ `ColorMatrix`/`ImageAttributes` or
  per-primitive alpha); native EDITs keep final rects and become visible when the animation
  completes or at alpha 1.
- **Nav indicator (`navIndicatorSlide`, 220 ms, easeOutCubic, once):** `motion::nav_indicator_frame`
  over `motion::NAV_INDICATOR_SLIDE` (`NAV_SLIDE_MS`) when the selected page changes. Move/scale
  the selection pill (radius 8) and its 2px `accent` indicator from the old item top to the new:
  offset 0 → 0.82 → 1, opacity 0 → 1, scaleY 0.9 → 1.0. Switch the new item to `fg.primary` +
  semibold + `accent` and reset the old item to `fg.muted` + regular at animation start.
- **Scan pulse (`scanPulse`, 2400 ms, infinite, easeInOutCubic):** `motion::scan_pulse_frame`
  over `motion::SCAN_PULSE` (`SCAN_PULSE_MS`) while `scanning` (or a radar icon is shown
  active). Halo ring + core around the scan indicator: ringAlpha 0.16 → 0.34 → 0.16, ringScale
  0.94 → 1.06 → 0.94, coreAlpha 0.72 → 1 → 0.72; halo drawn in `accent` at ringAlpha. Drive from
  a 16 ms `FRAME_MS` timer; stop the timer, reset elapsed, and remove the halo when the scan ends.
- **Transitions:** hover 120 ms (`FAST_MS`), press 80 ms (`PRESS_MS`: fill and indicator scale
  0.98), focus ring 120 ms opacity (ring geometry static), toggle/check draw-on 180 ms (`BASE_MS`),
  slow 320 ms (`SLOW_MS`); all easeOutCubic. Pure-GDI fallback draws end frames.
- **Log:** auto-scroll to caret on append; native scrollbar; outside the motion token set.
- **Reduced motion:** when `SPI_GETCLIENTAREAANIMATION` is off (or the user's reduced-motion
  preference is active), all durations collapse to 0 ms (`REDUCED_MOTION_MS`): nav indicator uses
  `NAV_INDICATOR_REST` (at 1.0), page enter uses `PAGE_ENTER_REST` (at 1.0), scan pulse uses
  `SCAN_PULSE_REDUCED` (static at 0.5, peak halo visible), and transitions apply instantly.
  Re-read on `WM_SETTINGCHANGE`.
- No parallax, spring physics, marquees, or animations outside this token set.

## 11. Implementation handoff

Target file: `apps/fgui/src/ui.rs`. Do not change `tokens.json` or `theme.rs`.

```rust
// All values are 96-DPI DIPs.
const SIDEBAR_W: i32 = 232; const NAV_FIRST_Y: i32 = 104; const NAV_ITEM_H: i32 = 44;
const NAV_VISUAL_LEFT: i32 = 16; const NAV_VISUAL_RIGHT: i32 = 216;
const PAGE_GUTTER: i32 = 32; const CONTENT_MAX: i32 = 1200;
const CONTENT_TOP: i32 = 88; const FOOTER_H: i32 = 40; const CONTENT_BOTTOM_PAD: i32 = 16;
const CARD_GAP: i32 = 16; const CARD_RADIUS: i32 = 10; const HERO_RADIUS: i32 = 14;
const CONTROL_H: i32 = 40; const CHECK_ROW_H: i32 = 32; const CHECK_BOX: i32 = 16;
const BTN_SM: i32 = 128; const BTN_MD: i32 = 200; const BTN_LG: i32 = 220;
// Height arrays are [compact, comfortable].
const HERO_H: [i32; 2] = [128, 144]; const METRIC_H: [i32; 2] = [104, 112];
const LIVE_H: [i32; 2] = [112, 120]; const LAST_H: [i32; 2] = [56, 64];
const PROFILE_H: [i32; 2] = [112, 120]; const NOTE_H: [i32; 2] = [144, 152];
const SETTINGS_H: [i32; 3] = [128, 128, 136]; const SETTINGS_TOP: [i32; 3] = [88, 232, 376];
const COMPACT_MAX_H: i32 = 639; // compact when H <= 639
```

```rust
struct ShellMetrics { w: i32, h: i32, compact: bool, content_left: i32, content_right: i32,
                      content_w: i32, content_top: i32, content_bottom: i32, footer_top: i32 }
struct HomeRects { hero: Rect, metrics: [Rect; 3], live: Rect, last_scan: Rect }
struct VirusRects { label: Rect, field_card: Rect, target: Rect, quick: Rect, scan: Rect,
                    allow: Rect, log_label: Rect, log: Rect }
struct FirewallRects { profiles: [Rect; 3], note: Rect, open_firewall: Rect }
struct AppsRects { smart: [Rect; 2], note: Rect, open_security: Rect } // 2-card SmartScreen grid
struct SettingsRects { startup_card: Rect, autostart: Rect, live_card: Rect, live_toggle: Rect,
                       db_card: Rect, db_path: Rect, open_data: Rect }
```

Recommended pure functions (no HWND, unit-testable):

```rust
fn shell_metrics(client: Rect, dpi: i32) -> ShellMetrics;
fn home_rects(m: &ShellMetrics) -> HomeRects; fn virus_rects(m: &ShellMetrics) -> VirusRects;
fn firewall_rects(m: &ShellMetrics) -> FirewallRects; fn apps_rects(m: &ShellMetrics) -> AppsRects;
fn settings_rects(m: &ShellMetrics) -> SettingsRects;
fn nav_band(i: usize) -> Rect;   // 0, 104+44i, 232, 104+44(i+1)
fn nav_visual(i: usize) -> Rect; // 16, 104+44i+4, 216, 104+44i+40
```

Formulas to copy exactly (DIPs):

```text
W = MulDiv(client_w_px, 96, dpi); H = MulDiv(client_h_px, 96, dpi)
compact = H <= 639
content_bottom = H - 56
footer_top = H - 40
avail = W - 232 - 64
content_w = min(1200, avail)
content_left = 232 + 32 + (avail - content_w) / 2
content_right = content_left + content_w
col3_w = (content_w - 32) / 3
col3_x(i) = content_left + i * (col3_w + 16)
col2_w = (content_w - 16) / 2
col2_x(1) = content_left + col2_w + 16
note_button_y = note_top + NOTE_H - 56
```

`layout()` calls the page-specific function, then `MoveWindow` for visible controls only;
`apply_page_visibility()` stays as-is. Keep `WM_GETMINMAXINFO` at 960 × 640 scaled; the
compact branch is what makes the ~944 × 601 client fit. `WM_CTLCOLOREDIT` must return
`bg.input` with `fg.primary` for 2001/2005/2008. Add `EM_SETMARGINS` (16/16) to 2001/2005/2008.

Tests to add in `ui.rs`:

- `nav_page_at`: 103 None, 104 Home, 147 Home, 148 Virus, 323 Settings, 324 None.
- `shell_metrics`: 1080×720 → 264/1048/664/false; 944×601 → 264/912/545/true;
  1600×900 → left 316, right 1516, width 1200.
- controls inside `[content_left-2, content_right+2] × [88, content_bottom]`; 2001..2003 disjoint;
  2005 height ≥160 at 944×601; `Page::ALL` order and IDs 2001..2011 unchanged.

Acceptance = §1 invariants + §7 control rects + these tests + a 944×601 and 1080×720 visual pass.

