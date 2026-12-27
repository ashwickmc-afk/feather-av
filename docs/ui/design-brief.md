# Feather AV design brief (Calm Teal)

**Status / scope**

- **Adopted:** 2026-12-25 for the Feather AV desktop shell.
- **Applies to:** `apps/fgui`, the native Win32/GDI window (`FeatherAvMainWindow`): custom-painted chrome, owner-drawn buttons, native EDIT controls.
- **Authority:** `docs/ui/layout.md` stays authoritative for exact geometry, control IDs, tab order, and compatibility invariants. `docs/ui/tokens.json` and its Rust mirror `apps/fgui/src/theme.rs` remain the token sources, with one documented drift below (card and hero radii; see TOKENS).
- **Constraints:** keep the Elm-style State -> Message -> update -> view structure; no new dependencies; no iced rewrite; `tokens.json` and `theme.rs` are untouched by this pass.
- **Copy rule:** every quoted label below is real shipped copy from `apps/fgui/src/ui.rs` (with `scanjob.rs` / `status.rs` where log or status text originates). No lorem ipsum, no invented strings.

---

## 1. SURFACE

### 1.1 Window and persistent chrome

| Item | Shipped value |
|---|---|
| Window class / title | `FeatherAvMainWindow` / `Feather AV — Shadow mode` |
| Default window | 1080 x 720 outer (client ≈ 1064 x 681 at 96 DPI) |
| Minimum window | 960 x 640 track size (client ≈ 944 x 601 at 96 DPI) |
| Style | `WS_OVERLAPPEDWINDOW \| WS_CLIPCHILDREN`; client area only, `WM_ERASEBKGND` returns 1 |
| Rendering | Double-buffered GDI + dynamically loaded GDI+ into `gfx::BackBuffer`; native EDITs above painted chrome; owner-drawn buttons in `WM_DRAWITEM` |
| DPI | All geometry in 96-DPI DIPs, scaled once per rect (`MulDiv`-style rounding, `scale_px`) |

**Sidebar (fixed 232px, `#0A0D0C`, 1px seam at x=232)**

- Brand: 56x56 accent-soft rounded tile with a 20px shield-check icon; wordmark `Feather AV` (primary, strong); subtitle `Shadow mode` (muted small).
- Nav (top to bottom, in order): `Home`, `Virus & threat`, `Firewall & network`, `App & browser`, `Settings`. Selected item gets a `#1A2A25` pill, 3px accent rail, `#59D1C0` icon, primary semibold label.
- Bottom card: 8px accent dot, title `Shadow mode`, detail `Defender remains active`.

**Header (per page)**

- 40x40 accent-soft icon tile (20px accent page icon: home, radar, firewall, apps grid, sliders) + page title (h1, 24/32 600) + one-line subtitle (small 12/18, muted).

| Page (nav label) | Title | Subtitle |
|---|---|---|
| `Home` | `Home` | `A snapshot of what is protecting this device.` |
| `Virus & threat` | `Virus & threat protection` | `On-demand scans report only. Real-time protection quarantines matches in watched folders.` |
| `Firewall & network` | `Firewall & network protection` | `Windows Firewall's own state. Feather AV does not filter traffic.` |
| `App & browser` | `App & browser control` | `SmartScreen is owned by Windows; this page only reports it.` |
| `Settings` | `Settings` | `Start-up, real-time protection and the signature database.` |

**Footer (40px tall, MainColumn only)**

- Left status line: starts at `Ready. Detections are reported, never removed.`; while a scan runs it becomes `Scanning…` and then `Scanning… {elapsed}s` in accent color; after completion it shows the scan summary line (e.g. `Scan finished in {duration} — {n} file(s) ({bytes}), no threats found.`) or `Scan failed.`.
- Right note (right-aligned, muted): `Shadow mode — Defender remains active`.
- 1px rule above the footer from `content_left` to `content_right`.

### 1.2 Home

Vertical stack of cards, top to bottom:

1. **Status hero card** (radius 14) containing a 64px accent-soft icon tile, a 112x28 status pill reading `Shadow mode`, and one of three state variants driven by Defender real-time protection status:

| Defender RTP | Hero icon | Heading | Body |
|---|---|---|---|
| On | shield-check, accent | `You're protected` | `Windows Defender real-time protection is on. Feather AV adds on-demand scans and user-mode quarantine in shadow mode.` |
| Off | alert, danger | `Real-time protection is off` | `Windows Defender real-time protection is off. Turn it on in Windows Security to stay protected between scans.` |
| Unknown | info, warning | `Protection status unavailable` | `Windows did not report real-time protection status. Check Windows Security directly.` |

2. **Three equal-width status tiles** (dot + label + value + one-line detail; no icons, no CTAs):

| Label | Value | Detail |
|---|---|---|
| `Virus & threat protection` | Defender RTP label: `On`, `Off`, or `Unknown` | `Defender real-time status.` |
| `Firewall & network protection` | `All profiles on`, `{n} of 3 profiles on`, or `Status unknown` | `Windows Firewall state.` |
| `App & browser control` | `SmartScreen is on`, `SmartScreen is off`, `Partially on`, or `Status unknown` | `Managed by Windows.` |

3. **Real-time protection card**: eyebrow `Real-time protection`, dot + value from the live watcher (`Watching {folders} folder(s)`, optionally suffixed ` — {n} quarantined` and ` — {n} failed`; `Off - enable it in Settings`; `Starting.`; `Not running`; `Idle - {detail}` / `Idle - see log`; `Needs attention - {note}`; capped at 72 characters with `…`), and the two-line detail: `New and changed files in Desktop, Downloads and Documents are checked after write; matches move to a recoverable quarantine. User-mode only; nothing is deleted.`
4. **Last scan card**: eyebrow `Last scan`; detail is `{at}  {line}`, `{line}`, or `No scan has been run from this window yet.`.

### 1.3 Virus & threat protection

- Field label `Scan target` (small strong, secondary) above a 72px-high scan bar card.
- Inside the card, one row: native EDIT `2001` prefilled with the user profile path (falls back to `C:\`), then `Quick scan` (`2002`, 128x40) and `Scan path` (`2003`, 128x40). **`Quick scan` is the sole primary CTA; `Scan path` is now styled as a secondary button** (raised surface fill, 1px border, primary text) so one viewport never shows two filled accent buttons.
- Below the card, directly on the canvas: checkbox `2004` labeled `Allow scans with an empty signature database (blind coverage test)`; it lets a user run the scanner against an empty database rather than silently refusing or reporting a false clean.
- `Activity log` label, then the native read-only multiline log `2005`. The log starts with a header (`Feather AV {version} — shadow mode`, `Database: {path}`), then the scan job's lines, then a blank line and the summary. Real line formats from `scanjob.rs` and `ui.rs`:
  - `Started: {timestamp}` and `Database: {path} ({n} signature(s))`; when empty, `WARNING: the database is empty; this scan cannot detect malware.`
  - Per target: `== {label}: {path} ==`, then findings: `DETECTED  {path}  {label}  [{digest}]`, `ERROR  {err}`, `SKIPPED  {path}  {reason}`, `TRUNCATED  {path}`, `TRUNCATED  … and {extra} more director(ies)`.
  - Per-target counts: `  {n} file(s), {bytes}, {n} detection(s), {n} error(s), {n} skipped, {n} truncated`.
  - Summary line, one of: `Scan finished in {duration} — {n} file(s) ({bytes}), no threats found.`; `Scan finished in {duration} — {n} file(s) ({bytes}), {n} detection(s). Nothing was removed.`; `Scan incomplete in {duration} — {n} file(s), {n} error(s), {n} skipped, {n} truncated. No detections in what was examined.`; `Blind scan finished in {duration} — {n} file(s) ({bytes}). No signature database: this scan cannot detect malware.`
  - Closing lines: `Nothing was removed. Detections are reported only.` and `Full log: {path}` (or `WARNING: could not write the full log to the data folder.`, or `… {n} line(s) omitted in this window; see the full log.`).
  - Live-watcher lines append to the same log: `Real-time protection: watching {folders} folder(s).`, `Real-time protection resumed.`, `Real-time protection stopped.`, `LIVE QUARANTINED  {path}  {label}  [{digest}] -> {destination}`, `LIVE FAILED  {path}  {label}  [{digest}]  {error}`, `LIVE ERROR  {error}`, `(log trimmed)` after the 200,000-byte cap.
- Input guards surface as modal messages (queued, never inside `wndproc`): `Enter a file or folder to scan.`, `Enter a full path, for example C:\Users\you\Downloads.`, `The path does not exist:\n\n{path}`, `Device paths are not supported. Choose a file or folder path.`, `No quick-scan folders were found. Use "Scan path" instead.`.

### 1.4 Firewall & network protection

- Three equal-width profile cards: `Domain network`, `Private network`, `Public network`. Each shows the status dot, value `On` / `Off` / `Unknown`, and one detail:
  - `Windows Firewall is enabled for this profile.`
  - `Windows Firewall is disabled for this profile.`
  - `Windows did not report this profile.`
- Full-width note card: title `Windows Firewall is the firewall`; body `Feather AV does not filter network traffic and installs no filtering driver. This page reads Windows Firewall's state; use the button below to open the real settings.`
- Secondary button `Open Windows Firewall` (`2010`, 200x40) opens `firewall.cpl`.

### 1.5 App & browser control

- Two equal-width cards: `Check apps and files` (`SmartScreen checks unrecognized apps and files from the web.`) and `Microsoft Edge SmartScreen` (`Web content evaluation in Microsoft Edge.`). Each shows `On` / `Off` / `Unknown` honestly; a missing read is `Unknown` in warning amber, never green.
- Full-width note card: title `App & browser control belongs to Windows Security`; body `Feather AV reports SmartScreen's state and opens the real settings. It cannot block downloads or browser content itself.`
- Secondary button `Open App & browser control` (`2011`, 220x40) opens `windowsdefender://appbrowser`.

### 1.6 Settings

Three stacked cards, fixed heights (128 / 128 / 136), padding 16:

1. **`Start-up`**: `Launch Feather AV in the tray when you sign in.`; checkbox `2006` `Start with Windows` (mirrors the `HKCU\...\Run` value `FeatherAV`).
2. **`Real-time protection`**: `Checks new and changed files in Desktop, Downloads and Documents; matches go to a recoverable quarantine. Nothing is deleted or blocked before execution.`; checkbox `2007` `Real-time protection (Desktop, Downloads, Documents)`.
3. **`Signature database`**: description is `{db.value()} — {db.detail()}` with real states: `Loading...` / `Reading from hashes.txt.`; `{n} signature(s)` / `Loaded from hashes.txt. Changes are re-read before each scan.` (optionally plus `{n} duplicate line(s) ignored.`); `Empty database` / `Add SHA-256 digests to hashes.txt to enable detection.`; `Unavailable` / `Could not read hashes.txt: {error}`. Read-only path field `2008` (mono-small) plus secondary button `Open data folder` (`2009`, 200x40).

---

## 2. PERSON

**Who:** a cautious Windows 10/11 power user or a small-office administrator who already trusts (or is required to keep) Microsoft Defender as the registered antivirus and runs Feather AV in shadow mode alongside it. They are comfortable reading a path, a SHA-256 digest, and an `Unknown` value, and they dislike security tools that overstate what they do.

**When they open the app:**

- After signing in or seeing a tray balloon, to check the device's protection status (Home).
- After downloading something questionable, or when they want an on-demand scan of a specific folder (Virus & threat protection).
- When auditing whether Windows Firewall is on for domain, private, and public networks (Firewall & network protection).
- When checking whether SmartScreen is actually reporting as on (App & browser control).
- When changing only Feather AV's own behavior: start-up, user-mode real-time watcher, or signature database (Settings).

**Concrete decisions each page supports:**

| Page | Decisions supported |
|---|---|
| Home | Is Defender real-time protection actually on, off, or unknown? Is Windows Firewall on across profiles? Is SmartScreen on? Is Feather's live watcher watching folders? When and how did the last scan end? |
| Virus & threat protection | Scan now (`Quick scan`) or scan a named path (`Scan path`); opt into a blind coverage test; read what was matched (path, label, digest) and confirm nothing was removed. |
| Firewall & network protection | Which of the three Windows Firewall profiles are on, off, or unreported; whether to open the real Windows Firewall settings to change policy. |
| App & browser control | Whether apps/files and Edge SmartScreen checks are on, off, or unreported; whether to open Windows Security's App & browser control page. |
| Settings | Should Feather launch at sign-in? Should its user-mode watcher run? Is the signature database loaded, empty, or unavailable; open the data folder to inspect `hashes.txt`. |

**Trust requirement: honest status over reassuring status.** The product's job in shadow mode is to report, not to claim. `Unknown` is never rendered as On or green: `Protection::Unknown` always maps to warning amber `#E7C46C` with the text `Unknown`, mixed aggregates collapse to `Unknown`, and an idle or failed live watcher reports `Idle - …` / `Needs attention - …` as `Unknown` rather than `Watching`. Firewall and Apps state Windows ownership in their subheadings and note cards. `Shadow mode` appears in the window title, sidebar card, and Home pill so the user is never misled about which product is registered with Windows Security.

---

## 3. SPATIAL

### 3.1 Shell

- **Left to right:** fixed 232px sidebar -> 32px gutter -> centered content column -> 32px gutter (or window edge once content hits the 1200px cap). Formulas: `avail = W - 232 - 64`, `content_w = min(1200, avail)`, `content_left = 232 + 32 + (avail - content_w) / 2`, `content_right = content_left + content_w`.
- **Top to bottom (MainColumn):** header starts at y=24 (40x40 icon tile at y=20..60, title at x=`content_left+52`, y=24..52, 28px tall); subtitle at x=`content_left+52`, y=56..74 (18px tall); page canvas starts at y=88; footer is 40px tall at `H-40..H` with `content_bottom = H - 56`.
- **Worked widths:** content spans 264..912 (648 wide) at client W=944, 264..928 (664) at W=960, 264..1048 (784) at W=1080, and 316..1516 (1200) at W=1600.
- **Compact mode:** client H <= 639 (`COMPACT_MAX_H`). Card padding drops 24 -> 16 and card heights use the compact index of `[compact, comfortable]`. The real target is the minimum client ≈ 944 x 601.
- **Sidebar vertical layout:** brand tile 56x56 at (24, 24), wordmark at (72, 24, 224, 44), subtitle at (72, 48, 224, 64). Nav bands start at y=104, 44px hit height each (5 bands end at y=324); visual pill at x=16..216 (200x36, 4px inset), radius 8; icon at x=24 (20px grid, centered in the pill); label at x=48..208; 3px accent rail on the pill's left edge, inset 8px top/bottom. Bottom card at (16, H-80, 216, H-24): 8px accent dot at (32, top+16), `Shadow mode` at (48, top+12), `Defender remains active` at (48, top+32). Sidebar 1px seam at x=232.
- **Header / footer alignment:** header title and subtitle align to `content_left + 52` beside the 40x40 page icon tile. Footer status occupies `content_left .. content_right-280`; the note occupies the last 280px, right-aligned. Footer status is accent while scanning, muted otherwise.

### 3.2 Page arrangements (top -> bottom, full content width unless noted)

| Page | Ordering and placement |
|---|---|
| **Home** | y=88: hero (h 128 compact / 144 comfortable; 64px icon tile at left+24 vertically centered; heading at left+112 top+24; body at left+112 top+60; 112x28 pill at right-24-112 top+24) -> 16px gap -> 3 equal metric tiles (h 104/112; `col3_w = (content_w-32)/3`, 16px gaps, third absorbs remainder; padding 16/24, dot 8px at pad+32, value at pad+26, detail at pad+52) -> 16px gap -> Real-time protection card (h 112/120; label, value row at pad+26, 2-line detail at pad+52) -> 16px gap -> Last scan card (h 56/64; padding 16, label top +8/+12, detail top +30/+34). Stack fits 944x601 with 9px spare. |
| **Virus & threat protection** | Label `Scan target` y=88..106 -> scan bar card y=114..186 (72 high, pad 16) -> checkbox row y=202..234 on the canvas (`min(content_w, 560)` wide, 32 high) -> label `Activity log` y=250..268 -> log y=276..`content_bottom` (fills remaining height: 269 at H=601, 308 at H=640, 388 at H=720). Inside the scan card at y=130 (40 high): path EDIT grows (`content_w - 304`), then `Quick scan` 128x40 at `content_right-280`, then `Scan path` 128x40 at `content_right-144` (8px gap). At `content_w=648`: field 344, quick x=632, scan x=768; at 784: field 480, quick x=768, scan x=904. Tab order 2001 -> 2002 -> 2003 -> 2004 -> 2005. |
| **Firewall & network protection** | y=88: 3 equal profile cards (h 112/120; 88..200 compact, 88..208 comfortable) -> 16px gap -> full-width note card (h 144/152; 216..360 compact, 224..376 comfortable) -> `Open Windows Firewall` 200x40 at (content_left+16, note.bottom-56), bottom-aligned (304..344 compact, 320..360 comfortable). Tab: 2010. |
| **App & browser control** | y=88: 2 equal SmartScreen cards (`col2_w = (content_w-16)/2`, h 112/120) -> 16px gap -> full-width note card (h 144/152) -> `Open App & browser control` 220x40 at (content_left+16, note.bottom-56), bottom-aligned. Tab: 2011. |
| **Settings** | Three stacked cards: tops 88 / 232 / 376, heights 128 / 128 / 136, bottoms 216 / 360 / 512, 16px gaps, pad 16; no height breakpoint. Inside each card: title at card.top+16, description at card.top+40 (32 high), control at card.top+80. Checkbox rows: `Start with Windows` y=168..200, `Real-time protection (Desktop, Downloads, Documents)` y=312..344. DB row y=456..496: read-only path field grows from card.left+16, `Open data folder` 200x40 at `content_right-216` (8px gap). Tab order 2006 -> 2007 -> 2008 -> 2009. |

### 3.3 Layering and paint order

- `App::paint` draws everything into a double-buffered `gfx::BackBuffer` in three phases. (A) Shapes and surfaces: canvas, sidebar, brand/nav/selection pill/rail, bottom card, footer rule, header tile (+ scan-pulse ring and core while scanning), cards, EDIT frames. (B) Icons on one GDI+ graphics, GDI fallback if unavailable. (C) GDI text. Then it blits once (`bb.draw(paint_hdc)`).
- Painted surfaces sit **beneath** native child controls: EDITs 2001/2005/2008 keep their own caret, selection, and scrolling, with the 1px frame drawn 1px outside the EDIT rect and a 2px focus ring 2px outside it; owner-drawn buttons and checkboxes (2002, 2003, 2004, 2006, 2007, 2009, 2010, 2011) are painted by `draw_item` in `WM_DRAWITEM` from `item.rc_item`.
- Page-enter fade + 6px rise offsets painted page content only (including header tile, title, subtitle); sidebar, footer, and the selection pill stay static; native EDITs remain at their final rects above the painted surface. `WM_CTLCOLOREDIT` returns `BG_INPUT` with `TEXT_PRIMARY` for the three EDITs; everything else in the client is painted by the app.

---

## 4. TOKENS

### 4.1 Color (sRGB hex, as shipped)

| Role | Token(s) | Hex |
|---|---|---|
| Surfaces | app / sidebar / card | `#0E1211` / `#0A0D0C` / `#171D1B` |
| Surfaces | cardRaised / cardAlt (alias) | `#1E2523` |
| Surfaces | sunken / input | `#101513` / `#0D1211` |
| Surfaces | hover / pressed / selected | `#1D2422` / `#242C29` / `#1A2A25` |
| Borders | subtle / default / strong | `#1E2523` / `#2A322F` / `#3A4541` |
| Borders | control / focus | `#66726D` / `#8CEBD5` |
| Text | primary / secondary / muted | `#F3F7F5` / `#C3CDC9` / `#9AA7A2` |
| Text | inverse / accent / disabled | `#06120F` / `#59D1C0` / `#7C8883` |
| Accent states | base / hover / pressed | `#59D1C0` / `#74E2D1` / `#43B8A7` |
| Accent states | soft / soft-hover / soft border / focus | `#11332D` / `#164039` / `#2A5C52` / `#8CEBD5` |
| Status | on (success) / off (danger) | `#78D79B` / `#F07A83` |
| Status | unknown (warning) / info | `#E7C46C` / `#7FB9F2` |
| Status tints (optional) | on soft/border, off soft/border, unknown soft/border, info soft/border | `#143227`/`#2C5A45`, `#3A1E23`/`#63343A`, `#342B17`/`#5C4C28`, `#172A3B`/`#2E4C66` |

Status colors are status-only; the single decorative accent is soft teal. Selected nav pill is accent-tinted neutral (`#1A2A25`), not a second accent.

### 4.2 Contrast (from `docs/ui/tokens.json`)

| Pair | Ratio | Minimum | Use |
|---|---|---|---|
| primary on app / card / raised / selected | 17.46 / 15.83 / 14.46 / 13.86 | 4.5 | titles, card values, input text, selected nav |
| secondary on app / card | 11.58 / 10.50 | 4.5 | subtitles, supporting card copy |
| muted on app / card / raised / input | 7.57 / 6.86 / 6.27 / 7.58 | 4.5 | footer status, descriptions, eyebrows, helper text |
| inverse on accent base / hover / pressed | 10.27 / 12.30 / 7.86 | 4.5 | primary button labels |
| accent text on app / card / sidebar | 10.16 / 9.21 / 10.51 | 4.5 | links, active labels, `Shadow mode` pill |
| status on card: on / off / unknown / info | 9.77 / 6.37 / 10.19 / 8.24 | 4.5 | status values and dots |
| disabled on card / app | 4.65 / 5.13 | 4.5 | disabled labels (exempt, kept readable) |
| control border on card / raised / input / app | 3.41 / 3.12 / 3.77 / 3.77 | 3.0 | EDIT, checkbox, focusable field boundaries |
| focus ring on app / sidebar / card / raised / input | 13.44 / 13.91 / 12.18 / 11.13 / 13.46 | 3.0 | keyboard focus ring (>= 11:1 everywhere) |

### 4.3 Typography

- Families: **Segoe UI Variable Display** (display, h1, h2) and **Segoe UI Variable Text** (everything else), fallback **Segoe UI**; **Consolas** for mono. `ui.rs` enables the variable faces only when `%WINDIR%\Fonts\SegoeUIVF.ttf` exists; metrics are identical either way.
- Weights: 400 and 600 only. No synthesized bold or italic.

| Style | px / line | Weight | Used for |
|---|---|---|---|
| display | 28 / 36 | 600 | reserved for one hero status heading per page at most |
| h1 | 24 / 32 | 600 | page title in header |
| h2 | 18 / 26 | 600 | Home hero heading |
| h3 | 15 / 22 | 600 | metric/profile values, sidebar wordmark |
| body / bodyStrong | 14 / 21 | 400 / 600 | primary copy, nav labels, inputs; buttons, selected nav, emphasized values |
| small / smallStrong | 12 / 18 | 400 / 600 | descriptions, subtitles, footer, checkbox labels; eyebrows, status line labels |
| label / caption | 11 / 16 | 600 / 400 | pills and overline labels; fine print |
| mono / monoSmall | 12 / 18 (400), 11 / 16 (400) | 400 | activity log; read-only signature DB path |

### 4.4 Spacing and radii

- Base grid 8px; micro step 4px for text-line gaps and optical insets. Scale: 0, 4, 8, 12, 16, 24, 32, 40, 48, 64, 80.
- Aliases: page-pad 32, section-gap 24, card-gap 16, card-pad 24 (compact 16), row-gap 8, control-gap 12.
- **Radii as rendered in this pass:** checkbox box 4; buttons and inputs 6; nav pill and log frame 8; cards 10 (`CARD_RADIUS`); status hero 14 (`HERO_RADIUS`); pills 999. Brand/header icon tiles use `radii::MD` (8); the 64px hero icon tile and focus ring on checkboxes keep their token radii (16 and 6); nav accent rail radius 2.
- **Documentation drift note:** `docs/ui/tokens.json` currently lists `radii.lg = 12` and `radii.xl = 16` (mirrored as `radii::LG = 12`, `radii::XL = 16` in `apps/fgui/src/theme.rs`), while `docs/ui/layout.md` and the shipped `ui.rs` constants render cards at radius 10 and the hero at radius 14. For this pass `layout.md` + `ui.rs` are the rendered truth; `tokens.json` (and `theme.rs`) were intentionally not modified.

### 4.5 Borders and elevation

- 1px hairline for dividers, sidebar seam, card/control outlines; 1px `border.control` (`#66726D`) on essential control boundaries (EDIT frames, checkbox boxes); 2px `border.focus` (`#8CEBD5`) focus ring outside a 2px offset gap; 3px accent rail on the selected nav pill.
- Flat cards: 1px `border.default` + 4% white top-edge highlight (24px vertical fade inside the rounded path), no shadow layers. Shadows appear only for hover/popup recipes: raised (hovered cards, hovered secondary buttons, segmented thumb) and popover (tray menu, dialogs, dropdowns). At rest the shipped shell draws no drop shadows.

### 4.6 Motion

| Token | ms | Behavior |
|---|---|---|
| press | 80 | pressed fill; indicator scale 0.98 |
| hover / focus | 120 | surface/icon/text color fades; focus-ring opacity (geometry static) |
| toggle | 180 | checkbox check draw-on |
| page enter | 200 | painted page content fades 0 -> 0.92 -> 1 and rises 6 -> 1 -> 0px, easeOutCubic, once |
| nav slide | 220 | selection pill + accent rail travel/scale 0.9 -> 1.0, opacity 0 -> 1, easeOutCubic, once |
| scan pulse | 2400 | infinite while scanning, easeInOutCubic: 2px accent ring alpha 0.16 -> 0.34 -> 0.16, scale 0.94 -> 1.06 -> 0.94; core dot alpha 0.72 -> 1 -> 0.72; no glow |
| frame | 16 | `WM_TIMER` tick driving active transitions/animations |

- Reduced motion is honored via `SPI_GETCLIENTAREAANIMATION` (re-read on `WM_SETTINGCHANGE`): all durations collapse to 0ms, nav and page-enter render their `at = 1.0` rest frames, scan pulse freezes at its 0.5 peak frame (ring visible), and hover/press/focus/toggle changes apply instantly. No parallax, springs, or marquees.

---

## 5. BANS

| Ban | How the shipped UI satisfies it |
|---|---|
| No purple-to-cyan gradients | No decorative gradients anywhere; the only gradient is the 4% white top-edge highlight inside cards (`alpha::HIGHLIGHT`, 24px). |
| No decorative sparkle icons or neon glows | Flat 1.5px line icons on a 20px grid (overrides 1.75 for shield-check/chevrons, 2.0 for check). Scan pulse is a 2px accent ring + 8px core dot, no blur or glow. |
| No generic placeholder copy | Every string is real product/status copy from `ui.rs` / `scanjob.rs` / `status.rs` (see SURFACE). |
| No more than one primary CTA per viewport | Enforced. Virus page: `Quick scan` is the only primary button; `Scan path` is secondary. Home has zero buttons; Firewall, Apps, and Settings contain only secondary buttons. |
| No raw Tailwind `blue-600` / `indigo-600` | Custom Calm Teal palette only; `#7FB9F2` (info) is used for status only, never for actions. |
| No three-equal-column feature-card grids | Home metric tiles and Firewall profile cards are equal-width **status readouts** (status dot + value + one-line/two-line description, no icons, no CTAs), an accepted interpretation, not marketing feature cards. Apps uses two cards; Settings stacks full-width cards. |
| No fake social proof, fake logos, or buzzwords | None present. `Shadow mode` and `Unknown` are honest, literal status labels. |

**Product-specific safety bans**

| Ban | Enforcement |
|---|---|
| Never render `Unknown` as On/green | `Protection::Unknown` maps to `colors::WARNING` (`#E7C46C`) and the label `Unknown`; `aggregate()` returns `Unknown` unless all inputs agree; `live_status_text` returns `Unknown` for `Starting.`, `Idle - …`, and `Needs attention - …`. Status values always pair the color with text. |
| Firewall page never implies Feather filters traffic | Subtitle and note card state `Feather AV does not filter network traffic and installs no filtering driver.` The only action opens `firewall.cpl`. |
| Never auto-disable Defender or tamper protection | Shadow mode only reads Defender/Firewall/SmartScreen state (read-only HKLM probes); nothing in the GUI modifies Defender or tamper protection. |
| Never silently register WSC | The GUI never calls WSC registration. Opt-in registration exists only in the separate `feather-wsc` console helper with UAC, a warning, and a typed confirmation; shadow mode stays the default. |
| No HKLM writes or kernel driver in shadow mode | `settings.rs` writes only under `HKCU` (`Software\FeatherAV`, `...\Run\FeatherAV`); HKLM is queried read-only. No driver is installed or loaded. |
| No silent deletion | Scans report only: `Nothing was removed. Detections are reported only.` and `Nothing was removed.` in the summary; live matches move to a recoverable quarantine (`matches move to a recoverable quarantine`). |
| Checkboxes always mirror real registry state | Toggles call `settings::set_allow_empty` / `set_autostart` / `set_live_enabled` first and update UI state plus `BM_SETCHECK` only on `Ok(())`; on failure they show an error message and leave the checkbox unchanged. |

---

## 6. ARCHITECTURE: Elm shape without iced

The shipped `apps/fgui/src/ui.rs` is already an Elm-style loop in imperative clothing: state lives in one struct, inputs arrive as values, one update path mutates state and queues effects, and the view is a pure function of state.

| Elm concept | Feather AV implementation (`apps/fgui/src/ui.rs`) |
|---|---|
| State | `App` |
| Message | `UiEvent` from workers; Win32 messages; queued `Pending` actions |
| update | `App::poll`, `finish`, `on_live`, `on_db`, `set_page`, start/toggle helpers, `handle_pending` |
| view | `App::paint` (double-buffered shell) + `App::draw_item` (owner-drawn controls) |

**State: `App`**

- Navigation and controls: `page: Page` (Home 0, Virus 1, Firewall 2, Apps 3, Settings 4), `controls: Controls` (11 HWNDs in ID order 2001..2011), `old_procs` for subclassing.
- Animation/control state: `states: [ControlState; 11]` (hover/press/focus/checked plus `*_since` timestamps for 80/120/180ms transitions), `nav_hover`, `animations: Animations` (page enter, nav slide, scan pulse, reduced-motion flag), `anim_timer_on`.
- Data/status: `db: DbState` (`Loading` / `Loaded(DbReport)` / `Failed(String)`), `allow_empty`, `autostart`, `live_enabled`, `live_active`, `live_folders`, `live_detections`, `live_failed`, `live_note`, `live: Option<LiveHandle>`, `status: WindowsStatus` (Defender RTP, three firewall profiles, two SmartScreen flags), `status_refreshed`.
- Scan/UI: `scanning`, `scan_started`, `status_text`, `last_scan`, `last_scan_at`, `last_detections`, `log_bytes`, `pending: Option<Pending>`, `tray_added`, `tray_hint_shown`, `tx`/`rx` mpsc channel, fonts/brushes/GDI+ session.

**Message**

- Worker events over one channel: `UiEvent::ScanDone(Outcome)`, `UiEvent::Live(LiveEvent)`, `UiEvent::DbState(Result<DbReport, String>)` (`events.rs`). Scan, live-watcher, and DB-load work run off the UI thread; all Win32 calls stay on the UI thread.
- Win32 messages in `wndproc`: `WM_SIZE`, `WM_GETMINMAXINFO`, `WM_PAINT`, `WM_CTLCOLOREDIT` / `WM_CTLCOLORSTATIC`, `WM_DRAWITEM`, `WM_COMMAND` (`BN_CLICKED` per control ID, `EN_SETFOCUS` / `EN_KILLFOCUS`), `WM_TIMER` (250ms `poll`, 16ms animation redraw), `WM_SETTINGCHANGE` (re-read reduced motion), `WM_KEYDOWN` / `WM_KEYUP` (Ctrl+1..5), `WM_LBUTTONDOWN` / `WM_MOUSEMOVE` / `WM_MOUSELEAVE` (sidebar nav), `WM_CLOSE` (hide to tray), `WM_DESTROY`, `WM_TRAY`, `WM_PENDING`.
- `control_proc` subclasses buttons/EDITs and feeds `ControlState` hover/press/focus transitions into `redraw`.
- `Pending::{Message { text, caption, kind }, TrayMenu}` queues modal work from `wndproc` via `PostMessageW(WM_PENDING)`.

**update**

- `App::poll(now)` drains `rx` (`ScanDone` -> `finish`, `Live` -> `on_live`, `DbState` -> `on_db`), updates the elapsed-seconds scanning status, refreshes `WindowsStatus::read()` every 5s, and advances the animation timer.
- `finish` appends outcome lines and summary to the log, updates `last_scan*` and footer status, refreshes the DB, and fires a tray balloon on detections; `on_live` updates live counters/notes, appends log lines, and fires balloons; `on_db` swaps `DbState`.
- `set_page` flips `page`, starts the page-enter/nav-slide animations, applies page visibility, re-lays out controls, and invalidates. Scan helpers (`start_quick_scan`, `start_path_scan`, `begin_scan_targets`) validate input, persist the empty-DB opt-in, switch to the Virus page, clear/append the log header, spawn the worker, and toggle scanning state; toggle helpers persist settings first and update checkboxes/state only on success.
- `handle_pending` runs in the message loop after `DispatchMessageW` returns, so `MessageBoxW` and `TrackPopupMenu` never run inside `wndproc` (no nested modal loop aliasing `&mut App`).

**view**

- `App::paint` reads `App` state and renders the shell, cards, icons, and text into a double-buffered `gfx::BackBuffer` via `gfx::Painter`, then blits once. Geometry comes from pure functions `shell_metrics`, `home_rects`, `virus_rects`, `firewall_rects`, `apps_rects`, `settings_rects`, `nav_band`, `nav_visual`.
- `App::draw_item` renders owner-drawn buttons and checkboxes from `DrawItemStruct` (primary vs secondary button branch keyed by control index: index 1 = `Quick scan` primary, index 2 = `Scan path` now secondary; 8/9/10 secondary).
- Native EDITs own their caret, selection, and scroll state; they are moved with `MoveWindow` and synced with `WM_SETFONT`, `EM_SETMARGINS`, and `WM_CTLCOLOREDIT`. iced's widget-tree diffing is replaced by native controls + explicit `invalidate` / `redraw` and `MoveWindow`; only dirty windows repaint.

**Decision: iced is not adopted for this pass**

- iced would add an external dependency tree and GPU/wgpu-era runtime assumptions to a crate that currently adds no new crates and ships a small release executable (~660 KB).
- It would replace the Win32/GDI shell, custom-painted chrome, owner-drawn buttons, and native EDIT controls rather than restyle them.
- It would break the verified smoke contract: window class `FeatherAvMainWindow`, native EDIT children, and control IDs 2001..2011 in the documented order and tab order.
- iced remains a possible future option only if that compatibility contract is explicitly renegotiated; until then the Elm shape is preserved inside Win32/GDI as described above.
