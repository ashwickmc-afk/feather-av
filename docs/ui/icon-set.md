# Feather AV icon set

Stroke icons drawn on a 20 × 20 grid, matching `icons` in `docs/ui/tokens.json` and the metrics in `theme::icons` (`apps/fgui/src/theme.rs`). The geometry below is generated from `tokens.json`; that JSON is the source of truth if the two ever differ.

## Drawing rules

| Property | Rule |
|---|---|
| Grid | 20 × 20, origin top-left, live area 16 × 16 (2px padding on every side). Keep strokes inside 2.0-18.0 where possible; round caps may reach 1.25-18.75. |
| Stroke | 1.5px at 20px, round caps, round joins, centred on the path. Never fill a stroke path. |
| Rendering sizes | 16px (`icons::SIZE_SM`), 20px (`icons::SIZE_MD`, default), 24px (`icons::SIZE_LG`). |
| Scaling | `scale = size / 20`; multiply every coordinate and ellipse/rect/radius, and set pen width to `strokePx(20) × scale`. |
| Stroke at 16px | 1.2px default (`theme::icons::STROKE_SM`); `check` 1.6px; `shieldCheck` and chevrons 1.4px. |
| Stroke at 24px | 1.8px default (`theme::icons::STROKE_LG`); `check` 2.4px; `shieldCheck` and chevrons 2.1px. |
| Overrides at 20px | `check` 2.0px, `shieldCheck` 1.75px, `chevronRight` 1.75px, `chevronDown` 1.75px. Everything else 1.5px. |
| Line caps / joins | GDI+ `LineCapRound` / `LineJoinRound`. |
| Fill rule | Non-zero for closed strokes; solid circles in the icon color for `fills`; knobs and dots are drawn after strokes. |

### Drawing order

1. **Strokes and stroke shapes**: path strokes, `ellipses` (stroked circles/ellipses), `roundedRects` (stroked rounded rectangles). All in the icon color at the icon's scaled stroke width.
2. **`fills`**: solid circles in the icon color (the radar blip, the alert exclamation dot, the info dot).
3. **`knobs`**: circles filled with the **surface color behind the icon** (`BG_SIDEBAR` on the sidebar, `BG_CARD` on cards, `BG_CARD_RAISED` on raised surfaces), then stroked in the icon color. A knob is a cut-out: it masks the line underneath it, which is how the slider tracks read as broken by their handles.

### Path syntax

Coordinates are absolute on the 20 × 20 grid.

| Token | Meaning |
|---|---|
| `M x y` | Move to `(x, y)` without drawing. Starts a new subpath. |
| `L x y` | Line to `(x, y)`. |
| `H x` | Horizontal line to `x` at the current `y`. |
| `V y` | Vertical line to `y` at the current `x`. |
| `C x1 y1 x2 y2 x y` | Cubic Bézier from the current point with two control points. |
| `Z` | Close the current subpath back to its `M` point. |

`ellipses` and `fills` are `{cx, cy, rx, ry}` (circles have `rx = ry`); `fills` may use `r`. `knobs` are `{cx, cy, r}`. `roundedRects` are `{x, y, width, height, radius}`.

### Color

| State | Token | Hex |
|---|---|---|
| Default (unselected nav, card icons, buttons) | `colors::TEXT_MUTED` | `#9AA7A2` |
| Hover | `colors::TEXT_PRIMARY` | `#F3F7F5` |
| Selected / active (nav selection, pressed accent) | `colors::ACCENT` | `#59D1C0` |
| On-card emphasis (card title icons, hero marks) | `colors::TEXT_SECONDARY` | `#C3CDC9` |
| Status icons (`alert`, `info`, `shieldCheck` when on-screen status) | `colors::SUCCESS`, `colors::DANGER`, `colors::WARNING`, `colors::INFO` | `#78D79B`, `#F07A83`, `#E7C46C`, `#7FB9F2` |

Disabled controls show their icon at `colors::TEXT_DISABLED` (`#7C8883`). Never introduce another icon hue: icons are neutral or carry the single accent, except status icons which match their adjacent status text.

## GDI+ implementation

```text
Graphics.ScaleTransform(size / 20.0, size / 20.0)   // or pre-multiply coordinates
Pen: color = argb_from_colorref(icon_color), width = stroke20 * size / 20.0
     LineCap = Round, LineJoin = Round, Alignment = Center
Strokes: DrawPath for M/L/H/V/C/Z paths (build a GraphicsPath),
         DrawEllipse for ellipses, GraphicsPath (4 arcs + lines) + DrawPath for roundedRects
Fills:   FillEllipse with a SolidBrush in the icon color
Knobs:   FillEllipse with the surface brush, then DrawEllipse with the icon pen
```

Set `SmoothingModeAntiAlias` and `PixelOffsetModeHighQuality` before drawing. GDI+ has no single `DrawRoundedRect` call: add four quarter-circle arcs of radius `r` joined by straight lines to a `GraphicsPath`, then call `Graphics.DrawPath`. Because the pen width is computed explicitly per size, the scale transform scales geometry only.

## GDI fallback

`win32.rs` exposes GDI only today. When drawing without GDI+:

- Round every scaled coordinate and the pen width to integers: `x = round(x20 * size / 20)`.
- Pen width: 1px at 16px (`icons::FALLBACK_STROKE_SM`), 2px at 20px and 24px (`icons::FALLBACK_STROKE_MD_LG`). Override glyphs (`check`, `shieldCheck`, `chevronRight`, `chevronDown`) use 2px at every size so their shapes survive integer rounding.
- Circles and ellipses use `Ellipse`; closed paths that need a fill use `Polygon`; open paths use `Polyline` with `PS_SOLID` pens (GDI has no round caps, so accept butt ends; these are fallbacks).
- Draw in the same order: strokes/ellipses/rounded rects, then `fills`, then `knobs` (knob fill with the surface brush, then outline).
- Prefer GDI+ whenever it is available; the GDI path is for bootstrapping and emergency fallback.

## Icon index

| Icon | Label | Primary use | Stroke @ 20 |
|---|---|---|---|
| `home` | Home | Sidebar Home item, Home page header. | 1.5px |
| `shield` | Shield | Brand mark, protection hero, Defender status. | 1.5px |
| `shieldCheck` | Shield check | Protected / on status in hero and status cards. | 1.75px (override) |
| `scan` | Scan / radar | Virus & threat page, Quick scan button, scanning activity indicator. | 1.5px |
| `firewall` | Firewall / network | Firewall & network page and Home firewall card. | 1.5px |
| `apps` | Apps / grid | App & browser control page and Home SmartScreen card. | 1.5px |
| `settings` | Settings / sliders | Sidebar Settings item, Settings page header. | 1.5px |
| `search` | Search | Path target field leading glyph; scan path actions. | 1.5px |
| `check` | Check | Checked checkbox glyph and success confirmation. | 2px (override) |
| `alert` | Alert | Warning/unknown status, failed database, attention callouts. | 1.5px |
| `chevronRight` | Chevron right | Disclosure / 'open' affordance on rows and buttons. | 1.75px (override) |
| `chevronDown` | Chevron down | Expandable settings rows and dropdown affordance. | 1.75px (override) |
| `arrowRight` | Arrow right | Forward action, 'Open Windows Firewall' style buttons. | 1.5px |
| `database` | Database | Signature database card in Settings. | 1.5px |
| `folder` | Folder | Open data folder button, path fields. | 1.5px |
| `externalLink` | External link | Buttons that open Windows Security, Windows Firewall or the data folder outside the app. | 1.5px |
| `info` | Info | Read-only explanatory notes on Firewall and Apps pages. | 1.5px |

## Geometry

Every coordinate is on the 20 × 20 grid. Paths listed under **Strokes** are drawn with round caps and joins.

### `home`: Home

*Sidebar Home item, Home page header.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M2.75 9.6 L10 3.25 L17.25 9.6
M4.75 8.5 V15.5 C4.75 16.1 5.2 16.6 5.8 16.6 H14.2 C14.8 16.6 15.25 16.1 15.25 15.5 V8.5
M8.25 16.6 V12.5 H11.75 V16.6
```


### `shield`: Shield

*Brand mark, protection hero, Defender status.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M10 2.75 L16.25 5.1 V9.5 C16.25 13.35 13.7 16.05 10 17.25 C6.3 16.05 3.75 13.35 3.75 9.5 V5.1 Z
```


### `shieldCheck`: Shield check

*Protected / on status in hero and status cards.*  
Stroke: **1.75px @ 20 (override)**

**Strokes**

```text
M10 2.75 L16.25 5.1 V9.5 C16.25 13.35 13.7 16.05 10 17.25 C6.3 16.05 3.75 13.35 3.75 9.5 V5.1 Z
M7.1 10.05 L9.2 12.15 L13.05 8.0
```


### `scan`: Scan / radar

*Virus & threat page, Quick scan button, scanning activity indicator.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M10 10 L14.77 5.23
```

**Ellipses (stroked)**

```text
center (10, 10)  rx 6.75  ry 6.75
center (10, 10)  rx 2.4  ry 2.4
```

**Fills (solid circles)**

```text
center (14.32, 11.57)  r 0.9
```


### `firewall`: Firewall / network

*Firewall & network page and Home firewall card.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M6.6 5.0 H13.4
M5.51 6.84 L8.99 13.16
M14.49 6.84 L11.01 13.16
```

**Ellipses (stroked)**

```text
center (4.5, 5)  rx 2.1  ry 2.1
center (15.5, 5)  rx 2.1  ry 2.1
center (10, 15)  rx 2.1  ry 2.1
```


### `apps`: Apps / grid

*App & browser control page and Home SmartScreen card.*  
Stroke: **1.5px @ 20 (default)**

**Rounded rectangles (stroked)**

```text
x 2.75  y 2.75  w 6.5  h 6.5  r 1.75
x 10.75  y 2.75  w 6.5  h 6.5  r 1.75
x 2.75  y 10.75  w 6.5  h 6.5  r 1.75
x 10.75  y 10.75  w 6.5  h 6.5  r 1.75
```


### `settings`: Settings / sliders

*Sidebar Settings item, Settings page header.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M2.75 5.5 H17.25
M2.75 10 H17.25
M2.75 14.5 H17.25
```

**Knobs (surface-filled circle, then stroked)**

```text
center (13, 5.5)  r 1.9
center (7, 10)  r 1.9
center (14.5, 14.5)  r 1.9
```


### `search`: Search

*Path target field leading glyph; scan path actions.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M12.42 12.42 L16.9 16.9
```

**Ellipses (stroked)**

```text
center (8.75, 8.75)  rx 5  ry 5
```


### `check`: Check

*Checked checkbox glyph and success confirmation.*  
Stroke: **2px @ 20 (override)**

**Strokes**

```text
M4.25 10.4 L8.2 14.35 L15.9 5.9
```


### `alert`: Alert

*Warning/unknown status, failed database, attention callouts.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M10 3.25 L17.3 16.1 C17.65 16.7 17.25 17.3 16.55 17.3 H3.45 C2.75 17.3 2.35 16.7 2.7 16.1 Z
M10 8.1 V12.2
```

**Fills (solid circles)**

```text
center (10, 14.5)  r 0.95
```


### `chevronRight`: Chevron right

*Disclosure / 'open' affordance on rows and buttons.*  
Stroke: **1.75px @ 20 (override)**

**Strokes**

```text
M7.75 4.75 L13 10 L7.75 15.25
```


### `chevronDown`: Chevron down

*Expandable settings rows and dropdown affordance.*  
Stroke: **1.75px @ 20 (override)**

**Strokes**

```text
M4.75 7.75 L10 13 L15.25 7.75
```


### `arrowRight`: Arrow right

*Forward action, 'Open Windows Firewall' style buttons.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M3.25 10 H16.25
M12.1 5.85 L16.25 10 L12.1 14.15
```


### `database`: Database

*Signature database card in Settings.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M3.75 5.25 V14.75 C3.75 16.13 6.55 17.25 10 17.25 C13.45 17.25 16.25 16.13 16.25 14.75 V5.25
M3.75 10 C3.75 11.38 6.55 12.5 10 12.5 C13.45 12.5 16.25 11.38 16.25 10
```

**Ellipses (stroked)**

```text
center (10, 5.25)  rx 6.25  ry 2.5
```


### `folder`: Folder

*Open data folder button, path fields.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M2.75 5.75 C2.75 4.92 3.42 4.25 4.25 4.25 H7.6 C7.98 4.25 8.34 4.4 8.61 4.67 L10.05 6.1 H15.75 C16.58 6.1 17.25 6.77 17.25 7.6 V14.25 C17.25 15.08 16.58 15.75 15.75 15.75 H4.25 C3.42 15.75 2.75 15.08 2.75 14.25 Z
```


### `externalLink`: External link

*Buttons that open Windows Security, Windows Firewall or the data folder outside the app.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M9.5 4.25 H4.75 C3.78 4.25 3.0 5.03 3.0 6.0 V15.25 C3.0 16.22 3.78 17.0 4.75 17.0 H14.0 C14.97 17.0 15.75 16.22 15.75 15.25 V10.5
M11.25 3.25 H16.75 V8.75
M16.75 3.25 L10.25 9.75
```


### `info`: Info

*Read-only explanatory notes on Firewall and Apps pages.*  
Stroke: **1.5px @ 20 (default)**

**Strokes**

```text
M10 9.25 V13.75
```

**Ellipses (stroked)**

```text
center (10, 10)  rx 6.75  ry 6.75
```

**Fills (solid circles)**

```text
center (10, 6.55)  r 0.95
```

## Usage notes

- **Sidebar navigation** uses `home`, `shield`, `scan`, `firewall`, `apps`, `settings` at 20px: `TEXT_MUTED` at rest, `TEXT_PRIMARY` on hover, `ACCENT` when selected. The selected item also carries the 2px `ACCENT` indicator bar (`borders::NAV_INDICATOR`), so the selected state never depends on color alone.
- **Page header marks** use the page's icon at 24px in `ACCENT` inside a 40px `ACCENT_SOFT` rounded tile (radius `radii::SM` or `radii::MD`), one per page at most.
- **Buttons**: 20px for default buttons, 16px for compact buttons and inline "open" affordances (`chevronRight`, `externalLink`). Keep a minimum 8px gap (`space::ROW_GAP`) between an icon and its label.
- **Card title icons** use `TEXT_SECONDARY` at 20px; in metric cards the icon sits in a 32px `BG_CARD_RAISED` rounded tile (radius `radii::SM`).
- **Checkbox**: 16px rounded box (4px radius, `BORDER_CONTROL` outline, `BG_INPUT` fill), checked state filled `ACCENT` with the `check` glyph at 16px in `TEXT_INVERSE` (`#06120F`, 10.27:1 on accent).
- **Status rows**: `alert` at 16px in the status color beside the status text; `shieldCheck` at 20px in the hero. Status icons always appear with a text label and the status dot, never alone.
- **`knobs`** must be filled with the actual surface behind the icon, not a hard-coded color; pass the surface `COLORREF` alongside the icon color.
- Do not add a drop shadow, outline, badge dot, or second color to an icon. At rest an icon is a single flat stroke color.
