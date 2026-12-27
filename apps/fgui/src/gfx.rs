//! Double-buffered presentation, GDI+/GDI drawing primitives and motion state
//! for the Feather AV desktop UI.
//!
//! The painter prefers GDI+ (anti-aliased rounded rectangles, circles, alpha,
//! gradients) when a [`GdiplusSession`] is supplied by the caller and falls
//! back to plain GDI drawing when GDI+ is unavailable. Motion timing and
//! keyframes come exclusively from [`crate::theme::motion`].

use std::ffi::c_void;
use std::time::Instant;

use crate::theme;
use crate::win32::*;

/// `(HGDIOBJ)-1`: returned by `SelectObject` when it fails.
const HGDI_ERROR: *mut c_void = -1isize as *mut c_void;

// ---------------------------------------------------------------------------
// Back buffer
// ---------------------------------------------------------------------------

/// Off-screen device context holding one bitmap for flicker-free painting.
pub struct BackBuffer {
    dc: Hdc,
    bitmap: *mut c_void,
    old: *mut c_void,
    width: i32,
    height: i32,
}

impl BackBuffer {
    /// Create a compatible DC and bitmap. Returns `None` (without leaking
    /// anything) when the target is null, the size is non-positive, or any GDI
    /// call fails.
    pub fn new(target: Hdc, width: i32, height: i32) -> Option<Self> {
        if target.is_null() || width <= 0 || height <= 0 {
            return None;
        }
        unsafe {
            let dc = CreateCompatibleDC(target);
            if dc.is_null() {
                return None;
            }
            let bitmap = CreateCompatibleBitmap(target, width, height);
            if bitmap.is_null() {
                DeleteDC(dc);
                return None;
            }
            let old = SelectObject(dc, bitmap);
            if old.is_null() || old == HGDI_ERROR {
                DeleteObject(bitmap);
                DeleteDC(dc);
                return None;
            }
            Some(Self {
                dc,
                bitmap,
                old,
                width,
                height,
            })
        }
    }

    /// The memory DC to paint into.
    pub fn hdc(&self) -> Hdc {
        self.dc
    }

    /// Copy the whole buffer onto `target` with `SRCCOPY`.
    pub fn draw(&mut self, target: Hdc) {
        if target.is_null() || self.dc.is_null() || self.width <= 0 || self.height <= 0 {
            return;
        }
        unsafe {
            BitBlt(
                target,
                0,
                0,
                self.width,
                self.height,
                self.dc,
                0,
                0,
                SRCCOPY,
            );
        }
    }
}

impl Drop for BackBuffer {
    fn drop(&mut self) {
        unsafe {
            if !self.dc.is_null() {
                if !self.old.is_null() && self.old != HGDI_ERROR {
                    SelectObject(self.dc, self.old);
                }
                if !self.bitmap.is_null() {
                    DeleteObject(self.bitmap);
                }
                DeleteDC(self.dc);
            } else if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
        }
        self.dc = std::ptr::null_mut();
        self.bitmap = std::ptr::null_mut();
        self.old = std::ptr::null_mut();
    }
}

// ---------------------------------------------------------------------------
// Color conversion
// ---------------------------------------------------------------------------

/// Convert a Win32 `COLORREF` (`0x00BBGGRR`) plus an alpha byte into a GDI+
/// `ARGB` value (`0xAARRGGBB`). Opaque colors go through the theme helper.
fn argb_color(colorref: u32, alpha: u8) -> u32 {
    if alpha == theme::alpha::OPAQUE {
        return theme::argb_from_colorref(colorref);
    }
    let red = (colorref & 0xFF) as u8;
    let green = ((colorref >> 8) & 0xFF) as u8;
    let blue = ((colorref >> 16) & 0xFF) as u8;
    theme::argb(alpha, red, green, blue)
}

/// Positive width/height for a rect, clamped so non-positive rects draw
/// nothing and extreme coordinates cannot overflow.
fn rect_size(rect: Rect) -> (i32, i32) {
    let width = rect.right.saturating_sub(rect.left).max(0);
    let height = rect.bottom.saturating_sub(rect.top).max(0);
    (width, height)
}

/// Corner radius clamped to half the rect's width and height.
fn clamp_radius(width: i32, height: i32, radius: i32) -> i32 {
    radius.max(0).min(width / 2).min(height / 2)
}

/// Select a GDI object into `dc`, returning the previous object when the
/// selection succeeded.
unsafe fn gdi_select(dc: Hdc, object: *mut c_void) -> Option<*mut c_void> {
    if dc.is_null() || object.is_null() {
        return None;
    }
    let old = SelectObject(dc, object);
    if old.is_null() || old == HGDI_ERROR {
        None
    } else {
        Some(old)
    }
}

/// Restore a previously selected GDI object if the selection succeeded.
unsafe fn gdi_restore(dc: Hdc, old: Option<*mut c_void>) {
    if let Some(old) = old {
        if !dc.is_null() && !old.is_null() {
            SelectObject(dc, old);
        }
    }
}

/// Round `value` to the nearest integer, saturating to the `i32` range.
fn round_to_i32(value: f64) -> i32 {
    if value.is_nan() {
        return 0;
    }
    value
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
}

// ---------------------------------------------------------------------------
// Painter
// ---------------------------------------------------------------------------

/// A drawing surface bound to one device context. Uses GDI+ when a session
/// was provided at construction (and creating a graphics object from the HDC
/// succeeded); otherwise every call is served by the GDI fallback.
pub struct Painter {
    session: *const GdiplusSession,
    graphics: *mut c_void,
    hdc: Hdc,
    gdiplus_ok: bool,
}

impl Painter {
    /// Bind a painter to `hdc`. With `Some(session)` the painter creates a
    /// GDI+ graphics object and switches on high-quality rendering; on any
    /// failure (or `None`) it draws through GDI.
    pub fn new(session: Option<&GdiplusSession>, hdc: Hdc) -> Self {
        let mut painter = Self {
            session: std::ptr::null(),
            graphics: std::ptr::null_mut(),
            hdc,
            gdiplus_ok: false,
        };
        if let Some(session) = session {
            if !hdc.is_null() {
                if let Some(graphics) = session.graphics_from_hdc(hdc) {
                    session.set_quality(graphics);
                    painter.session = session as *const GdiplusSession;
                    painter.graphics = graphics;
                    painter.gdiplus_ok = true;
                }
            }
        }
        painter
    }

    /// True when drawing calls go through GDI+.
    pub fn has_gdiplus(&self) -> bool {
        self.gdiplus_ok && !self.graphics.is_null()
    }

    /// Release the GDI+ graphics object. Safe no-op in GDI fallback mode.
    pub fn finish(mut self) {
        self.release();
    }

    /// The active GDI+ session, if GDI+ rendering is enabled.
    fn gdi_plus(&self) -> Option<&GdiplusSession> {
        if !self.has_gdiplus() || self.session.is_null() {
            return None;
        }
        Some(unsafe { &*self.session })
    }

    /// Delete the graphics object exactly once.
    fn release(&mut self) {
        if !self.graphics.is_null() {
            if let Some(session) = self.gdi_plus() {
                session.delete_graphics(self.graphics);
            }
            self.graphics = std::ptr::null_mut();
        }
        self.gdiplus_ok = false;
        self.session = std::ptr::null();
    }

    // ----- GDI+ path helpers (all cleanup happens before returning) -----

    /// Append a closed rounded-rectangle figure to `path`: four quarter arcs
    /// (diameter `2 * radius`) joined by straight edges, plus a closing edge.
    /// With `radius <= 0` the figure is a plain closed rectangle built from
    /// four line segments.
    fn add_round_rect(&self, session: &GdiplusSession, path: GdipPath, rect: Rect, radius: i32) {
        let (width, height) = rect_size(rect);
        let r = clamp_radius(width, height, radius);
        let left = rect.left as f32;
        let top = rect.top as f32;
        let right = rect.left.saturating_add(width) as f32;
        let bottom = rect.top.saturating_add(height) as f32;
        if r <= 0 {
            session.path_add_line(path, left, top, right, top);
            session.path_add_line(path, right, top, right, bottom);
            session.path_add_line(path, right, bottom, left, bottom);
            session.path_add_line(path, left, bottom, left, top);
            session.path_close(path);
            return;
        }
        let r = r as f32;
        let d = r * 2.0;
        session.path_add_arc(path, left, top, d, d, 180.0, 90.0);
        session.path_add_arc(path, right - d, top, d, d, 270.0, 90.0);
        session.path_add_arc(path, right - d, bottom - d, d, d, 0.0, 90.0);
        session.path_add_arc(path, left, bottom - d, d, d, 90.0, 90.0);
        session.path_close(path);
    }

    // ----- GDI fallback primitives -----

    fn gdi_fill_rect(&self, rect: Rect, colorref: u32) {
        let (width, height) = rect_size(rect);
        if self.hdc.is_null() || width <= 0 || height <= 0 {
            return;
        }
        unsafe {
            let brush = CreateSolidBrush(colorref);
            if brush.is_null() {
                return;
            }
            FillRect(self.hdc, &rect, brush);
            DeleteObject(brush);
        }
    }

    fn gdi_fill_round_rect(&self, rect: Rect, radius: i32, colorref: u32) {
        let (width, height) = rect_size(rect);
        if self.hdc.is_null() || width <= 0 || height <= 0 {
            return;
        }
        let r = clamp_radius(width, height, radius);
        if r <= 0 {
            self.gdi_fill_rect(rect, colorref);
            return;
        }
        let left = rect.left;
        let top = rect.top;
        let right = left.saturating_add(width);
        let bottom = top.saturating_add(height);
        let d = r.saturating_mul(2);
        unsafe {
            let brush = CreateSolidBrush(colorref);
            if brush.is_null() {
                return;
            }
            let null_pen = GetStockObject(NULL_PEN);
            let old_brush = gdi_select(self.hdc, brush);
            let old_pen = if null_pen.is_null() {
                None
            } else {
                gdi_select(self.hdc, null_pen)
            };
            if old_brush.is_some() {
                RoundRect(self.hdc, left, top, right, bottom, d, d);
            }
            gdi_restore(self.hdc, old_pen);
            gdi_restore(self.hdc, old_brush);
            DeleteObject(brush);
        }
    }

    fn gdi_stroke_round_rect(&self, rect: Rect, radius: i32, colorref: u32, width: i32) {
        let (w, h) = rect_size(rect);
        if self.hdc.is_null() || w <= 0 || h <= 0 {
            return;
        }
        let r = clamp_radius(w, h, radius);
        let left = rect.left;
        let top = rect.top;
        let right = left.saturating_add(w);
        let bottom = top.saturating_add(h);
        let d = r.saturating_mul(2);
        unsafe {
            let pen = CreatePen(PS_SOLID, width.max(1), colorref);
            if pen.is_null() {
                return;
            }
            let null_brush = GetStockObject(NULL_BRUSH);
            let old_pen = gdi_select(self.hdc, pen);
            let old_brush = if null_brush.is_null() {
                None
            } else {
                gdi_select(self.hdc, null_brush)
            };
            if old_pen.is_some() {
                RoundRect(self.hdc, left, top, right, bottom, d, d);
            }
            gdi_restore(self.hdc, old_brush);
            gdi_restore(self.hdc, old_pen);
            DeleteObject(pen);
        }
    }

    fn gdi_fill_circle(&self, cx: i32, cy: i32, diameter: i32, colorref: u32) {
        if diameter <= 0 || self.hdc.is_null() {
            return;
        }
        let left = cx.saturating_sub(diameter / 2);
        let top = cy.saturating_sub(diameter / 2);
        let right = left.saturating_add(diameter);
        let bottom = top.saturating_add(diameter);
        unsafe {
            let brush = CreateSolidBrush(colorref);
            if brush.is_null() {
                return;
            }
            let null_pen = GetStockObject(NULL_PEN);
            let old_brush = gdi_select(self.hdc, brush);
            let old_pen = if null_pen.is_null() {
                None
            } else {
                gdi_select(self.hdc, null_pen)
            };
            if old_brush.is_some() {
                Ellipse(self.hdc, left, top, right, bottom);
            }
            gdi_restore(self.hdc, old_pen);
            gdi_restore(self.hdc, old_brush);
            DeleteObject(brush);
        }
    }

    fn gdi_stroke_circle(&self, cx: i32, cy: i32, diameter: i32, colorref: u32, pen_width: i32) {
        if diameter <= 0 || self.hdc.is_null() {
            return;
        }
        let left = cx.saturating_sub(diameter / 2);
        let top = cy.saturating_sub(diameter / 2);
        let right = left.saturating_add(diameter);
        let bottom = top.saturating_add(diameter);
        unsafe {
            let pen = CreatePen(PS_SOLID, pen_width.max(1), colorref);
            if pen.is_null() {
                return;
            }
            let null_brush = GetStockObject(NULL_BRUSH);
            let old_pen = gdi_select(self.hdc, pen);
            let old_brush = if null_brush.is_null() {
                None
            } else {
                gdi_select(self.hdc, null_brush)
            };
            if old_pen.is_some() {
                Ellipse(self.hdc, left, top, right, bottom);
            }
            gdi_restore(self.hdc, old_brush);
            gdi_restore(self.hdc, old_pen);
            DeleteObject(pen);
        }
    }

    fn gdi_polyline(&self, points: &[Point], colorref: u32, width: i32) {
        if self.hdc.is_null() || points.len() < 2 {
            return;
        }
        let Some(first) = points.first() else {
            return;
        };
        unsafe {
            let pen = CreatePen(PS_SOLID, width.max(1), colorref);
            if pen.is_null() {
                return;
            }
            let old_pen = gdi_select(self.hdc, pen);
            if old_pen.is_some() {
                MoveToEx(self.hdc, first.x, first.y, std::ptr::null_mut());
                for point in points.iter().skip(1) {
                    LineTo(self.hdc, point.x, point.y);
                }
            }
            gdi_restore(self.hdc, old_pen);
            DeleteObject(pen);
        }
    }

    // ----- Public drawing API -----

    /// Fill an axis-aligned rectangle.
    pub fn fill_rect(&mut self, rect: Rect, colorref: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        let (width, height) = rect_size(rect);
        if width <= 0 || height <= 0 {
            return;
        }
        if let Some(session) = self.gdi_plus() {
            let Some(brush) = session.solid_brush(argb_color(colorref, alpha)) else {
                return;
            };
            session.fill_rect(
                self.graphics,
                brush,
                rect.left as f32,
                rect.top as f32,
                width as f32,
                height as f32,
            );
            session.delete_brush(brush);
            return;
        }
        self.gdi_fill_rect(rect, colorref);
    }

    /// Fill a rounded rectangle. `radius <= 0` fills a plain rectangle; the
    /// radius is clamped to half the width and height.
    pub fn fill_round_rect(&mut self, rect: Rect, radius: i32, colorref: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        let (width, height) = rect_size(rect);
        if width <= 0 || height <= 0 {
            return;
        }
        let clamped = clamp_radius(width, height, radius);
        if clamped <= 0 {
            self.fill_rect(rect, colorref, alpha);
            return;
        }
        if let Some(session) = self.gdi_plus() {
            let Some(path) = session.path() else {
                return;
            };
            let Some(brush) = session.solid_brush(argb_color(colorref, alpha)) else {
                session.delete_path(path);
                return;
            };
            self.add_round_rect(session, path, rect, clamped);
            session.fill_path(self.graphics, brush, path);
            session.delete_brush(brush);
            session.delete_path(path);
            return;
        }
        self.gdi_fill_round_rect(rect, clamped, colorref);
    }

    /// Stroke a rounded rectangle outline with the given pen width.
    pub fn stroke_round_rect(
        &mut self,
        rect: Rect,
        radius: i32,
        colorref: u32,
        width: i32,
        alpha: u8,
    ) {
        if alpha == 0 {
            return;
        }
        let (w, h) = rect_size(rect);
        if w <= 0 || h <= 0 {
            return;
        }
        let pen_width = width.max(1);
        let clamped = clamp_radius(w, h, radius);
        if let Some(session) = self.gdi_plus() {
            let Some(path) = session.path() else {
                return;
            };
            let Some(pen) = session.pen(argb_color(colorref, alpha), pen_width as f32) else {
                session.delete_path(path);
                return;
            };
            self.add_round_rect(session, path, rect, clamped);
            session.draw_path(self.graphics, pen, path);
            session.delete_pen(pen);
            session.delete_path(path);
            return;
        }
        self.gdi_stroke_round_rect(rect, clamped, colorref, pen_width);
    }

    /// Fill a rounded rectangle with a vertical linear gradient from `top` at
    /// the top edge to `bottom` at the bottom edge. The GDI fallback fills a
    /// solid shape with `top`.
    pub fn fill_round_rect_v(&mut self, rect: Rect, radius: i32, top: u32, bottom: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        let (width, height) = rect_size(rect);
        if width <= 0 || height <= 0 {
            return;
        }
        let clamped = clamp_radius(width, height, radius);
        if let Some(session) = self.gdi_plus() {
            let Some(path) = session.path() else {
                return;
            };
            self.add_round_rect(session, path, rect, clamped);
            let x = rect.left as f32;
            let y1 = rect.top as f32;
            let y2 = rect.top.saturating_add(height) as f32;
            let gradient = session.linear_gradient_brush(
                x,
                y1,
                x,
                y2,
                argb_color(top, alpha),
                argb_color(bottom, alpha),
            );
            let brush = match gradient {
                Some(brush) => Some(brush),
                None => session.solid_brush(argb_color(top, alpha)),
            };
            if let Some(brush) = brush {
                session.fill_path(self.graphics, brush, path);
                session.delete_brush(brush);
            }
            session.delete_path(path);
            return;
        }
        self.gdi_fill_round_rect(rect, clamped, top);
    }

    /// Fill a circle centered at `(cx, cy)` with the given diameter.
    pub fn fill_circle(&mut self, cx: i32, cy: i32, diameter: i32, colorref: u32, alpha: u8) {
        if alpha == 0 || diameter <= 0 {
            return;
        }
        if let Some(session) = self.gdi_plus() {
            let Some(brush) = session.solid_brush(argb_color(colorref, alpha)) else {
                return;
            };
            let left = cx.saturating_sub(diameter / 2);
            let top = cy.saturating_sub(diameter / 2);
            session.fill_ellipse(
                self.graphics,
                brush,
                left as f32,
                top as f32,
                diameter as f32,
                diameter as f32,
            );
            session.delete_brush(brush);
            return;
        }
        self.gdi_fill_circle(cx, cy, diameter, colorref);
    }

    /// Stroke a circle centered at `(cx, cy)` with the given diameter.
    pub fn stroke_circle(
        &mut self,
        cx: i32,
        cy: i32,
        diameter: i32,
        colorref: u32,
        width: i32,
        alpha: u8,
    ) {
        if alpha == 0 || diameter <= 0 {
            return;
        }
        let pen_width = width.max(1);
        if let Some(session) = self.gdi_plus() {
            let Some(pen) = session.pen(argb_color(colorref, alpha), pen_width as f32) else {
                return;
            };
            let left = cx.saturating_sub(diameter / 2);
            let top = cy.saturating_sub(diameter / 2);
            session.draw_ellipse(
                self.graphics,
                pen,
                left as f32,
                top as f32,
                diameter as f32,
                diameter as f32,
            );
            session.delete_pen(pen);
            return;
        }
        self.gdi_stroke_circle(cx, cy, diameter, colorref, pen_width);
    }

    /// Stroke an open polyline through `points`. Fewer than two points draws
    /// nothing. The path is never closed.
    pub fn polyline(&mut self, points: &[Point], colorref: u32, width: i32, alpha: u8) {
        if alpha == 0 || points.len() < 2 {
            return;
        }
        let pen_width = width.max(1);
        if let Some(session) = self.gdi_plus() {
            let Some(path) = session.path() else {
                return;
            };
            let Some(pen) = session.pen(argb_color(colorref, alpha), pen_width as f32) else {
                session.delete_path(path);
                return;
            };
            for pair in points.windows(2) {
                if let [a, b] = pair {
                    session.path_add_line(path, a.x as f32, a.y as f32, b.x as f32, b.y as f32);
                }
            }
            // Open polyline: never close the figure.
            session.draw_path(self.graphics, pen, path);
            session.delete_pen(pen);
            session.delete_path(path);
            return;
        }
        self.gdi_polyline(points, colorref, pen_width);
    }
}

impl Drop for Painter {
    fn drop(&mut self) {
        self.release();
    }
}

// ---------------------------------------------------------------------------
// Animations
// ---------------------------------------------------------------------------

/// Frame of the navigation indicator slide/fade.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NavAnim {
    pub from: usize,
    pub to: usize,
    pub progress: f32,
    pub opacity: f32,
    pub scale_y: f32,
    pub offset_y: i32,
    pub running: bool,
}

/// Frame of the page enter fade/rise.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageAnim {
    pub alpha: f32,
    pub offset_y: i32,
    pub running: bool,
}

/// Frame of the scan pulse loop.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScanAnim {
    pub ring_alpha: f32,
    pub ring_scale: f32,
    pub core_alpha: f32,
}

/// Time-driven motion state for the navigation pill, page transition and scan
/// pulse. Every duration, easing curve and keyframe comes from
/// [`crate::theme::motion`].
pub struct Animations {
    reduced: bool,
    nav_step_px: i32,
    nav_from: usize,
    nav_to: usize,
    nav_start: Instant,
    nav_active: bool,
    page_start: Instant,
    page_active: bool,
    scanning: bool,
    scan_start: Instant,
}

impl Animations {
    /// Create idle animations. The initial nav selection is item `0`.
    pub fn new(reduced_motion: bool, nav_step_px: i32) -> Self {
        let now = Instant::now();
        Self {
            reduced: reduced_motion,
            nav_step_px,
            nav_from: 0,
            nav_to: 0,
            nav_start: now,
            nav_active: false,
            page_start: now,
            page_active: false,
            scanning: false,
            scan_start: now,
        }
    }

    /// Enable or disable reduced motion. Enabling it snaps any in-flight
    /// transition to its rest state.
    pub fn set_reduced_motion(&mut self, value: bool) {
        self.reduced = value;
        if value {
            self.nav_from = self.nav_to;
            self.nav_active = false;
            self.page_active = false;
        }
    }

    /// Whether reduced motion is active.
    pub fn reduced_motion(&self) -> bool {
        self.reduced
    }

    /// Begin a navigation change from `from` to `to` at `now`. With reduced
    /// motion, or when the selection does not change, everything snaps to the
    /// idle state at `to`.
    pub fn start_page(&mut self, from: usize, to: usize, now: Instant) {
        if self.reduced || from == to {
            self.nav_from = to;
            self.nav_to = to;
            self.nav_active = false;
            self.page_active = false;
            return;
        }
        self.nav_from = from;
        self.nav_to = to;
        self.nav_start = now;
        self.nav_active = true;
        self.page_start = now;
        self.page_active = true;
    }

    /// Start or stop the scanning pulse. While already scanning, repeated
    /// `true` calls keep the loop phase continuous. `false` resets it.
    pub fn set_scanning(&mut self, scanning: bool, now: Instant) {
        if scanning {
            if !self.scanning {
                self.scanning = true;
                self.scan_start = now;
            }
        } else {
            self.scanning = false;
            self.scan_start = now;
        }
    }

    /// Sample the navigation indicator at `now`.
    pub fn nav(&self, now: Instant) -> NavAnim {
        if self.reduced || !self.nav_active {
            return self.nav_idle();
        }
        let elapsed = now.saturating_duration_since(self.nav_start).as_millis() as u64;
        if elapsed >= u64::from(theme::motion::NAV_SLIDE_MS) {
            return self.nav_idle();
        }
        let eased = theme::motion::ease_out_cubic(theme::motion::progress_ms(
            elapsed,
            theme::motion::NAV_SLIDE_MS,
        ));
        let frame = theme::motion::nav_indicator_frame(elapsed, false);
        let travel = (self.nav_from as f64 - self.nav_to as f64)
            * f64::from(self.nav_step_px)
            * (1.0 - f64::from(eased));
        NavAnim {
            from: self.nav_from,
            to: self.nav_to,
            progress: eased,
            opacity: frame.opacity,
            scale_y: frame.scale_y,
            offset_y: round_to_i32(travel),
            running: true,
        }
    }

    fn nav_idle(&self) -> NavAnim {
        let rest = theme::motion::NAV_INDICATOR_REST;
        NavAnim {
            from: self.nav_to,
            to: self.nav_to,
            progress: 1.0,
            opacity: rest.opacity,
            scale_y: rest.scale_y,
            offset_y: 0,
            running: false,
        }
    }

    /// Sample the page enter transition at `now`.
    pub fn page(&self, now: Instant) -> PageAnim {
        if self.reduced || !self.page_active {
            return self.page_idle();
        }
        let elapsed = now.saturating_duration_since(self.page_start).as_millis() as u64;
        if elapsed >= u64::from(theme::motion::PAGE_ENTER_MS) {
            return self.page_idle();
        }
        let frame = theme::motion::page_enter_frame(elapsed, false);
        PageAnim {
            alpha: frame.opacity,
            offset_y: round_to_i32(f64::from(frame.translate_y)),
            running: true,
        }
    }

    fn page_idle(&self) -> PageAnim {
        let rest = theme::motion::PAGE_ENTER_REST;
        PageAnim {
            alpha: rest.opacity,
            offset_y: round_to_i32(f64::from(rest.translate_y)),
            running: false,
        }
    }

    /// Sample the scan pulse at `now`. Idle when not scanning, the static peak
    /// frame under reduced motion, and the looping pulse otherwise.
    pub fn scan(&self, now: Instant) -> ScanAnim {
        if !self.scanning {
            return ScanAnim {
                ring_alpha: 0.0,
                ring_scale: 1.0,
                core_alpha: 1.0,
            };
        }
        if self.reduced {
            let peak = theme::motion::SCAN_PULSE_REDUCED;
            return ScanAnim {
                ring_alpha: peak.ring_alpha,
                ring_scale: peak.ring_scale,
                core_alpha: peak.core_alpha,
            };
        }
        let elapsed = now.saturating_duration_since(self.scan_start).as_millis() as u64;
        let frame = theme::motion::scan_pulse_frame(elapsed, false);
        ScanAnim {
            ring_alpha: frame.ring_alpha,
            ring_scale: frame.ring_scale,
            core_alpha: frame.core_alpha,
        }
    }

    /// True while any timer-driven animation needs repainting. Always false
    /// under reduced motion (the scan pulse is a static frame).
    pub fn is_animating(&self, now: Instant) -> bool {
        if self.reduced {
            return false;
        }
        let nav_running = self.nav_active
            && now.saturating_duration_since(self.nav_start).as_millis()
                < u128::from(theme::motion::NAV_SLIDE_MS);
        let page_running = self.page_active
            && now.saturating_duration_since(self.page_start).as_millis()
                < u128::from(theme::motion::PAGE_ENTER_MS);
        nav_running || page_running || self.scanning
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() <= 1e-4
    }

    #[test]
    fn idle_defaults() {
        let now = Instant::now();
        let anim = Animations::new(false, 52);
        assert!(!anim.reduced_motion());
        let nav = anim.nav(now);
        assert_eq!(
            nav,
            NavAnim {
                from: 0,
                to: 0,
                progress: 1.0,
                opacity: 1.0,
                scale_y: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        let page = anim.page(now);
        assert_eq!(
            page,
            PageAnim {
                alpha: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        let scan = anim.scan(now);
        assert_eq!(
            scan,
            ScanAnim {
                ring_alpha: 0.0,
                ring_scale: 1.0,
                core_alpha: 1.0,
            }
        );
        assert!(!anim.is_animating(now));
    }

    #[test]
    fn nav_slide_moves_from_old_to_new_and_settles() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.start_page(0, 2, start);

        let begin = anim.nav(start);
        assert!(begin.running);
        assert_eq!(begin.from, 0);
        assert_eq!(begin.to, 2);
        assert_eq!(begin.offset_y, -104); // (0 - 2) * 52 * (1 - 0)
        assert_eq!(begin.progress, 0.0);
        assert!(approx(begin.opacity, 0.0));
        assert!(approx(begin.scale_y, 0.9));
        assert!(anim.is_animating(start));

        let early = anim.nav(start + ms(30));
        assert!(early.running);
        assert!(early.offset_y < 0 && early.offset_y > -104);
        assert!(early.opacity > 0.0 && early.opacity < 1.0);
        assert!(early.scale_y > 0.9 && early.scale_y <= 1.0);
        assert!(early.progress > 0.0 && early.progress < 1.0);
        let expected_eased = theme::motion::ease_out_cubic(30.0 / 220.0);
        assert!(approx(early.progress, expected_eased));

        let mid = anim.nav(start + ms(110));
        assert!(mid.running);
        assert!(mid.offset_y < 0 && mid.offset_y > -104);
        assert!(mid.opacity <= 1.0);
        assert!(mid.scale_y <= 1.0);

        let end = anim.nav(start + ms(u64::from(theme::motion::NAV_SLIDE_MS)));
        assert_eq!(
            end,
            NavAnim {
                from: 2,
                to: 2,
                progress: 1.0,
                opacity: 1.0,
                scale_y: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        assert!(!anim.is_animating(start + ms(u64::from(theme::motion::NAV_SLIDE_MS))));

        let later = anim.nav(start + ms(5000));
        assert!(!later.running);
        assert_eq!(later.offset_y, 0);
    }

    #[test]
    fn reversed_nav_offsets_start_positive() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 48);
        anim.start_page(4, 1, start);
        let begin = anim.nav(start);
        assert!(begin.running);
        assert_eq!(begin.from, 4);
        assert_eq!(begin.to, 1);
        assert_eq!(begin.offset_y, 144); // (4 - 1) * 48
        let mid = anim.nav(start + ms(80));
        assert!(mid.running);
        assert_eq!(mid.from, 4);
        assert_eq!(mid.to, 1);
        assert!(mid.offset_y > 0 && mid.offset_y < 144);
        let end = anim.nav(start + ms(u64::from(theme::motion::NAV_SLIDE_MS)));
        assert!(!end.running);
        assert_eq!(end.from, 1);
        assert_eq!(end.to, 1);
        assert_eq!(end.offset_y, 0);
    }

    #[test]
    fn nav_earlier_than_start_is_total() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 40);
        anim.start_page(0, 1, start);
        let before = anim.nav(start - ms(50));
        assert!(before.running);
        assert_eq!(before.offset_y, -40);
        assert!(anim.is_animating(start - ms(50)));
    }

    #[test]
    fn page_enter_fades_and_rises_then_settles() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.start_page(0, 1, start);

        let begin = anim.page(start);
        assert!(begin.running);
        assert!(approx(begin.alpha, 0.0));
        assert_eq!(begin.offset_y, 6);

        let early = anim.page(start + ms(20));
        assert!(early.running);
        assert!(early.alpha > 0.0 && early.alpha < 1.0);
        assert!(early.offset_y > 0 && early.offset_y < 6);

        let mid = anim.page(start + ms(100));
        assert!(mid.running);
        assert!(mid.alpha > 0.9 && mid.alpha <= 1.0);
        assert!(mid.offset_y >= 0 && mid.offset_y <= 6);

        let end = anim.page(start + ms(u64::from(theme::motion::PAGE_ENTER_MS)));
        assert_eq!(
            end,
            PageAnim {
                alpha: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        // The nav slide (220ms) outlasts the page fade (200ms).
        assert!(
            !anim
                .page(start + ms(u64::from(theme::motion::PAGE_ENTER_MS)))
                .running
        );
        assert!(!anim.is_animating(start + ms(u64::from(theme::motion::NAV_SLIDE_MS))));
    }

    #[test]
    fn page_nav_finish_independently() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.start_page(0, 1, start);
        // Nav finishes at 220ms while the page fade finishes at 200ms.
        let at_page_end = start + ms(u64::from(theme::motion::PAGE_ENTER_MS));
        assert!(!anim.page(at_page_end).running);
        assert!(anim.nav(at_page_end).running);
        assert!(anim.is_animating(at_page_end));
        let at_nav_end = start + ms(u64::from(theme::motion::NAV_SLIDE_MS));
        assert!(!anim.nav(at_nav_end).running);
        assert!(!anim.is_animating(at_nav_end));
    }

    #[test]
    fn reduced_motion_snaps_everything() {
        let start = Instant::now();
        let mut anim = Animations::new(true, 52);
        assert!(anim.reduced_motion());
        anim.start_page(0, 3, start);
        assert_eq!(
            anim.nav(start),
            NavAnim {
                from: 3,
                to: 3,
                progress: 1.0,
                opacity: 1.0,
                scale_y: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        assert_eq!(
            anim.page(start),
            PageAnim {
                alpha: 1.0,
                offset_y: 0,
                running: false,
            }
        );
        anim.set_scanning(true, start);
        let scan = anim.scan(start + ms(900));
        let peak = theme::motion::SCAN_PULSE_REDUCED;
        assert!(approx(scan.ring_alpha, peak.ring_alpha));
        assert!(approx(scan.ring_scale, peak.ring_scale));
        assert!(approx(scan.core_alpha, peak.core_alpha));
        assert!(!anim.is_animating(start));
        assert!(!anim.is_animating(start + ms(100)));
    }

    #[test]
    fn enabling_reduced_motion_snaps_in_flight_transitions() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.start_page(0, 2, start);
        assert!(anim.nav(start).running);
        anim.set_reduced_motion(true);
        let nav = anim.nav(start + ms(10));
        assert!(!nav.running);
        assert_eq!(nav.from, 2);
        assert_eq!(nav.to, 2);
        assert_eq!(nav.offset_y, 0);
        let page = anim.page(start + ms(10));
        assert!(!page.running);
        assert_eq!(page.alpha, 1.0);
        assert_eq!(page.offset_y, 0);
        assert!(!anim.is_animating(start + ms(10)));
    }

    #[test]
    fn same_item_navigation_is_idle() {
        let start = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.start_page(2, 2, start);
        let nav = anim.nav(start);
        assert!(!nav.running);
        assert_eq!(nav.from, 2);
        assert_eq!(nav.to, 2);
        assert_eq!(nav.offset_y, 0);
        assert!(!anim.page(start).running);
        assert!(!anim.is_animating(start));
    }

    #[test]
    fn scan_pulse_loops_deterministically() {
        let t0 = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.set_scanning(true, t0);
        assert!(anim.is_animating(t0));

        let first = anim.scan(t0);
        assert!(approx(first.ring_alpha, 0.16));
        assert!(approx(first.ring_scale, 0.94));
        assert!(approx(first.core_alpha, 0.72));

        let half = u64::from(theme::motion::SCAN_PULSE_MS) / 2;
        let peak = anim.scan(t0 + ms(half));
        let expected = theme::motion::SCAN_PULSE_REDUCED;
        assert!(approx(peak.ring_alpha, expected.ring_alpha));
        assert!(approx(peak.ring_scale, expected.ring_scale));
        assert!(approx(peak.core_alpha, expected.core_alpha));

        let quarter = anim.scan(t0 + ms(half / 2));
        assert!(quarter.ring_alpha > first.ring_alpha);
        assert!(quarter.ring_alpha < peak.ring_alpha);
        assert!(quarter.ring_scale > first.ring_scale);
        assert!(quarter.ring_scale < peak.ring_scale);
        assert!(quarter.core_alpha > first.core_alpha);
        assert!(quarter.core_alpha < peak.core_alpha);
        assert_eq!(quarter, anim.scan(t0 + ms(half / 2)));

        // One full period later the frame is identical (seamless loop).
        let wrapped = anim.scan(t0 + ms(u64::from(theme::motion::SCAN_PULSE_MS)));
        assert_eq!(wrapped, first);

        // Repeated `true` keeps the loop continuous.
        anim.set_scanning(true, t0 + ms(300));
        assert_eq!(anim.scan(t0 + ms(half)), peak);
    }

    #[test]
    fn stopping_scan_resets_to_idle() {
        let t0 = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.set_scanning(true, t0);
        assert!(anim.is_animating(t0 + ms(400)));
        anim.set_scanning(false, t0 + ms(400));
        assert_eq!(
            anim.scan(t0 + ms(400)),
            ScanAnim {
                ring_alpha: 0.0,
                ring_scale: 1.0,
                core_alpha: 1.0,
            }
        );
        assert!(!anim.is_animating(t0 + ms(400)));
        // Restarting begins a fresh loop at the new start time.
        anim.set_scanning(true, t0 + ms(500));
        let fresh = anim.scan(t0 + ms(500));
        assert!(approx(fresh.ring_alpha, 0.16));
    }

    #[test]
    fn scan_loop_runs_while_nav_is_idle() {
        let t0 = Instant::now();
        let mut anim = Animations::new(false, 52);
        anim.set_scanning(true, t0);
        assert!(anim.is_animating(t0 + ms(10_000)));
        assert!(!anim.nav(t0 + ms(10_000)).running);
        assert!(!anim.page(t0 + ms(10_000)).running);
    }
}
