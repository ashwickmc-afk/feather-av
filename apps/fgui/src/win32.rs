//! Minimal Win32 bindings for the desktop app.
//!
//! The GUI deliberately links directly against the import libraries shipped
//! with the `x86_64-pc-windows-gnu` toolchain instead of pulling in
//! `windows-sys`/`egui`. That keeps the download at zero crates and the binary
//! small; the price is that every binding below is hand-written and must match
//! the platform ABI exactly.

#![allow(non_snake_case)]

use std::ffi::c_void;

pub type Hwnd = *mut c_void;
pub type Hinstance = *mut c_void;
pub type Hicon = *mut c_void;
pub type Hcursor = *mut c_void;
pub type Hbrush = *mut c_void;
pub type Hfont = *mut c_void;
pub type Hmenu = *mut c_void;
pub type Hdc = *mut c_void;
pub type Hkey = *mut c_void;
pub type Lparam = isize;
pub type Wparam = usize;
pub type Lresult = isize;

pub type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct Msg {
    pub hwnd: Hwnd,
    pub message: u32,
    pub wparam: Wparam,
    pub lparam: Lparam,
    pub time: u32,
    pub pt: Point,
    pub lprivate: u32,
}

#[repr(C)]
pub struct WndClassExW {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wndproc: Option<WndProc>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: Hinstance,
    pub h_icon: Hicon,
    pub h_cursor: Hcursor,
    pub hbr_background: Hbrush,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: Hicon,
}

#[repr(C)]
pub struct CreateStructW {
    pub lp_create_params: *mut c_void,
    pub h_instance: Hinstance,
    pub h_menu: Hmenu,
    pub hwnd_parent: Hwnd,
    pub cy: i32,
    pub cx: i32,
    pub y: i32,
    pub x: i32,
    pub style: i32,
    pub lpsz_name: *const u16,
    pub lpsz_class: *const u16,
    pub dw_ex_style: u32,
}

#[repr(C)]
pub struct PaintStruct {
    pub hdc: Hdc,
    pub f_erase: i32,
    pub rc_paint: Rect,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub reserved: [u8; 32],
}

#[repr(C)]
pub struct MinMaxInfo {
    pub reserved: Point,
    pub max_size: Point,
    pub max_position: Point,
    pub min_track_size: Point,
    pub max_track_size: Point,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data: [u8; 16],
}

/// `DRAWITEMSTRUCT` from winuser.h. `item_data` is `ULONG_PTR`.
#[repr(C)]
pub struct DrawItemStruct {
    pub ctl_type: u32,
    pub ctl_id: u32,
    pub item_id: u32,
    pub item_action: u32,
    pub item_state: u32,
    pub hwnd_item: Hwnd,
    pub hdc: Hdc,
    pub rc_item: Rect,
    pub item_data: usize,
}

/// `TRACKMOUSEEVENT` from winuser.h.
#[repr(C)]
pub struct TrackMouseEventData {
    pub cb_size: u32,
    pub dw_flags: u32,
    pub hwnd_track: Hwnd,
    pub dw_hover_time: i32,
}

impl TrackMouseEventData {
    /// A structure with `cb_size` already filled in and no hover timeout.
    pub fn new(flags: u32, hwnd_track: Hwnd) -> Self {
        Self {
            cb_size: std::mem::size_of::<Self>() as u32,
            dw_flags: flags,
            hwnd_track,
            dw_hover_time: 0,
        }
    }
}

/// `GdiplusStartupInput` from gdiplusinit.h: a `UINT32` version, a callback
/// pointer (aligned to 8 bytes on x64, hence the implicit padding after the
/// version), and two `BOOL`s. 24 bytes on x64, 16 on x86.
#[repr(C)]
pub struct GdiplusStartupInput {
    pub gdiplus_version: u32,
    pub debug_event_callback: *mut c_void,
    pub suppress_background_thread: i32,
    pub suppress_external_codecs: i32,
}

impl GdiplusStartupInput {
    pub fn new() -> Self {
        Self {
            gdiplus_version: 1,
            debug_event_callback: std::ptr::null_mut(),
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        }
    }
}

/// `GpPointF` (two `REAL`s).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpPointF {
    pub x: f32,
    pub y: f32,
}

/// `RectF` (four `REAL`s).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpRectF {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[repr(C)]
pub struct NotifyIconDataW {
    pub cb_size: u32,
    pub hwnd: Hwnd,
    pub u_id: u32,
    pub u_flags: u32,
    pub u_callback_message: u32,
    pub h_icon: Hicon,
    pub sz_tip: [u16; 128],
    pub dw_state: u32,
    pub dw_state_mask: u32,
    pub sz_info: [u16; 256],
    pub u_timeout_or_version: u32,
    pub sz_info_title: [u16; 64],
    pub dw_info_flags: u32,
    pub guid_item: Guid,
    pub h_balloon_icon: Hicon,
}

// Window messages.
pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_SETTINGCHANGE: u32 = 0x001A;
pub const WM_GETMINMAXINFO: u32 = 0x0024;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_NCCREATE: u32 = 0x0081;
pub const WM_NCDESTROY: u32 = 0x0082;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_CAPTURECHANGED: u32 = 0x0215;
pub const WM_MOUSELEAVE: u32 = 0x02A3;
pub const WM_CONTEXTMENU: u32 = 0x007B;
pub const WM_DRAWITEM: u32 = 0x002B;
pub const WM_APP: u32 = 0x8000;
pub const WM_NULL: u32 = 0x0000;
pub const WM_CTLCOLOREDIT: u32 = 0x0133;

// Edit control messages.
pub const EM_SETSEL: u32 = 0x00B1;
pub const EM_SCROLLCARET: u32 = 0x00B7;
pub const EM_REPLACESEL: u32 = 0x00C2;
pub const EM_SETREADONLY: u32 = 0x00CF;
pub const EM_SETLIMITTEXT: u32 = 0x00C5;
pub const EM_SETMARGINS: u32 = 0x00D3;
pub const EC_LEFTMARGIN: usize = 0x0001;
pub const EC_RIGHTMARGIN: usize = 0x0002;
pub const WM_GETTEXTLENGTH: u32 = 0x000E;

// Button messages.
pub const BM_GETCHECK: u32 = 0x00F0;
// winuser.h: BM_SETCHECK is 0x00F1 (241). 0x00F9 is not a button message.
pub const BM_SETCHECK: u32 = 0x00F1;
pub const BST_CHECKED: isize = 1;
pub const BN_CLICKED: u32 = 0;

// Window styles.
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_AUTOVSCROLL: u32 = 0x0040;
pub const ES_READONLY: u32 = 0x0800;
pub const BS_OWNERDRAW: u32 = 0x000B;
pub const ODS_SELECTED: u32 = 0x0001;
pub const ODS_DISABLED: u32 = 0x0004;
pub const ODS_FOCUS: u32 = 0x0010;
pub const CS_HREDRAW: u32 = 0x0002;
pub const CS_VREDRAW: u32 = 0x0001;

pub const GWLP_WNDPROC: i32 = -4;
pub const GWLP_USERDATA: i32 = -21;
pub const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;

pub const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
pub const TME_LEAVE: u32 = 0x0002;
pub const SRCCOPY: u32 = 0x00CC_0020;

pub const SW_HIDE: i32 = 0;
pub const SW_SHOW: i32 = 5;
// Used only by the `feather-wsc` helper binary; allowed to be unused in the GUI.
#[allow(dead_code)]
pub const SW_SHOWNORMAL: i32 = 1;
pub const SW_RESTORE: i32 = 9;

pub const MB_ICONERROR: u32 = 0x0010;
pub const MB_ICONWARNING: u32 = 0x0030;
pub const MB_ICONINFORMATION: u32 = 0x0040;
pub const MB_SETFOREGROUND: u32 = 0x0001_0000;

pub const DT_LEFT: u32 = 0x0000;
pub const DT_CENTER: u32 = 0x0001;
pub const DT_RIGHT: u32 = 0x0002;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_WORDBREAK: u32 = 0x0010;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_NOPREFIX: u32 = 0x0800;
pub const DT_END_ELLIPSIS: u32 = 0x8000;

pub const TRANSPARENT: i32 = 1;
pub const DI_NORMAL: u32 = 3;
pub const LOGPIXELSX: i32 = 88;

pub const DEFAULT_CHARSET: u32 = 1;
pub const OUT_DEFAULT_PRECIS: u32 = 0;
pub const CLIP_DEFAULT_PRECIS: u32 = 0;
pub const CLEARTYPE_QUALITY: u32 = 5;
pub const DEFAULT_PITCH: u32 = 0;
pub const FW_NORMAL: i32 = 400;
pub const FW_SEMIBOLD: i32 = 600;

pub const NIF_MESSAGE: u32 = 0x0000_0001;
pub const NIF_ICON: u32 = 0x0000_0002;
pub const NIF_TIP: u32 = 0x0000_0004;
pub const NIF_INFO: u32 = 0x0000_0010;
pub const NIM_ADD: u32 = 0;
pub const NIM_MODIFY: u32 = 1;
pub const NIM_DELETE: u32 = 2;
pub const NIIF_INFO: u32 = 1;
pub const NIIF_WARNING: u32 = 2;

pub const MF_STRING: u32 = 0x0000;
pub const MF_SEPARATOR: u32 = 0x0800;
pub const TPM_RETURNCMD: u32 = 0x0100;
pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const TPM_LEFTALIGN: u32 = 0x0000;

pub const HKEY_CURRENT_USER: Hkey = (-2_147_483_647isize) as usize as Hkey;
// HKEY_LOCAL_MACHINE is 0x80000002; the sign extension matters on x64.
pub const HKEY_LOCAL_MACHINE: Hkey = (-2_147_483_646isize) as usize as Hkey;
pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_SET_VALUE: u32 = 0x0002;
// Used only by the `feather-wsc` helper binary; allowed to be unused in the GUI.
#[allow(dead_code)]
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const REG_SZ: u32 = 1;
pub const REG_DWORD: u32 = 4;
pub const ERROR_SUCCESS: i32 = 0;
pub const ERROR_FILE_NOT_FOUND: i32 = 2;
pub const ERROR_ALREADY_EXISTS: u32 = 183;

// File and directory notification.
pub const FILE_LIST_DIRECTORY: u32 = 0x0001;
pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub const FILE_SHARE_DELETE: u32 = 0x0000_0004;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 258;
pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
/// Flush the move through to disk before `MoveFileExW` returns. Deliberately
/// no `MOVEFILE_COPY_ALLOWED`: a cross-volume move must fail with
/// `ERROR_NOT_SAME_DEVICE` so the caller can verify its own copy.
pub const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

pub const IDI_APPLICATION: usize = 32512;
pub const IDI_SHIELD: usize = 32518;

// GDI drawing.
pub const PS_SOLID: i32 = 0;
pub const NULL_BRUSH: i32 = 5;
pub const NULL_PEN: i32 = 8;
pub const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
pub type Hpen = *mut c_void;
pub type Hgdiobj = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(name: *const u16) -> Hinstance;
    pub fn CreateMutexW(attrs: *mut c_void, owner: i32, name: *const u16) -> *mut c_void;
    pub fn GetLastError() -> u32;
    pub fn CloseHandle(handle: *mut c_void) -> i32;
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    pub fn ReadDirectoryChangesW(
        handle: *mut c_void,
        buffer: *mut c_void,
        length: u32,
        watch_subtree: i32,
        filter: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> i32;
    pub fn CancelIoEx(handle: *mut c_void, overlapped: *mut c_void) -> i32;
    pub fn CreateEventW(
        attrs: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    pub fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
    pub fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> *mut c_void;
    pub fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        buffer: *mut u16,
        size: *mut u32,
    ) -> i32;
    pub fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetModuleFileNameW(module: *mut c_void, buffer: *mut u16, size: u32) -> u32;
    pub fn GetOverlappedResult(
        handle: *mut c_void,
        overlapped: *mut c_void,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    pub fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
    // Used only by the `feather-wsc` helper binary; allowed to be unused in the GUI.
    /// Loads a DLL using `flags` (the helper passes `LOAD_LIBRARY_SEARCH_SYSTEM32`
    /// so a DLL beside the executable can never be picked up).
    #[allow(dead_code)]
    pub fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    #[allow(dead_code)]
    pub fn GetProcAddress(
        module: *mut c_void,
        name: *const u8,
    ) -> Option<unsafe extern "system" fn() -> isize>;
    #[allow(dead_code)]
    pub fn FreeLibrary(module: *mut c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(class: *const WndClassExW) -> u16;
    pub fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Hmenu,
        instance: Hinstance,
        param: *mut c_void,
    ) -> Hwnd;
    pub fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
    pub fn DestroyWindow(hwnd: Hwnd) -> i32;
    pub fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    pub fn UpdateWindow(hwnd: Hwnd) -> i32;
    pub fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    pub fn TranslateMessage(msg: *const Msg) -> i32;
    pub fn DispatchMessageW(msg: *const Msg) -> Lresult;
    pub fn PostQuitMessage(code: i32);
    pub fn MessageBoxW(hwnd: Hwnd, text: *const u16, caption: *const u16, kind: u32) -> i32;
    pub fn LoadCursorW(instance: Hinstance, name: *const u16) -> Hcursor;
    pub fn LoadIconW(instance: Hinstance, name: *const u16) -> Hicon;
    pub fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
    pub fn SetWindowTextW(hwnd: Hwnd, text: *const u16) -> i32;
    pub fn GetWindowTextW(hwnd: Hwnd, text: *mut u16, max: i32) -> i32;
    pub fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
    pub fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    pub fn MoveWindow(hwnd: Hwnd, x: i32, y: i32, width: i32, height: i32, repaint: i32) -> i32;
    pub fn EnableWindow(hwnd: Hwnd, enable: i32) -> i32;
    pub fn SetTimer(hwnd: Hwnd, id: usize, millis: u32, callback: *mut c_void) -> usize;
    pub fn KillTimer(hwnd: Hwnd, id: usize) -> i32;
    pub fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: i32) -> i32;
    pub fn BeginPaint(hwnd: Hwnd, paint: *mut PaintStruct) -> Hdc;
    pub fn EndPaint(hwnd: Hwnd, paint: *const PaintStruct) -> i32;
    pub fn FillRect(hdc: Hdc, rect: *const Rect, brush: Hbrush) -> i32;
    pub fn DrawTextW(hdc: Hdc, text: *const u16, count: i32, rect: *mut Rect, format: u32) -> i32;
    pub fn DrawIconEx(
        hdc: Hdc,
        x: i32,
        y: i32,
        icon: Hicon,
        width: i32,
        height: i32,
        step: u32,
        flicker_brush: Hbrush,
        flags: u32,
    ) -> i32;
    pub fn GetDC(hwnd: Hwnd) -> Hdc;
    pub fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
    pub fn SetProcessDPIAware() -> i32;
    pub fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd;
    pub fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    pub fn GetCursorPos(point: *mut Point) -> i32;
    pub fn CreatePopupMenu() -> Hmenu;
    pub fn AppendMenuW(menu: Hmenu, flags: u32, id: usize, text: *const u16) -> i32;
    pub fn TrackPopupMenu(
        menu: Hmenu,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Hwnd,
        rect: *const Rect,
    ) -> i32;
    pub fn DestroyMenu(menu: Hmenu) -> i32;
    pub fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, value: isize) -> isize;
    pub fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
    pub fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> i32;
    pub fn IsDialogMessageW(hwnd: Hwnd, msg: *mut Msg) -> i32;
    pub fn GetParent(hwnd: Hwnd) -> Hwnd;
    pub fn CallWindowProcW(
        previous: isize,
        hwnd: Hwnd,
        msg: u32,
        wparam: Wparam,
        lparam: Lparam,
    ) -> Lresult;
    pub fn GetFocus() -> Hwnd;
    pub fn IsWindowEnabled(hwnd: Hwnd) -> i32;
    pub fn TrackMouseEvent(data: *mut TrackMouseEventData) -> i32;
    pub fn SystemParametersInfoW(action: u32, param: u32, value: *mut c_void, win_ini: u32) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateSolidBrush(color: u32) -> Hbrush;
    pub fn SelectObject(hdc: Hdc, object: *mut c_void) -> *mut c_void;
    pub fn DeleteObject(object: *mut c_void) -> i32;
    pub fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
    pub fn SetBkColor(hdc: Hdc, color: u32) -> u32;
    pub fn SetTextColor(hdc: Hdc, color: u32) -> u32;
    #[allow(clippy::too_many_arguments)]
    pub fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strikeout: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face: *const u16,
    ) -> Hfont;
    pub fn GetDeviceCaps(hdc: Hdc, index: i32) -> i32;
    pub fn CreatePen(style: i32, width: i32, color: u32) -> Hpen;
    pub fn RoundRect(
        hdc: Hdc,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        width: i32,
        height: i32,
    ) -> i32;
    pub fn Ellipse(hdc: Hdc, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    pub fn MoveToEx(hdc: Hdc, x: i32, y: i32, previous: *mut Point) -> i32;
    pub fn LineTo(hdc: Hdc, x: i32, y: i32) -> i32;
    pub fn GetStockObject(index: i32) -> Hgdiobj;
    pub fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
    pub fn CreateCompatibleBitmap(hdc: Hdc, width: i32, height: i32) -> *mut c_void;
    pub fn BitBlt(
        dest: Hdc,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        source: Hdc,
        source_x: i32,
        source_y: i32,
        rop: u32,
    ) -> i32;
    pub fn DeleteDC(hdc: Hdc) -> i32;
    // Used by the double-buffered painters; allowed to be unused in some binaries.
    #[allow(dead_code)]
    pub fn GdiFlush() -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn Shell_NotifyIconW(message: u32, data: *mut NotifyIconDataW) -> i32;
    pub fn ShellExecuteW(
        hwnd: Hwnd,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> Hinstance;
    pub fn ShellExecuteExW(exec_info: *mut ShellExecuteInfoW) -> i32;
    // Used only by the `feather-wsc` helper binary; allowed to be unused in the GUI.
    #[allow(dead_code)]
    pub fn IsUserAnAdmin() -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegCreateKeyExW(
        key: Hkey,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        security: *mut c_void,
        result: *mut Hkey,
        disposition: *mut u32,
    ) -> i32;
    pub fn RegOpenKeyExW(
        key: Hkey,
        sub_key: *const u16,
        options: u32,
        sam: u32,
        result: *mut Hkey,
    ) -> i32;
    pub fn RegQueryValueExW(
        key: Hkey,
        value_name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    pub fn RegSetValueExW(
        key: Hkey,
        value_name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        size: u32,
    ) -> i32;
    pub fn RegDeleteValueW(key: Hkey, value_name: *const u16) -> i32;
    // Used only by the `feather-wsc` helper binary; allowed to be unused in the GUI.
    #[allow(dead_code)]
    pub fn RegDeleteKeyExW(key: Hkey, sub_key: *const u16, view: u32, reserved: u32) -> i32;
    pub fn RegCloseKey(key: Hkey) -> i32;
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn copy_wide(dst: &mut [u16], text: &str) {
    if dst.is_empty() {
        return;
    }

    let mut written = 0;
    for (index, unit) in text.encode_utf16().enumerate() {
        if index + 1 >= dst.len() {
            break;
        }
        dst[index] = unit;
        written = index + 1;
    }
    dst[written] = 0;
}

pub const fn rgb(red: u8, green: u8, blue: u8) -> u32 {
    red as u32 | (green as u32) << 8 | (blue as u32) << 16
}

pub fn make_int_resource(id: usize) -> *const u16 {
    id as *const u16
}

pub fn loword(value: usize) -> u32 {
    (value & 0xFFFF) as u32
}

pub fn hiword(value: usize) -> u32 {
    ((value >> 16) & 0xFFFF) as u32
}

pub fn get_window_text(hwnd: Hwnd) -> String {
    if hwnd.is_null() {
        return String::new();
    }

    let length = unsafe { GetWindowTextLengthW(hwnd) };
    if length <= 0 {
        return String::new();
    }

    let mut buffer = vec![0u16; length as usize + 1];
    let written = unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    if written <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buffer[..written as usize])
}

pub fn set_window_text(hwnd: Hwnd, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let text = wide(text);
    unsafe {
        SetWindowTextW(hwnd, text.as_ptr());
    }
}

pub fn message_box(hwnd: Hwnd, text: &str, caption: &str, kind: u32) {
    let text = wide(text);
    let caption = wide(caption);
    unsafe {
        MessageBoxW(
            hwnd,
            text.as_ptr(),
            caption.as_ptr(),
            kind | MB_SETFOREGROUND,
        );
    }
}

pub fn get_dpi() -> i32 {
    unsafe {
        let dc = GetDC(std::ptr::null_mut());
        if dc.is_null() {
            return 96;
        }
        let dpi = GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(std::ptr::null_mut(), dc);
        if dpi <= 0 {
            96
        } else {
            dpi
        }
    }
}

/// True unless Windows reports that client-area animations are turned off
/// (`SPI_GETCLIENTAREAANIMATION`). Any API failure is treated as enabled so
/// the app keeps its normal motion by default.
#[allow(dead_code)]
pub fn client_area_animation_enabled() -> bool {
    let mut enabled: i32 = 1;
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            &mut enabled as *mut i32 as *mut c_void,
            0,
        )
    };
    if ok == 0 {
        true
    } else {
        enabled != 0
    }
}

/// Ask Windows to post `WM_MOUSELEAVE` once the cursor leaves `hwnd`. Returns
/// `false` for a null window or when `TrackMouseEvent` refuses the request.
#[allow(dead_code)]
pub fn track_mouse_leave(hwnd: Hwnd) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut data = TrackMouseEventData::new(TME_LEAVE, hwnd);
    unsafe { TrackMouseEvent(&mut data) != 0 }
}

pub fn load_shield_icon() -> Hicon {
    unsafe {
        let icon = LoadIconW(std::ptr::null_mut(), make_int_resource(IDI_SHIELD));
        if icon.is_null() {
            LoadIconW(std::ptr::null_mut(), make_int_resource(IDI_APPLICATION))
        } else {
            icon
        }
    }
}

/// True when the current process token is elevated (member of the built-in
/// Administrators group and running with the elevated token). Used only by the
/// opt-in WSC test helper to decide whether a UAC relaunch is needed.
#[allow(dead_code)]
pub fn is_user_an_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Relaunch `exe` with `params` through the UAC `runas` verb. Returns the
/// ShellExecuteW code when Windows refuses (values <= 32; 5 usually means the
/// prompt was cancelled or denied).
#[allow(dead_code)]
pub fn shell_execute_runas(exe: &str, params: &str) -> Result<(), isize> {
    unsafe {
        let operation = wide("runas");
        let file = wide(exe);
        let parameters = wide(params);
        let result = ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        let code = result as isize;
        if code > 32 {
            Ok(())
        } else {
            Err(code)
        }
    }
}

/// Query the WSC antivirus health aggregate without link-time coupling to
/// `wscapi.lib`: `wscapi.dll` is loaded on demand from System32 only
/// (`LOAD_LIBRARY_SEARCH_SYSTEM32`, so a DLL placed beside the executable is
/// never loaded), and the call is skipped when the DLL or the export is
/// unavailable. Returns the raw `WSC_SECURITY_PROVIDER_HEALTH` value (0 Good,
/// 1 Not monitored, 2 Poor, 3 Snooze) only when the call returns `S_OK`.
/// `S_FALSE` means the WSC service is not running (its out-value is not a real
/// health reading), so it and any failure return `None`.
#[allow(dead_code)]
pub fn wsc_provider_health(providers: u32) -> Option<u32> {
    unsafe {
        let dll = wide("wscapi.dll");
        let module = LoadLibraryExW(
            dll.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return None;
        }

        let export = GetProcAddress(
            module,
            c"WscGetSecurityProviderHealth".as_ptr() as *const u8,
        );
        let health = match export {
            Some(entry) => {
                let call: unsafe extern "system" fn(u32, *mut u32) -> i32 =
                    std::mem::transmute(entry);
                let mut value = u32::MAX;
                let hr = call(providers, &mut value);
                if hr == S_OK {
                    Some(value)
                } else {
                    None
                }
            }
            None => None,
        };
        FreeLibrary(module);
        health
    }
}

// ---------------------------------------------------------------------------
// Windows Firewall COM API (netfw.h), IP helper tables, and the process /
// shell helpers the firewall feature needs.
//
// Every vtable index below was checked against netfw.idl: IUnknown owns slots
// 0..=2 and IDispatch 3..=6, so the first `INetFwPolicy2` method is slot 7.
// Calls are made through the object's vtable directly; the raw pointers are
// wrapped so that every reference is released exactly once.
// ---------------------------------------------------------------------------

// Firewall profiles (`NET_FW_PROFILE2_*`), actions, directions, protocols.
pub const NET_FW_PROFILE2_DOMAIN: i32 = 1;
pub const NET_FW_PROFILE2_PRIVATE: i32 = 2;
pub const NET_FW_PROFILE2_PUBLIC: i32 = 4;
/// Every profile at once (`NET_FW_PROFILE2_ALL`).
pub const NET_FW_PROFILE2_ALL: i32 = 0x7FFF_FFFF;
pub const NET_FW_ACTION_BLOCK: i32 = 0;
pub const NET_FW_ACTION_ALLOW: i32 = 1;
pub const NET_FW_RULE_DIR_IN: i32 = 1;
pub const NET_FW_RULE_DIR_OUT: i32 = 2;
pub const NET_FW_IP_PROTOCOL_TCP: i32 = 6;
pub const NET_FW_IP_PROTOCOL_UDP: i32 = 17;
pub const NET_FW_IP_PROTOCOL_ANY: i32 = 256;

// HRESULTs the wrappers compare against.
pub const S_OK: i32 = 0;
pub const S_FALSE: i32 = 1;
pub const E_POINTER: i32 = 0x8000_4003u32 as i32;
pub const E_ACCESSDENIED: i32 = 0x8007_0005u32 as i32;
pub const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
pub const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`; `INetFwRules::Item` returns this
/// when no rule carries the requested name.
pub const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;

// COM apartment and activation flags.
pub const COINIT_APARTMENTTHREADED: u32 = 0x2;
pub const CLSCTX_INPROC_SERVER: u32 = 0x1;

// VARIANT discriminators and VARIANT_BOOL values.
pub const VT_EMPTY: u16 = 0;
pub const VT_DISPATCH: u16 = 9;
pub const VT_UNKNOWN: u16 = 13;
pub const VARIANT_BOOL_FALSE: i16 = 0;
pub const VARIANT_BOOL_TRUE: i16 = -1;

// LoadLibraryExW flags. `wsc_provider_health` loads wscapi.dll from System32
// only, never from the application directory or the current directory.
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

// Process inspection (kernel32). WAIT_OBJECT_0 and WAIT_TIMEOUT already exist
// above with the same values, so only the new ones are declared here.
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const STILL_ACTIVE: u32 = 259;

// ShellExecuteExW.
pub const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
/// `GetLastError()` value when the user dismisses a UAC prompt.
pub const ERROR_CANCELLED: u32 = 1223;

// IP helper tables (iphlpapi).
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 23;
pub const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
pub const UDP_TABLE_OWNER_PID: u32 = 1;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Hard cap on the UTF-16 units a BSTR getter will copy, so a corrupt length
/// prefix can never make us read gigabytes.
const MAX_BSTR_UNITS: usize = 32_768;
/// Hard cap on `INetFwRules::list`, regardless of the caller's limit.
const MAX_ENUM_LIMIT: usize = 1024;

impl Guid {
    /// Build a `GUID` from the four parts the SDK headers use. `data` stores
    /// the bytes Windows sees in memory: `Data1`..`Data3` little-endian, then
    /// `Data4` verbatim.
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        let [d4_0, d4_1, d4_2, d4_3, d4_4, d4_5, d4_6, d4_7] = data4;
        Guid {
            data: [
                data1 as u8,
                (data1 >> 8) as u8,
                (data1 >> 16) as u8,
                (data1 >> 24) as u8,
                data2 as u8,
                (data2 >> 8) as u8,
                data3 as u8,
                (data3 >> 8) as u8,
                d4_0,
                d4_1,
                d4_2,
                d4_3,
                d4_4,
                d4_5,
                d4_6,
                d4_7,
            ],
        }
    }
}

/// `CLSID_NetFwPolicy2`.
pub const CLSID_NET_FW_POLICY2: Guid = Guid::new(
    0xE2B3_C97F,
    0x6AE1,
    0x41AC,
    [0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD],
);
/// `IID_INetFwPolicy2`.
pub const IID_NET_FW_POLICY2: Guid = Guid::new(
    0x9832_5047,
    0xC671,
    0x4174,
    [0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86],
);
/// `IID_INetFwRules`.
pub const IID_NET_FW_RULES: Guid = Guid::new(
    0x9C4C_6277,
    0x5027,
    0x441E,
    [0xAF, 0xAE, 0xCA, 0x1F, 0x54, 0x2D, 0xA0, 0x09],
);
/// `CLSID_NetFwRule`.
pub const CLSID_NET_FW_RULE: Guid = Guid::new(
    0x2C5B_C43E,
    0x3369,
    0x4C33,
    [0xAB, 0x0C, 0xBE, 0x94, 0x69, 0x67, 0x7A, 0xF4],
);
/// `IID_INetFwRule`.
pub const IID_NET_FW_RULE: Guid = Guid::new(
    0xAF23_0D27,
    0xBABA,
    0x4E42,
    [0xAC, 0xED, 0xF5, 0x24, 0xF2, 0x2C, 0xFC, 0xE2],
);
/// `IID_IEnumVARIANT`.
pub const IID_IENUM_VARIANT: Guid = Guid::new(
    0x0002_0404,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);

/// A `VARIANT` as COM passes it on x64: a four-field `u16` header followed by
/// the 16-byte data union, 24 bytes total.
#[repr(C)]
pub struct Variant {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data: [u64; 2],
}

impl Variant {
    /// A `VT_EMPTY` variant. Every field is an integer, so all-zero is valid.
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// `SHELLEXECUTEINFOW` (112 bytes on x64). Field order matches shellapi.h,
/// including the two implicit padding slots before `hInstApp` and `hIcon`.
#[repr(C)]
pub struct ShellExecuteInfoW {
    pub cb_size: u32,
    pub f_mask: u32,
    pub hwnd: Hwnd,
    pub lp_verb: *const u16,
    pub lp_file: *const u16,
    pub lp_parameters: *const u16,
    pub lp_directory: *const u16,
    pub n_show: i32,
    pub h_inst_app: Hinstance,
    pub lp_id_list: *mut c_void,
    pub lp_class: *const u16,
    pub hkey_class: Hkey,
    pub dw_hot_key: u32,
    pub h_icon_or_monitor: *mut c_void,
    pub h_process: *mut c_void,
}

impl ShellExecuteInfoW {
    /// An otherwise zeroed structure with `cb_size` already filled in.
    pub fn zeroed() -> Self {
        // All fields are integers or pointers, so all-zero is a valid value.
        let mut info: Self = unsafe { std::mem::zeroed() };
        info.cb_size = std::mem::size_of::<Self>() as u32;
        info
    }
}

// ABI guards: a mismatch fails the build instead of corrupting memory later.
const _: () = assert!(std::mem::size_of::<Guid>() == 16);
const _: () = assert!(std::mem::size_of::<Variant>() == 24);
const _: () = assert!(std::mem::size_of::<GpPointF>() == 8);
const _: () = assert!(std::mem::size_of::<GpRectF>() == 16);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<ShellExecuteInfoW>() == 112);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<GdiplusStartupInput>() == 24);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<TrackMouseEventData>() == 24);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<GdiplusStartupInput>() == 16);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<TrackMouseEventData>() == 16);

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
    pub fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoInitializeEx(reserved: *mut c_void, co_init: u32) -> i32;
    pub fn CoUninitialize();
    pub fn CoCreateInstance(
        clsid: *const Guid,
        outer: *mut c_void,
        cls_context: u32,
        iid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    pub fn SysAllocString(text: *const u16) -> *mut u16;
    pub fn SysFreeString(bstr: *mut u16);
    pub fn VariantClear(variant: *mut Variant) -> i32;
}

/// `SUCCEEDED(hr)`: `S_OK` and `S_FALSE` both succeed.
pub fn hresult_succeeded(hr: i32) -> bool {
    hr >= 0
}

/// `FAILED(hr)`.
pub fn hresult_failed(hr: i32) -> bool {
    hr < 0
}

fn variant_bool(value: bool) -> i16 {
    if value {
        VARIANT_BOOL_TRUE
    } else {
        VARIANT_BOOL_FALSE
    }
}

/// Read the function pointer stored in `slot` of `obj`'s vtable.
///
/// # Safety
/// `obj` must be a live COM interface pointer whose vtable has at least
/// `slot + 1` entries. The returned pointer is only valid while `obj` is.
unsafe fn vtable_entry(obj: *mut c_void, slot: usize) -> Option<*const c_void> {
    if obj.is_null() {
        return None;
    }
    let vtable = *(obj as *const *const *const c_void);
    if vtable.is_null() {
        return None;
    }
    Some(vtable.add(slot) as *const c_void)
}

/// Release one COM reference (vtable slot 2). A null pointer is a no-op.
///
/// # Safety
/// `obj` must be a live COM interface pointer, or null.
unsafe fn release_com(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    if let Some(entry) = vtable_entry(obj, 2) {
        // IUnknown slot 2: Release(this) -> ULONG.
        let release = std::mem::transmute::<
            *const c_void,
            unsafe extern "system" fn(*mut c_void) -> u32,
        >(entry);
        release(obj);
    }
}

/// `QueryInterface` (IUnknown slot 0), returning one owned reference.
///
/// # Safety
/// `obj` must be a live COM interface pointer.
unsafe fn query_interface(obj: *mut c_void, iid: &Guid) -> Result<*mut c_void, i32> {
    let entry = vtable_entry(obj, 0).ok_or(E_POINTER)?;
    // IUnknown slot 0: QueryInterface(this, riid, void**).
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    >(entry);
    let mut out: *mut c_void = std::ptr::null_mut();
    let hr = call(obj, iid, &mut out);
    if hresult_failed(hr) {
        return Err(hr);
    }
    if out.is_null() {
        return Err(E_POINTER);
    }
    Ok(out)
}

/// Owns exactly one COM reference and releases it on drop, so early returns
/// cannot leak.
struct ComRef {
    ptr: *mut c_void,
}

impl ComRef {
    /// # Safety
    /// `ptr` must be an owned COM reference (or null), transferred to the guard.
    unsafe fn from_ptr(ptr: *mut c_void) -> Self {
        ComRef { ptr }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for ComRef {
    fn drop(&mut self) {
        // IUnknown slot 2: Release. Null is ignored.
        unsafe { release_com(self.ptr) };
    }
}

/// Copy a `BSTR` into a `String` without freeing it. A null pointer yields an
/// empty string.
///
/// # Safety
/// `bstr` must be null or a pointer returned by `SysAllocString`/`SysAllocStringLen`.
unsafe fn bstr_to_string(bstr: *mut u16) -> String {
    if bstr.is_null() {
        return String::new();
    }
    // A BSTR stores its length in BYTES as a u32 immediately before the first
    // character. Only SysAllocString-allocated pointers are ever passed here.
    let bytes = std::ptr::read_unaligned((bstr as *const u8).sub(4) as *const u32) as usize;
    let units = (bytes / 2).min(MAX_BSTR_UNITS);
    if units == 0 {
        return String::new();
    }
    let slice = std::slice::from_raw_parts(bstr, units);
    String::from_utf16_lossy(slice)
}

/// Allocate a `BSTR` for `text`. Returns null if the allocation fails.
///
/// # Safety
/// The caller owns the returned `BSTR` and must free it with `SysFreeString`.
unsafe fn bstr_from_str(text: &str) -> *mut u16 {
    // `wide` appends the NUL SysAllocString expects.
    let buffer = wide(text);
    SysAllocString(buffer.as_ptr())
}

/// `get_X()` for an `i32`/enum property.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_get_i32(obj: *mut c_void, slot: usize) -> Result<i32, i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    >(entry);
    let mut value: i32 = 0;
    let hr = call(obj, &mut value);
    if hresult_succeeded(hr) {
        Ok(value)
    } else {
        Err(hr)
    }
}

/// `put_X(i32)`.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_put_i32(obj: *mut c_void, slot: usize, value: i32) -> Result<(), i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, i32) -> i32,
    >(entry);
    let hr = call(obj, value);
    if hresult_succeeded(hr) {
        Ok(())
    } else {
        Err(hr)
    }
}

/// `get_X(profile)` returning an `i32`/enum.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_get_i32_arg(obj: *mut c_void, slot: usize, arg: i32) -> Result<i32, i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, i32, *mut i32) -> i32,
    >(entry);
    let mut value: i32 = 0;
    let hr = call(obj, arg, &mut value);
    if hresult_succeeded(hr) {
        Ok(value)
    } else {
        Err(hr)
    }
}

/// `get_X()` returning a `VARIANT_BOOL`.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_get_variant_bool(obj: *mut c_void, slot: usize) -> Result<bool, i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, *mut i16) -> i32,
    >(entry);
    let mut value: i16 = VARIANT_BOOL_FALSE;
    let hr = call(obj, &mut value);
    if hresult_succeeded(hr) {
        Ok(value != VARIANT_BOOL_FALSE)
    } else {
        Err(hr)
    }
}

/// `put_X(VARIANT_BOOL)`.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_put_variant_bool(obj: *mut c_void, slot: usize, value: bool) -> Result<(), i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, i16) -> i32,
    >(entry);
    let hr = call(obj, variant_bool(value));
    if hresult_succeeded(hr) {
        Ok(())
    } else {
        Err(hr)
    }
}

/// `get_X(profile)` returning a `VARIANT_BOOL`.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_get_variant_bool_arg(obj: *mut c_void, slot: usize, arg: i32) -> Result<bool, i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, i32, *mut i16) -> i32,
    >(entry);
    let mut value: i16 = VARIANT_BOOL_FALSE;
    let hr = call(obj, arg, &mut value);
    if hresult_succeeded(hr) {
        Ok(value != VARIANT_BOOL_FALSE)
    } else {
        Err(hr)
    }
}

/// `put_X(profile, VARIANT_BOOL)`.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_put_variant_bool_arg(
    obj: *mut c_void,
    slot: usize,
    arg: i32,
    value: bool,
) -> Result<(), i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, i32, i16) -> i32,
    >(entry);
    let hr = call(obj, arg, variant_bool(value));
    if hresult_succeeded(hr) {
        Ok(())
    } else {
        Err(hr)
    }
}

/// `get_X()` returning a `BSTR`. The returned string is always freed here,
/// including when the call fails or returns null.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_get_bstr(obj: *mut c_void, slot: usize) -> Result<String, i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    >(entry);
    let mut bstr: *mut u16 = std::ptr::null_mut();
    let hr = call(obj, &mut bstr);
    if hresult_failed(hr) {
        // A failed getter should not hand back an allocation, but never leak
        // one if it does.
        if !bstr.is_null() {
            SysFreeString(bstr);
        }
        return Err(hr);
    }
    if bstr.is_null() {
        return Ok(String::new());
    }
    let text = bstr_to_string(bstr);
    SysFreeString(bstr);
    Ok(text)
}

/// `put_X(BSTR)`. The temporary `BSTR` is freed after the call; the callee
/// copies the string.
///
/// # Safety
/// `obj` must be a live interface pointer whose `slot` has this signature.
unsafe fn com_put_bstr(obj: *mut c_void, slot: usize, value: &str) -> Result<(), i32> {
    let entry = vtable_entry(obj, slot).ok_or(E_POINTER)?;
    let call = std::mem::transmute::<
        *const c_void,
        unsafe extern "system" fn(*mut c_void, *mut u16) -> i32,
    >(entry);
    let bstr = bstr_from_str(value);
    if bstr.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    let hr = call(obj, bstr);
    SysFreeString(bstr);
    if hresult_succeeded(hr) {
        Ok(())
    } else {
        Err(hr)
    }
}

/// Clear a `VARIANT` a COM call may have filled in. A zeroed variant is
/// `VT_EMPTY` and owns nothing; anything else is released by `VariantClear`.
///
/// # Safety
/// `variant` must be a valid, initialized `VARIANT`.
unsafe fn variant_clear(variant: &mut Variant) {
    if variant.vt != VT_EMPTY {
        VariantClear(variant);
    }
}

/// Keeps a successful `CoInitializeEx` balanced with `CoUninitialize`.
pub struct ComGuard {
    uninit: bool,
}

/// Initialize COM as a single-threaded apartment on the calling thread.
///
/// `S_FALSE` means COM was already initialized on this thread and still needs
/// a matching `CoUninitialize`, so it is treated as success. Anything else
/// (notably `RPC_E_CHANGED_MODE`, where the thread is already a different
/// apartment) is returned as an error and must not be uninitialized.
pub fn com_init_sta() -> Result<ComGuard, i32> {
    // CoInitializeEx(NULL, COINIT_APARTMENTTHREADED).
    let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
    if hr == S_OK || hr == S_FALSE {
        Ok(ComGuard { uninit: true })
    } else {
        Err(hr)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            self.uninit = false;
            // Balanced only when CoInitializeEx returned S_OK or S_FALSE.
            unsafe { CoUninitialize() };
        }
    }
}

/// Owned `INetFwPolicy2` (`CLSID_NetFwPolicy2`): the Windows Firewall policy
/// object. The raw pointer makes it neither `Send` nor `Sync`.
pub struct NetFwPolicy2 {
    ptr: *mut c_void,
}

impl NetFwPolicy2 {
    /// Activate `CLSID_NetFwPolicy2` in-process. COM must already be
    /// initialized on this thread (see [`com_init_sta`]).
    pub fn new() -> Result<Self, i32> {
        unsafe {
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let hr = CoCreateInstance(
                &CLSID_NET_FW_POLICY2,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_NET_FW_POLICY2,
                &mut ptr,
            );
            if hresult_failed(hr) {
                return Err(hr);
            }
            if ptr.is_null() {
                return Err(E_POINTER);
            }
            Ok(NetFwPolicy2 { ptr })
        }
    }

    /// `INetFwPolicy2` slot 7: `get_CurrentProfileTypes`.
    pub fn current_profile_types(&self) -> Result<i32, i32> {
        // INetFwPolicy2 slot 7: get_CurrentProfileTypes(*NET_FW_PROFILE_TYPE2).
        unsafe { com_get_i32(self.ptr, 7) }
    }

    /// `INetFwPolicy2` slot 8: `get_FirewallEnabled(profile)`.
    pub fn firewall_enabled(&self, profile: i32) -> Result<bool, i32> {
        // INetFwPolicy2 slot 8: get_FirewallEnabled(profile, *VARIANT_BOOL).
        unsafe { com_get_variant_bool_arg(self.ptr, 8, profile) }
    }

    /// `INetFwPolicy2` slot 9: `put_FirewallEnabled(profile, enabled)`.
    pub fn set_firewall_enabled(&self, profile: i32, enabled: bool) -> Result<(), i32> {
        // INetFwPolicy2 slot 9: put_FirewallEnabled(profile, VARIANT_BOOL).
        unsafe { com_put_variant_bool_arg(self.ptr, 9, profile, enabled) }
    }

    /// `INetFwPolicy2` slot 23: `get_DefaultInboundAction(profile)`.
    pub fn default_inbound_action(&self, profile: i32) -> Result<i32, i32> {
        // INetFwPolicy2 slot 23: get_DefaultInboundAction(profile, *NET_FW_ACTION).
        unsafe { com_get_i32_arg(self.ptr, 23, profile) }
    }

    /// `INetFwPolicy2` slot 25: `get_DefaultOutboundAction(profile)`.
    pub fn default_outbound_action(&self, profile: i32) -> Result<i32, i32> {
        // INetFwPolicy2 slot 25: get_DefaultOutboundAction(profile, *NET_FW_ACTION).
        unsafe { com_get_i32_arg(self.ptr, 25, profile) }
    }

    /// `INetFwPolicy2` slot 18: `get_Rules`, returning an owned collection.
    pub fn rules(&self) -> Result<NetFwRules, i32> {
        // INetFwPolicy2 slot 18: get_Rules(**INetFwRules).
        unsafe {
            let entry = vtable_entry(self.ptr, 18).ok_or(E_POINTER)?;
            let call = std::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
            >(entry);
            let mut rules: *mut c_void = std::ptr::null_mut();
            let hr = call(self.ptr, &mut rules);
            if hresult_failed(hr) {
                return Err(hr);
            }
            if rules.is_null() {
                return Err(E_POINTER);
            }
            Ok(NetFwRules { ptr: rules })
        }
    }
}

impl Drop for NetFwPolicy2 {
    fn drop(&mut self) {
        // IUnknown slot 2: Release.
        unsafe { release_com(self.ptr) };
    }
}

/// Owned `INetFwRules`: the firewall rule collection of a policy object.
pub struct NetFwRules {
    ptr: *mut c_void,
}

impl NetFwRules {
    /// `INetFwRules` slot 7: `get_Count`.
    pub fn count(&self) -> Result<i32, i32> {
        // INetFwRules slot 7: get_Count(*i32).
        unsafe { com_get_i32(self.ptr, 7) }
    }

    /// `INetFwRules` slot 8: `Add(rule)`. The collection copies the rule, so
    /// the caller keeps ownership of `rule`.
    pub fn add(&self, rule: &NetFwRule) -> Result<(), i32> {
        // INetFwRules slot 8: Add([in] INetFwRule*).
        unsafe {
            let entry = vtable_entry(self.ptr, 8).ok_or(E_POINTER)?;
            let call = std::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
            >(entry);
            let hr = call(self.ptr, rule.ptr);
            if hresult_succeeded(hr) {
                Ok(())
            } else {
                Err(hr)
            }
        }
    }

    /// `INetFwRules` slot 9: `Remove(name)`.
    pub fn remove(&self, name: &str) -> Result<(), i32> {
        // INetFwRules slot 9: Remove([in] BSTR name).
        unsafe {
            let entry = vtable_entry(self.ptr, 9).ok_or(E_POINTER)?;
            let call = std::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void, *mut u16) -> i32,
            >(entry);
            let bstr = bstr_from_str(name);
            if bstr.is_null() {
                return Err(E_OUTOFMEMORY);
            }
            let hr = call(self.ptr, bstr);
            SysFreeString(bstr);
            if hresult_succeeded(hr) {
                Ok(())
            } else {
                Err(hr)
            }
        }
    }

    /// `INetFwRules` slot 10: `Item(name)`. `Ok(None)` when no rule has that
    /// name (`HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`).
    pub fn item(&self, name: &str) -> Result<Option<NetFwRule>, i32> {
        // INetFwRules slot 10: Item([in] BSTR name, [out] INetFwRule**).
        unsafe {
            let entry = vtable_entry(self.ptr, 10).ok_or(E_POINTER)?;
            let call = std::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void, *mut u16, *mut *mut c_void) -> i32,
            >(entry);
            let bstr = bstr_from_str(name);
            if bstr.is_null() {
                return Err(E_OUTOFMEMORY);
            }
            let mut rule: *mut c_void = std::ptr::null_mut();
            let hr = call(self.ptr, bstr, &mut rule);
            SysFreeString(bstr);
            if hr == HRESULT_FILE_NOT_FOUND {
                return Ok(None);
            }
            if hresult_failed(hr) {
                return Err(hr);
            }
            if rule.is_null() {
                return Ok(None);
            }
            Ok(Some(NetFwRule { ptr: rule }))
        }
    }

    /// `INetFwRules` slot 11: `get__NewEnum`, walked through `IEnumVARIANT`.
    /// At most `limit` rules are returned, and never more than 1024.
    pub fn list(&self, limit: usize) -> Result<Vec<NetFwRule>, i32> {
        // INetFwRules slot 11: get__NewEnum([out] IUnknown**).
        unsafe {
            let entry = vtable_entry(self.ptr, 11).ok_or(E_POINTER)?;
            let call = std::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
            >(entry);
            let mut unknown: *mut c_void = std::ptr::null_mut();
            let hr = call(self.ptr, &mut unknown);
            if hresult_failed(hr) {
                return Err(hr);
            }
            if unknown.is_null() {
                return Err(E_POINTER);
            }
            // Owns the IUnknown from here on, so the `?` below still releases it.
            let unknown = ComRef::from_ptr(unknown);
            let enumerator =
                ComRef::from_ptr(query_interface(unknown.as_ptr(), &IID_IENUM_VARIANT)?);
            collect_rules(enumerator.as_ptr(), limit.min(MAX_ENUM_LIMIT))
        }
    }
}

impl Drop for NetFwRules {
    fn drop(&mut self) {
        // IUnknown slot 2: Release.
        unsafe { release_com(self.ptr) };
    }
}

/// Walk an `IEnumVARIANT` and wrap every `INetFwRule` it yields.
///
/// The caller owns `enumerator` and releases it; this function never does.
///
/// # Safety
/// `enumerator` must be a live `IEnumVARIANT` pointer.
unsafe fn collect_rules(enumerator: *mut c_void, limit: usize) -> Result<Vec<NetFwRule>, i32> {
    let mut rules: Vec<NetFwRule> = Vec::new();
    let mut index = 0usize;
    while index < limit {
        let entry = vtable_entry(enumerator, 3).ok_or(E_POINTER)?;
        // IEnumVARIANT slot 3: Next(celt, rgVar, *fetched).
        let next = std::mem::transmute::<
            *const c_void,
            unsafe extern "system" fn(*mut c_void, u32, *mut Variant, *mut u32) -> i32,
        >(entry);
        let mut variant = Variant::zeroed();
        let mut fetched: u32 = 0;
        let hr = next(enumerator, 1, &mut variant, &mut fetched);
        if hresult_failed(hr) {
            variant_clear(&mut variant);
            return Err(hr);
        }
        if hr == S_FALSE || fetched == 0 {
            variant_clear(&mut variant);
            break;
        }

        let kind = variant.vt;
        let [raw_dispatch, _] = variant.data;
        let dispatch = raw_dispatch as *mut c_void;
        let queried = if (kind == VT_DISPATCH || kind == VT_UNKNOWN) && !dispatch.is_null() {
            Some(query_interface(dispatch, &IID_NET_FW_RULE))
        } else {
            None
        };
        // Always clear the variant: for VT_DISPATCH/VT_UNKNOWN this releases
        // the reference the enumerator handed us.
        variant_clear(&mut variant);

        match queried {
            Some(Ok(ptr)) => rules.push(NetFwRule { ptr }),
            Some(Err(hr)) => return Err(hr),
            // Not a dispatch/unknown variant: stop rather than guess.
            None => break,
        }
        index = index.saturating_add(1);
    }
    Ok(rules)
}

/// Owned `INetFwRule` (`CLSID_NetFwRule`): one Windows Firewall rule.
pub struct NetFwRule {
    ptr: *mut c_void,
}

impl NetFwRule {
    /// Activate `CLSID_NetFwRule` in-process. COM must already be initialized
    /// on this thread (see [`com_init_sta`]).
    pub fn new() -> Result<Self, i32> {
        unsafe {
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let hr = CoCreateInstance(
                &CLSID_NET_FW_RULE,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_NET_FW_RULE,
                &mut ptr,
            );
            if hresult_failed(hr) {
                return Err(hr);
            }
            if ptr.is_null() {
                return Err(E_POINTER);
            }
            Ok(NetFwRule { ptr })
        }
    }

    /// `INetFwRule` slot 7: `get_Name`.
    pub fn name(&self) -> Result<String, i32> {
        // INetFwRule slot 7: get_Name(*BSTR).
        unsafe { com_get_bstr(self.ptr, 7) }
    }

    /// `INetFwRule` slot 8: `put_Name`.
    pub fn set_name(&self, value: &str) -> Result<(), i32> {
        // INetFwRule slot 8: put_Name(BSTR).
        unsafe { com_put_bstr(self.ptr, 8, value) }
    }

    /// `INetFwRule` slot 9: `get_Description`.
    pub fn description(&self) -> Result<String, i32> {
        // INetFwRule slot 9: get_Description(*BSTR).
        unsafe { com_get_bstr(self.ptr, 9) }
    }

    /// `INetFwRule` slot 10: `put_Description`.
    pub fn set_description(&self, value: &str) -> Result<(), i32> {
        // INetFwRule slot 10: put_Description(BSTR).
        unsafe { com_put_bstr(self.ptr, 10, value) }
    }

    /// `INetFwRule` slot 11: `get_ApplicationName`.
    pub fn application_name(&self) -> Result<String, i32> {
        // INetFwRule slot 11: get_ApplicationName(*BSTR).
        unsafe { com_get_bstr(self.ptr, 11) }
    }

    /// `INetFwRule` slot 12: `put_ApplicationName`.
    pub fn set_application_name(&self, value: &str) -> Result<(), i32> {
        // INetFwRule slot 12: put_ApplicationName(BSTR).
        unsafe { com_put_bstr(self.ptr, 12, value) }
    }

    /// `INetFwRule` slot 15: `get_Protocol`.
    pub fn protocol(&self) -> Result<i32, i32> {
        // INetFwRule slot 15: get_Protocol(*i32).
        unsafe { com_get_i32(self.ptr, 15) }
    }

    /// `INetFwRule` slot 16: `put_Protocol`.
    pub fn set_protocol(&self, value: i32) -> Result<(), i32> {
        // INetFwRule slot 16: put_Protocol(i32).
        unsafe { com_put_i32(self.ptr, 16, value) }
    }

    /// `INetFwRule` slot 27: `get_Direction`.
    pub fn direction(&self) -> Result<i32, i32> {
        // INetFwRule slot 27: get_Direction(*i32).
        unsafe { com_get_i32(self.ptr, 27) }
    }

    /// `INetFwRule` slot 28: `put_Direction`.
    pub fn set_direction(&self, value: i32) -> Result<(), i32> {
        // INetFwRule slot 28: put_Direction(i32).
        unsafe { com_put_i32(self.ptr, 28, value) }
    }

    /// `INetFwRule` slot 33: `get_Enabled`.
    pub fn enabled(&self) -> Result<bool, i32> {
        // INetFwRule slot 33: get_Enabled(*VARIANT_BOOL).
        unsafe { com_get_variant_bool(self.ptr, 33) }
    }

    /// `INetFwRule` slot 34: `put_Enabled`.
    pub fn set_enabled(&self, value: bool) -> Result<(), i32> {
        // INetFwRule slot 34: put_Enabled(VARIANT_BOOL).
        unsafe { com_put_variant_bool(self.ptr, 34, value) }
    }

    /// `INetFwRule` slot 35: `get_Grouping`.
    pub fn grouping(&self) -> Result<String, i32> {
        // INetFwRule slot 35: get_Grouping(*BSTR).
        unsafe { com_get_bstr(self.ptr, 35) }
    }

    /// `INetFwRule` slot 36: `put_Grouping`.
    pub fn set_grouping(&self, value: &str) -> Result<(), i32> {
        // INetFwRule slot 36: put_Grouping(BSTR).
        unsafe { com_put_bstr(self.ptr, 36, value) }
    }

    /// `INetFwRule` slot 37: `get_Profiles`.
    pub fn profiles(&self) -> Result<i32, i32> {
        // INetFwRule slot 37: get_Profiles(*i32 bitmask).
        unsafe { com_get_i32(self.ptr, 37) }
    }

    /// `INetFwRule` slot 38: `put_Profiles`.
    pub fn set_profiles(&self, value: i32) -> Result<(), i32> {
        // INetFwRule slot 38: put_Profiles(i32 bitmask).
        unsafe { com_put_i32(self.ptr, 38, value) }
    }

    /// `INetFwRule` slot 41: `get_Action`.
    pub fn action(&self) -> Result<i32, i32> {
        // INetFwRule slot 41: get_Action(*NET_FW_ACTION).
        unsafe { com_get_i32(self.ptr, 41) }
    }

    /// `INetFwRule` slot 42: `put_Action`.
    pub fn set_action(&self, value: i32) -> Result<(), i32> {
        // INetFwRule slot 42: put_Action(NET_FW_ACTION).
        unsafe { com_put_i32(self.ptr, 42, value) }
    }
}

impl Drop for NetFwRule {
    fn drop(&mut self) {
        // IUnknown slot 2: Release.
        unsafe { release_com(self.ptr) };
    }
}

#[cfg(test)]
mod firewall_ffi_tests {
    use super::*;

    #[test]
    fn guid_constants_have_the_sdk_byte_layout() {
        assert_eq!(
            CLSID_NET_FW_POLICY2.data,
            [
                0x7F, 0xC9, 0xB3, 0xE2, 0xE1, 0x6A, 0xAC, 0x41, 0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66,
                0xD7, 0xDD
            ]
        );
        assert_eq!(
            IID_NET_FW_POLICY2.data,
            [
                0x47, 0x50, 0x32, 0x98, 0x71, 0xC6, 0x74, 0x41, 0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0,
                0x31, 0x86
            ]
        );
        assert_eq!(
            IID_NET_FW_RULES.data,
            [
                0x77, 0x62, 0x4C, 0x9C, 0x27, 0x50, 0x1E, 0x44, 0xAF, 0xAE, 0xCA, 0x1F, 0x54, 0x2D,
                0xA0, 0x09
            ]
        );
        assert_eq!(
            CLSID_NET_FW_RULE.data,
            [
                0x3E, 0xC4, 0x5B, 0x2C, 0x69, 0x33, 0x33, 0x4C, 0xAB, 0x0C, 0xBE, 0x94, 0x69, 0x67,
                0x7A, 0xF4
            ]
        );
        assert_eq!(
            IID_NET_FW_RULE.data,
            [
                0x27, 0x0D, 0x23, 0xAF, 0xBA, 0xBA, 0x42, 0x4E, 0xAC, 0xED, 0xF5, 0x24, 0xF2, 0x2C,
                0xFC, 0xE2
            ]
        );
        assert_eq!(
            IID_IENUM_VARIANT.data,
            [
                0x04, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46
            ]
        );
    }

    #[test]
    fn guid_builder_round_trips_the_named_parts() {
        let guid = Guid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(guid.data[0..4], [0x78, 0x56, 0x34, 0x12]);
        assert_eq!(guid.data[4..6], [0xBC, 0x9A]);
        assert_eq!(guid.data[6..8], [0xF0, 0xDE]);
        assert_eq!(guid.data[8..16], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn ffi_struct_sizes_match_the_x64_abi() {
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::size_of::<Variant>(), 24);
        assert_eq!(std::mem::offset_of!(Variant, data), 8);
        assert_eq!(std::mem::size_of::<ShellExecuteInfoW>(), 112);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, cb_size), 0);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, f_mask), 4);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, hwnd), 8);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_verb), 16);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_file), 24);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_parameters), 32);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_directory), 40);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, n_show), 48);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, h_inst_app), 56);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_id_list), 64);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, lp_class), 72);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, hkey_class), 80);
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, dw_hot_key), 88);
        assert_eq!(
            std::mem::offset_of!(ShellExecuteInfoW, h_icon_or_monitor),
            96
        );
        assert_eq!(std::mem::offset_of!(ShellExecuteInfoW, h_process), 104);
    }

    #[test]
    fn zeroed_structs_have_the_expected_defaults() {
        let variant = Variant::zeroed();
        assert_eq!(variant.vt, VT_EMPTY);
        assert_eq!(variant.data, [0, 0]);

        let info = ShellExecuteInfoW::zeroed();
        assert_eq!(info.cb_size, 112);
        assert_eq!(info.f_mask, 0);
        assert!(info.hwnd.is_null());
        assert!(info.h_process.is_null());
    }

    #[test]
    fn hresult_helpers_classify_success_and_failure() {
        assert!(hresult_succeeded(S_OK));
        assert!(hresult_succeeded(S_FALSE));
        assert!(!hresult_succeeded(E_ACCESSDENIED));
        assert!(hresult_failed(E_ACCESSDENIED));
        assert!(!hresult_failed(S_FALSE));
        assert!(hresult_failed(HRESULT_FILE_NOT_FOUND));
        assert_eq!(HRESULT_FILE_NOT_FOUND, 0x8007_0002u32 as i32);
        assert_eq!(RPC_E_CHANGED_MODE, 0x8001_0106u32 as i32);
        assert_eq!(E_ACCESSDENIED, 0x8007_0005u32 as i32);
    }

    #[test]
    fn variant_bool_uses_the_com_encoding() {
        assert_eq!(variant_bool(true), -1);
        assert_eq!(variant_bool(false), 0);
        assert_eq!(VARIANT_BOOL_TRUE, -1);
        assert_eq!(VARIANT_BOOL_FALSE, 0);
    }

    #[test]
    fn com_guard_without_initialization_does_not_uninitialize() {
        // A guard that never initialized COM must not call CoUninitialize.
        let guard = ComGuard { uninit: false };
        drop(guard);
    }

    #[test]
    fn com_init_sta_balances_on_drop() {
        // Test threads are fresh, so this is a real S_OK/S_FALSE round trip.
        let guard = com_init_sta().expect("CoInitializeEx failed");
        drop(guard);
    }

    #[test]
    fn bstr_round_trip_preserves_text() {
        unsafe {
            let text = "Feather AV — firewall rule";
            let bstr = bstr_from_str(text);
            assert!(!bstr.is_null());
            assert_eq!(bstr_to_string(bstr), text);
            SysFreeString(bstr);

            let empty = bstr_from_str("");
            assert!(!empty.is_null());
            assert_eq!(bstr_to_string(empty), "");
            SysFreeString(empty);

            // A null BSTR is the empty string and must not be dereferenced.
            assert_eq!(bstr_to_string(std::ptr::null_mut()), "");
        }
    }
}

// ---------------------------------------------------------------------------
// GDI+ loaded dynamically from System32 at runtime.
//
// The dashboard does not link gdiplus.lib: `LoadLibraryExW` with
// `LOAD_LIBRARY_SEARCH_SYSTEM32` and `GetProcAddress` keep the binary's import
// table small, and a missing DLL or export simply leaves `GdiPlus::load`
// returning `None`, in which case the UI falls back to pure GDI drawing.
// Every signature mirrors gdiplusflat.h.
// ---------------------------------------------------------------------------

pub type FnGdiplusStartup = unsafe extern "system" fn(
    token: *mut usize,
    input: *const GdiplusStartupInput,
    output: *mut c_void,
) -> i32;
pub type FnGdiplusShutdown = unsafe extern "system" fn(token: usize);
pub type FnGdipCreateFromHdc =
    unsafe extern "system" fn(hdc: Hdc, graphics: *mut *mut c_void) -> i32;
pub type FnGdipDeleteGraphics = unsafe extern "system" fn(graphics: *mut c_void) -> i32;
pub type FnGdipSetInt = unsafe extern "system" fn(target: *mut c_void, value: i32) -> i32;
pub type FnGdipCreateSolidFill =
    unsafe extern "system" fn(color: u32, brush: *mut *mut c_void) -> i32;
pub type FnGdipDeleteBrush = unsafe extern "system" fn(brush: *mut c_void) -> i32;
pub type FnGdipDeletePen = unsafe extern "system" fn(pen: *mut c_void) -> i32;
pub type FnGdipCreatePen1 =
    unsafe extern "system" fn(color: u32, width: f32, unit: i32, pen: *mut *mut c_void) -> i32;
pub type FnGdipCreatePath = unsafe extern "system" fn(mode: i32, path: *mut *mut c_void) -> i32;
pub type FnGdipDeletePath = unsafe extern "system" fn(path: *mut c_void) -> i32;
pub type FnGdipPathHandle = unsafe extern "system" fn(path: *mut c_void) -> i32;
pub type FnGdipAddPathLine =
    unsafe extern "system" fn(path: *mut c_void, x1: f32, y1: f32, x2: f32, y2: f32) -> i32;
pub type FnGdipAddPathBezier = unsafe extern "system" fn(
    path: *mut c_void,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    x3: f32,
    y3: f32,
    x4: f32,
    y4: f32,
) -> i32;
pub type FnGdipAddPathArc = unsafe extern "system" fn(
    path: *mut c_void,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    start_angle: f32,
    sweep_angle: f32,
) -> i32;
pub type FnGdipAddPathEllipse =
    unsafe extern "system" fn(path: *mut c_void, x: f32, y: f32, width: f32, height: f32) -> i32;
pub type FnGdipAddPathRectangle =
    unsafe extern "system" fn(path: *mut c_void, x: f32, y: f32, width: f32, height: f32) -> i32;
pub type FnGdipDrawPath =
    unsafe extern "system" fn(graphics: *mut c_void, pen: *mut c_void, path: *mut c_void) -> i32;
pub type FnGdipFillPath =
    unsafe extern "system" fn(graphics: *mut c_void, brush: *mut c_void, path: *mut c_void) -> i32;
pub type FnGdipFillEllipse = unsafe extern "system" fn(
    graphics: *mut c_void,
    brush: *mut c_void,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
) -> i32;
pub type FnGdipFillRectangle = unsafe extern "system" fn(
    graphics: *mut c_void,
    brush: *mut c_void,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
) -> i32;
pub type FnGdipCreateLineBrush = unsafe extern "system" fn(
    point1: *const GpPointF,
    point2: *const GpPointF,
    color1: u32,
    color2: u32,
    wrap_mode: i32,
    brush: *mut *mut c_void,
) -> i32;
pub type FnGdipCreateFontFamily = unsafe extern "system" fn(
    name: *const u16,
    collection: *mut c_void,
    family: *mut *mut c_void,
) -> i32;
pub type FnGdipDeleteFontFamily = unsafe extern "system" fn(family: *mut c_void) -> i32;
pub type FnGdipCreateFont = unsafe extern "system" fn(
    family: *const c_void,
    em_size: f32,
    style: i32,
    unit: i32,
    font: *mut *mut c_void,
) -> i32;
pub type FnGdipDeleteFont = unsafe extern "system" fn(font: *mut c_void) -> i32;
pub type FnGdipGetFontHeight = unsafe extern "system" fn(
    font: *const c_void,
    graphics: *const c_void,
    height: *mut f32,
) -> i32;
pub type FnGdipDrawString = unsafe extern "system" fn(
    graphics: *mut c_void,
    text: *const u16,
    length: i32,
    font: *const c_void,
    layout: *const GpRectF,
    format: *const c_void,
    brush: *const c_void,
) -> i32;
pub type FnGdipCreateStringFormat =
    unsafe extern "system" fn(flags: i32, language: u16, format: *mut *mut c_void) -> i32;
pub type FnGdipDeleteStringFormat = unsafe extern "system" fn(format: *mut c_void) -> i32;

/// Dynamically loaded GDI+ entry points and startup token.
pub struct GdiPlus {
    module: *mut c_void,
    token: usize,
    startup: FnGdiplusStartup,
    shutdown: FnGdiplusShutdown,
    pub create_from_hdc: FnGdipCreateFromHdc,
    pub delete_graphics: FnGdipDeleteGraphics,
    pub set_smoothing_mode: FnGdipSetInt,
    pub set_pixel_offset_mode: FnGdipSetInt,
    pub set_text_rendering_hint: FnGdipSetInt,
    pub create_solid_fill: FnGdipCreateSolidFill,
    pub delete_brush: FnGdipDeleteBrush,
    pub delete_pen: FnGdipDeletePen,
    pub create_pen1: FnGdipCreatePen1,
    pub set_pen_start_cap: FnGdipSetInt,
    pub set_pen_end_cap: FnGdipSetInt,
    pub set_pen_line_join: FnGdipSetInt,
    pub create_path: FnGdipCreatePath,
    pub delete_path: FnGdipDeletePath,
    pub start_path_figure: FnGdipPathHandle,
    pub close_path_figure: FnGdipPathHandle,
    pub add_path_line: FnGdipAddPathLine,
    pub add_path_bezier: FnGdipAddPathBezier,
    pub add_path_arc: FnGdipAddPathArc,
    pub add_path_ellipse: FnGdipAddPathEllipse,
    pub add_path_rectangle: FnGdipAddPathRectangle,
    pub draw_path: FnGdipDrawPath,
    pub fill_path: FnGdipFillPath,
    pub fill_ellipse: FnGdipFillEllipse,
    pub fill_rectangle: FnGdipFillRectangle,
    pub create_line_brush: FnGdipCreateLineBrush,
    pub create_font_family: FnGdipCreateFontFamily,
    pub delete_font_family: FnGdipDeleteFontFamily,
    pub create_font: FnGdipCreateFont,
    pub delete_font: FnGdipDeleteFont,
    pub get_font_height: FnGdipGetFontHeight,
    pub draw_string: FnGdipDrawString,
    pub create_string_format: FnGdipCreateStringFormat,
    pub delete_string_format: FnGdipDeleteStringFormat,
    pub set_string_format_align: FnGdipSetInt,
    pub set_string_format_line_align: FnGdipSetInt,
    pub set_string_format_trimming: FnGdipSetInt,
    pub set_string_format_flags: FnGdipSetInt,
    pub set_string_format_hotkey_prefix: FnGdipSetInt,
}

impl GdiPlus {
    /// Load `gdiplus.dll` from System32 only and resolve every entry point.
    /// Returns `None` on any failure; the caller must then use GDI drawing.
    pub fn load() -> Option<Self> {
        unsafe {
            let dll = wide("gdiplus.dll");
            let module = LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if module.is_null() {
                return None;
            }
            let Some(mut gp) = resolve_gdiplus(module) else {
                FreeLibrary(module);
                return None;
            };
            let input = GdiplusStartupInput::new();
            let mut token = 0usize;
            let status = (gp.startup)(&mut token, &input, std::ptr::null_mut());
            if status != 0 || token == 0 {
                FreeLibrary(module);
                return None;
            }
            gp.token = token;
            Some(gp)
        }
    }
}

impl Drop for GdiPlus {
    fn drop(&mut self) {
        unsafe {
            if self.token != 0 {
                (self.shutdown)(self.token);
                self.token = 0;
            }
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = std::ptr::null_mut();
            }
        }
    }
}

unsafe fn resolve_gdiplus(module: *mut c_void) -> Option<GdiPlus> {
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let entry = GetProcAddress(module, concat!($name, "\0").as_ptr())?;
            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(entry)
        }};
    }

    Some(GdiPlus {
        module,
        token: 0,
        startup: sym!("GdiplusStartup", FnGdiplusStartup),
        shutdown: sym!("GdiplusShutdown", FnGdiplusShutdown),
        create_from_hdc: sym!("GdipCreateFromHDC", FnGdipCreateFromHdc),
        delete_graphics: sym!("GdipDeleteGraphics", FnGdipDeleteGraphics),
        set_smoothing_mode: sym!("GdipSetSmoothingMode", FnGdipSetInt),
        set_pixel_offset_mode: sym!("GdipSetPixelOffsetMode", FnGdipSetInt),
        set_text_rendering_hint: sym!("GdipSetTextRenderingHint", FnGdipSetInt),
        create_solid_fill: sym!("GdipCreateSolidFill", FnGdipCreateSolidFill),
        delete_brush: sym!("GdipDeleteBrush", FnGdipDeleteBrush),
        delete_pen: sym!("GdipDeletePen", FnGdipDeletePen),
        create_pen1: sym!("GdipCreatePen1", FnGdipCreatePen1),
        set_pen_start_cap: sym!("GdipSetPenStartCap", FnGdipSetInt),
        set_pen_end_cap: sym!("GdipSetPenEndCap", FnGdipSetInt),
        set_pen_line_join: sym!("GdipSetPenLineJoin", FnGdipSetInt),
        create_path: sym!("GdipCreatePath", FnGdipCreatePath),
        delete_path: sym!("GdipDeletePath", FnGdipDeletePath),
        start_path_figure: sym!("GdipStartPathFigure", FnGdipPathHandle),
        close_path_figure: sym!("GdipClosePathFigure", FnGdipPathHandle),
        add_path_line: sym!("GdipAddPathLine", FnGdipAddPathLine),
        add_path_bezier: sym!("GdipAddPathBezier", FnGdipAddPathBezier),
        add_path_arc: sym!("GdipAddPathArc", FnGdipAddPathArc),
        add_path_ellipse: sym!("GdipAddPathEllipse", FnGdipAddPathEllipse),
        add_path_rectangle: sym!("GdipAddPathRectangle", FnGdipAddPathRectangle),
        draw_path: sym!("GdipDrawPath", FnGdipDrawPath),
        fill_path: sym!("GdipFillPath", FnGdipFillPath),
        fill_ellipse: sym!("GdipFillEllipse", FnGdipFillEllipse),
        fill_rectangle: sym!("GdipFillRectangle", FnGdipFillRectangle),
        create_line_brush: sym!("GdipCreateLineBrush", FnGdipCreateLineBrush),
        create_font_family: sym!("GdipCreateFontFamilyFromName", FnGdipCreateFontFamily),
        delete_font_family: sym!("GdipDeleteFontFamily", FnGdipDeleteFontFamily),
        create_font: sym!("GdipCreateFont", FnGdipCreateFont),
        delete_font: sym!("GdipDeleteFont", FnGdipDeleteFont),
        get_font_height: sym!("GdipGetFontHeight", FnGdipGetFontHeight),
        draw_string: sym!("GdipDrawString", FnGdipDrawString),
        create_string_format: sym!("GdipCreateStringFormat", FnGdipCreateStringFormat),
        delete_string_format: sym!("GdipDeleteStringFormat", FnGdipDeleteStringFormat),
        set_string_format_align: sym!("GdipSetStringFormatAlign", FnGdipSetInt),
        set_string_format_line_align: sym!("GdipSetStringFormatLineAlign", FnGdipSetInt),
        set_string_format_trimming: sym!("GdipSetStringFormatTrimming", FnGdipSetInt),
        set_string_format_flags: sym!("GdipSetStringFormatFlags", FnGdipSetInt),
        set_string_format_hotkey_prefix: sym!("GdipSetStringFormatHotkeyPrefix", FnGdipSetInt),
    })
}

// ---------------------------------------------------------------------------
// GDI+ session façade.
//
// `GdiPlus` above exposes the raw entry points used by the dashboard. The
// `GdiplusSession` below is a smaller, self-contained handle: it resolves only
// the exports its drawing helpers need (an optional export that is missing
// only disables the method that uses it), keeps every GDI+ status contained,
// and turns null handles or missing exports into no-ops instead of panics.
// ---------------------------------------------------------------------------

/// Opaque `GpGraphics*`.
#[allow(dead_code)]
pub type GdipGraphics = *mut c_void;
/// Opaque `GpBrush*`.
#[allow(dead_code)]
pub type GdipBrush = *mut c_void;
/// Opaque `GpPen*`.
#[allow(dead_code)]
pub type GdipPen = *mut c_void;
/// Opaque `GpPath*`.
#[allow(dead_code)]
pub type GdipPath = *mut c_void;

/// `GdipCreateLinearGradientBrush(point1, point2, color1, color2, brush)`.
#[allow(dead_code)]
pub type FnGdipCreateLinearGradientBrush = unsafe extern "system" fn(
    point1: *const GpPointF,
    point2: *const GpPointF,
    color1: u32,
    color2: u32,
    brush: *mut *mut c_void,
) -> i32;
/// `GdipDrawEllipse(graphics, pen, x, y, width, height)`.
#[allow(dead_code)]
pub type FnGdipDrawEllipse = unsafe extern "system" fn(
    graphics: *mut c_void,
    pen: *mut c_void,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
) -> i32;
/// `GdipDrawLine(graphics, pen, x1, y1, x2, y2)`.
#[allow(dead_code)]
pub type FnGdipDrawLine = unsafe extern "system" fn(
    graphics: *mut c_void,
    pen: *mut c_void,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
) -> i32;

/// Function pointers resolved from `gdiplus.dll`. Every entry is optional so a
/// missing export only disables the method that needs it.
struct GdiplusApi {
    startup: Option<FnGdiplusStartup>,
    shutdown: Option<FnGdiplusShutdown>,
    create_from_hdc: Option<FnGdipCreateFromHdc>,
    delete_graphics: Option<FnGdipDeleteGraphics>,
    set_smoothing_mode: Option<FnGdipSetInt>,
    set_pixel_offset_mode: Option<FnGdipSetInt>,
    set_compositing_quality: Option<FnGdipSetInt>,
    create_solid_fill: Option<FnGdipCreateSolidFill>,
    create_linear_gradient_brush: Option<FnGdipCreateLinearGradientBrush>,
    delete_brush: Option<FnGdipDeleteBrush>,
    create_pen1: Option<FnGdipCreatePen1>,
    delete_pen: Option<FnGdipDeletePen>,
    create_path: Option<FnGdipCreatePath>,
    delete_path: Option<FnGdipDeletePath>,
    add_path_arc: Option<FnGdipAddPathArc>,
    add_path_line: Option<FnGdipAddPathLine>,
    add_path_ellipse: Option<FnGdipAddPathEllipse>,
    add_path_rectangle: Option<FnGdipAddPathRectangle>,
    start_path_figure: Option<FnGdipPathHandle>,
    close_path_figure: Option<FnGdipPathHandle>,
    create_line_brush: Option<FnGdipCreateLineBrush>,
    fill_path: Option<FnGdipFillPath>,
    draw_path: Option<FnGdipDrawPath>,
    fill_ellipse: Option<FnGdipFillEllipse>,
    draw_ellipse: Option<FnGdipDrawEllipse>,
    draw_line: Option<FnGdipDrawLine>,
    fill_rectangle: Option<FnGdipFillRectangle>,
}

/// A live GDI+ session loaded from `System32\gdiplus.dll` at runtime, with no
/// link-time dependency on `gdiplus.lib`.
///
/// `start` returns `None` when the DLL or `GdiplusStartup` is unavailable.
/// `Drop` balances `GdiplusStartup` with `GdiplusShutdown` and then releases
/// the module, so a partially initialized value can never be dropped unsafely.
#[allow(dead_code)]
pub struct GdiplusSession {
    module: *mut c_void,
    token: usize,
    api: GdiplusApi,
}

#[allow(dead_code)]
impl GdiplusSession {
    /// Load `gdiplus.dll` from System32 only and start GDI+.
    pub fn start() -> Option<Self> {
        unsafe {
            let dll = wide("gdiplus.dll");
            let module = LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if module.is_null() {
                return None;
            }

            let api = resolve_gdiplus_session(module);
            let (Some(startup), Some(_)) = (api.startup, api.shutdown) else {
                // Without both entry points GDI+ could not be started and
                // shut down again safely.
                FreeLibrary(module);
                return None;
            };

            let input = GdiplusStartupInput::new();
            let mut token = 0usize;
            let status = startup(&mut token, &input, std::ptr::null_mut());
            if status != 0 || token == 0 {
                // GdiplusStartup failed: there is no token to shut down, and
                // GdiplusShutdown must not be called.
                FreeLibrary(module);
                return None;
            }
            Some(Self { module, token, api })
        }
    }

    /// `GdipCreateFromHDC(hdc, &graphics)`. `None` for a null HDC, a missing
    /// export, or a non-`Ok` status.
    pub fn graphics_from_hdc(&self, hdc: Hdc) -> Option<GdipGraphics> {
        if hdc.is_null() {
            return None;
        }
        let create = self.api.create_from_hdc?;
        unsafe {
            let mut graphics: GdipGraphics = std::ptr::null_mut();
            let status = create(hdc, &mut graphics);
            if status == 0 && !graphics.is_null() {
                Some(graphics)
            } else {
                None
            }
        }
    }

    /// `GdipDeleteGraphics`. A null handle is a no-op.
    pub fn delete_graphics(&self, g: GdipGraphics) {
        if g.is_null() {
            return;
        }
        if let Some(delete) = self.api.delete_graphics {
            unsafe { delete(g) };
        }
    }

    /// Best-effort quality settings: anti-aliased smoothing (4), high-quality
    /// pixel offset (2), and high-quality compositing (2). Statuses are ignored.
    pub fn set_quality(&self, g: GdipGraphics) {
        if g.is_null() {
            return;
        }
        unsafe {
            if let Some(set) = self.api.set_smoothing_mode {
                set(g, 4);
            }
            if let Some(set) = self.api.set_pixel_offset_mode {
                set(g, 2);
            }
            if let Some(set) = self.api.set_compositing_quality {
                set(g, 2);
            }
        }
    }

    /// `GdipCreateSolidFill(argb, &brush)`.
    pub fn solid_brush(&self, argb: u32) -> Option<GdipBrush> {
        let create = self.api.create_solid_fill?;
        unsafe {
            let mut brush: GdipBrush = std::ptr::null_mut();
            let status = create(argb, &mut brush);
            if status == 0 && !brush.is_null() {
                Some(brush)
            } else {
                None
            }
        }
    }

    /// `GdipCreateLinearGradientBrush(&p1, &p2, argb1, argb2, &brush)`.
    #[allow(clippy::too_many_arguments)]
    pub fn linear_gradient_brush(
        &self,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        argb1: u32,
        argb2: u32,
    ) -> Option<GdipBrush> {
        let create = self.api.create_linear_gradient_brush?;
        let point1 = GpPointF { x: x1, y: y1 };
        let point2 = GpPointF { x: x2, y: y2 };
        unsafe {
            let mut brush: GdipBrush = std::ptr::null_mut();
            let status = create(&point1, &point2, argb1, argb2, &mut brush);
            if status == 0 && !brush.is_null() {
                Some(brush)
            } else {
                None
            }
        }
    }

    /// `GdipDeleteBrush`. A null handle is a no-op.
    pub fn delete_brush(&self, b: GdipBrush) {
        if b.is_null() {
            return;
        }
        if let Some(delete) = self.api.delete_brush {
            unsafe { delete(b) };
        }
    }

    /// `GdipCreatePen1(argb, width, UnitPixel, &pen)`. `UnitPixel` is 2.
    pub fn pen(&self, argb: u32, width: f32) -> Option<GdipPen> {
        let create = self.api.create_pen1?;
        unsafe {
            let mut pen: GdipPen = std::ptr::null_mut();
            let status = create(argb, width, 2, &mut pen);
            if status == 0 && !pen.is_null() {
                Some(pen)
            } else {
                None
            }
        }
    }

    /// `GdipDeletePen`. A null handle is a no-op.
    pub fn delete_pen(&self, p: GdipPen) {
        if p.is_null() {
            return;
        }
        if let Some(delete) = self.api.delete_pen {
            unsafe { delete(p) };
        }
    }

    /// `GdipCreatePath(fill_mode, &path)`. `0` is `FillModeAlternate`; `1` is
    /// `FillModeWinding`, which callers use when combining overlapping arcs.
    pub fn create_path(&self, fill_mode: i32) -> Option<GdipPath> {
        let create = self.api.create_path?;
        unsafe {
            let mut path: GdipPath = std::ptr::null_mut();
            let status = create(fill_mode, &mut path);
            if status == 0 && !path.is_null() {
                Some(path)
            } else {
                None
            }
        }
    }

    /// `GdipCreatePath(FillModeAlternate, &path)`. `FillModeAlternate` is 0.
    pub fn path(&self) -> Option<GdipPath> {
        self.create_path(0)
    }

    /// `GdipCreateLineBrush(&start, &end, color1, color2, WrapModeTile, &brush)`.
    pub fn create_line_brush(
        &self,
        start: GpPointF,
        end: GpPointF,
        color1: u32,
        color2: u32,
    ) -> Option<GdipBrush> {
        let create = self.api.create_line_brush?;
        unsafe {
            let mut brush: GdipBrush = std::ptr::null_mut();
            // WrapModeTile is 0.
            let status = create(&start, &end, color1, color2, 0, &mut brush);
            if status == 0 && !brush.is_null() {
                Some(brush)
            } else {
                None
            }
        }
    }

    /// Alias for [`Self::solid_brush`].
    pub fn create_solid_fill(&self, argb: u32) -> Option<GdipBrush> {
        self.solid_brush(argb)
    }

    /// Alias for [`Self::pen`].
    pub fn create_pen(&self, argb: u32, width: f32) -> Option<GdipPen> {
        self.pen(argb, width)
    }

    /// `GdipDeletePath`. A null handle is a no-op.
    pub fn delete_path(&self, p: GdipPath) {
        if p.is_null() {
            return;
        }
        if let Some(delete) = self.api.delete_path {
            unsafe { delete(p) };
        }
    }

    /// `GdipAddPathArc(path, x, y, w, h, start_deg, sweep_deg)`.
    #[allow(clippy::too_many_arguments)]
    pub fn path_add_arc(
        &self,
        p: GdipPath,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        start_deg: f32,
        sweep_deg: f32,
    ) {
        if p.is_null() {
            return;
        }
        if let Some(add) = self.api.add_path_arc {
            unsafe { add(p, x, y, w, h, start_deg, sweep_deg) };
        }
    }

    /// `GdipAddPathLine(path, x1, y1, x2, y2)`.
    pub fn path_add_line(&self, p: GdipPath, x1: f32, y1: f32, x2: f32, y2: f32) {
        if p.is_null() {
            return;
        }
        if let Some(add) = self.api.add_path_line {
            unsafe { add(p, x1, y1, x2, y2) };
        }
    }

    /// `GdipClosePathFigure(path)`.
    pub fn path_close(&self, p: GdipPath) {
        if p.is_null() {
            return;
        }
        if let Some(close) = self.api.close_path_figure {
            unsafe { close(p) };
        }
    }

    /// Alias for [`Self::path_add_arc`].
    #[allow(clippy::too_many_arguments)]
    pub fn add_path_arc(
        &self,
        p: GdipPath,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        start_deg: f32,
        sweep_deg: f32,
    ) {
        self.path_add_arc(p, x, y, w, h, start_deg, sweep_deg);
    }

    /// Alias for [`Self::path_add_line`].
    pub fn add_path_line(&self, p: GdipPath, x1: f32, y1: f32, x2: f32, y2: f32) {
        self.path_add_line(p, x1, y1, x2, y2);
    }

    /// Alias for [`Self::path_close`].
    pub fn close_path_figure(&self, p: GdipPath) {
        self.path_close(p);
    }

    /// `GdipStartPathFigure(path)`.
    pub fn start_path_figure(&self, p: GdipPath) {
        if p.is_null() {
            return;
        }
        if let Some(start) = self.api.start_path_figure {
            unsafe { start(p) };
        }
    }

    /// `GdipAddPathEllipse(path, x, y, w, h)`.
    pub fn add_path_ellipse(&self, p: GdipPath, x: f32, y: f32, w: f32, h: f32) {
        if p.is_null() {
            return;
        }
        if let Some(add) = self.api.add_path_ellipse {
            unsafe { add(p, x, y, w, h) };
        }
    }

    /// `GdipAddPathRectangle(path, x, y, w, h)`.
    pub fn add_path_rectangle(&self, p: GdipPath, x: f32, y: f32, w: f32, h: f32) {
        if p.is_null() {
            return;
        }
        if let Some(add) = self.api.add_path_rectangle {
            unsafe { add(p, x, y, w, h) };
        }
    }

    /// `GdipFillPath(graphics, brush, path)`.
    pub fn fill_path(&self, g: GdipGraphics, brush: GdipBrush, path: GdipPath) {
        if g.is_null() || brush.is_null() || path.is_null() {
            return;
        }
        if let Some(fill) = self.api.fill_path {
            unsafe { fill(g, brush, path) };
        }
    }

    /// `GdipDrawPath(graphics, pen, path)`.
    pub fn draw_path(&self, g: GdipGraphics, pen: GdipPen, path: GdipPath) {
        if g.is_null() || pen.is_null() || path.is_null() {
            return;
        }
        if let Some(draw) = self.api.draw_path {
            unsafe { draw(g, pen, path) };
        }
    }

    /// `GdipFillEllipse(graphics, brush, x, y, w, h)`.
    pub fn fill_ellipse(&self, g: GdipGraphics, brush: GdipBrush, x: f32, y: f32, w: f32, h: f32) {
        if g.is_null() || brush.is_null() {
            return;
        }
        if let Some(fill) = self.api.fill_ellipse {
            unsafe { fill(g, brush, x, y, w, h) };
        }
    }

    /// `GdipDrawEllipse(graphics, pen, x, y, w, h)`.
    pub fn draw_ellipse(&self, g: GdipGraphics, pen: GdipPen, x: f32, y: f32, w: f32, h: f32) {
        if g.is_null() || pen.is_null() {
            return;
        }
        if let Some(draw) = self.api.draw_ellipse {
            unsafe { draw(g, pen, x, y, w, h) };
        }
    }

    /// `GdipDrawLine(graphics, pen, x1, y1, x2, y2)`.
    pub fn draw_line(&self, g: GdipGraphics, pen: GdipPen, x1: f32, y1: f32, x2: f32, y2: f32) {
        if g.is_null() || pen.is_null() {
            return;
        }
        if let Some(draw) = self.api.draw_line {
            unsafe { draw(g, pen, x1, y1, x2, y2) };
        }
    }

    /// `GdipFillRectangle(graphics, brush, x, y, w, h)` (the float overload).
    pub fn fill_rect(&self, g: GdipGraphics, brush: GdipBrush, x: f32, y: f32, w: f32, h: f32) {
        if g.is_null() || brush.is_null() {
            return;
        }
        if let Some(fill) = self.api.fill_rectangle {
            unsafe { fill(g, brush, x, y, w, h) };
        }
    }

    /// Alias for [`Self::fill_rect`] (`GdipFillRectangle` float overload).
    pub fn fill_rectangle(
        &self,
        g: GdipGraphics,
        brush: GdipBrush,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
    ) {
        self.fill_rect(g, brush, x, y, w, h);
    }
}

impl Drop for GdiplusSession {
    fn drop(&mut self) {
        unsafe {
            if self.token != 0 {
                if let Some(shutdown) = self.api.shutdown {
                    shutdown(self.token);
                }
                self.token = 0;
            }
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = std::ptr::null_mut();
            }
        }
    }
}

unsafe fn resolve_gdiplus_session(module: *mut c_void) -> GdiplusApi {
    macro_rules! opt_sym {
        ($name:literal, $ty:ty) => {{
            GetProcAddress(module, concat!($name, "\0").as_ptr()).map(|entry| {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(entry)
            })
        }};
    }

    GdiplusApi {
        startup: opt_sym!("GdiplusStartup", FnGdiplusStartup),
        shutdown: opt_sym!("GdiplusShutdown", FnGdiplusShutdown),
        create_from_hdc: opt_sym!("GdipCreateFromHDC", FnGdipCreateFromHdc),
        delete_graphics: opt_sym!("GdipDeleteGraphics", FnGdipDeleteGraphics),
        set_smoothing_mode: opt_sym!("GdipSetSmoothingMode", FnGdipSetInt),
        set_pixel_offset_mode: opt_sym!("GdipSetPixelOffsetMode", FnGdipSetInt),
        set_compositing_quality: opt_sym!("GdipSetCompositingQuality", FnGdipSetInt),
        create_solid_fill: opt_sym!("GdipCreateSolidFill", FnGdipCreateSolidFill),
        create_linear_gradient_brush: opt_sym!(
            "GdipCreateLinearGradientBrush",
            FnGdipCreateLinearGradientBrush
        ),
        delete_brush: opt_sym!("GdipDeleteBrush", FnGdipDeleteBrush),
        create_pen1: opt_sym!("GdipCreatePen1", FnGdipCreatePen1),
        delete_pen: opt_sym!("GdipDeletePen", FnGdipDeletePen),
        create_path: opt_sym!("GdipCreatePath", FnGdipCreatePath),
        delete_path: opt_sym!("GdipDeletePath", FnGdipDeletePath),
        add_path_arc: opt_sym!("GdipAddPathArc", FnGdipAddPathArc),
        add_path_line: opt_sym!("GdipAddPathLine", FnGdipAddPathLine),
        add_path_ellipse: opt_sym!("GdipAddPathEllipse", FnGdipAddPathEllipse),
        add_path_rectangle: opt_sym!("GdipAddPathRectangle", FnGdipAddPathRectangle),
        start_path_figure: opt_sym!("GdipStartPathFigure", FnGdipPathHandle),
        close_path_figure: opt_sym!("GdipClosePathFigure", FnGdipPathHandle),
        create_line_brush: opt_sym!("GdipCreateLineBrush", FnGdipCreateLineBrush),
        fill_path: opt_sym!("GdipFillPath", FnGdipFillPath),
        draw_path: opt_sym!("GdipDrawPath", FnGdipDrawPath),
        fill_ellipse: opt_sym!("GdipFillEllipse", FnGdipFillEllipse),
        draw_ellipse: opt_sym!("GdipDrawEllipse", FnGdipDrawEllipse),
        draw_line: opt_sym!("GdipDrawLine", FnGdipDrawLine),
        fill_rectangle: opt_sym!("GdipFillRectangle", FnGdipFillRectangle),
    }
}

#[cfg(test)]
mod gdiplus_ffi_tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn new_ffi_struct_sizes_match_the_x64_abi() {
        assert_eq!(std::mem::size_of::<GpPointF>(), 8);
        assert_eq!(std::mem::size_of::<GpRectF>(), 16);
        assert_eq!(std::mem::size_of::<TrackMouseEventData>(), 24);
        assert_eq!(std::mem::offset_of!(TrackMouseEventData, cb_size), 0);
        assert_eq!(std::mem::offset_of!(TrackMouseEventData, dw_flags), 4);
        assert_eq!(std::mem::offset_of!(TrackMouseEventData, hwnd_track), 8);
        assert_eq!(std::mem::offset_of!(TrackMouseEventData, dw_hover_time), 16);
        assert_eq!(std::mem::size_of::<GdiplusStartupInput>(), 24);
        assert_eq!(
            std::mem::offset_of!(GdiplusStartupInput, gdiplus_version),
            0
        );
        assert_eq!(
            std::mem::offset_of!(GdiplusStartupInput, debug_event_callback),
            8
        );
        assert_eq!(
            std::mem::offset_of!(GdiplusStartupInput, suppress_background_thread),
            16
        );
        assert_eq!(
            std::mem::offset_of!(GdiplusStartupInput, suppress_external_codecs),
            20
        );
    }

    #[test]
    fn startup_input_defaults_match_gdiplus_1() {
        let input = GdiplusStartupInput::new();
        assert_eq!(input.gdiplus_version, 1);
        assert!(input.debug_event_callback.is_null());
        assert_eq!(input.suppress_background_thread, 0);
        assert_eq!(input.suppress_external_codecs, 0);
    }

    #[test]
    fn track_mouse_data_constructor_fills_the_size() {
        let hwnd = 0x1234usize as Hwnd;
        let data = TrackMouseEventData::new(TME_LEAVE, hwnd);
        assert_eq!(
            data.cb_size,
            std::mem::size_of::<TrackMouseEventData>() as u32
        );
        assert_eq!(data.dw_flags, TME_LEAVE);
        assert_eq!(data.hwnd_track, hwnd);
        assert_eq!(data.dw_hover_time, 0);
        assert_eq!(SPI_GETCLIENTAREAANIMATION, 0x1042);
        // winuser.h: TME_LEAVE is 0x0002 (TME_HOVER is 1).
        assert_eq!(TME_LEAVE, 2);
        assert_eq!(SRCCOPY, 0x00CC_0020);
    }

    #[test]
    fn track_mouse_leave_rejects_a_null_window() {
        assert!(!track_mouse_leave(std::ptr::null_mut()));
    }

    #[test]
    fn client_area_animation_query_is_callable() {
        // The answer depends on the machine's accessibility settings; the
        // helper must simply return without panicking.
        let _ = client_area_animation_enabled();
    }

    #[test]
    fn gdiplus_session_smoke_is_optional() {
        // A machine without gdiplus.dll must not fail the suite.
        let Some(session) = GdiplusSession::start() else {
            return;
        };

        // Null handles are rejected without calling into GDI+.
        assert!(session.graphics_from_hdc(std::ptr::null_mut()).is_none());
        session.set_quality(std::ptr::null_mut());
        session.delete_graphics(std::ptr::null_mut());
        session.delete_brush(std::ptr::null_mut());
        session.delete_pen(std::ptr::null_mut());
        session.delete_path(std::ptr::null_mut());
        session.path_add_arc(std::ptr::null_mut(), 0.0, 0.0, 10.0, 10.0, 0.0, 180.0);
        session.path_add_line(std::ptr::null_mut(), 0.0, 0.0, 10.0, 10.0);
        session.path_close(std::ptr::null_mut());
        session.fill_path(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        session.draw_path(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        session.fill_ellipse(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0.0,
            0.0,
            10.0,
            10.0,
        );
        session.draw_ellipse(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0.0,
            0.0,
            10.0,
            10.0,
        );
        session.draw_line(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0.0,
            0.0,
            10.0,
            10.0,
        );
        session.fill_rect(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0.0,
            0.0,
            10.0,
            10.0,
        );

        // Resource creation and release should round-trip when the exports
        // are available; a missing export simply yields `None`.
        if let Some(brush) = session.solid_brush(0xFFFF_0000) {
            session.delete_brush(brush);
        }
        if let Some(brush) =
            session.linear_gradient_brush(0.0, 0.0, 0.0, 10.0, 0xFFFF_0000, 0xFF00_0000)
        {
            session.delete_brush(brush);
        }
        if let Some(pen) = session.pen(0xFF00_0000, 1.0) {
            session.delete_pen(pen);
        }
        if let Some(path) = session.path() {
            session.path_add_arc(path, 0.0, 0.0, 10.0, 10.0, 0.0, 360.0);
            session.path_add_line(path, 0.0, 0.0, 10.0, 10.0);
            session.path_close(path);
            session.delete_path(path);
        }
    }
}
