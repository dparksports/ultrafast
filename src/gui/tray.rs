//! The tray half of the GUI: a shield icon, a four-item menu, passive
//! toasts. A launcher, watcher and notifier - never a second engine. All
//! actions route through self-spawned verbs (journal-ahead CLI paths).

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, GetCursorPos,
    PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu, HICON, HWND_MESSAGE,
    MENU_ITEM_FLAGS, MF_GRAYED, MF_SEPARATOR, MF_STRING, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TPM_RETURNCMD, TRACK_POPUP_MENU_FLAGS, WINDOW_STYLE, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP,
    WM_USER, WNDCLASSW,
};
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

use super::wide;

const TRAY_MSG: u32 = WM_USER + 1;
const M_HEADER: usize = 0;
const M_OPEN: usize = 1001;
const M_BLOCKSITE: usize = 1006;
const M_SIMULATE: usize = 1007;
const M_UPDATE: usize = 1008;
const M_PAUSE: usize = 1002;
const M_RESUME: usize = 1003;
const M_ELEVATE: usize = 1004;
const M_STOP: usize = 1005;

/// Create the tray: message-only window (owns the callback) + the icon.
/// Returns the hwnd; the shared pump in gui::run dispatches it.
pub fn create(hinst: HINSTANCE) -> HWND {
    unsafe {
        let class_name = w!("ultrafast_tray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst,
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            class_name,
            w!("ultrafast"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            HWND_MESSAGE, // message-only: invisible, no taskbar entry
            None,
            hinst,
            None,
        ) else {
            return HWND::default();
        };

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = TRAY_MSG;
        nid.hIcon = shield_icon();
        let mut tip: [u16; 128] = [0; 128];
        let text: Vec<u16> = format!(
            "ultrafast {} - Windows background apps, off the internet",
            crate::VERSION,
        )
        .encode_utf16()
        .take(127)
        .collect();
        tip[..text.len()].copy_from_slice(&text);
        nid.szTip = tip;
        if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
            // no tray (weird shell): keep going, the window still works
        }
        hwnd
    }
}

pub fn remove(hwnd: HWND) {
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

/// 32x32 green shield HICON generated in code - the product's face is
/// generated, like everything else here. 32-bpp color rows, opaque AND
/// mask. CreateIcon color bits are DIB-ordered: each pixel is a u32
/// 0xAARRGGBB, which on little-endian means bytes [B, G, R, A].
fn shield_icon() -> HICON {
    const W: i32 = 32;
    const H: i32 = 32;
    let mut argb = Vec::with_capacity((W * H) as usize * 4);
    for y in 0..H {
        for x in 0..W {
            let taper = (W / 2).saturating_sub(y * (W / 6) / (H / 2)).max(4);
            let on = y < H / 2 || (x >= W / 2 - taper && x < W / 2 + taper);
            let (r, g, b) = if on {
                (0x2e, 0xa8, 0x4f)
            } else {
                (0x1b, 0x1b, 0x1b)
            };
            argb.extend_from_slice(&[b, g, r, 0xff]);
        }
    }
    unsafe {
        CreateIcon(
            None, // hinstance
            W,
            H,
            1,                                          // cplanes
            32,                                         // cbitspixel
            vec![0u8; ((W * H) / 8) as usize].as_ptr(), // opaque AND mask
            argb.as_ptr(),
        )
        .unwrap_or_default()
    }
}

/// Passive toast via WinRT. Uses the PowerShell AUMID (an
/// already-registered system AppUserModelID), so no COM registration of
/// our own - inline buttons land later with a proper AUMID; passive
/// first, per the no-dialogs rule.
pub fn toast(title: &str, body: &str) {
    use windows::Data::Xml::Dom::XmlDocument;
    // (WinRT calls in 0.58 are safe-marked; no unsafe block needed)
    {
        let xml = format!(
            r#"<toast><visual><binding template="ToastGeneric"><text>{title}</text><text>{body}</text></binding></visual></toast>"#
        );
        let Ok(doc) = XmlDocument::new() else { return };
        if doc.LoadXml(&HSTRING::from(&xml)).is_err() {
            return;
        }
        // Factory method lives on ToastNotification (IToastNotificationFactory).
        let Ok(n) = ToastNotification::CreateToastNotification(&doc) else {
            return;
        };
        let aumid =
            HSTRING::from("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0");
        if let Ok(notifier) = ToastNotificationManager::CreateToastNotifierWithId(&aumid) {
            let _ = notifier.Show(&n);
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        TRAY_MSG => match (wp.0 & 0xFFFF) as u32 {
            WM_LBUTTONUP | WM_RBUTTONUP => {
                show_menu(hwnd);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        },
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

unsafe fn show_menu(hwnd: HWND) {
    let Ok(menu) = CreatePopupMenu() else { return };
    let grayed = MENU_ITEM_FLAGS(MF_GRAYED.0);
    let string = MENU_ITEM_FLAGS(MF_STRING.0);
    let elevated = crate::fw::is_elevated();
    let header = if elevated {
        "ultrafast - protecting"
    } else {
        "ultrafast - NOT protecting"
    };
    let items: [(usize, &str, MENU_ITEM_FLAGS); 10] = [
        (M_HEADER, header, grayed),
        (M_HEADER, "", MENU_ITEM_FLAGS(MF_SEPARATOR.0)),
        (M_OPEN, "Open activity", string),
        (M_BLOCKSITE, "Block a site...", string),
        (M_SIMULATE, "Simulate watched process...", string),
        (M_UPDATE, "Check for updates", string),
        (M_PAUSE, "Pause protection for 1 hour", string),
        (M_RESUME, "Resume protection now", string),
        // the way back after a declined UAC prompt
        (
            M_ELEVATE,
            "Elevate now (UAC prompt)",
            if elevated { grayed } else { string },
        ),
        (M_STOP, "Stop ultrafast", string),
    ];
    for (id, label, flags) in items {
        let _ = AppendMenuW(menu, flags, id, PCWSTR(wide(label).as_ptr()));
    }
    let mut pt = POINT::default();
    if GetCursorPos(&mut pt).is_err() {
        return;
    }
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TRACK_POPUP_MENU_FLAGS(TPM_LEFTALIGN.0 | TPM_BOTTOMALIGN.0 | TPM_RETURNCMD.0),
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    match cmd.0 as usize {
        M_OPEN => super::show_app_window(),
        M_BLOCKSITE => super::prompt::open(),
        M_UPDATE => {
            let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
            let events_arg = crate::paths::events_default()
                .to_string_lossy()
                .into_owned();
            match super::spawn_self_wait(&[
                "--update",
                "--state",
                &state_arg,
                "--events",
                &events_arg,
            ]) {
                Ok(s) if s.code() == Some(3) => toast("ultrafast", "You are up to date."),
                Ok(s) if s.code() == Some(0) => toast(
                    "ultrafast",
                    "Update installed - the new version is starting and replaces this one.",
                ),
                _ => toast(
                    "ultrafast",
                    "Update failed - see ultrafast-engine.log in the ultrafast data folder.",
                ),
            }
        }
        M_SIMULATE => {
            let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
            let events_arg = crate::paths::events_default()
                .to_string_lossy()
                .into_owned();
            let _ =
                super::spawn_self(&["--simulate", "--state", &state_arg, "--events", &events_arg]);
            toast(
                "ultrafast",
                "Simulation started (~30 s): a watch-listed probe transmits to a blocked address. Watch the activity window - everything is cleaned up afterwards.",
            );
        }
        M_PAUSE => {
            let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
            let _ = super::spawn_self(&["--pause", "--for", "60", "--state", &state_arg]);
            toast(
                "ultrafast",
                "Protection paused for 1 hour - it re-arms itself.",
            );
        }
        M_RESUME => {
            let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
            let _ = super::spawn_self(&["--unpause", "--state", &state_arg]);
            toast("ultrafast", "Protection resumed.");
        }
        M_ELEVATE => {
            // Release the single-instance hold, spawn the elevated
            // replacement, and get out of its way.
            super::elevate_now();
            remove(hwnd);
            PostQuitMessage(0);
        }
        M_STOP => super::stop_everything(hwnd),
        _ => {}
    }
}
