//! "Block a site..." - the user-initiated appointment affordance. A small
//! own-window prompt (edit + button, Enter submits): the user types a site
//! name, ultrafast blocks it trial-protected via the self-spawned CLI.
//! User-INITIATED, so it does not touch the no-unsolicited-dialogs rule.

use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{GetStockObject, HBRUSH, WHITE_BRUSH};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;

use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetDlgItem, GetWindowTextW,
    IsDialogMessageW, RegisterClassW, ShowWindow, TranslateMessage, HMENU, SW_SHOW, WM_CLOSE,
    WM_COMMAND, WM_CREATE, WNDCLASSW, WS_CHILD, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const IDC_EDIT: i32 = 1001;
const IDC_BLOCK: i32 = 1002;
const IDC_CANCEL: i32 = 1003;
const BN_CLICKED: u32 = 0;

/// Open the prompt on its own thread+pump; the tray menu returns
/// immediately (the main pump is untouched).
pub fn open() {
    std::thread::spawn(|| {
        unsafe { run_prompt() };
    });
}

unsafe fn run_prompt() {
    let hinst = HINSTANCE(
        windows::Win32::System::LibraryLoader::GetModuleHandleW(None)
            .unwrap_or_default()
            .0,
    );
    let class_name = windows::core::w!("ultrafast_prompt");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinst,
        hbrBackground: HBRUSH(GetStockObject(WHITE_BRUSH).0),
        lpszClassName: class_name,
        ..Default::default()
    };
    RegisterClassW(&wc);
    let Ok(hwnd) = CreateWindowExW(
        Default::default(),
        class_name,
        windows::core::w!("Block a site - ultrafast"),
        WS_OVERLAPPEDWINDOW,
        60,
        60,
        420,
        150,
        None,
        None,
        hinst,
        None,
    ) else {
        return;
    };
    let _ = ShowWindow(hwnd, SW_SHOW);
    let mut msg = Default::default();
    loop {
        let r = GetMessageW(&mut msg, None, 0, 0);
        if r.0 <= 0 {
            break;
        }
        if IsDialogMessageW(hwnd, &msg).as_bool() {
            continue;
        }
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

use windows::Win32::UI::WindowsAndMessaging::GetMessageW;

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            let hinst = HINSTANCE(
                windows::Win32::System::LibraryLoader::GetModuleHandleW(None)
                    .unwrap_or_default()
                    .0,
            );
            let Ok(edit) = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                windows::core::w!("EDIT"),
                windows::core::w!(""),
                WS_CHILD | WS_VISIBLE,
                12,
                12,
                380,
                26,
                hwnd,
                HMENU(IDC_EDIT as _),
                hinst,
                None,
            ) else {
                return LRESULT(-1);
            };
            let _ = CreateWindowExW(
                Default::default(),
                windows::core::w!("BUTTON"),
                windows::core::w!("Block (24h trial)"),
                WS_CHILD | WS_VISIBLE,
                200,
                52,
                192,
                30,
                hwnd,
                HMENU(IDC_BLOCK as _),
                hinst,
                None,
            );
            let _ = CreateWindowExW(
                Default::default(),
                windows::core::w!("BUTTON"),
                windows::core::w!("Cancel"),
                WS_CHILD | WS_VISIBLE,
                100,
                52,
                90,
                30,
                hwnd,
                HMENU(IDC_CANCEL as _),
                hinst,
                None,
            );
            let _ = SetFocus(edit);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wp.0 & 0xFFFF) as i32;
            let code = ((wp.0 >> 16) & 0xFFFF) as u32;
            if code == BN_CLICKED && (id == IDC_BLOCK || id == IDC_CANCEL) {
                if id == IDC_BLOCK {
                    submit(hwnd);
                }
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn submit(hwnd: HWND) {
    unsafe {
        let Ok(edit) = GetDlgItem(hwnd, IDC_EDIT) else {
            return;
        };
        let mut buf = [0u16; 256];
        let n = GetWindowTextW(edit, &mut buf);
        let host = String::from_utf16_lossy(&buf[..(n.max(0)) as usize])
            .trim()
            .to_string();
        if host.is_empty() {
            return;
        }
        let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
        let _ = super::spawn_self(&[
            "--block-host",
            &host,
            "--note",
            "from the tray prompt",
            "--state",
            &state_arg,
        ]);
        super::tray::toast(
            "ultrafast",
            &format!("Blocked {host} - on a 24h trial; if it breaks an app you're using, it removes itself and tells you why."),
        );
    }
}
