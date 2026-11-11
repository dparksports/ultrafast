//! ultrafast-tray — the non-technical user's face. A shield in the tray,
//! no console window, no dialogs, zero extra dependencies: plain
//! Shell_NotifyIcon + a message-only window + WinRT toasts, all through
//! the same windows-0.58 crate the engine uses.
//!
//! Architecture stays honest to the engine: the tray is a LAUNCHER,
//! WATCHER and NOTIFIER — never a second engine. It spawns the console
//! binary (--enforce) as a hidden child, tails the activity stream
//! (ultrafast-events.jsonl) for things worth a passive toast, and offers
//! the few actions a non-technical user needs. The file IS the bus: no
//! IPC, and every action goes through the same journal-ahead CLI paths.
//!
//! Run elevated (right-click → Run as administrator) so the child
//! enforcer inherits the token.

#![windows_subsystem = "windows"]

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DispatchMessageW,
    GetCursorPos, GetMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
    TrackPopupMenu, TranslateMessage, HICON, HWND_MESSAGE, MENU_ITEM_FLAGS, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD,
    TRACK_POPUP_MENU_FLAGS, WINDOW_STYLE, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WM_USER,
    WNDCLASSW,
};
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

// events.rs is deliberately self-contained (no crate:: deps) so both
// binaries share the exact same stream schema. The tray only consumes
// the Event enum; the append/recent/render side is the engine's.
#[path = "../events.rs"]
#[allow(dead_code)]
mod events;
#[path = "../paths.rs"]
#[allow(dead_code)]
mod paths;

const TRAY_MSG: u32 = WM_USER + 1;
const M_HEADER: usize = 0;
const M_RECENT: usize = 1001;
const M_PAUSE: usize = 1002;
const M_RESUME: usize = 1003;
const M_STOP: usize = 1004;

static ENGINE: OnceLock<Mutex<Option<Child>>> = OnceLock::new();

/// True when another process in this session already holds the name.
/// The mutex handle is intentionally leaked: it must outlive the message
/// pump, or the object dies with its last handle and the guard stops
/// guarding. (RegisterClassW cannot do this job alone - window classes
/// are per-process, so a second launch of the exe would happily spawn a
/// second engine child fighting over the state file.)
fn already_running(name: PCWSTR) -> bool {
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS,
    };
    // SYNCHRONIZE (0x00100000): enough access to ask "does it exist".
    const SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);
    unsafe {
        if OpenMutexW(SYNCHRONIZE, false, name).is_ok() {
            return true;
        }
        CreateMutexW(None, true, name).is_ok_and(|h| !h.is_invalid())
    }
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn cli_path() -> PathBuf {
    let p = exe_dir().join("ultrafast.exe");
    if p.exists() {
        p
    } else {
        PathBuf::from("ultrafast.exe")
    }
}

fn run_cli_hidden(args: &[&str]) -> Option<Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(cli_path())
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

fn run_cli_visible(args: &[&str]) {
    Command::new("cmd")
        .args([
            "/k",
            &format!("\"{}\" {}", cli_path().display(), args.join(" ")),
        ])
        .spawn()
        .ok();
}

/// Run one CLI command to completion (hidden). Stop uses this: the stop
/// must actually land - rules lifted, the Stopped event logged - before
/// this process exits.
fn run_cli_wait(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(cli_path())
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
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
/// our own — inline buttons land later with a proper AUMID; passive
/// first, per the no-dialogs rule.
fn toast(title: &str, body: &str) {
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
    let items: [(usize, &str, MENU_ITEM_FLAGS); 6] = [
        (M_HEADER, "ultrafast — protecting", grayed),
        (M_HEADER, "", MENU_ITEM_FLAGS(MF_SEPARATOR.0)),
        (M_RECENT, "Recent activity (last 10 min)", string),
        (M_PAUSE, "Pause protection for 1 hour", string),
        (M_RESUME, "Resume protection now", string),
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
        M_RECENT => {
            let events_arg = paths::events_default().to_string_lossy().into_owned();
            run_cli_visible(&["--recent", "--events", &events_arg]);
        }
        M_PAUSE => {
            let state_arg = paths::state_default().to_string_lossy().into_owned();
            run_cli_hidden(&["--pause", "--for", "60", "--state", &state_arg]);
            toast(
                "ultrafast",
                "Protection paused for 1 hour — it re-arms itself.",
            );
        }
        M_RESUME => {
            let state_arg = paths::state_default().to_string_lossy().into_owned();
            run_cli_hidden(&["--unpause", "--state", &state_arg]);
            toast("ultrafast", "Protection resumed.");
        }
        M_STOP => {
            // Kill the engine FIRST (a live engine re-applies lifted rules
            // within one tick), then run --stop to completion: every UF
            // rule comes out, the blocked set stays listed, and the stop is
            // LOGGED with its reason so the protection gap is inspectable
            // later (--recent, the app's Changes section).
            if let Some(lock) = ENGINE.get() {
                if let Ok(mut guard) = lock.lock() {
                    if let Some(child) = guard.as_mut() {
                        let _ = child.kill();
                    }
                    *guard = None;
                }
            }
            let state_arg = paths::state_default().to_string_lossy().into_owned();
            let events_arg = paths::events_default().to_string_lossy().into_owned();
            let _ = run_cli_wait(&[
                "--stop",
                "--why",
                "stopped from the tray",
                "--state",
                &state_arg,
                "--events",
                &events_arg,
            ]);
            remove_tray(hwnd);
            PostQuitMessage(0);
        }
        _ => {}
    }
}

fn remove_tray(hwnd: HWND) {
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Tail the activity stream; AutoGate/TrialDemoted become passive
/// toasts. The file is the bus — restart the engine by hand and the tray
/// keeps up without knowing.
fn watch_events() {
    // The same canonical file the engine writes (passed to it explicitly
    // at spawn), not a guess based on this process's directory.
    let path = paths::events_default();
    // Tailing, not replaying: everything older than this tray's start is
    // already-seen news and must not storm the screen with toasts; only
    // this session's events (t >= boot) are worth announcing.
    let boot = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut offset: usize = 0;
    let mut first = true;
    loop {
        if let Ok(mut f) = std::fs::File::open(&path) {
            let mut text = String::new();
            if f.read_to_string(&mut text).is_ok() {
                if text.len() >= offset {
                    let fresh = &text[offset..];
                    offset = text.len();
                    for line in fresh.lines() {
                        if let Ok(ev) = serde_json::from_str::<events::Event>(line) {
                            if first && ev.t() < boot {
                                continue;
                            }
                            match ev {
                                events::Event::AutoGate { .. } => toast(
                                    "We let something through",
                                    "An app you were using was blocked. It works now, and the block comes back by itself in 10 minutes.",
                                ),
                                events::Event::TrialDemoted { app, .. } => toast(
                                    "We undid your new block",
                                    &format!(
                                        "It was stopping {app} from working. See Recent activity if you still want it."
                                    ),
                                ),
                                _ => {}
                            }
                        }
                    }
                    first = false; // history skipped; announce from now on
                } else {
                    offset = 0; // truncated/replaced — re-read from the start
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

fn main() {
    unsafe {
        // One tray, ever - and therefore one engine child. This check must
        // come BEFORE the engine spawn or a second tray would still spawn
        // a second enforcer.
        if already_running(w!("Local\\ultrafast-tray")) {
            std::process::exit(0);
        }

        // COM for the toasts on this thread.
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

        // 1. Start the engine (hidden); seeding inside is idempotent. State
        // and events are pinned to the canonical home explicitly, so the
        // engine, this tray and every action below share one bus no matter
        // which directory each process was launched from.
        let state_arg = paths::state_default().to_string_lossy().into_owned();
        let events_arg = paths::events_default().to_string_lossy().into_owned();
        let engine = run_cli_hidden(&[
            "--enforce",
            "--from-autocommand",
            "--state",
            &state_arg,
            "--events",
            &events_arg,
        ]);
        let _ = ENGINE.set(Mutex::new(engine));

        // 2. Message-only window to own the tray callback.
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("ultrafast_tray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let atom = RegisterClassW(&wc);
        if atom == 0 {
            std::process::exit(0); // same-process re-registration only; the
                                   // cross-process guard is the named mutex
        }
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
            None,
            None,
        ) else {
            std::process::exit(0);
        };

        // 3. Tray icon.
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = TRAY_MSG;
        nid.hIcon = shield_icon();
        let mut tip: [u16; 128] = [0; 128];
        let text: Vec<u16> = "ultrafast — Windows background apps, off the internet"
            .encode_utf16()
            .take(127)
            .collect();
        tip[..text.len()].copy_from_slice(&text);
        nid.szTip = tip;
        if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
            std::process::exit(0);
        }

        // 4. Watcher thread — toasts there init their own COM lazily.
        std::thread::spawn(|| {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            watch_events();
        });

        // 5. Message pump — the tray lives as long as this loop does.
        let mut msg = MSG::default();
        loop {
            let r = GetMessageW(&mut msg, None, 0, 0);
            if r.0 == 0 || r.0 == -1 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
