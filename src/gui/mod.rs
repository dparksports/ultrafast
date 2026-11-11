//! The GUI face - tray + activity window in ONE process, one UI thread,
//! one message pump. Never a second engine: the enforcement loop and every
//! mutation run as SELF-SPAWNED hidden children of this same binary
//! (current_exe), so there is no sibling path to guess and nothing a user
//! can lose by moving the exe. The file is the bus: the window reads the
//! canonical state/events, the tray tails the event stream for toasts,
//! and the engine child re-reads state every tick.
//!
//! Run elevated (right-click -> Run as administrator) so the engine child
//! inherits the token.

pub mod prompt;
pub mod tray;
pub mod window;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, WPARAM};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MessageBoxW, PostMessageW, PostQuitMessage, SetForegroundWindow,
    ShowWindow, TranslateMessage, IDYES, MB_ICONERROR, MB_ICONQUESTION, MB_YESNO, MSG, SW_RESTORE,
    SW_SHOW, SW_SHOWNORMAL,
};

pub(crate) const WM_NEW_EVENTS: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub(crate) const WM_STATE_TICK: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 2;

static ENGINE: OnceLock<Mutex<Option<Child>>> = OnceLock::new();
/// The single-instance mutex handle, as a raw word (HANDLE is a pointer
/// and cannot sit in a static), kept so "Elevate now" can release it
/// before spawning the elevated replacement - otherwise the replacement
/// would see our hold and refuse to start.
static SINGLE_MUTEX: OnceLock<isize> = OnceLock::new();
/// The activity window's hwnd as a raw word (HWND is not Send; the UI
/// thread is the only writer, watchers only read it to post messages).
static APP_HWND: AtomicIsize = AtomicIsize::new(0);

pub fn app_hwnd() -> HWND {
    HWND(std::sync::atomic::AtomicIsize::load(&APP_HWND, Ordering::Relaxed) as *mut _)
}

fn remember_app_hwnd(h: HWND) {
    APP_HWND.store(h.0 as isize, Ordering::Relaxed);
}

/// Show/raise the activity window (tray's "Open activity").
pub fn show_app_window() {
    let h = app_hwnd();
    if h.0.is_null() {
        return;
    }
    unsafe {
        let _ = ShowWindow(h, SW_RESTORE);
        let _ = SetForegroundWindow(h);
    }
}

// ── self-spawn ─────────────────────────────────────────────────────────────

/// One timestamped line in the diagnostic log - the only trace of
/// instance lifecycle events (takeover kills, mutex waits) and, via the
/// redirect below, of every self-spawned child's output.
pub fn log_line(msg: &str) {
    use std::io::Write;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dir = crate::paths::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crate::paths::engine_log())
    {
        let _ = writeln!(f, "[unix:{ts}] {msg}");
    }
}

/// Append-mode handle on the diagnostic log for child redirection.
fn log_sink() -> Option<std::fs::File> {
    let dir = crate::paths::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crate::paths::engine_log())
        .ok()
}

/// Spawn this binary again with `args`, hidden. This is how the GUI runs
/// the engine and every mutation verb - the child is the same exe, routed
/// by commands::dispatch. Children are hidden, so their stdout/stderr
/// would vanish; park both in the diagnostic log instead - the only
/// place an engine error (rule failures, migration notes) is traceable.
pub fn spawn_self(args: &[&str]) -> Option<Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().ok()?;
    let out = log_sink();
    let err = log_sink();
    log_line(&format!("spawn: {}", args.join(" ")));
    Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(out.map(Stdio::from).unwrap_or(Stdio::null()))
        .stderr(err.map(Stdio::from).unwrap_or(Stdio::null()))
        .spawn()
        .ok()
}

/// Run one self-spawned command to completion. Stop uses this: the stop
/// must actually land - rules lifted, the Stopped event logged - before
/// the tray goes away.
pub fn spawn_self_wait(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().map_err(std::io::Error::other)?;
    let out = log_sink();
    let err = log_sink();
    log_line(&format!("spawn-wait: {}", args.join(" ")));
    Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(out.map(Stdio::from).unwrap_or(Stdio::null()))
        .stderr(err.map(Stdio::from).unwrap_or(Stdio::null()))
        .status()
}

/// Kill the engine child if we own one. Returns true when a child was
/// killed. MUST happen before --stop: a live engine re-applies lifted
/// rules within one tick.
pub fn kill_engine_child() -> bool {
    let Some(lock) = ENGINE.get() else {
        return false;
    };
    let Ok(mut guard) = lock.lock() else {
        return false;
    };
    let killed = guard
        .as_mut()
        .map(|child| child.kill().is_ok())
        .unwrap_or(false);
    *guard = None;
    killed
}

/// Is OUR engine child still running? When it is not - refused elevation,
/// crashed, or stopped - the GUI must say so instead of "starting..."
/// forever: the most common cause is a plain double-click launch, whose
/// child exits on the elevation refusal within a second.
pub fn engine_alive() -> bool {
    let Some(lock) = ENGINE.get() else {
        return false;
    };
    let Ok(mut guard) = lock.lock() else {
        return false;
    };
    match guard.as_mut() {
        Some(child) => matches!(child.try_wait(), Ok(None)),
        None => false,
    }
}

/// Full stop from the GUI: engine child dead first, then --stop to
/// completion (lifts every UF rule, keeps the blocked set, LOGS the stop
/// with its reason), then the tray icon goes away and the pump quits.
pub fn stop_everything(tray_hwnd: HWND) {
    kill_engine_child();
    let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
    let events_arg = crate::paths::events_default()
        .to_string_lossy()
        .into_owned();
    let _ = spawn_self_wait(&[
        "--stop",
        "--why",
        "stopped from the tray",
        "--state",
        &state_arg,
        "--events",
        &events_arg,
    ]);
    tray::remove(tray_hwnd);
    unsafe {
        PostQuitMessage(0);
    }
}

/// True when another process in this session already holds the name.
/// The mutex handle is intentionally leaked so it outlives the message
/// pump; window classes are per-process, so RegisterClassW alone cannot
/// guard against a second launch.
///
/// Creating the mutex is what MAKES us the single instance - a successful
/// CreateMutexW on a fresh name means "we are the first", not "one
/// exists". (An earlier version of this guard returned creation success
/// as already-running, which made every first launch exit silently
/// before any window appeared.)
pub fn already_running(name: PCWSTR) -> bool {
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS,
    };
    // SYNCHRONIZE (0x00100000): enough access to ask "does it exist".
    const SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);
    unsafe {
        // Another process in this session holds it.
        if OpenMutexW(SYNCHRONIZE, false, name).is_ok() {
            return true;
        }
        // First (or, in a microsecond race, second): ERROR_ALREADY_EXISTS
        // read immediately after the create call is the canonical
        // lost-the-race signal; a plain success means we are the one.
        match CreateMutexW(None, true, name) {
            Ok(h) => {
                let _ = SINGLE_MUTEX.set(h.0 as isize);
                GetLastError() == ERROR_ALREADY_EXISTS
            }
            Err(_) => false, // cannot even try to guard - proceed
        }
    }
}

/// Drop our single-instance hold so a replacement (the elevated relaunch
/// from "Elevate now") can take it cleanly.
pub fn release_single_instance() {
    if let Some(raw) = SINGLE_MUTEX.get() {
        unsafe {
            let _ = CloseHandle(HANDLE(*raw as *mut _));
        }
    }
}

/// GUI entry gate: when unelevated, relaunch ourselves with the `runas`
/// verb (one UAC prompt) and tell the caller to exit - the elevated copy
/// is the real GUI. Returns true when the CURRENT process should continue
/// into gui::run(): already elevated, or the user DECLINED the prompt
/// (then the honest "not protecting" status and the tray's Elevate-now
/// item show the way).
///
/// Elevation is decided BEFORE the single-instance mutex is taken, so an
/// unelevated launcher never holds it while the elevated copy arrives.
pub fn maybe_relaunch_elevated() -> bool {
    if crate::fw::is_elevated() {
        return true;
    }
    let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|p| p.into_string().ok())
    else {
        return true; // cannot determine our path; run unelevated honestly
    };
    unsafe {
        let r = ShellExecuteW(
            None,
            w!("runas"),
            &HSTRING::from(exe),
            None,
            None,
            SW_SHOWNORMAL,
        );
        // ShellExecute's classic convention: a value > 32 means success.
        if r.0 as usize > 32 {
            return false; // elevated copy is starting; this launcher exits
        }
    }
    true // prompt declined or launch failed: fall through unelevated
}

/// Tray's "Elevate now": release the single-instance hold, spawn the
/// elevated replacement, and let the caller quit this instance.
pub fn elevate_now() {
    release_single_instance();
    if let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|p| p.into_string().ok())
    {
        unsafe {
            let _ = ShellExecuteW(
                None,
                w!("runas"),
                &HSTRING::from(exe),
                None,
                None,
                SW_SHOWNORMAL,
            );
        }
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ── watchers ───────────────────────────────────────────────────────────────

struct SendHwnd(HWND);
unsafe impl Send for SendHwnd {}

/// Tail the canonical activity stream: AutoGate/TrialDemoted become
/// passive toasts (here, on this thread), and any new events nudge the
/// window to refresh. Tailing, not replaying: events older than this
/// process's start are already-seen news.
fn watch_events(h: SendHwnd) {
    use std::io::Read;
    let path: PathBuf = crate::paths::events_default();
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
                    let mut n = 0usize;
                    let mut gates = 0usize;
                    for line in fresh.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        n += 1;
                        if let Ok(ev) = serde_json::from_str::<crate::events::Event>(line) {
                            if first && ev.t() < boot {
                                continue; // history: not toast-worthy
                            }
                            match ev {
                                crate::events::Event::AutoGate { .. } => gates += 1,
                                crate::events::Event::TrialDemoted { app, .. } => tray::toast(
                                    "We undid your new block",
                                    &format!(
                                        "It was stopping {app} from working. See the activity window if you still want it."
                                    ),
                                ),
                                crate::events::Event::HealCapped { .. } => tray::toast(
                                    "An app you're using is still blocked",
                                    "Automatic passes for it are used up. The tray menu can pause protection for 1 hour.",
                                ),
                                _ => {}
                            }
                        }
                    }
                    // one toast per burst, not one per target: a site whose
                    // few IPs all gated at once is ONE thing that happened
                    if gates == 1 {
                        tray::toast(
                            "We let something through",
                            "An app you were using was blocked. It works now, and the block comes back by itself in 10 minutes.",
                        );
                    } else if gates > 1 {
                        tray::toast(
                            "We let something through",
                            &format!(
                                "{gates} blocked targets were in the app's way. Passes are open for 10 minutes, then re-block automatically."
                            ),
                        );
                    }
                    offset = text.len();
                    first = false;
                    if n > 0 {
                        let _ = unsafe { PostMessageW(h.0, WM_NEW_EVENTS, WPARAM(n), LPARAM(0)) };
                    }
                } else {
                    offset = 0; // truncated/rotated - re-read from the start
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

/// Nudge the window to re-read the state file (status line).
fn watch_state(h: SendHwnd) {
    loop {
        let _ = unsafe { PostMessageW(h.0, WM_STATE_TICK, WPARAM(0), LPARAM(0)) };
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

// ── entry ──────────────────────────────────────────────────────────────────

/// Takeover requested via `--takeover` (set by the elevated relaunch).
static TAKEOVER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Entry for the `--takeover` self-relaunch: same GUI, but an existing
/// instance is replaced without asking again (the user already chose).
pub fn run_takeover() {
    TAKEOVER.store(true, std::sync::atomic::Ordering::Relaxed);
    run();
}

/// Terminate every other ultrafast.exe process (the running GUI and its
/// engine child). Deliberately WITHOUT lifting rules first: kill-then-
/// adopt has no protection gap - the UF rules stay up and this engine
/// adopts them on start (orphan adoption, soak T8).
fn kill_other_instances() {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    let me = std::process::id();
    log_line("takeover: scanning for other ultrafast processes");
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            log_line("takeover: process snapshot FAILED");
            return;
        };
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe).is_ok();
        while ok {
            let len = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
            let name = String::from_utf16_lossy(&pe.szExeFile[..len]).to_ascii_lowercase();
            if name == "ultrafast.exe" && pe.th32ProcessID != me {
                let pid = pe.th32ProcessID;
                match OpenProcess(PROCESS_TERMINATE, false, pid) {
                    Ok(h) => {
                        let verdict = match TerminateProcess(h, 1) {
                            Ok(()) => "OK".to_string(),
                            Err(e) => {
                                log_line(&format!("takeover: pid {pid} TERMINATE FAILED ({e})"));
                                "FAILED".to_string()
                            }
                        };
                        log_line(&format!("takeover: pid {pid} opened, terminate {verdict}"));
                        let _ = CloseHandle(h);
                    }
                    Err(e) => {
                        // Access denied etc. - the single most useful line
                        // when a takeover "could not stop" the instance.
                        log_line(&format!(
                            "takeover: pid {pid} OPEN DENIED ({e}) - is it running as another admin?"
                        ));
                    }
                }
            }
            ok = Process32NextW(snap, &mut pe).is_ok();
        }
        let _ = CloseHandle(snap);
    }
}

/// GUI main: one instance, one thread, tray + window, one pump.
pub fn run() {
    unsafe {
        // One GUI, ever - and therefore one engine child. The check must
        // come BEFORE the engine spawn or a second GUI would still spawn a
        // second enforcer. A second launch gets CHOICES, not silence.
        if already_running(w!("Local\\ultrafast-gui")) {
            let takeover = TAKEOVER.load(std::sync::atomic::Ordering::Relaxed);
            if !takeover {
                let text = HSTRING::from(&format!(
                    "Another ultrafast is already running (look for the green shield in the tray).\n\n\
                     YES - update & restart: stop the running one and start this build ({}) now. \
                     Protection stays on the whole time.\n\n\
                     NO - keep the current one; this launch exits.",
                    crate::VERSION
                ));
                let choice = MessageBoxW(None, &text, w!("ultrafast"), MB_YESNO | MB_ICONQUESTION);
                if choice != IDYES {
                    return;
                }
            }
            // The user chose takeover (or arrived via --takeover).
            if !crate::fw::is_elevated() {
                // Replacing an elevated instance needs the token: relaunch
                // ourselves elevated with --takeover (the prompt the user
                // already implicitly accepted by choosing YES).
                if let Some(exe) = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.into_string().ok())
                {
                    let _ = ShellExecuteW(
                        None,
                        w!("runas"),
                        &HSTRING::from(exe),
                        &HSTRING::from("--takeover"),
                        None,
                        SW_SHOWNORMAL,
                    );
                }
                return;
            }
            kill_other_instances();
            // wait for the mutex to die with the old process
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while already_running(w!("Local\\ultrafast-gui")) {
                if std::time::Instant::now() >= deadline {
                    log_line("takeover: TIMEOUT - mutex still held after kills");
                    let text = HSTRING::from(&format!(
                        "Could not stop the other ultrafast instance.\n\
                         Full trace: {}",
                        crate::paths::engine_log().display()
                    ));
                    let _ = MessageBoxW(None, &text, w!("ultrafast"), MB_ICONERROR);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            log_line("takeover: old instance gone - proceeding");
        }

        // COM for the toasts on the UI thread.
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let com_up = hr.is_ok();

        // 1. Start the engine (hidden): this same binary, self-spawned.
        //    State and events are pinned to the canonical home explicitly
        //    so engine, tray, window and CLI all share one bus. The engine
        //    self-migrates from AutoCommand on its first run (ultrafast
        //    owns the blocked list; blocks.txt is never read again after).
        let state_arg = crate::paths::state_default().to_string_lossy().into_owned();
        let events_arg = crate::paths::events_default()
            .to_string_lossy()
            .into_owned();
        let engine = spawn_self(&["--enforce", "--state", &state_arg, "--events", &events_arg]);
        let _ = ENGINE.set(Mutex::new(engine));

        let hinst = HINSTANCE(GetModuleHandleW(None).unwrap_or_default().0);

        // 2. Tray (message-only window + icon), then the activity window.
        //    The tray hwnd is owned by its own wnd_proc (Stop arrives
        //    through the menu it opens); the pump below dispatches both.
        let _tray_hwnd = tray::create(hinst);
        let app_hwnd = window::create(hinst);

        remember_app_hwnd(app_hwnd);
        window::initial_refresh(app_hwnd);

        // 3. Watcher threads. Toasts there init their own COM.
        let h1 = SendHwnd(app_hwnd);
        std::thread::spawn(move || {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            watch_events(h1);
            // watcher threads never return; silence the lint if that changes
        });
        let h2 = SendHwnd(app_hwnd);
        std::thread::spawn(move || watch_state(h2));

        let _ = ShowWindow(app_hwnd, SW_SHOW);

        // 4. One pump for both windows - the GUI lives as long as it runs.
        let mut msg = MSG::default();
        loop {
            let r = GetMessageW(&mut msg, None, 0, 0);
            if r.0 <= 0 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if com_up {
            CoUninitialize();
        }
    }
}
