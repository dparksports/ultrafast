//! User-activity seams for the silent healer — the "is a human actively
//! using the thing we just broke?" signals. Two calls, no polling of our
//! own: GetForegroundWindow (+pid) and GetLastInputInfo (system-wide last
//! keyboard/mouse activity).

use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

/// PID of the process that owns the foreground window, if any.
pub fn foreground_pid() -> Option<u32> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        (pid != 0).then_some(pid)
    }
}

/// Seconds since the last keyboard/mouse input anywhere in the session.
/// u64::MAX when unobtainable (treated by the healer as "no activity").
pub fn last_input_age_secs() -> u64 {
    unsafe {
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if !GetLastInputInfo(&mut info).as_bool() {
            return u64::MAX;
        }
        let now = windows::Win32::System::SystemInformation::GetTickCount();
        (now.wrapping_sub(info.dwTime) / 1000) as u64
    }
}
