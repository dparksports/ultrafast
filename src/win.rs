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

/// Friendly image name for a pid ("Brave.exe") — the attribution behind
/// every plain-English activity row. LIMITED_INFORMATION works across
/// elevation boundaries, like everywhere else in the family.
pub fn exe_name_for_pid(pid: u32) -> String {
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return format!("pid {pid}");
        };
        let mut name = [0u16; 512];
        let mut len = name.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(name.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = windows::Win32::Foundation::CloseHandle(handle);
        if !ok {
            return format!("pid {pid}");
        }
        let path = String::from_utf16_lossy(&name[..len as usize]);
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or("unknown")
            .to_string()
    }
}
