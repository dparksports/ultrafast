//! svchost service enumeration — SCM only, no WMI: EnumServicesStatusEx with
//! SC_ENUM_PROCESS_INFO returns every running service with its owning PID in
//! one call. Image check via QueryFullProcessImageName (LIMITED_INFORMATION
//! works across elevation boundaries, unlike Process.MainModule).

use std::collections::HashMap;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub struct SvcProc {
    pub service: String,
    /// Human-facing display name — Phase 0 logs the SCM name; the UI tier
    /// (Phase 3) reads this.
    #[allow(dead_code)]
    pub display: String,
    pub pid: u32,
}

/// All running Win32 services whose owning image is svchost.exe, with the
/// service name as SCM knows it (e.g. `DiagTrack`).
pub fn svchost_services() -> Result<Vec<SvcProc>, String> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)
            .map_err(|e| format!("OpenSCManager: {e}"))?;
        let _guard = ScmGuard(scm);

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut resume: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();

        loop {
            // The windows crate captures the thread error into the Result
            // at the FFI boundary; calling GetLastError() afterwards is not
            // guaranteed to still hold OUR failure. Match the HRESULT and
            // pull the win32 code out of the FACILITY_WIN32 layout
            // (0x8007xxxx).
            match EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_slice().into(), // length derived from the slice
                &mut needed,
                &mut count,
                Some(&mut resume as *mut u32),
                PCWSTR::null(),
            ) {
                Ok(()) => break,
                Err(e) => {
                    let win32 = (e.code().0 as u32) & 0xFFFF;
                    // 122 = ERROR_INSUFFICIENT_BUFFER, 234 =
                    // ERROR_MORE_DATA: grow and retry (resume restarts
                    // from 0, which is safe - the buffer now fits).
                    if win32 == 122 || win32 == 234 {
                        buf = vec![0u8; needed as usize];
                        resume = 0;
                    } else {
                        return Err(format!("EnumServicesStatusExW: {e}"));
                    }
                }
            }
        }

        let entries = std::slice::from_raw_parts(
            buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            count as usize,
        );

        let mut out = Vec::new();
        for e in entries {
            let pid = e.ServiceStatusProcess.dwProcessId;
            if pid == 0 {
                continue; // not yet started / no process
            }
            if !is_svchost_image(pid) {
                continue;
            }
            out.push(SvcProc {
                service: e
                    .lpServiceName
                    .to_string()
                    .map_err(|e| format!("svcname: {e}"))?,
                display: e
                    .lpDisplayName
                    .to_string()
                    .map_err(|e| format!("svcdisp: {e}"))?,
                pid,
            });
        }
        Ok(out)
    }
}

/// PID -> "SvcA+SvcB": a svchost PID hosts one or more services; the joined
/// name is what shadow decisions log.
pub fn svchost_map() -> Result<HashMap<u32, String>, String> {
    let mut m: HashMap<u32, String> = HashMap::new();
    for s in svchost_services()? {
        let e = m.entry(s.pid).or_default();
        *e = join_service(e, &s.service);
    }
    Ok(m)
}

/// Append `svc` to the joined service list unless already present.
/// Membership is exact per segment: a substring check would silently drop
/// the service "Diag" once "DiagTrack" is on the pile.
fn join_service(current: &str, svc: &str) -> String {
    if current.is_empty() {
        svc.to_string()
    } else if current.split('+').any(|p| p == svc) {
        current.to_string()
    } else {
        format!("{current}+{svc}")
    }
}

unsafe fn is_svchost_image(pid: u32) -> bool {
    let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
        return false;
    };
    let mut name = [0u16; 512];
    let mut len = name.len() as u32;
    let ok = QueryFullProcessImageNameW(
        handle,
        PROCESS_NAME_WIN32,
        PWSTR(name.as_mut_ptr()),
        &mut len,
    )
    .is_ok();
    let _ = windows::Win32::Foundation::CloseHandle(handle);
    if !ok {
        return false;
    }
    let path = String::from_utf16_lossy(&name[..len as usize]);
    let file = path.rsplit(['\\', '/']).next().unwrap_or("");
    file.eq_ignore_ascii_case("svchost.exe")
}

struct ScmGuard(SC_HANDLE);
impl Drop for ScmGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::join_service;

    #[test]
    fn joins_distinct_services() {
        assert_eq!(join_service("", "DiagTrack"), "DiagTrack");
        assert_eq!(join_service("DiagTrack", "Dnscache"), "DiagTrack+Dnscache");
    }

    #[test]
    fn exact_dedupe_not_substring() {
        // "Diag" is its own service even after "DiagTrack" joined
        assert_eq!(join_service("DiagTrack", "Diag"), "DiagTrack+Diag");
        // a repeat is a no-op
        assert_eq!(
            join_service("DiagTrack+Diag", "DiagTrack"),
            "DiagTrack+Diag"
        );
    }
}
