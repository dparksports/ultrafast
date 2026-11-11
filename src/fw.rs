//! Firewall enforcement — INetFwPolicy2 COM only, no netsh shell-outs, and
//! a hard namespace contract: this process creates/removes ONLY rules whose
//! name starts with UF_RULE_PREFIX. Foreign rules are never enumerated for
//! mutation; enumeration is read-only and filtered to the prefix.
//!
//! The trait exists so callers above this file (state sync, reconcile, CLI)
//! are testable against a mock; the COM impl is the only unsafe seam.

use windows::core::{Interface, BSTR, VARIANT};
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VariantClear;

pub const UF_RULE_PREFIX: &str = "UF-BLOCK ";

pub fn rule_name_for(ip: &str) -> String {
    format!("{UF_RULE_PREFIX}{ip}")
}

pub trait Firewall {
    fn add_block_rule(&mut self, ip: &str) -> Result<(), String>;
    fn remove_block_rule(&mut self, ip: &str) -> Result<(), String>;
    /// Names of OUR-namespace rules currently registered (prefix-filtered).
    fn list_uf_rules(&mut self) -> Result<Vec<String>, String>;
}

/// Read-write firewall access needs the elevated token the governor is
/// designed to run with; the check is explicit and the refusal loud.
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

pub struct ComFirewall {
    policy: INetFwPolicy2,
}

impl ComFirewall {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            // S_FALSE (already initialized on this thread) is fine - and
            // still must be balanced by a CoUninitialize, exactly like a
            // fresh success. Every successful path below owns exactly one
            // CoUninitialize: Drop when the struct is built, an explicit
            // call on the creation-failure path (Drop never runs for a
            // value that was never constructed).
            if hr.is_err() {
                return Err(format!("CoInitializeEx: {hr:?}"));
            }
            let outer: Option<&windows::core::IUnknown> = None;
            let policy: INetFwPolicy2 = match CoCreateInstance(&NetFwPolicy2, outer, CLSCTX_ALL) {
                Ok(p) => p,
                Err(e) => {
                    CoUninitialize();
                    return Err(format!("CoCreateInstance(NetFwPolicy2): {e}"));
                }
            };
            Ok(Self { policy })
        }
    }

    fn rules(&self) -> Result<INetFwRules, String> {
        unsafe { self.policy.Rules().map_err(|e| format!("Rules(): {e}")) }
    }

    fn make_rule(ip: &str) -> Result<INetFwRule, String> {
        unsafe {
            let outer: Option<&windows::core::IUnknown> = None;
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, outer, CLSCTX_ALL)
                .map_err(|e| format!("CoCreateInstance(NetFwRule): {e}"))?;
            let name = BSTR::from(rule_name_for(ip).as_str());
            rule.SetName(&name).map_err(|e| format!("SetName: {e}"))?;
            let desc = BSTR::from(
                format!(
                    "ultrafast svchost governor ({ip}) — managed by ultrafast; do not edit by hand"
                )
                .as_str(),
            );
            rule.SetDescription(&desc)
                .map_err(|e| format!("SetDescription: {e}"))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("SetAction: {e}"))?;
            rule.SetDirection(NET_FW_RULE_DIR_OUT)
                .map_err(|e| format!("SetDirection: {e}"))?;
            let addrs = BSTR::from(ip);
            rule.SetRemoteAddresses(&addrs)
                .map_err(|e| format!("SetRemoteAddresses: {e}"))?;
            // 256 = NET_FW_IP_PROTOCOL_ANY (block the IP for TCP and UDP)
            rule.SetProtocol(256)
                .map_err(|e| format!("SetProtocol: {e}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("SetProfiles: {e}"))?;
            rule.SetEnabled(VARIANT_BOOL(1))
                .map_err(|e| format!("SetEnabled: {e}"))?;
            Ok(rule)
        }
    }
}

impl Firewall for ComFirewall {
    fn add_block_rule(&mut self, ip: &str) -> Result<(), String> {
        let rule = Self::make_rule(ip)?;
        unsafe {
            self.rules()?
                .Add(&rule)
                .map_err(|e| format!("Add({ip}): {e}"))
        }
    }

    fn remove_block_rule(&mut self, ip: &str) -> Result<(), String> {
        let name = BSTR::from(rule_name_for(ip).as_str());
        unsafe {
            self.rules()?
                .Remove(&name)
                .map_err(|e| format!("Remove({ip}): {e}"))
        }
    }

    fn list_uf_rules(&mut self) -> Result<Vec<String>, String> {
        let rules = self.rules()?;
        unsafe {
            let unknown = rules._NewEnum().map_err(|e| format!("_NewEnum: {e}"))?;
            let enum_: IEnumVARIANT = unknown
                .cast()
                .map_err(|e| format!("cast IEnumVARIANT: {e}"))?;
            let mut out = Vec::new();
            let mut fetched = 0u32;
            let mut batch = [VARIANT::default()];
            loop {
                let hr = enum_.Next(&mut batch, &mut fetched);
                if hr.is_err() || fetched == 0 {
                    break;
                }
                let v = &batch[0];
                if let Ok(rule) =
                    windows::core::IUnknown::try_from(v).and_then(|u| u.cast::<INetFwRule>())
                {
                    if let Ok(name_bstr) = rule.Name() {
                        let name = String::from_utf16_lossy(name_bstr.as_wide());
                        if name.starts_with(UF_RULE_PREFIX) {
                            out.push(name);
                        }
                    }
                }
                let _ = VariantClear(&mut batch[0] as *mut VARIANT);
            }
            Ok(out)
        }
    }
}

impl Drop for ComFirewall {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

#[allow(unused_imports)]
use windows::core::Interface as _;
