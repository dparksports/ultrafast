//! Kernel TCP table snapshot — the same GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)
//! source AutoCommand's F# TcpTable.fs uses, ported to Rust via the `windows`
//! crate. Established + SYN_SENT rows only, loopback and pid-0 rows skipped.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::policy::Conn;

const MIB_TCP_STATE_SYN_SENT: u32 = 2;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

pub fn svchost_relevant_conns(pids: &HashSet<u32>) -> Vec<Conn> {
    let mut out = Vec::new();
    unsafe {
        collect(AF_INET.0 as u32, Some(pids), false, &mut out);
        collect(AF_INET6.0 as u32, Some(pids), false, &mut out);
    }
    out
}

/// SYN_SENT rows for ANY owning pid — the healing pass feeds on these: a
/// blocked IP shows up as a stuck/retried half-open connection, which is
/// the observable trace of "our block is breaking something" without
/// needing WFP drop events.
pub fn syn_sent_all() -> Vec<Conn> {
    let mut out = Vec::new();
    unsafe {
        collect(AF_INET.0 as u32, None, true, &mut out);
        collect(AF_INET6.0 as u32, None, true, &mut out);
    }
    out
}

/// Established + in-flight rows for ANY owning pid — the process-intel
/// pass feeds on these: when a process on AutoCommand's blocked-proc
/// list is observed talking to an address, that address becomes a
/// governor target.
pub fn conns_all() -> Vec<Conn> {
    let mut out = Vec::new();
    unsafe {
        collect(AF_INET.0 as u32, None, false, &mut out);
        collect(AF_INET6.0 as u32, None, false, &mut out);
    }
    out
}

/// # Safety
/// Reads the raw table into the buffer per family; row structs mirror the
/// MIB layouts exactly (all-u32 fields, no padding surprises).
unsafe fn collect(af: u32, pids: Option<&HashSet<u32>>, only_syn: bool, out: &mut Vec<Conn>) {
    let mut size: u32 = 0;
    // Sizing call: returns ERROR_INSUFFICIENT_BUFFER with the needed size.
    let rc = GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
    if rc != ERROR_INSUFFICIENT_BUFFER {
        if rc != 0 {
            return;
        }
        if size == 0 {
            return;
        }
    }
    let mut buf = vec![0u8; size as usize];

    let rc = GetExtendedTcpTable(
        Some(buf.as_mut_ptr().cast()),
        &mut size,
        false,
        af,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );
    if rc != 0 {
        return;
    }

    if af == AF_INET.0 as u32 {
        #[repr(C)]
        struct Row {
            state: u32,
            local_addr: u32,
            local_port: u32,
            remote_addr: u32,
            remote_port: u32,
            pid: u32,
        }
        #[repr(C)]
        struct Table {
            count: u32,
        }
        let count = (*(buf.as_ptr().cast::<Table>())).count as usize;
        let rows = std::slice::from_raw_parts(
            buf.as_ptr().add(std::mem::size_of::<Table>()).cast::<Row>(),
            count,
        );
        for r in rows {
            if only_syn {
                if r.state != MIB_TCP_STATE_SYN_SENT {
                    continue;
                }
            } else if r.state != MIB_TCP_STATE_ESTAB && r.state != MIB_TCP_STATE_SYN_SENT {
                continue;
            }
            if let Some(pids) = pids {
                if !pids.contains(&r.pid) {
                    continue;
                }
            }
            // dwRemoteAddr/dwRemotePort are network byte order; the u32 read
            // on little-endian needs from_be before the octet split.
            let octets = u32::from_be(r.remote_addr).to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            out.push(Conn {
                pid: r.pid,
                remote: ip,
                remote_port: u16::from_be(r.remote_port as u16),
            });
        }
    } else {
        #[repr(C)]
        struct Row {
            local_addr: [u8; 16],
            local_port: u32,
            remote_addr: [u8; 16],
            remote_port: u32,
            state: u32,
            pid: u32,
        }
        #[repr(C)]
        struct Table {
            count: u32,
        }
        let count = (*(buf.as_ptr().cast::<Table>())).count as usize;
        let rows = std::slice::from_raw_parts(
            buf.as_ptr().add(std::mem::size_of::<Table>()).cast::<Row>(),
            count,
        );
        for r in rows {
            if only_syn {
                if r.state != MIB_TCP_STATE_SYN_SENT {
                    continue;
                }
            } else if r.state != MIB_TCP_STATE_ESTAB && r.state != MIB_TCP_STATE_SYN_SENT {
                continue;
            }
            if let Some(pids) = pids {
                if !pids.contains(&r.pid) {
                    continue;
                }
            }
            let ip = IpAddr::V6(Ipv6Addr::from(r.remote_addr));
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            out.push(Conn {
                pid: r.pid,
                remote: ip,
                remote_port: u16::from_be(r.remote_port as u16),
            });
        }
    }
}
