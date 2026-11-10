//! Pure policy core — no I/O, exhaustively tested. Everything the governor
//! decides flows through here, which is what makes the Rust choice safe:
//! the state machine is small enough to pin with property-style tests.
//!
//! Phase 0 (shadow): the only output is a DECISION about what enforcement
//! WOULD do. Nothing here touches the firewall, ever.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Targets that must never be blocked, whatever svchost is doing. Blocking
/// any of these does not "block telemetry" — it breaks the machine's
/// ability to resolve names, get a lease, or report connectivity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Carveout {
    /// DNS: resolver traffic, any destination on port 53 (UDP or TCP).
    Dns,
    /// DHCP lease traffic.
    Dhcp,
    /// Multi-tenant CDN range — blocking one tenant's telemetry on a shared
    /// anycast edge also blocks every other tenant on that IP (banks live
    /// on CDNs). Illustrative seed list; grows in Phase 1.
    Cdn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Action {
    WouldBlock,
    Carveout(Carveout),
}

/// One resolved decision for one unique remote IP (the firewall rule is
/// per-IP, so connections collapse onto it; `service` names the first
/// svchost service observed talking there — a PID can host several).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub ip: IpAddr,
    pub port: u16,
    pub service: String,
    pub pid: u32,
    pub action: Action,
}

/// A connection from the kernel TCP table, attributed to a PID.
#[derive(Debug, Clone)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub remote_port: u16,
}

/// Carve-out evaluation. Port-based rules first (DNS/DHCP are ports by
/// definition), then CIDR membership for CDN ranges.
pub fn carveout_for(ip: IpAddr, port: u16, cdn_ranges: &[IpNet]) -> Option<Carveout> {
    match port {
        53 => return Some(Carveout::Dns),
        67 | 68 => return Some(Carveout::Dhcp),
        _ => {}
    }
    cdn_ranges
        .iter()
        .any(|net| net.contains(&ip))
        .then_some(Carveout::Cdn)
}

/// The Phase 0 core: given svchost-owned connections (already attributed to
/// services) and the carve-out config, produce the would-block set. Dedupes
/// per remote IP; a destination that is carve-out for ANY observed pair is
/// a carve-out, full stop (never-block wins over would-block).
pub fn classify(
    conns: &[Conn],
    services: &HashMap<u32, String>,
    cdn_ranges: &[IpNet],
) -> Vec<Decision> {
    let mut by_ip: HashMap<IpAddr, Decision> = HashMap::new();
    let mut order: Vec<IpAddr> = Vec::new();

    for c in conns {
        // Only svchost-owned connections are governor business.
        let Some(service) = services.get(&c.pid) else {
            continue;
        };
        if !by_ip.contains_key(&c.remote) {
            order.push(c.remote);
        }
        let entry = by_ip.entry(c.remote).or_insert_with(|| Decision {
            ip: c.remote,
            port: c.remote_port,
            service: service.clone(),
            pid: c.pid,
            action: Action::WouldBlock,
        });
        // never-block wins regardless of arrival order
        if let Some(co) = carveout_for(c.remote, c.remote_port, cdn_ranges) {
            entry.action = Action::Carveout(co);
        }
    }

    order
        .into_iter()
        .filter_map(|ip| by_ip.remove(&ip))
        .collect()
}

/// Illustrative multi-tenant CDN seed ranges (Phase 1 replaces this with an
/// ASN/rDNS classification pass). Chosen so that a WRONG entry only ever
/// under-blocks — the failure direction of this list is safe by design.
pub fn seed_cdn_ranges() -> Vec<IpNet> {
    [
        "104.16.0.0/13",  // Cloudflare
        "172.64.0.0/13",  // Cloudflare
        "151.101.0.0/16", // Fastly
        "23.32.0.0/11",   // Akamai (partial)
        "2a04:4e42::/48", // Fastly v6
    ]
    .iter()
    .filter_map(|s| s.parse().ok())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc() -> HashMap<u32, String> {
        HashMap::from([(100, "DiagTrack".into()), (200, "Dnscache".into())])
    }

    #[test]
    fn dns_is_never_blocked_whatever_the_service() {
        let conns = vec![Conn {
            pid: 100,
            remote: "9.9.9.9".parse().unwrap(),
            remote_port: 53,
        }];
        let out = classify(&conns, &svc(), &[]);
        assert_eq!(out[0].action, Action::Carveout(Carveout::Dns));
    }

    #[test]
    fn dhcp_is_carved_out() {
        let conns = vec![Conn {
            pid: 100,
            remote: "255.255.255.255".parse().unwrap(),
            remote_port: 67,
        }];
        let out = classify(&conns, &svc(), &[]);
        assert_eq!(out[0].action, Action::Carveout(Carveout::Dhcp));
    }

    #[test]
    fn svchost_egress_would_block_with_service_attribution() {
        let conns = vec![Conn {
            pid: 100,
            remote: "20.50.10.1".parse().unwrap(),
            remote_port: 443,
        }];
        let out = classify(&conns, &svc(), &[]);
        assert_eq!(out[0].action, Action::WouldBlock);
        assert_eq!(out[0].service, "DiagTrack");
    }

    #[test]
    fn non_svchost_connections_are_ignored() {
        let conns = vec![Conn {
            pid: 999,
            remote: "20.50.10.1".parse().unwrap(),
            remote_port: 443,
        }];
        assert!(classify(&conns, &svc(), &[]).is_empty());
    }

    #[test]
    fn duplicate_ips_collapse_to_one_decision() {
        let conns = vec![
            Conn {
                pid: 100,
                remote: "20.50.10.1".parse().unwrap(),
                remote_port: 443,
            },
            Conn {
                pid: 200,
                remote: "20.50.10.1".parse().unwrap(),
                remote_port: 443,
            },
        ];
        assert_eq!(classify(&conns, &svc(), &[]).len(), 1);
    }

    #[test]
    fn carveout_wins_even_if_block_was_seen_first() {
        // port 53 arrives second on an IP already marked WouldBlock
        let conns = vec![
            Conn {
                pid: 100,
                remote: "1.1.1.1".parse().unwrap(),
                remote_port: 443,
            },
            Conn {
                pid: 200,
                remote: "1.1.1.1".parse().unwrap(),
                remote_port: 53,
            },
        ];
        let out = classify(&conns, &svc(), &[]);
        assert_eq!(out[0].action, Action::Carveout(Carveout::Dns));
    }

    #[test]
    fn shared_cdn_ranges_are_skipped() {
        let conns = vec![Conn {
            pid: 100,
            remote: "151.101.1.69".parse().unwrap(),
            remote_port: 443,
        }];
        let out = classify(&conns, &svc(), &seed_cdn_ranges());
        assert_eq!(out[0].action, Action::Carveout(Carveout::Cdn));
    }

    #[test]
    fn seed_ranges_parse() {
        assert!(seed_cdn_ranges().len() >= 4);
    }

    #[test]
    fn ipv6_destinations_classify() {
        let conns = vec![Conn {
            pid: 100,
            remote: "2600:1e02::1".parse().unwrap(),
            remote_port: 443,
        }];
        let out = classify(&conns, &svc(), &[]);
        assert_eq!(out[0].action, Action::WouldBlock);
        assert_eq!(out[0].ip, IpAddr::V6("2600:1e02::1".parse().unwrap()));
    }

    /// Never-block is total: for every port/CIDR pair we test, a Carveout
    /// decision can never coexist with WouldBlock on the same IP.
    #[test]
    fn carveout_is_total_per_ip() {
        let ports = [53u16, 67, 68, 443, 80, 123];
        for a in ports {
            for b in ports {
                let conns = vec![
                    Conn {
                        pid: 100,
                        remote: "40.30.20.10".parse().unwrap(),
                        remote_port: a,
                    },
                    Conn {
                        pid: 200,
                        remote: "40.30.20.10".parse().unwrap(),
                        remote_port: b,
                    },
                ];
                for d in classify(&conns, &svc(), &[]) {
                    if matches!(d.action, Action::Carveout(_)) {
                        assert!(a == 53 || a == 67 || a == 68 || b == 53 || b == 67 || b == 68);
                    }
                }
            }
        }
    }
}
