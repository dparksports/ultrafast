//! ultrafast — the svchost egress governor.
//!
//! Phase 0 (default): shadow — observe svchost egress, decide, block nothing.
//! Phase 1 (opt-in): enforcement, seeded from AutoCommand's own blocked list.
//!
//! Usage:
//!   ultrafast                              # shadow loop, 5 s cadence
//!   ultrafast --once                       # single shadow pass
//!   ultrafast --enforce --from-autocommand # enforce AutoCommand's blocked IPs
//!   ultrafast --enforce --from-autocommand --sweep
//!                                          #   + adopt live svchost egress
//!   ultrafast --gate 1.2.3.4 --for 10      # temporary 10-minute allow
//!   ultrafast --reblock 1.2.3.4            # immediate re-block
//!   ultrafast --status                     # state + rule convergence view
//!
//! Phase 2 rides along with --enforce unless --no-heal: when the FOREGROUND
//! app keeps getting SYN_SENT-dropped against one of our blocks while a
//! human is at the keyboard, that target is silently gated for 10 minutes
//! and re-blocks on expiry — no dialogs.
//!
//! Enforce/gate/reblock require an elevated shell and only ever touch rules
//! in the UF-BLOCK namespace.

mod fw;
mod heal;
mod policy;
mod shadow;
mod store;
mod svc;
mod tcp;
mod win;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fw::Firewall;
use store::{Origin, State};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--enforce") {
        run_enforce(&args);
        return;
    }
    if args.iter().any(|a| a == "--gate") {
        if let Some(ip) = flag_value(&args, "--gate") {
            run_gate(
                ip,
                flag_value(&args, "--for")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(10),
            );
        }
        return;
    }
    if args.iter().any(|a| a == "--reblock") {
        if let Some(ip) = flag_value(&args, "--reblock") {
            run_reblock(&ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--status") {
        run_status(&args);
        return;
    }

    run_shadow(&args);
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn state_path(args: &[String]) -> PathBuf {
    flag_value(args, "--state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("ultrafast-state.json"))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

// ── shadow (Phase 0) ──────────────────────────────────────────────────────

fn run_shadow(args: &[String]) {
    let once = args.iter().any(|a| a == "--once");
    let interval = flag_value(args, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5);
    let log_path = flag_value(args, "--log")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("ultrafast-shadow.jsonl"));

    println!("ultrafast — PHASE 0 SHADOW (observes only, blocks nothing)");
    println!("log: {}", log_path.display());

    loop {
        match shadow_pass(&log_path) {
            Ok(summary) => println!("[{}] {}", shadow::now(), summary),
            Err(e) => eprintln!("[{}] pass failed: {}", shadow::now(), e),
        }
        if once {
            break;
        }
        std::thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

fn shadow_pass(log: &std::path::Path) -> Result<String, String> {
    let services = svc::svchost_map()?;
    if services.is_empty() {
        let _ = shadow::append_snapshot(
            log,
            &shadow::SnapshotLine {
                t: shadow::now(),
                kind: "snapshot",
                svchost_pids: 0,
                svchost_conns: 0,
                would_block: 0,
                carved_out: 0,
            },
        );
        return Ok("no running svchost services".into());
    }
    let pids: HashSet<u32> = services.keys().copied().collect();
    let conns = tcp::svchost_relevant_conns(&pids);
    let decisions = policy::classify(&conns, &services, &policy::seed_cdn_ranges());
    let would = decisions
        .iter()
        .filter(|d| d.action == policy::Action::WouldBlock)
        .count();
    let _ = shadow::append_snapshot(
        log,
        &shadow::SnapshotLine {
            t: shadow::now(),
            kind: "snapshot",
            svchost_pids: services.len(),
            svchost_conns: conns.len(),
            would_block: would,
            carved_out: decisions.len() - would,
        },
    );
    for d in &decisions {
        let _ = shadow::append_decision(log, d);
    }
    Ok(shadow::summarize(&decisions))
}

// ── enforcement (Phase 1) ─────────────────────────────────────────────────

fn run_enforce(args: &[String]) {
    if !fw::is_elevated() {
        eprintln!("--enforce needs an elevated shell (the firewall is machine state).");
        eprintln!("Re-run from an administrator prompt.");
        std::process::exit(2);
    }

    let path = state_path(args);
    let mut state = State::load(&path);
    let mut fw = match fw::ComFirewall::new() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("firewall COM unavailable: {e}");
            std::process::exit(2);
        }
    };

    // Seed from AutoCommand's blocked list: explicit user choices, applied
    // as-is (the user already decided these in AutoCommand); the class
    // field rides along as provenance.
    if args.iter().any(|a| a == "--from-autocommand") {
        let blocks_txt = flag_value(args, "--seed").unwrap_or_else(default_blocks_txt);
        match std::fs::read_to_string(&blocks_txt) {
            Ok(text) => {
                let seeds = store::seed_from_blocks_txt(&text);
                let mut added = 0;
                for s in seeds {
                    state.blocked.entry(s.ip).or_insert(store::Entry {
                        origin: Origin::SeedAutoCommand,
                        since_unix: now(),
                        class: s.class.clone(),
                    });
                    added += 1;
                }
                println!("seed: {added} target(s) from {blocks_txt}");
                let _ = state.save(&path); // journal-ahead: state before rules
            }
            Err(e) => {
                eprintln!("seed unavailable ({blocks_txt}): {e} — continuing with state only");
            }
        }
    }

    // Sweep adoption is opt-in: live svchost egress minus carve-outs.
    if args.iter().any(|a| a == "--sweep") {
        if let Ok(services) = svc::svchost_map() {
            if !services.is_empty() {
                let pids: HashSet<u32> = services.keys().copied().collect();
                let conns = tcp::svchost_relevant_conns(&pids);
                let decisions = policy::classify(&conns, &services, &policy::seed_cdn_ranges());
                let before = state.blocked.len();
                for d in decisions
                    .iter()
                    .filter(|d| d.action == policy::Action::WouldBlock)
                {
                    state.blocked.entry(d.ip).or_insert(store::Entry {
                        origin: Origin::Sweep,
                        since_unix: now(),
                        class: format!("svchost:{}", d.service),
                    });
                }
                let added = state.blocked.len() - before;
                if added > 0 {
                    println!("sweep: {added} new target(s)");
                    let _ = state.save(&path); // journal-ahead
                }
            }
        }
    }

    let interval = flag_value(args, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5);
    let no_heal = args.iter().any(|a| a == "--no-heal");
    let heal_cfg = heal::HealConfig::default();
    let mut healer = heal::Healer::default();
    println!(
        "ultrafast ENFORCE — {} blocked target(s), UF-BLOCK namespace only, healing {}, state: {}",
        state.blocked.len(),
        if no_heal {
            "OFF"
        } else {
            "ON (foreground+retry → 10-min gate)"
        },
        path.display()
    );

    loop {
        match fw.list_uf_rules() {
            Ok(rules) => {
                let ops = store::plan(&state, &rules, now());
                for op in ops {
                    apply_op(&mut state, &mut fw, &path, op);
                }
            }
            Err(e) => eprintln!("rule enumeration failed: {e}"),
        }

        // ── Phase 2: silent healing ──────────────────────────────────────
        // A stuck SYN_SENT from the FOREGROUND app against one of our
        // blocked IPs, persisting across ticks, with a human recently at
        // the keyboard = our block is breaking the user's current work.
        // Gate it for 10 minutes: no dialog, no question, auto re-block on
        // expiry. Guardrails in heal.rs; --no-heal disables the tier.
        if !no_heal {
            let fg = win::foreground_pid();
            let syn: Vec<heal::SynObs> = tcp::syn_sent_all()
                .into_iter()
                .map(|c| heal::SynObs {
                    pid: c.pid,
                    remote: c.remote,
                })
                .collect();
            healer.observe(&syn, fg);
            for ip in healer.decide(&heal_cfg, &state, win::last_input_age_secs(), now()) {
                // journal-ahead: state (gate + history budget) before rule
                state.gates.insert(ip, now() + heal_cfg.gate_minutes * 60);
                state.heal_history.entry(ip).or_default().push(now());
                heal::Healer::prune_history(&mut state.heal_history, now());
                let _ = state.save(&path);
                let _ = fw.remove_block_rule(&ip.to_string());
                println!(
                    "auto-gate: {ip} for {} min — the app you were using was blocked; re-blocks automatically",
                    heal_cfg.gate_minutes
                );
            }
        }

        std::thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

/// The journal-ahead executor: every state mutation persists BEFORE the
/// matching rule mutation; ambiguity always fails toward blocked.
fn apply_op(state: &mut State, fw: &mut dyn Firewall, path: &std::path::Path, op: store::Op) {
    use store::Op;
    match op {
        Op::StateBlocked(ip, origin) => {
            state.blocked.entry(ip).or_insert(store::Entry {
                origin,
                since_unix: now(),
                class: "adopted".into(),
            });
            let _ = state.save(path); // state first; rule already exists
            println!("adopted {ip} (orphan UF rule kept blocked)");
        }
        Op::GateExpired(ip) => {
            state.gates.remove(&ip);
            if let Some(e) = state.blocked.get_mut(&ip) {
                e.origin = Origin::GateExpired;
            }
            let _ = state.save(path); // state first…
            println!("gate expired: {ip} re-blocked");
            if state.blocked.contains_key(&ip) {
                let _ = fw.add_block_rule(&ip.to_string()); // …then the rule
            }
        }
        Op::AddRule(ip) => {
            if let Err(e) = fw.add_block_rule(&ip.to_string()) {
                eprintln!("add rule {ip}: {e}");
            }
        }
        Op::DelRule(ip) => {
            if let Err(e) = fw.remove_block_rule(&ip.to_string()) {
                eprintln!("remove rule {ip}: {e}");
            }
        }
    }
}

fn default_blocks_txt() -> String {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    format!(r"{local}\AutoCommand\blocks.txt")
}

// ── gate / reblock / status ───────────────────────────────────────────────

fn run_gate(ip: String, minutes: u64) {
    let path = PathBuf::from("ultrafast-state.json");
    let mut state = State::load(&path);
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    if !state.blocked.contains_key(&ip) {
        println!("{ip} is not in the blocked set (nothing to gate)");
        return;
    }
    if !fw::is_elevated() {
        eprintln!("--gate needs an elevated shell.");
        std::process::exit(2);
    }
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };

    // journal-ahead: state first, then the rule comes out
    state.gates.insert(ip, now() + minutes * 60);
    let _ = state.save(&path);
    let _ = fw.remove_block_rule(&ip.to_string());
    println!("gated {ip} for {minutes} minute(s) — auto re-blocks on expiry");
}

fn run_reblock(ip: &str) {
    let path = PathBuf::from("ultrafast-state.json");
    let mut state = State::load(&path);
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    if !fw::is_elevated() {
        eprintln!("--reblock needs an elevated shell.");
        std::process::exit(2);
    }
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };

    state.gates.remove(&ip);
    let _ = state.save(&path); // state first
    let _ = fw.add_block_rule(&ip.to_string());
    println!("re-blocked {ip}");
}

fn run_status(args: &[String]) {
    let path = state_path(args);
    let state = State::load(&path);
    println!("state: {}", path.display());
    println!("  blocked targets: {}", state.blocked.len());
    println!("  live gates:       {}", state.gates.len());
    for (ip, until) in &state.gates {
        let rem = until.saturating_sub(now());
        println!("    gated {ip} — {rem}s remaining");
    }
    if fw::is_elevated() {
        if let Ok(mut f) = fw::ComFirewall::new() {
            match f.list_uf_rules() {
                Ok(rules) => {
                    println!("  UF-BLOCK rules registered: {}", rules.len());
                }
                Err(e) => println!("  rule enumeration failed: {e}"),
            }
        }
    } else {
        println!("  (rule view needs elevation; state shown from disk)");
    }
}
