//! ultrafast — Phase 0 shadow spike.
//!
//! The svchost egress governor, observing only: every pass snapshots which
//! services live in which svchost processes, which remote endpoints they are
//! talking to, and what enforcement WOULD do (block / carve out). It never
//! touches the firewall — there is no firewall code in this build at all.
//!
//! Usage:
//!   ultrafast                    # loop, one pass every 5 s
//!   ultrafast --once             # single pass, exit
//!   ultrafast --interval 30      # loop every 30 s
//!   ultrafast --log PATH         # shadow log (default ultrafast-shadow.jsonl)

mod policy;
mod shadow;
mod svc;
mod tcp;

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let once = args.iter().any(|a| a == "--once");
    let interval = flag_value(&args, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5);
    let log_path = flag_value(&args, "--log")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("ultrafast-shadow.jsonl"));

    println!("ultrafast — PHASE 0 SHADOW (observes only, blocks nothing)");
    println!("log: {}", log_path.display());

    loop {
        match one_pass(&log_path) {
            Ok(summary) => println!("[{}] {}", shadow::now(), summary),
            Err(e) => eprintln!("[{}] pass failed: {}", shadow::now(), e),
        }
        if once {
            break;
        }
        std::thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn one_pass(log: &std::path::Path) -> Result<String, String> {
    // 1. Which svchost PIDs exist, and which services live in them (SCM).
    let services = svc::svchost_map()?;
    if services.is_empty() {
        shadow::append_snapshot(
            log,
            &shadow::SnapshotLine {
                t: shadow::now(),
                kind: "snapshot",
                svchost_pids: 0,
                svchost_conns: 0,
                would_block: 0,
                carved_out: 0,
            },
        )
        .map_err(|e| e.to_string())?;
        return Ok("no running svchost services".into());
    }
    let pids: HashSet<u32> = services.keys().copied().collect();

    // 2. What are those PIDs talking to (kernel TCP table)?
    let conns = tcp::svchost_relevant_conns(&pids);

    // 3. Pure policy: would-block set minus carve-outs.
    let cdn = policy::seed_cdn_ranges();
    let decisions = policy::classify(&conns, &services, &cdn);

    // 4. Log everything; block nothing.
    let would = decisions
        .iter()
        .filter(|d| d.action == policy::Action::WouldBlock)
        .count();
    shadow::append_snapshot(
        log,
        &shadow::SnapshotLine {
            t: shadow::now(),
            kind: "snapshot",
            svchost_pids: services.len(),
            svchost_conns: conns.len(),
            would_block: would,
            carved_out: decisions.len() - would,
        },
    )
    .map_err(|e| e.to_string())?;
    for d in &decisions {
        let _ = shadow::append_decision(log, d);
    }

    Ok(shadow::summarize(&decisions))
}
