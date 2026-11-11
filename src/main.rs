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
//!   ultrafast --recent [--minutes 10]      # what was permitted/blocked lately
//!   ultrafast --block-host name --note why # add by intent, trial-protected
//!   ultrafast --block-ip 5.5.5.5           # (auto-undone if it breaks you)
//!   ultrafast --unblock 5.5.5.5            # any block is one command from gone
//!   ultrafast --pause [--for 60] | --unpause
//!   ultrafast --stop [--why text]          # lift all UF rules, keep the
//!                                          #   blocked set, LOG the stop
//!
//! Phase 2 rides along with --enforce unless --no-heal: when the FOREGROUND
//! app keeps getting SYN_SENT-dropped against one of our blocks while a
//! human is at the keyboard, that target is silently gated for 10 minutes
//! and re-blocks on expiry — no dialogs. User-added blocks inside their
//! 24-hour trial are auto-REMOVED instead if they break foreground work —
//! mistakes should be cheap — with an event recording why.
//!
//! Enforce/gate/reblock/block/unblock/pause require an elevated shell and
//! only ever touch rules in the UF-BLOCK namespace.

mod events;
mod fw;
mod heal;
mod paths;
mod policy;
mod shadow;
mod store;
mod svc;
mod tcp;
mod win;

use std::collections::{HashMap, HashSet};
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
    if args.iter().any(|a| a == "--recent") {
        run_recent(&args);
        return;
    }
    if args.iter().any(|a| a == "--block-host") {
        if let Some(host) = flag_value(&args, "--block-host") {
            run_block_host(&args, &host);
        }
        return;
    }
    if args.iter().any(|a| a == "--block-ip") {
        if let Some(ip) = flag_value(&args, "--block-ip") {
            run_block_ip(&args, &ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--unblock") {
        if let Some(ip) = flag_value(&args, "--unblock") {
            run_unblock(&args, &ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--pause") {
        run_pause(&args, true);
        return;
    }
    if args.iter().any(|a| a == "--unpause") {
        run_pause(&args, false);
        return;
    }
    if args.iter().any(|a| a == "--stop") {
        run_stop(&args);
        return;
    }
    if args.iter().any(|a| a == "--gate") {
        if let Some(ip) = flag_value(&args, "--gate") {
            run_gate(
                &args,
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
            run_reblock(&args, &ip);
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
        .unwrap_or_else(paths::state_default)
}

fn events_path(args: &[String]) -> PathBuf {
    flag_value(args, "--events")
        .map(PathBuf::from)
        .unwrap_or_else(paths::events_default)
}

/// Every state read goes through here so a legacy CWD-default state file
/// migrates to the canonical home exactly once, before the first load.
fn load_state(path: &std::path::Path) -> State {
    paths::migrate_legacy_state();
    State::load(path)
}

/// The advisory single-writer lock rides next to the state file (same dir,
/// same stem) so `--state` overrides get their own lock for free.
fn lock_for(state: &std::path::Path) -> PathBuf {
    state.with_extension("lock")
}

fn log_event(args: &[String], ev: events::Event) {
    let _ = events::append(&events_path(args), &ev);
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// Human attribution for a blocked attempt: the hosted service names when
/// the pid is a known svchost ("DiagTrack+utcsvc"), the exe name otherwise.
fn app_label(pid: u32, svchosts: &HashMap<u32, String>) -> String {
    match svchosts.get(&pid) {
        Some(services) => services.clone(),
        None => win::exe_name_for_pid(pid),
    }
}

// ── shadow (Phase 0) ──────────────────────────────────────────────────────

fn run_shadow(args: &[String]) {
    let once = args.iter().any(|a| a == "--once");
    let interval = flag_value(args, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5);
    let log_path = flag_value(args, "--log")
        .map(PathBuf::from)
        .unwrap_or_else(paths::shadow_default);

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
    // One lock spans the initial load + seed + sweep: every load→save
    // section in this process and the CLI commands takes the same lock.
    let _boot_lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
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
                    // count only what actually landed (re-runs print 0)
                    if let std::collections::btree_map::Entry::Vacant(v) = state.blocked.entry(s.ip)
                    {
                        v.insert(store::Entry {
                            origin: Origin::SeedAutoCommand,
                            since_unix: now(),
                            class: s.class.clone(),
                            trial_until_unix: None,
                        });
                        added += 1;
                    }
                }
                println!("seed: {added} new target(s) from {blocks_txt}");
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
                        trial_until_unix: None,
                    });
                    log_event(
                        args,
                        events::Event::BlockAdded {
                            t: now(),
                            ip: d.ip.to_string(),
                            by: "sweep".into(),
                            note: format!(" svchost:{}", d.service),
                        },
                    );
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
    let paused = state.paused_until_unix.map(|u| u > now()).unwrap_or(false);
    println!(
        "ultrafast ENFORCE — {} blocked target(s), UF-BLOCK namespace only, healing {}, {}, state: {}",
        state.blocked.len(),
        if no_heal {
            "OFF"
        } else {
            "ON (foreground+retry → 10-min gate)"
        },
        if paused { "PAUSED" } else { "active" },
        path.display()
    );

    // Blocked-attempt dedupe: a chatty target retries for minutes; the
    // activity view wants one event per (app, target) burst, not one per
    // tick. A pair seen last tick is not news; a NEW pair is.
    let mut last_attempts: HashSet<(u32, IpAddr)> = HashSet::new();

    loop {
        // The file is the bus: re-read state every tick so mutations made
        // by the CLI/tray/app (pause, gate, unblock, block-host, reblock)
        // take effect here instead of being clobbered by an older
        // in-memory copy. Everything this loop changes is persisted
        // immediately, so a reload never loses engine work; heal streaks
        // live in the Healer, not the state.
        let _tick_lock = store::StateLock::acquire(&lock_for(&path));
        state = State::load(&path);

        let paused_now = state.paused_until_unix.map(|u| u > now()).unwrap_or(false);

        // One kernel snapshot per tick, two consumers: the blocked-attempt
        // view and the healer see the same rows by construction.
        let syn_snapshot = if paused_now {
            Vec::new()
        } else {
            tcp::syn_sent_all()
        };

        match fw.list_uf_rules() {
            Ok(rules) => {
                let ops = store::plan(&state, &rules, now());
                for op in ops {
                    apply_op(&mut state, &mut fw, &path, &events_path(args), op);
                }
            }
            Err(e) => eprintln!("rule enumeration failed: {e}"),
        }

        // ─── activity: who got blocked this tick ───────────────────────────────
        // SYN_SENT rows against an actively-blocked target = a blocked
        // attempt, any owning pid, attributed to its app for the activity
        // view. Needs no drop-log: the half-open connection IS the record.
        if !paused_now {
            let mut seen_now: HashSet<(u32, IpAddr)> = HashSet::new();
            // Service-level attribution, built lazily (one SCM call, and
            // only when something actually hit): a svchost pid carries the
            // names of the services it hosts - the feed should say
            // "DiagTrack", not "svchost.exe".
            let mut svchost_names: Option<HashMap<u32, String>> = None;
            for c in &syn_snapshot {
                let active =
                    state.blocked.contains_key(&c.remote) && !state.gates.contains_key(&c.remote);
                if !active {
                    continue;
                }
                let pair = (c.pid, c.remote);
                if seen_now.insert(pair) && last_attempts.insert(pair) {
                    let svchosts =
                        svchost_names.get_or_insert_with(|| svc::svchost_map().unwrap_or_default());
                    let class = state
                        .blocked
                        .get(&c.remote)
                        .map(|e| e.class.clone())
                        .unwrap_or_default();
                    log_event(
                        args,
                        events::Event::BlockedAttempt {
                            t: now(),
                            ip: c.remote.to_string(),
                            app: app_label(c.pid, svchosts),
                            class,
                        },
                    );
                }
            }
            last_attempts = seen_now;
        }

        // ─── Phase 2: silent healing ───────────────────────────────────────────
        // A stuck SYN_SENT from the FOREGROUND app against one of our
        // blocked IPs, persisting across ticks, with a human recently at
        // the keyboard = our block is breaking the user's current work.
        // Two outcomes: deliberate blocks get a 10-minute gate (auto
        // re-block); a brand-new USER block inside its trial is REMOVED
        // outright — mistakes should be cheap, with an event explaining.
        // Guardrails in heal.rs; --no-heal disables the tier.
        if !no_heal && !paused_now {
            let fg = win::foreground_pid();
            let input_age = win::last_input_age_secs();
            let syn: Vec<heal::SynObs> = syn_snapshot
                .iter()
                .map(|c| heal::SynObs {
                    pid: c.pid,
                    remote: c.remote,
                })
                .collect();
            healer.observe(&syn, fg);
            for ip in healer.decide(&heal_cfg, &state, input_age, now()) {
                let app = fg.map(win::exe_name_for_pid).unwrap_or_default();
                let entry = state.blocked.get(&ip).cloned();
                let demote = entry
                    .as_ref()
                    .map(|e| heal::Healer::should_demote(e, now()))
                    .unwrap_or(false);

                // budget counts either way (journal-ahead: state first)
                state.heal_history.entry(ip).or_default().push(now());
                heal::Healer::prune_history(&mut state.heal_history, now());

                if demote {
                    state.blocked.remove(&ip);
                    state.gates.remove(&ip);
                    let _ = state.save(&path);
                    let _ = fw.remove_block_rule(&ip.to_string());
                    let intent = entry
                        .map(|e| match e.origin {
                            Origin::User { intent, .. } => intent,
                            _ => ip.to_string(),
                        })
                        .unwrap_or_else(|| ip.to_string());
                    log_event(
                        args,
                        events::Event::TrialDemoted {
                            t: now(),
                            ip: ip.to_string(),
                            intent,
                            app: app.clone(),
                        },
                    );
                    println!(
                        "trial block removed: {ip} — it was stopping the app you were using ({app}); \
                          re-add with --block-host/--block-ip if you still want it"
                    );
                } else {
                    state.gates.insert(ip, now() + heal_cfg.gate_minutes * 60);
                    let _ = state.save(&path);
                    let _ = fw.remove_block_rule(&ip.to_string());
                    log_event(
                        args,
                        events::Event::AutoGate {
                            t: now(),
                            ip: ip.to_string(),
                            app: app.clone(),
                            until: now() + heal_cfg.gate_minutes * 60,
                        },
                    );
                    println!(
                        "auto-gate: {ip} for {} min — the app you were using was blocked; re-blocks automatically",
                        heal_cfg.gate_minutes
                    );
                }
            }
        }

        drop(_tick_lock); // released before the sleep — CLI writers get in
        std::thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

/// The journal-ahead executor: every state mutation persists BEFORE the
/// matching rule mutation; ambiguity always fails toward blocked.
fn apply_op(
    state: &mut State,
    fw: &mut dyn Firewall,
    path: &std::path::Path,
    ev_path: &std::path::Path,
    op: store::Op,
) {
    use store::Op;
    match op {
        Op::StateBlocked(ip, origin) => {
            state.blocked.entry(ip).or_insert(store::Entry {
                origin,
                since_unix: now(),
                class: "adopted".into(),
                trial_until_unix: None,
            });
            let _ = state.save(path); // state first; rule already exists
            let _ = events::append(
                ev_path,
                &events::Event::Adopted {
                    t: now(),
                    ip: ip.to_string(),
                },
            );
            println!("adopted {ip} (orphan UF rule kept blocked)");
        }
        Op::GateExpired(ip) => {
            state.gates.remove(&ip);
            if let Some(e) = state.blocked.get_mut(&ip) {
                e.origin = Origin::GateExpired;
            }
            let _ = state.save(path); // state first…
            let _ = events::append(
                ev_path,
                &events::Event::GateExpired {
                    t: now(),
                    ip: ip.to_string(),
                },
            );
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

fn run_gate(args: &[String], ip: String, minutes: u64) {
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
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

fn run_reblock(args: &[String], ip: &str) {
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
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
    let state = load_state(&path);
    println!("state: {}", path.display());
    println!("  blocked targets: {}", state.blocked.len());
    let trials = state
        .blocked
        .values()
        .filter(|e| heal::Healer::should_demote(e, now()))
        .count();
    if trials > 0 {
        println!("  of which in trial (auto-undo if they break you): {trials}");
    }
    if let Some(until) = state.paused_until_unix {
        if until > now() {
            println!("  PAUSED — {} min left", (until - now()) / 60);
        }
    }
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

// ── activity view ─────────────────────────────────────────────────────────

fn run_recent(args: &[String]) {
    let minutes = flag_value(args, "--minutes")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10);
    let evs = events::recent(&events_path(args), minutes * 60, now());
    println!("ultrafast — last {minutes} minute(s)");
    println!("{}", events::render(&evs, now()));
}

// ── intent-based adding (trial-protected) ────────────────────────────────

const TRIAL_HOURS: u64 = 24;

fn add_user_block(state: &mut State, ip: IpAddr, intent: &str, note: &str) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        eprintln!("refused: {ip} is a local/unspecified address");
        return false;
    }
    if policy::seed_cdn_ranges().iter().any(|n| n.contains(&ip)) {
        // warn-and-proceed: a determined user can outrank the warning, but
        // the trial will undo it if it breaks foreground work
        eprintln!(
            "warning: {ip} sits on a shared CDN — blocking it can also break unrelated sites"
        );
    }
    if state.blocked.contains_key(&ip) {
        println!("{ip} is already blocked — nothing to do");
        return false;
    }
    state.blocked.insert(
        ip,
        store::Entry {
            origin: Origin::User {
                intent: intent.into(),
                note: note.into(),
            },
            since_unix: now(),
            class: "user".into(),
            trial_until_unix: Some(now() + TRIAL_HOURS * 3600),
        },
    );
    true
}

fn apply_block_rule_if_missing(fw: &mut dyn Firewall, state: &State, ip: IpAddr) {
    let present = fw
        .list_uf_rules()
        .map(|names| {
            names
                .iter()
                .any(|n| n == &fw::rule_name_for(&ip.to_string()))
        })
        .unwrap_or(false);
    if !present && state.blocked.contains_key(&ip) {
        let _ = fw.add_block_rule(&ip.to_string());
    }
}

fn run_block_host(args: &[String], host: &str) {
    use std::net::ToSocketAddrs;
    if !fw::is_elevated() {
        eprintln!("--block-host needs an elevated shell.");
        std::process::exit(2);
    }
    // Users state INTENT, never addresses: resolve the name they gave.
    let resolved: Vec<IpAddr> = (host, 443u16)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).collect())
        .unwrap_or_default();
    if resolved.is_empty() {
        eprintln!("could not resolve '{host}' — check the name");
        std::process::exit(2);
    }
    let note = flag_value(args, "--note").unwrap_or_default();
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };
    let mut added = 0;
    for ip in resolved {
        if add_user_block(&mut state, ip, host, &note) {
            // journal-ahead: state first
            let _ = state.save(&path);
            apply_block_rule_if_missing(&mut fw, &state, ip);
            log_event(
                args,
                events::Event::BlockAdded {
                    t: now(),
                    ip: ip.to_string(),
                    by: "you".into(),
                    note: format!(
                        " {host}{}",
                        if note.is_empty() {
                            String::new()
                        } else {
                            format!(", {note}")
                        }
                    ),
                },
            );
            added += 1;
        }
    }
    println!(
        "blocked {added} address(es) behind '{host}' — on trial for {TRIAL_HOURS}h: \
          if it breaks an app you're using, it removes itself and tells you why"
    );
}

fn run_block_ip(args: &[String], ip: &str) {
    if !fw::is_elevated() {
        eprintln!("--block-ip needs an elevated shell.");
        std::process::exit(2);
    }
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("not an IP: {ip} (for a site name use --block-host)");
            std::process::exit(2);
        }
    };
    let note = flag_value(args, "--note").unwrap_or_default();
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };
    if add_user_block(&mut state, ip, "direct ip", &note) {
        let _ = state.save(&path); // journal-ahead
        apply_block_rule_if_missing(&mut fw, &state, ip);
        log_event(
            args,
            events::Event::BlockAdded {
                t: now(),
                ip: ip.to_string(),
                by: "you".into(),
                note: note.clone(),
            },
        );
        println!("blocked {ip} — on trial for {TRIAL_HOURS}h (auto-undo if it breaks you)");
    }
}

fn run_unblock(args: &[String], ip: &str) {
    if !fw::is_elevated() {
        eprintln!("--unblock needs an elevated shell.");
        std::process::exit(2);
    }
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };
    if state.blocked.remove(&ip).is_some() || state.gates.remove(&ip).is_some() {
        let _ = state.save(&path); // journal-ahead: gone from state first
        let _ = fw.remove_block_rule(&ip.to_string());
        log_event(
            args,
            events::Event::BlockRemoved {
                t: now(),
                ip: ip.to_string(),
                why: "you unblocked it".into(),
            },
        );
        println!("unblocked {ip}");
    } else {
        println!("{ip} was not blocked");
    }
}

fn run_pause(args: &[String], pause: bool) {
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    if pause {
        let minutes = flag_value(args, "--for")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        state.paused_until_unix = Some(now() + minutes * 60);
        let _ = state.save(&path); // journal-ahead
                                   // If the engine is not running, lift the rules right here; if it
                                   // is, its planner does this within one tick.
        if fw::is_elevated() {
            if let Ok(mut f) = fw::ComFirewall::new() {
                for name in f.list_uf_rules().unwrap_or_default() {
                    if let Some(ip) = name.strip_prefix(fw::UF_RULE_PREFIX) {
                        let _ = f.remove_block_rule(ip);
                    }
                }
            }
        }
        log_event(
            args,
            events::Event::Paused {
                t: now(),
                until: now() + minutes * 60,
            },
        );
        println!("paused for {minutes} min — blocked set kept, protection re-arms automatically");
    } else {
        state.paused_until_unix = None;
        let _ = state.save(&path);
        log_event(args, events::Event::Unpaused { t: now() });
        println!("resumed — the engine re-applies blocks within one tick (start it if it is not running)");
    }
}

/// Full stop: lift every UF rule, keep the blocked set, and LOG the stop -
/// a protection gap must always carry its reason for later inspection
/// (--recent, the app's Changes section). Protection resumes when the
/// engine next starts. An engine (--enforce) still running would re-apply
/// blocks within one tick, so stop it too - the tray does exactly that.
fn run_stop(args: &[String]) {
    if !fw::is_elevated() {
        eprintln!("--stop needs an elevated shell.");
        std::process::exit(2);
    }
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        eprintln!("firewall COM unavailable");
        std::process::exit(2);
    };
    let mut lifted = 0u32;
    for name in fw.list_uf_rules().unwrap_or_default() {
        if let Some(ip) = name.strip_prefix(fw::UF_RULE_PREFIX) {
            if fw.remove_block_rule(ip).is_ok() {
                lifted += 1;
            }
        }
    }
    let why = flag_value(args, "--why").unwrap_or_else(|| "command line".into());
    log_event(
        args,
        events::Event::Stopped {
            t: now(),
            why: format!("{lifted} rule(s) lifted - {why}"),
        },
    );
    println!(
        "stopped - {lifted} UF rule(s) lifted, {} target(s) kept listed; protection resumes when the engine starts",
        state.blocked.len()
    );
}
