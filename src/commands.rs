//! Every command the governor knows, shared by both faces:
//!
//! - `ultrafast-cli.exe <verb>` - the console front-end for humans
//! - `ultrafast.exe <verb>` - the GUI binary running a SELF-SPAWNED child
//!   (engine loop or a mutation from the tray/window; output is discarded)
//!
//! Phase 0 (default): shadow - observe svchost egress, decide, block nothing.
//! Phase 1 (opt-in): enforcement, seeded from AutoCommand's own blocked list.
//!
//! Usage (ultrafast-cli, or ultrafast.exe from a terminal):
//!   ultrafast-cli --shadow [--once]           # shadow loop (5 s) / one pass
//!   ultrafast-cli --enforce                  # the engine (auto-migrates AutoCommand on first run)
//!   ultrafast-cli --enforce --sweep           #   + adopt live svchost egress
//!   ultrafast-cli --block-proc bloat.exe      # watch a process; its addresses become blocked
//!   ultrafast-cli --unblock-proc bloat.exe    # stop watching (adopted targets stay blocked)
//!   ultrafast-cli --import-autocommand        # re-import AutoCommand blocks.txt once (read-only)
//!   ultrafast-cli --gate 1.2.3.4 --for 10     # temporary 10-minute allow
//!   ultrafast-cli --reblock 1.2.3.4           # immediate re-block
//!   ultrafast-cli --status                    # state + rule convergence view
//!   ultrafast-cli --recent [--minutes 10]     # what was permitted/blocked lately
//!   ultrafast-cli --block-host name --note why # add by intent, trial-protected
//!   ultrafast-cli --block-ip 5.5.5.5          # (auto-undone if it breaks you)
//!   ultrafast-cli --unblock 5.5.5.5           # any block is one command from gone
//!   ultrafast-cli --export <file>             # blocked set as AutoCommand v3 lines
//!   ultrafast-cli --restore [--from <file>]   # rebuild from newest backup (cloud/last-good)
//!   ultrafast-cli --pause [--for 60] | --unpause
//!   ultrafast-cli --stop [--why text]         # lift all UF rules, keep the
//!                                             #   blocked set, LOG the stop
//!
//! Phase 2 rides along with --enforce unless --no-heal: when the FOREGROUND
//! app keeps getting SYN_SENT-dropped against one of our blocks while a
//! human is at the keyboard, that target is silently gated for 10 minutes
//! and re-blocks on expiry - no dialogs. User-added blocks inside their
//! 24-hour trial are auto-REMOVED instead if they break foreground work -
//! mistakes should be cheap - with an event recording why.
//!
//! Enforce/gate/reblock/block/unblock/pause require an elevated shell and
//! only ever touch rules in the UF-BLOCK namespace.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::fw::{self, Firewall};
use crate::store::{self, Origin, State};
use crate::{events, heal, paths, policy, shadow, svc, tcp, win};

// println! PANICS when stdout is invalid - which happens in a
// GUI-subsystem process launched with no handles (Explorer) and in
// self-spawned children before redirection is guaranteed. Output here
// must degrade to a no-op instead of taking the engine down.
macro_rules! out {
    ($($arg:tt)*) => {{ let _ = writeln!(std::io::stdout(), $($arg)*); }};
}
macro_rules! errout {
    ($($arg:tt)*) => {{ let _ = writeln!(std::io::stderr(), $($arg)*); }};
}

/// Route one argv (sans program name) to its command. Both binaries enter
/// here; unknown flags fall through to the shadow loop (Phase 0 default).
pub fn dispatch(args: &[String]) {
    if args.iter().any(|a| a == "--enforce") {
        run_enforce(args);
        return;
    }
    if args.iter().any(|a| a == "--recent") {
        run_recent(args);
        return;
    }
    if args.iter().any(|a| a == "--block-host") {
        if let Some(host) = flag_value(args, "--block-host") {
            run_block_host(args, &host);
        }
        return;
    }
    if args.iter().any(|a| a == "--block-ip") {
        if let Some(ip) = flag_value(args, "--block-ip") {
            run_block_ip(args, &ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--unblock") {
        if let Some(ip) = flag_value(args, "--unblock") {
            run_unblock(args, &ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--pause") {
        run_pause(args, true);
        return;
    }
    if args.iter().any(|a| a == "--unpause") {
        run_pause(args, false);
        return;
    }
    if args.iter().any(|a| a == "--stop") {
        run_stop(args);
        return;
    }
    if args.iter().any(|a| a == "--block-proc") {
        if let Some(name) = flag_value(args, "--block-proc") {
            run_block_proc(args, &name);
        }
        return;
    }
    if args.iter().any(|a| a == "--unblock-proc") {
        if let Some(name) = flag_value(args, "--unblock-proc") {
            run_unblock_proc(args, &name);
        }
        return;
    }
    if args.iter().any(|a| a == "--import-autocommand") {
        run_import_autocommand(args);
        return;
    }
    // hidden: the simulation probe child and the simulation itself
    if args.iter().any(|a| a == "--sim-probe") {
        run_sim_probe(args);
        return;
    }
    if args.iter().any(|a| a == "--simulate") {
        run_simulate(args);
        return;
    }
    if args.iter().any(|a| a == "--update") {
        run_update(args);
        return;
    }
    if args.iter().any(|a| a == "--list") {
        run_list(args);
        return;
    }
    if args.iter().any(|a| a == "--versions") {
        run_versions();
        return;
    }
    if args.iter().any(|a| a == "--show") {
        if let Some(id) = flag_value(args, "--show") {
            run_show(&id);
        }
        return;
    }
    if args.iter().any(|a| a == "--use-version") {
        if let Some(id) = flag_value(args, "--use-version") {
            run_use_version(args, &id);
        }
        return;
    }
    if args.iter().any(|a| a == "--export") {
        if let Some(file) = flag_value(args, "--export") {
            run_export(args, &file);
        }
        return;
    }
    if args.iter().any(|a| a == "--restore") {
        run_restore(args);
        return;
    }
    if args.iter().any(|a| a == "--gate") {
        if let Some(ip) = flag_value(args, "--gate") {
            run_gate(
                args,
                ip,
                flag_value(args, "--for")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(10),
            );
        }
        return;
    }
    if args.iter().any(|a| a == "--reblock") {
        if let Some(ip) = flag_value(args, "--reblock") {
            run_reblock(args, &ip);
        }
        return;
    }
    if args.iter().any(|a| a == "--status") {
        run_status(args);
        return;
    }

    if args.iter().any(|a| a == "--shadow" || a == "--once") {
        run_shadow(args);
        return;
    }
    if args.iter().any(|a| a == "--version") {
        out!("ultrafast {}", crate::VERSION);
        return;
    }
    // Unknown flags and bare invocation are USAGE, not a silent infinite
    // observation loop: a typo like "--statu" must say so and exit.
    if args.is_empty() {
        out!("ultrafast {} - the svchost egress governor", crate::VERSION);
    } else {
        errout!("unknown flag(s): {}", args.join(" "));
    }
    out!("usage: ultrafast-cli [--version] [--shadow [--once]] [--enforce [--sweep]]");
    out!("       --status | --recent | --list | --versions | --show <id> | --use-version <id>");
    out!("       --block-host <name> | --block-ip <ip> | --block-proc <exe> | --unblock <ip>");
    out!("       --unblock-proc <exe> | --gate <ip> --for <min> | --reblock <ip>");
    out!("       --pause [--for <min>] | --unpause | --stop | --export <file> | --restore");
    out!("       --import-autocommand | --simulate");
    std::process::exit(2);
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

    out!("ultrafast — PHASE 0 SHADOW (observes only, blocks nothing)");
    out!("log: {}", log_path.display());

    loop {
        match shadow_pass(&log_path) {
            Ok(summary) => out!("[{}] {}", shadow::now(), summary),
            Err(e) => errout!("[{}] pass failed: {}", shadow::now(), e),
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
        errout!("--enforce needs an elevated shell (the firewall is machine state).");
        errout!("Re-run from an administrator prompt.");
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
            errout!("firewall COM unavailable: {e}");
            std::process::exit(2);
        }
    };

    // One-time migration: ultrafast OWNS the blocked list now. On the
    // first run (empty state), AutoCommand's blocks.txt is imported once
    // - read-only, never written, never consulted again - and active proc
    // records become the native watchlist. --from-autocommand forces a
    // re-import even when state is non-empty (legacy compat).
    if state.blocked.is_empty() || args.iter().any(|a| a == "--from-autocommand") {
        let migrated = migrate_from_autocommand(&mut state, args);
        if migrated > 0 {
            out!("migration: {migrated} target(s) imported from AutoCommand (one-time; blocks.txt untouched)");
            let _ = state.save(&path); // journal-ahead
            publish(&state, &path);
            write_cloud_backup(&state);
            log_event(
                args,
                events::Event::BlockAdded {
                    t: now(),
                    ip: format!("{migrated} targets"),
                    by: "migration".into(),
                    note: " one-time import from AutoCommand".into(),
                },
            );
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
                    out!("sweep: {added} new target(s)");
                    let _ = state.save(&path); // journal-ahead
                }
            }
        }
    }

    let interval = flag_value(args, "--interval")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5);
    let no_heal = args.iter().any(|a| a == "--no-heal");
    // TEST-ONLY (soak T11b): force one ip's rule-adds to "fail" so the
    // drift detector's degraded/recovered transitions can be proven live.
    let fault_ip: Option<IpAddr> = flag_value(args, "--fault-inject").and_then(|v| v.parse().ok());
    let heal_cfg = heal::HealConfig::default();
    let mut healer = heal::Healer::default();
    let paused = state.paused_until_unix.map(|u| u > now()).unwrap_or(false);
    out!(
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
    // drift-detector state (ephemeral, loop-local by design)
    const DRIFT_DEBOUNCE_TICKS: u32 = 3;
    let mut degraded_streak: u32 = 0;
    let mut degraded_active = false;
    // heal-cap escalation: at most one HealCapped event per target/hour
    let mut capped_notified: HashMap<IpAddr, u64> = HashMap::new();

    loop {
        // The file is the bus: re-read state every tick so mutations made
        // by the CLI/tray/app (pause, gate, unblock, block-host, reblock)
        // take effect here instead of being clobbered by an older
        // in-memory copy. Everything this loop changes is persisted
        // immediately, so a reload never loses engine work; heal streaks
        // live in the Healer, not the state.
        let _tick_lock = store::StateLock::acquire(&lock_for(&path));
        state = State::load(&path);

        // ── process watchlist: ultrafast's own model ──────────────────────
        // Every address a watched process ("--block-proc") is observed
        // talking to becomes a governor target. Carve-outs respected;
        // already-blocked targets skipped; provenance carries the name.
        if !state.proc_blocks.is_empty() {
            let mut adopted = 0u32;
            let mut exe_cache: HashMap<u32, String> = HashMap::new();
            for c in tcp::conns_all() {
                if state.blocked.contains_key(&c.remote) {
                    continue;
                }
                if c.remote.is_loopback() || c.remote.is_unspecified() {
                    continue;
                }
                if policy::carveout_for(c.remote, c.remote_port, &policy::seed_cdn_ranges())
                    .is_some()
                {
                    continue;
                }
                let name = exe_cache
                    .entry(c.pid)
                    .or_insert_with(|| win::exe_name_for_pid(c.pid).to_ascii_lowercase());
                if state.proc_blocks.contains_key(name.as_str())
                    && !state.blocked.contains_key(&c.remote)
                {
                    state.blocked.entry(c.remote).or_insert(store::Entry {
                        origin: Origin::ProcWatch,
                        since_unix: now(),
                        class: format!("proc: {name}"),
                        trial_until_unix: None,
                    });
                    adopted += 1;
                }
            }
            if adopted > 0 {
                out!("proc watchlist: adopted {adopted} new target(s)");
                let _ = state.save(&path); // journal-ahead; rules follow via the planner
                publish(&state, &path);
                write_cloud_backup(&state);
            }
        }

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
                let mut present: std::collections::BTreeSet<IpAddr> = rules
                    .iter()
                    .filter_map(|n| n.strip_prefix(crate::fw::UF_RULE_PREFIX))
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .collect();
                for op in ops {
                    // --fault-inject <ip> (TEST-ONLY): pretend the firewall
                    // refuses to add this one rule, so the soak can prove
                    // the drift detector fires and recovers.
                    if let store::Op::AddRule(ip) = op {
                        if fault_ip == Some(ip) {
                            errout!("fault injection: skipping add for {ip}");
                            continue;
                        }
                    }
                    match op {
                        store::Op::AddRule(ip) => {
                            present.insert(ip);
                        }
                        store::Op::DelRule(ip) => {
                            present.remove(&ip);
                        }
                        _ => {}
                    }
                    apply_op(&mut state, &mut fw, &path, &events_path(args), op);
                }

                // ── drift detector: after planning, rules must match the
                // effectively-blocked set. A few consecutive mismatched
                // ticks = the firewall is refusing to converge (wedges,
                // foreign tools fighting us) - under-protection must
                // become VISIBLE, not sit behind a happy banner.
                if !paused_now {
                    let expected: std::collections::BTreeSet<IpAddr> = state
                        .blocked
                        .keys()
                        .filter(|ip| !state.gates.contains_key(*ip))
                        .copied()
                        .collect();
                    let missing = expected.difference(&present).count();
                    let extra = present.difference(&expected).count();
                    if missing > 0 || extra > 0 {
                        degraded_streak += 1;
                        if degraded_streak >= DRIFT_DEBOUNCE_TICKS && !degraded_active {
                            degraded_active = true;
                            out!("protection degraded: {missing} target(s) without rules, {extra} stray");
                            log_event(
                                args,
                                events::Event::ProtectionDegraded {
                                    t: now(),
                                    missing,
                                    extra,
                                },
                            );
                        }
                    } else {
                        degraded_streak = 0;
                        if degraded_active {
                            degraded_active = false;
                            out!("protection recovered: rules match the blocked set");
                            log_event(args, events::Event::ProtectionRecovered { t: now() });
                        }
                    }
                }
            }
            Err(e) => errout!("rule enumeration failed: {e}"),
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
            let decision = healer.decide(&heal_cfg, &state, input_age, now());
            for ip in decision.to_gate {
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
                    out!(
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
                    out!(
                        "auto-gate: {ip} for {} min — the app you were using was blocked; re-blocks automatically",
                        heal_cfg.gate_minutes
                    );
                }
            }

            // Budget-capped foreground pain: the block stands (a human-tier
            // decision now), but the user gets ONE passive nudge per target
            // per hour toward the tray's 1-hour pause - no dialogs.
            if let Some(fg) = fg {
                let app = win::exe_name_for_pid(fg);
                for ip in decision.capped {
                    let due = capped_notified
                        .get(&ip)
                        .is_none_or(|t| now().saturating_sub(*t) > 3600);
                    if due {
                        capped_notified.insert(ip, now());
                        log_event(
                            args,
                            events::Event::HealCapped {
                                t: now(),
                                ip: ip.to_string(),
                                app: app.clone(),
                            },
                        );
                    }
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
            out!("adopted {ip} (orphan UF rule kept blocked)");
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
            out!("gate expired: {ip} re-blocked");
            if state.blocked.contains_key(&ip) {
                let _ = fw.add_block_rule(&ip.to_string()); // …then the rule
            }
        }
        Op::AddRule(ip) => {
            if let Err(e) = fw.add_block_rule(&ip.to_string()) {
                errout!("add rule {ip}: {e}");
            }
        }
        Op::DelRule(ip) => {
            if let Err(e) = fw.remove_block_rule(&ip.to_string()) {
                errout!("remove rule {ip}: {e}");
            }
        }
    }
}

pub(crate) fn default_blocks_txt() -> String {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    format!(r"{local}\AutoCommand\blocks.txt")
}

/// Park a timestamped export of the blocked set in the user's synced
/// folder (OneDrive/Dropbox, see paths::cloud_backup_dir), keeping the
/// newest ten. Survives a Windows reinstall; restored with --restore.
fn write_cloud_backup(state: &State) {
    let Some(dir) = paths::cloud_backup_dir() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let file = dir.join(format!("ultrafast-blocks-{}.txt", now()));
    if std::fs::write(&file, store::export_v3(state)).is_err() {
        return;
    }
    // prune to the newest ten
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut backups: Vec<_> = rd
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("ultrafast-blocks-")
        })
        .map(|e| e.path())
        .collect();
    if backups.len() > 10 {
        backups.sort();
        for old in &backups[..backups.len() - 10] {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// The newest cloud backup (or last-good snapshot), newest first.
fn newest_backup() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(dir) = paths::cloud_backup_dir() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            candidates.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with("ultrafast-blocks-"))
                    .unwrap_or(false)
            }));
        }
    }
    candidates.push(paths::data_dir().join("blocks-last-good.txt"));
    candidates.sort();
    candidates.into_iter().next_back().filter(|p| p.exists())
}

// ── gate / reblock / status ───────────────────────────────────────────────

fn run_gate(args: &[String], ip: String, minutes: u64) {
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            errout!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    if !state.blocked.contains_key(&ip) {
        out!("{ip} is not in the blocked set (nothing to gate)");
        return;
    }
    if !fw::is_elevated() {
        errout!("--gate needs an elevated shell.");
        std::process::exit(2);
    }
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
        std::process::exit(2);
    };

    // journal-ahead: state first, then the rule comes out
    state.gates.insert(ip, now() + minutes * 60);
    let _ = state.save(&path);
    let _ = fw.remove_block_rule(&ip.to_string());
    out!("gated {ip} for {minutes} minute(s) — auto re-blocks on expiry");
}

fn run_reblock(args: &[String], ip: &str) {
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            errout!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    if !fw::is_elevated() {
        errout!("--reblock needs an elevated shell.");
        std::process::exit(2);
    }
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
        std::process::exit(2);
    };

    state.gates.remove(&ip);
    let _ = state.save(&path); // state first
    let _ = fw.add_block_rule(&ip.to_string());
    out!("re-blocked {ip}");
}

fn run_status(args: &[String]) {
    let path = state_path(args);
    let state = load_state(&path);
    out!("state: {}", path.display());
    out!("  blocked targets: {}", state.blocked.len());
    let trials = state
        .blocked
        .values()
        .filter(|e| heal::Healer::should_demote(e, now()))
        .count();
    if trials > 0 {
        out!("  of which in trial (auto-undo if they break you): {trials}");
    }
    if let Some(until) = state.paused_until_unix {
        if until > now() {
            out!("  PAUSED — {} min left", (until - now()) / 60);
        }
    }
    out!("  live gates:       {}", state.gates.len());
    for (ip, until) in &state.gates {
        let rem = until.saturating_sub(now());
        out!("    gated {ip} — {rem}s remaining");
    }
    if fw::is_elevated() {
        if let Ok(mut f) = fw::ComFirewall::new() {
            match f.list_uf_rules() {
                Ok(rules) => {
                    out!("  UF-BLOCK rules registered: {}", rules.len());
                }
                Err(e) => out!("  rule enumeration failed: {e}"),
            }
        }
    } else {
        out!("  (rule view needs elevation; state shown from disk)");
    }
}

// ── activity view ─────────────────────────────────────────────────────────

fn run_recent(args: &[String]) {
    let minutes = flag_value(args, "--minutes")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10);
    let evs = events::recent(&events_path(args), minutes * 60, now());
    out!("ultrafast — last {minutes} minute(s)");
    out!("{}", events::render(&evs, now()));
}

// ── intent-based adding (trial-protected) ────────────────────────────────

const TRIAL_HOURS: u64 = 24;

fn add_user_block(state: &mut State, ip: IpAddr, intent: &str, note: &str) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        errout!("refused: {ip} is a local/unspecified address");
        return false;
    }
    if policy::seed_cdn_ranges().iter().any(|n| n.contains(&ip)) {
        // warn-and-proceed: a determined user can outrank the warning, but
        // the trial will undo it if it breaks foreground work
        errout!("warning: {ip} sits on a shared CDN — blocking it can also break unrelated sites");
    }
    if state.blocked.contains_key(&ip) {
        out!("{ip} is already blocked — nothing to do");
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
        errout!("--block-host needs an elevated shell.");
        std::process::exit(2);
    }
    // Users state INTENT, never addresses: resolve the name they gave.
    let resolved: Vec<IpAddr> = (host, 443u16)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).collect())
        .unwrap_or_default();
    if resolved.is_empty() {
        errout!("could not resolve '{host}' — check the name");
        std::process::exit(2);
    }
    let note = flag_value(args, "--note").unwrap_or_default();
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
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
    out!(
        "blocked {added} address(es) behind '{host}' — on trial for {TRIAL_HOURS}h: \
          if it breaks an app you're using, it removes itself and tells you why"
    );
}

fn run_block_ip(args: &[String], ip: &str) {
    if !fw::is_elevated() {
        errout!("--block-ip needs an elevated shell.");
        std::process::exit(2);
    }
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            errout!("not an IP: {ip} (for a site name use --block-host)");
            std::process::exit(2);
        }
    };
    let note = flag_value(args, "--note").unwrap_or_default();
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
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
        out!("blocked {ip} — on trial for {TRIAL_HOURS}h (auto-undo if it breaks you)");
    }
}

fn run_unblock(args: &[String], ip: &str) {
    if !fw::is_elevated() {
        errout!("--unblock needs an elevated shell.");
        std::process::exit(2);
    }
    let ip: IpAddr = match ip.parse() {
        Ok(v) => v,
        Err(_) => {
            errout!("not an IP: {ip}");
            std::process::exit(2);
        }
    };
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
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
        out!("unblocked {ip}");
    } else {
        out!("{ip} was not blocked");
    }
}

fn run_pause(args: &[String], pause: bool) {
    // Pause/unpause are protection-level mutations: an unelevated writer
    // could otherwise disable the governor with a plain state write.
    if !fw::is_elevated() {
        errout!(
            "--{} needs an elevated shell.",
            if pause { "pause" } else { "unpause" }
        );
        std::process::exit(2);
    }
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
        out!("paused for {minutes} min — blocked set kept, protection re-arms automatically");
    } else {
        state.paused_until_unix = None;
        let _ = state.save(&path);
        log_event(args, events::Event::Unpaused { t: now() });
        out!("resumed — the engine re-applies blocks within one tick (start it if it is not running)");
    }
}

/// Full stop: lift every UF rule, keep the blocked set, and LOG the stop -
/// a protection gap must always carry its reason for later inspection
/// (--recent, the app's Changes section). Protection resumes when the
/// engine next starts. An engine (--enforce) still running would re-apply
/// blocks within one tick, so stop it too - the tray does exactly that.
fn run_stop(args: &[String]) {
    if !fw::is_elevated() {
        errout!("--stop needs an elevated shell.");
        std::process::exit(2);
    }
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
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
    out!(
        "stopped - {lifted} UF rule(s) lifted, {} target(s) kept listed; protection resumes when the engine starts",
        state.blocked.len()
    );
}

/// Write the whole blocked set as AutoCommand v3 lines - re-importable
/// with --restore, and droppable into a fresh AutoCommand blocks.txt.
/// Works unelevated: it only reads state and writes a file. Park the
/// export in a synced folder (OneDrive/Dropbox) to survive reinstalls;
/// the engine already auto-backs up there on every material change.
fn run_export(args: &[String], file: &str) {
    let path = state_path(args);
    let state = load_state(&path);
    let n = state.blocked.len();
    match std::fs::write(file, store::export_v3(&state)) {
        Ok(()) => out!("exported {n} target(s) to {file}"),
        Err(e) => {
            errout!("export to {file} failed: {e}");
            std::process::exit(2);
        }
    }
}

/// Rebuild the blocked set from a backup: `--restore --from <file>`, or
/// the newest cloud backup / last-good snapshot when no file is given.
/// User-origin intent survives the round trip (class "user:" prefix).
fn run_restore(args: &[String]) {
    if !fw::is_elevated() {
        errout!("--restore needs an elevated shell.");
        std::process::exit(2);
    }
    let src = match flag_value(args, "--from") {
        Some(f) => PathBuf::from(f),
        None => match newest_backup() {
            Some(p) => p,
            None => {
                errout!("--restore: no backup found (cloud folder or last-good snapshot); pass --from <file>");
                std::process::exit(2);
            }
        },
    };
    let text = match std::fs::read_to_string(&src) {
        Ok(t) => t,
        Err(e) => {
            errout!("--restore: cannot read {}: {e}", src.display());
            std::process::exit(2);
        }
    };
    let imported = store::import_entries(&text);
    if imported.entries.is_empty() && imported.procs.is_empty() {
        errout!("--restore: {} has no importable targets", src.display());
        std::process::exit(2);
    }
    let entries = imported.entries;
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let Ok(mut fw) = fw::ComFirewall::new() else {
        errout!("firewall COM unavailable");
        std::process::exit(2);
    };
    let mut added = 0u32;
    for e in entries {
        // procs were split out by import_entries; nothing lands here
        let (ip, entry) = match e {
            store::Imported::Proc(..) => continue,
            store::Imported::User(ip, intent) => (
                ip,
                store::Entry {
                    origin: Origin::User {
                        intent,
                        note: String::new(),
                    },
                    since_unix: now(),
                    class: "user".into(),
                    trial_until_unix: None,
                },
            ),
            store::Imported::Seed(ip, class) => (
                ip,
                store::Entry {
                    origin: Origin::Migrated,
                    since_unix: now(),
                    class,
                    trial_until_unix: None,
                },
            ),
        };
        if state.blocked.insert(ip, entry).is_none() {
            added += 1;
        }
    }
    let _ = state.save(&path); // journal-ahead: state before rules
                               // lift rules into place in one pass (a running engine would converge
                               // anyway within a tick via the planner)
    let present: HashSet<String> = fw.list_uf_rules().unwrap_or_default().into_iter().collect();
    let mut rules_added = 0u32;
    for ip in state.blocked.keys() {
        if !present.contains(&fw::rule_name_for(&ip.to_string()))
            && fw.add_block_rule(&ip.to_string()).is_ok()
        {
            rules_added += 1;
        }
    }
    out!(
        "restored {added} target(s) ({rules_added} rule(s) added) from {} - {} total",
        src.display(),
        state.blocked.len()
    );
    // the watchlist rides along in exports; restore it too
    for p in imported.procs {
        if let store::Imported::Proc(name, note) = p {
            state.proc_blocks.entry(name).or_insert(store::ProcWatch {
                since_unix: now(),
                note,
            });
        }
    }
    let _ = state.save(&path);
    publish(&state, &path);
    log_event(
        args,
        events::Event::BlockAdded {
            t: now(),
            ip: format!("{added} targets"),
            by: "restore".into(),
            note: format!(" from {}", src.display()),
        },
    );
}

/// One-time import from AutoCommand's blocks.txt (READ-ONLY: the file is
/// never modified; ultrafast is the owner of the list from here on).
/// Active ip records become Migrated entries carrying AutoCommand's class
/// as provenance; active proc records become the native watchlist.
/// Returns the number of NEW blocked targets (watchlist adds counted too).
fn migrate_from_autocommand(state: &mut State, args: &[String]) -> usize {
    let blocks_txt = flag_value(args, "--seed").unwrap_or_else(default_blocks_txt);
    let Ok(text) = std::fs::read_to_string(&blocks_txt) else {
        errout!("migration: {blocks_txt} unreadable - starting from state only");
        return 0;
    };
    let mut added = 0usize;
    for s in store::seed_from_blocks_txt(&text) {
        if let std::collections::btree_map::Entry::Vacant(v) = state.blocked.entry(s.ip) {
            v.insert(store::Entry {
                origin: Origin::Migrated,
                since_unix: now(),
                class: s.class,
                trial_until_unix: None,
            });
            added += 1;
        }
    }
    for name in store::seed_proc_names(&text) {
        if let std::collections::btree_map::Entry::Vacant(v) = state.proc_blocks.entry(name) {
            v.insert(store::ProcWatch {
                since_unix: now(),
                note: "migrated from AutoCommand".into(),
            });
            added += 1;
        }
    }
    added
}

/// Publish the list for OBSERVERS (AutoCommand rendered observe-only):
/// a v3 export written next to the state file on every material change,
/// with a header marking it read-only. One-way; nothing ever reads it
/// back (restore uses --export files or cloud backups). Every publish
/// also snapshots an immutable VERSION (append-only, newest 100 kept) so
/// the user can read and jump to any previous list.
fn publish(state: &State, state_path: &std::path::Path) {
    let Some(dir) = state_path.parent() else {
        return;
    };
    let body = format!(
        "# published by ultrafast at {} - READ-ONLY for observers; ultrafast owns this list\n{}",
        isoish_pub(now()),
        store::export_v3(state)
    );
    let _ = std::fs::write(dir.join("blocks-published.txt"), body);

    // version history: append only when the set actually changed
    let vdir = paths::versions_dir();
    if std::fs::create_dir_all(&vdir).is_err() {
        return;
    }
    let list = store::export_v3(state);
    let versions = version_index();
    if let Some((_, newest)) = versions.last() {
        if let Ok(prev) = std::fs::read_to_string(newest) {
            if prev == list {
                return; // identical set: not a new version
            }
        }
    }
    let _ = std::fs::write(vdir.join(format!("v-{}.txt", now())), &list);
    if versions.len() >= 100 {
        for (_, p) in &versions[..versions.len() + 1 - 100] {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// All versions, oldest first: (unix id, path).
fn version_index() -> Vec<(u64, std::path::PathBuf)> {
    let mut out: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(paths::versions_dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let id = name
                        .strip_prefix("v-")?
                        .strip_suffix(".txt")?
                        .parse::<u64>()
                        .ok()?;
                    Some((id, e.path()))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Block every address a named process talks to (the watchlist model).
fn run_block_proc(args: &[String], name: &str) {
    if !fw::is_elevated() {
        errout!("--block-proc needs an elevated shell.");
        std::process::exit(2);
    }
    // normalize: image name only, lowercase (matches how the tick observes)
    let name = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    if name.is_empty() {
        errout!("--block-proc needs a process name, e.g. bloatware.exe");
        std::process::exit(2);
    }
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    if state.proc_blocks.contains_key(&name) {
        out!("{name} is already on the process watchlist - nothing to do");
        return;
    }
    state.proc_blocks.insert(
        name.clone(),
        store::ProcWatch {
            since_unix: now(),
            note: flag_value(args, "--note").unwrap_or_default(),
        },
    );
    let _ = state.save(&path);
    publish(&state, &path);
    write_cloud_backup(&state);
    log_event(
        args,
        events::Event::BlockAdded {
            t: now(),
            ip: format!("process {name}"),
            by: "you".into(),
            note: " every address it talks to becomes blocked".into(),
        },
    );
    out!(
        "watching {name}: every address it is observed talking to becomes blocked within a tick \
          (running engine required for adoption)"
    );
}

/// Remove a process from the watchlist. Targets already adopted stay
/// blocked (visible with 'proc: <name>' provenance) until unblocked
/// individually - removal is deliberate, not a mass-unblock.
fn run_unblock_proc(args: &[String], name: &str) {
    if !fw::is_elevated() {
        errout!("--unblock-proc needs an elevated shell.");
        std::process::exit(2);
    }
    let name = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    if state.proc_blocks.remove(&name).is_some() {
        let _ = state.save(&path);
        publish(&state, &path);
        write_cloud_backup(&state);
        log_event(
            args,
            events::Event::BlockRemoved {
                t: now(),
                ip: format!("process {name}"),
                why: "removed from the watchlist; adopted targets stay blocked".into(),
            },
        );
        out!("{name} removed from the watchlist (already-adopted targets stay blocked)");
    } else {
        out!("{name} was not on the watchlist");
    }
}

/// Explicit re-import of AutoCommand's list into live state (the same
/// one-time migration the engine runs automatically on an empty state).
fn run_import_autocommand(args: &[String]) {
    if !fw::is_elevated() {
        errout!("--import-autocommand needs an elevated shell.");
        std::process::exit(2);
    }
    let path = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&path));
    let mut state = load_state(&path);
    let migrated = migrate_from_autocommand(&mut state, args);
    let _ = state.save(&path);
    publish(&state, &path);
    write_cloud_backup(&state);
    out!(
        "imported {migrated} new target(s) from AutoCommand ({} total)",
        state.blocked.len()
    );
}

/// Timestamp helper for the published list (re-export shape of the
/// store-side formatter).
fn isoish_pub(unix: u64) -> String {
    store::export_timestamp(unix)
}

/// Read the current blocked list (unelevated OK - read-only): one line
/// per target with origin/provenance, plus the process watchlist.
fn run_list(args: &[String]) {
    let state = load_state(&state_path(args));
    if state.blocked.is_empty() && state.proc_blocks.is_empty() {
        out!("the blocked list is empty");
        return;
    }
    out!("blocked list - {} target(s):", state.blocked.len());
    let trial = |e: &store::Entry| {
        e.trial_until_unix
            .map(|t| if t > now() { " (trial)" } else { "" })
            .unwrap_or("")
    };
    let gated = |ip: &IpAddr| {
        if let Some(until) = state.gates.get(ip) {
            if *until > now() {
                return " [pass open]";
            }
        }
        ""
    };
    for (ip, e) in &state.blocked {
        match &e.origin {
            Origin::User { intent, note } => out!(
                "  {ip}  you ({intent}{comma}{note}){t}{g}",
                comma = if note.is_empty() { "" } else { ", " },
                t = trial(e),
                g = gated(ip)
            ),
            _ => out!("  {ip}  {}{t}{g}", e.class, t = trial(e), g = gated(ip)),
        }
    }
    if !state.proc_blocks.is_empty() {
        out!("process watchlist - {} entr(ies):", state.proc_blocks.len());
        for (name, w) in &state.proc_blocks {
            out!("  {name}  {}", w.note);
        }
    }
}

/// List every stored version of the blocked list (unelevated OK).
fn run_versions() {
    let vs = version_index();
    if vs.is_empty() {
        out!("no versions stored yet (they accumulate as the list changes)");
        return;
    }
    out!(
        "{} version(s), newest last ('--show <id>' reads one, '--use-version <id>' arms it):",
        vs.len()
    );
    for (id, p) in vs {
        let count = std::fs::read_to_string(&p)
            .map(|t| t.lines().filter(|l| l.starts_with("v3|")).count())
            .unwrap_or(0);
        out!("  {id}  {count} entries  ({})", p.display());
    }
}

/// Read one stored version (unelevated OK).
fn run_show(id: &str) {
    let vs = version_index();
    let found = id
        .parse::<u64>()
        .ok()
        .and_then(|want| vs.iter().find(|(v, _)| *v == want).cloned())
        .or_else(|| {
            if id.eq_ignore_ascii_case("latest") {
                vs.last().cloned()
            } else {
                None
            }
        });
    let Some((vid, path)) = found else {
        errout!("no version '{id}' - see --versions");
        std::process::exit(2);
    };
    match std::fs::read_to_string(&path) {
        Ok(t) => {
            out!("version {vid} ({}):", path.display());
            for line in t.lines().filter(|l| l.starts_with("v3|")) {
                out!("  {line}");
            }
        }
        Err(e) => {
            errout!("cannot read version {vid}: {e}");
            std::process::exit(2);
        }
    }
}

/// Arm a previous version of the blocked list for the CURRENT session:
/// state's set + watchlist become that version's, gates/heal history for
/// targets that no longer exist are dropped, rules converge immediately
/// (and a running engine within a tick). The jump itself is snapshotted
/// as a NEW version - history is append-only; newer versions stay
/// reachable ('--use-version latest' comes back).
fn run_use_version(args: &[String], id: &str) {
    if !fw::is_elevated() {
        errout!("--use-version needs an elevated shell.");
        std::process::exit(2);
    }
    let vs = version_index();
    let found = id
        .parse::<u64>()
        .ok()
        .and_then(|want| vs.iter().find(|(v, _)| *v == want).cloned())
        .or_else(|| {
            if id.eq_ignore_ascii_case("latest") {
                vs.last().cloned()
            } else {
                None
            }
        });
    let Some((vid, path)) = found else {
        errout!("no version '{id}' - see --versions");
        std::process::exit(2);
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            errout!("cannot read version {vid}: {e}");
            std::process::exit(2);
        }
    };
    let imported = store::import_entries(&text);
    let spath = state_path(args);
    let _lock = store::StateLock::acquire(&lock_for(&spath));
    let mut state = load_state(&spath);

    let before: std::collections::BTreeSet<IpAddr> = state.blocked.keys().copied().collect();
    // swap the set; user intent survives via the "user:" class round-trip
    state.blocked.clear();
    for e in &imported.entries {
        match e {
            store::Imported::User(ip, intent) => {
                state.blocked.insert(
                    *ip,
                    store::Entry {
                        origin: Origin::User {
                            intent: intent.clone(),
                            note: String::new(),
                        },
                        since_unix: now(),
                        class: "user".into(),
                        trial_until_unix: None,
                    },
                );
            }
            store::Imported::Seed(ip, class) => {
                state.blocked.insert(
                    *ip,
                    store::Entry {
                        origin: Origin::Migrated,
                        since_unix: now(),
                        class: class.clone(),
                        trial_until_unix: None,
                    },
                );
            }
            store::Imported::Proc(..) => {}
        }
    }
    for p in &imported.procs {
        if let store::Imported::Proc(name, note) = p {
            state
                .proc_blocks
                .entry(name.clone())
                .or_insert(store::ProcWatch {
                    since_unix: now(),
                    note: note.clone(),
                });
        }
    }
    // drop gates/heal history for targets that no longer exist
    state.gates.retain(|ip, _| state.blocked.contains_key(ip));
    state
        .heal_history
        .retain(|ip, _| state.blocked.contains_key(ip));
    let after: std::collections::BTreeSet<IpAddr> = state.blocked.keys().copied().collect();
    let removed = before.difference(&after).count();
    let added = after.difference(&before).count();
    let _ = state.save(&spath); // journal-ahead
    publish(&state, &spath); // the jump itself becomes the newest version

    // converge rules standalone (a running engine would within a tick)
    if let Ok(mut fw) = fw::ComFirewall::new() {
        let present: HashSet<String> = fw.list_uf_rules().unwrap_or_default().into_iter().collect();
        for ip in state.blocked.keys() {
            if !present.contains(&fw::rule_name_for(&ip.to_string())) {
                let _ = fw.add_block_rule(&ip.to_string());
            }
        }
        for ip in before.difference(&after) {
            let _ = fw.remove_block_rule(&ip.to_string());
        }
    }
    log_event(
        args,
        events::Event::BlockAdded {
            t: now(),
            ip: format!("version {vid}"),
            by: "version jump".into(),
            note: format!(" (+{added} -{removed})"),
        },
    );
    out!(
        "armed version {vid}: +{added} new, -{removed} removed ({} targets now); history kept - '--use-version latest' returns to the newest",
        state.blocked.len()
    );
}

/// Simulation probe (hidden, used by --simulate): hammer TCP connects at
/// the given ips for N seconds so the kernel holds SYN_SENT rows the
/// engine tick can observe. Never foreground => never auto-gated.
fn run_sim_probe(args: &[String]) {
    let ips: Vec<IpAddr> = flag_value(args, "--sim-probe")
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .unwrap_or_default();
    let secs: u64 = flag_value(args, "--for")
        .and_then(|v| v.parse().ok())
        .unwrap_or(18);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        for ip in &ips {
            let _ = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::new(*ip, 443),
                std::time::Duration::from_secs(2),
            );
        }
    }
}

/// Simulate, live and labeled, what happens when a WATCHED process
/// transmits to BLOCKED addresses: a canary is blocked, this exe is put
/// on the watchlist for the run, real SYN packets fly, and the engine's
/// own machinery records the story - blocked attempts (dropped +
/// attributed) and, for an UNKNOWN address, watchlist adoption. Then
/// everything is cleaned up; only the labeled events remain.
fn run_simulate(args: &[String]) {
    if !fw::is_elevated() {
        errout!("--simulate needs an elevated shell (it flips real rules).");
        std::process::exit(2);
    }
    use std::net::Ipv4Addr;
    let hit_blocked: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 201)); // blocked canary
    let unknown: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 202)); // adoption canary
    let probe_name = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "ultrafast.exe".into());

    let path = state_path(args);
    let ev_path = events_path(args);
    {
        let _lock = store::StateLock::acquire(&lock_for(&path));
        let mut state = load_state(&path);
        // 1. arm the canary block and the temporary watch entry
        state.blocked.insert(
            hit_blocked,
            store::Entry {
                origin: Origin::User {
                    intent: "simulation canary (blocked)".into(),
                    note: String::new(),
                },
                since_unix: now(),
                class: "simulation".into(),
                trial_until_unix: None,
            },
        );
        state.proc_blocks.insert(
            probe_name.clone(),
            store::ProcWatch {
                since_unix: now(),
                note: "simulation (removed afterwards)".into(),
            },
        );
        let _ = state.save(&path);
        publish(&state, &path);
        log_event(
            args,
            events::Event::BlockAdded {
                t: now(),
                ip: hit_blocked.to_string(),
                by: "simulation".into(),
                note: " watched-process simulation starting".into(),
            },
        );
        let _ = fw::ComFirewall::new().map(|mut f| f.add_block_rule(&hit_blocked.to_string()));

        // 2. real packets: SYN at the blocked canary and the unknown one
        out!("simulation: {probe_name} (watchlisted) transmitting for ~18 s...");
        run_sim_probe(&[
            "--sim-probe".into(),
            format!("{hit_blocked},{unknown}"),
            "--for".into(),
            "18".into(),
        ]);

        // 3. give the engine a tick to observe, then judge from events
        std::thread::sleep(Duration::from_secs(6));
        let evs = events::recent(&ev_path, 120, now());
        let attempt_seen = evs.iter().rev().take(20).any(|e| {
            matches!(e, events::Event::BlockedAttempt { ip, .. } if *ip == hit_blocked.to_string())
        });
        let adopted_seen = state_watches(&path, &probe_name)
            && evs.iter().rev().take(20).any(|e| {
                matches!(e, events::Event::BlockAdded { by, .. } if by == "proc watchlist")
                    || matches!(&e, events::Event::BlockAdded { by, .. } if by == "simulation")
            });
        // adoption lands in STATE, not just events - check state directly
        let state = load_state(&path);
        let adopted_real = state
            .blocked
            .get(&unknown)
            .map(|e| matches!(e.origin, Origin::ProcWatch))
            .unwrap_or(false);

        // 4. cleanup: watch entry off, canaries out, rules gone
        let mut state = state;
        state.proc_blocks.remove(&probe_name);
        state.blocked.remove(&hit_blocked);
        state.blocked.remove(&unknown);
        state.gates.remove(&hit_blocked);
        state.gates.remove(&unknown);
        let _ = state.save(&path);
        publish(&state, &path);
        if let Ok(mut f) = fw::ComFirewall::new() {
            let _ = f.remove_block_rule(&hit_blocked.to_string());
            let _ = f.remove_block_rule(&unknown.to_string());
        }
        log_event(
            args,
            events::Event::BlockRemoved {
                t: now(),
                ip: "simulation canaries".into(),
                why: "simulation ended (watch entry removed, canaries unblocked)".into(),
            },
        );

        out!("simulation verdict:");
        out!(
            "  transmit -> BLOCKED ip    : {}",
            if attempt_seen {
                "dropped + recorded as a blocked attempt (the feed shows it)"
            } else {
                "NOT recorded - is the engine (GUI) running? it writes the events"
            }
        );
        out!(
            "  transmit -> UNKNOWN ip    : {}",
            if adopted_real {
                "ADOPTED by the watchlist (new target, proc provenance) - now cleaned up"
            } else {
                "not adopted (engine not running or tick missed it)"
            }
        );
        let _ = adopted_seen;
    }
}

fn state_watches(path: &std::path::Path, name: &str) -> bool {
    load_state(path).proc_blocks.contains_key(name)
}

/// In-app update (tray: Check for updates): download the latest GitHub
/// release with Windows' built-in curl.exe (zero new dependencies),
/// extract with Expand-Archive, swap this exe using the rename-while-
/// running trick, and relaunch the new one via --takeover (which kills
/// this old instance itself - elevated, no Task Manager, no lock
/// errors). Exit codes: 0 = updated & restarting, 3 = already latest,
/// 2 = error (details on stderr / the engine log).
fn run_update(_args: &[String]) {
    let stage = crate::paths::data_dir().join("update-staging");
    let _ = std::fs::remove_dir_all(&stage);
    let _ = std::fs::create_dir_all(&stage);
    let fetch = |url: &str, out: &std::path::Path| -> bool {
        std::process::Command::new("curl.exe")
            .args(["-sSL", "-o"])
            .arg(out)
            .arg(url)
            .creation_flags_hidden()
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let meta = stage.join("release.json");
    if !fetch(
        "https://api.github.com/repos/dparksports/ultrafast/releases/latest",
        &meta,
    ) {
        errout!("update: cannot reach github (curl.exe failed or offline)");
        std::process::exit(2);
    }
    let Ok(text) = std::fs::read_to_string(&meta) else {
        errout!("update: release metadata unreadable");
        std::process::exit(2);
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        errout!("update: release metadata unparseable");
        std::process::exit(2);
    };
    let tag = json["tag_name"]
        .as_str()
        .unwrap_or_default()
        .trim_start_matches('v');
    if tag == crate::VERSION {
        out!("already up to date ({})", crate::VERSION);
        std::process::exit(3);
    }
    let Some(asset) = json["assets"][0]["browser_download_url"].as_str() else {
        errout!("update: latest release has no downloadable asset");
        std::process::exit(2);
    };
    let zip = stage.join("ultrafast.zip");
    if !fetch(asset, &zip) {
        errout!("update: download failed ({asset})");
        std::process::exit(2);
    }
    let ps = format!(
        "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
        zip.display(),
        stage.display()
    );
    if !std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags_hidden()
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        errout!("update: extraction failed");
        std::process::exit(2);
    }
    // find the new ultrafast.exe anywhere in the staging tree
    let mut new_exe: Option<std::path::PathBuf> = None;
    if let Ok(rd) = std::fs::read_dir(&stage) {
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if p.is_dir() {
                let cand = p.join("ultrafast.exe");
                if cand.exists() {
                    new_exe = Some(cand);
                    break;
                }
            }
        }
    }
    let Some(new_exe) = new_exe else {
        errout!("update: extracted archive has no ultrafast.exe");
        std::process::exit(2);
    };
    let cur = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ultrafast.exe"));
    let Some(dir) = cur.parent().map(|p| p.to_path_buf()) else {
        std::process::exit(2);
    };
    // rename-while-running: the old exe keeps executing under its new name
    let _ = std::fs::remove_file(dir.join("ultrafast.old.exe"));
    if std::fs::rename(&cur, dir.join("ultrafast.old.exe")).is_err() {
        errout!("update: cannot move the running exe aside (permissions?)");
        std::process::exit(2);
    }
    for name in ["ultrafast.exe", "ultrafast-cli.exe"] {
        let src = new_exe.parent().unwrap().join(name);
        if src.exists() {
            let _ = std::fs::copy(&src, dir.join(name));
        }
    }
    // relaunch the new build elevated with --takeover: it will kill this
    // old instance itself (kill-then-adopt, no protection gap)
    let ok = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Start-Process '{}' -ArgumentList '--takeover' -Verb RunAs",
                dir.join("ultrafast.exe").display()
            ),
        ])
        .creation_flags_hidden()
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        errout!(
            "update installed but the restart was declined - launch ultrafast.exe and choose YES"
        );
        std::process::exit(0); // files ARE updated; restart is manual-choice
    }
    out!("updated {tag}: new instance starting (it replaces this one automatically)");
    std::process::exit(0);
}

trait HiddenStatus {
    fn creation_flags_hidden(&mut self) -> &mut Self;
}
impl HiddenStatus for std::process::Command {
    fn creation_flags_hidden(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        self.creation_flags(CREATE_NO_WINDOW);
        self
    }
}
