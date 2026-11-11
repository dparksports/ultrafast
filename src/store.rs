//! Governor state: the blocked set, the gates, and the reconcile planner.
//!
//! Journal-ahead contract (the crash-safety lesson from AutoCommand's
//! intercept hooks): every mutation writes STATE TO DISK FIRST, then flips
//! the firewall rule. A crash between the two leaves state as the source of
//! truth; the next start's reconcile converges the rules toward it, and any
//! ambiguity fails toward BLOCKED.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Origin {
    /// Explicitly blocked by the user in AutoCommand (seeded from blocks.txt).
    SeedAutoCommand,
    /// Adopted svchost egress target (--sweep).
    Sweep,
    /// Gate that expired — back to blocked.
    GateExpired,
    /// A UF-* rule found on disk with no state entry (crashed run) — the
    /// safe direction is to keep it blocked and record it.
    Adopted,
    /// The user added this, stating intent — never a raw IP: the host they
    /// named or the app they pointed at. Intent + note ride along so the UI
    /// can always say WHY something is blocked in the user's own words.
    User { intent: String, note: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub origin: Origin,
    pub since_unix: u64,
    /// The class AutoCommand recorded at block time (e.g. "Gcore (MS CDN)")
    /// — provenance only; seeded entries apply as the user chose them.
    pub class: String,
    /// User-added blocks start as a reversible trial (24 h default): during
    /// the trial, the silent healer AUTO-DEMOTES a block it catches breaking
    /// foreground work (removed, explained, undoable) instead of gating and
    /// re-arming. After the trial the block is deliberate: healer gates as
    /// usual. serde(default): Phase 1/2 state files load unchanged.
    #[serde(default)]
    pub trial_until_unix: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    pub blocked: BTreeMap<IpAddr, Entry>,
    /// ip -> gate expiry (unix seconds). A live gate suppresses its rule.
    pub gates: BTreeMap<IpAddr, u64>,
    /// Silent-healer auto-gate history (unix seconds per target, pruned to
    /// a rolling hour) — the per-target budget that keeps a determined
    /// process from farming gates. serde(default) keeps Phase 1 state
    /// files loadable.
    #[serde(default)]
    pub heal_history: std::collections::HashMap<IpAddr, Vec<u64>>,
    /// Global pause ("stop protecting for a while"): while active the
    /// planner lifts all UF rules but keeps the blocked set — expiry
    /// re-arms automatically. serde(default) for older state files.
    #[serde(default)]
    pub paused_until_unix: Option<u64>,
    /// When blocks.txt last parsed successfully (unix seconds), refreshed
    /// at most once a minute so the GUI can label a stale list ("using
    /// last good list") instead of looking current. serde(default) for
    /// older state files.
    #[serde(default)]
    pub last_good_sync_unix: Option<u64>,
}

impl State {
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json.as_bytes())?;
        // Atomic replace: a torn state file must never exist.
        std::fs::rename(&tmp, path)
    }

    pub fn load(path: &Path) -> State {
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(s) => s,
                Err(_) => {
                    // Unparseable = torn/corrupt. Preserve the evidence
                    // under a unix-stamped name (never clobber a prior
                    // corrupt file), start empty, and let reconcile fail
                    // toward blocked by adopting any UF rules still
                    // registered.
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let _ = std::fs::rename(path, path.with_extension(format!("corrupt-{ts}")));
                    State::default()
                }
            },
            Err(_) => State::default(),
        }
    }
}

// ── single-writer state lock (advisory, crash-safe via age steal) ────────

/// The engine loop and every mutating CLI command do load→mutate→save on
/// the same state file. The engine re-reads state each tick (the file is
/// the bus), so correctness no longer depends on this lock — it only keeps
/// two load→save sections from interleaving. A holder that crashed
/// mid-section is recovered by age: anyone may steal a lock older than
/// STALE_AFTER. `None` means somebody else is actively writing; callers
/// proceed anyway on the journal-ahead discipline, loudly.
pub struct StateLock {
    path: std::path::PathBuf,
}

impl StateLock {
    const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
    const WAIT_FOR: std::time::Duration = std::time::Duration::from_secs(2);

    pub fn acquire(path: &Path) -> Option<StateLock> {
        Self::acquire_for(path, Self::WAIT_FOR)
    }

    pub fn acquire_for(path: &Path, wait_for: std::time::Duration) -> Option<StateLock> {
        use std::io::Write;
        let deadline = std::time::Instant::now() + wait_for;
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Some(StateLock {
                        path: path.to_path_buf(),
                    });
                }
                Err(_) => {
                    if let Ok(meta) = std::fs::metadata(path) {
                        let stale = meta
                            .modified()
                            .ok()
                            .and_then(|m| m.elapsed().ok())
                            .map(|age| age > Self::STALE_AFTER)
                            .unwrap_or(false);
                        if stale {
                            let _ = std::fs::remove_file(path); // crashed holder — steal
                            continue;
                        }
                    }
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ── AutoCommand seed (blocks.txt v3) ──────────────────────────────────────

/// One v3 line: v3|kind|key|created|serviceKey|svcDisplay|class|origin|attrib|status|statusUtc
pub struct SeedIp {
    pub ip: IpAddr,
    pub class: String,
}

/// Active (status "on") IP blocks from an AutoCommand blocks.txt. Process
/// blocks are the app-path model, not the governor's — ignored by the
/// per-IP seed (see seed_proc_names for the process-intel side).
pub fn seed_from_blocks_txt(text: &str) -> Vec<SeedIp> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 11 || f[0] != "v3" || f[1] != "ip" || f[9] != "on" {
            continue;
        }
        if let Ok(ip) = f[2].trim().parse::<IpAddr>() {
            out.push(SeedIp {
                ip,
                class: f[6].to_string(),
            });
        }
    }
    out
}

/// Lowercased image names ("bloatware.exe") of active (status "on")
/// PROCESS records. These stay AutoCommand's own app-path enforcement;
/// ultrafast uses them as intelligence: any NEW address such a process
/// talks to becomes a governor target (engine tick, see commands.rs).
pub fn seed_proc_names(text: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 11 || f[0] != "v3" || f[1] != "proc" || f[9] != "on" {
            continue;
        }
        let name = f[2].rsplit(['\\', '/']).next().unwrap_or("").trim();
        if !name.is_empty() {
            out.insert(name.to_ascii_lowercase());
        }
    }
    out
}

// ── backup: export / import (AutoCommand v3 lines) ────────────────────────

/// The whole blocked set as AutoCommand v3 lines - re-importable by
/// ultrafast (--restore) and droppable into a fresh AutoCommand blocks.txt.
/// User-origin intent survives the round trip encoded in the class field
/// with the "user:" prefix (see import_entries).
pub fn export_v3(state: &State) -> String {
    let mut out = String::new();
    for (ip, e) in &state.blocked {
        let ts = isoish(e.since_unix);
        let class = match &e.origin {
            Origin::User { intent, note } => {
                if note.is_empty() {
                    format!("user: {intent}")
                } else {
                    format!("user: {intent} - {note}")
                }
            }
            _ => e.class.clone(),
        };
        out.push_str(&format!(
            "v3|ip|{ip}|{ts}|ultrafast|ultrafast|{class}|{}|ultrafast|on|{ts}\n",
            origin_tag(&e.origin)
        ));
    }
    out
}

fn origin_tag(o: &Origin) -> String {
    match o {
        Origin::SeedAutoCommand => "autocommand".into(),
        Origin::Sweep => "sweep".into(),
        Origin::GateExpired => "gate-expired".into(),
        Origin::Adopted => "adopted".into(),
        Origin::User { .. } => "user".into(),
    }
}

/// Minimal UTC "YYYY-MM-DDTHH:MM:SSZ" from unix seconds (no chrono):
/// days-since-epoch civil algorithm (Howard Hinnant's), good enough for
/// provenance lines that humans read.
fn isoish(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// One import decision: an ip plus what its class field says it is.
#[derive(Debug)]
pub enum Imported {
    Seed(IpAddr, String),
    User(IpAddr, String /* intent */),
}

/// Parse an export (or a foreign blocks.txt): "user:"-prefixed classes
/// come back as User-origin decisions; everything else as seeds.
pub fn import_entries(text: &str) -> Vec<Imported> {
    seed_from_blocks_txt(text)
        .into_iter()
        .map(|s| {
            if let Some(intent) = s.class.strip_prefix("user:") {
                Imported::User(s.ip, intent.trim().to_string())
            } else {
                Imported::Seed(s.ip, s.class)
            }
        })
        .collect()
}

// ── AutoCommand continuous sync (pure) ────────────────────────────────────

/// What one sync pass changed - for events, logs and the activity feed.
#[derive(Debug, Default, PartialEq)]
pub struct SyncReport {
    pub added: Vec<IpAddr>,
    pub removed: Vec<IpAddr>,
}

/// Reconcile seeded entries with AutoCommand's CURRENT active ip set.
/// Ownership rules, enforced here and pinned by tests:
/// - active in blocks.txt, not blocked here -> add as SeedAutoCommand
/// - active, blocked, seeded origin -> refresh class provenance
/// - active, blocked, any other origin -> untouched (user outranks)
/// - gone/off in blocks.txt, seeded origin -> remove entry + gate + heal
///   history (AutoCommand revoked its own decision)
/// - gone/off, any other origin -> untouched (not AutoCommand's to revoke)
///
/// The caller refuses to run this when the file read failed or parsed to
/// an empty set while seeded entries exist (a torn write must never
/// momentary-unblock everything).
pub fn sync_seed(state: &mut State, seeds: &[SeedIp], now: u64) -> SyncReport {
    let mut rep = SyncReport::default();
    let active: std::collections::BTreeSet<IpAddr> = seeds.iter().map(|s| s.ip).collect();

    for s in seeds {
        match state.blocked.entry(s.ip) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Entry {
                    origin: Origin::SeedAutoCommand,
                    since_unix: now,
                    class: s.class.clone(),
                    trial_until_unix: None,
                });
                rep.added.push(s.ip);
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                // provenance refresh rides along, seeded entries only
                if matches!(o.get().origin, Origin::SeedAutoCommand) {
                    o.get_mut().class = s.class.clone();
                }
            }
        }
    }

    let revoked: Vec<IpAddr> = state
        .blocked
        .iter()
        .filter(|(ip, e)| matches!(e.origin, Origin::SeedAutoCommand) && !active.contains(ip))
        .map(|(ip, _)| *ip)
        .collect();
    for ip in revoked {
        state.blocked.remove(&ip);
        state.gates.remove(&ip);
        state.heal_history.remove(&ip);
        rep.removed.push(ip);
    }
    rep
}

// ── reconcile planner (pure) ──────────────────────────────────────────────

#[derive(Debug, PartialEq)]
pub enum Op {
    /// State gained a blocked entry (adopt/sweep/seed) — persist first, rule
    /// already exists for Adopt.
    StateBlocked(IpAddr, Origin),
    /// A gate expired — state update first, then the rule goes back.
    GateExpired(IpAddr),
    /// Rule missing for an effectively-blocked target — add it.
    AddRule(IpAddr),
    /// Rule present for a gated target — remove it (state already gated).
    DelRule(IpAddr),
}

/// Given current state and the set of OUR rule names observed in the
/// firewall, produce the operations that converge rules to state — plus the
/// two state-side moves (orphan adoption, gate expiry). Ordering contract
/// for the executor: State*/GateExpired ops save state BEFORE any rule
/// mutation; AddRule/DelRule follow.
pub fn plan(state: &State, uf_rule_names: &[String], now: u64) -> Vec<Op> {
    let present: BTreeSet<IpAddr> = uf_rule_names
        .iter()
        .filter_map(|n| n.strip_prefix(crate::fw::UF_RULE_PREFIX))
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();

    let mut ops = Vec::new();

    // 0. Global pause: lift every UF rule WE have state for, touch no
    // state - the blocked set survives, expiry of the pause re-arms via
    // the normal path below. Orphan rules (registered, no state entry)
    // stay put: deleting one would fail toward UNBLOCKED, and adoption
    // resumes after the pause.
    if let Some(until) = state.paused_until_unix {
        if until > now {
            for ip in &present {
                if state.blocked.contains_key(ip) {
                    ops.push(Op::DelRule(*ip));
                }
            }
            return ops;
        }
    }

    // 1. Expired gates → blocked again.
    let expired: Vec<IpAddr> = state
        .gates
        .iter()
        .filter(|(_, until)| **until <= now)
        .map(|(ip, _)| *ip)
        .collect();
    for ip in &expired {
        ops.push(Op::GateExpired(*ip));
    }

    // 2. Orphan rules (registered, no state) → adopt as blocked, keep rule.
    for ip in &present {
        if !state.blocked.contains_key(ip) {
            ops.push(Op::StateBlocked(*ip, Origin::Adopted));
        }
    }

    // 3. Converge rules to (post-expiry) state.
    let gated_now: BTreeSet<IpAddr> = state.gates.keys().copied().collect();
    for ip in state.blocked.keys() {
        let gated_after_expiry = gated_now.contains(ip) && !expired.contains(ip);
        if gated_after_expiry {
            if present.contains(ip) {
                ops.push(Op::DelRule(*ip));
            }
        } else if !present.contains(ip) {
            ops.push(Op::AddRule(*ip));
        }
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn entry() -> Entry {
        Entry {
            origin: Origin::SeedAutoCommand,
            since_unix: 1,
            class: "test".into(),
            trial_until_unix: None,
        }
    }

    #[test]
    fn pause_lifts_all_rules_and_touches_no_state() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        st.blocked.insert(ip(8, 8, 8, 8), entry());
        st.paused_until_unix = Some(500); // now = 100
        let names = vec![
            crate::fw::rule_name_for("9.9.9.9"),
            crate::fw::rule_name_for("8.8.8.8"),
        ];
        let ops = plan(&st, &names, 100);
        assert_eq!(
            ops,
            vec![Op::DelRule(ip(8, 8, 8, 8)), Op::DelRule(ip(9, 9, 9, 9))]
        );
        assert_eq!(st.blocked.len(), 2); // blocked set untouched
    }

    #[test]
    fn expired_pause_re_arms() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        st.paused_until_unix = Some(50); // expired at now=100
        let ops = plan(&st, &[], 100);
        assert!(ops.contains(&Op::AddRule(ip(9, 9, 9, 9))));
    }

    #[test]
    fn pause_keeps_orphan_rules_blocked() {
        // A rule with no state entry (crashed run) must NOT be lifted by a
        // pause: deleting it would fail toward unblocked, and nothing
        // would re-arm it after the pause expires.
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        st.paused_until_unix = Some(500); // active at now=100
        let names = vec![
            crate::fw::rule_name_for("9.9.9.9"), // known: lifted
            crate::fw::rule_name_for("3.3.3.3"), // orphan: stays
        ];
        let ops = plan(&st, &names, 100);
        assert!(ops.contains(&Op::DelRule(ip(9, 9, 9, 9))));
        assert!(!ops.contains(&Op::DelRule(ip(3, 3, 3, 3))));
    }

    #[test]
    fn phase1_state_file_without_new_fields_loads() {
        // Exactly the schema Phase 1 wrote — no trial/pause/heal fields.
        let json = r#"{
            "blocked": {"9.9.9.9": {"origin":"SeedAutoCommand","since_unix":1,"class":"t"}},
            "gates": {}
        }"#;
        let st: State = serde_json::from_str(json).unwrap();
        assert_eq!(st.blocked.len(), 1);
        assert_eq!(st.paused_until_unix, None);
        assert_eq!(st.blocked[&ip(9, 9, 9, 9)].trial_until_unix, None);
    }

    // ── seed parser ───────────────────────────────────────────────────────

    #[test]
    fn seed_parses_v3_active_ip_lines() {
        let text = "v3|ip|20.59.87.227|t|svchost||Microsoft/Azure|monitor|catalog|on|t\n";
        let s = seed_from_blocks_txt(text);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].ip, ip(20, 59, 87, 227));
        assert_eq!(s[0].class, "Microsoft/Azure");
    }

    #[test]
    fn seed_ignores_paused_proc_and_malformed() {
        let text = concat!(
            "v3|ip|1.2.3.4|t|svchost||C|o|a|off|t\n", // paused
            "v3|proc|C:\\x.exe|t|s|d|c|o|a|on|t\n",   // app-path model
            "v3|ip|not-an-ip|t|s|d|c|o|a|on|t\n",     // unparseable key
            "garbage\n",
        );
        assert!(seed_from_blocks_txt(text).is_empty());
    }

    #[test]
    fn seed_parses_the_real_dev_machine_file() {
        let line = "v3|ip|92.223.96.6|2026-11-09T05:48:57.5736908Z|svchost||Gcore (MS CDN)|monitor|catalog|on|2026-11-09T05:48:57.5737265Z";
        let s = seed_from_blocks_txt(line);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].class, "Gcore (MS CDN)");
    }

    // ── continuous sync ──────────────────────────────────────────────────

    fn seed(ip: IpAddr, class: &str) -> SeedIp {
        SeedIp {
            ip,
            class: class.into(),
        }
    }

    #[test]
    fn sync_adds_new_seeds_and_refreshes_provenance() {
        let mut st = State::default();
        st.blocked.insert(
            ip(1, 1, 1, 1),
            Entry {
                origin: Origin::SeedAutoCommand,
                since_unix: 1,
                class: "old class".into(),
                trial_until_unix: None,
            },
        );
        let rep = sync_seed(
            &mut st,
            &[
                seed(ip(1, 1, 1, 1), "new class"),
                seed(ip(2, 2, 2, 2), "MS"),
            ],
            100,
        );
        assert_eq!(rep.added, vec![ip(2, 2, 2, 2)]);
        assert!(rep.removed.is_empty());
        assert_eq!(st.blocked.len(), 2);
        assert_eq!(st.blocked[&ip(1, 1, 1, 1)].class, "new class");
        assert_eq!(st.blocked[&ip(2, 2, 2, 2)].origin, Origin::SeedAutoCommand);
    }

    #[test]
    fn sync_removes_revoked_seeded_entries_and_their_gates() {
        let mut st = State::default();
        st.blocked.insert(
            ip(1, 1, 1, 1),
            Entry {
                origin: Origin::SeedAutoCommand,
                since_unix: 1,
                class: "t".into(),
                trial_until_unix: None,
            },
        );
        st.gates.insert(ip(1, 1, 1, 1), 999);
        st.heal_history.insert(ip(1, 1, 1, 1), vec![100]);
        let rep = sync_seed(&mut st, &[], 100); // AutoCommand revoked it
        assert_eq!(rep.removed, vec![ip(1, 1, 1, 1)]);
        assert!(st.blocked.is_empty() && st.gates.is_empty());
        assert!(st.heal_history.is_empty());
    }

    #[test]
    fn sync_never_touches_non_seeded_origins() {
        let mut st = State::default();
        st.blocked.insert(
            ip(9, 9, 9, 9),
            Entry {
                origin: Origin::User {
                    intent: "ads".into(),
                    note: String::new(),
                },
                since_unix: 1,
                class: "user".into(),
                trial_until_unix: Some(999),
            },
        );
        // user block whose IP AutoCommand no longer lists: kept as-is
        let rep = sync_seed(&mut st, &[], 100);
        assert!(rep.added.is_empty() && rep.removed.is_empty());
        assert!(st.blocked.contains_key(&ip(9, 9, 9, 9)));
        assert_eq!(st.blocked[&ip(9, 9, 9, 9)].trial_until_unix, Some(999));
    }

    // ── proc names / export round-trip ───────────────────────────────────

    #[test]
    fn proc_names_from_active_records_only() {
        let text = concat!(
            "v3|proc|C:\\Tools\\Bloat.exe|t|s|d|c|o|a|on|t\n",
            "v3|proc|C:\\x\\Other.exe|t|s|d|c|o|a|off|t\n",
            "v3|ip|1.2.3.4|t|s|d|c|o|a|on|t\n",
        );
        let names = seed_proc_names(text);
        assert_eq!(names.len(), 1);
        assert!(names.contains("bloat.exe"));
    }

    #[test]
    fn export_import_round_trips_user_intent_and_seeds() {
        let mut st = State::default();
        st.blocked.insert(
            ip(1, 2, 3, 4),
            Entry {
                origin: Origin::User {
                    intent: "ads.example.com".into(),
                    note: "too noisy".into(),
                },
                since_unix: 1_700_000_000,
                class: "user".into(),
                trial_until_unix: None,
            },
        );
        st.blocked.insert(
            ip(5, 6, 7, 8),
            Entry {
                origin: Origin::SeedAutoCommand,
                since_unix: 1,
                class: "Gcore (MS CDN)".into(),
                trial_until_unix: None,
            },
        );
        let text = export_v3(&st);
        // a foreign parser (and AutoCommand itself) sees valid v3 lines
        assert_eq!(seed_from_blocks_txt(&text).len(), 2);
        match import_entries(&text).as_slice() {
            [Imported::User(u, intent), Imported::Seed(s, class)] => {
                assert_eq!(*u, ip(1, 2, 3, 4));
                assert!(intent.contains("ads.example.com"));
                assert!(intent.contains("too noisy"));
                assert_eq!(*s, ip(5, 6, 7, 8));
                assert_eq!(*class, "Gcore (MS CDN)");
            }
            other => panic!("unexpected import shape: {other:?}"),
        }
    }

    // ── state round-trip + torn tail ──────────────────────────────────────

    // Under target/ (not %TEMP%): some CI/dev sandboxes deny temp-dir
    // creation, and these tests must run everywhere.
    fn test_dir(name: &str) -> std::path::PathBuf {
        let d = std::path::Path::new("target")
            .join("ultrafast-tests")
            .join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn state_round_trips_atomically() {
        let p = test_dir("roundtrip").join("s.json");
        let mut st = State::default();
        st.blocked.insert(ip(1, 1, 1, 1), entry());
        st.gates.insert(ip(2, 2, 2, 2), 999);
        st.save(&p).unwrap();
        let back = State::load(&p);
        assert_eq!(back.blocked.len(), 1);
        assert_eq!(back.gates.len(), 1);
    }

    #[test]
    fn torn_state_starts_empty_and_preserves_evidence() {
        let dir = test_dir("torn");
        let p = dir.join("s.json");
        let _ = std::fs::remove_file(&p);
        // prior runs of this test leave timestamped evidence behind
        for e in std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()) {
            if e.file_name().to_string_lossy().starts_with("s.corrupt-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
        std::fs::write(&p, b"{\"blocked\": {\"1.2.3.4\"").unwrap();
        let st = State::load(&p);
        assert!(st.blocked.is_empty());
        // evidence preserved under a unix-stamped name, and a second
        // corruption never clobbers the first
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("s.corrupt-"))
            .collect();
        assert_eq!(kept.len(), 1);
    }

    // ── planner ───────────────────────────────────────────────────────────

    #[test]
    fn missing_rule_is_added() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        let ops = plan(&st, &[], 100);
        assert!(ops.contains(&Op::AddRule(ip(9, 9, 9, 9))));
    }

    #[test]
    fn stable_state_produces_no_ops() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        let names = vec![crate::fw::rule_name_for("9.9.9.9")];
        assert!(plan(&st, &names, 100).is_empty());
    }

    #[test]
    fn gated_target_rule_is_removed() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        st.gates.insert(ip(9, 9, 9, 9), 500);
        let names = vec![crate::fw::rule_name_for("9.9.9.9")];
        let ops = plan(&st, &names, 100);
        assert!(ops.contains(&Op::DelRule(ip(9, 9, 9, 9))));
        assert!(!ops.contains(&Op::AddRule(ip(9, 9, 9, 9))));
    }

    #[test]
    fn expired_gate_reblocks() {
        let mut st = State::default();
        st.blocked.insert(ip(9, 9, 9, 9), entry());
        st.gates.insert(ip(9, 9, 9, 9), 50); // expired at now=100
        let names = vec![crate::fw::rule_name_for("9.9.9.9")];
        let ops = plan(&st, &names, 100);
        assert!(ops.contains(&Op::GateExpired(ip(9, 9, 9, 9))));
        // rule already present → no AddRule needed; gate removal happens in
        // state, rule stays
        assert!(!ops.contains(&Op::AddRule(ip(9, 9, 9, 9))));
    }

    #[test]
    fn orphan_rule_is_adopted_as_blocked() {
        let names = vec![crate::fw::rule_name_for("3.3.3.3")];
        let ops = plan(&State::default(), &names, 100);
        assert!(ops.contains(&Op::StateBlocked(ip(3, 3, 3, 3), Origin::Adopted)));
        assert!(!ops.contains(&Op::DelRule(ip(3, 3, 3, 3)))); // stays blocked
    }

    #[test]
    fn foreign_rules_never_enter_the_plan() {
        // Only UF-prefixed names are considered; a foreign rule name that
        // happens to parse is invisible to the planner.
        let names = vec!["AC-BLOCK-IP 5.5.5.5 (TCP Out)".to_string()];
        assert!(plan(&State::default(), &names, 100).is_empty());
    }

    // ── state lock ───────────────────────────────────────────────────────

    #[test]
    fn state_lock_is_exclusive_then_released() {
        let p = test_dir("lock").join("s.lock");
        let _ = std::fs::remove_file(&p);
        let a = StateLock::acquire_for(&p, std::time::Duration::from_millis(20));
        assert!(a.is_some());
        // held: a second acquisition neither steals nor waits through
        assert!(StateLock::acquire_for(&p, std::time::Duration::from_millis(20)).is_none());
        drop(a);
        // released: the file is gone and the lock is acquirable again
        assert!(!p.exists());
        assert!(StateLock::acquire_for(&p, std::time::Duration::from_millis(20)).is_some());
    }

    #[test]
    fn stale_lock_is_stolen() {
        let p = test_dir("lock-stale").join("s.lock");
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, b"123").unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        drop(f);
        assert!(StateLock::acquire_for(&p, std::time::Duration::from_millis(20)).is_some());
    }
}
