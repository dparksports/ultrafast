//! The silent healer — pure decision core. No I/O, no OS calls: everything
//! observable is fed in, everything decided comes out. This is the file the
//! "never bug the user" guarantee lives or dies in, so the guardrails are
//! explicit and tested:
//!
//!   1. INTENT — only connections from the FOREGROUND process count (a
//!      background process hammering a blocked IP must never open a gate).
//!   2. ACTIVITY — a human touched keyboard/mouse recently.
//!   3. RETRY — the pattern persisted across consecutive observation ticks
//!      (one stuck SYN is noise; two-plus is the user-visible spinner).
//!   4. CAPS — per-target auto-gate budget per hour; past the budget the
//!      block stands and the event is left for the human tiers.
//!
//! What the healer never does: touch anything not already in the blocked
//! set, gate a second time while a gate is live, or run without intent.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::store::State;

#[derive(Debug, Clone)]
pub struct HealConfig {
    /// Consecutive foreground-retry observations required before a gate.
    pub min_consecutive_ticks: u32,
    /// Max age of the last keyboard/mouse input for "a human is present".
    pub input_max_age_secs: u64,
    /// How long an auto-gate holds before automatic re-block.
    pub gate_minutes: u64,
    /// Auto-gates allowed per target per rolling hour.
    pub max_auto_gates_per_hour: usize,
}

impl Default for HealConfig {
    fn default() -> Self {
        Self {
            min_consecutive_ticks: 2,
            input_max_age_secs: 30,
            gate_minutes: 10,
            max_auto_gates_per_hour: 3,
        }
    }
}

/// One observation tick's input: a SYN_SENT connection (any owning pid)
/// plus the pid that owned the foreground window at that moment.
#[derive(Debug, Clone)]
pub struct SynObs {
    pub pid: u32,
    pub remote: IpAddr,
}

/// One tick's healing decision: which targets to auto-gate (the
/// gate-until time implied by config), and which are budget-capped -
/// foreground pain that keeps hurting with the hourly auto-gate budget
/// spent, the passive-escalation signal for the UI.
#[derive(Debug, Default, PartialEq)]
pub struct Decision {
    pub to_gate: Vec<IpAddr>,
    pub capped: Vec<IpAddr>,
}

#[derive(Default)]
pub struct Healer {
    /// remote ip -> consecutive ticks where the FOREGROUND pid was
    /// SYN_SENT to it. Any tick without a hit resets the counter —
    /// persistence is the signal.
    streaks: HashMap<IpAddr, u32>,
}

impl Healer {
    /// Feed one tick. Only foreground-owned rows extend streaks; everything
    /// else resets them (an IP the foreground app gave up on is no longer
    /// being retried).
    pub fn observe(&mut self, tick: &[SynObs], foreground: Option<u32>) {
        let mut seen: HashMap<IpAddr, bool> = HashMap::new();
        if let Some(fg) = foreground {
            for o in tick {
                if o.pid == fg {
                    seen.insert(o.remote, true);
                }
            }
        }
        // rebuild streaks from scratch each tick — cheap, and immune to
        // stale state
        let mut next: HashMap<IpAddr, u32> = HashMap::new();
        for ip in seen.keys() {
            let carried = self.streaks.get(ip).copied().unwrap_or(0);
            next.insert(*ip, carried + 1);
        }
        self.streaks = next;
    }

    /// Decide this tick's healing moves. The CALLER does the journal-ahead
    /// state write and rule removal for to_gate, and the once-per-hour
    /// escalation event for capped.
    pub fn decide(
        &self,
        cfg: &HealConfig,
        state: &State,
        input_age_secs: u64,
        now: u64,
    ) -> Decision {
        // ACTIVITY guard: no human, no healing.
        if input_age_secs > cfg.input_max_age_secs {
            return Decision::default();
        }

        let hour_ago = now.saturating_sub(3600);
        let mut d = Decision::default();
        for (ip, streak) in &self.streaks {
            if *streak < cfg.min_consecutive_ticks {
                continue;
            }
            // Only OUR blocks, not already gated.
            if !state.blocked.contains_key(ip) || state.gates.contains_key(ip) {
                continue;
            }
            // CAP guard: budget spent → the block stands (and escalates).
            let recent = state
                .heal_history
                .get(ip)
                .map(|ts| ts.iter().filter(|t| **t > hour_ago).count())
                .unwrap_or(0);
            if recent >= cfg.max_auto_gates_per_hour {
                d.capped.push(*ip);
                continue;
            }
            d.to_gate.push(*ip);
        }
        d.to_gate.sort(); // deterministic for tests and logs
        d.capped.sort();
        d
    }

    /// Prune per-target history older than an hour (callers call after
    /// recording) — keeps the state file bounded.
    pub fn prune_history(history: &mut HashMap<IpAddr, Vec<u64>>, now: u64) {
        let hour_ago = now.saturating_sub(3600);
        for ts in history.values_mut() {
            ts.retain(|t| *t > hour_ago);
        }
        history.retain(|_, ts| !ts.is_empty());
    }

    /// Trial policy: a user-added block inside its trial window that the
    /// healer catches breaking foreground work is REMOVED (explained,
    /// re-addable) rather than gated — non-technical users should never
    /// have to adjudicate their own mistakes. Deliberate blocks (past
    /// trial, or never user-added) keep the gate + auto re-block behavior.
    pub fn should_demote(entry: &crate::store::Entry, now: u64) -> bool {
        matches!(entry.origin, crate::store::Origin::User { .. })
            && entry
                .trial_until_unix
                .map(|until| until > now)
                .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Entry, Origin};
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn obs(pid: u32, target: IpAddr) -> SynObs {
        SynObs {
            pid,
            remote: target,
        }
    }

    fn state_with(blocked: &[IpAddr]) -> State {
        let mut s = State::default();
        for b in blocked {
            s.blocked.insert(
                *b,
                Entry {
                    origin: Origin::SeedAutoCommand,
                    since_unix: 1,
                    class: "t".into(),
                    trial_until_unix: None,
                },
            );
        }
        s
    }

    #[test]
    fn foreground_retry_opens_a_gate() {
        let mut h = Healer::default();
        let st = state_with(&[ip(9, 9, 9, 9)]);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        assert_eq!(
            h.decide(&HealConfig::default(), &st, 5, 1000).to_gate,
            vec![ip(9, 9, 9, 9)]
        );
    }

    #[test]
    fn background_process_never_opens_a_gate() {
        let mut h = Healer::default();
        let st = state_with(&[ip(9, 9, 9, 9)]);
        // pid 666 hammering for many ticks, foreground is pid 7 elsewhere
        for _ in 0..5 {
            h.observe(&[obs(666, ip(9, 9, 9, 9))], Some(7));
        }
        assert!(h
            .decide(&HealConfig::default(), &st, 5, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn single_tick_is_not_a_retry() {
        let mut h = Healer::default();
        let st = state_with(&[ip(9, 9, 9, 9)]);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        assert!(h
            .decide(&HealConfig::default(), &st, 5, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn idle_user_means_no_healing() {
        let mut h = Healer::default();
        let st = state_with(&[ip(9, 9, 9, 9)]);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        // no input for 10 minutes
        assert!(h
            .decide(&HealConfig::default(), &st, 600, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn already_gated_is_not_gated_again() {
        let mut h = Healer::default();
        let mut st = state_with(&[ip(9, 9, 9, 9)]);
        st.gates.insert(ip(9, 9, 9, 9), 2000);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        assert!(h
            .decide(&HealConfig::default(), &st, 5, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn unblocked_targets_are_ignored() {
        let mut h = Healer::default();
        let st = state_with(&[ip(1, 1, 1, 1)]);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        assert!(h
            .decide(&HealConfig::default(), &st, 5, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn hourly_cap_stops_the_third_gate() {
        let cfg = HealConfig::default(); // cap = 3
        let target = ip(9, 9, 9, 9);
        let mut h = Healer::default();

        let mut st = state_with(&[target]);
        st.heal_history.insert(target, vec![100, 200, 300]); // 3 in the last hour
        h.observe(&[obs(7, target)], Some(7));
        h.observe(&[obs(7, target)], Some(7));
        let capped = h.decide(&cfg, &st, 5, 1000);
        assert!(capped.to_gate.is_empty(), "budget spent");
        assert_eq!(capped.capped, vec![target], "capped pain escalates");

        st.heal_history.insert(target, vec![100, 200]); // only 2
        assert_eq!(h.decide(&cfg, &st, 5, 1000).to_gate, vec![target]);
    }

    #[test]
    fn streak_resets_when_retries_stop() {
        let mut h = Healer::default();
        let st = state_with(&[ip(9, 9, 9, 9)]);
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        h.observe(&[], Some(7)); // foreground gave up
        h.observe(&[obs(7, ip(9, 9, 9, 9))], Some(7));
        assert!(h
            .decide(&HealConfig::default(), &st, 5, 1000)
            .to_gate
            .is_empty());
    }

    #[test]
    fn history_pruning_is_bounded() {
        let target = ip(9, 9, 9, 9);
        let mut hist = HashMap::new();
        hist.insert(target, vec![1, 2, 3, 5000]);
        Healer::prune_history(&mut hist, 5100);
        assert_eq!(hist.get(&target).map(|v| v.as_slice()), Some(&[5000][..]));
    }

    // ── trial demotion ───────────────────────────────────────────────────

    fn user_entry(trial: Option<u64>) -> crate::store::Entry {
        crate::store::Entry {
            origin: crate::store::Origin::User {
                intent: "ads.example.com".into(),
                note: "too noisy".into(),
            },
            since_unix: 1,
            class: "user".into(),
            trial_until_unix: trial,
        }
    }

    #[test]
    fn user_block_inside_trial_demotes() {
        assert!(Healer::should_demote(&user_entry(Some(500)), 100));
    }

    #[test]
    fn user_block_past_trial_keeps_gate_behavior() {
        assert!(!Healer::should_demote(&user_entry(Some(50)), 100));
    }

    #[test]
    fn non_user_blocks_never_demote() {
        let mut e = user_entry(Some(500));
        e.origin = crate::store::Origin::SeedAutoCommand;
        assert!(!Healer::should_demote(&e, 100));
    }
}
