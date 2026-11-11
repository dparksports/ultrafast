//! Activity events — the append-only stream every user-facing surface
//! renders from (the --recent console view today, the tray/toast shell
//! next). One JSON line per event, torn-tail tolerant on read, same
//! pattern as the shadow log. Hostnames/app names, IPs as small print:
//! the schema carries the plain-English fields so the UI never has to
//! invent them.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Event {
    /// A process tried to reach a blocked target and was stopped.
    BlockedAttempt {
        t: u64,
        ip: String,
        app: String,
        class: String,
    },
    /// The silent healer let a blocked target through (auto re-block later).
    AutoGate {
        t: u64,
        ip: String,
        app: String,
        until: u64,
    },
    /// A gate expired — target re-blocked automatically.
    GateExpired {
        t: u64,
        ip: String,
    },
    /// A target entered the blocked set (seed/sweep/user).
    BlockAdded {
        t: u64,
        ip: String,
        by: String,
        note: String,
    },
    /// A target left the blocked set (unblock or adoption removal).
    BlockRemoved {
        t: u64,
        ip: String,
        why: String,
    },
    /// A brand-new user block was caught breaking foreground work during
    /// its trial — removed automatically, explained, re-addable.
    TrialDemoted {
        t: u64,
        ip: String,
        intent: String,
        app: String,
    },
    /// Global pause toggled.
    Paused {
        t: u64,
        until: u64,
    },
    Unpaused {
        t: u64,
    },
    /// Protection fully stopped: engine terminated and UF rules lifted
    /// (`--stop`, or the tray's Stop). The blocked set survives; protection
    /// resumes when the engine next starts. Always logged so a protection
    /// gap carries its reason for later inspection.
    Stopped {
        t: u64,
        why: String,
    },
    /// A crashed run's orphan rule was adopted (kept blocked).
    Adopted {
        t: u64,
        ip: String,
    },
    /// The firewall refused to converge: after planning, rules still do
    /// not match the blocked set (missing = under-protecting, extra =
    /// over-blocking). Emitted once per transition after a debounce of
    /// consecutive bad ticks; recovery emits ProtectionRecovered.
    ProtectionDegraded {
        t: u64,
        missing: usize,
        extra: usize,
    },
    ProtectionRecovered {
        t: u64,
    },
    /// The silent healer's hourly auto-gate budget for a target is spent
    /// while the foreground app is STILL being blocked by it - the
    /// passive escalation that nudges toward the tray's 1-hour pause.
    HealCapped {
        t: u64,
        ip: String,
        app: String,
    },
}

impl Event {
    pub fn t(&self) -> u64 {
        match self {
            Event::BlockedAttempt { t, .. }
            | Event::AutoGate { t, .. }
            | Event::GateExpired { t, .. }
            | Event::BlockAdded { t, .. }
            | Event::BlockRemoved { t, .. }
            | Event::TrialDemoted { t, .. }
            | Event::Paused { t, .. }
            | Event::Unpaused { t }
            | Event::Stopped { t, .. }
            | Event::Adopted { t, .. }
            | Event::ProtectionDegraded { t, .. }
            | Event::ProtectionRecovered { t }
            | Event::HealCapped { t, .. } => *t,
        }
    }
}

pub fn append(path: &Path, event: &Event) -> std::io::Result<()> {
    use std::io::Write;
    rotate_if_huge_with(path, EVENTS_ROTATE_CAP);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    serde_json::to_writer(&mut f, event)?;
    writeln!(f)
}

/// Append-only streams must not grow without bound: every reader (tray,
/// app, --recent) re-reads the whole file. At the cap, the current file
/// becomes the single `.1` generation (replacing any older one) and a
/// fresh file starts. Readers already tolerate the shrink as truncation.
pub const EVENTS_ROTATE_CAP: u64 = 4 * 1024 * 1024;

pub fn rotate_if_huge(path: &Path) {
    rotate_if_huge_with(path, EVENTS_ROTATE_CAP);
}

fn rotate_if_huge_with(path: &Path, cap: u64) {
    let Ok(md) = std::fs::metadata(path) else {
        return;
    };
    if md.len() < cap {
        return;
    }
    let mut gen = path.as_os_str().to_os_string();
    gen.push(".1");
    let _ = std::fs::remove_file(&gen);
    let _ = std::fs::rename(path, gen);
}

/// Events within the window, oldest first. A torn trailing line (crash
/// mid-append) is skipped; everything readable is kept.
pub fn recent(path: &Path, window_secs: u64, now: u64) -> Vec<Event> {
    let cutoff = now.saturating_sub(window_secs);
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if let Ok(ev) = serde_json::from_str::<Event>(line) {
            if ev.t() >= cutoff {
                out.push(ev);
            }
        }
    }
    out
}

/// Plain-English "last N minutes" rendering — the console twin of the
/// activity panel: grouped by what the user cares about, never by rule
/// mechanics, every row actionable in the GUI tier.
pub fn render(events: &[Event], now: u64) -> String {
    let ago = |t: u64| {
        let m = (now.saturating_sub(t)) / 60;
        match m {
            0 => "just now".to_string(),
            1 => "1 min ago".to_string(),
            n => format!("{n} min ago"),
        }
    };

    let mut working: Vec<&Event> = Vec::new();
    let mut blocked: Vec<&Event> = Vec::new();
    let mut changes: Vec<&Event> = Vec::new();

    for e in events {
        match e {
            Event::AutoGate { .. } | Event::TrialDemoted { .. } => working.push(e),
            Event::BlockedAttempt { .. } => blocked.push(e),
            Event::BlockAdded { .. }
            | Event::BlockRemoved { .. }
            | Event::GateExpired { .. }
            | Event::Adopted { .. } => changes.push(e),
            Event::Paused { until, .. } => {
                if *until > now {
                    changes.push(e);
                }
            }
            Event::Unpaused { .. } => changes.push(e),
            Event::Stopped { .. } => changes.push(e),
            Event::ProtectionDegraded { .. } | Event::ProtectionRecovered { .. } => changes.push(e),
            Event::HealCapped { .. } => changes.push(e),
        }
    }

    let mut s = String::new();
    if working.is_empty() && blocked.is_empty() && changes.is_empty() {
        return "nothing to report — no blocks fired and nothing changed".into();
    }

    if !working.is_empty() {
        s.push_str("WHILE YOU WERE WORKING — let through automatically\n");
        for e in &working {
            match e {
                Event::AutoGate { t, ip, app, until } => {
                    let left = until.saturating_sub(now) / 60;
                    s.push_str(&format!(
                        "  {}  {app} -> {ip}   (passes for {left} more min, then auto re-block)\n",
                        ago(*t)
                    ));
                }
                Event::TrialDemoted { t, intent, app, .. } => {
                    s.push_str(&format!(
                        "  {}  your new block of '{intent}' was stopping {app} — removed for now\n",
                        ago(*t)
                    ));
                }
                _ => unreachable!(),
            }
        }
    }
    if !blocked.is_empty() {
        s.push_str("BLOCKED — stopped in the background\n");
        // aggregate per (app, ip): a chatty target is one line, not forty
        let mut agg: std::collections::BTreeMap<(String, String), usize> = Default::default();
        for e in &blocked {
            if let Event::BlockedAttempt { ip, app, .. } = e {
                *agg.entry((app.clone(), ip.clone())).or_insert(0) += 1;
            }
        }
        for ((app, ip), n) in agg {
            let times = if n > 1 {
                format!(" ({n} attempts)")
            } else {
                String::new()
            };
            s.push_str(&format!("  {app} -> {ip}{times}\n"));
        }
    }
    if !changes.is_empty() {
        s.push_str("CHANGES\n");
        for e in &changes {
            match e {
                Event::BlockAdded { t, ip, by, note } => {
                    s.push_str(&format!("  {}  blocked {ip} ({by}{note})\n", ago(*t)))
                }
                Event::BlockRemoved { t, ip, why } => {
                    s.push_str(&format!("  {}  unblocked {ip} ({why})\n", ago(*t)))
                }
                Event::GateExpired { t, ip } => s.push_str(&format!(
                    "  {}  {ip} re-blocked (temporary pass ended)\n",
                    ago(*t)
                )),
                Event::Adopted { t, ip } => s.push_str(&format!(
                    "  {}  {ip} kept blocked (recovered after restart)\n",
                    ago(*t)
                )),
                Event::Paused { t, until } => {
                    let left = until.saturating_sub(now) / 60;
                    s.push_str(&format!(
                        "  {}  protection paused ({left} min left)\n",
                        ago(*t)
                    ))
                }
                Event::Unpaused { t } => {
                    s.push_str(&format!("  {}  protection resumed\n", ago(*t)))
                }
                Event::Stopped { t, why } => s.push_str(&format!(
                    "  {}  protection STOPPED ({why}) - blocks stay listed, nothing enforced until it starts again\n",
                    ago(*t)
                )),
                Event::ProtectionDegraded { t, missing, extra } => s.push_str(&format!(
                    "  {}  PROTECTION DEGRADED - {missing} target(s) without rules, {extra} stray rule(s)\n",
                    ago(*t)
                )),
                Event::ProtectionRecovered { t } => s.push_str(&format!(
                    "  {}  protection recovered - rules match the blocked set again\n",
                    ago(*t)
                )),
                Event::HealCapped { t, ip, app } => s.push_str(&format!(
                    "  {}  {app} is still being blocked by {ip} - auto-passes used up; tray can pause for 1 hour\n",
                    ago(*t)
                )),
                _ => unreachable!(),
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> std::path::PathBuf {
        let d = std::path::Path::new("target")
            .join("ultrafast-tests")
            .join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn append_and_recent_round_trip_with_window() {
        let p = test_dir("events").join("e.jsonl");
        let _ = std::fs::remove_file(&p);
        append(
            &p,
            &Event::BlockedAttempt {
                t: 100,
                ip: "1.2.3.4".into(),
                app: "Brave".into(),
                class: "cdn".into(),
            },
        )
        .unwrap();
        append(
            &p,
            &Event::AutoGate {
                t: 200,
                ip: "1.2.3.4".into(),
                app: "Brave".into(),
                until: 800,
            },
        )
        .unwrap();
        append(
            &p,
            &Event::GateExpired {
                t: 900,
                ip: "1.2.3.4".into(),
            },
        )
        .unwrap();
        let win = recent(&p, 600, 1000); // cutoff 400
        assert_eq!(win.len(), 1); // only the GateExpired at t=900
        assert_eq!(
            win[0],
            Event::GateExpired {
                t: 900,
                ip: "1.2.3.4".into()
            }
        );
    }

    #[test]
    fn torn_tail_is_skipped() {
        let p = test_dir("events-torn").join("e.jsonl");
        std::fs::write(&p, "{\"kind\":\"unpaused\",\"t\":100}\n{\"kind\":\"garbage").unwrap();
        let win = recent(&p, 600, 200);
        assert_eq!(win.len(), 1);
    }

    #[test]
    fn render_groups_and_aggregates() {
        let evs = vec![
            Event::BlockedAttempt {
                t: 950,
                ip: "20.0.0.1".into(),
                app: "DiagTrack".into(),
                class: "MS".into(),
            },
            Event::BlockedAttempt {
                t: 960,
                ip: "20.0.0.1".into(),
                app: "DiagTrack".into(),
                class: "MS".into(),
            },
            Event::AutoGate {
                t: 970,
                ip: "9.9.9.9".into(),
                app: "Brave".into(),
                until: 1600,
            },
            Event::BlockAdded {
                t: 980,
                ip: "5.5.5.5".into(),
                by: "you".into(),
                note: " ads".into(),
            },
        ];
        let s = render(&evs, 1000);
        assert!(s.contains("WHILE YOU WERE WORKING"));
        assert!(s.contains("Brave -> 9.9.9.9"));
        assert!(s.contains("(2 attempts)"));
        assert!(s.contains("blocked 5.5.5.5 (you ads)"));
    }

    #[test]
    fn empty_window_renders_honestly() {
        assert!(render(&[], 1000).contains("nothing to report"));
    }

    #[test]
    fn stopped_round_trips_and_renders_with_its_reason() {
        let p = test_dir("events-stopped").join("e.jsonl");
        let _ = std::fs::remove_file(&p);
        append(
            &p,
            &Event::Stopped {
                t: 500,
                why: "stopped from the tray".into(),
            },
        )
        .unwrap();
        let win = recent(&p, 600, 1000);
        assert_eq!(
            win[0],
            Event::Stopped {
                t: 500,
                why: "stopped from the tray".into()
            }
        );
        let text = render(&win, 1000);
        assert!(text.contains("protection STOPPED (stopped from the tray)"));
    }

    #[test]
    fn oversized_log_rotates_to_a_single_generation() {
        let dir = test_dir("events-rotate");
        let p = dir.join("e.jsonl");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(dir.join("e.jsonl.1"));
        // force the cap via the shared helper's threshold: write past it
        std::fs::write(&p, vec![b'x'; (EVENTS_ROTATE_CAP as usize) + 1]).unwrap();
        rotate_if_huge(&p);
        assert!(dir.join("e.jsonl.1").exists());
        assert!(!p.exists());

        // a second rotation replaces the .1 generation rather than piling up
        std::fs::write(&p, vec![b'y'; (EVENTS_ROTATE_CAP as usize) + 1]).unwrap();
        rotate_if_huge(&p);
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("e.jsonl."))
            .collect();
        assert_eq!(kept.len(), 1);
    }
}
