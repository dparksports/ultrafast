//! The feed model — pure transformation from the activity stream into
//! display rows. Everything here is testable; the window paints it.

use crate::events::Event;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SectionKind {
    Working, // we let something through / undid a block
    Blocked, // stopped in the background
    Changes, // state changed
}

#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    Section {
        kind: SectionKind,
        title: String,
        subtitle: String,
    },
    Gate {
        t: u64,
        ip: String,
        app: String,
        until: u64,
    },
    Demoted {
        t: u64,
        ip: String,
        intent: String,
        app: String,
    },
    BlockedAgg {
        app: String,
        ip: String,
        class: String,
        count: usize,
    },
    Change {
        t: u64,
        text: String,
    },
}

/// Inline actions a row can carry (hit-testing maps back to these).
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Permanent allow — "this one should never be blocked again".
    KeepWorking { ip: String },
    /// End the temporary pass now.
    KeepBlocked { ip: String },
    /// Re-add a trial the app removed on your behalf.
    BlockAgain { ip: String },
}

/// Relative time, feed style: "2 min", "just now", "1 h 05".
pub fn ago(t: u64, now: u64) -> String {
    let s = now.saturating_sub(t);
    match s / 60 {
        0 => "just now".into(),
        1 => "1 min".into(),
        m if m < 60 => format!("{m} min"),
        m => format!("{} h {:02}", m / 60, m % 60),
    }
}

/// Group a window of events into feed rows: working first (what the user
/// must know), then blocked noise (aggregated per app+target), then
/// changes. Chatty targets collapse to ONE row with a count — the feed is
/// for scanning, not for reliving every packet.
pub fn build(events: &[Event], now: u64) -> Vec<Row> {
    let mut rows = Vec::new();

    let mut working: Vec<&Event> = Vec::new();
    let mut blocked: std::collections::BTreeMap<(String, String), (String, usize)> =
        Default::default();
    let mut changes: Vec<&Event> = Vec::new();

    for e in events {
        match e {
            Event::AutoGate { .. } | Event::TrialDemoted { .. } => working.push(e),
            Event::BlockedAttempt { ip, app, class, .. } => {
                let e2 = blocked
                    .entry((app.clone(), ip.clone()))
                    .or_insert((class.clone(), 0));
                e2.1 += 1;
            }
            Event::Paused { until, .. } if *until > now => changes.push(e),
            Event::BlockAdded { .. }
            | Event::BlockRemoved { .. }
            | Event::GateExpired { .. }
            | Event::Adopted { .. }
            | Event::Unpaused { .. }
            | Event::Stopped { .. }
            | Event::ProtectionDegraded { .. }
            | Event::ProtectionRecovered { .. }
            | Event::HealCapped { .. } => changes.push(e),
            Event::Paused { .. } => {} // expired pause is not news
        }
    }

    if !working.is_empty() {
        rows.push(Row::Section {
            kind: SectionKind::Working,
            title: "WHILE YOU WERE WORKING".into(),
            subtitle: format!("let {} through", working.len()),
        });
        for e in working {
            match e {
                Event::AutoGate { t, ip, app, until } => rows.push(Row::Gate {
                    t: *t,
                    ip: ip.clone(),
                    app: app.clone(),
                    until: *until,
                }),
                Event::TrialDemoted { t, ip, intent, app } => rows.push(Row::Demoted {
                    t: *t,
                    ip: ip.clone(),
                    intent: intent.clone(),
                    app: app.clone(),
                }),
                _ => {}
            }
        }
    }

    if !blocked.is_empty() {
        rows.push(Row::Section {
            kind: SectionKind::Blocked,
            title: "BLOCKED".into(),
            subtitle: format!("{} stopped in the background", blocked.len()),
        });
        for ((app, ip), (class, count)) in blocked {
            rows.push(Row::BlockedAgg {
                app,
                ip,
                class,
                count,
            });
        }
    }

    if !changes.is_empty() {
        rows.push(Row::Section {
            kind: SectionKind::Changes,
            title: "CHANGES".into(),
            subtitle: String::new(),
        });
        for e in changes {
            if let Some((t, text)) = change_text(e) {
                rows.push(Row::Change { t, text });
            }
        }
    }

    rows
}

fn change_text(e: &Event) -> Option<(u64, String)> {
    Some(match e {
        Event::BlockAdded { t, ip, by, note } => (
            *t,
            match (by.as_str(), note.is_empty()) {
                ("you", true) => format!("you blocked {ip}"),
                ("you", false) => format!("you blocked {ip} — “{note}”"),
                (by, _) => format!("{by} blocked {ip}"),
            },
        ),
        Event::BlockRemoved { t, ip, why } => (*t, format!("unblocked {ip} ({why})")),
        Event::GateExpired { t, ip } => (*t, format!("{ip} re-blocked — temporary pass ended")),
        Event::Adopted { t, ip } => (*t, format!("{ip} kept blocked (recovered after restart)")),
        Event::Paused { t, until } => (
            *t,
            format!("protection paused, {} min left", (until - t) / 60),
        ),
        Event::Unpaused { t } => (*t, "protection resumed".into()),
        Event::Stopped { t, why } => (
            *t,
            format!("protection stopped ({why}) - resumes when ultrafast starts again"),
        ),
        Event::ProtectionDegraded { t, missing, extra } => (
            *t,
            format!("PROTECTION DEGRADED - {missing} without rules, {extra} stray"),
        ),
        Event::ProtectionRecovered { t } => (*t, "protection recovered - rules match again".into()),
        Event::HealCapped { t, ip, app } => (
            *t,
            format!("{app} still blocked by {ip} - auto-passes used up; tray: pause 1 hour"),
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(t: u64, ip: &str, app: &str, until: u64) -> Event {
        Event::AutoGate {
            t,
            ip: ip.into(),
            app: app.into(),
            until,
        }
    }
    fn attempt(t: u64, ip: &str, app: &str) -> Event {
        Event::BlockedAttempt {
            t,
            ip: ip.into(),
            app: app.into(),
            class: "MS".into(),
        }
    }

    #[test]
    fn sections_order_working_blocked_changes() {
        let evs = vec![
            attempt(990, "1.1.1.1", "DiagTrack"),
            gate(970, "9.9.9.9", "Brave", 1600),
            Event::Unpaused { t: 995 },
        ];
        let rows = build(&evs, 1000);
        let kinds: Vec<&Row> = rows
            .iter()
            .filter(|r| matches!(r, Row::Section { .. }))
            .collect();
        assert_eq!(kinds.len(), 3);
        assert!(matches!(
            kinds[0],
            Row::Section {
                kind: SectionKind::Working,
                ..
            }
        ));
        assert!(matches!(
            kinds[1],
            Row::Section {
                kind: SectionKind::Blocked,
                ..
            }
        ));
        assert!(matches!(
            kinds[2],
            Row::Section {
                kind: SectionKind::Changes,
                ..
            }
        ));
    }

    #[test]
    fn chatty_target_collapses_to_one_row_with_count() {
        let evs = vec![
            attempt(950, "2.2.2.2", "DiagTrack"),
            attempt(960, "2.2.2.2", "DiagTrack"),
            attempt(970, "2.2.2.2", "DiagTrack"),
        ];
        let rows = build(&evs, 1000);
        let agg = rows.iter().find_map(|r| match r {
            Row::BlockedAgg { count, .. } => Some(*count),
            _ => None,
        });
        assert_eq!(agg, Some(3));
    }

    #[test]
    fn empty_builds_nothing() {
        assert!(build(&[], 1000).is_empty());
    }

    #[test]
    fn expired_pause_is_not_news() {
        let evs = vec![Event::Paused { t: 100, until: 200 }];
        assert!(build(&evs, 1000).is_empty());
    }

    #[test]
    fn ago_renders_relative_minutes() {
        assert_eq!(ago(995, 1000), "just now");
        assert_eq!(ago(940, 1000), "1 min");
        assert_eq!(ago(900, 1000), "1 min");
        assert_eq!(ago(400, 1000), "10 min");
        assert_eq!(ago(100, 1000), "15 min");
    }

    #[test]
    fn user_block_change_keeps_their_own_words() {
        let evs = vec![Event::BlockAdded {
            t: 990,
            ip: "5.5.5.5".into(),
            by: "you".into(),
            note: "too noisy".into(),
        }];
        let rows = build(&evs, 1000);
        assert!(matches!(&rows[1], Row::Change { text, .. } if text.contains("too noisy")));
    }
}
