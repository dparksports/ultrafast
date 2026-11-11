//! Shadow log — append-only JSONL, one line per observation. Phase 0 writes
//! ONLY observations and WOULD-actions; the day this file contains a real
//! "blocked" line, Phase 1 has shipped and the schema carries a migration
//! note. Atomicity: each line is a single small write; a torn tail line is
//! skipped on read (same tolerance the AutoCommand archives use).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use serde::Serialize;

use crate::policy::{Action, Carveout, Decision};

#[derive(Serialize)]
pub struct SnapshotLine {
    pub t: String,
    pub kind: &'static str, // "snapshot"
    pub svchost_pids: usize,
    pub svchost_conns: usize,
    pub would_block: usize,
    pub carved_out: usize,
}

#[derive(Serialize)]
pub struct DecisionLine {
    pub t: String,
    pub kind: &'static str, // "would_block" | "carveout"
    pub ip: String,
    pub port: u16,
    pub service: String,
    pub pid: u32,
    pub reason: &'static str,
}

pub fn now() -> String {
    // RFC3339-ish UTC, no chrono dependency
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{d}")
}

pub fn append_snapshot(path: &Path, line: &SnapshotLine) -> std::io::Result<()> {
    crate::events::rotate_if_huge(path);
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    serde_json::to_writer(&mut f, line)?;
    writeln!(f)
}

pub fn append_decision(path: &Path, d: &Decision) -> std::io::Result<()> {
    let (kind, reason) = match &d.action {
        Action::WouldBlock => ("would_block", "svchost-egress"),
        Action::Carveout(Carveout::Dns) => ("carveout", "dns-resolver"),
        Action::Carveout(Carveout::Dhcp) => ("carveout", "dhcp"),
        Action::Carveout(Carveout::Cdn) => ("carveout", "shared-cdn"),
    };
    let line = DecisionLine {
        t: now(),
        kind,
        ip: d.ip.to_string(),
        port: d.port,
        service: d.service.clone(),
        pid: d.pid,
        reason,
    };
    crate::events::rotate_if_huge(path);
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    serde_json::to_writer(&mut f, &line)?;
    writeln!(f)
}

/// Plain-English one-liner for stdout — the shadow run's human face.
pub fn summarize(decisions: &[Decision]) -> String {
    let would: Vec<&Decision> = decisions
        .iter()
        .filter(|d| d.action == Action::WouldBlock)
        .collect();
    let carved = decisions.len() - would.len();
    if decisions.is_empty() {
        return "no svchost egress observed this pass".into();
    }
    let mut s = format!(
        "would block {} target(s), carve out {} ({} observed):",
        would.len(),
        carved,
        decisions.len()
    );
    for d in would.iter().take(12) {
        s.push_str(&format!(
            "\n  {}  {}:{}  [{}]",
            d.service, d.ip, d.port, d.pid
        ));
    }
    if would.len() > 12 {
        s.push_str(&format!("\n  … and {} more", would.len() - 12));
    }
    s
}
