//! One canonical place for every ultrafast data file. All three binaries
//! (engine CLI, tray, app) resolve the same defaults so "the file is the
//! bus" works no matter which directory each was launched from: a shortcut,
//! the Start menu, shell:startup or a scheduled task can all set a
//! different CWD, and a CWD-relative default quietly forks the bus into
//! files that never meet.
//!
//! Default home: %LOCALAPPDATA%\ultrafast\ (per-user, always writable,
//! survives reinstalls); fallback is the exe's directory, then ".".

use std::path::PathBuf;

/// Local version history of the blocked list: one v3 snapshot per
/// material change (append-only, pruned to the newest 100). Jumping to a
/// version never deletes newer ones - history is a ladder, not a line.
pub fn versions_dir() -> PathBuf {
    data_dir().join("versions")
}

/// The diagnostic log: engine stdout+stderr (self-spawned children are
/// hidden, so this file is the ONLY place their errors surface) plus
/// instance-lifecycle forensics (takeover kills, mutex waits).
pub fn engine_log() -> PathBuf {
    data_dir().join("ultrafast-engine.log")
}

pub fn data_dir() -> PathBuf {
    data_dir_with_base(std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
}

fn data_dir_with_base(local_appdata: Option<PathBuf>) -> PathBuf {
    match local_appdata {
        Some(ld) => ld.join("ultrafast"),
        None => exe_dir().unwrap_or_else(|| PathBuf::from(".")),
    }
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
}

pub fn state_default() -> PathBuf {
    state_under(std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
}

fn state_under(local_appdata: Option<PathBuf>) -> PathBuf {
    data_dir_with_base(local_appdata).join("ultrafast-state.json")
}

pub fn events_default() -> PathBuf {
    data_dir().join("ultrafast-events.jsonl")
}

pub fn shadow_default() -> PathBuf {
    data_dir().join("ultrafast-shadow.jsonl")
}

/// The user's synced-folder backup location, if one exists: OneDrive
/// (consumer or commercial) or Dropbox, whichever is configured. The
/// engine parks timestamped blocked-list exports here so a Windows
/// reinstall restores from the cloud with `--restore`. No accounts, no
/// API, offline-safe: the folder syncs when the machine does.
pub fn cloud_backup_dir() -> Option<PathBuf> {
    for env in ["OneDriveCommercial", "OneDrive", "Dropbox"] {
        if let Some(dir) = std::env::var_os(env) {
            if !dir.is_empty() {
                return Some(PathBuf::from(&dir).join("ultrafast-backups"));
            }
        }
    }
    None
}

/// One-time migration from the pre-canonical CWD default: if the canonical
/// state file does not exist yet but ./ultrafast-state.json (the old
/// working-directory default) does, carry it over. Copy, never move: the
/// legacy file stays behind as a backup. `--state` overrides are never
/// migrated; this only touches the canonical default.
pub fn migrate_legacy_state() {
    let to = state_default();
    if to.exists() {
        return;
    }
    let legacy = PathBuf::from("ultrafast-state.json");
    if legacy.exists() {
        if let Some(dir) = to.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::copy(&legacy, &to);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_home_is_localappdata_ultrafast() {
        assert_eq!(
            data_dir_with_base(Some(PathBuf::from(r"C:\Users\u\AppData\Local"))),
            PathBuf::from(r"C:\Users\u\AppData\Local\ultrafast")
        );
        assert_eq!(
            state_under(Some(PathBuf::from(r"C:\Users\u\AppData\Local"))),
            PathBuf::from(r"C:\Users\u\AppData\Local\ultrafast\ultrafast-state.json")
        );
    }

    #[test]
    fn missing_localappdata_falls_back_to_exe_dir() {
        // same process, so the fallback is the same exe dir either way
        assert_eq!(data_dir_with_base(None), exe_dir().unwrap());
    }
}
