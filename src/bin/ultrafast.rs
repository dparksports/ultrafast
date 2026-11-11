//! ultrafast - the main app: tray + activity window in one process.
//! GUI subsystem, so double-click shows no console. An unelevated launch
//! re-spawns itself with the runas verb (one UAC prompt) and exits - the
//! elevated copy is the real GUI; if the prompt is declined, the app
//! runs unelevated and says so honestly (tray: "Elevate now"). With
//! arguments it is its own CLI: the engine loop and every mutation run
//! as self-spawned hidden children of this same binary (nothing to lose,
//! no paths to guess). Output from those children is discarded; use
//! ultrafast-cli for terminal-facing output.

#![windows_subsystem = "windows"]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--takeover" {
        // elevated relaunch chosen by the user in the takeover dialog
        ultrafast::gui::run_takeover();
    } else if args.is_empty() {
        if ultrafast::gui::maybe_relaunch_elevated() {
            ultrafast::gui::run();
        }
        // else: the elevated copy is starting; this launcher just exits
    } else {
        // Self-spawned engine/mutations route through the shared dispatch.
        ultrafast::commands::dispatch(&args);
    }
}
