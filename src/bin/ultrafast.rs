//! ultrafast - the main app: tray + activity window in one process.
//! GUI subsystem, so double-click shows no console. With arguments it is
//! its own CLI: the engine loop and every mutation run as self-spawned
//! hidden children of this same binary (nothing to lose, no paths to
//! guess). Output from those children is discarded; use ultrafast-cli
//! for terminal-facing output.
//!
//! Run elevated (right-click -> Run as administrator) so the engine child
//! inherits the token.

#![windows_subsystem = "windows"]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        ultrafast::gui::run();
    } else {
        // Self-spawned engine/mutations route through the shared dispatch.
        ultrafast::commands::dispatch(&args);
    }
}
