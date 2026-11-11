//! ultrafast-cli - the console front-end: every verb of the governor for
//! terminals (ultrafast itself is the GUI app). Shares the canonical
//! state file and advisory lock with the GUI and its engine child, so
//! commands take effect within one engine tick.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ultrafast::commands::dispatch(&args);
}
