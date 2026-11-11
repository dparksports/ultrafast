//! ultrafast - the svchost egress governor.
//!
//! One library, two faces, zero runtime coupling between them:
//!
//! - `ultrafast.exe` (GUI subsystem) - the main app: tray + activity
//!   window in one process. The engine and every mutation verb run as
//!   SELF-SPAWNED hidden children of this same binary, so the exe is
//!   complete on its own - nothing to lose, no paths to guess.
//! - `ultrafast-cli.exe` (console subsystem) - the same verbs for
//!   terminals. It goes through the same canonical state file and the
//!   same advisory lock, so it interoperates with a running GUI engine.
//!
//! Everything both faces share lives here: the pure policy core, the
//! state store + reconcile planner, the firewall COM seam, the event
//! stream, and the command implementations.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod commands;
pub mod events;
pub mod feed;
pub mod fw;
pub mod gui;
pub mod heal;
pub mod paths;
pub mod policy;
pub mod shadow;
pub mod store;
pub mod svc;
pub mod tcp;
pub mod theme;
pub mod win;
