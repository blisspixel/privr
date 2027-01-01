//! `privr` is a local-first privacy posture CLI.
//!
//! Windows supports read-only observation, verified apply and
//! rollback (including elevated machine-scope), and residue
//! cleanup (including elevated system cleanup). Linux and macOS observation and
//! cleanup are experimental. See the Current state section of `ROADMAP.md`.

#![forbid(unsafe_code)]

mod app;
pub mod baseline;
mod capture;
pub mod catalog;
mod cleanup;
mod cli;
pub mod doctor;
pub mod engine;
mod explain;
pub mod journal;
mod manifest;
pub mod mcp;
mod menu;
pub mod model;
pub mod platform;
pub mod policy;
pub mod regrowth;
mod report;
mod tidy;
pub mod ui;
pub mod update;

#[cfg(all(test, target_os = "linux"))]
mod test_context;

pub use app::run;
pub use cli::Cli;
pub use cli::unknown_command;
pub use cli::{Command, Inspection, OutputFormat, Platform, Profile};
