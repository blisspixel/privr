//! `privr` is a local-first privacy posture CLI.
//!
//! Read-only observation is implemented for Windows, and experimentally for
//! Linux and macOS. Mutation is experimental and Windows user-scope only. See
//! the Current state section of `ROADMAP.md`.

#![forbid(unsafe_code)]

mod app;
pub mod catalog;
mod cleanup;
mod cli;
pub mod doctor;
pub mod engine;
mod explain;
pub mod journal;
mod manifest;
pub mod mcp;
pub mod model;
pub mod platform;
pub mod policy;
mod report;
pub mod ui;
mod update;

#[cfg(all(test, target_os = "linux"))]
mod test_context;

pub use app::run;
pub use cli::Cli;
pub use cli::{Command, OutputFormat, Platform, Profile};
