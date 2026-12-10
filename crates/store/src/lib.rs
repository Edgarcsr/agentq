//! What the interfaces keep between runs, under `~/.agentq`: settings,
//! recent projects, scheduled scans and saved analyses.

pub mod config;
pub mod recents;
pub mod schedule;
pub mod snapshot;
