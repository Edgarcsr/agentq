//! The analysis behind every agentq interface: scan a directory, parse each
//! file, detect cryptographic calls, infer their purpose, assess them against
//! the knowledge base and render reports.

pub mod analysis;
pub mod analyzer;
pub mod assess;
pub mod detect;
pub mod finding;
pub mod i18n;
pub mod knowledge;
pub mod modules;
pub mod mosca;
pub mod parse;
pub mod purpose;
pub mod report;
pub mod source;
