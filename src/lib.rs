//! lurecheck: signals that a job lead is a lure.
//!
//! Two kinds of target:
//! - a company domain (age, archive history, mail setup, reputation);
//! - a code repository sent as a take-home task (static rules, nothing runs).
//!
//! This crate is pure: no network, no file system. The CLI collects the facts
//! and the file contents; the same code can later run as WASM in a browser
//! extension.

pub mod domain;
pub mod mail;
pub mod rules;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    /// File path for repo findings, the domain for domain findings.
    pub location: String,
    /// 1-based line number when the rule points at a line.
    pub line: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Danger,
}

pub fn verdict(findings: &[Finding]) -> Verdict {
    match findings.iter().map(|f| f.severity).max() {
        Some(Severity::High) => Verdict::Danger,
        Some(Severity::Medium) => Verdict::Suspicious,
        _ => Verdict::Clean,
    }
}
