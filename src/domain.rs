//! Signals about a company domain. The CLI fills `DomainFacts` from the
//! network; `evaluate` turns them into findings.

use crate::{Finding, Severity};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DomainFacts {
    /// Registration date from RDAP.
    pub registered: Option<NaiveDate>,
    /// The registry has no public RDAP service (e.g. .de), so no
    /// registration date can exist. Not an error.
    #[serde(default)]
    pub rdap_unavailable: bool,
    /// First capture in the Wayback Machine; `None` with `archive_checked`
    /// means the site was never archived.
    pub first_archived: Option<NaiveDate>,
    pub archive_checked: bool,
    /// Whether the domain has MX records. `None` when the lookup failed.
    pub has_mx: Option<bool>,
    /// VirusTotal last analysis counts, when an API key was given.
    pub vt_malicious: Option<u64>,
    pub vt_suspicious: Option<u64>,
}

/// Younger than this is a strong signal for a "company" hiring seniors.
pub const YOUNG_DAYS: i64 = 90;
pub const NEW_DAYS: i64 = 365;

pub fn evaluate(domain: &str, f: &DomainFacts, today: NaiveDate) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |rule: &str, severity, detail: String| {
        out.push(Finding {
            rule: rule.into(),
            severity,
            location: domain.to_string(),
            line: None,
            detail,
        })
    };

    if let Some(d) = f.registered {
        let age = (today - d).num_days();
        if age < YOUNG_DAYS {
            add(
                "domain-young",
                Severity::High,
                format!("registered {age} days ago ({d})"),
            );
        } else if age < NEW_DAYS {
            add(
                "domain-new",
                Severity::Medium,
                format!("registered {age} days ago ({d})"),
            );
        }
    }

    if f.archive_checked {
        match f.first_archived {
            None => add(
                "never-archived",
                Severity::Medium,
                "no snapshot in the Wayback Machine".into(),
            ),
            Some(d) => {
                let age = (today - d).num_days();
                if age < YOUNG_DAYS {
                    // On its own a late first snapshot is weak; with no
                    // registration date it is the best age signal we have.
                    let sev = if f.registered.is_none() {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    add(
                        "archive-young",
                        sev,
                        format!("first archived {age} days ago ({d})"),
                    );
                }
            }
        }
    }

    if f.has_mx == Some(false) {
        add(
            "no-mail",
            Severity::Medium,
            "no MX records: the company domain cannot receive mail".into(),
        );
    }

    match (f.vt_malicious, f.vt_suspicious) {
        (Some(m), _) if m > 0 => add(
            "virustotal",
            Severity::High,
            format!("{m} engines flag it as malicious"),
        ),
        (_, Some(s)) if s > 0 => add(
            "virustotal",
            Severity::Medium,
            format!("{s} engines flag it as suspicious"),
        ),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn ledgeroom_like() {
        // First archived 7 Oct 2026, checked 16 Nov 2026, no RDAP date.
        let f = DomainFacts {
            first_archived: Some(d("2026-10-07")),
            archive_checked: true,
            ..Default::default()
        };
        let r = evaluate("example.org", &f, d("2026-11-16"));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].rule, "archive-young");
        assert_eq!(r[0].severity, Severity::High);
    }

    #[test]
    fn old_domain_is_clean() {
        let f = DomainFacts {
            registered: Some(d("2009-03-01")),
            rdap_unavailable: false,
            first_archived: Some(d("2010-01-01")),
            archive_checked: true,
            has_mx: Some(true),
            vt_malicious: Some(0),
            vt_suspicious: Some(0),
        };
        assert!(evaluate("example.com", &f, d("2026-11-16")).is_empty());
    }

    #[test]
    fn young_registration() {
        let f = DomainFacts {
            registered: Some(d("2026-10-01")),
            has_mx: Some(false),
            ..Default::default()
        };
        let r = evaluate("x.org", &f, d("2026-11-16"));
        assert_eq!(
            r.iter().map(|x| x.rule.as_str()).collect::<Vec<_>>(),
            ["domain-young", "no-mail"]
        );
    }
}
