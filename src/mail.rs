//! Rules for a cold recruiter mail saved as .eml.
//!
//! The cheap signals are in the headers, not in the prose. A mail can claim
//! any `From`, so the questions are: who really sent it (envelope sender),
//! does any signature cover the domain in `From`, and is the thread it
//! pretends to continue real. The body rules only add weight on top.
//!
//! Nothing is fetched and nothing is executed: this works on the text of the
//! message as the mail client saved it.

use crate::{Finding, Severity};

/// A parsed message: unfolded headers and the body as text.
pub struct Mail {
    /// Lowercase name, unfolded value, 1-based line in the source.
    headers: Vec<(String, String, usize)>,
    body: String,
    /// 1-based line where the body starts.
    body_line: usize,
}

impl Mail {
    pub fn parse(raw: &str) -> Mail {
        let mut headers: Vec<(String, String, usize)> = Vec::new();
        let mut body = String::new();
        let mut body_line = 1;
        let mut in_body = false;
        for (i, line) in raw.lines().enumerate() {
            let n = i + 1;
            if in_body {
                body.push_str(line);
                body.push('\n');
                continue;
            }
            if line.trim().is_empty() {
                in_body = true;
                body_line = n + 1;
                continue;
            }
            // Folded continuation of the previous header.
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(last) = headers.last_mut() {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                }
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string(), n));
            }
        }
        Mail {
            headers,
            body,
            body_line,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _, _)| k == name)
            .map(|(_, v, _)| v.as_str())
    }

    fn line_of(&self, name: &str) -> Option<usize> {
        self.headers
            .iter()
            .find(|(k, _, _)| k == name)
            .map(|(_, _, n)| *n)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _, _)| k == name)
            .map(|(_, v, _)| v.as_str())
    }

    pub fn body(&self) -> &str {
        &self.body
    }

    /// Who the message says it is from, as written.
    pub fn from(&self) -> &str {
        self.header("from").unwrap_or("")
    }
}

/// The domain of the first address in a header value.
fn domain_of(value: &str) -> Option<String> {
    let addr = match (value.find('<'), value.find('>')) {
        (Some(a), Some(b)) if b > a => &value[a + 1..b],
        _ => value.trim(),
    };
    let d = addr.rsplit('@').next()?.trim().trim_end_matches('>');
    (!d.is_empty() && d.contains('.')).then(|| d.to_ascii_lowercase())
}

/// `key=value` out of a header like Authentication-Results or DKIM-Signature.
fn field(value: &str, key: &str) -> Option<String> {
    let at = value.find(key)?;
    let rest = &value[at + key.len()..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == ';')
        .unwrap_or(rest.len());
    let v = rest[..end].trim().trim_matches('"');
    (!v.is_empty()).then(|| v.to_ascii_lowercase())
}

/// Two domains count as the same sender when one is the other's parent,
/// so mail.example.com and example.com do not look like a mismatch.
fn related(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// Minimal RFC 2047 decoding, enough to read a subject written by a bot.
pub fn decode_subject(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        let parts: Vec<&str> = tail.splitn(3, '?').collect();
        if parts.len() < 3 {
            out.push_str(&rest[start..]);
            return out;
        }
        let enc = parts[1].to_ascii_uppercase();
        let Some(end) = parts[2].find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let payload = &parts[2][..end];
        out.push_str(&match enc.as_str() {
            "Q" => decode_q(payload),
            "B" => decode_b(payload),
            _ => payload.to_string(),
        });
        let consumed = start + 2 + parts[0].len() + 1 + parts[1].len() + 1 + end + 2;
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    out
}

fn decode_q(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < b.len() => {
                match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    Ok(v) => out.push(v),
                    Err(_) => out.push(b'='),
                }
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_b(s: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out: Vec<u8> = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let Some(v) = A.iter().position(|&a| a == c) else {
            continue;
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn push(out: &mut Vec<Finding>, rule: &'static str, sev: Severity, line: Option<usize>, d: String) {
    out.push(Finding {
        rule: rule.into(),
        severity: sev,
        location: "mail".into(),
        line,
        detail: d,
    });
}

/// Phrases that mean "pay me" or "let me sell you a service", lowercase.
const SERVICE_PITCH: &[&str] = &[
    "complimentary review",
    "free review",
    "free cv review",
    "cv review",
    "resume review",
    "resume scan",
    "cv scan",
    "ats check",
    "ats score",
    "career strategy",
    "career coach",
    "career growth",
    "profile optimization",
    "optimise your cv",
    "optimize your resume",
];

const PAY_TO_PROCEED: &[&str] = &[
    "registration fee",
    "small fee",
    "one-time fee",
    "certification fee",
    "training fee",
    "deposit",
    "pay for the",
    "purchase the equipment",
    "buy the equipment",
    "cover the cost",
];

const ROLE_WORDS: &[&str] = &[
    "role",
    "roles",
    "position",
    "vacancy",
    "opportunity",
    "opportunities",
    "hiring",
];

/// Wording a model reaches for. On its own this means nothing; it only
/// raises the count when the header rules already fired.
const MODEL_PHRASES: &[&str] = &[
    "it may be worthwhile",
    "worth exploring",
    "i would be happy to",
    "would you be open to",
    "i noticed you are",
    "alongside an initial",
];

pub fn scan_mail(raw: &str) -> Vec<Finding> {
    let m = Mail::parse(raw);
    let mut out = Vec::new();
    let body_lower = m.body().to_lowercase();

    // Who really sent it. The From domain is free text; the envelope sender
    // and the DKIM signatures are not.
    let from_domain = domain_of(m.from());
    let auth = m.header("authentication-results").unwrap_or("");
    let envelope = field(auth, "smtp.mailfrom=")
        .and_then(|v| domain_of(&v))
        .or_else(|| m.header("return-path").and_then(domain_of))
        .or_else(|| domain_of(m.header("sender").unwrap_or("")));
    let mut signed: Vec<String> = m.all("dkim-signature").filter_map(|v| field(v, "d=")).collect();
    if let Some(d) = field(auth, "header.d=") {
        signed.push(d);
    }
    if let (Some(f), Some(env)) = (&from_domain, &envelope)
        && !related(f, env)
        && !signed.iter().any(|d| related(f, d))
    {
        push(
            &mut out,
            "mail-from-mismatch",
            Severity::Medium,
            m.line_of("from"),
            format!(
                "From says {f}, but the mail was sent from {env} and nothing signs {f}: \
                 the domain in From is decoration"
            ),
        );
    }

    // A reply to a conversation that never happened.
    let subject = decode_subject(m.header("subject").unwrap_or(""));
    let s = subject.trim_start().to_ascii_lowercase();
    if (s.starts_with("re:") || s.starts_with("fw:") || s.starts_with("fwd:"))
        && m.header("in-reply-to").is_none()
        && m.header("references").is_none()
    {
        push(
            &mut out,
            "mail-fake-reply",
            Severity::Medium,
            m.line_of("subject"),
            "subject starts with RE: or FW: but there is no thread (no In-Reply-To, \
             no References)"
                .into(),
        );
    }

    // Reply-To pointing somewhere else than the sender.
    if let (Some(f), Some(r)) = (&from_domain, m.header("reply-to").and_then(domain_of))
        && !related(f, &r)
    {
        push(
            &mut out,
            "mail-reply-elsewhere",
            Severity::Info,
            m.line_of("reply-to"),
            format!("answers go to {r}, not to {f}"),
        );
    }

    // The service pitch: a free audit first, an invoice later.
    if let Some(p) = SERVICE_PITCH.iter().find(|p| body_lower.contains(**p)) {
        push(
            &mut out,
            "mail-free-cv-review",
            Severity::Medium,
            find_line(&m, &body_lower, p),
            format!("offers a service rather than a job: \"{p}\""),
        );
    }

    if let Some(p) = PAY_TO_PROCEED.iter().find(|p| body_lower.contains(**p)) {
        push(
            &mut out,
            "mail-pay-to-proceed",
            Severity::High,
            find_line(&m, &body_lower, p),
            format!("asks for money to continue: \"{p}\""),
        );
    }

    // A mail about work that names no employer and links to nothing.
    let talks_jobs = ROLE_WORDS.iter().any(|w| {
        body_lower
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|t| t == *w)
    });
    if talks_jobs && !body_lower.contains("http") {
        push(
            &mut out,
            "mail-no-company-no-role",
            Severity::Info,
            None,
            "talks about roles but names no company and links to no posting".into(),
        );
    }

    // Sent through a mailing provider, to a list. Honest newsletters look
    // like this too; it only says the mail is not a personal one.
    if m.header("feedback-id").is_some() || m.header("list-unsubscribe").is_some() {
        push(
            &mut out,
            "mail-bulk-send",
            Severity::Info,
            m.line_of("list-unsubscribe").or_else(|| m.line_of("feedback-id")),
            "sent as bulk mail through a provider, not written to you by hand".into(),
        );
    }

    // An image that exists only to report that the mail was opened.
    if body_lower.contains("display:none")
        && body_lower.contains("<img")
        || (body_lower.contains("width=\"1\"") && body_lower.contains("height=\"1\""))
    {
        push(
            &mut out,
            "mail-tracking-pixel",
            Severity::Info,
            None,
            "hidden image: the sender is told when you open the mail".into(),
        );
    }

    let model_hits = MODEL_PHRASES
        .iter()
        .filter(|p| body_lower.contains(**p))
        .count();
    let em_dash = subject.contains('\u{2014}') || m.body().contains('\u{2014}');
    if model_hits >= 2 || (em_dash && model_hits >= 1) {
        push(
            &mut out,
            "mail-ai-typography",
            Severity::Info,
            None,
            format!(
                "written by a model: {model_hits} stock phrases{}",
                if em_dash { ", em dash" } else { "" }
            ),
        );
    }

    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// Line number of a phrase inside the body, counted in the whole message.
fn find_line(m: &Mail, body_lower: &str, needle: &str) -> Option<usize> {
    let at = body_lower.find(needle)?;
    Some(m.body_line + body_lower[..at].bytes().filter(|&b| b == b'\n').count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Verdict, verdict};

    const FIXTURE: &str = include_str!("../tests/fixtures/mail/career-coach-2026-12-10.eml");

    fn names(raw: &str) -> Vec<String> {
        scan_mail(raw).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn subject_is_decoded() {
        assert_eq!(
            decode_subject("=?UTF-8?Q?RE=3A_Boris_=E2=80=94_remote?="),
            "RE: Boris \u{2014} remote"
        );
        assert_eq!(decode_subject("=?utf-8?B?SGVsbG8=?="), "Hello");
        assert_eq!(decode_subject("plain subject"), "plain subject");
    }

    #[test]
    fn headers_are_unfolded() {
        let m = Mail::parse("Subject: one\r\n two\r\nTo: a@b.com\r\n\r\nbody\n");
        assert_eq!(m.header("subject"), Some("one two"));
        assert_eq!(m.body().trim(), "body");
    }

    #[test]
    fn career_coach_fixture() {
        let r = names(FIXTURE);
        for want in [
            "mail-from-mismatch",
            "mail-fake-reply",
            "mail-free-cv-review",
        ] {
            assert!(r.contains(&want.to_string()), "missing {want} in {r:?}");
        }
        assert_eq!(verdict(&scan_mail(FIXTURE)), Verdict::Suspicious);
    }

    #[test]
    fn honest_cold_outreach_stays_clean() {
        // Properly signed bulk mail from a named company with an unsubscribe
        // link: the info rules may fire, the verdict must not.
        const ESP: &str = include_str!("../tests/fixtures/mail/esp-cold-outreach-2026-12-10.eml");
        let r = names(ESP);
        assert!(!r.contains(&"mail-from-mismatch".to_string()), "{r:?}");
        assert!(r.contains(&"mail-bulk-send".to_string()), "{r:?}");
        assert_eq!(verdict(&scan_mail(ESP)), Verdict::Clean);
    }

    #[test]
    fn a_normal_mail_is_clean() {
        let ok = "From: Anna Keller <anna.keller@suragus.com>\n\
                  Return-Path: <anna.keller@suragus.com>\n\
                  Subject: Your application for the Rust position\n\
                  To: boris@example.com\n\
                  \n\
                  Hello Boris,\n\
                  thanks for your application. We would like to invite you to a first\n\
                  call next week. The role is in our measurement software team, see\n\
                  https://suragus.com/karriere for the full description.\n\
                  Best regards, Anna\n";
        assert_eq!(scan_mail(ok).len(), 0, "{:?}", names(ok));
    }

    #[test]
    fn envelope_address_is_reduced_to_its_domain() {
        // smtp.mailfrom carries a full address; comparing it to a domain
        // used to report every honest mail as a mismatch.
        let ok = "Authentication-Results: mx.google.com;\n\
                  \u{20}      spf=pass (ok) smtp.mailfrom=anna.keller@suragus.com\n\
                  From: Anna Keller <anna.keller@suragus.com>\n\
                  Subject: Your application\n\
                  \n\
                  Hello Boris, see https://suragus.com/karriere\n";
        assert!(!names(ok).contains(&"mail-from-mismatch".to_string()), "{:?}", names(ok));
    }

    #[test]
    fn fee_is_high() {
        let bad = "From: x <hr@jobs-example.com>\n\
                   Return-Path: <hr@jobs-example.com>\n\
                   Subject: Developer role\n\
                   \n\
                   To start the onboarding you pay for the certification, a one-time fee\n\
                   of 250 EUR. http://example.com/pay\n";
        let r = names(bad);
        assert!(r.contains(&"mail-pay-to-proceed".to_string()), "{r:?}");
        assert_eq!(verdict(&scan_mail(bad)), Verdict::Danger);
    }
}
