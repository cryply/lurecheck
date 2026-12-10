//! lurecheck CLI: collects facts from the network or the disk and runs the
//! pure checks from the library.
//!
//!   lurecheck domain ledgeroom.org
//!   lurecheck repo owner/name        (GitHub, set GITHUB_TOKEN for private repos)
//!   lurecheck repo ./take-home       (local folder, nothing is executed)
//!   lurecheck mail message.eml       (a saved mail, or - for stdin)
//!
//! Exit code: 0 clean, 1 suspicious, 2 danger, 3 error.

use anyhow::{Context, Result, bail};
use chrono::NaiveDate;
use clap::{Parser, Subcommand};
use lurecheck::{Finding, Severity, Verdict, domain, mail, rules, verdict};
use reqwest::blocking::Client;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

mod cache;
use cache::{Cache, DOMAIN_TTL_DAYS};

const MAX_FILE: u64 = 512 * 1024;
const MAX_FILES: usize = 400;

#[derive(Parser)]
#[command(
    version,
    about = "Check a company domain or a take-home repository for signs of a recruiting lure"
)]
struct Cli {
    /// Print one JSON object instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Ignore the local cache (~/.cache/lurecheck) and look everything up again.
    #[arg(long, global = true)]
    fresh: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Domain age (RDAP), first Wayback snapshot, MX records, VirusTotal (VT_API_KEY).
    Domain { target: String },
    /// Static scan of a GitHub repository (owner/name or URL) or a local folder.
    Repo { target: String },
    /// Header and text checks on a saved mail (.eml file, or - for stdin).
    Mail { target: String },
}

#[derive(Serialize)]
struct Report {
    kind: &'static str,
    target: String,
    verdict: Verdict,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<domain::DomainFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files_scanned: Option<usize>,
    /// Lookups that failed; the verdict is built from the rest.
    errors: Vec<String>,
    /// Lookups that cannot work for this target, e.g. no RDAP for .de.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
    /// Day of the cached lookup, when the result came from the cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    cached: Option<NaiveDate>,
}

fn main() {
    let cli = Cli::parse();
    let res = match &cli.cmd {
        Cmd::Domain { target } => check_domain(target, cli.fresh),
        Cmd::Repo { target } => check_repo(target, cli.fresh),
        Cmd::Mail { target } => check_mail(target),
    };
    match res {
        Ok(rep) => {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                print_text(&rep);
            }
            std::process::exit(match rep.verdict {
                Verdict::Clean => 0,
                Verdict::Suspicious => 1,
                Verdict::Danger => 2,
            });
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(3);
        }
    }
}

fn client() -> Client {
    Client::builder()
        .user_agent(concat!(
            "lurecheck/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/cryply/lurecheck)"
        ))
        .timeout(Duration::from_secs(25))
        .build()
        .expect("http client")
}

/// Accepts a bare domain, a URL or an e-mail address.
fn normalize_domain(t: &str) -> String {
    let t = t.trim().to_ascii_lowercase();
    let t = t.rsplit('@').next().unwrap_or(&t);
    let t = t.split("://").last().unwrap_or(t);
    let t = t.split(['/', '?', '#', ':']).next().unwrap_or(t);
    t.strip_prefix("www.").unwrap_or(t).to_string()
}

fn date10(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.get(..10)?, "%Y-%m-%d").ok()
}

enum Rdap {
    Registered(Option<NaiveDate>),
    /// rdap.org answers 404 when the registry runs no public RDAP service,
    /// as DENIC does for .de.
    NoService,
}

fn rdap_registered(c: &Client, d: &str) -> Result<Rdap> {
    let r = c.get(format!("https://rdap.org/domain/{d}")).send()?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Rdap::NoService);
    }
    let v: Value = r.error_for_status()?.json()?;
    Ok(Rdap::Registered(
        v["events"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["eventAction"] == "registration")
            .and_then(|e| e["eventDate"].as_str())
            .and_then(date10),
    ))
}

fn rdap_note(d: &str) -> String {
    let tld = d.rsplit('.').next().unwrap_or(d);
    format!("rdap: registration date not available for .{tld} (no public RDAP)")
}

fn wayback_first(c: &Client, d: &str) -> Result<Option<NaiveDate>> {
    let v: Value = c
        .get("https://web.archive.org/cdx/search/cdx")
        .query(&[
            ("url", d),
            ("output", "json"),
            ("limit", "1"),
            ("fl", "timestamp"),
        ])
        .send()?
        .error_for_status()?
        .json()?;
    // [["timestamp"], ["20261007123456"]] or [] when never archived
    Ok(v.get(1)
        .and_then(|r| r[0].as_str())
        .and_then(|ts| NaiveDate::parse_from_str(ts.get(..8)?, "%Y%m%d").ok()))
}

fn has_mx(c: &Client, d: &str) -> Result<bool> {
    let v: Value = c
        .get("https://cloudflare-dns.com/dns-query")
        .query(&[("name", d), ("type", "MX")])
        .header("accept", "application/dns-json")
        .send()?
        .error_for_status()?
        .json()?;
    Ok(v["Answer"]
        .as_array()
        .is_some_and(|a| a.iter().any(|r| r["type"] == 15)))
}

fn virustotal(c: &Client, d: &str, key: &str) -> Result<(u64, u64)> {
    let v: Value = c
        .get(format!("https://www.virustotal.com/api/v3/domains/{d}"))
        .header("x-apikey", key)
        .send()?
        .error_for_status()?
        .json()?;
    let s = &v["data"]["attributes"]["last_analysis_stats"];
    Ok((
        s["malicious"].as_u64().unwrap_or(0),
        s["suspicious"].as_u64().unwrap_or(0),
    ))
}

fn check_domain(target: &str, fresh: bool) -> Result<Report> {
    let d = normalize_domain(target);
    if !d.contains('.') {
        bail!("not a domain: {target}");
    }
    let today = chrono::Local::now().date_naive();
    let mut cache: Cache<domain::DomainFacts> = Cache::open("domains.json");
    if !fresh && let Some((f, when)) = cache.get(&d, DOMAIN_TTL_DAYS, today) {
        let findings = domain::evaluate(&d, &f, today);
        let notes = if f.rdap_unavailable {
            vec![rdap_note(&d)]
        } else {
            vec![]
        };
        return Ok(Report {
            kind: "domain",
            target: d,
            verdict: verdict(&findings),
            findings,
            notes,
            facts: Some(f),
            files_scanned: None,
            errors: vec![],
            cached: Some(when),
        });
    }
    let c = client();
    let mut f = domain::DomainFacts::default();
    let mut errors = Vec::new();
    let mut notes = Vec::new();
    match rdap_registered(&c, &d) {
        Ok(Rdap::Registered(x)) => f.registered = x,
        Ok(Rdap::NoService) => {
            f.rdap_unavailable = true;
            notes.push(rdap_note(&d));
        }
        Err(e) => errors.push(format!("rdap: {e}")),
    }
    match wayback_first(&c, &d) {
        Ok(x) => {
            f.first_archived = x;
            f.archive_checked = true;
        }
        Err(e) => errors.push(format!("wayback: {e}")),
    }
    match has_mx(&c, &d) {
        Ok(x) => f.has_mx = Some(x),
        Err(e) => errors.push(format!("dns: {e}")),
    }
    if let Ok(key) = std::env::var("VT_API_KEY") {
        match virustotal(&c, &d, key.trim()) {
            Ok((m, s)) => {
                f.vt_malicious = Some(m);
                f.vt_suspicious = Some(s);
            }
            Err(e) => errors.push(format!("virustotal: {e}")),
        }
    }
    // Nothing answered at all, e.g. offline: a CLEAN verdict would be a lie.
    let nothing_checked = f.registered.is_none()
        && !f.rdap_unavailable
        && !f.archive_checked
        && f.has_mx.is_none()
        && f.vt_malicious.is_none();
    if nothing_checked {
        bail!("nothing could be checked for {d}: {}", errors.join("; "));
    }
    if errors.is_empty() {
        cache.put(&d, f.clone(), today);
    }
    let findings = domain::evaluate(&d, &f, today);
    Ok(Report {
        kind: "domain",
        target: d,
        verdict: verdict(&findings),
        findings,
        facts: Some(f),
        files_scanned: None,
        errors,
        notes,
        cached: None,
    })
}

fn parse_github(t: &str) -> Option<(String, String)> {
    let t = t.trim().trim_end_matches('/').trim_end_matches(".git");
    let t = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t);
    let t = t.strip_prefix("github.com/").unwrap_or(t);
    let mut it = t.split('/');
    let (o, r) = (it.next()?, it.next()?);
    (!o.is_empty() && !r.is_empty()).then(|| (o.to_string(), r.to_string()))
}

/// Config files first: they are small and carry the strongest signals.
fn priority(path: &str) -> u8 {
    let p = path.to_ascii_lowercase();
    if p.ends_with("package.json") || p.contains(".vscode/") || p.contains("devcontainer") {
        0
    } else {
        1
    }
}

#[derive(Clone, Serialize, serde::Deserialize)]
struct RepoScan {
    findings: Vec<Finding>,
    files_scanned: usize,
}

fn check_repo(target: &str, fresh: bool) -> Result<Report> {
    let today = chrono::Local::now().date_naive();
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let scanned;
    if Path::new(target).is_dir() {
        let mut n = 0;
        for e in walkdir::WalkDir::new(target)
            .into_iter()
            .filter_entry(|e| e.file_name() != ".git")
        {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    errors.push(err.to_string());
                    continue;
                }
            };
            if !e.file_type().is_file() || e.metadata().map(|m| m.len()).unwrap_or(0) > MAX_FILE {
                continue;
            }
            let rel = e
                .path()
                .strip_prefix(target)
                .unwrap_or(e.path())
                .to_string_lossy()
                .replace('\\', "/");
            if !rules::is_interesting(&rel) || n >= MAX_FILES {
                continue;
            }
            let bytes = std::fs::read(e.path()).with_context(|| rel.clone())?;
            findings.extend(rules::scan_file(&rel, &String::from_utf8_lossy(&bytes)));
            n += 1;
        }
        scanned = n;
    } else {
        let (owner, name) = parse_github(target)
            .with_context(|| format!("not a folder or owner/name: {target}"))?;
        let c = client();
        let token = std::env::var("GITHUB_TOKEN").ok();
        let get = |url: String| {
            let mut rq = c.get(url).header("accept", "application/vnd.github+json");
            if let Some(t) = &token {
                rq = rq.bearer_auth(t.trim());
            }
            rq.send().and_then(|r| r.error_for_status())
        };
        let meta: Value = get(format!("https://api.github.com/repos/{owner}/{name}"))
            .context("repository not found (private? set GITHUB_TOKEN)")?
            .json()?;
        let branch = meta["default_branch"]
            .as_str()
            .unwrap_or("main")
            .to_string();
        let tree: Value = get(format!(
            "https://api.github.com/repos/{owner}/{name}/git/trees/{branch}?recursive=1"
        ))?
        .json()?;
        let key = format!("{owner}/{name}@{}", tree["sha"].as_str().unwrap_or("?"));
        let mut cache: Cache<RepoScan> =
            Cache::open(&format!("repos-r{}.json", rules::RULES_VERSION));
        if !fresh && let Some((s, when)) = cache.get(&key, i64::MAX / 2, today) {
            return Ok(Report {
                kind: "repo",
                target: key,
                verdict: verdict(&s.findings),
                findings: s.findings,
                facts: None,
                files_scanned: Some(s.files_scanned),
                errors: vec![],
                notes: vec![],
                cached: Some(when),
            });
        }
        if tree["truncated"] == true {
            errors.push("tree truncated by GitHub: very large repository, scan is partial".into());
        }
        let mut files: Vec<(String, u64)> = tree["tree"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["type"] == "blob")
            .filter_map(|e| {
                Some((
                    e["path"].as_str()?.to_string(),
                    e["size"].as_u64().unwrap_or(0),
                ))
            })
            .filter(|(p, s)| *s <= MAX_FILE && rules::is_interesting(p))
            .collect();
        files.sort_by_key(|(p, _)| priority(p));
        files.truncate(MAX_FILES);
        for (p, _) in &files {
            let url = format!(
                "https://raw.githubusercontent.com/{owner}/{name}/{branch}/{}",
                p.replace(' ', "%20")
            );
            match get(url).and_then(|r| r.text()) {
                Ok(text) => findings.extend(rules::scan_file(p, &text)),
                Err(e) => errors.push(format!("{p}: {e}")),
            }
        }
        scanned = files.len();
        findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
        if errors.is_empty() {
            cache.put(
                &key,
                RepoScan {
                    findings: findings.clone(),
                    files_scanned: scanned,
                },
                today,
            );
        }
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    Ok(Report {
        kind: "repo",
        target: target.to_string(),
        verdict: verdict(&findings),
        findings,
        facts: None,
        files_scanned: Some(scanned),
        errors,
        notes: vec![],
        cached: None,
    })
}

fn check_mail(target: &str) -> Result<Report> {
    let raw = if target == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).context("stdin")?;
        s
    } else {
        let bytes = std::fs::read(target).with_context(|| format!("cannot read {target}"))?;
        String::from_utf8_lossy(&bytes).into_owned()
    };
    if raw.trim().is_empty() {
        bail!("empty message");
    }
    let findings = mail::scan_mail(&raw);
    let who = mail::Mail::parse(&raw).from().to_string();
    Ok(Report {
        kind: "mail",
        target: if who.is_empty() {
            target.to_string()
        } else {
            who
        },
        verdict: verdict(&findings),
        findings,
        facts: None,
        files_scanned: None,
        errors: vec![],
        notes: vec![],
        cached: None,
    })
}

fn print_text(r: &Report) {
    match r.cached {
        Some(d) => println!("{} {}  (cached {d}, --fresh to recheck)", r.kind, r.target),
        None => println!("{} {}", r.kind, r.target),
    }
    if let Some(f) = &r.facts {
        let show = |d: Option<NaiveDate>| d.map_or("-".to_string(), |d| d.to_string());
        println!("  registered:     {}", show(f.registered));
        println!(
            "  first archived: {}",
            if f.archive_checked {
                show(f.first_archived)
            } else {
                "?".into()
            }
        );
        println!(
            "  MX records:     {}",
            f.has_mx.map_or("?", |b| if b { "yes" } else { "no" })
        );
        if let (Some(m), Some(s)) = (f.vt_malicious, f.vt_suspicious) {
            println!("  VirusTotal:     {m} malicious, {s} suspicious");
        }
    }
    if let Some(n) = r.files_scanned {
        println!("  files scanned:  {n}");
    }
    for f in &r.findings {
        let sev = match f.severity {
            Severity::High => "HIGH",
            Severity::Medium => "MED ",
            Severity::Info => "info",
        };
        let at = f
            .line
            .map_or(f.location.clone(), |l| format!("{}:{l}", f.location));
        println!("  [{sev}] {:<20} {at}\n         {}", f.rule, f.detail);
    }
    for n in &r.notes {
        println!("  (note) {n}");
    }
    for e in &r.errors {
        println!("  (skipped) {e}");
    }
    let v = match r.verdict {
        Verdict::Clean if !r.findings.is_empty() => {
            "CLEAN: nothing that should stop you, only the notes above"
        }
        Verdict::Clean => "CLEAN: no signals found (not a guarantee)",
        Verdict::Suspicious => "SUSPICIOUS: check by hand before you engage",
        Verdict::Danger if r.kind == "repo" => "DANGER: do not run this code",
        Verdict::Danger if r.kind == "mail" => "DANGER: do not answer this mail",
        Verdict::Danger => "DANGER: do not engage with this company",
    };
    println!("{v}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(
            normalize_domain("https://www.Ledgeroom.org/careers?x=1"),
            "ledgeroom.org"
        );
        assert_eq!(
            normalize_domain("hr@tangibletrade.org"),
            "tangibletrade.org"
        );
    }

    #[test]
    fn github_targets() {
        assert_eq!(
            parse_github("https://github.com/a/b.git"),
            Some(("a".into(), "b".into()))
        );
        assert_eq!(
            parse_github("a/b/tree/main"),
            Some(("a".into(), "b".into()))
        );
        assert_eq!(parse_github("nope"), None);
    }
}
