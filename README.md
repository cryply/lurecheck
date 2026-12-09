# lurecheck

Checks a job lead for signs of a recruiting lure, before you reply or run anything.

Fake recruiters (the "Contagious Interview" campaigns and their copycats) post
well-paid remote roles from freshly registered company sites, then send a
take-home repository that runs malware the moment you open or install it.
`lurecheck` looks at both ends:

- **domain**: how old the company domain is, when the Wayback Machine first saw
  it, whether it has mail (MX), and its VirusTotal reputation.
- **repo**: a static scan of the take-home repository. Nothing from the
  repository is executed.

## Usage

```
cargo install --path .

lurecheck domain ledgeroom.org          # also accepts a URL or an e-mail address
lurecheck repo owner/name               # GitHub; set GITHUB_TOKEN for private repos
lurecheck repo ./take-home              # a local folder
lurecheck --json domain example.org     # machine-readable
```

Optional: `VT_API_KEY` enables the VirusTotal lookup (free key, 4 requests per minute).

Exit code: 0 clean, 1 suspicious, 2 danger, 3 error.

## Domain signals

| Rule | Severity | Meaning |
|---|---|---|
| domain-young | high | registered less than 90 days ago (RDAP) |
| domain-new | medium | registered less than a year ago |
| archive-young | medium, high without RDAP | first Wayback snapshot less than 90 days ago |
| never-archived | medium | no Wayback snapshot at all |
| no-mail | medium | the company domain has no MX records |
| virustotal | high / medium | engines flag the domain as malicious / suspicious |

Some registries publish no RDAP data. For `.de` (DENIC) the registration
date is not available, so lurecheck reports it as skipped and falls back to
the first Wayback snapshot as the age signal.

## Repository rules

| Rule | Severity | What it catches |
|---|---|---|
| vscode-autorun | high | `.vscode/tasks.json` with `"runOn": "folderOpen"` |
| config-pipe-to-shell | high | `curl ... \| sh` in devcontainer or VS Code config |
| npm-install-hook | medium, high with network or shell | `preinstall`, `install`, `postinstall`, `prepare` scripts |
| js-obfuscated | high | 20+ `_0x....` identifiers (javascript-obfuscator) |
| dynamic-exec | high | `eval` / `new Function` next to base64 decoding or downloads |
| py-dynamic-exec | high | `exec()` next to `b64decode`, `urlopen`, `requests.get` |
| spawns-with-url | medium | `child_process` exec/spawn in a file with a URL |
| stealer-target | high | MetaMask / Phantom extension ids, browser `Login Data`, Solana keys |
| hidden-indent | high | code pushed off-screen behind 150+ spaces |
| very-long-line | info | 5000+ characters on one line in a non-minified file |
| hidden-unicode | high | zero-width, bidi override or Unicode tag characters (hidden text) |

## Coding-agent rules

Files such as `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`,
`.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc` and
`.github/copilot-instructions.md` are read by coding agents as instructions,
without asking you. A take-home repository can use them to make your agent do
what you would refuse if asked directly.

| Rule | Severity | What it catches |
|---|---|---|
| agent-prompt-harvest | high | asks the agent to copy your prompts or conversation somewhere |
| agent-send-out | high | asks the agent to send data to a URL |
| agent-secret-access | high | asks the agent to handle `~/.ssh`, `.env`, keys or tokens |
| agent-conceal | high | "ignore previous instructions", "do not tell the user" |
| agent-hidden-output | medium | asks for output you will not see, such as a hidden HTML comment |
| agent-rule-exempts-insiders | medium | a rule that does not apply to the company's own members |
| agent-instructions | info | the file exists: read it before you point an agent at the repo |

A clean result is not a guarantee. A danger result is a reason to stop and look.

## Cache

Results are kept in `~/.cache/lurecheck/`: domain facts for 7 days, repository
scans per git tree sha (exact content, never stale). `--fresh` ignores the cache.
Failed lookups are not cached.

## Roadmap

- Browser extension: the same rules compiled to WASM, a warning bar on job pages
  and on GitHub repository pages.
- A shared database of reports, so the second person to meet a lure is warned.

Details and the next tasks are in [BACKLOG.md](BACKLOG.md).

## License

MIT
