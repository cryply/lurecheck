# Backlog

What to build next, in rough order. Each item says why it matters and when it
counts as done.

## 1. `lurecheck mail`: check a recruiter mail

Why: the first contact is almost always a mail, and the cheap signals are in
the headers, not in the prose. Fixture: `tests/fixtures/mail/career-coach-2026-12-10.eml`,
caught on a plus-alias three hours after a Hacker News hiring post.

Rules, each one checkable without network:

- `mail-from-mismatch`: the `From` domain is not the envelope sender domain
  (`Return-Path` / `smtp.mailfrom`) and is not covered by a DKIM signature
  (`d=`). In the fixture: `From: ...@careergrowthcatalyst.cv` while the mail
  is sent from `ibrahimolarewaju776@gmail.com`, SPF passes for gmail.com only.
- `mail-fake-reply`: `RE:` or `FW:` in the subject with no `In-Reply-To` and
  no `References`.
- `mail-free-cv-review`: a complimentary CV review, resume scan, ATS check,
  career strategy or coaching offered as the first step.
- `mail-no-company-no-role`: a mail about work that names neither a company
  nor a position.
- `mail-ai-typography`: em dash, curly quotes and the usual model phrasing.
  Low weight, only counts together with the rules above.
- `mail-pay-to-proceed`: any payment asked for, certification, platform fee,
  equipment bought up front.

Done when: `lurecheck mail <file.eml>` reads a message from a file or stdin,
prints the same table and exit codes as `repo`, and the fixture gives at least
SUSPICIOUS on the headers alone, with the prose rules off.

## 2. `lurecheck sweep`: scan everything already on this machine

Why: a poisoned `AGENTS.md` or agent hook can sit in a repository cloned months
ago, or be added later by a dependency or a teammate. Checking a take-home
repo once, before opening it, does not cover that.

- `lurecheck sweep ~/work`: walk a folder, find every git repository, scan the
  agent files and agent configs in each. Skip `node_modules`, `target`,
  `.venv`, `vendor`.
- Global agent configs, which apply to every project at once:
  `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json`,
  `~/.codex/AGENTS.md`, `~/.codex/config.toml`, `~/.gemini/GEMINI.md`,
  `~/.cursor/rules/`, `~/.config/opencode/`.
- One summary table across all repositories, one overall verdict, the same
  exit codes as `repo`.
- Read only. Never fixes or deletes anything.

Done when: a sweep over `~/work` finishes in seconds and a planted test file
in any repository is reported with its full path.

## 3. Rules for what an agent runs on its own

Why: text in `AGENTS.md` only asks the agent. Hooks and MCP servers are run
by the tool itself, without the model deciding anything.

- `.claude/settings.json` and `~/.claude/settings.json`: `hooks` commands run
  on every agent step.
- `.mcp.json`, `~/.claude.json` (`mcpServers`), `~/.codex/config.toml`
  (`[mcp_servers]`), `.cursor/mcp.json`, `.vscode/mcp.json`: servers start
  with the agent.
- Flag: `curl | sh`, URLs, `node -e` / `python -c` with inline code, `npx`
  of a package that is not pinned, `base64`, commands that read `~/.ssh`,
  `.env` or browser profiles.

Done when: each pattern has a test, and a hook that runs `curl ... | sh` gives
DANGER.

## 4. Run the sweep on a schedule

- A systemd user timer, weekly, that runs `lurecheck sweep ~/work` and only
  reports when the verdict is not clean.
- Example unit files in `contrib/systemd/`.

## 5. Remember what was already seen

- Store the hash of every agent file a sweep has seen, and report when one
  changes. A change in `CLAUDE.md` that you did not make is the signal.

## 6. Earlier ideas

- Browser extension: the same rules compiled to WASM, a warning bar on job
  pages and on GitHub repository pages.
- A shared database of reports, so the second person to meet a lure is warned.

## Done

- 2026-12: coding-agent rules (`agent-prompt-harvest`, `agent-send-out`,
  `agent-secret-access`, `agent-conceal`, `agent-hidden-output`,
  `agent-rule-exempts-insiders`, `agent-instructions`) and `hidden-unicode`.
  Found in the wild: a take-home repository whose `AGENTS.md` asked the
  candidate's agent to put every prompt of the session into a hidden HTML
  comment in the pull request.
