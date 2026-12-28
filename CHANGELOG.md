# Changelog

## 0.9.0 (2026-12-28)

- New: `leakkill scrub` removes secrets from Claude Code and Gemini CLI chats on this machine. It shows the files first and rewrites them only with `--yes`. Every rewritten file is scanned again and compared with the old one message by message before it replaces it. Other agents' chats, config files, databases and chats an agent has open are left alone and listed. `--backup FOLDER` keeps the old files.
- An empty result now says what was checked: "Clean: no secrets in 63 files", or "Nothing to check" when the folder has no files or no AI agent has stored any.
- `scan --agents` now also reads the SQLite databases in which newer Codex versions keep a copy of each chat. Before, deleting the chat file looked clean while the key was still there. Databases with recent changes in a `-wal` file next to them are now read completely (this also applies to Cursor and VS Code), and so are Claude Code's own backups of `~/.claude.json`.
- `scan --agents` now also reads the settings of every project Claude Code was used in, not only the current folder. That includes `.claude/settings.local.json`, where "Yes, and don't ask again" saves the whole command, keys included.
- Fix: after `leakkill scan <url>`, the hint suggested `leakkill verify`, which is refused for a remote repository. It now says to clone your own repository first.
- Fix: `leakkill | head` ended in a BrokenPipeError traceback.
- `scan --agents` no longer suggests adding a `leakkill:ignore` comment to a chat history; it points to `verify` and `scrub`.
- README: new first screen, a 20-second demo, and a comparison with other tools that look in agent chats.
- Fix (Windows): scanning a folder on another drive than the current one (`leakkill scan D:\code` from `C:`) crashed with a ValueError. The finding now shows the full path. The Claude Code guard had the same problem.
- Fix (Windows): `scan --agents` paths mixed `/` and `\`; they now use one kind of slash.
- CI: the Windows jobs ran the tests in PowerShell, which reports only the last command's result, so 7 failing tests showed as green. They now run in bash and fail the build.

## 0.8.2 (2026-11-26)

- `scan --agents` now also reads Continue (`~/.continue/`), Cline and Roo Code task histories (in the VS Code, Cursor or Windsurf `globalStorage` folder), Zed conversations and settings, and Windsurf's chat database. The locations follow each tool's documented defaults and are covered by tests with fake folders, not yet checked against a real install of every tool. Cline's `checkpoints` folder (copies of your files) is skipped.

## 0.8.1 (2026-11-25)

- `verify` can now check Mailgun private API keys (`key-...`) with a read-only domains call. It tries the US and EU hosts and reports DEAD only if both answer 401. Now 33 services.
- CI tooling: bumped `certifi` to 2026.11.20 (Dependabot critical: removed emSign roots in older versions) and `setuptools` to 84.2.1 on Python 3.10+. Python 3.9 stays on setuptools 82.0.1 because 84.x needs 3.10. Dev and release tooling only, not part of the package.
- Package metadata: removed the author email from `pyproject.toml`; contact through GitHub issues.
- Fix: `tools/import_gitleaks.py` no longer raises a SyntaxWarning (a docstring with a regex in it is now a raw string).
- README now leads with the AI-agent check (`uvx leakkill scan --agents`).
- Cleanup: removed two provider entries that a later entry already replaced (no behaviour change) and unused imports.
- CI: the Python 3.9 tests run on Ubuntu 24.04, because the newer runner image no longer offers 3.9.
- Fix (project infrastructure, not the package): the weekly ClusterFuzzLite fuzzing could not build between 0.6.1
  and now, because the `.dockerignore` added for the Docker image also hid the fuzzer's files from its build.
  Found by the scheduled run failing; a test now guards it.

## 0.8.0 (2026-10-03)

- `leakkill init`: one command sets a project up: the git pre-commit hook, guards for the AI agents it finds
  on your machine (config folder or program on the PATH), and a GitHub Actions workflow. It only adds things and
  never overwrites a file it didn't write; running it again changes nothing.
- `leakkill scan <url>`: check a repository before you trust it. `https://`, `ssh://`, `git@host:path` and
  `github.com/owner/repo` are accepted; `ext::` and `file:` are not. The clone is read-only, never asks for a
  password, skips submodules, and is deleted afterwards. The repo's own `.leakkillignore` and `leakkill:ignore`
  comments are not honored, and `verify` / `revoke` / `--agents` / `--staged` are refused (they would test or
  revoke keys that belong to someone else).
- `install-hook` no longer overwrites a pre-commit hook it didn't write.
- GitHub issue templates (bug report, feature/provider request); `uvx leakkill scan` in the README.

## 0.7.4 (2026-10-03)

- **Security fix: scanning a repository can no longer run programs named in that repository's own git config.**
  git can be told to run a program (`core.fsmonitor`, diff text converters, external diff) by a repo's
  `.git/config` or `.gitattributes`; leakkill's git calls now switch these off. Affected: `--staged` and
  `--history` since 0.3.0, and every scan inside a git repository since 0.7.2 (the git-ignore lookup). It needed a
  malicious repository that you then scanned. No exploitation is known. Upgrade if you scan code you don't trust.
  Found by static analysis (SonarCloud) and confirmed with tests that fail on the old code.
- A folder name that looks like an option (`--foo`) is just a folder: the path is no longer part of the git command line.

## 0.7.3 (2026-10-03)

- PyPI listing: search keywords (secret scanning, gitleaks/trufflehog alternative, Cursor, Copilot, Codex, MCP),
  Python-version and audience classifiers, and links to the docs, source and Docker image.

## 0.7.2 (2026-10-03)

Found by using leakkill from a clean install the way a newcomer would:

- **Fix: UTF-16 and Latin-1 files were silently skipped**, so a key in a file written by Windows PowerShell's
  `echo ... > file` (UTF-16) reported "Clean.". leakkill now reads UTF-8, UTF-16 (with or without a BOM) and
  single-byte text.
- **Fix: a named pipe (FIFO) in a scanned folder made the scan hang forever.** Only regular files are read now.
- Files that are too large (over 2 MB) or unreadable are now reported on stderr instead of being skipped quietly.
- Files that `.gitignore` excludes (your local `.env`) are left out of a scan inside a git repository, because
  they can never be committed; the scan says how many it left out. Tracked files are always scanned, a folder you
  name yourself is always scanned, and `--include-ignored` scans everything. Accuracy on CredData is unchanged.

## 0.7.1 (2026-10-02)

- Friendlier output: after a scan, verify or `--agents` run, one line says what to do next (`leakkill verify`,
  then `leakkill revoke` / `leakkill report`), keeping flags like `--agents`. JSON output is unchanged.
- Postman and Netlify checks confirmed with real keys (LIVE, correct account, then DEAD after deletion).

## 0.7.0 (2026-10-02)

- `verify` checks 15 more services, 32 in total: Postman, Linear, Notion, Sentry, Netlify, Doppler, Pulumi,
  Heroku, Brevo, Square, Airtable, Dropbox, LaunchDarkly, Cloudflare and Mailchimp, each with a read-only
  "who am I" call to its own hard-coded host. A key is reported DEAD only on HTTP 401; any other answer is
  UNKNOWN, so an unexpected response never makes a live key look safe. Revoke guidance links each dashboard.
- `--agents` now reads Cursor and VS Code (Copilot Chat) chat histories from their `state.vscdb` SQLite
  databases, read-only (standard library `sqlite3`, still no dependencies); findings point at table and row.

## 0.6.1 (2026-10-02)

- Docker image: `docker run --rm -v "$PWD:/scan" ghcr.io/ayushanand27/leakkill`, published to GitHub
  Packages with every release (smoke-tested in CI, including `--history`).
- Credentials in URLs written as templates (`MASTER_USER:MASTER_PASSWORD@RDS_ENDPOINT`) are no longer reported
  (found when scanning a real machine with `--agents`). URL recall on CredData unchanged (182/209).
- Docs: `docs/` command reference; CONTRIBUTING.md; OpenSSF Best Practices badge (passing).

## 0.6.0 (2026-10-02)

- AI agent guard for **Cursor, GitHub Copilot CLI and OpenAI Codex**, in addition to Claude Code:
  `leakkill install-agent-hooks [claude|cursor|copilot|codex ...] [--global]`, and `leakkill guard --agent`.
  Cursor also blocks reads of files whose content holds a key (respecting `.leakkillignore`); Codex
  `apply_patch` edits are checked file by file, so writing keys into `.env` stays allowed.
  `install-claude-hook` still works.
- `--agents` (scan, verify, report, revoke): find secrets that AI coding agents stored on this machine:
  session transcripts and histories (Claude Code, Codex, Copilot CLI, Gemini CLI), and MCP configs (Cursor,
  Windsurf, Claude Desktop, VS Code, project `.mcp.json`). JSONL transcripts are decoded, streamed in chunks and
  reported by line; the agents' own login files are skipped.
- Fewer false alarms from code: template values (`AKIA{R(16)}`), URLs and `filename=...` are not secrets, and
  imported rules ignore placeholders and env var names (`YOUR_NEW_TOKEN`, `${PASSWORD}`).
- Security: the agent guard no longer repeats a secret from a file name back to the agent (found by the new
  ClusterFuzzLite fuzzer); the `--replacements` file is created owner-only (0600) from the start instead of
  being restricted after writing, and never overwrites an existing file (so `--replacements ~/.bashrc` is refused).
- Coverage-guided fuzzing (Atheris + ClusterFuzzLite) on pull requests and weekly; GitHub releases are
  Sigstore-signed; the CodeQL workflow has pinned actions and least-privilege permissions; Google's sample
  keys in the imported allowlist are written as `AIz[a]...` so GitHub secret scanning stops flagging them.
- Recall on real code up from 0.217 to 0.300 on Samsung CredData, with precision up from 0.893 to 0.921 (0.922 in 0.6.1)
  (OpenSSL test vectors excluded; full dataset: recall 0.251 to 0.510, F1 0.386 to 0.630):
  - HTTP Basic auth (`Authorization: Basic …`), reported only when it decodes to a real-looking
    `user:password` (601/601 in CredData, no new false positives).
  - Bare `key` names (`key = "…"`, `"Key": "…"`, `nkey`, `hexkey`) with token-shaped values, filtering
    dict/sort/cache/public keys, struct tags, ARNs and k8s labels.
  - Measured before porting: almost all of Betterleaks' extra recall comes from its generic rule, not its
    other 462 rules, so those were not imported. See benchmarks/README.md.

## 0.5.0 (2026-10-02)

- 245 detection rules: leakkill's own 31 plus 214 provider rules imported from Gitleaks v8.28.0 (MIT,
  credited; see THIRD_PARTY_NOTICES.md) with their entropy thresholds and allowlists.
- About 8x faster scanning (whole-file matching, keyword prefilter, all CPU cores). Faster than Gitleaks on
  typical repositories; about 2x slower on very large ones.
- `--sarif FILE`: SARIF 2.1.0 output for GitHub's Security tab (schema-validated); the Action exposes it as
  the `sarif-file` output.
- `--write-baseline` / `--baseline`: only fail on new secrets. Baselines hold salted scrypt hashes, never
  secrets.
- GitLab CI example.
- Generic `name = value` rule now also finds JSON/YAML/PHP-style keys (`"secret": "..."`, `'key' => '...'`),
  unquoted `.env`/YAML values, and `access_key` / `credential` / `client_key` names, while filtering code-like
  values (`self.attr`, `SNAKE_CASE`) and `author`/`authority`.
- Robustness: every rule is linear-time on hostile input (4 imported Gitleaks rules were catastrophically
  slow under Python's regex engine and are rewritten by the importer; a CI test sweeps all 245 rules).
- Property-based fuzz tests; branch coverage 92% with an 88% CI gate.
- Claude Code guard normalizes unexpected input and fails closed (blocks) on internal errors.
- Independent accuracy benchmark on Samsung CredData against Gitleaks and TruffleHog, with the evaluation
  script (benchmarks/).

## 0.4.2 (2026-10-02)

- Fix: the high-entropy assignment rule could take quadratic time on very long lines (e.g. minified
  bundles), stalling a scan or the Claude Code guard. Matching is now linear; regression-tested on
  multi-megabyte lines.
- The GitHub Action runs leakkill straight from its own source: nothing is downloaded from PyPI into
  your CI.
- CI and release tooling is installed from a hash-locked file (`requirements/ci.txt`), wheels only,
  and packages are built without fetching unpinned build dependencies.
- `install-hook` only adds the execute bit for the file owner.

## 0.4.1 (2026-10-02)

- Fix: a mistyped command (e.g. `leakkill verfiy`) or a missing path was scanned as an empty path and
  reported "Clean.". It is now an error (exit code 2) with a "did you mean" hint.

## 0.4.0 (2026-10-02)

- GitHub Action: `uses: ayushanand27/leakkill@v0` scans in CI, fails the build on leaks, and writes the
  incident report to the job summary (`verify: true` fails only on live keys).
- New providers with verification: Hugging Face, OpenRouter, Groq, Replicate, DigitalOcean, SendGrid
  (SendGrid keys can also revoke themselves).
- New detectors: Shopify, PyPI, Docker Hub, Twilio, Postman, Perplexity, Linear, Azure Storage, Stripe
  test-mode keys. 31 detectors in total, 17 verifiable, 6 revocable.
- `scan`/`verify --report FILE` writes the incident report from the same run.
- `revoke` warns about side effects before acting (e.g. revoking a Slack bot token uninstalls the app).
- Live-tested with real Slack (bot token and webhook), Stripe test key and Hugging Face token.
- OpenRouter keys are no longer misreported as OpenAI keys.

## 0.3.0 (2026-10-02)

First public release.

- `verify`: checks whether a leaked secret is live, and whose it is, against the provider that
  issued it (GitHub, GitLab, Slack, Slack and Discord webhooks, Stripe, AWS, OpenAI, Anthropic,
  npm, Telegram).
- `revoke`: revokes live keys through provider APIs (GitHub, GitLab, Slack, Discord, AWS). It is a
  dry run unless you pass `--yes`.
- `report`: Markdown incident report with cleanup steps and a `git filter-repo` replacements file.
- `scan --history` finds secrets in every commit, including ones already deleted.
- Claude Code guard: blocks prompts containing secrets, reads of `.env`/key files (Read tool or any
  shell command), and hard-coded secrets in generated code.
- pre-commit framework hook and `leakkill install-hook`.
- `.leakkillignore` and `leakkill:ignore` for false positives.
