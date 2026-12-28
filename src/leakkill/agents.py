"""Find secrets that AI coding agents have stored on this machine: MCP server configs, agent settings, and the
session transcripts and prompt histories they keep (a key you pasted, or a .env the agent read, stays there in
plain text, and was sent to the model provider).

Credential stores the agents are meant to use (e.g. ~/.codex/auth.json) are skipped: that is where tokens belong.
"""
import functools, glob, json, os, pathlib, sqlite3, sys

from .scanner import _parallel, relpath, scan_text

# (agent, path relative to home, is_dir). Dirs are scanned recursively, minus SKIP_NAMES.
HOME_PLACES = [
    ("Claude Code", ".claude.json", False), ("Claude Code", ".claude", True),
    ("Codex", ".codex", True),
    ("GitHub Copilot CLI", ".copilot", True),
    ("Cursor", ".cursor/mcp.json", False), ("Cursor", ".cursor/cli-config.json", False),
    ("Gemini CLI", ".gemini", True),
    ("Windsurf", ".codeium/windsurf/mcp_config.json", False),
    ("Claude Desktop", ".config/Claude/claude_desktop_config.json", False),
    ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json", False),
    ("VS Code", ".config/Code/User/mcp.json", False),
    ("VS Code", "Library/Application Support/Code/User/mcp.json", False),
    ("Continue", ".continue", True),
    ("Zed", ".config/zed/settings.json", False),
    ("Zed", ".local/share/zed/conversations", True),
    ("Zed", "Library/Application Support/Zed/conversations", True),
]
APPDATA_PLACES = [("Claude Desktop", "Claude/claude_desktop_config.json"), ("VS Code", "Code/User/mcp.json"),
                  ("Zed", "Zed/settings.json")]
PROJECT_PLACES = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json",
                  ".claude/settings.local.json", ".gemini/settings.json", ".codex/config.toml"]
ENV_HOMES = {"CLAUDE_CONFIG_DIR": "Claude Code", "CODEX_HOME": "Codex", "COPILOT_HOME": "GitHub Copilot CLI"}
# The agent's own login (expected to hold a token), and bulky caches/third-party code that isn't the user's.
SKIP_NAMES = {".credentials.json", "auth.json", "oauth_creds.json", "google_accounts.json", "plugins", "extensions",
              "node_modules", "pkg", "statsig", "ide", ".git", "cache", "Cache", "checkpoints"}
TEXT_EXT = {".json", ".jsonl", ".toml", ".yaml", ".yml", ".md", ".txt", ".log", ".env", ".sh", ".ini", ".cfg", ".zed", ""}
# Cursor and VS Code (Copilot Chat) keep chats in SQLite databases (state.vscdb) under the editor's user folder.
EDITOR_DIRS = {"Cursor": ["Library/Application Support/Cursor/User", ".config/Cursor/User"],
               "VS Code": ["Library/Application Support/Code/User", ".config/Code/User"],
               "Windsurf": ["Library/Application Support/Windsurf/User", ".config/Windsurf/User"]}
EDITOR_APPDATA = {"Cursor": "Cursor/User", "VS Code": "Code/User", "Windsurf": "Windsurf/User"}
# Extensions that keep whole task histories as files in the editor's globalStorage (any editor above can host them).
EXTENSION_DIRS = {"Cline": "saoudrizwan.claude-dev", "Roo Code": "rooveterinaryinc.roo-cline"}
DB_TABLES = ("ItemTable", "cursorDiskKV")  # key/value tables; chats are JSON values
MAX_FILE = 500_000_000
CHUNK = 1_000_000


def _editor_roots(home, env):
    """User folders of the editors that keep chat state: [path]."""
    roots = [os.path.join(home, d) for ds in EDITOR_DIRS.values() for d in ds]
    if env.get("APPDATA"):
        roots += [os.path.join(env["APPDATA"], d) for d in EDITOR_APPDATA.values()]
    return roots


def _claude_projects(home):
    """Folders Claude Code has been used in (it lists them in ~/.claude.json). Each can hold a settings.local.json,
    where "Yes, and don't ask again" saves the whole command, with any key typed in it."""
    try:
        with open(os.path.join(home, ".claude.json"), encoding="utf-8") as f:
            projects = json.load(f).get("projects")
        return [p for p in projects if os.path.isabs(p) and os.path.isdir(p)] if isinstance(projects, dict) else []
    except (OSError, ValueError, AttributeError):
        return []


def places(home=None, cwd=None, env=None):
    """[(agent, path)] that exist on this machine."""
    home = home or os.path.expanduser("~")
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    out = [(a, os.path.join(home, p)) for a, p, _ in HOME_PLACES]
    if env.get("APPDATA"):
        out += [(a, os.path.join(env["APPDATA"], p)) for a, p in APPDATA_PLACES]
    out += [(a, env[k]) for k, a in ENV_HOMES.items() if env.get(k)]
    out += [(a, os.path.join(root, "globalStorage", ext)) for root in _editor_roots(home, env)
            for a, ext in EXTENSION_DIRS.items()]
    out += [("this project", os.path.join(cwd, p)) for p in PROJECT_PLACES]
    out += [("Claude Code projects", os.path.join(d, p)) for d in _claude_projects(home) for p in PROJECT_PLACES]
    seen, found = set(), []
    for agent, p in out:
        real = os.path.realpath(p)
        if os.path.exists(p) and real not in seen:
            seen.add(real)
            found.append((agent, p))
    return found


def _files(path):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_NAMES)
        for f in sorted(files):
            if f not in SKIP_NAMES and (os.path.splitext(f)[1].lower() in TEXT_EXT or ".json.backup" in f):
                yield os.path.join(root, f)


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                yield f"{k}: {v}"  # keep the name next to the value: `"OPENAI_API_KEY": "..."` stays recognizable
            else:
                yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def _decoded_lines(fh):
    """Yield (line_no, text) for a JSONL file, with each JSON line decoded to its string contents, so that
    escaped quotes and newlines (`\\"`, `\\n`) don't hide a secret. Lines that aren't JSON are kept as they are."""
    for n, raw in enumerate(fh, 1):
        try:
            text = "\n".join(_strings(json.loads(raw)))
        except ValueError:
            text = raw
        yield n, text


def _scan_stream(lines, display):
    """Scan (line_no, text) pairs in ~1 MB chunks; report each finding once at its original line."""
    found, seen, buf, line_of, size = [], set(), [], [], 0

    def flush():
        for f in scan_text("\n".join(buf), display):
            f.line = line_of[f.line - 1]
            if (f.line, f.kind, f.secret) not in seen:  # transcripts often repeat a tool's output on one line
                seen.add((f.line, f.kind, f.secret))
                found.append(f)

    for n, text in lines:
        parts = text.split("\n")
        buf += parts
        line_of += [n] * len(parts)
        size += len(text)
        if size >= CHUNK:
            flush()
            buf, line_of, size = [], [], 0
    if buf:
        flush()
    return found


def _display(path, home):
    if home and path.startswith(home + os.sep):
        return "~" + os.path.normpath(path[len(home):])  # one kind of slash, also on Windows
    return relpath(path)


def scan_file(path, home=None):
    home = home or os.path.expanduser("~")
    display = _display(path, home)
    try:
        if os.path.getsize(path) > MAX_FILE:
            return []
        with open(path, encoding="utf-8", errors="strict") as fh:
            if path.endswith(".jsonl"):
                return _scan_stream(_decoded_lines(fh), display)
            return _scan_stream(enumerate(fh.read().split("\n"), 1), display)
    except (UnicodeDecodeError, OSError):
        return []


def editor_dbs(home=None, env=None):
    """[(agent, state.vscdb path)] for Cursor and VS Code on this machine."""
    home = home or os.path.expanduser("~")
    env = os.environ if env is None else env
    roots = [(a, os.path.join(home, d)) for a, ds in EDITOR_DIRS.items() for d in ds]
    if env.get("APPDATA"):
        roots += [(a, os.path.join(env["APPDATA"], d)) for a, d in EDITOR_APPDATA.items()]
    found = []
    for agent, root in roots:
        for db in [os.path.join(root, "globalStorage", "state.vscdb")] + sorted(
                glob.glob(os.path.join(glob.escape(root), "workspaceStorage", "*", "state.vscdb"))):
            if os.path.isfile(db):
                found.append((agent, db))
    return found


def codex_dbs(home=None, env=None):
    """[("Codex", path)]: newer Codex versions also keep chats, titles and logs in SQLite databases of their own."""
    home = home or os.path.expanduser("~")
    env = os.environ if env is None else env
    roots = {os.path.realpath(r) for r in (os.path.join(home, ".codex"), env.get("CODEX_HOME")) if r}
    return [("Codex", db) for root in sorted(roots) for db in sorted(glob.glob(os.path.join(glob.escape(root), "*.sqlite")))]


def _db_text(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str) or len(value) > 20_000_000:
        return ""
    try:
        return "\n".join(_strings(json.loads(value)))
    except ValueError:
        return value


def _db_rows(con, table):
    """Yield (row number, text) for a key/value table, or for every column of any other table."""
    if table in DB_TABLES:
        for rowid, value in con.execute(f"SELECT rowid, value FROM {table}"):  # table names are our constants
            yield rowid, _db_text(value)
        return
    rows = con.execute('SELECT * FROM "' + table.replace('"', '""') + '"')
    names = [c[0] for c in rows.description]
    for n, row in enumerate(rows, 1):
        # keep the column name next to a one-line value, as _strings() does: it can be what marks a secret
        yield n, "\n".join(f"{k}: {v}" if "\n" not in v else v for k, v in zip(names, map(_db_text, row)) if v)


def _open_db(path):
    """Open read-only. Recent rows can still be in the `-wal` file next to the database; SQLite reads it without
    blocking the program that writes it. With no such file, immutable=1 skips locking altogether."""
    uri = pathlib.Path(path).resolve().as_uri() + "?mode=ro"
    try:
        wal = os.path.getsize(path + "-wal") > 0
    except OSError:
        wal = False
    return sqlite3.connect(uri if wal else uri + "&immutable=1", uri=True)


def scan_db(path, home=None, every_table=False):
    """Scan the rows of an agent's database; findings point at table:row."""
    home = home or os.path.expanduser("~")
    display = _display(path, home)
    found = []
    try:
        con = _open_db(path)
    except sqlite3.Error:
        return []
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in sorted(tables) if every_table else [t for t in DB_TABLES if t in tables]:
            try:
                found += _scan_stream(_db_rows(con, table), f"{display}#{table}")
            except sqlite3.Error:
                pass  # e.g. a virtual table that needs an extension: go on with the others
    except sqlite3.Error:
        pass
    finally:
        con.close()
    return found


FOUND = []  # agents whose files the last scan_agents() found; empty means nothing was scanned


def scan_agents(home=None, cwd=None, env=None, quiet=False):
    """Scan every agent location found; return Findings with ~-relative paths."""
    home = home or os.path.expanduser("~")
    where = places(home, cwd, env)
    dbs, codex = editor_dbs(home, env), codex_dbs(home, env)
    FOUND[:] = list(dict.fromkeys(a for a, _ in where + dbs))
    if not quiet:
        names = ", ".join(FOUND) or "none found"
        print(f"Scanning AI agent files: {names}", file=sys.stderr)
    files = list(dict.fromkeys(f for _, p in where for f in _files(p)))
    return _parallel(functools.partial(scan_file, home=home), files) + [f for _, db in dbs for f in scan_db(db, home)] + [
        f for _, db in codex for f in scan_db(db, home, every_table=True)]


ADVICE = ("The model provider has already seen these keys, so rotate them, even after a scrub. "
          "In MCP configs, put an environment variable instead of the key.")
