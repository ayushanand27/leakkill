"""Remove secrets from the chat histories that AI coding agents keep on this machine.

Only histories are edited. A config file may need its key to work, and an editor's chat database can't be changed
safely while the editor runs, so both are left alone and listed for the user to handle.
"""
import json, os, re, tempfile, time

from . import agents

# Folders that hold only past conversations (any .jsonl file counts too). Everything else is left alone.
HISTORY_DIRS = (
    ".claude/projects", ".claude/todos", ".codex/sessions", ".codex/archived_sessions",
    ".gemini/tmp", ".copilot/session-state", ".copilot/history-session-state", ".continue/sessions",
    "saoudrizwan.claude-dev/tasks", "rooveterinaryinc.roo-cline/tasks", "zed/conversations",
)
ACTIVE_SECONDS = 120  # a file changed this recently may belong to a session that is still writing to it
MIN_LENGTH = 8        # replacing every copy of a shorter string would damage ordinary text
CONFIG = "a config or settings file: put an environment variable there instead of the key"
SAVED_COPY = "a copy of your own file, kept so the agent can undo its edits: delete it if you don't need that undo"
DATABASE = "an editor's chat database: delete that chat in the editor"
ACTIVE = "changed in the last 2 minutes: close that agent, then run this again"
UNSAFE = "could not be cleaned safely, so it was not changed: delete that session"


def is_history(path):
    p = path.replace("\\", "/").lower()
    return p.endswith(".jsonl") or any(f"/{d}/" in p for d in HISTORY_DIRS)


def real_paths(home=None):
    """{path as shown in findings: path on disk} for every agent file."""
    home = home or os.path.expanduser("~")
    return {agents._display(f, home): f for _, p in agents.places(home) for f in agents._files(p)}


def _forms(secret):
    """How a secret can be written in a file: as it is, or inside JSON (`&` may be `\\u0026`), or JSON inside JSON."""
    forms = {secret}
    for _ in range(2):
        for f in list(forms):
            for ascii_only in (True, False):
                esc = json.dumps(f, ensure_ascii=ascii_only)[1:-1]
                forms |= {esc, esc.replace("/", "\\/"),
                          esc.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")}
    return sorted(forms, key=len, reverse=True)  # longest first, so no half-escaped piece is left behind


def _marker(kind):
    return f"[REDACTED by leakkill: {kind}]"


def redact(text, secrets, jsonl=False):
    """Return text with every (kind, secret) replaced, or None if something could not be removed."""
    for kind, secret in secrets:
        if len(secret) < MIN_LENGTH:
            return None
        if kind == "Private key block":  # the finding is only the BEGIN line; the key is what follows it
            any_char = "." if jsonl else r"[\s\S]"
            text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----" + any_char + r"{0,20000}?-----END [A-Z ]*PRIVATE KEY-----",
                          _marker(kind), text)
        else:
            for form in _forms(secret):
                text = text.replace(form, _marker(kind))
        if secret in text:
            return None
    return text


def _valid_json(text, jsonl):
    """For each JSON document in text: does it parse? Must be the same before and after an edit."""
    ok = []
    for doc in (text.split("\n") if jsonl else [text]):
        try:
            json.loads(doc)
            ok.append(True)
        except ValueError:
            ok.append(False)
    return ok


def scrub_file(path, secrets, home=None):
    """Rewrite one history file without the secrets. Returns None when done, or the reason it was left as it was."""
    tmp = None
    try:
        before = os.stat(path)
        if time.time() - before.st_mtime < ACTIVE_SECONDS:
            return ACTIVE
        with open(path, encoding="utf-8", newline="") as f:  # newline="": keep \r\n as it is
            old = f.read()
        jsonl = path.endswith(".jsonl")
        new = redact(old, secrets, jsonl)
        if new is None or _valid_json(old, jsonl) != _valid_json(new, jsonl):
            return UNSAFE
        # Write a new file next to it and swap it in, so a crash can't leave half a file behind.
        fd, tmp = tempfile.mkstemp(prefix=".leakkill-", suffix=os.path.splitext(path)[1], dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        gone = {s for _, s in secrets}
        if any(f.secret in gone for f in agents.scan_file(tmp, home)):
            return UNSAFE
        os.chmod(tmp, before.st_mode & 0o777)
        os.utime(tmp, ns=(before.st_atime_ns, before.st_mtime_ns))  # agents sort and expire sessions by date
        now = os.stat(path)
        if (now.st_mtime_ns, now.st_size) != (before.st_mtime_ns, before.st_size):
            return ACTIVE
        os.replace(tmp, path)
        tmp = None
        return None
    except (OSError, UnicodeDecodeError):
        return UNSAFE
    finally:
        if tmp:
            os.unlink(tmp)


def plan(items, home=None):
    """Split the files that hold these items into ({path on disk: [item]}, {shown path: (reason, [item])})."""
    real = real_paths(home)
    clean, leave = {}, {}
    for it in items:
        for shown in dict.fromkeys(f.path for f in it.findings):
            path = real.get(shown)
            if path and is_history(path):
                clean.setdefault(path, []).append(it)
            else:
                reason = (DATABASE if ".vscdb#" in shown else
                          SAVED_COPY if "/file-history/" in shown.replace("\\", "/") else CONFIG)
                leave.setdefault(shown.split("#")[0], (reason, []))[1].append(it)
    return clean, leave
