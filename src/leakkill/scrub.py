"""Remove secrets from the chat histories that AI coding agents keep on this machine.

Only the chats of Claude Code and Gemini CLI are edited: with those two, real chats were cleaned and then resumed with
every message in place. Codex indexes its chat files by byte position in a database, so an edit from outside breaks
the index. Everything else (other agents, configs, editor databases) is listed for the user to handle.
"""
import glob, json, os, re, shutil, subprocess, sys, tempfile, time

from . import agents

CLAUDE_HISTORY = ("projects", "history.jsonl")  # in ~/.claude, or wherever CLAUDE_CONFIG_DIR points
ACTIVE_SECONDS = 120  # a file changed this recently may belong to a session that is still writing to it
MIN_LENGTH = 8        # replacing every copy of a shorter string would damage ordinary text
CONFIG = "a config or settings file: put an environment variable there instead of the key"
SAVED_COPY = "a copy of your own file, kept so the agent can undo its edits: delete it if you don't need that undo"
DATABASE = "an editor's chat database: delete that chat in the editor"
CODEX = "Codex also keeps its chats in a database: delete this one with `codex delete`"
UNTESTED = "leakkill can't clean this agent's chats yet: delete that chat in the agent"
ACTIVE = "changed in the last 2 minutes: close that agent, then run this again"
OPEN = "open in another program right now: close that agent, then run this again"
UNSAFE = "could not be cleaned safely, so it was not changed: delete that session"


KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]{0,30}PRIVATE KEY-----")
LINE_BREAK = re.compile(r"(?:\\{1,8}r)?\\{1,8}n|\r?\n")  # real, or escaped as in JSON
LINE_NUMBER = re.compile(r"[ \t]*\d+(?:\t|\\{1,8}t|\u2192|\\{1,8}u2192)")  # agents print these before file contents
KEY_LINE = re.compile(r"[A-Za-z0-9+/=]*|(?:Proc-Type|DEK-Info): ?[\w,.-]+")
MAX_KEY = 20_000


def is_history(path, home=None, env=None):
    """Is this a chat file that leakkill knows how to clean?"""
    home = home or os.path.expanduser("~")
    env = os.environ if env is None else env
    claude = [os.path.join(home, ".claude")] + [env[k] for k in ("CLAUDE_CONFIG_DIR",) if env.get(k)]
    roots = [os.path.join(c, name) for c in claude for name in CLAUDE_HISTORY] + [os.path.join(home, ".gemini", "tmp")]
    path = os.path.normcase(os.path.realpath(path))
    links = (os.path.normcase(os.path.realpath(r)) for r in roots)  # a dotfiles setup may link the whole folder
    return any(path == r or path.startswith(r + os.sep) for r in links)


def why_left(shown):
    """Why a finding is not cleaned, in words that say what to do about it."""
    p = shown.replace("\\", "/")
    if ".vscdb#" in p:
        return DATABASE
    if ".sqlite#" in p or re.search(r"/(?:archived_)?sessions/.*rollout-", p):
        return CODEX
    if "/file-history/" in p:
        return SAVED_COPY
    other_chat = p.endswith(".jsonl") or re.search(r"(?i)/(?:session-state|sessions|tasks|conversations)/", p)
    return UNTESTED if other_chat else CONFIG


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


def _redact_private_keys(text):
    """Replace whole private keys. Every line between BEGIN and END must look like key text, so that a key that was
    cut off can't take the user's own words after it along."""
    out, pos = [], 0
    for begin in KEY_BEGIN.finditer(text):
        end = KEY_END.search(text, begin.end(), begin.end() + MAX_KEY)
        if begin.start() < pos or not end:
            continue
        first, *lines = LINE_BREAK.split(text[begin.end():end.start()])
        lines = [LINE_NUMBER.sub("", line, count=1).strip(" \t") for line in lines]
        if first.strip(" \t") or not lines or not all(KEY_LINE.fullmatch(line) for line in lines):
            continue
        out += [text[pos:begin.start()], _marker("Private key block")]
        pos = end.end()
    return "".join(out) + text[pos:]


def redact(text, secrets):
    """Return text with every (kind, secret) replaced, or None if something could not be removed."""
    for kind, secret in secrets:
        if len(secret) < MIN_LENGTH:
            return None
        if kind == "Private key block":  # the finding is only the BEGIN line; the key is what follows it
            text = _redact_private_keys(text)
        else:
            for form in _forms(secret):
                text = text.replace(form, _marker(kind))
        if secret in text:
            return None
    return text


def _same_chat(old, new, secrets, key=""):
    """The conversation is intact: same structure, same names, same ids, and each text lost its secrets and
    nothing else."""
    if type(old) is not type(new):
        return False
    if isinstance(old, dict):
        return list(old) == list(new) and all(_same_chat(old[k], new[k], secrets, k) for k in old)
    if isinstance(old, list):
        return len(old) == len(new) and all(_same_chat(a, b, secrets, key) for a, b in zip(old, new))
    if old == new:
        return True
    # An agent links messages by their ids: changing one would hide part of the chat.
    return isinstance(old, str) and not re.search(r"(?i)(?:id|type|role)$", key) and new == redact(old, secrets)


def _intact(old, new, secrets, jsonl):
    """Compare each JSON document (each line of a .jsonl) before and after the edit."""
    olds, news = (old.split("\n"), new.split("\n")) if jsonl else ([old], [new])
    if len(olds) != len(news):
        return False
    for a, b in zip(olds, news):
        if a == b:
            continue
        try:
            doc = json.loads(a)
        except ValueError:
            continue  # plain text: redact() replaced the secrets there and has nothing else to break
        try:
            if not _same_chat(doc, json.loads(b), secrets):
                return False
        except ValueError:
            return False
    return True


def open_elsewhere(path):
    """Is another program holding this file open? It would go on writing to the old copy, and lose those messages.
    Windows needs no check: it refuses to replace an open file."""
    if sys.platform.startswith("linux"):
        me = f"/proc/{os.getpid()}/"
        for link in glob.iglob("/proc/[0-9]*/fd/*"):
            try:
                if not link.startswith(me) and os.readlink(link) == path:
                    return True
            except OSError:
                pass  # that program ended, or belongs to another user
    elif os.name == "posix" and shutil.which("lsof"):  # macOS ships it
        try:
            return bool(subprocess.run(["lsof", "-t", "--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       timeout=20).stdout.strip())
        except (OSError, subprocess.SubprocessError):
            return True  # can't tell: leave the file alone
    return False


def save_copy(path, folder, home=None):
    """Copy a file into the user's backup folder, readable by them only, and never over an earlier copy."""
    home = home or os.path.expanduser("~")
    rel = os.path.splitdrive(agents._display(path, home))[1].replace("..", "_").lstrip("~/\\")
    dest = os.path.join(folder, rel)
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as out, open(path, "rb") as f:
        shutil.copyfileobj(f, out)


def scrub_file(path, secrets, home=None, backup=None):
    """Rewrite one history file without the secrets. Returns None when done, or the reason it was left as it was."""
    tmp = None
    path = os.path.realpath(path)  # a linked file: clean the real one and keep the link
    try:
        before = os.stat(path)
        if time.time() - before.st_mtime < ACTIVE_SECONDS:
            return ACTIVE
        with open(path, encoding="utf-8", newline="") as f:  # newline="": keep \r\n as it is
            old = f.read()
        jsonl = path.endswith(".jsonl")
        new = redact(old, secrets)
        if new is None or not _intact(old, new, secrets, jsonl):
            return UNSAFE
        # Write a new file next to it and swap it in, so a crash can't leave half a file behind.
        fd, tmp = tempfile.mkstemp(prefix=".leakkill-", suffix=os.path.splitext(path)[1], dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(new)
            f.flush()
            os.fsync(f.fileno())
        gone = {s for _, s in secrets}
        if any(f.secret in gone for f in agents.scan_file(tmp, home)):
            return UNSAFE
        if hasattr(os, "chown") and before.st_uid != os.getuid():  # run with sudo: the file stays the user's
            os.chown(tmp, before.st_uid, before.st_gid)
        os.chmod(tmp, before.st_mode & 0o777)
        os.utime(tmp, ns=(before.st_atime_ns, before.st_mtime_ns))  # agents sort and expire sessions by date
        if backup:
            save_copy(path, backup, home)
        if open_elsewhere(path):
            return OPEN
        now = os.stat(path)
        if (now.st_mtime_ns, now.st_size) != (before.st_mtime_ns, before.st_size):
            return ACTIVE
        os.replace(tmp, path)
        tmp = None
        return None
    except PermissionError:  # Windows: another program has it open
        return OPEN if os.name == "nt" else UNSAFE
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
            if path and is_history(path, home):
                clean.setdefault(path, []).append(it)
                continue
            named = leave.setdefault(shown.split("#")[0], (why_left(shown), []))[1]
            if it not in named:  # one database can hold it in several tables
                named.append(it)
    return clean, leave
