import json, os, time

import pytest

from leakkill import agents, scrub
from leakkill.cli import main

GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
URL = "postgres://app:Zx8&Lm3Vb9Nc4Rt@db.internal-host.io"
KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "Qx7" * 40 + "\n-----END RSA PRIVATE KEY-----"
OLD = time.time() - 3600


def put(path, text, mtime=OLD):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    os.utime(path, (mtime, mtime))
    return path


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    for var in ("APPDATA", *agents.ENV_HOMES):
        monkeypatch.delenv(var, raising=False)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return h


def transcript(home, *messages, mtime=OLD, name="s.jsonl"):
    text = "".join(json.dumps({"type": "user", "message": {"content": m}}) + "\n" for m in messages)
    return put(home / ".claude" / "projects" / "-work" / name, text, mtime)


def test_dry_run_changes_nothing_and_says_revoke_first(home, capsys):
    p = transcript(home, f"token {GH}")
    before = p.read_bytes()
    assert main(["scrub"]) == 1
    out = capsys.readouterr().out
    assert p.read_bytes() == before
    assert "Would remove" in out and "leakkill revoke --agents" in out and GH not in out


def test_yes_removes_every_copy_and_keeps_the_rest(home, capsys):
    p = transcript(home, "hello", f'export GH="{GH}"\nand again {GH}', "bye")
    mode = p.stat().st_mode
    assert main(["scrub", "--yes"]) == 0
    rows = [json.loads(line) for line in p.read_text().splitlines()]
    assert [r["message"]["content"] for r in rows][::2] == ["hello", "bye"]
    assert GH not in p.read_text() and rows[1]["message"]["content"].count("REDACTED by leakkill: GitHub token") == 2
    assert abs(p.stat().st_mtime - OLD) < 2 and p.stat().st_mode == mode  # agents sort sessions by date
    assert [f.name for f in p.parent.iterdir()] == ["s.jsonl"]  # no temporary file left
    assert "CLEANED" in capsys.readouterr().out
    assert main(["scan", "--agents"]) == 0


@pytest.mark.parametrize("escape", [
    lambda s: json.dumps(s)[1:-1],
    lambda s: json.dumps(s)[1:-1].replace("/", "\\/"),
    lambda s: json.dumps(s)[1:-1].replace("&", "\\u0026"),
])
def test_every_way_json_can_write_the_secret(home, escape):
    p = put(home / ".gemini" / "tmp" / "p" / "chats" / "r.jsonl", '{"text": "db ' + escape(URL) + ' ok"}\n')
    assert main(["scrub", "--yes"]) == 0
    assert json.loads(p.read_text())["text"] == "db [REDACTED by leakkill: Credentials in URL] ok"


def test_json_inside_json(home):
    p = transcript(home, json.dumps({"stdout": json.dumps({"url": URL})}))
    assert main(["scrub", "--yes"]) == 0
    assert "Zx8" not in p.read_text()


def test_whole_private_key_goes_not_just_its_first_line(home):
    p = transcript(home, f"cat id_rsa\n{KEY}\ndone")
    assert main(["scrub", "--yes"]) == 0
    text = json.loads(p.read_text())["message"]["content"]
    assert "Qx7" not in text and text.startswith("cat id_rsa") and text.endswith("done")


def test_cut_off_private_key_is_reported_not_half_cleaned(home, capsys):
    p = transcript(home, KEY.split("-----END")[0])
    before = p.read_bytes()
    assert main(["scrub", "--yes"]) == 1
    assert p.read_bytes() == before and scrub.UNSAFE in capsys.readouterr().out


def test_configs_databases_and_undo_copies_are_left_alone(home, capsys):
    cfg = put(home / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": GH}}}}))
    undo = put(home / ".claude" / "file-history" / "x" / "env@v1", f"GITHUB_TOKEN={GH}\n")
    assert main(["scrub", "--yes"]) == 1
    out = capsys.readouterr().out
    assert GH in cfg.read_text() and GH in undo.read_text()
    assert scrub.CONFIG in out and scrub.SAVED_COPY in out and "CLEANED" not in out


def test_a_session_still_being_written_is_not_touched(home, capsys):
    p = transcript(home, f"token {GH}", mtime=time.time())
    assert main(["scrub", "--yes"]) == 1
    assert GH in p.read_text() and scrub.ACTIVE in capsys.readouterr().out


def test_file_that_changes_during_the_rewrite_is_not_overwritten(home, monkeypatch):
    p = transcript(home, f"token {GH}")
    real = scrub.redact

    def slow(text, secrets):
        with open(p, "a") as f:
            f.write('{"new": "line"}\n')
        return real(text, secrets)
    monkeypatch.setattr(scrub, "redact", slow)
    assert scrub.scrub_file(str(p), [("GitHub token", GH)]) == scrub.ACTIVE
    assert '{"new": "line"}' in p.read_text() and [f.name for f in p.parent.iterdir()] == ["s.jsonl"]


def test_windows_line_endings_survive(home):
    p = put(home / ".claude" / "history.jsonl", '{"a": 1}\r\n{"display": "' + GH + '"}\r\n')
    assert main(["scrub", "--yes"]) == 0
    assert p.read_bytes().count(b"\r\n") == 2 and GH.encode() not in p.read_bytes()


def test_only_cleans_the_ids_you_pick(home):
    slack = "xox" + "b-1234567890-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
    p = transcript(home, f"a {GH}", f"b {slack}")
    ids = {i.secret: i.n for i in __import__("leakkill.cli", fromlist=["cli"]).collect(
        __import__("argparse").Namespace(agents=True, exclude_tests=False, baseline=None))}
    assert main(["scrub", "--yes", "--only", str(ids[slack])]) == 0
    assert GH in p.read_text() and slack not in p.read_text()


def test_short_values_are_never_replaced():
    assert scrub.redact("the pass is pass", [("High-entropy secret", "pass")]) is None


def test_clean_messages_say_what_was_checked(home, tmp_path, capsys):
    assert main(["scan"]) == 0
    assert "Nothing to check: no files" in capsys.readouterr().out
    (tmp_path / "work" / "a.py").write_text("x = 1\n")
    assert main(["scan"]) == 0
    assert "no secrets in 1 file." in capsys.readouterr().out
    assert main(["scan", "--agents"]) == 0
    assert "no AI coding agent has stored files" in capsys.readouterr().out
    transcript(home, "nothing here")
    assert main(["scan", "--agents"]) == 0
    assert "Clean: no secrets in those files." in capsys.readouterr().out


# ---------------------------------------------------------------- nothing but the key may go missing
def test_cut_off_key_never_takes_the_text_after_it(home):
    p = transcript(home, KEY.split("Qx7")[0] + "\nthe user's own words\n" + KEY)
    before = p.read_bytes()
    assert main(["scrub", "--yes"]) == 1
    assert p.read_bytes() == before


@pytest.mark.parametrize("shown", [
    KEY, KEY.replace("\n", "\r\n"),
    KEY.replace("-----\nMII", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\nMII"),
    "\n".join(f"{n:>6}\t{line}" for n, line in enumerate(KEY.split("\n"), 1)),
    "\n".join(f"{n:>6}\u2192{line}" for n, line in enumerate(KEY.split("\n"), 1)),
])
def test_private_keys_as_agents_show_them(home, shown):
    p = transcript(home, "before\n" + shown + "\nafter")
    assert main(["scrub", "--yes"]) == 0
    text = json.loads(p.read_text(encoding="utf-8"))["message"]["content"]
    assert "Qx7" not in text and text.startswith("before\n") and text.endswith("\nafter")


def test_a_file_another_program_holds_open_is_left_alone(home, capsys):
    """An idle agent keeps its session open; after a swap its next messages would go to a deleted file."""
    import subprocess, sys
    p = transcript(home, f"token {GH}")
    agent = subprocess.Popen([sys.executable, "-c", "import sys; f = open(sys.argv[1], 'a'); print('ok', flush=True); "
                              "sys.stdin.readline(); f.write('later message\\n'); f.close()", str(p)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    agent.stdout.readline()
    assert main(["scrub", "--yes"]) == 1
    agent.communicate(b"\n")
    text = p.read_text()
    assert "later message" in text and GH in text and scrub.OPEN in capsys.readouterr().out
    assert [f.name for f in p.parent.iterdir()] == ["s.jsonl"]


def test_ids_that_link_messages_are_never_replaced(home):
    i = "Zk3x9Qw7Lm2Vb8Nc4Rt6"
    p = put(home / ".claude" / "projects" / "p" / "s.jsonl",
            json.dumps({"uuid": i, "token": i}) + "\n" + json.dumps({"parentUuid": i}) + "\n")
    before = p.read_bytes()
    assert scrub.scrub_file(str(p), [("High-entropy secret", i)]) == scrub.UNSAFE
    assert p.read_bytes() == before


def test_a_linked_history_stays_a_link(home):
    real = put(home / "dotfiles" / "h.jsonl", json.dumps({"display": GH}) + "\n")
    link = home / ".claude" / "history.jsonl"
    link.parent.mkdir()
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("this Windows user may not create links")
    assert main(["scrub", "--yes"]) == 0
    assert link.is_symlink() and GH not in real.read_text()


def test_everything_except_the_key_is_kept(home):
    """Compare the whole chat, message by message."""
    said = ["h\u00e9llo \U0001f600", 'quotes " and \\ back\\slashes', "tabs\t\nlines", "", "x" * 5000, f"key {GH} end"]
    p = transcript(home, *said)
    assert main(["scrub", "--yes"]) == 0
    now = [json.loads(line)["message"]["content"] for line in p.read_text(encoding="utf-8").splitlines()]
    assert now == [m.replace(GH, "[REDACTED by leakkill: GitHub token]") for m in said]


def test_checks_catch_lost_moved_and_renamed_text():
    gone, mark = [("GitHub token", GH)], scrub._marker("GitHub token")
    same = lambda old, new: scrub._same_chat(old, new, gone)
    assert same({"m": [f"a {GH} b"]}, {"m": [f"a {mark} b"]})
    assert not same(f"a {GH} b {GH} c", f"a {mark} c")          # words between two keys are gone
    assert not same(f"a {GH}", f"{mark} a") and not same("a", "b") and not same({"n": 1}, {"n": 2})
    assert not same({GH: 1}, {mark: 1}) and not same([1, 2], [1]) and not same("1", 1)
    assert not scrub._intact('{"a": 1}\n{"b": "x"}', '{"b": "x"}', gone, True)  # a message is gone
    assert not scrub._intact('{"b": "x"}', '{"b": "x"', gone, True)              # no longer JSON


def test_hostile_private_key_text_is_fast():
    begin, start = "-----BEGIN RSA PRIVATE KEY-----", time.time()
    for filler in ("\n" * 50000, "\\n" * 50000, "1\t" * 50000, "\n1\t1" * 20000, "\n 11111111111111111" * 5000,
                   "A" * 100000, " " * 100000, (begin + "\n") * 3000):
        scrub.redact(begin + filler, [("Private key block", begin)])
    assert time.time() - start < 5


def test_backup_keeps_the_old_files_private(home, tmp_path):
    p = transcript(home, f"token {GH}")
    before = p.read_bytes()
    folder = tmp_path / "keep"
    assert main(["scrub", "--yes", "--backup", str(folder)]) == 0
    copies = [f for f in folder.rglob("*") if f.is_file()]
    assert len(copies) == 1 and copies[0].read_bytes() == before and GH not in p.read_text()
    if os.name == "posix":
        assert copies[0].stat().st_mode & 0o077 == 0
    transcript(home, f"new token {GH}")
    assert main(["scrub", "--yes", "--backup", str(folder)]) == 1  # never overwrites an earlier copy...
    assert copies[0].read_bytes() == before and GH in p.read_text()  # ...and changes nothing without one


# ---------------------------------------------------------------- agents that leakkill doesn't clean
def codex_home(home):
    import sqlite3
    chat = put(home / ".codex" / "sessions" / "2026" / "12" / "28" / "rollout-1.jsonl", json.dumps({"text": GH}) + "\n")
    db = home / ".codex" / "thread_history_1.sqlite"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE thread_items (id TEXT PRIMARY KEY, item_json TEXT) WITHOUT ROWID")
    con.execute("CREATE TABLE threads (id INTEGER, title TEXT, raw BLOB, n INTEGER)")
    con.execute("INSERT INTO thread_items VALUES ('a', ?)", (json.dumps({"content": f'"{GH}"'}),))
    con.execute("INSERT INTO threads VALUES (1, 'plain title', ?, 5)", (f"GH={GH}".encode(),))
    con.commit()
    return chat, con


def test_codex_databases_are_scanned_and_codex_chats_left_to_codex(home, capsys):
    """Codex 0.180 copies chats to a database and indexes the file by byte position (checked with the real CLI)."""
    chat, con = codex_home(home)  # still open: the rows are only in the -wal file, as with a running Codex
    before = chat.read_bytes()
    found = {f.path.rsplit("#")[-1] for f in agents.scan_agents(quiet=True) if "sqlite" in f.path}
    assert found == {"thread_items", "threads"}
    assert main(["scrub", "--yes"]) == 1
    out = capsys.readouterr().out
    assert chat.read_bytes() == before and "CLEANED" not in out and out.count(scrub.CODEX) == 2
    con.close()
    chat.unlink()
    assert main(["scan", "--agents"]) == 1  # no "Clean" while the database still holds the key


def test_chats_of_agents_not_tested_yet_are_left_alone(home, capsys):
    p = put(home / ".copilot" / "session-state" / "x" / "events.jsonl", json.dumps({"text": GH}) + "\n")
    before = p.read_bytes()
    assert main(["scrub", "--yes"]) == 1
    assert p.read_bytes() == before and scrub.UNTESTED in capsys.readouterr().out


def test_claude_config_dir_and_its_config_backups(home, tmp_path, monkeypatch, capsys):
    other = tmp_path / "claude-home"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))
    p = put(other / "projects" / "p" / "s.jsonl", json.dumps({"m": GH}) + "\n")
    old = put(home / ".claude" / "backups" / ".claude.json.backup.1798466733979", json.dumps({"env": {"T": GH}}))
    assert main(["scrub", "--yes"]) == 1
    assert GH not in p.read_text() and GH in old.read_text() and scrub.CONFIG in capsys.readouterr().out
