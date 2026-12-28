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
    p = put(home / ".codex" / "sessions" / "r.jsonl", '{"text": "db ' + escape(URL) + ' ok"}\n')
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

    def slow(text, secrets, jsonl):
        with open(p, "a") as f:
            f.write('{"new": "line"}\n')
        return real(text, secrets, jsonl)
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
