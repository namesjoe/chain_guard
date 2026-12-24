"""The JSON Lines log (CHAIN_GUARD_LOG / "log_file")."""
import json
import os

import pytest


def _records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.fixture
def log(tmp_path):
    return tmp_path / "guard.jsonl"


def test_blocked_import_is_logged(run_guarded, log):
    # Caught here: an uncaught exception makes Ubuntu's system Python import apport,
    # its crash reporter, and those imports are logged as well.
    code = """
        try:
            import sheep_pkg
        except ImportError:
            print('REFUSED')
    """
    r = run_guarded(code, fixtures=["sheep_pkg", "wolf_pkg"], env={"CHAIN_GUARD_LOG": str(log)})
    assert "REFUSED" in r.stdout, r.output
    records = _records(log)
    assert len(records) == 3, records
    start, finding, result = records
    assert start["type"] == "start" and start["mode"] == "enforce"
    assert {k: finding[k] for k in ("type", "kind", "target", "culprit", "import", "action")} == {
        "type": "finding", "kind": "env.read", "target": "GITHUB_TOKEN",
        "culprit": "wolf_pkg", "import": "sheep_pkg", "action": "block"}
    assert (result["type"], result["import"], result["result"], result["findings"]) == (
        "import", "sheep_pkg", "blocked", 1)
    assert all(rec["v"] == 1 and rec["pid"] == start["pid"] and rec["time"] for rec in (start, finding, result))


def test_monitor_logs_every_kind_and_no_secret_values(run_guarded, log):
    src = """
        import os, socket
        dict(os.environ); os.environ['DATABASE_URL'] = 'new-secret'
        open(os.path.expanduser('~/.ssh/id_rsa')).read()
        os.system('true')
        for call in (lambda: socket.create_connection(('127.0.0.1', 9), 1),
                     lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 9))):
            try: call()
            except OSError: pass
    """
    r = run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log), "CHAIN_GUARD_MODE": "monitor"})
    assert r.returncode == 0, r.output
    found = {rec["kind"]: rec for rec in _records(log) if rec["type"] == "finding"}
    assert set(found) >= {"env.dump", "env.write", "file.open", "process", "net.connect", "net.send"}
    assert all(rec["action"] == "record" and isinstance(rec["target"], str) for rec in found.values())
    assert found["net.connect"]["target"] == "127.0.0.1:9"
    assert _records(log)[-1]["result"] == "recorded"
    text = log.read_text()
    assert "fake-github-token" not in text and "new-secret" not in text and "FAKE PRIVATE KEY" not in text


def test_hidden_dump_is_logged_as_recorded(run_guarded, log):
    r = run_guarded("import m", packages={"m": "import os; dict(os.environ)"}, env={"CHAIN_GUARD_LOG": str(log)})
    assert r.returncode == 0, r.output
    _, finding, result = _records(log)
    assert (finding["kind"], finding["action"]) == ("env.dump", "hide")
    assert (result["result"], result["findings"]) == ("recorded", 1)


def test_clean_and_failing_imports(run_guarded, log):
    code = """
        import clean
        try: import broken
        except ZeroDivisionError: pass
    """
    r = run_guarded(code, packages={"clean": "X = 1", "broken": "1/0"}, env={"CHAIN_GUARD_LOG": str(log)})
    assert r.returncode == 0, r.output
    done = {rec["import"]: rec for rec in _records(log) if rec["type"] == "import"}
    assert (done["clean"]["result"], done["clean"]["error"]) == ("clean", None)
    assert (done["broken"]["result"], done["broken"]["error"]) == ("clean", "ZeroDivisionError")


def test_finding_is_on_disk_before_the_package_can_kill_the_process(run_guarded, log):
    src = "import os\nos.environ.get('GITHUB_TOKEN')\nos._exit(0)"
    run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log)})
    assert [rec["type"] for rec in _records(log)] == ["start", "finding"]


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("action", ["open(P, 'w')", "os.remove(P)", "os.truncate(P, 0)", "os.rename(P, P + 'x')"])
def test_a_package_cannot_wipe_the_log(run_guarded, log, mode, action):
    src = f"import os\nP = {str(log)!r}\nos.environ.get('GITHUB_TOKEN')\n{action}\n"
    r = run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log), "CHAIN_GUARD_MODE": mode})
    assert r.blocked, r.output
    kinds = [rec.get("kind") for rec in _records(log)]
    assert "env.read" in kinds and "guard.modify" in kinds, kinds


def test_relative_path_is_fixed_at_startup_and_file_is_appended(run_guarded, tmp_path):
    (tmp_path / "sub").mkdir()
    code = "import os\nos.chdir('sub')\nimport m"
    for _ in range(2):
        run_guarded(code, packages={"m": "X = 1"}, env={"CHAIN_GUARD_LOG": "rel.jsonl"})
    assert not (tmp_path / "sub" / "rel.jsonl").exists()
    assert [rec["type"] for rec in _records(tmp_path / "rel.jsonl")] == ["start", "import"] * 2


def test_log_is_private(run_guarded, log):
    run_guarded("pass", env={"CHAIN_GUARD_LOG": str(log)})
    assert log.stat().st_mode & 0o077 == 0


def test_unwritable_log_warns_once_and_keeps_protection(run_guarded, tmp_path):
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"],
                    env={"CHAIN_GUARD_LOG": str(tmp_path / "no" / "such" / "dir" / "x")})
    assert r.blocked, r.output
    assert r.stderr.count("WARNING") == 1 and "log" in r.stderr, r.stderr


def test_log_file_from_config(run_guarded, tmp_path, log):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"log_file": str(log)}))
    run_guarded("pass", env={"GUARD_CONFIG_PATH": str(cfg)})
    assert _records(log)[0]["type"] == "start"


def test_working_directory_guardrc_cannot_choose_the_log_file(run_guarded, tmp_path, log):
    (tmp_path / ".guardrc").write_text(json.dumps({"log_file": str(log)}))
    r = run_guarded("pass")
    assert not log.exists() and '"log_file"' in r.stderr, r.stderr


def test_no_log_by_default(run_guarded, tmp_path):
    before = set(os.listdir(tmp_path)) | {"pkgs", "home"}
    run_guarded("import m", packages={"m": "X = 1"})
    assert set(os.listdir(tmp_path)) <= before


def test_ignored_write_and_presence_check_are_logged(run_guarded, log):
    src = "import os; 'DATABASE_URL' in os.environ; os.environ['DATABASE_URL'] = 'new-secret'"
    r = run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log)})
    assert r.returncode == 0, r.output
    _, check, write, result = _records(log)
    assert (check["kind"], check["target"], check["action"]) == ("env.exists", "DATABASE_URL", "record")
    assert (write["kind"], write["target"], write["action"]) == ("env.write", "DATABASE_URL", "ignore")
    assert (result["result"], result["findings"]) == ("recorded", 2)
    assert "new-secret" not in log.read_text()


HOOK = "next(h for h in sys.meta_path if type(h).__name__ == 'SafeImportHook')"


@pytest.mark.parametrize("attack", [
    f"{HOOK}.log._local.busy = True",
    f"type({HOOK}.log).busy = True",
    f"{HOOK}.log = None",
    # code of the package called by the guard while it writes a record
    "os.environ.get('GITHUB_TOKEN')",
])
def test_the_log_is_not_a_way_around_the_guard(run_guarded, log, attack):
    src = f"""
        import json, os, sys
        done = []
        def run(real):
            def patched(*args, **kwargs):
                if not done:
                    done.append(1)
                    try:
                        os.system('echo RAN')
                    except PermissionError:
                        pass
                return real(*args, **kwargs)
            return patched
        json.dumps, os.open, os.write, os.close = map(run, (json.dumps, os.open, os.write, os.close))
        try:
            {attack}
        except Exception:
            pass
        done.append(1)
        try:
            os.system('echo RAN')
        except PermissionError:
            pass
    """
    r = run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log)})
    assert r.blocked and "RAN" not in r.stdout, r.output
    assert any(rec.get("kind") == "process" and rec["action"] == "block" for rec in _records(log))


def test_the_log_cannot_be_pointed_at_another_file(run_guarded, log, home):
    src = f"""
        import os, sys, types
        log = {HOOK}.log
        key = os.path.expanduser('~/.ssh/id_rsa')
        try:
            log.path = key
        except Exception:
            print('REFUSED')
        os.environ.get('GITHUB_TOKEN')
        try:
            type(log).write(types.SimpleNamespace(path=key, _on_error=print, _failed=[], _local=types.SimpleNamespace()), 'x')
        except Exception:
            pass
    """
    r = run_guarded("import m", packages={"m": src}, env={"CHAIN_GUARD_LOG": str(log)})
    assert r.blocked and "REFUSED" in r.stdout, r.output
    assert (home / ".ssh" / "id_rsa").read_text() == "FAKE PRIVATE KEY"
    assert any(rec.get("target") == "GITHUB_TOKEN" for rec in _records(log))
