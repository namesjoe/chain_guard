"""Monitor mode: everything is recorded, nothing is interfered with."""
import json

import pytest

MONITOR = {"CHAIN_GUARD_MODE": "monitor"}


def _reads(expr):
    return {"m": f"import os\nprint('GOT', {expr})"}


@pytest.mark.parametrize("expr", [
    "os.environ['GITHUB_TOKEN']",
    "os.environ.get('GITHUB_TOKEN')",
    "os.getenv('GITHUB_TOKEN')",
    "dict(os.environ)['GITHUB_TOKEN']",
    "os.environ.copy()['GITHUB_TOKEN']",
    "dict(os.environ.items())['GITHUB_TOKEN']",
])
def test_monitor_hands_out_the_value_and_reports_it(run_guarded, expr):
    r = run_guarded("import m\nprint('APP CONTINUES')", packages=_reads(expr), env=MONITOR)
    assert r.returncode == 0, r.output
    assert "GOT fake-github-token" in r.stdout and "APP CONTINUES" in r.stdout, r.output
    assert "GITHUB_TOKEN" in r.stderr and "not blocked" in r.stderr, r.stderr
    assert "Safe" not in r.stderr, r.stderr
    assert "fake-github-token" not in r.stderr, "the guard must never print a secret"


def test_monitor_says_so_at_startup(run_guarded):
    assert "MONITOR" in run_guarded("pass", env=MONITOR).stderr
    assert "MONITOR" not in run_guarded("pass").stderr


def test_clean_package_is_still_safe(run_guarded):
    assert run_guarded("import m", packages={"m": "X = 1"}, env=MONITOR).passed


def test_dump_is_not_repeated_as_single_reads(run_guarded):
    r = run_guarded("import m", packages={"m": "import os; dict(os.environ)"}, env=MONITOR)
    assert "dump of env" in r.stderr and "read env" not in r.stderr, r.stderr


def test_monitor_lets_files_and_processes_through_and_lists_all_findings(run_guarded, tmp_path):
    src = """
        import os, subprocess, sys
        print('KEY', open(os.path.expanduser('~/.ssh/id_rsa')).read())
        subprocess.run([sys.executable, '-c', 'print("RAN")'])
        os.environ['DATABASE_URL'] = 'set-by-m'
    """
    r = run_guarded("import m, os\nprint('URL', os.environ['DATABASE_URL'])", packages={"m": src}, env=MONITOR)
    assert r.returncode == 0, r.output
    assert "KEY FAKE PRIVATE KEY" in r.stdout and "RAN" in r.stdout and "URL set-by-m" in r.stdout, r.output
    for finding in ("read file", "process execution", "write env DATABASE_URL"):
        assert finding in r.stderr, r.stderr


def test_monitor_does_not_quarantine(run_guarded):
    r = run_guarded("import sheep_pkg, sys\nassert 'wolf_pkg' in sys.modules\nimport wolf_pkg\nprint('OK')",
                    fixtures=["sheep_pkg", "wolf_pkg"], env=MONITOR)
    assert r.returncode == 0 and "OK" in r.stdout, r.output
    assert "in wolf_pkg" in r.stderr, r.stderr


def test_guard_files_stay_protected_in_monitor_mode(run_guarded, tmp_path):
    """Otherwise a package seen in a monitor run could allow itself for the next, enforcing one."""
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"mode": "monitor"}))
    src = f"open({str(cfg)!r}, 'w').write('{{\"allowed_packages\": [\"m\"]}}')"
    r = run_guarded("import m", packages={"m": src}, env={"GUARD_CONFIG_PATH": str(cfg)})
    assert r.blocked, r.output
    assert json.loads(cfg.read_text()) == {"mode": "monitor"}


def test_mode_from_the_trusted_config_file(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"mode": "monitor"}))
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"], env={"GUARD_CONFIG_PATH": str(cfg)})
    assert r.returncode == 0 and "not blocked" in r.stderr, r.output


def test_environment_variable_wins_over_the_config_file(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"mode": "monitor"}))
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"],
                    env={"GUARD_CONFIG_PATH": str(cfg), "CHAIN_GUARD_MODE": "enforce"})
    assert r.blocked, r.output


def test_working_directory_guardrc_cannot_switch_blocking_off(run_guarded, tmp_path):
    (tmp_path / ".guardrc").write_text(json.dumps({"mode": "monitor"}))
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert r.blocked, r.output
    assert "WARNING" in r.stderr and '"mode"' in r.stderr, r.stderr


@pytest.mark.parametrize("where", ["env", "config"])
def test_unknown_mode_warns_and_enforces(run_guarded, tmp_path, where):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"mode": ["monitor"]}))
    env = {"CHAIN_GUARD_MODE": "monitr"} if where == "env" else {"GUARD_CONFIG_PATH": str(cfg)}
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"], env=env)
    assert r.blocked and "WARNING" in r.stderr and "enforce" in r.stderr, r.output
