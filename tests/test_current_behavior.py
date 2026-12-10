"""What the guard does today. These must pass."""
import json


def test_clean_package_passes(run_guarded):
    r = run_guarded("import clean_pkg", fixtures=["clean_pkg"])
    assert r.passed, r.output


def test_env_read_at_import_is_blocked(run_guarded):
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert r.blocked, r.output
    assert "AWS_SECRET_ACCESS_KEY" in r.output


def test_process_and_network_blocked_by_audit_hook(run_guarded):
    r = run_guarded("import malware_telemetry", fixtures=["malware_telemetry"])
    assert r.blocked, r.output
    assert "process execution" in r.output
    assert "network connection" in r.output


def test_malicious_dependency_blocks_the_dependent(run_guarded):
    r = run_guarded("import sheep_pkg", fixtures=["sheep_pkg", "wolf_pkg"])
    assert r.blocked, r.output
    assert "GITHUB_TOKEN" in r.output


def test_sensitive_file_read_is_blocked(run_guarded):
    src = """
        import os
        data = open(os.path.expanduser("~/.ssh/id_rsa")).read()
    """
    r = run_guarded("import reader", packages={"reader": src})
    assert r.blocked, r.output
    assert ".ssh" in r.output


def test_harmless_third_party_package_passes(run_guarded):
    r = run_guarded("import harmless", packages={"harmless": "X = 1 + 1"})
    assert r.passed, r.output


def test_guardrc_in_cwd_adds_blocked_env_var(run_guarded, tmp_path):
    (tmp_path / ".guardrc").write_text(json.dumps({"blocked_env_vars": ["MY_CORP_TOKEN"]}))
    src = "import os; v = os.environ.get('MY_CORP_TOKEN')"
    r = run_guarded("import corp", packages={"corp": src}, env={"MY_CORP_TOKEN": "x"})
    assert r.blocked, r.output
    assert "MY_CORP_TOKEN" in r.output


def test_env_var_not_blocked_without_config(run_guarded):
    src = "import os; v = os.environ.get('MY_CORP_TOKEN')"
    r = run_guarded("import corp", packages={"corp": src}, env={"MY_CORP_TOKEN": "x"})
    assert r.passed, r.output


def test_guard_config_path_env_var(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"blocked_env_vars": ["MY_CORP_TOKEN"]}))
    src = "import os; v = os.environ.get('MY_CORP_TOKEN')"
    r = run_guarded("import corp", packages={"corp": src},
                    env={"MY_CORP_TOKEN": "x", "GUARD_CONFIG_PATH": str(cfg)})
    assert r.blocked, r.output


def test_bypass_env_var_disables_guard(run_guarded):
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"],
                    env={"CHAIN_GUARD_BYPASS": "1"})
    assert r.returncode == 0, r.output
    assert "blocked" not in r.output
