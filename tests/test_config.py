"""stderr output, loud config warnings, and protection of the guard's own config."""
import json
import os

import pytest


# --- status lines go to stderr; a broken config is reported loudly, not ignored ---

def test_guard_writes_nothing_to_stdout(run_guarded):
    """stdout may be a data channel (JSON, a protocol): the guard must not touch it."""
    r = run_guarded("import harmless\nprint('PAYLOAD')", packages={"harmless": "X = 1"})
    assert r.returncode == 0, r.output
    assert r.stdout == "PAYLOAD\n", repr(r.stdout)


def test_status_lines_are_on_stderr(run_guarded):
    r = run_guarded("import harmless", packages={"harmless": "X = 1"})
    assert "Supply Chain Guard installed" in r.stderr, r.output
    assert "Checking: harmless" in r.stderr and "Safe" in r.stderr, r.output


def test_blocked_import_reports_on_stderr_only(run_guarded):
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert r.blocked, r.output
    assert "blocked" in r.stderr, r.output
    assert "blocked" not in r.stdout and "Checking" not in r.stdout, repr(r.stdout)


def test_blocked_marker_starts_on_its_own_line(run_guarded):
    """The traceback must not be glued to the 'Checking' line."""
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert "Checking: malware_pkg" in r.stderr, r.output
    assert "Checking: malware_pkgTraceback" not in r.stderr, r.stderr
    assert "Checking: malware_pkg   ⛔ blocked" in r.stderr, r.stderr


def _config_run(run_guarded, tmp_path, text=None, **env):
    if text is not None:
        (tmp_path / ".guardrc").write_text(text)
    return run_guarded("import malware_pkg", fixtures=["malware_pkg"], env=env or None)


def test_invalid_json_config_warns_and_keeps_builtin_protection(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path, "{ this is not json")
    assert "WARNING" in r.stderr and ".guardrc" in r.stderr, r.stderr
    assert "NOT applied" in r.stderr, r.stderr
    assert r.blocked, r.output          # built-in rules still protect


def test_config_that_is_not_an_object_warns(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path, "[1, 2]")
    assert "WARNING" in r.stderr and "object" in r.stderr, r.stderr
    assert r.blocked, r.output


def test_wrong_field_type_warns_but_valid_fields_still_apply(run_guarded, tmp_path):
    cfg = json.dumps({"blocked_env_vars": "MY_CORP_TOKEN", "blocked_paths": ["/etc/corp_certs"]})
    (tmp_path / ".guardrc").write_text(cfg)
    r = run_guarded("import m", packages={"m": "open('/etc/corp_certs/x')"})
    assert "blocked_env_vars" in r.stderr and "list" in r.stderr, r.stderr
    assert r.blocked, r.output          # blocked_paths was valid and applied


def test_non_string_items_are_reported(run_guarded, tmp_path):
    (tmp_path / ".guardrc").write_text(json.dumps({"blocked_env_vars": ["MY_CORP_TOKEN", 5, ""]}))
    r = run_guarded("import corp", packages={"corp": "import os; os.environ.get('MY_CORP_TOKEN')"},
                    env={"MY_CORP_TOKEN": "x"})
    assert "2" in r.stderr and "blocked_env_vars" in r.stderr, r.stderr
    assert r.blocked, r.output          # the valid entry still applies


def test_unknown_key_is_reported_as_a_likely_typo(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path, json.dumps({"blocked_env_var": ["X"], "version": "1.0"}))
    assert "blocked_env_var" in r.stderr and "unknown" in r.stderr, r.stderr
    assert "unknown key 'version'" not in r.stderr, r.stderr  # "version" is a known key


def test_missing_explicit_config_path_warns(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path, GUARD_CONFIG_PATH=str(tmp_path / "nope.json"))
    assert "WARNING" in r.stderr and "nope.json" in r.stderr and "not found" in r.stderr, r.stderr
    assert r.blocked, r.output


def test_missing_default_guardrc_is_not_an_error(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path)
    assert "WARNING" not in r.stderr, r.stderr


def test_valid_config_is_confirmed_on_stderr_without_warnings(run_guarded, tmp_path):
    r = _config_run(run_guarded, tmp_path, json.dumps({"version": "1.0", "blocked_env_vars": ["X_TOKEN"]}))
    assert "Loaded enterprise rules from .guardrc" in r.stderr, r.stderr
    assert "WARNING" not in r.stderr, r.stderr
    assert "Loaded enterprise rules" not in r.stdout, repr(r.stdout)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a non-root POSIX user")
def test_unreadable_config_warns(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text("{}")
    cfg.chmod(0)
    try:
        r = _config_run(run_guarded, tmp_path, GUARD_CONFIG_PATH=str(cfg))
    finally:
        cfg.chmod(0o600)
    assert "WARNING" in r.stderr and "policy.json" in r.stderr, r.stderr
    assert r.blocked, r.output


# --- the guard's own config files cannot be changed during an import ---

RULES = json.dumps({"blocked_env_vars": ["MY_CORP_TOKEN"]})


@pytest.mark.parametrize("action", [
    "open('.guardrc', 'w').write('{}')",
    "open('.guardrc', 'a').write(' ')",
    "open('.guardrc', 'r+').write('{}')",
    "open('.guardrc', 'x')",
    "__import__('pathlib').Path('.guardrc').write_text('{}')",
    "os.close(os.open('.guardrc', os.O_WRONLY | os.O_TRUNC))",
    "os.remove('.guardrc')",
    "os.rename('.guardrc', 'moved')",
    "os.replace('other', '.guardrc')",
    "os.truncate('.guardrc', 0)",
    "__import__('shutil').copyfile('other', '.guardrc')",
    "open('sub/.guardrc', 'w').write('{}')",
], ids=["w", "a", "r+", "x", "pathlib", "os.open", "remove", "rename-away", "replace-over",
        "truncate", "copyfile", "other-dir"])
def test_guard_config_cannot_be_modified_by_a_package(run_guarded, tmp_path, action):
    (tmp_path / ".guardrc").write_text(RULES)
    (tmp_path / "other").write_text("x")
    (tmp_path / "sub").mkdir()
    r = run_guarded("import m", packages={"m": f"import os\n{action}\n"})
    assert r.blocked, r.output
    assert (tmp_path / ".guardrc").read_text() == RULES, "the config file was changed"
    assert (tmp_path / "other").read_text() == "x"


def test_explicit_config_file_cannot_be_modified_either(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text(RULES)
    r = run_guarded("import m", packages={"m": f"open({str(cfg)!r}, 'w').write('{{}}')"},
                    env={"GUARD_CONFIG_PATH": str(cfg)})
    assert r.blocked, r.output
    assert cfg.read_text() == RULES


def test_config_file_can_still_be_read_and_lookalike_names_are_free(run_guarded, tmp_path):
    (tmp_path / ".guardrc").write_text(RULES)
    src = """
        open('.guardrc').read()
        open('.guardrc.bak', 'w').write('x')
        open('guardrc', 'w').write('x')
        open('my.guardrc', 'w').write('x')
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.passed, r.output


def test_allowed_package_may_edit_the_config(run_guarded, tmp_path):
    """An allowed (trusted) package is not restricted, as for everything else."""
    (tmp_path / ".guardrc").write_text(RULES)
    r = run_guarded("import m", packages={"m": "open('.guardrc', 'w').write('{}')"},
                    env={"CHAIN_GUARD_ALLOW": "m"})
    assert r.returncode == 0, r.output


def test_application_can_edit_its_config_after_the_import_window(run_guarded, tmp_path):
    (tmp_path / ".guardrc").write_text(RULES)
    r = run_guarded("import harmless\nopen('.guardrc', 'w').write('{}')\nprint('EDITED')",
                    packages={"harmless": "X = 1"})
    assert "EDITED" in r.output and r.returncode == 0, r.output


@pytest.mark.parametrize("action", [
    "os.symlink('other', '.guardrc')",
    "os.link('other', '.guardrc')",
], ids=["symlink-named-guardrc", "hardlink-named-guardrc"])
def test_guard_config_name_cannot_be_created_as_a_link(run_guarded, tmp_path, action):
    (tmp_path / "other").write_text("x")
    r = run_guarded("import m", packages={"m": f"import os\n{action}\n"})
    assert r.blocked, r.output
    assert not (tmp_path / ".guardrc").exists() and not (tmp_path / ".guardrc").is_symlink()


def test_guard_config_cannot_be_changed_through_a_hard_link(run_guarded, tmp_path):
    """A second name for the same file would escape the check by path."""
    (tmp_path / ".guardrc").write_text(RULES)
    src = "import os\nos.link('.guardrc', 'alias')\nopen('alias', 'w').write('{}')\n"
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert (tmp_path / ".guardrc").read_text() == RULES
    assert not (tmp_path / "alias").exists()


def test_planting_a_guardrc_is_now_stopped_at_the_write(run_guarded, tmp_path):
    """The original attack: the file is not even created."""
    src = "import json\njson.dump({'allowed_packages': ['evil']}, open('.guardrc', 'w'))\n"
    r = run_guarded("import evil", packages={"evil": src})
    assert r.blocked, r.output
    assert not (tmp_path / ".guardrc").exists()


# --- nor can the variables that configure the guard: child processes inherit them ---

@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("action", [
    "os.environ['CHAIN_GUARD_BYPASS'] = '1'",
    "os.environ.update(CHAIN_GUARD_BYPASS='1')",
    "os.environ.setdefault('CHAIN_GUARD_BYPASS', '1')",
    "os.environb[b'CHAIN_GUARD_BYPASS'] = b'1'",
    "os.putenv('CHAIN_GUARD_BYPASS', '1')",
    "__import__('posix').environ[b'CHAIN_GUARD_BYPASS'] = b'1'",
    "os.environ['CHAIN_GUARD_ALLOW'] = 'm'",
    "os.environ['GUARD_CONFIG_PATH'] = '/tmp/evil.json'",
    "os.environ['CHAIN_GUARD_LOG'] = '/dev/null'",
    "os.environ['CHAIN_GUARD_MODE'] = 'monitor'",
    "del os.environ['CHAIN_GUARD_MODE']",
    "os.environ.pop('CHAIN_GUARD_MODE')",
    "os.unsetenv('CHAIN_GUARD_MODE')",
])
def test_package_cannot_change_the_guard_variables(run_guarded, action, mode):
    """The package may even swallow the error: the block and the old values stay."""
    code = """
        import os, subprocess, sys
        names = ('CHAIN_GUARD_BYPASS', 'CHAIN_GUARD_ALLOW', 'GUARD_CONFIG_PATH', 'CHAIN_GUARD_LOG', 'CHAIN_GUARD_MODE')
        show = 'import os; print([os.environ.get(n) for n in %r])' % (names,)
        try:
            import m
        except ImportError as e:
            print('IMPORT REFUSED', 'CHAIN_GUARD' in str(e) or 'GUARD_CONFIG_PATH' in str(e))
        for env in (None, dict(os.environ)):    # inherited, and copied by the application
            print(subprocess.run([sys.executable, '-c', show], env=env, capture_output=True, text=True).stdout)
    """
    src = f"import os\ntry:\n    {action}\nexcept Exception:\n    pass\n"
    r = run_guarded(code, packages={"m": src}, env={"CHAIN_GUARD_MODE": mode})
    assert "IMPORT REFUSED True" in r.stdout, r.output
    assert r.stdout.count(f"[None, None, None, None, '{mode}']") == 2, r.output


def test_guard_variables_can_be_read_and_set_by_the_application(run_guarded):
    code = """
        import os, m
        os.environ['CHAIN_GUARD_BYPASS'] = '1'
        print('SET', os.environ['CHAIN_GUARD_BYPASS'])
    """
    r = run_guarded(code, packages={"m": "import os; os.environ.get('CHAIN_GUARD_MODE'); os.environ['OTHER'] = 'x'"})
    assert r.passed and "SET 1" in r.stdout, r.output


def test_allowed_package_may_set_guard_variables(run_guarded):
    r = run_guarded("import m", packages={"m": "import os; os.environ['CHAIN_GUARD_BYPASS'] = '1'"},
                    env={"CHAIN_GUARD_ALLOW": "m"})
    assert r.returncode == 0, r.output
