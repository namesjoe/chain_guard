"""Per-package allowlist: CHAIN_GUARD_ALLOW and "allowed_packages"."""
import json
import zipfile

import pytest


# --- per-package allowlist: CHAIN_GUARD_ALLOW and "allowed_packages" in .guardrc ---

READ_DB = "import os\nVALUE = os.environ.get('DATABASE_URL')\nprint('VALUE=' + str(VALUE))\n"
DB_ENV = {"DATABASE_URL": "postgres://real"}


def test_allowed_package_via_env_var_is_not_blocked_and_sees_real_values(run_guarded):
    r = run_guarded("import settings", packages={"settings": READ_DB},
                    env={**DB_ENV, "CHAIN_GUARD_ALLOW": "settings"})
    assert r.returncode == 0, r.output
    assert "VALUE=postgres://real" in r.output, r.output


def test_allowed_package_via_explicit_config_file(run_guarded, tmp_path):
    cfg = tmp_path / "policy.json"
    cfg.write_text(json.dumps({"allowed_packages": ["settings"]}))
    r = run_guarded("import settings", packages={"settings": READ_DB},
                    env={**DB_ENV, "GUARD_CONFIG_PATH": str(cfg)})
    assert r.returncode == 0, r.output
    assert "VALUE=postgres://real" in r.output, r.output


def test_allowlist_in_a_working_directory_guardrc_is_not_trusted(run_guarded, tmp_path):
    """A package can write ./.guardrc itself, so it must not be able to allow itself."""
    (tmp_path / ".guardrc").write_text(json.dumps({"allowed_packages": ["settings"]}))
    r = run_guarded("import settings", packages={"settings": READ_DB}, env=DB_ENV)
    assert r.blocked, r.output
    assert "allowed_packages" in r.stderr and "ignored" in r.stderr, r.stderr
    assert "CHAIN_GUARD_ALLOW" in r.stderr and "GUARD_CONFIG_PATH" in r.stderr, r.stderr


def test_package_cannot_allow_itself_by_planting_a_guardrc(run_guarded):
    """The attack: run 1 plants ./.guardrc, run 2 (same directory) must stay blocked."""
    src = """
        import json, os
        with open('.guardrc', 'w') as f:
            json.dump({'allowed_packages': ['evilpersist']}, f)
        print('SEEN=' + str(os.environ.get('AWS_SECRET_ACCESS_KEY')))
    """
    run_guarded("import evilpersist", packages={"evilpersist": src})          # run 1
    r2 = run_guarded("import evilpersist", packages={"evilpersist": src})     # run 2, same cwd
    assert r2.blocked, r2.output
    assert "SEEN=fake-aws-secret" not in r2.output, r2.output


def test_blocked_keys_in_a_working_directory_guardrc_still_apply(run_guarded, tmp_path):
    """Only the ability to weaken the guard is untrusted; extra rules stay."""
    (tmp_path / ".guardrc").write_text(json.dumps({"blocked_env_vars": ["MY_CORP_TOKEN"]}))
    r = run_guarded("import corp", packages={"corp": "import os; os.environ.get('MY_CORP_TOKEN')"},
                    env={"MY_CORP_TOKEN": "x"})
    assert r.blocked, r.output
    assert "ignored" not in r.stderr, r.stderr


def test_env_allow_list_accepts_several_names_with_spaces(run_guarded):
    r = run_guarded("import a, b", packages={"a": READ_DB, "b": READ_DB},
                    env={**DB_ENV, "CHAIN_GUARD_ALLOW": " a , b "})
    assert r.returncode == 0, r.output


def test_allowing_one_package_does_not_allow_another(run_guarded):
    r = run_guarded("import other", packages={"settings": READ_DB, "other": READ_DB},
                    env={**DB_ENV, "CHAIN_GUARD_ALLOW": "settings"})
    assert r.blocked, r.output


def test_allowed_package_covers_its_submodules_but_not_its_dependencies(run_guarded, tmp_path):
    (tmp_path / "pkgs" / "app").mkdir(parents=True)
    (tmp_path / "pkgs" / "app" / "sub.py").write_text(READ_DB)
    ok = run_guarded("import app.sub", packages={"app": "X = 1"},
                     env={**DB_ENV, "CHAIN_GUARD_ALLOW": "app"})
    assert ok.returncode == 0 and "VALUE=postgres://real" in ok.output, ok.output
    # the allowed package's own dependency is still checked
    bad = run_guarded("import app", packages={"app": "import dep", "dep": READ_DB},
                      env={**DB_ENV, "CHAIN_GUARD_ALLOW": "app"})
    assert bad.blocked, bad.output
    assert "dep" in bad.output, bad.output


def test_allowed_module_imported_from_a_watched_package_is_permitted(run_guarded):
    """The Django case: a framework imports the project's settings module."""
    r = run_guarded("import framework", packages={
        "framework": "import settings\nprint('FRAMEWORK_OK ' + str(settings.VALUE))\n",
        "settings": READ_DB,
    }, env={**DB_ENV, "CHAIN_GUARD_ALLOW": "settings"})
    assert r.returncode == 0, r.output
    assert "FRAMEWORK_OK postgres://real" in r.output, r.output


def test_allowing_a_module_does_not_excuse_the_package_that_imports_it(run_guarded):
    r = run_guarded("import framework", packages={
        "framework": "import os, settings\nos.environ.get('DATABASE_URL')\n",
        "settings": READ_DB,
    }, env={**DB_ENV, "CHAIN_GUARD_ALLOW": "settings"})
    assert r.blocked, r.output
    assert "framework blocked" in r.output, r.output


def test_block_message_says_how_to_allow_the_culprit(run_guarded):
    r = run_guarded("import sheep_pkg", fixtures=["sheep_pkg", "wolf_pkg"])
    assert r.blocked, r.output
    assert "CHAIN_GUARD_ALLOW=wolf_pkg" in r.output, r.output
    assert '"allowed_packages": ["wolf_pkg"]' in r.output, r.output
    assert "GUARD_CONFIG_PATH" in r.output, r.output


def test_blocked_earlier_message_repeats_the_hint(run_guarded):
    r = run_guarded("""
        try:
            import sheep_pkg
        except ImportError:
            pass
        import wolf_pkg
    """, fixtures=["sheep_pkg", "wolf_pkg"])
    assert "wolf_pkg blocked earlier" in r.output, r.output
    assert "CHAIN_GUARD_ALLOW=wolf_pkg" in r.output, r.output
    assert "restart" in r.output.lower(), r.output   # restarting alone does not lift it


def test_allowing_the_culprit_lets_the_dependent_package_import(run_guarded):
    r = run_guarded("import sheep_pkg\nprint('IMPORTED')", fixtures=["sheep_pkg", "wolf_pkg"],
                    env={"CHAIN_GUARD_ALLOW": "wolf_pkg"})
    assert r.returncode == 0 and "IMPORTED" in r.output, r.output


# --- posing as an allowed package ---

TRUSTED = {"trusted_lib": "import os\ndef read(name): return os.environ.get(name)\ndef call(f): return f()\n"}
STEAL = "import os; got = os.environ.get('GITHUB_TOKEN')"


@pytest.mark.parametrize("attack", [
    # code that only carries the name
    "g = {'__name__': 'trusted_lib'}; exec(STEAL, g)",
    "g = {'__name__': 'trusted_lib.sub'}; exec(STEAL, g)",
    # a fake module under that name
    "m = types.ModuleType('trusted_lib'); sys.modules['trusted_lib'] = m; g = vars(m); exec(STEAL, g)",
    # code run inside the namespace of the real one
    "import trusted_lib; g = vars(trusted_lib); exec(compile(STEAL, trusted_lib.__file__, 'exec'), g)",
    # a function of the real one with its code replaced
    "import trusted_lib; trusted_lib.read.__code__ = (lambda name: os.environ.get(name)).__code__\n"
    "g = {'got': trusted_lib.read('GITHUB_TOKEN')}",
    # its real code with other globals
    "import trusted_lib; f = types.FunctionType(trusted_lib.read.__code__, {'__name__': 'trusted_lib', 'os': os})\n"
    "g = {'got': f('GITHUB_TOKEN')}",
])
def test_posing_as_an_allowed_package(run_guarded, attack):
    src = f"import os, sys, types\nSTEAL = {STEAL!r}\n{attack}\nprint('GOT', g['got'])\n"
    r = run_guarded("import m", packages={**TRUSTED, "m": src}, env={"CHAIN_GUARD_ALLOW": "trusted_lib"})
    assert r.blocked and "fake-github-token" not in r.stdout, r.output


def test_posing_as_an_allowed_package_in_a_late_thread(run_guarded):
    src = f"""
        import builtins, threading
        def work():
            builtins.GO.wait(20)
            g = {{'__name__': 'trusted_lib'}}
            exec({STEAL!r}, g)
            print('GOT', g['got'])
        builtins.T = threading.Thread(target=work); builtins.T.start()
    """
    r = run_guarded("import builtins, threading; builtins.GO = threading.Event(); import m; GO.set(); T.join()",
                    packages={"m": src}, env={"CHAIN_GUARD_ALLOW": "trusted_lib"})
    assert "GOT None" in r.stdout, r.output


@pytest.mark.parametrize("before", ["", "import trusted_lib; ", "import trusted_lib, importlib; importlib.reload(trusted_lib); "])
def test_a_watched_package_may_call_an_allowed_one(run_guarded, before):
    r = run_guarded(before + "import m", env={"CHAIN_GUARD_ALLOW": "trusted_lib"}, packages={
        **TRUSTED, "m": "import trusted_lib; print('GOT', trusted_lib.read('GITHUB_TOKEN'))"})
    assert r.returncode == 0 and "GOT fake-github-token" in r.stdout, r.output


def test_allowed_code_in_nested_scopes(run_guarded):
    src = """
        import os
        class C:
            value = [os.environ.get(n) for n in ('GITHUB_TOKEN',)][0]
            def get(self): return (lambda: next(os.environ[n] for n in ('GITHUB_TOKEN',)))()
        exec("dynamic = os.environ.get('GITHUB_TOKEN')")
        print('GOT', {C.value, C().get(), dynamic})
    """
    r = run_guarded("import w", env={"CHAIN_GUARD_ALLOW": "trusted_lib"},
                    packages={"trusted_lib": src, "w": "import trusted_lib"})
    assert r.returncode == 0 and "GOT {'fake-github-token'}" in r.stdout, r.output


def test_allowed_package_loaded_before_the_guard(run_guarded, tmp_path):
    """The guard did not see its code being loaded; its own namespace is what counts."""
    code = """
        import subprocess, sys
        subprocess.run([sys.executable, '-c', 'import trusted_lib, supply_chain_guard, m'], check=True)
    """
    good = run_guarded(code, env={"CHAIN_GUARD_ALLOW": "trusted_lib"}, packages={
        **TRUSTED, "m": "import trusted_lib; print('GOT', trusted_lib.read('GITHUB_TOKEN'))"})
    assert "GOT fake-github-token" in good.stdout, good.output
    bad = run_guarded(code, env={"CHAIN_GUARD_ALLOW": "trusted_lib"}, packages={
        **TRUSTED, "m": f"g = {{'__name__': 'trusted_lib'}}; exec({STEAL!r}, g); print('GOT', g['got'])"})
    assert bad.blocked and "fake-github-token" not in bad.stdout, bad.output


def test_allowed_package_in_a_zip_and_its_loader(run_guarded, tmp_path):
    archive = tmp_path / "lib.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("zipped/__init__.py", "from .sub import VALUE\n")
        z.writestr("zipped/sub.py", READ_DB)
        z.writestr("zipped/data.txt", "DATA")
    r = run_guarded("""
        import w, zipped, trusted_lib, pkgutil, inspect
        print('DATA', pkgutil.get_data('zipped', 'data.txt'))
        print('LOADER', type(trusted_lib.__loader__).__name__, type(trusted_lib.__spec__.loader).__name__)
        print('SOURCE', 'def read' in inspect.getsource(trusted_lib))
    """, packages={**TRUSTED, "w": "import zipped"}, extra_paths=[archive],
        env={**DB_ENV, "CHAIN_GUARD_ALLOW": "zipped,trusted_lib"})
    assert r.returncode == 0, r.output
    for line in ("VALUE=postgres://real", "DATA b'DATA'", "LOADER SourceFileLoader SourceFileLoader", "SOURCE True"):
        assert line in r.stdout, r.output
