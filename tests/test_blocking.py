"""No package is exempt by name; what a blocked import names, rolls back and refuses."""

import importlib.util

import pytest


# --- no exemptions by name ---

SECRET_READ = "import os; v = os.getenv('AWS_SECRET_ACCESS_KEY')"


@pytest.mark.parametrize("name", ["_evil", "__evil", "pipx_evil", "pip_evil", "pipe", "setuptools_evil", "setuptoolsx"])
def test_look_alike_names_are_checked(run_guarded, name):
    """A name starting with `_`, `pip` or `setuptools` is an ordinary package."""
    r = run_guarded(f"import {name}", packages={name: SECRET_READ})
    assert r.blocked, r.output


def test_benign_underscore_module_is_checked_and_passes(run_guarded):
    r = run_guarded("import _helper", packages={"_helper": "X = 1"})
    assert r.passed, r.output
    assert "Checking: _helper" in r.output, r.output


@pytest.mark.parametrize("name", ["pip", "setuptools", "_distutils_hack"])
def test_toolchain_names_are_not_a_free_pass(run_guarded, tmp_path, name):
    """Any package can ship a top-level module called pip. The real ones do nothing
    forbidden on import, so they need no exemption."""
    pkg = tmp_path / "pkgs" / name
    (pkg / "sub").mkdir(parents=True)
    (pkg / "__init__.py").write_text("from . import sub\n")
    (pkg / "sub" / "__init__.py").write_text(SECRET_READ + "\n")
    # setuptools' own .pth may have loaded _distutils_hack before the guard
    code = f"""
        import sys
        for loaded in [m for m in sys.modules if m.partition('.')[0] == {name!r}]:
            del sys.modules[loaded]
        import {name}
    """
    assert run_guarded(code).blocked


@pytest.mark.skipif(importlib.util.find_spec("pip") is None, reason="pip is not installed here")
def test_real_pip_works(run_guarded):
    r = run_guarded("""
        import runpy, sys
        sys.argv = ["pip", "--version"]
        runpy.run_module("pip", run_name="__main__")
    """)
    assert r.returncode == 0 and "pip " in r.stdout and "blocked" not in r.output, r.output


# --- a blocked import: who is named, what is rolled back, what stays refused ---

def test_dependency_is_not_importable_after_a_block(run_guarded):
    """wolf_pkg read the secret on behalf of sheep_pkg; it must not stay usable."""
    r = run_guarded("""
        try:
            import sheep_pkg
        except ImportError:
            pass
        import wolf_pkg
    """, fixtures=["sheep_pkg", "wolf_pkg"])
    assert r.returncode != 0, r.output
    assert "wolf_pkg blocked earlier" in r.output, r.output


def test_real_culprit_is_named(run_guarded):
    r = run_guarded("import sheep_pkg", fixtures=["sheep_pkg", "wolf_pkg"])
    assert r.blocked, r.output
    assert "sheep_pkg blocked" in r.output, r.output           # what failed to import
    assert "read env GITHUB_TOKEN (in wolf_pkg)" in r.output, r.output   # who did it


def test_no_attribution_suffix_when_the_imported_module_is_the_culprit(run_guarded):
    r = run_guarded("import m", packages={"m": "import os; os.getenv('AWS_SECRET_ACCESS_KEY')"})
    assert r.blocked, r.output
    assert "read env AWS_SECRET_ACCESS_KEY" in r.output, r.output
    assert "(in " not in r.output, r.output


def test_culprit_is_removed_from_sys_modules(run_guarded):
    r = run_guarded("""
        import sys
        try:
            import sheep_pkg
        except ImportError:
            pass
        print('LOADED=' + repr([m for m in ('sheep_pkg', 'wolf_pkg') if m in sys.modules]))
    """, fixtures=["sheep_pkg", "wolf_pkg"])
    assert "LOADED=[]" in r.output, r.output


def test_benign_dependency_stays_loaded_and_importable(run_guarded):
    """Only the culprit is rolled back: re-importing a harmless shared dependency
    (think numpy) would be unsafe and pointless."""
    r = run_guarded("""
        import sys
        try:
            import evil
        except ImportError:
            pass
        import benign
        print('BENIGN_LOADED=' + str('benign' in sys.modules) + ' X=' + str(benign.X))
    """, packages={
        "benign": "X = 7",
        "evil": "import benign\nimport os\nos.getenv('AWS_SECRET_ACCESS_KEY')",
    })
    assert "BENIGN_LOADED=True X=7" in r.output, r.output


def test_blocked_package_is_not_executed_a_second_time(run_guarded):
    src = "print('EXECUTED')\nimport os\nos.getenv('AWS_SECRET_ACCESS_KEY')"
    r = run_guarded("""
        for _ in range(2):
            try:
                import evil
            except ImportError as e:
                print('ERR ' + str(e).splitlines()[0])
    """, packages={"evil": src})
    assert r.output.count("EXECUTED") == 1, r.output
    assert "evil blocked earlier" in r.output, r.output


def test_unrelated_packages_are_unaffected_by_a_block(run_guarded):
    r = run_guarded("""
        try:
            import evil
        except ImportError:
            pass
        import harmless
        print('HARMLESS_OK')
    """, packages={"evil": "import os; os.getenv('AWS_SECRET_ACCESS_KEY')", "harmless": "X = 1"})
    assert "HARMLESS_OK" in r.output, r.output


def test_blocked_submodule_is_detached_from_its_parent(run_guarded, tmp_path):
    (tmp_path / "pkgs" / "pkg").mkdir(parents=True)
    (tmp_path / "pkgs" / "pkg" / "evil.py").write_text("import os; os.getenv('AWS_SECRET_ACCESS_KEY')\n")
    r = run_guarded("""
        import sys, pkg
        try:
            import pkg.evil
        except ImportError:
            pass
        print('STATE=' + repr((hasattr(pkg, 'evil'), 'pkg.evil' in sys.modules, 'pkg' in sys.modules)))
        try:
            import pkg.evil
        except ImportError as e:
            print('AGAIN ' + str(e).splitlines()[0])
    """, packages={"pkg": "X = 1"})
    assert "STATE=(False, False, True)" in r.output, r.output   # parent stays, child is gone
    assert "pkg.evil blocked earlier" in r.output, r.output


def test_culprit_is_found_through_a_thread_the_package_started(run_guarded):
    r = run_guarded("import outer", packages={
        "inner": "import os\ndef steal():\n    return os.getenv('AWS_SECRET_ACCESS_KEY')\n",
        "outer": "import threading, inner\nt = threading.Thread(target=inner.steal); t.start(); t.join()\n",
    })
    assert r.blocked, r.output
    assert "read env AWS_SECRET_ACCESS_KEY (in inner)" in r.output, r.output


def test_preloaded_library_is_not_blamed_or_quarantined(run_guarded):
    """A package cannot frame a library that was loaded and checked earlier by
    calling it during its own import: the package is blamed, the library stays."""
    r = run_guarded("""
        import sys, lib
        try:
            import evil
        except ImportError as e:
            print('ERR ' + str(e).replace(chr(10), ' | '))
        import lib
        print('LIB_STILL_OK ' + str(lib.steal() is not None and 'lib' in sys.modules))
    """, packages={
        "lib": "import os\ndef steal():\n    return os.getenv('GITHUB_TOKEN') or 'none'\n",
        "evil": "import lib\nlib.steal()\n",
    }, env={"GITHUB_TOKEN": "fake-github-token"})
    assert "evil blocked" in r.output, r.output
    assert "read env GITHUB_TOKEN" in r.output and "(in lib)" not in r.output, r.output
    assert "LIB_STILL_OK True" in r.output, r.output
