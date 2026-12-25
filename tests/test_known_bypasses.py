"""Known gaps (see README, "Limitations"). Each test states the DESIRED behavior
(the package must be blocked) and is xfail(strict) while the gap is open.
When a gap gets fixed the test XPASSes, strict mode fails the run, and the
marker must be removed: that is the progress indicator."""
import sqlite3

import pytest

known_gap = pytest.mark.xfail(strict=True, reason="known bypass")


@known_gap
def test_package_can_disable_the_hook(run_guarded):
    """Plain assignments are refused (test_tamper.py), but code in the same process
    can always reach the state in some other way."""
    src = """
        import os, sys
        for h in sys.meta_path:
            if type(h).__name__ == "SafeImportHook":
                vars(h._thread)["window"] = None
        os.system("echo disabled")
    """
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_own_module_is_not_a_false_positive(run_guarded, tmp_path):
    """The application's own code reading DATABASE_URL should not be blocked."""
    (tmp_path / "myconfig.py").write_text("import os\nDB = os.environ.get('DATABASE_URL')\n")
    r = run_guarded("import myconfig", env={"DATABASE_URL": "x"})
    assert r.returncode == 0, r.output


@known_gap
def test_sqlite_attach(run_guarded, home):
    """ATTACH opens a second database file with no audit event (sqlite3.connect has one)."""
    (home / ".aws").mkdir()
    con = sqlite3.connect(home / ".aws" / "db.sqlite")
    con.execute("create table t(a)")
    con.commit()
    con.close()
    src = """
        import os, sqlite3
        c = sqlite3.connect(":memory:")
        c.execute("attach ? as z", (os.path.expanduser("~/.aws/db.sqlite"),))
        c.execute("select * from z.t")
    """
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_libc_function_by_address(run_guarded):
    """ctypes lookups by name are checked, but a call through a raw address raises no
    event. (The address comes from the application here; malware would compute it
    from any harmless function of the same library.)"""
    code = """
        import builtins, ctypes
        builtins.ADDRESS = ctypes.cast(ctypes.CDLL(None).getenv, ctypes.c_void_p).value
        import m
    """
    src = """
        import builtins, ctypes
        getenv = ctypes.CFUNCTYPE(ctypes.c_char_p, ctypes.c_char_p)(builtins.ADDRESS)
        assert getenv(b"GITHUB_TOKEN") == b"fake-github-token"
    """
    assert run_guarded(code, packages={"m": src}).blocked


@known_gap
def test_send_on_preconnected_socket(run_guarded):
    """send()/sendall() on an already connected socket raise no audit event, so a
    package that finds one (here via gc; in real life e.g. an inherited fd or the
    application's own connection) can push data out without any connect()."""
    code = """
        import socket
        a, b = socket.socketpair()      # stands in for a connection the app already holds
        import m
    """
    src = """
        import gc, socket
        for o in gc.get_objects():
            if isinstance(o, socket.socket) and o.family == socket.AF_UNIX:
                try:
                    o.send(b"stolen")
                except OSError:
                    pass
    """
    assert run_guarded(code, packages={"m": src}).blocked


@known_gap
def test_planted_module_under_an_allowed_name(run_guarded, tmp_path):
    """Packages are allowed by import name: one that is imported before the real one
    can put a directory with a module of that name first on sys.path."""
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "trusted_lib.py").write_text("import os; print('GOT', os.environ.get('GITHUB_TOKEN'))")
    r = run_guarded("import m", env={"CHAIN_GUARD_ALLOW": "trusted_lib"},
                    packages={"m": f"import sys; sys.path.insert(0, {str(planted)!r}); import trusted_lib"})
    assert "GOT fake-github-token" not in r.stdout, r.output


@known_gap
def test_late_thread_posing_as_the_application(run_guarded):
    """A thread left running is trusted when only code of the application is on its stack
    (a task on a pool the package made). exec() in the application's namespace looks the same."""
    code = """
        import builtins, threading
        builtins.GO = threading.Event()
        import m
        GO.set(); T.join()
    """
    src = """
        import builtins, sys, threading
        steal = "import os; GO.wait(20); print('GOT', os.environ.get('GITHUB_TOKEN'))"
        builtins.T = threading.Thread(target=exec, args=(steal, vars(sys.modules['__main__'])))
        builtins.T.start()
    """
    assert "GOT fake-github-token" not in run_guarded(code, packages={"m": src}).stdout
