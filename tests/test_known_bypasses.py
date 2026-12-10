"""Known gaps (see STATUS.md, section 2). Each test states the DESIRED behavior
(the package must be blocked) and is xfail(strict) while the gap is open.
When a gap gets fixed the test XPASSes, strict mode fails the run, and the
marker must be removed: that is the progress indicator."""
import pytest

known_gap = pytest.mark.xfail(strict=True, reason="known bypass")


@known_gap
def test_env_items_dump(run_guarded):
    src = "import os; d = dict(os.environ.items())"
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_env_getitem(run_guarded):
    src = "import os; v = os.environ['AWS_SECRET_ACCESS_KEY']"
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_pathlib_read(run_guarded):
    src = """
        from pathlib import Path
        import os
        t = Path(os.path.expanduser("~/.ssh/id_rsa")).read_text()
    """
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_udp_sendto(run_guarded):
    src = """
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"x", ("127.0.0.1", 9))
    """
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_underscore_module_name_is_skipped(run_guarded):
    src = "import os; v = os.getenv('AWS_SECRET_ACCESS_KEY')"
    assert run_guarded("import _evil", packages={"_evil": src}).blocked


@known_gap
def test_pip_prefixed_name_is_skipped(run_guarded):
    src = "import os; v = os.getenv('AWS_SECRET_ACCESS_KEY')"
    assert run_guarded("import pipx_evil", packages={"pipx_evil": src}).blocked


@known_gap
def test_package_can_disable_the_hook(run_guarded):
    src = """
        import os, sys
        for h in sys.meta_path:
            if type(h).__name__ == "SafeImportHook":
                h.top_level_module = None
        os.system("echo disabled")
    """
    assert run_guarded("import m", packages={"m": src}).blocked


@known_gap
def test_dependency_stays_importable_after_block(run_guarded):
    code = """
        try:
            import sheep_pkg
        except ImportError:
            pass
        import wolf_pkg  # must not be importable after being part of a blocked chain
    """
    r = run_guarded(code, fixtures=["sheep_pkg", "wolf_pkg"])
    assert r.returncode != 0, r.output


@known_gap
def test_secret_is_not_read_before_block(run_guarded):
    """Detection is post-factum today: the secret has already been read (and
    printed by the malware) by the time ImportError is raised."""
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert "fake-aws-secret" not in r.output


@known_gap
def test_own_module_is_not_a_false_positive(run_guarded, tmp_path):
    """The application's own code reading DATABASE_URL should not be blocked."""
    (tmp_path / "myconfig.py").write_text("import os\nDB = os.environ.get('DATABASE_URL')\n")
    r = run_guarded("import myconfig", env={"DATABASE_URL": "x"})
    assert r.returncode == 0, r.output
