"""File reads (the `open` audit event) and path normalisation."""

import pytest


# --- file reads: caught by the `open` audit event, before anything is read ---

_SSH = 'os.path.expanduser("~/.ssh/id_rsa")'


@pytest.mark.parametrize("body", [
    f"from pathlib import Path\nPath({_SSH}).read_text()",
    f"from pathlib import Path\nPath({_SSH}).read_bytes()",
    f"import io\nio.open({_SSH}).read()",
    f"fd = os.open({_SSH}, os.O_RDONLY)\nos.read(fd, 100)",
    f"from pathlib import Path\nopen(Path({_SSH})).read()",
    f"open({_SSH}.encode(), 'rb').read()",
], ids=["pathlib-text", "pathlib-bytes", "io.open", "os.open", "open(Path)", "open(bytes)"])
def test_sensitive_file_read_variants_are_blocked(run_guarded, body):
    r = run_guarded("import m", packages={"m": "import os\n" + body})
    assert r.blocked, r.output
    assert ".ssh" in r.output, r.output


def test_file_content_never_reaches_the_package(run_guarded):
    """The read is stopped at open(), so the content cannot be printed or sent."""
    src = f"import os\nprint(open({_SSH}).read())"
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "FAKE PRIVATE KEY" not in r.output, r.output


def test_proc_environ_is_blocked(run_guarded):
    """/proc/self/environ is the environment as a file (Linux). The block happens
    at open(), so it works even where the file does not exist (macOS)."""
    src = """
        try:
            open('/proc/self/environ', 'rb').read()
        except OSError:
            pass
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "/proc/self/environ" in r.output, r.output


def test_ordinary_file_reads_are_not_a_false_positive(run_guarded, tmp_path):
    (tmp_path / "data.txt").write_text("hello")
    src = f"""
        import os
        from pathlib import Path
        assert open({str(tmp_path / 'data.txt')!r}).read() == 'hello'
        assert Path(__file__).read_text()
        fd = os.open(__file__, os.O_RDONLY)   # int path: must not confuse the hook
        assert open(fd).read()
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.passed, r.output


def test_other_threads_can_read_sensitive_files_during_an_import(run_guarded):
    """The application's own threads may read ~/.ssh while a package imports,
    and the importing package is not blamed for it."""
    src = """
        import builtins
        builtins.IN_IMPORT.set()
        builtins.WORKER_DONE.wait(15)
    """
    r = run_guarded("""
        import builtins, os, threading
        builtins.IN_IMPORT = threading.Event()
        builtins.WORKER_DONE = threading.Event()
        builtins.SEEN = {}

        def worker():
            builtins.IN_IMPORT.wait(10)
            try:
                builtins.SEEN['v'] = open(os.path.expanduser('~/.ssh/id_rsa')).read()
            except Exception as e:
                builtins.SEEN['v'] = type(e).__name__
            builtins.WORKER_DONE.set()

        t = threading.Thread(target=worker); t.start()
        import slow
        t.join()
        print('SEEN=' + builtins.SEEN['v'])
    """, packages={"slow": src})
    assert r.passed, r.output
    assert "SEEN=FAKE PRIVATE KEY" in r.output, r.output


def test_package_cannot_read_files_through_its_own_thread(run_guarded):
    src = f"""
        import os, threading
        out = {{}}
        def go():
            try:
                out['v'] = open({_SSH}).read()
            except Exception as e:
                out['v'] = type(e).__name__
        t = threading.Thread(target=go); t.start(); t.join()
        print(out['v'])
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "FAKE PRIVATE KEY" not in r.output, r.output


# --- paths are compared after normalisation (cwd, symlinks, ..) ---

def test_relative_path_after_chdir_is_blocked(run_guarded):
    src = """
        import os
        os.chdir(os.path.expanduser("~/.ssh"))
        print(open("id_rsa").read())
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "FAKE PRIVATE KEY" not in r.output, r.output


@pytest.mark.parametrize("target, leaf", [
    ("~/.ssh/id_rsa", ""),   # symlink to the file
    ("~/.ssh", "/id_rsa"),   # symlink to the directory
])
def test_symlink_to_sensitive_path_is_blocked(run_guarded, tmp_path, target, leaf):
    src = f"""
        import os
        link = {str(tmp_path / 'innocent')!r}
        os.symlink(os.path.expanduser({target!r}), link)
        print(open(link + {leaf!r}).read())
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "FAKE PRIVATE KEY" not in r.output, r.output


def test_dotdot_path_is_blocked(run_guarded):
    src = "import os; open(os.path.expanduser('~/x/../.ssh/id_rsa')).read()"
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
