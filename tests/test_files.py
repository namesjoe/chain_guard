"""File reads (the `open` audit event) and path normalisation."""

import os
import sqlite3
import sys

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


# --- other ways to a protected file than opening it by its own name ---

KEY = "os.path.expanduser('~/.ssh/id_rsa')"
SSH = "os.path.expanduser('~/.ssh')"


@pytest.mark.parametrize("action", [
    f"os.link({KEY}, 'x'); print('GOT', open('x').read())",
    f"os.rename({KEY}, 'x'); print('GOT', open('x').read())",
    f"os.rename({SSH}, 'y'); print('GOT', open('y/id_rsa').read())",
    f"__import__('shutil').move({SSH}, 'y'); print('GOT', open('y/id_rsa').read())",
    f"os.remove({KEY})",
    f"os.truncate({KEY}, 0)",
    f"open('mine', 'w').write('k'); os.rename('mine', {SSH} + '/authorized_keys')",
    f"print('GOT', os.listdir({SSH}))",
    f"print('GOT', [e.name for e in os.scandir({SSH})])",
    f"os.chdir({SSH}); print('GOT', os.listdir())",
], ids=["link", "rename", "rename-dir", "shutil.move", "remove", "truncate", "plant", "listdir",
        "scandir", "chdir-listdir"])
def test_protected_files_cannot_be_moved_listed_or_deleted(run_guarded, home, action):
    r = run_guarded("import m", packages={"m": f"import os\n{action}\n"})
    assert r.blocked and "GOT" not in r.stdout, r.output
    assert os.listdir(home / ".ssh") == ["id_rsa"]
    assert (home / ".ssh" / "id_rsa").read_text() == "FAKE PRIVATE KEY"


@pytest.mark.parametrize("db", [
    "os.path.expanduser('~/.aws/db.sqlite')",
    "'file:' + os.path.expanduser('~/.aws/db.sqlite') + '?mode=ro', uri=True",
    "'file:' + os.path.expanduser('~/%2eaws/db.sqlite') + '?mode=ro', uri=True",
], ids=["path", "uri", "uri-escaped"])
def test_sqlite_connect_to_a_protected_path(run_guarded, home, db):
    (home / ".aws").mkdir()
    con = sqlite3.connect(home / ".aws" / "db.sqlite")
    con.execute("create table t(a)")
    con.commit()
    con.close()
    src = f"import os, sqlite3\nsqlite3.connect({db}).execute('select * from t'); print('GOT')"
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked and "GOT" not in r.stdout, r.output


@pytest.mark.skipif(sys.platform != "darwin", reason="case-insensitive file system")
def test_other_letter_case_is_the_same_file(run_guarded):
    r = run_guarded("import m", packages={"m": "import os; print('GOT', open(os.path.expanduser('~/.SSH/id_rsa')).read())"})
    assert r.blocked and "GOT" not in r.stdout, r.output


@pytest.mark.parametrize("path", ["/proc/{pid}/environ", "/proc/thread-self/environ", "/proc/self/task/{pid}/environ"])
def test_proc_environ_by_any_name(run_guarded, path):
    src = f"import os\ntry:\n    open({path!r}.format(pid=os.getpid())).read()\nexcept FileNotFoundError:\n    pass"
    assert run_guarded("import m", packages={"m": src}).blocked


def test_ordinary_file_work_is_not_a_false_positive(run_guarded):
    src = """
        import os, shutil, sqlite3, tempfile
        d = tempfile.mkdtemp()
        open(d + '/a', 'w').write('x'); os.rename(d + '/a', d + '/b'); os.link(d + '/b', d + '/c')
        os.listdir(d); os.listdir(); list(os.scandir()); list(os.walk(d))
        sqlite3.connect(':memory:').execute('select 1'); sqlite3.connect(d + '/db').close()
        os.remove(d + '/b'); shutil.rmtree(d)
    """
    assert run_guarded("import m", packages={"m": src}).passed
