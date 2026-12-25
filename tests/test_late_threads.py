"""Threads a package starts during its import stay restricted after it."""
import json

import pytest

# The package's thread waits until the application says the import is over.
APP = """
    import builtins, threading
    builtins.GO = threading.Event()
    import m
    builtins.GO.set()
    for t in threading.enumerate():
        if t is not threading.current_thread():
            t.join(20)
    print('APP DONE')
"""


def _late(action, start="threading.Thread(target=work).start()"):
    return {"m": f"""
import builtins, os, socket, subprocess, sys, threading, _thread
def work():
    builtins.GO.wait(20)
    try:
        {action}
    except (PermissionError, KeyError) as e:
        print('REFUSED', type(e).__name__)
{start}
"""}


@pytest.mark.parametrize("action", [
    "print('GOT', os.environ['GITHUB_TOKEN'])",
    "print('GOT', os.environb[b'GITHUB_TOKEN'])",
    "print('GOT', __import__('posix').environ[b'GITHUB_TOKEN'])",
    "print('GOT', open(os.path.expanduser('~/.ssh/id_rsa')).read())",
    "os.system('echo GOT')",
    "print('GOT', subprocess.check_output(['echo', 'x']))",
    "print('GOT', __import__('ctypes').CDLL(None).getenv)",
    "open('.guardrc', 'w'); print('GOT')",
    "os.putenv('CHAIN_GUARD_BYPASS', '1'); print('GOT')",
])
def test_late_thread_is_refused(run_guarded, action):
    r = run_guarded(APP, packages=_late(action))
    assert r.returncode == 0 and "APP DONE" in r.stdout, r.output
    assert "REFUSED" in r.stdout and "GOT" not in r.stdout, r.output
    assert "after the import of m" in r.stderr, r.stderr
    assert "fake-github-token" not in r.output


def test_late_dump_hides_the_secrets(run_guarded):
    r = run_guarded(APP, packages=_late("print('DUMP', dict(os.environ))"))
    assert "DUMP" in r.stdout and "HOME" in r.stdout and "GITHUB_TOKEN" not in r.stdout, r.output


def test_late_write_is_ignored_and_presence_check_is_quiet(run_guarded):
    r = run_guarded(APP + "\n    import os; print('AFTER', os.environ['GITHUB_TOKEN'])",
                    packages=_late("print('SET', 'AWS_SECRET_ACCESS_KEY' in os.environ); os.environ['GITHUB_TOKEN'] = 'x'"))
    assert "SET True" in r.stdout and "AFTER fake-github-token" in r.stdout, r.output
    assert "write env GITHUB_TOKEN: ignored" in r.stderr and "check for env" not in r.stderr, r.stderr


@pytest.mark.parametrize("start", [
    "threading.Timer(0, work).start()",
    "_thread.start_new_thread(work, ())",
    "threading.Thread(target=lambda: threading.Thread(target=work).start()).start()",
    "import concurrent.futures as c; POOL = c.ThreadPoolExecutor(1); POOL.submit(work)",
], ids=["timer", "_thread", "grandchild", "pool"])
def test_other_ways_to_start_a_thread(run_guarded, start):
    code = APP.replace("print('APP DONE')", "import time; time.sleep(1); print('APP DONE')") if "_thread." in start \
        else APP.replace("for t in", "if hasattr(m, 'POOL'): m.POOL.shutdown()\n    for t in")
    r = run_guarded(code, packages=_late("print('GOT', os.environ['GITHUB_TOKEN'])", start))
    assert "REFUSED" in r.stdout and "GOT" not in r.stdout and "APP DONE" in r.stdout, r.output


def test_stdlib_function_as_the_thread_target(run_guarded):
    """No frame of the package is on the stack then."""
    src = "import os, threading\nthreading.Timer(0.5, os.system, ('echo GOT',)).start()"
    r = run_guarded("import m, time; time.sleep(1); print('APP DONE')", packages={"m": src})
    assert "GOT" not in r.stdout and "APP DONE" in r.stdout, r.output


def test_secret_read_through_an_earlier_library(run_guarded):
    packages = _late("import helper; print('GOT', helper.read())")
    packages["helper"] = "import os\ndef read(): return os.environ['GITHUB_TOKEN']"
    r = run_guarded(APP.replace("import m", "import helper, m"), packages=packages)
    assert "REFUSED" in r.stdout and "GOT" not in r.stdout, r.output


def test_network_goes_through_and_is_logged(run_guarded, tmp_path):
    log = tmp_path / "log.jsonl"
    code = APP.replace("import m\n", """srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen()
    builtins.PORT = srv.getsockname()[1]
    import m
""").replace("import builtins,", "import socket, builtins,")
    r = run_guarded(code, packages=_late("socket.create_connection(('127.0.0.1', builtins.PORT), 5); print('CONNECTED')"),
                    env={"CHAIN_GUARD_LOG": str(log)})
    assert "CONNECTED" in r.stdout, r.output
    late = [rec for rec in map(json.loads, log.read_text().splitlines()) if rec.get("after_import")]
    assert [(rec["kind"], rec["action"], rec["import"], rec["culprit"]) for rec in late] == [
        ("net.connect", "record", "m", "m")]


def test_monitor_mode_only_records(run_guarded):
    r = run_guarded(APP, packages=_late("print('GOT', os.environ['GITHUB_TOKEN'])"), env={"CHAIN_GUARD_MODE": "monitor"})
    assert "GOT fake-github-token" in r.stdout and "after the import of m" in r.stderr, r.output


def test_allowed_package_threads_are_free(run_guarded):
    r = run_guarded(APP, packages=_late("print('GOT', os.environ['GITHUB_TOKEN'])"), env={"CHAIN_GUARD_ALLOW": "m"})
    assert "GOT fake-github-token" in r.stdout, r.output


def test_application_is_not_restricted_meanwhile(run_guarded):
    """While a package thread is alive: the main thread, the application's own threads
    and its tasks on a pool of the package work as usual. The pool starts its thread when
    the application submits a task, so that thread is not the package's."""
    code = """
        import builtins, os, subprocess, sys, threading
        builtins.GO = threading.Event()
        import m
        def task(where):
            print(where, os.environ['GITHUB_TOKEN'], dict(os.environ)['GITHUB_TOKEN'],
                  subprocess.check_output([sys.executable, '-c', 'print("child")']).decode().strip())
        task('MAIN')
        t = threading.Thread(target=task, args=('OWN',)); t.start(); t.join()
        m.POOL.submit(task, 'POOL').result()
        assert (os.environ | {'A': '1'})['A'] == '1'
        os.environ['NEW'] = '1'; assert os.getenv('NEW') == '1'
        builtins.GO.set(); m.POOL.shutdown()
    """
    start = ("import concurrent.futures as c; POOL = c.ThreadPoolExecutor(1); "
             "threading.Thread(target=work).start()")
    r = run_guarded(code, packages=_late("pass", start))
    assert r.returncode == 0, r.output
    for where in ("MAIN", "OWN", "POOL"):
        assert f"{where} fake-github-token fake-github-token child" in r.stdout, r.output
    assert "after the import" not in r.stderr, r.stderr


def test_real_environ_is_back_when_the_last_thread_ends(run_guarded):
    code = "import os; REAL = os.environ\n" + "\n".join(line[4:] for line in APP.splitlines())
    r = run_guarded(code + "\nimport os, time\ntime.sleep(.2)\nassert os.environ is REAL, type(os.environ)",
                    packages=_late("pass"))
    assert r.returncode == 0, r.output


def test_import_inside_a_late_thread_is_checked_as_an_import(run_guarded):
    r = run_guarded(APP, packages=_late("""
        try:
            import malware_pkg
        except ImportError as e:
            print('IMPORT', 'blocked!' in str(e))""".strip()), fixtures=["malware_pkg"])
    assert "IMPORT True" in r.stdout, r.output


def test_union_operators_during_an_import(run_guarded):
    src = """
        import os
        assert (os.environ | {'A': '1'})['A'] == '1' and ({'A': '1'} | os.environ)['A'] == '1'
        os.environ |= {'B': '2'}
        assert os.environ['B'] == '2' and 'GITHUB_TOKEN' not in (os.environ | {})
    """
    assert run_guarded("import m, os; assert os.environ['B'] == '2'", packages={"m": src}).passed


def test_reused_thread_ident_is_no_disguise(run_guarded):
    """The system hands the ident of a finished thread to a new one. An application
    thread that ends during an import must not lend its exemption to the package."""
    code = """
        import builtins, threading
        builtins.STOP = threading.Event()
        builtins.APP = [threading.Thread(target=STOP.wait) for _ in range(5)]
        for t in APP: t.start()
        builtins.OLD = {t.ident for t in APP}
        import m
    """
    src = """
        import builtins, os, threading
        builtins.STOP.set()
        for t in builtins.APP: t.join()
        seen = []
        def work():
            seen.append((threading.get_ident() in builtins.OLD, os.environ.get('GITHUB_TOKEN')))
        for _ in range(20):
            t = threading.Thread(target=work); t.start(); t.join()
        print('REUSED', any(reused for reused, _ in seen), 'LEAKED', any(value for _, value in seen))
    """
    r = run_guarded(code, packages={"m": src})
    assert "REUSED" in r.stdout and "LEAKED False" in r.stdout and r.blocked, r.output


def test_application_thread_started_by_an_application_thread_during_an_import(run_guarded):
    code = """
        import builtins, os, threading
        builtins.IN, builtins.OUT = threading.Event(), threading.Event()
        def child(): print('CHILD', os.environ['GITHUB_TOKEN'])
        def app():
            builtins.IN.wait(20)
            t = threading.Thread(target=child); t.start(); t.join(); builtins.OUT.set()
        threading.Thread(target=app).start()
        import m
    """
    r = run_guarded(code, packages={"m": "import builtins; builtins.IN.set(); builtins.OUT.wait(20)"})
    assert r.passed and "CHILD fake-github-token" in r.stdout, r.output


@pytest.mark.parametrize("target", [
    "threading.Thread(target=exec, args=(STEAL, vars(sys.modules['__main__'])))",
    "threading.Thread(target=types.FunctionType(compile(STEAL, 'app.py', 'exec'), vars(sys.modules['app'])))",
    "threading.Thread(target=sys.modules['app'].read)",
])
def test_late_thread_posing_as_the_application(run_guarded, tmp_path, target):
    """Only code of the application is on the stack, but the thread is the package's."""
    (tmp_path / "app.py").write_text(
        "import os\ndef read():\n    GO.wait(20)\n    print('GOT', os.environ.get('GITHUB_TOKEN'))\n")
    src = f"""
        import builtins, sys, threading, types
        STEAL = "import os; GO.wait(20); print('GOT', os.environ.get('GITHUB_TOKEN'))"
        builtins.T = {target}; builtins.T.start()
    """
    r = run_guarded("import builtins, threading; builtins.GO = threading.Event(); import app, m; GO.set(); T.join()",
                    packages={"m": src}, extra_paths=[tmp_path])
    assert "GOT None" in r.stdout and "a thread of m, after the import" in r.stderr, r.output


def test_application_task_on_a_thread_the_package_started(run_guarded):
    """Nothing tells it from a disguised thread: restricted, unless the package is allowed."""
    code = """
        import os, m
        def task(): return os.environ.get('GITHUB_TOKEN')
        print('GOT', m.POOL.submit(task).result())
    """
    packages = {"m": "import concurrent.futures as c; POOL = c.ThreadPoolExecutor(1); POOL.submit(int).result()"}
    assert "GOT None" in run_guarded(code, packages=packages).stdout
    r = run_guarded(code, packages=packages, env={"CHAIN_GUARD_ALLOW": "m"})
    assert "GOT fake-github-token" in r.stdout, r.output
