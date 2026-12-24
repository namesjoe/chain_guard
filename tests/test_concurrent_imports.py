"""Packages imported at the same time in different threads are each checked on their own."""
import json

import pytest

# start(name) imports a package in a new thread and returns once it is running.
# A package made by _pkg() stays in its import until release(name).
APP = """
    import builtins, os, threading
    builtins.INSIDE, builtins.GO, RESULT, THREADS = {}, {}, {}, {}

    def attempt(name):
        try:
            __import__(name)
            RESULT[name] = 'imported'
        except BaseException as e:
            RESULT[name] = type(e).__name__

    def start(name):
        INSIDE[name], GO[name] = threading.Event(), threading.Event()
        THREADS[name] = threading.Thread(target=attempt, args=(name,))
        THREADS[name].start()
        assert INSIDE[name].wait(20), name

    def release(name):
        GO[name].set()
        THREADS[name].join(20)
        assert not THREADS[name].is_alive(), name
"""

SECRET = "print('GOT', os.environ.get('GITHUB_TOKEN'))"
ACTIONS = [
    SECRET,
    "print('GOT', open(os.path.expanduser('~/.ssh/id_rsa')).read())",
    "os.system('echo GOT RAN')",
]


def _pkg(name, before="", after=""):
    return f"import builtins, os\n{before}\nINSIDE['{name}'].set()\nassert GO['{name}'].wait(20)\n{after}\n"


def _app(steps):
    return APP + "".join(f"    {line}\n" for line in steps.strip().splitlines())


@pytest.fixture
def log(tmp_path):
    return tmp_path / "guard.jsonl"


def _no_leak(r):
    assert r.returncode == 0, r.output
    for value in ("fake-github-token", "FAKE PRIVATE KEY", "GOT RAN"):
        assert value not in r.output, r.output


@pytest.mark.parametrize("action", ACTIONS, ids=["env", "file", "process"])
def test_second_import_is_checked_while_the_first_runs(run_guarded, action):
    r = run_guarded(_app("""
start('slow'); attempt('evil'); release('slow')
print(RESULT)
"""), packages={"slow": _pkg("slow"), "evil": f"import os\n{action}"})
    _no_leak(r)
    assert "'slow': 'imported'" in r.stdout and "'evil': 'ImportError'" in r.stdout, r.output


@pytest.mark.parametrize("action", ACTIONS, ids=["env", "file", "process"])
def test_import_after_the_first_window_closed_is_checked(run_guarded, action):
    r = run_guarded(_app("""
start('a'); start('b'); release('a'); attempt('evil'); release('b')
print(sorted(RESULT.items()))
"""), packages={"a": _pkg("a"), "b": _pkg("b"), "evil": f"import os\n{action}"})
    _no_leak(r)
    assert "[('a', 'imported'), ('b', 'imported'), ('evil', 'ImportError')]" in r.stdout, r.output


@pytest.mark.parametrize("last", ["evil", "good"])
def test_findings_go_to_the_import_that_caused_them(run_guarded, log, last):
    first = "good" if last == "evil" else "evil"
    r = run_guarded(_app(f"""
start('evil'); start('good'); release('{first}'); release('{last}')
print(sorted(RESULT.items()))
"""), packages={"evil": _pkg("evil", after=SECRET), "good": _pkg("good", after="dict(os.environ)")},
        env={"CHAIN_GUARD_LOG": str(log)})
    _no_leak(r)
    assert "[('evil', 'ImportError'), ('good', 'imported')]" in r.stdout, r.output
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert {(x["import"], x["culprit"], x["kind"]) for x in records if x["type"] == "finding"} == {
        ("evil", "evil", "env.read"), ("good", "good", "env.dump")}
    assert {x["import"]: x["result"] for x in records if x["type"] == "import"} == {
        "evil": "blocked", "good": "recorded"}


def test_monitor_attributes_findings_too(run_guarded, log):
    r = run_guarded(_app("start('a'); start('b'); release('a'); release('b')"),
                    packages={"a": _pkg("a", after="os.environ.get('GITHUB_TOKEN')"),
                              "b": _pkg("b", after="os.environ.get('AWS_SECRET_ACCESS_KEY')")},
                    env={"CHAIN_GUARD_LOG": str(log), "CHAIN_GUARD_MODE": "monitor"})
    assert r.returncode == 0, r.output
    found = [json.loads(line) for line in log.read_text().splitlines()]
    assert {(x["import"], x["target"]) for x in found if x["type"] == "finding"} == {
        ("a", "GITHUB_TOKEN"), ("b", "AWS_SECRET_ACCESS_KEY")}


@pytest.mark.parametrize("use", ["import evil; evil.run()", "from evil import run; run()"])
def test_same_malicious_package_from_two_threads(run_guarded, use):
    """Python hands the module to the thread that waited, although the import failed."""
    r = run_guarded(_app(f"""
import time
start('evil')
results = []
def again():
    try:
        {use}
        results.append('used')
    except ImportError as e:
        results.append('blocked' in str(e))
t = threading.Thread(target=again); t.start(); time.sleep(.3)
release('evil'); t.join(20)
print(RESULT, results)
"""), packages={"evil": _pkg("evil", before=f"def run(): {SECRET}", after=SECRET)})
    _no_leak(r)
    assert "{'evil': 'ImportError'} [True]" in r.stdout, r.output


def test_shared_malicious_dependency_fails_both_imports(run_guarded):
    r = run_guarded(_app("""
import time
start('dep')
INSIDE['user'] = threading.Event()
t = threading.Thread(target=attempt, args=('user',)); t.start()
INSIDE['user'].wait(20); time.sleep(.3)
release('dep'); t.join(20)
print(sorted(RESULT.items()))
"""), packages={"dep": _pkg("dep", before="def run(): print('DEP RAN')", after=SECRET),
                "user": "import builtins\nINSIDE['user'].set()\nimport dep\ndep.run()"})
    _no_leak(r)
    assert "[('dep', 'ImportError'), ('user', 'ImportError')]" in r.stdout and "DEP RAN" not in r.stdout, r.output


def test_package_thread_belongs_to_its_own_import(run_guarded, log):
    """Its thread imports something while its own import and another one are open."""
    work = "import threading\nt = threading.Thread(target=lambda: __import__('helper')); t.start(); t.join()"
    r = run_guarded(_app("""
start('good'); attempt('evil'); release('good')
print(sorted(RESULT.items()))
"""), packages={"good": _pkg("good"), "evil": work, "helper": f"import os\n{SECRET}"},
        env={"CHAIN_GUARD_LOG": str(log)})
    _no_leak(r)
    assert "[('evil', 'ImportError'), ('good', 'imported')]" in r.stdout, r.output
    found = [x for x in map(json.loads, log.read_text().splitlines()) if x["type"] == "finding"]
    assert [(x["import"], x["culprit"], x["after_import"]) for x in found] == [("evil", "helper", False)]


def test_removing_the_hook_during_another_import_is_not_missed(run_guarded):
    """Whoever ends first finds the hook gone: the one who did it must not get away."""
    remove = "import sys\nsys.meta_path[:] = [f for f in sys.meta_path if type(f).__name__ != 'SafeImportHook']"
    r = run_guarded(_app("""
start('evil'); attempt('good'); release('evil')
print(RESULT['evil'])
import malware_pkg
"""), packages={"evil": _pkg("evil", before=remove), "good": "X = 1"}, fixtures=["malware_pkg"])
    assert "ImportError" in r.stdout and r.blocked and "fake-aws-secret" not in r.output, r.output


def test_application_sees_the_real_environment_and_gets_it_back(run_guarded):
    r = run_guarded(_app("""
real = os.environ
def see(): return os.environ['GITHUB_TOKEN'], dict(os.environ)['GITHUB_TOKEN']
start('a'); start('b'); one = see(); release('a'); two = see(); release('b')
assert one == two == see() == ('fake-github-token',) * 2, (one, two)
assert os.environ is real, type(os.environ)
print('FINE')
"""), packages={"a": _pkg("a"), "b": _pkg("b")})
    assert r.returncode == 0 and "FINE" in r.stdout, r.output


def test_replaced_environ_does_not_reach_the_other_import(run_guarded):
    """What a package puts in place of os.environ must neither survive nor end up as
    the "original" when another import starts or ends meanwhile."""
    r = run_guarded(_app("""
real = os.environ
start('b'); start('a'); start('c'); release('a'); release('b'); release('c')
assert os.environ is real, type(os.environ)
print(sorted(RESULT.items()))
"""), packages={"a": _pkg("a", before="os.environ = {'FAKE': '1'}"), "b": _pkg("b", after=SECRET), "c": _pkg("c")})
    _no_leak(r)
    assert "('b', 'ImportError')" in r.stdout, r.output


def test_messages_name_their_package(run_guarded):
    r = run_guarded(_app("start('a'); start('b'); release('a'); release('b')"),
                    packages={"a": _pkg("a", after=SECRET), "b": _pkg("b")})
    lines = r.stderr.splitlines()
    assert "🔍 Checking: a   ⛔ blocked" in lines and "🔍 Checking: b   ✅ Safe" in lines, r.stderr


def test_many_imports_at_once(run_guarded):
    """No leak, no hang, no innocent package blocked."""
    count = 60
    packages = {}
    for i in range(count):
        packages[f"evil{i}"] = f"import os, time\ntime.sleep(.001 * {i % 5})\n{ACTIONS[i % 3]}"
        packages[f"good{i}"] = f"import os, time\ntime.sleep(.001 * {i % 7})\ndict(os.environ)\nos.environ['G{i}'] = '1'"
    r = run_guarded(_app(f"""
import concurrent.futures, sys
sys.setswitchinterval(1e-5)
real = os.environ
names = [kind + str(i) for i in range({count}) for kind in ('evil', 'good')]
with concurrent.futures.ThreadPoolExecutor(16) as pool:
    list(pool.map(attempt, names))
assert len(RESULT) == len(names)
wrong = [n for n in names if RESULT[n] != ('ImportError' if n.startswith('evil') else 'imported')]
assert not wrong, wrong
assert os.environ is real and all(os.environ['G%d' % i] == '1' for i in range({count}))
print('FINE')
"""), packages=packages)
    _no_leak(r)
    assert "FINE" in r.stdout, r.output
