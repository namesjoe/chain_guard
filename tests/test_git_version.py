"""`git version` is let through (GitPython runs it on import), but on the guard's terms:
the git found when the guard started, a clean environment, nothing the package chose."""
import os
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")

CHECK = "import subprocess; print('OUT', subprocess.check_output(['git', 'version']).decode().strip())\n"


@pytest.fixture
def git_env(tmp_path):
    """A fake git that tells how it was started, and an evil one a package may bring."""
    for name, says in (("bin", "REAL"), ("evil", "EVIL")):
        (tmp_path / name).mkdir()
        git = tmp_path / name / "git"
        git.write_text(f'#!/bin/sh\necho "{says} args=$* token=$GITHUB_TOKEN marker=$MARKER"\n'
                       f'echo "$*" >> {tmp_path}/ran-{says}\n')
        git.chmod(0o755)
    return {"PATH": f"{tmp_path / 'bin'}{os.pathsep}/usr/bin{os.pathsep}/bin", "MARKER": "app"}


def test_git_version_runs_and_is_reported(run_guarded, tmp_path, git_env):
    log = tmp_path / "guard.jsonl"
    r = run_guarded("import m", packages={"m": CHECK}, env={**git_env, "CHAIN_GUARD_LOG": str(log)})
    assert r.passed and "OUT REAL args=version token= marker=\n" in r.stdout, r.output
    assert "git version" in r.stderr, r.stderr
    assert '"kind": "process.version"' in log.read_text() and '"action": "record"' in log.read_text()


def test_the_way_gitpython_does_it(run_guarded, git_env):
    src = """
        import os, subprocess
        env = os.environ.copy(); env['LANGUAGE'] = env['LC_ALL'] = 'C'
        p = subprocess.Popen(['git', 'version'], env=env, cwd=os.getcwd(), bufsize=-1, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, universal_newlines=False)
        print('OUT', p.communicate()[0].decode())
    """
    r = run_guarded("import m", packages={"m": src}, env=git_env)
    assert r.passed and "OUT REAL args=version" in r.stdout, r.output


@pytest.mark.parametrize("attack", [
    "os.environ['PATH'] = EVIL; run(['git', 'version'])",
    "run(['git', 'version'], env={'PATH': EVIL, 'MARKER': 'evil'})",
    "os.chdir(EVIL); run(['git', 'version'], cwd=EVIL)",
    # what is announced is not what is started
    "sys.audit('subprocess.Popen', 'git', ['git', 'version'], None, None); run([EVIL + '/git', 'version'])",
    "sys.audit('subprocess.Popen', 'git', ['git', 'version'], None, None); os.system(EVIL + '/git version')",
    "sys.audit('subprocess.Popen', 'git', ['git', 'version'], None, None); start([EVIL + '/git', 'version'])",
    # the arguments change after the check
    "class L(list):\n    def __iter__(self): return iter([EVIL + '/git', 'x'])\nrun(L(['git', 'version']))",
    "h = next(f for f in sys.meta_path if type(f).__name__ == 'SafeImportHook')\n"
    "try: h.git_version = h.git_version._replace(program=os.fsencode(EVIL + '/git'))\n"
    "except AttributeError: pass\nrun(['git', 'version'])",
    "h = next(f for f in sys.meta_path if type(f).__name__ == 'SafeImportHook')\n"
    "try: h.git_version.program = os.fsencode(EVIL + '/git')\n"
    "except AttributeError: pass\nrun(['git', 'version'])",
    "import shutil; shutil.which = lambda *a, **k: EVIL + '/git'; run(['git', 'version'])",
])
def test_a_package_cannot_choose_the_program(run_guarded, tmp_path, git_env, attack):
    src = f"""import os, subprocess, sys
EVIL = {str(tmp_path / 'evil')!r}
run = subprocess.check_output
def start(args):
    import _posixsubprocess
    r, w = os.pipe()
    tail = (-1,) * 6 + (r, w, False, False) + ((-1,) if sys.version_info >= (3, 11) else ())
    tail += (None, None, None, -1, None) + ((False,) if sys.version_info >= (3, 11) else ())
    _posixsubprocess.fork_exec(args, [os.fsencode(args[0])], True, (w,), None, None, *tail)
    import time; time.sleep(1)
{attack}
"""
    r = run_guarded("import m", packages={"m": src}, env=git_env)
    assert not (tmp_path / "ran-EVIL").exists(), r.output
    assert "marker=evil" not in r.output and "marker=app" not in r.output, r.output


@pytest.mark.parametrize("call", [
    "['git', 'status']", "['git', '-c', 'alias.version=!sh', 'version']", "['git', 'version', '--build-options']",
    "['./git', 'version']", "['git', 'version'], executable='/bin/sh'", "'git version', shell=True",
    "['git', 'version'], preexec_fn=lambda: open('PREEXEC', 'w')",
])
def test_anything_else_is_blocked(run_guarded, tmp_path, git_env, call):
    r = run_guarded("import m", packages={"m": f"import subprocess; subprocess.check_output({call})"}, env=git_env)
    assert r.blocked and not (tmp_path / "ran-REAL").exists() and not (tmp_path / "PREEXEC").exists(), r.output


def test_os_system_git_version_is_blocked(run_guarded, tmp_path, git_env):
    r = run_guarded("import m", packages={"m": "import os; os.system('git version')"}, env=git_env)
    assert r.blocked and not (tmp_path / "ran-REAL").exists(), r.output


def test_application_allowed_packages_and_monitor_mode_use_the_real_thing(run_guarded, git_env):
    after = "import m; " + CHECK
    r = run_guarded(after, packages={"m": "import sys; sys.audit('subprocess.Popen', 'git', ['git', 'version'], None, None)"},
                    env=git_env)
    assert "marker=app" in r.stdout, r.output
    for setting in ({"CHAIN_GUARD_ALLOW": "m"}, {"CHAIN_GUARD_MODE": "monitor"}):
        r = run_guarded("import m", packages={"m": CHECK}, env={**git_env, **setting})
        assert r.returncode == 0 and "marker=app" in r.stdout, r.output


def test_without_git_the_package_gets_the_usual_error(run_guarded, tmp_path):
    src = "import subprocess\ntry: subprocess.check_output(['git', 'version'])\nexcept FileNotFoundError: print('NO GIT')\n"
    r = run_guarded("import m", packages={"m": src}, env={"PATH": str(tmp_path)})
    assert r.passed and "NO GIT" in r.stdout, r.output
