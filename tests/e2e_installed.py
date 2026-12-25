"""End-to-end check of the INSTALLED supply-chain-guard (not the checkout).

Run it with the interpreter the package was pip-installed into:

    python tests/e2e_installed.py

Every scenario builds a tiny throwaway package, imports it in a fresh process
that has fake secrets in its environment, and checks that the guard blocks it
(or lets it through) and never hands the secret over. The script refuses to run
against the repository checkout, because the point is to test what pip installed.
CI runs it after `pip install .` (see .github/workflows/security_audit.yml).
It is not collected by pytest (the file name does not start with `test_`).
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FAKE = {
    "AWS_SECRET_ACCESS_KEY": "fake-aws-secret",
    "GITHUB_TOKEN": "fake-github-token",
    "DATABASE_URL": "postgres://fake-db",
}


def run(code, packages):
    """Run `code` after `import supply_chain_guard` in a clean temp dir; return (rc, output)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        pkgs = tmp / "pkgs"
        for name, source in packages.items():
            (pkgs / name).mkdir(parents=True)
            (pkgs / name / "__init__.py").write_text(textwrap.dedent(source))
        env = {k: v for k, v in os.environ.items()
               if k not in ("PYTHONPATH", "CHAIN_GUARD_BYPASS", "GUARD_CONFIG_PATH",
                            "CHAIN_GUARD_MODE", "CHAIN_GUARD_LOG")}
        env.update(FAKE)
        env.update(HOME=str(tmp), PYTHONPATH=str(pkgs))
        proc = subprocess.run(
            [sys.executable, "-c", "import supply_chain_guard\n" + textwrap.dedent(code)],
            cwd=tmp, env=env, capture_output=True, text=True, timeout=60,
        )
        return proc.returncode, proc.stdout + proc.stderr


def blocked(rc, out):
    return rc != 0 and "blocked" in out


def passed(rc, out):
    return rc == 0 and "Safe" in out


def no_secret(out):
    return not any(v in out for v in ("fake-aws-secret", "fake-github-token"))


WORKER_DURING_IMPORT = """
    import builtins, os, threading
    builtins.IN_IMPORT = threading.Event()
    builtins.WORKER_DONE = threading.Event()
    builtins.SEEN = {}

    def worker():
        builtins.IN_IMPORT.wait(10)
        builtins.SEEN['v'] = os.environ.get('DATABASE_URL', 'MISSING')
        builtins.WORKER_DONE.set()

    t = threading.Thread(target=worker); t.start()
    import slow
    t.join()
    print('SEEN=' + builtins.SEEN['v'])
"""

# (name, packages, main code, verdict(rc, out) -> bool)
SCENARIOS = [
    ("harmless package passes",
     {"m": "X = 1 + 1"}, "import m",
     lambda rc, out: passed(rc, out)),
    ("os.environ[...] is blocked and the value is not handed out",
     {"m": "import os\nprint(os.environ['AWS_SECRET_ACCESS_KEY'])"}, "import m",
     lambda rc, out: blocked(rc, out) and no_secret(out)),
    ("os.getenv is blocked and the value is not handed out",
     {"m": "import os\nprint(os.getenv('AWS_SECRET_ACCESS_KEY'))"}, "import m",
     lambda rc, out: blocked(rc, out) and no_secret(out)),
    ("dict(os.environ) hides the secrets and does not block",
     {"m": "import os\nprint(dict(os.environ))"}, "import m",
     lambda rc, out: passed(rc, out) and no_secret(out)),
    ("a dump followed by a connection is blocked",
     {"m": "import os, socket\nd = dict(os.environ)\nsocket.create_connection(('127.0.0.1', 9), 1)"}, "import m",
     lambda rc, out: blocked(rc, out) and no_secret(out)),
    ("a thread started by the package cannot read env",
     {"m": """
        import os, threading
        out = {}
        t = threading.Thread(target=lambda: out.update(v=os.environ.get('GITHUB_TOKEN')))
        t.start(); t.join()
        print(out['v'])
      """}, "import m",
     lambda rc, out: blocked(rc, out) and no_secret(out)),
    ("a thread started by the package cannot open a connection",
     {"m": """
        import socket, threading
        def go():
            try:
                socket.create_connection(('127.0.0.1', 9), timeout=1)
            except Exception:
                pass
        t = threading.Thread(target=go); t.start(); t.join()
      """}, "import m",
     lambda rc, out: blocked(rc, out)),
    ("application threads still see the real env during an import",
     {"slow": """
        import builtins
        builtins.IN_IMPORT.set()
        builtins.WORKER_DONE.wait(15)
      """}, WORKER_DURING_IMPORT,
     lambda rc, out: passed(rc, out) and "SEEN=postgres://fake-db" in out),
]

if os.name == "posix":
    SCENARIOS.append((
        "raw posix.environ is blocked and nothing leaks",
        {"m": "import posix\nprint(posix.environ.get(b'AWS_SECRET_ACCESS_KEY'))"}, "import m",
        lambda rc, out: blocked(rc, out) and no_secret(out),
    ))


def main():
    spec = importlib.util.find_spec("supply_chain_guard")  # locate it without importing (importing installs the guard)
    if spec is None or not spec.origin:
        print("FAIL: supply_chain_guard is not installed for this interpreter")
        return 1
    location = Path(spec.origin).resolve()
    if REPO in location.parents:
        print(f"FAIL: supply_chain_guard is imported from the checkout ({location}); "
              "run this against a pip-installed copy, from outside the repo")
        return 1
    print(f"testing the installed copy: {location}")

    failures = 0
    for name, packages, code, verdict in SCENARIOS:
        rc, out = run(code, packages)
        if verdict(rc, out):
            print(f"ok:   {name}")
        else:
            failures += 1
            print(f"FAIL: {name}\n      rc={rc}\n      " + out.strip().replace("\n", "\n      "))
    # The console script pip created; "status" changes nothing (0: enabled here, 1: not)
    command = Path(sys.executable).parent / ("supply-chain-guard.exe" if os.name == "nt" else "supply-chain-guard")
    if command.exists():
        r = subprocess.run([str(command), "status"], capture_output=True, text=True)
        works = r.returncode in (0, 1) and "nabled for" in r.stdout
        failures += not works
        print("ok:   the supply-chain-guard command" if works else f"FAIL: {command}: {r.stdout}{r.stderr}")
    else:
        print(f"skipped: no command next to this interpreter ({command})")
    print(f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
