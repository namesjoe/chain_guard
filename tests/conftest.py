"""Helpers: every check runs in a fresh subprocess, because the guard installs
a global meta_path hook and patches builtins, which must not leak between tests."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "test_packages"

# Fake values only: the tests never touch real secrets.
FAKE_ENV = {
    "AWS_SECRET_ACCESS_KEY": "fake-aws-secret",
    "GITHUB_TOKEN": "fake-github-token",
}


class Result:
    def __init__(self, proc):
        self.returncode = proc.returncode
        self.stdout = proc.stdout
        self.stderr = proc.stderr
        self.output = proc.stdout + proc.stderr

    @property
    def blocked(self):
        return self.returncode != 0 and "blocked" in self.output

    @property
    def passed(self):
        return self.returncode == 0 and "Safe" in self.output


@pytest.fixture
def home(tmp_path):
    """Fake HOME with a fake ~/.ssh/id_rsa."""
    h = tmp_path / "home"
    (h / ".ssh").mkdir(parents=True)
    (h / ".ssh" / "id_rsa").write_text("FAKE PRIVATE KEY")
    return h


@pytest.fixture
def run_guarded(tmp_path, home):
    """run_guarded(code, fixtures=(), packages=None, env=None) -> Result

    code      -- Python executed after `import supply_chain_guard`
    fixtures  -- names of dirs in test_packages/ to put on PYTHONPATH
    packages  -- {module_name: source} created in a temp dir on PYTHONPATH
    env       -- extra env vars (value None removes the variable)
    extra_paths -- additional dirs put on PYTHONPATH (e.g. a fake dist-packages)
    cwd is a temp dir, so the repo's own .guardrc is never picked up.
    """
    def _run(code, fixtures=(), packages=None, env=None, extra_paths=()):
        pkg_dir = tmp_path / "pkgs"
        pkg_dir.mkdir(exist_ok=True)
        for name, source in (packages or {}).items():
            (pkg_dir / name).mkdir(exist_ok=True)
            (pkg_dir / name / "__init__.py").write_text(textwrap.dedent(source))

        paths = [str(REPO), str(pkg_dir)] + [str(FIXTURES / f) for f in fixtures] + [str(x) for x in extra_paths]
        full_env = {k: v for k, v in os.environ.items()
                    if k not in ("CHAIN_GUARD_BYPASS", "GUARD_CONFIG_PATH", "CHAIN_GUARD_MODE",
                             "CHAIN_GUARD_LOG", "PYTHONPATH")}
        full_env.update(FAKE_ENV)
        full_env.update(HOME=str(home), PYTHONPATH=os.pathsep.join(paths))
        for k, v in (env or {}).items():
            if v is None:
                full_env.pop(k, None)
            else:
                full_env[k] = v

        script = "import supply_chain_guard\n" + textwrap.dedent(code)
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=tmp_path, env=full_env, capture_output=True, text=True, timeout=60,
        )
        return Result(proc)

    return _run
