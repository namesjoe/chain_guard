"""The supply-chain-guard command, each time in a virtual environment of its own."""
import os
import subprocess
import sys
import venv

import pytest

from conftest import REPO

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
SECRET = {"GITHUB_TOKEN": "fake-github-token"}


@pytest.fixture
def env(tmp_path):
    """env(*args) runs the Python of a new venv that can import the guard."""
    venv.create(tmp_path / "v", with_pip=False, symlinks=True)
    site_packages = next((tmp_path / "v" / "lib").glob("python*")) / "site-packages"
    (site_packages / "a_repo.pth").write_text(f"{REPO}\n")
    (site_packages / "thief.py").write_text("import os; print('GOT', os.environ['GITHUB_TOKEN'])")

    def run(*args, **extra):
        environ = {k: v for k, v in os.environ.items() if not k.startswith(("CHAIN_GUARD", "GUARD_", "PYTHON"))}
        return subprocess.run([str(tmp_path / "v" / "bin" / "python"), *args], cwd=tmp_path, text=True,
                              env={**environ, **SECRET, **extra}, capture_output=True, timeout=60)
    run.pth = site_packages / "supply_chain_guard.pth"
    run.site_packages = site_packages
    run.command = lambda *args, **extra: run("-m", "supply_chain_guard_cli", *args, **extra)
    return run


def test_enable_status_disable(env):
    assert env.command("status").returncode == 1
    assert "GOT fake" in env("-c", "import thief").stdout

    r = env.command("enable")
    assert r.returncode == 0 and str(env.pth) in r.stdout, r.stderr
    r = env("-c", "import thief")
    assert r.returncode != 0 and "blocked" in r.stderr and "GOT" not in r.stdout
    r = env.command("status")
    assert r.returncode == 0 and r.stdout.startswith("Enabled"), r.stdout
    assert env.command("enable").returncode == 0  # again

    assert env.command("disable").returncode == 0
    assert not env.pth.exists() and env.command("status").returncode == 1
    assert "GOT fake" in env("-c", "import thief").stdout
    assert "nothing to do" in env.command("disable").stdout


def test_the_command_does_not_start_the_guard(env):
    r = env.command("status")
    assert "Supply Chain Guard" not in r.stderr, r.stderr


def test_a_file_somebody_else_wrote_is_left_alone(env):
    env.pth.write_text("import supply_chain_guard, my_own_setup\n")
    for command in ("enable", "disable"):
        r = env.command(command)
        assert r.returncode == 2 and "not written by this command" in r.stderr, r.stderr
    assert "my_own_setup" in env.pth.read_text()


def test_bypass_is_reported(env):
    r = env.command("enable", CHAIN_GUARD_BYPASS="1")
    assert r.returncode == 2 and "CHAIN_GUARD_BYPASS" in r.stderr, r.stderr
    r = env.command("status", CHAIN_GUARD_BYPASS="1")
    assert r.returncode == 1 and "CHAIN_GUARD_BYPASS" in r.stdout, r.stdout


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root may write anywhere")
def test_no_permission_is_a_message_not_a_traceback(env):
    env.site_packages.chmod(0o555)
    try:
        r = env.command("enable")
    finally:
        env.site_packages.chmod(0o755)
    assert r.returncode == 2 and "Traceback" not in r.stderr and "error:" in r.stderr, r.stderr


@pytest.mark.parametrize("attack", [
    "os.remove(PTH)", "open(PTH, 'w').close()", "os.rename(PTH, PTH + '.off')",
    "import supply_chain_guard_cli as c; c.disable()",
])
def test_a_package_cannot_disable_the_guard_for_the_next_run(env, attack):
    assert env.command("enable").returncode == 0
    (env.site_packages / "evil.py").write_text(f"import os\nPTH = {str(env.pth)!r}\n{attack}\n")
    r = env("-c", "import evil")
    assert r.returncode != 0 and "blocked" in r.stderr, r.stderr
    assert env.pth.read_text() == "import supply_chain_guard\n"
    assert env.command("status").returncode == 0
