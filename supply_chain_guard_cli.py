"""The `supply-chain-guard` command: enable, disable, status.

Turns the guard on for a whole Python environment with a .pth file, which Python reads at
every start. A module of its own: importing supply_chain_guard would start the guard here."""
import argparse
import importlib.util
import os
import site
import subprocess
import sys
import sysconfig
from importlib import metadata

PTH_NAME = "supply_chain_guard.pth"
PTH_LINE = "import supply_chain_guard\n"

# Asks a new process, because only that shows what programs of this environment will get.
_PROBE = ("import sys; print('ACTIVE' if any(type(f).__name__ == 'SafeImportHook' "
          "for f in sys.meta_path) else 'INACTIVE')")


def _target():
    return os.path.join(sysconfig.get_path("purelib"), PTH_NAME)


def _existing():
    """Every activation file Python would read, wherever it was written."""
    directories = [sysconfig.get_path("purelib"), *site.getsitepackages()]
    if site.ENABLE_USER_SITE:
        directories.append(site.getusersitepackages())
    paths = dict.fromkeys(os.path.join(d, PTH_NAME) for d in directories)
    found = {}
    for path in paths:
        if os.path.isfile(path):
            found.setdefault(os.path.realpath(path), path)
    return list(found.values())


def _is_ours(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().strip() == PTH_LINE.strip()


def _is_active():
    probe = subprocess.run([sys.executable, "-c", _PROBE], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True)
    return "ACTIVE" in probe.stdout.split()


def _fail(message):
    print(f"error: {message}", file=sys.stderr)
    return 2


def enable():
    path = _target()
    if importlib.util.find_spec("supply_chain_guard") is None:
        return _fail(f"supply_chain_guard is not installed for {sys.executable}")
    if os.path.lexists(path) and not (os.path.isfile(path) and _is_ours(path)):
        return _fail(f"{path} exists and was not written by this command; check it and remove it first")
    with open(path, "w", encoding="utf-8") as f:
        f.write(PTH_LINE)
    if not _is_active():
        reason = ("CHAIN_GUARD_BYPASS=1 is set" if os.environ.get("CHAIN_GUARD_BYPASS") == "1"
                  else f"run {sys.executable} to see its error")
        return _fail(f"{path} is written, but the guard does not start: {reason}")
    print(f"Enabled for every program run by {sys.executable}\n  {path}\n"
          "Run `supply-chain-guard disable` before you uninstall the package.")
    return 0


def disable():
    paths = _existing()
    for path in paths:
        if not _is_ours(path):
            return _fail(f"{path} was not written by this command; check it and remove it yourself")
    for path in paths:
        os.remove(path)
        print(f"Removed {path}")
    if _is_active():
        return _fail("the guard still starts: something else in this environment loads it")
    print(f"Disabled for {sys.executable}" if paths else f"Not enabled for {sys.executable}, nothing to do")
    return 0


def status():
    active, paths = _is_active(), _existing()
    print(f"{'Enabled' if active else 'Not enabled'} for {sys.executable}")
    for path in paths:
        print(f"  {path}")
    if paths and not active:
        print("  The file is there, but the guard does not start"
              + (": CHAIN_GUARD_BYPASS=1 is set" if os.environ.get("CHAIN_GUARD_BYPASS") == "1" else ""))
    return 0 if active else 1


def _version():
    try:
        return metadata.version("supply-chain-guard")
    except metadata.PackageNotFoundError:
        return "not installed"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="supply-chain-guard",
        description="Turn the import-time guard on or off for the Python environment this command is installed in.")
    parser.add_argument("--version", action="version", version=_version())
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    commands.required = True
    for function, text in ((enable, "start the guard in every Python process of this environment"),
                           (disable, "stop doing that"),
                           (status, "tell whether the guard starts (exit code 0: yes, 1: no)")):
        commands.add_parser(function.__name__, help=text).set_defaults(function=function)
    try:
        return parser.parse_args(argv).function()
    except OSError as e:
        return _fail(f"{e}. Use an account that may change this environment, or a virtual environment")


if __name__ == "__main__":
    sys.exit(main())
