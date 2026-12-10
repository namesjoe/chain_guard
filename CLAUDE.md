# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`supply-chain-guard` (PyPI) is a runtime guard against malicious third-party Python packages. It has no dependencies and no real test suite. The whole implementation is a single file, `supply_chain_guard/__init__.py`, which **installs itself as a side effect of being imported** (`install()` is called at module level).

## Commands

```bash
python3 -m venv venv && source venv/bin/activate
pip install -e .                      # dev install
python -m build                       # build sdist/wheel into dist/

# Manual testing: run a test package under the guard (PYTHONPATH avoids installing it)
export AWS_SECRET_ACCESS_KEY=x GITHUB_TOKEN=y
PYTHONPATH=. python -c "import supply_chain_guard, malware_pkg" # with test_packages/malware_pkg on PYTHONPATH
```

There is no pytest/lint config. CI (`.github/workflows/security_audit.yml`) installs the **PyPI release** (via `setup_protection.sh`), not the checkout, so it does not test local changes. Its `! python -c "import ..."` lines also never fail the step under `bash -e`, so a green CI means nothing.

Test fixtures live in `test_packages/` (each is a tiny installable package):
- `clean_pkg` – should pass (note: its `secret_function` only reads env when called, not at import)
- `malware_pkg` – reads `AWS_SECRET_ACCESS_KEY` at import → must be blocked
- `malware_telemetry` – `os.system` + `socket.connect` at import → must be blocked by the audit hook
- `sheep_pkg` → depends on `wolf_pkg`, which reads `GITHUB_TOKEN` at import (dependency-chain case)
- `underscore_pkg/_evil` – known bypass: top-level names starting with `_` are skipped by `find_spec`

## Architecture

Two cooperating mechanisms, both in `supply_chain_guard/__init__.py`:

1. **`SafeImportHook`** is inserted at `sys.meta_path[0]`. Its `find_spec` delegates to the other finders, and for any non-stdlib result swaps `spec.loader` for a `SafeLoader`. It skips names starting with `_`, `pip*`, `setuptools*`, `supply_chain_guard*` and builtins. Stdlib is detected by `_is_stdlib_origin`: the file must live under `sysconfig` stdlib/platstdlib and not inside a nested `site-packages`/`dist-packages` (so Debian/Ubuntu `dist-packages` are checked on Linux just as on macOS).
2. **`SafeLoader.exec_module`** tracks `exec_depth`. Only the *outermost* import (depth 0) is "top-level": it monkey-patches `os.environ.get`, `os.environ.__getitem__` and `builtins.open` to record accesses to `DANGEROUS_ENV_VARS` / `DANGEROUS_PATHS` into `hook.detected_in_chain`, then restores them in `finally`. Nested imports triggered by the package are covered by the same patch window. After the real load, any recorded detection raises `ImportError`, so detection happens *after* the read.
3. **`sys.addaudithook(hook.audit_hook)`** (PEP 578) raises `PermissionError` for `os.system`, `subprocess.Popen` and `socket.connect`, only while `hook.top_level_module` is set.

State (`exec_depth`, `top_level_module`, `detected_in_chain`) lives on the single hook instance and is not thread-safe.

Config: `DANGEROUS_ENV_VARS` / `DANGEROUS_PATHS` are module-level sets extended at import from `$GUARD_CONFIG_PATH` or `./.guardrc` (JSON with `blocked_env_vars`, `blocked_paths`; errors are silently swallowed). Paths match as **substrings** after `expanduser`. `CHAIN_GUARD_BYPASS=1` disables installation entirely.

## Activation / packaging gotchas

- Protection only runs if something imports the module: either the user's first line, or `supply_chain_guard.pth` (`import supply_chain_guard`) placed in `site-packages`.
- `pyproject.toml` declares the `.pth` via `tool.setuptools.data-files`, which puts it in `<prefix>/` (the wheel's `.data/data/`), **not** `site-packages`, so a plain `pip install` does not activate the guard. `setup_protection.sh` writes the `.pth` into `site-packages` manually, but is not shipped in the wheel.
- `setup.py` is stale (version 0.1.0, `python_requires>=3.6`, a useless `console_scripts` entry); `pyproject.toml` (version 0.4.x) is authoritative.
- Mixed tabs/spaces in `__init__.py`, and comments mix Russian and English; match the surrounding block's indentation when editing.

## Known limitations (documented in prior review, not yet fixed)

Bypasses/gaps are intentional context, not bugs to rediscover: `os.environ.items()`/`copy()`, `os.environ[...]` (instance-level dunder patch has no effect), `io.open`/`os.open`/`pathlib`, UDP `sendto`/DNS, `exec*`/`spawn`/`fork`, a package mutating the hook from inside the same process, the `_`/`pip*` name-prefix exemptions, a blocked package's dependencies staying cached in `sys.modules`, and false positives on the user's own modules reading e.g. `DATABASE_URL`. A planned README rewrite should state these honestly (threat model + limitations) rather than claim sandbox-level protection.
