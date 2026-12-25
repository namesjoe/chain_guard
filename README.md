# supply-chain-guard

[![PyPI version](https://img.shields.io/pypi/v/supply-chain-guard.svg)](https://pypi.org/project/supply-chain-guard/)
[![Python Versions](https://img.shields.io/pypi/pyversions/supply-chain-guard.svg)](https://pypi.org/project/supply-chain-guard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Downloads](https://pepy.tech/badge/supply-chain-guard)](https://pepy.tech/project/supply-chain-guard)

A small, dependency-free guard that watches third-party Python packages **while they are being imported** and interrupts the import when a package does something a library should not do on load: reads well-known secrets, executes commands or opens a network connection.

> **Status: early-stage detection layer, not a sandbox.**
> It catches simple, common malicious patterns (see [Threat model](#threat-model)) and is easy to bypass for a determined attacker running code in the same process (see [Limitations](#limitations)). Use it as one layer of defense in depth, not as a security boundary.

PyPI: <https://pypi.org/project/supply-chain-guard/>

## Features

- **Secret environment variables are hidden, not just logged.** While a third-party package is being imported, `os.environ` (and `os.environb`, the raw `posix.environ`) is replaced by a proxy that hides the protected variables (for example `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`) from `os.environ[...]`, `.get()`, `os.getenv`, `.items()`, `.copy()` and iteration. The package never receives the value. Asking for a protected variable by name blocks the import; walking the whole environment, as many ordinary libraries do, only leaves the protected variables out and is reported. Setting a protected variable or checking for it with `in`, as `python-dotenv` does, does not block either: the write is ignored, the check is answered, both are reported.
- **Sensitive files are blocked before they are read.** Opening a protected path (`~/.ssh`, `~/.aws`, `~/.kube`, `/proc/self/environ`, ...) through `open`, `pathlib`, `io.open`, `os.open` or `shutil` raises `PermissionError` from the `open` audit event, before the file is opened. Paths are compared after `realpath`, so `chdir`, symlinks and `..` do not help. Moving, hard-linking, deleting or listing a protected path and opening it with `sqlite3.connect` are blocked too.
- **Network and processes are blocked during import.** `socket.connect`, `sendto`/`sendmsg` (UDP), forward DNS lookups (`getaddrinfo`, `gethostbyname`), `os.system`, `subprocess`, `multiprocessing`, `exec*`, `spawn`, `fork` and `forkpty`. Looking up C functions that would go around the guard (`getenv`, `open`, `system`, ...) through `ctypes` is blocked as well.
- **Dependency chains and culprit naming.** Imports triggered by the package happen inside the same watched window. The message names the package whose code did it, not just the one you imported. Only modules loaded in that window can be blamed, so a malicious package cannot frame a library that was already loaded.
- **Blocked imports are rolled back.** The culprit and the blocked import are removed from `sys.modules` and refused for the rest of the process.
- **Per-package allowlist.** `CHAIN_GUARD_ALLOW` or `allowed_packages` in the file named by `GUARD_CONFIG_PATH`; the block message tells you exactly how.
- **Monitor mode and a JSON log.** `CHAIN_GUARD_MODE=monitor` reports what packages do without blocking anything; `CHAIN_GUARD_LOG` writes every finding as a JSON line. See [Monitor mode](#monitor-mode-and-the-json-log).
- **The guard protects its own config.** A package cannot rewrite, delete or plant `.guardrc` (or the `GUARD_CONFIG_PATH` file) while it is imported, and `allowed_packages` is not trusted from a `.guardrc` in the working directory. It cannot set or delete the `CHAIN_GUARD_*` and `GUARD_CONFIG_PATH` variables either, so child processes keep their protection.
- **Thread-aware.** Your application's threads are not restricted; the importing thread and the threads the package starts are. Packages imported at the same time in different threads are each checked on their own. Threads a package leaves running stay restricted **after** the import: they cannot reach protected variables, protected files, processes or the guard itself. Their network use is allowed and only written to the JSON log.
- **Quiet on stdout, loud on mistakes.** Status goes to stderr; a broken config is a warning, not silence.
- **Configurable** (`.guardrc`, `GUARD_CONFIG_PATH`) and **dependency-free**.

## Installation

```bash
pip install supply-chain-guard
```

> **Installing the package does not enable the guard by itself.** Activate it with one of the options below.

## Usage

### Option 1: import it first (recommended)

Import the guard before anything else in your entry point:

```python
import supply_chain_guard  # protection starts here
import requests
# ... other imports
```

Only packages imported **after** this line are watched.

### Option 2: protect a whole environment

Write a `.pth` file into the environment's `site-packages`, so every Python process of that (virtual) environment loads the guard on startup:

```bash
python -c "
import os, site
path = os.path.join(site.getsitepackages()[0], 'supply_chain_guard.pth')
with open(path, 'w') as f:
    f.write('import supply_chain_guard\n')
print('Protection enabled:', path)
"
```

Run it with the interpreter (or activated virtual environment) you want to protect. To disable, delete that `.pth` file.

The repository also contains `supply_chain_guard/setup_protection.sh`, which installs the package from PyPI and writes the same `.pth` file. It is not included in the published wheel.

### Option 3: protect a Jupyter server

If you manage a Jupyter/IPython server for a team, you can load the guard in every kernel.

1. Install the package into the environment used by the kernels:
   ```bash
   pip install supply-chain-guard
   ```
2. Find the IPython startup directory (usually `~/.ipython/profile_default/startup/`):
   ```bash
   ipython locate profile default
   ```
   The startup scripts live in the `startup/` folder inside that profile directory.
3. Create `0_force_imports.py` in that startup directory:
   ```python
   try:
       import supply_chain_guard
   except ImportError as e:
       print(f"Supply Chain Guard is not available: {e}")
   ```
4. Restart the server. Every kernel now loads the guard before user code runs.

Users with write access to their own kernels can still remove it (see [Limitations](#limitations)).

## Configuration

The guard works with built-in defaults. To add your own rules, put a `.guardrc` JSON file in the **current working directory** of the process, or point to one with `GUARD_CONFIG_PATH`:

```json
{
  "version": "1.0",
  "blocked_env_vars": ["INTERNAL_CORP_TOKEN", "CUSTOM_DB_PASS"],
  "blocked_paths": ["/etc/internal_certs"]
}
```

```bash
export GUARD_CONFIG_PATH="/path/to/company_policy.json"
```

Notes:

- Rules are **additive**: they extend the built-in lists, they cannot remove entries.
- The built-in lists cover the usual names of cloud, CI, package publishing, AI, payment, messaging, database and crypto secrets, the files where command line tools keep logins, shell history, browser profiles and wallets. The exact entries are `DEFAULT_ENV_VARS` and `DEFAULT_PATHS` in [`policy.py`](https://github.com/namesjoe/chain_guard/blob/main/supply_chain_guard/policy.py). `.env` files are not covered: add the path of yours.
- `blocked_paths` entries are matched as **substrings** of the path (after `~` expansion), so `/.github` also matches `/repo/.github/workflows`.
- A missing config file is fine. An unreadable or invalid one is reported as a warning on stderr and the built-in rules apply.
- While a package is being imported it cannot modify, truncate, delete, replace or link-over a file named `.guardrc` or the file `GUARD_CONFIG_PATH` points to (reading is allowed). After the import window your own code can edit them as usual.
- Set `CHAIN_GUARD_BYPASS=1` to disable the guard completely, for example for build tools like `twine`. This turns off all protection for that process.

### Allowing a trusted package

When the guard blocks a package you trust (typically your own module that reads `DATABASE_URL`, or an internal library), allow that one package instead of turning the guard off. Either way, the setting is read when the guard starts, so set it **before** starting Python:

```bash
export CHAIN_GUARD_ALLOW=myproject_settings,internal_lib     # comma-separated import names
```

or in the JSON file that `GUARD_CONFIG_PATH` points to:

```json
{ "allowed_packages": ["myproject_settings", "internal_lib"] }
```

`allowed_packages` is **not honoured in a `.guardrc` found in the working directory** (it is ignored with a warning). Any code running in that directory can write the file, including a package during its own import, and would otherwise be able to allow itself on the next run. `CHAIN_GUARD_ALLOW` and the file named by `GUARD_CONFIG_PATH` are chosen by whoever starts the process. `blocked_env_vars` and `blocked_paths` can only make the guard stricter, so they are still read from `./.guardrc`.

- An allowed package is **not restricted**: it sees the real environment variables, files and network. Only allow code you trust.
- `pkg` also allows `pkg.sub`. The allowed package's **own dependencies are still checked**.
- An allowed package is recognised by the code Python loaded for it, not by its name alone: code that merely carries the name is not trusted (see [Limitations](#limitations) for what remains). If an allowed module runs other files through a helper library (as `django-split-settings` does), the helper is reported and must be allowed too.
- The allowance also holds when the module is imported by a watched package (for example a framework importing your settings module). The package that does the importing is not excused for what it does itself.
- The block message names the package that caused it and shows exactly this setting, for example:

```text
⛔ sheep_pkg blocked!
   read env GITHUB_TOKEN (in wolf_pkg)
   To allow wolf_pkg (only if you trust it), either:
     - set CHAIN_GUARD_ALLOW=wolf_pkg before starting Python, or
     - add "allowed_packages": ["wolf_pkg"] to the JSON file that
       GUARD_CONFIG_PATH points to (a .guardrc in the working directory is not
       trusted for this).
   An allowed package is not monitored; its own dependencies still are.
   Restarting without changing this blocks it again.
```

- After a block, the culprit and the blocked import are refused for the rest of the process (`blocked earlier`), because their code must not run again unchecked. Restarting alone does not help: the same package is blocked again until it is allowed.

### Monitor mode and the JSON log

To see what your dependencies do before you let the guard block them:

```bash
export CHAIN_GUARD_MODE=monitor             # default: enforce
export CHAIN_GUARD_LOG=/path/to/guard.jsonl # optional, works in both modes
```

or `"mode"` and `"log_file"` in the file that `GUARD_CONFIG_PATH` points to (the environment variables win).

> **Monitor mode does not protect you.** Packages get the real secrets, files, network and processes. Use it only with packages you already run.

- Nothing is blocked or quarantined, with one exception: changing the guard itself (its config, log, environment variables or import hook) is still refused and fails the import.
- An unknown mode is reported as a warning and treated as `enforce`.
- Like `allowed_packages`, both settings are ignored with a warning in a `.guardrc` found in the working directory: a package could have written it.

The log gets one JSON object per line. A finding is written before the package goes on, so it survives a package that kills the process:

```json
{"v": 1, "type": "finding", "time": "2026-12-22T20:48:47+00:00", "pid": 9364, "import": "git", "culprit": "git.cmd", "kind": "process", "target": "git", "action": "record", "after_import": false}
{"v": 1, "type": "import", "time": "2026-12-22T20:48:47+00:00", "pid": 9364, "import": "git", "error": null, "result": "recorded", "findings": 1}
```

- `type`: `start` (once per process), `finding`, `import` (when an outermost import ends).
- `kind`: `env.read`, `env.dump`, `env.exists`, `env.write`, `env.delete`, `file.open`, `file.list`, `file.change`, `guard.modify`, `process`, `process.version` (`git version`, see below), `native` (a C function through `ctypes`), `net.connect`, `net.send`, `net.dns`. `action`: `block`, `hide` (an environment dump without the protected variables), `ignore` (a dropped write to a protected variable), `refuse` (a program that only lists fonts, see below) or `record`. `after_import` is true for a finding in a thread the package left running. `result`: `clean`, `recorded` (findings, but the import went on) or `blocked`.
- Values of variables and contents of files are never logged, but targets are: paths, host names, and the full command line of `os.system`. The file is created readable by its owner only.

## What happens on detection

If a watched package reads a listed variable or path, runs a process or opens a socket during import, the import fails:

```text
🔍 Checking: malware_pkg   ⛔ blocked
ImportError: ⛔ malware_pkg blocked!
   read env AWS_SECRET_ACCESS_KEY
   To allow malware_pkg (only if you trust it), either: ...
```

Packages that do none of this are reported as `✅ Safe`. If a package walked the whole environment, the line below it lists the protected variables that were hidden; ignored writes and presence checks are listed the same way. So are attempts to start `fc-list` or `system_profiler`, which `matplotlib` uses to find fonts: they are refused, but do not fail the import. `git version`, which GitPython runs on import, is let through: the guard starts the `git` that was on `PATH` when the guard started, in a clean environment, whatever the package passed. Any other `git` command during an import is blocked. All guard messages are written to **stderr**, so stdout stays clean for programs that use it as a data channel. If stderr is closed or missing, the guard stays silent instead of failing.

## How it works

```mermaid
graph TD
    A["import of a third-party package"] --> B["meta_path finder wraps its loader"]
    B --> C["Outermost import opens a watch window"]
    C --> D["os.environ replaced by a hiding proxy"]
    C --> E["Audit hook: open, socket, DNS, process events"]
    D --> F{"Anything recorded?"}
    E --> F
    F -->|Yes| G["Roll back, quarantine, ImportError naming the culprit"]
    F -->|No| H["Package stays loaded"]
```

1. `SafeImportHook` is inserted at the front of `sys.meta_path`. For every module that is not part of the standard library (and not allowed) it wraps the loader in a `SafeLoader`. Modules blocked earlier are refused.
2. When the outermost third-party import starts, `SafeLoader` opens a window: it swaps `os.environ`, `os.environb` and `posix.environ` for a proxy that hides protected variables and records attempts. Nested imports run inside the same window; imports in other threads get their own.
3. A PEP 578 audit hook (`sys.addaudithook`) handles `open` (protected paths, and writes to the guard's config), socket connect/send, DNS, process and file-removal events for the importing thread and the threads the package starts, the latter for as long as they run. Because the `open` event fires before the file is opened, the content never reaches the package.
4. When the import finishes the proxy is removed. If anything was recorded, the culprit (found from the call stack, restricted to modules loaded in this window) and the blocked import are purged from `sys.modules`, quarantined, and `ImportError` is raised.

Standard-library modules are recognized by their location (the interpreter's stdlib directory from `sysconfig`), so packages in `site-packages` or Debian/Ubuntu `dist-packages` are watched the same way.

## Threat model

**In scope.** Typical malicious or typosquatted packages that, as a side effect of `import`:

- read well-known secret environment variables by any Python route (`os.environ[...]`, `.get`, `os.getenv`, `.items()`, `.copy()`, `dict(os.environ)`, `posix.environ`, `/proc/self/environ`);
- read well-known credential files by any Python route (`open`, `pathlib`, `io.open`, `os.open`), including through symlinks and relative paths;
- start processes (`os.system`, `subprocess`, `multiprocessing`, `exec*`, `spawn`, `fork`);
- connect, send UDP or resolve DNS names to carry data out;
- try to allow themselves by editing the guard's config, or switch the guard off with a plain assignment.

**Out of scope.**

- Targeted attackers who know about this tool.
- Anything that runs before the guard is imported, including other `.pth` files and `sitecustomize`.
- Native code (C extensions; `ctypes` beyond a check of function names).
- Behavior after the import has finished (functions the application calls later, `atexit` handlers, timers and callbacks that run on the application's own threads). Threads the package started during the import are the exception: they stay restricted, except for the network.
- The installation and build stage (`setup.py`, build backends, wheels). Nothing is analyzed before a package is installed.
- Compromised releases whose source looks clean at import time.

## Limitations

Known gaps. Several are tracked as strict `xfail` tests (`tests/test_known_bypasses.py`):

- **Variables that are not on the list are visible.** A package that copies the whole environment during import gets every variable except the protected ones, and the import is not blocked for that alone. Sending the copy out during the import is blocked, sending it later is not. Add your own secrets to `blocked_env_vars`.
- **An incomplete copy may stay in the package.** A package that copies the environment at import and uses the copy later will not find the protected variables in it. Allow the package if it needs them.
- **Native code bypasses Python's audit events.** C extensions reach files, network and processes with no Python event. For `ctypes` the guard checks the names of the functions looked up, which stops `ctypes.CDLL(None).getenv` but not a call through a raw address (`test_libc_function_by_address`). This cannot be closed from inside the process; it needs an OS-level layer (seccomp, Landlock, an egress filter).
- **Pre-connected sockets.** `send()` on a socket that was connected before the window raises no event (`test_send_on_preconnected_socket`).
- **Not a security boundary.** Plain attempts to switch the guard off (assigning to its policy or hook, removing it from `sys.meta_path`) are refused, but code running in the same process can still find a way (`test_package_can_disable_the_hook`).
- **Allowed names can be planted.** A package imported before an allowed one can put its own module of that name first on `sys.path`, and it is trusted (`test_planted_module_under_an_allowed_name`). Import allowed packages first.
- **Import time only.** Once the import has finished, only the threads the package left running are watched. Code that runs later on the application's threads (`atexit`, signal timers, callbacks) is not.
- **Threads left running can use the network.** Otherwise honest background threads (telemetry, for example) would break. Variables that are not on the list can leave this way; the connection is in the JSON log if one is configured.
- **A refusal after the import cannot fail the import.** The operation is refused inside the thread (`PermissionError` or `KeyError`) and reported on stderr; the package stays loaded. If a package's thread runs your callback in its own loop, the callback is restricted too, and so is a task you give to a pool whose threads the package started during its import (a pool that starts its threads when you submit work is fine): allow the package.
- **Changes after the import.** A package can also edit `.guardrc` after import, outside the window.
- **Weak spots in file matching.** `blocked_paths` match as substrings (a directory like `.sshfoo` also matches); SQL `ATTACH` opens a second SQLite file unseen (`test_sqlite_attach`).
- **Packages that run a program on import are blocked**, except for the font lists of `matplotlib` and the `git version` of GitPython (see [What happens on detection](#what-happens-on-detection)). Of 100 popular PyPI packages (`benchmarks/popular/`, Python 3.12 on Linux, import only), none is blocked. Known to be blocked: `azure-identity` (runs `uname`), `python-binance` (runs `ldconfig` through `cffi`) and GitPython with `GIT_PYTHON_GIT_EXECUTABLE` set to another program. The block message names the package to allow.
- **`matplotlib` may miss fonts.** The guard does not let it run `fc-list` or `system_profiler`, so it finds only fonts in the standard directories and keeps that list in its cache. If a font is missing, set `CHAIN_GUARD_ALLOW=matplotlib` and delete the `fontlist-*.json` file in `matplotlib.get_cachedir()`.
- **Benign dependencies stay loaded.** After a block, the culprit and the blocked import are removed, but unrelated dependencies they imported remain (re-importing a C extension such as numpy is unsafe).
- **Writes to protected variables are dropped.** A package that sets `DATABASE_URL` during its import (for example by calling `load_dotenv()`) does not get it set: the write is ignored and reported. Load `.env` files from your application, or allow the package.
- **Names of protected variables are not secret.** `'GITHUB_TOKEN' in os.environ` tells a package that the variable is set, never its value.
- **False positives.** Your own modules are watched too: application code that reads `DATABASE_URL` at import time is blocked. Allow it per package (see above); there are no finer-grained policies yet.
- **Blocked modules are emptied.** Python may hand a blocked module to another thread that was waiting for the same import, so its contents are removed: using it raises `ImportError`. C extensions are left as they are.
- **Removing the import hook blames every package being imported at that moment.** Nothing tells which of them did it, so an innocent one may be blocked as well.
- **Quarantine is in memory.** A restart clears it, but the same package is blocked again unless allowed.
- **Platforms.** Tested on Ubuntu and macOS with Python 3.9-3.13. Windows is untested.

## Roadmap

Planned work, in rough priority order:

1. Per-package capability policies (allow only a given variable, path or host per package, not the whole guard).
2. An OS-level export of the rules (seccomp/Landlock/egress filter) for native code.
3. A pre-install scanner for sdist/wheel artifacts that does not execute code: build-hook analysis, binary and high-entropy files, and a comparison of release artifacts with the source repository tag.
4. A benchmark on malicious-package datasets (popular clean packages: `benchmarks/popular/`).

## Development

```bash
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
pytest
```

- `tests/` runs every check in an isolated subprocess. `test_current_behavior.py` must pass; `test_known_bypasses.py` documents open gaps as strict `xfail` tests, so closing a gap makes its test fail until the marker is removed.
- `test_packages/` contains small installable packages used as fixtures: a clean package, packages that read secrets or run commands at import, and a dependency chain (`sheep_pkg` depends on `wolf_pkg`).
- `tests/e2e_installed.py` is an end-to-end check of the **installed** package (not the checkout). It builds throwaway packages, imports each in a fresh process with fake secrets in the environment, and checks that the guard blocks or passes them as expected and never hands a secret over. Scenarios cover the environment (`os.environ[...]`, `os.getenv`, `dict(os.environ)`, the raw `posix.environ`), packages that act through a thread they started themselves, and the application's own threads staying unaffected while a package is imported. It refuses to run against the repository checkout, which includes an editable install (`pip install -e .`, as used for the unit tests): use a separate environment with a regular `pip install .`, and run it from outside the repo:

  ```bash
  pip install . && cd /tmp && python /path/to/repo/tests/e2e_installed.py
  ```

- CI runs the suite on Ubuntu with Python 3.9-3.13, and on the Ubuntu system Python (`dist-packages` layout). macOS is checked locally with `scripts/crosscheck.sh`, not in CI. It smoke-tests the installed package and runs `tests/e2e_installed.py` against the pip-installed copy, both in a regular environment and in the `dist-packages` layout. Windows is not tested.

## Motivation

Typosquatting, dependency confusion and hidden payloads in third-party packages are well-known supply-chain risks. This project is a small, practical layer related to the goals of secure-software guidance such as NIST SP 800-218 (SSDF) and U.S. Executive Order 14028; it is **not** a compliance product and makes no compliance claims.

## License

MIT, see [LICENSE](LICENSE).
