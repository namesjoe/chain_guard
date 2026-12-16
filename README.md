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

- **Secret environment variables are hidden, not just logged.** While a third-party package is being imported, `os.environ` (and `os.environb`, the raw `posix.environ`) is replaced by a proxy that hides the protected variables (for example `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`) from `os.environ[...]`, `.get()`, `os.getenv`, `in`, `.items()`, `.copy()` and iteration. The package never receives the value; the attempt blocks the import.
- **Sensitive files are blocked before they are read.** Opening a protected path (`~/.ssh`, `~/.aws`, `~/.kube`, `/proc/self/environ`, ...) through `open`, `pathlib`, `io.open`, `os.open` or `shutil` raises `PermissionError` from the `open` audit event, before the file is opened. Paths are compared after `realpath`, so `chdir`, symlinks and `..` do not help.
- **Network and processes are blocked during import.** `socket.connect`, `sendto`/`sendmsg` (UDP), forward DNS lookups (`getaddrinfo`, `gethostbyname`), `os.system`, `subprocess`, `exec*`, `spawn`, `fork` and `forkpty`.
- **Dependency chains and culprit naming.** Imports triggered by the package happen inside the same watched window. The message names the package whose code did it, not just the one you imported. Only modules loaded in that window can be blamed, so a malicious package cannot frame a library that was already loaded.
- **Blocked imports are rolled back.** The culprit and the blocked import are removed from `sys.modules` and refused for the rest of the process.
- **Per-package allowlist.** `CHAIN_GUARD_ALLOW` or `allowed_packages` in the file named by `GUARD_CONFIG_PATH`; the block message tells you exactly how.
- **The guard protects its own config.** A package cannot rewrite, delete or plant `.guardrc` (or the `GUARD_CONFIG_PATH` file) while it is imported, and `allowed_packages` is not trusted from a `.guardrc` in the working directory.
- **Thread-aware.** Threads that were already running before the import (your application's) are not restricted; the importing thread and threads the package starts are.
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

- An allowed package is **not wrapped and not restricted**: it sees the real environment variables, files and network. Only allow code you trust.
- `pkg` also allows `pkg.sub`. The allowed package's **own dependencies are still checked**.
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

## What happens on detection

If a watched package reads a listed variable or path, runs a process or opens a socket during import, the import fails:

```text
🔍 Checking: malware_pkg   ⛔ blocked
ImportError: ⛔ malware_pkg blocked!
   read env AWS_SECRET_ACCESS_KEY
   To allow malware_pkg (only if you trust it), either: ...
```

Packages that do none of this are reported as `✅ Safe`. All guard messages are written to **stderr**, so stdout stays clean for programs that use it as a data channel. If stderr is closed or missing, the guard stays silent instead of failing.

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

1. `SafeImportHook` is inserted at the front of `sys.meta_path`. For every module that is not part of the standard library (and not allowed or exempt) it wraps the loader in a `SafeLoader`. Modules blocked earlier are refused.
2. When the outermost third-party import starts, `SafeLoader` opens a window: it swaps `os.environ`, `os.environb` and `posix.environ` for a proxy that hides protected variables and records attempts. Nested imports run inside the same window.
3. A PEP 578 audit hook (`sys.addaudithook`) handles `open` (protected paths, and writes to the guard's config), socket connect/send, DNS, process and file-removal events for the importing thread and threads started during the import. Because the `open` event fires before the file is opened, the content never reaches the package.
4. When the import finishes the proxy is removed. If anything was recorded, the culprit (found from the call stack, restricted to modules loaded in this window) and the blocked import are purged from `sys.modules`, quarantined, and `ImportError` is raised.

Standard-library modules are recognized by their location (the interpreter's stdlib directory from `sysconfig`), so packages in `site-packages` or Debian/Ubuntu `dist-packages` are watched the same way.

## Threat model

**In scope.** Typical malicious or typosquatted packages that, as a side effect of `import`:

- read well-known secret environment variables by any Python route (`os.environ[...]`, `.get`, `os.getenv`, `.items()`, `.copy()`, `dict(os.environ)`, `posix.environ`, `/proc/self/environ`);
- read well-known credential files by any Python route (`open`, `pathlib`, `io.open`, `os.open`), including through symlinks and relative paths;
- start processes (`os.system`, `subprocess`, `exec*`, `spawn`, `fork`);
- connect, send UDP or resolve DNS names to carry data out;
- try to allow themselves by editing the guard's config.

**Out of scope.**

- Targeted attackers who know about this tool.
- Anything that runs before the guard is imported, including other `.pth` files and `sitecustomize`.
- Native code (C extensions, `ctypes`).
- Behavior after the import has finished (functions called later, `atexit` handlers, the application's own threads).
- The installation and build stage (`setup.py`, build backends, wheels). Nothing is analyzed before a package is installed.
- Compromised releases whose source looks clean at import time.

## Limitations

Known gaps. Several are tracked as strict `xfail` tests (`tests/test_known_bypasses.py`):

- **Native code bypasses Python's audit events.** `ctypes` (for example `ctypes.CDLL(None).open(...)`) and C extensions reach files, network and processes with no Python event. This cannot be closed from inside the process; it needs an OS-level layer (seccomp, Landlock, an egress filter). Tracked by `test_ctypes_libc_open`.
- **Pre-connected sockets.** `send()` on a socket that was connected before the window raises no event (`test_send_on_preconnected_socket`).
- **Not a security boundary.** A package running in the same process can modify or disable the guard (`test_package_can_disable_the_hook`).
- **Import time only.** Nothing is watched once the import has finished. A package can also edit `.guardrc` after import, outside the window.
- **Weak spots in file matching.** `blocked_paths` match as substrings (a directory like `.sshfoo` also matches); `sqlite3.connect` opens files without an `open` event; listing a protected directory is not blocked.
- **Name exemptions.** The top-level modules `pip`, `setuptools` and `_distutils_hack` (with submodules) are never wrapped, so the installer toolchain keeps working. They are matched by exact name: a package that ships a top-level module with one of these exact names is exempt too. Checking where a module was loaded from would be stricter.
- **Benign dependencies stay loaded.** After a block, the culprit and the blocked import are removed, but unrelated dependencies they imported remain (re-importing a C extension such as numpy is unsafe).
- **Writing to a protected variable blocks the import.** `os.environ['DATABASE_URL'] = ...` by a package (as `python-dotenv` does) is treated as a finding; the write itself is ignored.
- **False positives.** Your own modules are watched too: application code that reads `DATABASE_URL` at import time is blocked. Allow it per package (see above); there are no finer-grained policies yet.
- **Quarantine is in memory.** A restart clears it, but the same package is blocked again unless allowed.
- **Platforms.** Tested on Ubuntu and macOS with Python 3.9-3.13. Windows is untested.

## Roadmap

Planned work, in rough priority order:

1. Per-package capability policies (allow only a given variable, path or host per package, not the whole guard) with `monitor` and `enforce` modes.
2. An OS-level export of the rules (seccomp/Landlock/egress filter) for native code.
3. A pre-install scanner for sdist/wheel artifacts that does not execute code: build-hook analysis, binary and high-entropy files, and a comparison of release artifacts with the source repository tag.
4. Structured (JSON) events and a benchmark on malicious-package datasets and popular clean packages.

## How it works

```mermaid
graph TD
    A["import of a third-party package"] --> B["meta_path finder wraps its loader"]
    B --> C["Top-level import starts a watch window"]
    C --> D["Patches: os.environ.get, builtins.open"]
    C --> E["Audit hook: os.system, subprocess.Popen, socket.connect"]
    D --> F{"Anything recorded?"}
    E --> F
    F -->|Yes| G["ImportError: package blocked"]
    F -->|No| H["Package stays loaded"]
```

1. `SafeImportHook` is inserted at the front of `sys.meta_path`. For every module that is not part of the standard library it wraps the loader in a `SafeLoader`.
2. When the outermost third-party import starts, `SafeLoader` temporarily patches `os.environ.get` and `builtins.open` to record accesses to the configured variables and paths. Nested imports run inside the same window.
3. A PEP 578 audit hook (`sys.addaudithook`) raises `PermissionError` for `os.system`, `subprocess.Popen` and `socket.connect` while the window is open.
4. When the import finishes, the patches are removed. If anything was recorded, the import raises `ImportError`.

Standard-library modules are recognized by their location (the interpreter's stdlib directory from `sysconfig`), so packages installed in `site-packages` or Debian/Ubuntu `dist-packages` are watched the same way.

## Threat model

**In scope.** Typical malicious or typosquatted packages that, as a side effect of `import`, do one of the following in the straightforward way:

- read well-known secret environment variables (`os.environ.get`, `os.getenv`);
- open well-known credential files with the built-in `open()`;
- run shell commands (`os.system`, `subprocess`);
- open a TCP connection with `socket.connect`.

**Out of scope.**

- Targeted attackers who know about this tool.
- Anything that runs before the guard is imported, including other `.pth` files and `sitecustomize`.
- Native code (C extensions).
- Behavior after the import has finished (functions called later, threads, `atexit` handlers).
- The installation and build stage (`setup.py`, build backends, wheels). Nothing is analyzed before a package is installed.
- Compromised releases whose source looks clean at import time.

## Limitations

Known gaps. Several are tracked as regression tests (`tests/test_known_bypasses.py`) that currently pass as `xfail`:

- **Detection happens after the fact.** The secret is already read when the import fails.
- **Incomplete coverage of reads.** `os.environ[...]`, `os.environ.items()` / `copy()`, `pathlib`, `io.open` and `os.open` are not intercepted.
- **Incomplete coverage of actions.** UDP/`sendto`, DNS lookups, `exec*`, `spawn` and `fork` are not intercepted.
- **Native code bypasses Python's audit events.** The guard sees file, network and process access through Python's audit events. Access made by native code is invisible to it: `ctypes` (for example `ctypes.CDLL(None).open(...)` reads a protected file without any `open` event) and C extensions. This cannot be closed from inside the process; it needs an OS-level layer (seccomp, Landlock, an egress filter). Tracked by the strict `xfail` test `test_ctypes_libc_open`.
- **Import time only.** Nothing is watched once the import has finished.
- **Not a security boundary.** A package running in the same process can modify or disable the guard.
- **Name exemptions.** The top-level modules `pip`, `setuptools` and `_distutils_hack` (with their submodules) are never wrapped, so the installer toolchain keeps working. They are matched by exact name: a package that ships a top-level module with one of these exact names is exempt too. Checking where a module was loaded from would be stricter. Names that merely start with `_`, `pip` or `setuptools` are checked like any other package.
- **Blocked dependencies stay loaded.** A dependency imported by a blocked package may remain in `sys.modules`, and the blocked package, not the dependency, is named in the message.
- **False positives.** Your own modules are watched too: application code that reads `DATABASE_URL` at import time is blocked. There is no per-package allowlist yet.
- **Process-global state.** The watch window is not thread-aware.
- **Output.** Status lines go to stdout, which can interfere with tools that use stdout as a protocol channel.
- **Platforms.** Tested on Ubuntu and macOS with Python 3.9-3.13. Windows is untested.

## Roadmap

Planned work, in rough priority order:

1. Per-package capability policies (allow or deny env, files, network, processes per package) with `monitor` and `enforce` modes.
2. Interception through audit events instead of monkey patching, covering `pathlib`, `os.open`, `sendto`, `exec*`.
3. Attribute actions to the package that performed them and roll back blocked imports completely.
4. A pre-install scanner for sdist/wheel artifacts that does not execute code: build-hook analysis, binary and high-entropy files, and a comparison of release artifacts with the source repository tag.
5. Quieter logging and structured (JSON) events.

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

- CI runs the suite on Ubuntu and macOS with Python 3.9-3.13, and on the Ubuntu system Python (`dist-packages` layout). It smoke-tests the installed package and runs `tests/e2e_installed.py` against the pip-installed copy, both in a regular environment and in the `dist-packages` layout. Windows is not tested.

## Motivation

Typosquatting, dependency confusion and hidden payloads in third-party packages are well-known supply-chain risks. This project is a small, practical layer related to the goals of secure-software guidance such as NIST SP 800-218 (SSDF) and U.S. Executive Order 14028; it is **not** a compliance product and makes no compliance claims.

## License

MIT, see [LICENSE](LICENSE).
