import sys
import os
import json
import ipaddress
import sysconfig
import threading
from collections.abc import Mapping, MutableMapping
from importlib.machinery import ExtensionFileLoader, SourceFileLoader
from pathlib import Path
from types import CodeType, MappingProxyType
from typing import NamedTuple, Optional
from urllib.parse import unquote

from . import policy as rules
from .jsonlog import JsonLog

_guard_installed = False

# The rules in force; filled from the config and the environment below.
POLICY = rules.Policy()

_CONFIG_BASENAME = ".guardrc"

def _write(text):
    """Status output goes to stderr: stdout may be a data channel (JSON, a protocol).
    Written to the original stream so redirects inside a package cannot hide it."""
    stream = sys.__stderr__
    if stream is None:  # e.g. pythonw / some embedded interpreters
        return
    try:
        stream.write(text)
        stream.flush()
    except Exception:
        pass

def _log(message):
    _write(message + "\n")

def _warn(message):
    _log(f"⚠️  [Supply-Chain-Guard] WARNING: {message}")

def _set_mode(value, source):
    """An unknown mode falls back to the strict one, loudly."""
    if value in rules.MODES:
        POLICY.mode = value
    else:
        POLICY.mode = rules.ENFORCE
        _warn(f"{source}: unknown mode {value!r} (known: {', '.join(rules.MODES)}); using enforce")

# Settings that can weaken the guard, and where else they can be set.
_TRUSTED_ONLY = {
    "allowed_packages": "Allow packages with CHAIN_GUARD_ALLOW",
    "mode": "Set it with CHAIN_GUARD_MODE",
    "log_file": "Set it with CHAIN_GUARD_LOG",
}

def _load_enterprise_config():
    """Loads custom rules from .guardrc (or the file GUARD_CONFIG_PATH points to).

    A problem in the config is reported loudly, never silently ignored: the user
    would believe rules apply that do not. The guard still installs, with the
    built-in rules plus every part of the config that was valid."""
    env_path = os.environ.get("GUARD_CONFIG_PATH")
    if env_path:
        config_path = Path(env_path)
        POLICY.guard_files.add(os.path.realpath(env_path))
    else:
        try:
            config_path = Path.cwd() / ".guardrc"
        except OSError:  # the working directory was deleted
            return

    if not config_path.is_file():
        if env_path:
            _warn(f"config file {config_path} (GUARD_CONFIG_PATH) not found; "
                  "custom rules NOT applied, built-in rules only")
        return

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:  # unreadable, not UTF-8, or invalid JSON
        _warn(f"cannot read {config_path}: {e}; custom rules NOT applied, built-in rules only")
        return
    if not isinstance(data, dict):
        _warn(f"{config_path}: the top level must be a JSON object, got "
              f"{type(data).__name__}; custom rules NOT applied, built-in rules only")
        return

    targets = {
        "blocked_env_vars": POLICY.env_vars,
        "blocked_paths": POLICY.paths,
        "allowed_packages": POLICY.allowed_packages,
    }
    for key, value in data.items():
        if key == "version":
            continue
        if key in _TRUSTED_ONLY and not env_path:
            # ./.guardrc is writable by any code that runs in this directory, a
            # package included: it must not be able to allow itself (or switch
            # blocking off) on the next run.
            _warn(f'{config_path.name}: "{key}" is ignored in a .guardrc found in the '
                  f"working directory (a package could have written it). {_TRUSTED_ONLY[key]} "
                  "or in a file that GUARD_CONFIG_PATH points to.")
            continue
        if key == "mode":
            _set_mode(value, config_path.name)
            continue
        if key == "log_file":
            if isinstance(value, str) and value.strip():
                POLICY.log_file = value.strip()
            else:
                _warn(f'{config_path.name}: "log_file" must be a non-empty string; this entry was ignored')
            continue
        target = targets.get(key)
        if target is None:
            _warn(f"{config_path.name}: unknown key {key!r} ignored (likely a typo; "
                  f"known keys: version, mode, log_file, {', '.join(targets)})")
            continue
        if not isinstance(value, list):
            _warn(f'{config_path.name}: "{key}" must be a list of strings, got '
                  f"{type(value).__name__}; this entry was ignored")
            continue
        items = [v.strip() for v in value if isinstance(v, str) and v.strip()]
        if len(items) != len(value):
            _warn(f'{config_path.name}: {len(value) - len(items)} entr'
                  f'{"y" if len(value) - len(items) == 1 else "ies"} in "{key}" '
                  "ignored (only non-empty strings are allowed)")
        target.update(items)
    _log(f"🔒 [Supply-Chain-Guard] Loaded enterprise rules from {config_path.name}")

_load_enterprise_config()
if os.environ.get("CHAIN_GUARD_MODE"):
    _set_mode(os.environ["CHAIN_GUARD_MODE"].strip().lower(), "CHAIN_GUARD_MODE")
if os.environ.get("CHAIN_GUARD_LOG", "").strip():
    POLICY.log_file = os.environ["CHAIN_GUARD_LOG"].strip()
POLICY.allowed_packages.update(n.strip() for n in os.environ.get("CHAIN_GUARD_ALLOW", "").split(",") if n.strip())


def _allow_hint(names):
	"""How to allow the given packages. The settings are read when the guard
	starts, so restarting alone does not lift a block. A .guardrc in the working
	directory is deliberately not offered: a package could write it."""
	names = sorted(set(names))
	listed = ", ".join(names)
	return (f"To allow {listed} (only if you trust it), either:\n"
			f"     - set CHAIN_GUARD_ALLOW={','.join(names)} before starting Python, or\n"
			f'     - add "allowed_packages": {json.dumps(names)} to the JSON file that\n'
			"       GUARD_CONFIG_PATH points to (a .guardrc in the working directory is not\n"
			"       trusted for this).\n"
			"   An allowed package is not monitored; its own dependencies still are.\n"
			"   Restarting without changing this blocks it again.")

def _stdlib_roots():
    """Real directories that hold the interpreter's own standard library."""
    roots = set()
    for key in ("stdlib", "platstdlib"):
        path = sysconfig.get_paths().get(key)
        if path:
            roots.add(os.path.realpath(path))
    return tuple(roots)

_STDLIB_ROOTS = _stdlib_roots()
_THIRD_PARTY_DIRS = {"site-packages", "dist-packages"}

def _is_stdlib_origin(origin):
    """True only for files that live inside the interpreter's stdlib directory
    (and not inside a site-packages/dist-packages dir nested in it).

    Decided by the real stdlib location from sysconfig instead of a path
    substring: Debian/Ubuntu keep pip/apt packages in .../lib/python3/dist-packages,
    which the old substring check mistook for stdlib and silently skipped."""
    if origin in ("built-in", "frozen"):
        return True
    real = os.path.realpath(origin)
    for root in _STDLIB_ROOTS:
        if real.startswith(root + os.sep):
            parts = real[len(root) + 1:].split(os.sep)
            return not (_THIRD_PARTY_DIRS & set(parts))
    return False


# Audit events that start another program or process.
_PROCESS_EVENTS = {"os.system", "subprocess.Popen", "os.exec", "os.posix_spawn",
				   "os.spawn", "os.fork", "os.forkpty"}
# Audit events that send data to a chosen address without connect().
_SEND_EVENTS = {"socket.sendto", "socket.sendmsg"}
# Audit events that remove, replace or rename a file.
_PATH_CHANGE_EVENTS = {"os.remove": "delete", "os.rename": "move", "os.truncate": "truncate",
					   "os.symlink": "create link", "os.link": "link"}
# Lookups of a C function (or variable) through ctypes.
_NATIVE_LOOKUP_EVENTS = {"ctypes.dlsym", "ctypes.dlsym/handle"}
# Audit events that change the environment child processes inherit.
_ENV_CHANGE_EVENTS = {"os.putenv", "os.unsetenv"}
# Forward DNS lookups: the looked-up name itself can carry stolen data out.
# (Reverse lookups put only an IP on the wire, so they are not blocked.)
_DNS_EVENTS = {"socket.getaddrinfo", "socket.gethostbyname"}


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC


def _opens_for_write(mode, flags):
	"""True if an `open` event is a write (a mode string like 'w', 'a', 'x', 'r+',
	or os.open flags)."""
	if isinstance(mode, str) and any(c in mode for c in "wax+"):
		return True
	return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def _spellings(path):
	"""A path as the caller wrote it and where it really points (a relative path
	after os.chdir(), a symlink, ".."), or None for a file descriptor."""
	if path is None:  # os.listdir() and os.scandir() without an argument
		path = "."
	if isinstance(path, int):
		return None
	try:
		raw = os.path.expanduser(os.fsdecode(path))
		return raw, os.path.realpath(raw)
	except (TypeError, ValueError):
		return None


def _sqlite_path(database):
	"""The file behind a sqlite3.connect() argument, which may be a file: URI."""
	try:
		database = os.fsdecode(database)
	except TypeError:
		return database
	if database.startswith("file:"):
		database = unquote(database[5:].partition("?")[0].partition("#")[0])
	return database


def _is_guard_file(path, policy):
	"""True for any file called .guardrc, the file GUARD_CONFIG_PATH names and the JSON log."""
	spellings = _spellings(path)
	if spellings is None:
		return False
	fold = rules.fold_case
	return (any(fold(os.path.basename(p)) == _CONFIG_BASENAME for p in spellings)
			or fold(spellings[1]) in {fold(p) for p in policy.guard_files})


def _process_target(event, args):
	if event in ("os.fork", "os.forkpty"):
		return event
	value = args[1] if event == "os.spawn" and len(args) > 1 else (args[0] if args else event)
	return os.fsdecode(value) if isinstance(value, bytes) else value


def _address(address):
	"""host:port for an IP address tuple, the path for a Unix socket."""
	if isinstance(address, tuple) and len(address) >= 2:
		return f"{address[0]}:{address[1]}"
	return os.fsdecode(address) if isinstance(address, bytes) else str(address)


def _own_hostname():
	socket = sys.modules.get("socket") or sys.modules.get("_socket")
	return socket.gethostname() if socket else None


def _is_dns_name(host):
	"""True for a real host name; False for None, "" and IP literals, which do not
	put any attacker-chosen name on the wire."""
	if isinstance(host, bytes):
		host = os.fsdecode(host)
	if not isinstance(host, str) or not host:
		return False
	try:
		ipaddress.ip_address(host)
	except ValueError:
		return True
	return False


def _purge_modules(names, native, reason):
	"""Remove the named modules and everything below them from sys.modules, and
	detach each from its parent package so it cannot be reached as an attribute."""
	for name in names:
		for mod_name in [m for m in list(sys.modules) if m == name or m.startswith(name + ".")]:
			module = sys.modules.pop(mod_name, None)
			parent_name, _, child = mod_name.rpartition(".")
			parent = sys.modules.get(parent_name) if parent_name else None
			if parent is not None and getattr(parent, child, None) is module:
				try:
					delattr(parent, child)
				except AttributeError:
					pass
			# C code may rely on what is in its module
			if type(module) is type(sys) and mod_name not in native:
				_disable_module(module, mod_name, reason)


def _disable_module(module, name, reason):
	"""Empty a blocked module. Another thread that was waiting for the same import gets
	the module object from Python although the import failed, and could go on to use it."""
	def __getattr__(attribute):
		if attribute.startswith("__"):  # the import system looks for these
			raise AttributeError(attribute)
		raise ImportError(f"⛔ {name} blocked: {reason}")

	namespace = vars(module)
	namespace.clear()
	namespace.update(__name__=name, __getattr__=__getattr__)


# What the user is told became of a finding.
_OUTCOMES = {rules.BLOCK: "refused", rules.HIDE: "hidden from the package",
			 rules.IGNORE: "ignored", rules.RECORD: "allowed", rules.REFUSE: "refused, the import goes on"}


class _GuardedEnviron(MutableMapping):
	"""Stand-in for os.environ / os.environb while a third-party package is being
	imported. Variables the policy protects look absent (the value is never
	handed out), writes to them are dropped, and every attempt to reach one is
	reported. Only `in` tells the truth: it gives away the name, not the value.

	Patching os.environ.get() is not enough: os.environ[...], items(), copy(),
	iteration and `in` bypass it. Behaving as a Mapping covers all of them.
	Outside the import window (a package may keep a reference) it is a plain
	pass-through, so the application's own reads keep working."""

	def __init__(self, real, hook):
		self._real = real
		self._hook = hook

	def __getattribute__(self, name):
		# `os.environ._real` in a package would hand out everything the proxy hides
		if name in ("_real", "_hook", "__dict__") and sys._getframe(1).f_globals is not globals():
			hook = object.__getattribute__(self, "_hook")
			if hook.watching():
				hook.report(rules.GUARD_MODIFY, "os.environ", "reach behind the environment proxy")
			raise AttributeError(name)
		return object.__getattribute__(self, name)

	def _name(self, key):
		return os.fsdecode(key) if isinstance(key, bytes) else key

	def _in_window(self):
		# The application's own threads keep seeing the real environment and are not
		# blamed on the package. Threads the package starts count as part of it.
		return self._hook.watching()

	def _is_watched(self, key):
		if not self._in_window():
			return False
		try:
			return self._name(key) in self._hook.policy.env_vars
		except TypeError:  # unhashable / non-str key: let the real environ complain
			return False

	def _refused(self, kind, key, verb):
		"""Report an access to one variable; True if it must not go through."""
		if not self._is_watched(key):
			return False
		name = self._name(key)
		return self._hook.report(kind, name, f"{verb} env {name}")

	def _guard_setting_refused(self, key, verb):
		"""Same for changing a variable that configures the guard. os.environ would
		also raise os.putenv (see audit_hook); the raw posix.environ does not."""
		name = self._name(key)
		if not (isinstance(name, str) and name in rules.GUARD_ENV_VARS and self._in_window()):
			return False
		return self._hook.report(rules.GUARD_MODIFY, name, f"{verb} guard variable {name}")

	def _watched_names(self):
		return ", ".join(sorted(self._name(k) for k in self._real if self._is_watched(k)))

	def __getitem__(self, key):
		if self._refused(rules.ENV_READ, key, "read"):
			raise KeyError(key)
		return self._real[key]

	def __contains__(self, key):
		if self._refused(rules.ENV_EXISTS, key, "check for"):
			return False
		return key in self._real

	def __iter__(self):
		names = self._watched_names()
		if names and self._hook.report(rules.ENV_DUMP, names, f"dump of env incl. {names}"):
			return iter([k for k in self._real if not self._is_watched(k)])
		return iter(list(self._real))

	def __len__(self):
		names = self._watched_names()
		if names and self._hook.would_refuse(rules.ENV_DUMP, names):
			return sum(1 for k in self._real if not self._is_watched(k))
		return len(self._real)

	def __setitem__(self, key, value):
		# Never overwrite a protected variable or a setting of the guard. The latter goes
		# first: it blocks the import, also when the user listed it as protected.
		if self._guard_setting_refused(key, "set") or self._refused(rules.ENV_WRITE, key, "write"):
			return
		self._real[key] = value

	def __delitem__(self, key):
		if self._refused(rules.ENV_DELETE, key, "delete") or self._guard_setting_refused(key, "delete"):
			raise KeyError(key)
		del self._real[key]

	def __or__(self, other):
		return dict(self) | dict(other) if isinstance(other, Mapping) else NotImplemented

	def __ror__(self, other):
		return dict(other) | dict(self) if isinstance(other, Mapping) else NotImplemented

	def __ior__(self, other):
		self.update(other)
		return self

	def copy(self):
		return dict(self)

	def __repr__(self):
		return repr(dict(self))


class _GitVersion(NamedTuple):  # cannot be changed by a package
	"""GitPython runs `git version` on import and fails without it. The command is harmless,
	but a package could choose what "git" is (PATH) or load code into it (LD_PRELOAD). So a
	package that asks for it gets the git found when the guard started, in an environment
	from that time, whatever it passed to subprocess."""
	program: bytes
	environ: tuple  # of b"NAME=value"

	@classmethod
	def find(cls):
		environ = {name: os.environ[name] for name in ("PATH", "HOME", "DEVELOPER_DIR") if name in os.environ}
		program = "/nonexistent/git"  # gives the usual FileNotFoundError
		for directory in environ.get("PATH", os.defpath).split(os.pathsep):
			candidate = os.path.join(directory, "git")
			if os.path.isabs(candidate) and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
				program = candidate
				break
		environ.update(LC_ALL="C", LANGUAGE="C")
		return cls(os.fsencode(program), tuple(os.fsencode(f"{n}={v}") for n, v in environ.items()))

	def asked_for(self, event, args):
		return (event == "subprocess.Popen" and args[0] == "git" and type(args[1]) is list
				and args[1] == ["git", "version"])

	def replace(self, args):
		"""The arguments for fork_exec: the program, the directory and the environment are
		replaced; the pipes stay. None if Python code is to run in the child (preexec_fn)."""
		if any(callable(a) for a in args[6:]):
			return None
		return (("git", "version"), (self.program,), *args[2:4], "/", list(self.environ), *args[6:])


def _watch_fork_exec(hook):
	"""_posixsubprocess.fork_exec starts a program and raises no audit event; that is
	how multiprocessing launches its children. Wrapped once, for good: a module that
	copies the reference keeps the wrapper, which only acts inside the import window."""
	try:
		import _posixsubprocess
	except ImportError:  # Windows
		return
	real = _posixsubprocess.fork_exec

	def fork_exec(*args):
		# subprocess.Popen raises its own event, with a better description
		subprocess = sys.modules.get("subprocess")
		called_by_popen = (sys._getframe(1).f_code is getattr(
			getattr(subprocess, "Popen", None), "_execute_child", _watch_fork_exec).__code__)
		if not called_by_popen and hook.watching():
			program = args[1][0] if len(args) > 1 and args[1] else "fork_exec"
			program = os.fsdecode(program) if isinstance(program, bytes) else program
			hook._check(rules.PROCESS, program, f"process execution ({program})",
						f"ChainGuard: OS command execution blocked: {program}")
		elif called_by_popen and hook.takes_git_version():
			args = hook.git_version.replace(args)
			if args is None:
				hook._check(rules.PROCESS, "git", "process execution (git with preexec_fn)",
							"ChainGuard: OS command execution blocked: git")
				raise PermissionError("ChainGuard: OS command execution blocked: git")
		return real(*args)

	_posixsubprocess.fork_exec = fork_exec
	subprocess = sys.modules.get("subprocess")
	if getattr(subprocess, "_fork_exec", None) is real:  # Python 3.11+
		subprocess._fork_exec = fork_exec


def _watch_thread_starts(hook):
	"""Let every thread a package starts carry a mark, so that it stays restricted
	after the import. The mark is set inside the new thread: thread idents are reused."""
	import _thread

	def wrap(real):
		def start(function, *args, **kwargs):
			mark = hook.mark_for_new_thread()
			if mark is None or not callable(function):
				return real(function, *args, **kwargs)

			def run(*a, **k):
				hook.thread_begins(mark)
				try:
					return function(*a, **k)
				finally:
					hook.thread_ends()

			hook.thread_starts()
			try:
				return real(run, *args, **kwargs)
			except BaseException:
				hook.thread_ends()
				raise
		return start

	for name in ("start_new_thread", "start_new", "start_joinable_thread"):  # the last: Python 3.13+
		real = getattr(_thread, name, None)
		if real is not None:
			wrapped = wrap(real)
			setattr(_thread, name, wrapped)
			if getattr(threading, "_" + name, None) is real:
				setattr(threading, "_" + name, wrapped)


class _Sealed:
	"""State only the guard's own code may change: `hook.open_windows = ()` in a package
	would otherwise switch the guard off."""
	__slots__ = ()

	def __setattr__(self, name, value):
		if sys._getframe(1).f_globals is not globals():
			self.hook.refuse_change(f"{type(self).__name__}.{name}")
		super().__setattr__(name, value)

	def __delattr__(self, name):
		self.hook.refuse_change(f"{type(self).__name__}.{name}")


class _ThreadState(_Sealed, threading.local):
	"""What the guard knows about the current thread."""
	# Defaults of the class: __init__ runs once in every thread, and sys._getframe in
	# __setattr__ raises an audit event, whose hook reads these before they could be set.
	window = None  # the import this thread is executing
	mark = None    # _ThreadMark, if a package started this thread
	git_version = False  # subprocess is about to start `git version`, see _GitVersion

	def __init__(self, hook):
		self.hook = hook


class _Window(_Sealed):
	"""The check of one outermost import: what it loaded and what was found. Open while
	the package and everything it imports are being executed. Every thread that imports
	something has its own."""
	__slots__ = ("hook", "package", "open", "loaded", "native", "blocked", "culprits", "recorded", "dumped")

	def __init__(self, hook, package):
		self.hook = hook
		self.package = package                # the module being imported
		self.open = True
		self.loaded = set()    # modules that started executing in this window
		self.native = set()    # those of them that are C extensions
		# tuples, so that a package cannot clear them
		self.blocked = ()      # findings the policy blocked
		self.culprits = ()     # modules whose code triggered a blocked finding
		self.recorded = ()     # (finding, action) of findings that do not fail the import
		self.dumped = set()    # (culprit, variable) already reported as part of a dump

	def culprit_module(self):
		"""The module of this window whose code is running right now: the innermost
		stack frame that belongs to a module first executed inside the window. A
		library that was loaded (and checked) earlier is only a tool the chain
		called, so it is never blamed. Falls back to the module being imported."""
		frame = sys._getframe(1)
		while frame is not None:
			name = frame.f_globals.get("__name__")
			if name in self.loaded:
				return name
			frame = frame.f_back
		return self.package

	def caller_allowed(self):
		"""True when the code doing this is an allowed package: the innermost frame
		that belongs to either an allowed module or a module of this window decides
		(so an allowed settings module is fine, but the package that imports it is
		not excused)."""
		frame = sys._getframe(1)
		while frame is not None:
			if frame.f_globals.get("__name__") in self.loaded:
				return False
			if self.hook.is_allowed_code(frame):
				return True
			frame = frame.f_back
		return False

	def note(self, event, finding, action):
		"""Record a finding once, naming the module that caused it when that is not
		the module being imported (a dependency, or a thread's target). True if new."""
		if action == rules.BLOCK and event.culprit not in self.culprits:
			self.culprits += (event.culprit,)
		if event.culprit != self.package:
			finding += f" (in {event.culprit})"
		if finding in (self.blocked if action == rules.BLOCK else [f for f, _ in self.recorded]):
			return False
		if action == rules.BLOCK:
			self.blocked += (finding,)
		else:
			self.recorded += ((finding, action),)
		return True


class _ThreadMark(NamedTuple):
	window: _Window  # the import that started the thread
	culprit: str     # the module that started it


class _AllowedModule:
	"""A loaded module of an allowed package. Holds on to its namespace and code, so that
	their ids are not given to other objects."""
	__slots__ = ("namespace", "code", "code_ids")

	def __init__(self, namespace, code: Optional[CodeType]):
		self.namespace = namespace
		self.code = code
		self.code_ids = None if code is None else frozenset(_code_ids(code))


def _code_ids(code):
	"""The ids of a code object and of all functions, classes and so on inside it."""
	pending = [code]
	while pending:
		code = pending.pop()
		yield id(code)
		pending.extend(c for c in code.co_consts if isinstance(c, CodeType))


class _AllowedLoader:
	"""Loads a module of an allowed package without restricting it, and remembers its code
	(see SafeImportHook.is_allowed_code)."""

	def __init__(self, real_loader, hook):
		self.real_loader = real_loader
		self.hook = hook

	def __getattr__(self, name):
		return getattr(self.real_loader, name)

	def create_module(self, spec):
		if hasattr(self.real_loader, "create_module"):
			return self.real_loader.create_module(spec)
		return None

	def exec_module(self, module):
		# The module sees its own loader, not this one.
		module.__loader__ = module.__spec__.loader = loader = self.real_loader
		how = getattr(type(loader), "exec_module", None)
		# Do what the standard loaders do (Python 3.9: zipimporter has no exec_module),
		# to get hold of the code object that is run.
		code = None
		if (how is None or how is SourceFileLoader.exec_module) and hasattr(loader, "get_code"):
			code = loader.get_code(module.__name__)
		self.hook.remember_allowed(vars(module), code)
		if code is None:  # a C extension, or a loader with a way of its own
			loader.exec_module(module)
		else:
			exec(code, vars(module))


class SafeLoader:
	"""Обертка над стандартным загрузчиком модулей (PEP 451)"""

	def __init__(self, real_loader, hook, fullname):
		self.real_loader = real_loader
		self.hook = hook
		self.fullname = fullname

	def __getattr__(self, name):
		return getattr(self.real_loader, name)

	def create_module(self, spec):
		if hasattr(self.real_loader, 'create_module'):
			return self.real_loader.create_module(spec)
		return None

	def exec_module(self, module):
		# Проверяем, это начало загрузки нового стороннего пакета или его под-модуль
		window = self.hook.current_window()
		is_top_level = window is None

		if is_top_level:
			import_error = None
			# Применяем патчи (файлы ловит аудит-событие `open`, см. audit_hook)
			window = self.hook.open_window(self.fullname)

		window.loaded.add(self.fullname)
		if isinstance(self.real_loader, ExtensionFileLoader):
			window.native.add(self.fullname)

		try:
			# Делегируем реальную загрузку модулю Python
			self.real_loader.exec_module(module)
		except BaseException as e:
			if is_top_level:
				import_error = type(e).__name__
			raise
		finally:
			if is_top_level:
				# Откатываем патчи
				self.hook.close_window(window)
				self.hook.log_import(window, import_error)

				# Если поймали малварь — выбрасываем исключение
				if window.blocked:
					msg = " + ".join(tuple(f for f, _ in window.recorded) + window.blocked)
					hint = _allow_hint(c.partition(".")[0] for c in (window.culprits or [self.fullname]))
					self.hook.quarantine(window, msg)
					self.hook.say_result(window, "⛔ blocked\n")
					raise ImportError(f"⛔ {self.fullname} blocked!\n   {msg}\n   {hint}")
				elif window.recorded and self.hook.policy.mode == rules.ENFORCE:
					self.hook.say_result(window, "✅ Safe\n" + "".join(
						f"   - {f}: {_OUTCOMES[action]}\n" for f, action in window.recorded))
				elif window.recorded:
					self.hook.say_result(window, f"👁 {len(window.recorded)} finding(s), not blocked (monitor mode)\n"
						   + "".join(f"   - {f}\n" for f, _ in window.recorded))
				else:
					self.hook.say_result(window, "✅ Safe\n")


class SafeImportHook(_Sealed):
	def __init__(self, policy, log=None):
		self.hook = self       # for _Sealed
		self.policy = policy
		self.log = log         # JsonLog or None
		self.open_windows = () # all imports being checked, one per importing thread
		self.quarantined = {}  # name -> reason; refused for the rest of the process. Replaced, never changed
		self.package_threads = 0       # marked threads alive, see _watch_thread_starts
		self.late_reported = frozenset()
		self.unfinished_line = None    # the window whose "Checking: ..." line has no result yet
		self._thread = _ThreadState(self)
		# Never held while code of a package runs: it may wait for another import.
		self._lock = threading.RLock()
		# id(globals) -> _AllowedModule. Replaced, never changed. What was loaded before the
		# guard is known by its namespace only: nobody saw its code.
		self.allowed_modules = MappingProxyType({
			id(vars(module)): _AllowedModule(vars(module), None)
			for name, module in list(sys.modules.items())
			if policy.is_allowed_package(name) and hasattr(module, "__dict__")})
		self.git_version = _GitVersion.find()
		self._environ_slots = {}       # (module, attribute) -> (original, proxy) while guarded

	def refuse_change(self, what):
		if self.watching():
			self.report(rules.GUARD_MODIFY, what, "change the import hook of the guard")
		raise AttributeError("the import hook of the guard cannot be changed")

	def open_window(self, package):
		window = _Window(self, package)
		with self._lock:
			self.guard_environ()
			self.open_windows += (window,)
			start = "\n" if self.unfinished_line else ""
			self.unfinished_line = window
		self._thread.window = window
		_write(f"{start}🔍 Checking: {package}")
		return window

	def close_window(self, window):
		self.keep_in_front()
		with self._lock:
			window.open = False
			self.open_windows = tuple(w for w in self.open_windows if w is not window)
			self._thread.window = None
			self.release_environ(window_end=True)

	def say_result(self, window, text):
		"""Finish the line of an import, or repeat it if others were written meanwhile."""
		with self._lock:
			if self.unfinished_line is window:
				start = ""
			else:
				start = ("\n" if self.unfinished_line else "") + f"🔍 Checking: {window.package}"
			self.unfinished_line = None
		_write(f"{start}   {text}")

	def keep_in_front(self):
		"""Undo what a package did to sys.meta_path. Putting a finder first is
		legitimate, but would hide later imports; removing the hook is not."""
		if not any(finder is self for finder in sys.meta_path):
			# Nothing tells which of the packages being imported did it: all are blamed.
			for window in self.open_windows:
				self.report(rules.GUARD_MODIFY, "sys.meta_path", "remove the import hook of the guard", window)
		if not sys.meta_path or sys.meta_path[0] is not self:
			sys.meta_path[:] = [self] + [finder for finder in sys.meta_path if finder is not self]

	def current_window(self):
		"""The open window that what the current thread does belongs to, or None. That is
		the importing thread and the threads started by the package. Those are known by
		their mark, not by ident: the ident of a finished thread is given to a new one."""
		window, mark = self._thread.window, self._thread.mark
		if window is None and mark is not None and mark.window.open:
			return mark.window
		return window

	def remember_allowed(self, namespace, code):
		with self._lock:
			self.allowed_modules = MappingProxyType(
				{**self.allowed_modules, id(namespace): _AllowedModule(namespace, code)})

	def is_allowed_code(self, frame):
		"""True if the frame runs code of an allowed package. Its __name__ proves nothing:
		exec() runs any code under any name, also inside the namespace of a real module.
		So both the namespace and the code must be the ones the import system loaded."""
		if not self.policy.is_allowed_package(frame.f_globals.get("__name__")):
			return False
		module = self.allowed_modules.get(id(frame.f_globals))
		return module is not None and (module.code_ids is None or id(frame.f_code) in module.code_ids)

	def late_mark(self):
		"""The mark of a package thread that outlived its import, or None. During the
		import itself, and while the thread imports something, the usual rules apply."""
		return self._thread.mark if self.current_window() is None else None

	def watching(self):
		"""True if what the current thread does is a package's doing."""
		return self.current_window() is not None or self.late_mark() is not None

	def mark_for_new_thread(self):
		"""The mark for a thread the current code is about to start, or None."""
		window = self.current_window()
		if window is not None:
			return None if window.caller_allowed() else _ThreadMark(window, window.culprit_module())
		mark = self.late_mark()
		if mark is not None and not self._late_culprit(mark)[1]:
			return mark
		return None

	def thread_starts(self):
		with self._lock:
			self.package_threads += 1

	def thread_begins(self, mark):
		self._thread.mark = mark

	def thread_ends(self):
		self._thread.mark = None
		with self._lock:
			self.package_threads -= 1
		self.release_environ()

	def guard_environ(self):
		"""Put the proxies in place of os.environ, os.environb and the raw dict
		os.environ was built from (posix.environ / nt.environ)."""
		native = sys.modules.get("posix") or sys.modules.get("nt")
		with self._lock:
			for module, name in ((os, "environ"), (os, "environb"), (native, "environ")):
				current = getattr(module, name, None)
				if self.open_windows and (module, name) in self._environ_slots:
					# another package being imported may have replaced it
					setattr(module, name, self._environ_slots[module, name][1])
				elif current is not None and not isinstance(current, _GuardedEnviron):
					proxy = _GuardedEnviron(current, self)
					self._environ_slots[module, name] = (current, proxy)
					setattr(module, name, proxy)

	def release_environ(self, window_end=False):
		"""Put the originals back, unless a window is open or package threads are alive:
		they must keep seeing the proxies, which let everybody else through."""
		with self._lock:
			keep = self.open_windows or self.package_threads
			for (module, name), (original, proxy) in list(self._environ_slots.items()):
				# at the end of a window, whatever the package put there is undone
				if window_end or getattr(module, name, None) is proxy:
					setattr(module, name, proxy if keep else original)
			if not keep:
				self._environ_slots.clear()

	def _late_culprit(self, mark):
		"""(module, trusted) for what a marked thread is doing. It is trusted if an
		allowed package does it, or if no module of the package is on the stack but the
		application's code is: its task runs on a pool the package created."""
		packages = {name.partition(".")[0] for name in mark.window.loaded}
		foreign = False
		frame = sys._getframe(1)
		while frame is not None:
			name = frame.f_globals.get("__name__")
			if isinstance(name, str) and name.partition(".")[0] != __name__:
				if self.is_allowed_code(frame):
					return name, True
				if name.partition(".")[0] in packages:
					return name, False
				filename = frame.f_code.co_filename
				# the module must be real: exec() can run code under any __name__
				if (not filename.startswith("<frozen ") and not _is_stdlib_origin(filename)
						and getattr(sys.modules.get(name), "__dict__", None) is frame.f_globals):
					foreign = True
			frame = frame.f_back
		return mark.culprit, foreign

	def _event(self, kind, target, window):
		if window is None:
			return rules.Event(kind, str(target), *self._late_culprit(self._thread.mark), late=True)
		return rules.Event(kind, str(target), window.culprit_module(), window.caller_allowed())

	def would_refuse(self, kind, target):
		"""The policy's answer without recording anything."""
		return rules.refuses(self.policy.decide(self._event(kind, target, self.current_window())))

	def report(self, kind, target, finding, window=None):
		"""Hand something a package did to the policy and record it if it is a
		finding. True if the operation must be refused."""
		window = window or self.current_window()
		event = self._event(kind, target, window)
		action = self.policy.decide(event)
		if action == rules.ALLOW:
			return False
		if action == rules.RECORD:
			# A dump that is let through reads every variable one by one: one finding.
			dumped = (window or self._thread.mark.window).dumped
			if kind == rules.ENV_DUMP:
				dumped.update((event.culprit, name) for name in target.split(", "))
			elif kind == rules.ENV_READ and (event.culprit, target) in dumped:
				return False
		with self._lock:
			# the import may have ended just now, while its thread did this
			in_time = not event.late and window.open
			new = in_time and window.note(event, finding, action)
		if new:
			self._log_finding(window.package, event, action)
		elif not in_time:
			self._note_late(event._replace(late=True), finding, action)
		return rules.refuses(action)

	def _note_late(self, event, finding, action):
		"""The import is over and cannot fail any more: tell the user, once."""
		package = self._thread.mark.window.package
		key = (package, event.culprit, finding)
		with self._lock:
			if key in self.late_reported:
				return
			# bounded: a thread may connect to ever new addresses
			self.late_reported = (self.late_reported if len(self.late_reported) < 1000 else frozenset()) | {key}
		# What enforce mode lets through is only worth a log line.
		if action != rules.RECORD or (self.policy.mode == rules.MONITOR and event.kind not in rules.NETWORK_KINDS):
			outcome = "not blocked (monitor mode)" if action == rules.RECORD else _OUTCOMES[action]
			_log(f"⛔ [Supply-Chain-Guard] a thread of {event.culprit}, after the import of {package}: {finding}: {outcome}")
		self._log_finding(package, event, action)

	def _log_finding(self, imported, event, action):
		if self.log:
			self.log.write("finding", **{"import": imported}, culprit=event.culprit, kind=event.kind,
						   target=event.target, action=action, after_import=event.late)

	def log_import(self, window, error):
		if self.log:
			self.log.write("import", **{"import": window.package}, error=error,
						   result=("blocked" if window.blocked else
								   "recorded" if window.recorded else "clean"),
						   findings=len(window.blocked) + len(window.recorded))

	def quarantine(self, window, summary):
		"""Roll back a blocked import: drop the culprits and the blocked module from
		sys.modules and refuse to import them again in this process. Harmless
		dependencies pulled in on the way stay loaded (re-importing, e.g., a C
		extension is unsafe)."""
		names = set(window.culprits) | {window.package}
		hint = _allow_hint(c.partition(".")[0] for c in (window.culprits or [window.package]))
		reason = (f"the import of {window.package} was blocked ({summary})", hint)
		with self._lock:
			self.quarantined = {**self.quarantined, **dict.fromkeys(names, reason)}
		_purge_modules(names, window.native, reason[0])

	def takes_git_version(self):
		"""True, once, if the program subprocess is starting now is an approved `git version`."""
		approved = self._thread.git_version and self.watching()
		self._thread.git_version = False
		return approved

	def _approve_git_version(self):
		"""Let `git version` through. An allowed package and monitor mode are not restricted:
		they get the program they asked for."""
		window = self.current_window()
		event = self._event(rules.PROCESS_VERSION, "git version", window)
		if event.trusted or self.policy.mode != rules.ENFORCE:
			return False
		self.report(rules.PROCESS_VERSION, "git version", "process execution (git version)")
		self._thread.git_version = True
		return True

	def _check(self, kind, target, finding, message):
		"""Report an operation and refuse it if the policy says so."""
		if self.report(kind, target, finding):
			raise PermissionError(message)

	def audit_hook(self, event, args):
		if not self.open_windows and not self.package_threads:  # the common case, fast
			return
		# The application's own threads are not restricted; the importing thread and
		# the threads the package started are, the latter also after the import.
		if not self.watching():
			return
		if event == "open" and self.log and self.log.is_own_open(args[0]):  # writing its log
			return

		if event in _PROCESS_EVENTS:
			self._thread.git_version = False
			if self.git_version.asked_for(event, args) and self._approve_git_version():
				return
			command = _process_target(event, args)
			self._check(rules.PROCESS, command, f"process execution ({command})",
						f"ChainGuard: OS command execution blocked: {command}")

		elif event == "socket.connect":
			address = args[1] if len(args) > 1 else args[0]
			self._check(rules.NET_CONNECT, _address(address), f"network connection to {address}",
						f"ChainGuard: Network connection blocked to {address}")

		elif event in _SEND_EVENTS:
			address = args[1] if len(args) > 1 else None
			self._check(rules.NET_SEND, _address(address), f"network send to {address}",
						f"ChainGuard: Network send blocked to {address}")

		elif event in _DNS_EVENTS:
			host = args[0] if args else None
			if _is_dns_name(host):
				name = os.fsdecode(host) if isinstance(host, bytes) else host
				self._check(rules.NET_DNS, name, f"DNS lookup of {name}",
							f"ChainGuard: DNS lookup blocked: {name}")

		elif event == "socket.gethostbyaddr":
			# Given a name instead of an address, it is a forward lookup of that name.
			# Asking for this machine's own name (socket.getfqdn()) gives nothing away.
			if _is_dns_name(args[0]) and args[0] != _own_hostname():
				self._check(rules.NET_DNS, args[0], f"DNS lookup of {args[0]}",
							f"ChainGuard: DNS lookup blocked: {args[0]}")

		elif event in _NATIVE_LOOKUP_EVENTS:
			name = os.fsdecode(args[1]) if isinstance(args[1], bytes) else args[1]
			if name in rules.NATIVE_FUNCTIONS:
				self._check(rules.NATIVE, name, f"native function {name} (ctypes)",
							f"ChainGuard: access to the C function {name} blocked")

		elif event in _ENV_CHANGE_EVENTS:
			name = os.fsdecode(args[0]) if isinstance(args[0], bytes) else args[0]
			if name in rules.GUARD_ENV_VARS:
				verb = "set" if event == "os.putenv" else "delete"
				self._check(rules.GUARD_MODIFY, name, f"{verb} guard variable {name}",
							f"ChainGuard: changing {name} blocked")

		elif event in _PATH_CHANGE_EVENTS:
			# remove/truncate act on args[0]; rename and link on both ends (either would
			# give the file a second, unprotected name); symlink creates args[1]
			candidates = args[1:2] if event == "os.symlink" else (
				args[:2] if event in ("os.rename", "os.link") else args[:1])
			for path in candidates:
				if _is_guard_file(path, self.policy):
					self._check(rules.GUARD_MODIFY, os.fsdecode(path), f"modify guard file {os.fsdecode(path)}",
								f"ChainGuard: modifying {os.fsdecode(path)} blocked")
					break
				self._check_path(rules.FILE_CHANGE, path, _PATH_CHANGE_EVENTS[event])

		elif event in ("os.listdir", "os.scandir"):
			self._check_path(rules.FILE_LIST, args[0], "list directory")

		elif event == "sqlite3.connect":  # opens the file without an `open` event
			self._check_path(rules.FILE_OPEN, _sqlite_path(args[0]), "read file")

		elif event == "open":
			# Fired by open(), io.open, os.open and pathlib *before* the file is
			# opened, so a sensitive file is refused instead of read-then-reported.
			path = args[0]
			# The guard's own config must not be edited while code is being imported.
			if (_opens_for_write(args[1] if len(args) > 1 else None, args[2] if len(args) > 2 else None)
					and _is_guard_file(path, self.policy)):
				name = os.fsdecode(path)
				self._check(rules.GUARD_MODIFY, name, f"modify guard file {name}",
							f"ChainGuard: modifying {name} blocked")
				return
			self._check_path(rules.FILE_OPEN, path, "read file")

	def _check_path(self, kind, path, verb):
		"""Check one path against the protected ones."""
		spellings = _spellings(path)
		if spellings is None or not self.policy.is_protected_path(*spellings):
			return
		raw, real = spellings
		finding = f"{verb} {raw}" + (f" (-> {real})" if real != raw else "")
		self._check(kind, real, finding, f"ChainGuard: {verb} {raw} blocked")

	def find_spec(self, fullname, path=None, target=None):
		if fullname in sys.builtin_module_names:
			return None
		if fullname.partition('.')[0] == __name__:  # the guard itself
			return None
		allowed = self.policy.is_allowed_package(fullname)
		for name, (reason, hint) in self.quarantined.items():
			if not allowed and (fullname == name or fullname.startswith(name + ".")):
				raise ImportError(f"⛔ {fullname} blocked earlier: {reason}\n   {hint}")

		spec = None
		# Проходим по всем остальным хукам и ищем спецификацию
		for finder in sys.meta_path:
			if finder is self:
				continue
			if hasattr(finder, 'find_spec'):
				spec = finder.find_spec(fullname, path, target)
				if spec:
					break

		if spec is None or spec.origin is None or getattr(spec, 'loader', None) is None:
			return None

		if allowed:
			spec.loader = _AllowedLoader(spec.loader, self)
			return spec

		origin = spec.origin
		is_stdlib = _is_stdlib_origin(origin)

		# Для всех сторонних пакетов возвращаем нашу безопасную обертку (Custom Loader)
		if not is_stdlib:
			spec.loader = SafeLoader(spec.loader, self, fullname)
			return spec

		return None


def install():
	global _guard_installed
	if _guard_installed:
		return

	# Отключение защиты для служебных утилит (twine, build, etc.)
	if os.environ.get("CHAIN_GUARD_BYPASS") == "1":
		return

	log = JsonLog(POLICY.log_file, _warn) if POLICY.log_file else None
	if log:
		POLICY.guard_files.add(log.path)
		log.write("start", mode=POLICY.mode, python=sys.version.split()[0])

	POLICY.freeze()
	hook = SafeImportHook(POLICY, log)
	if not any(isinstance(h, SafeImportHook) for h in sys.meta_path):
		sys.meta_path.insert(0, hook)
		sys.addaudithook(hook.audit_hook)
		_watch_fork_exec(hook)
		_watch_thread_starts(hook)
		_log("✅ Supply Chain Guard installed" + (
			" in MONITOR mode: findings are reported, nothing is blocked"
			if POLICY.mode == rules.MONITOR else ""))
		_guard_installed = True


install()