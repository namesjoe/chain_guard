import sys
import os
import json
import importlib.util
import ipaddress
import sysconfig
import threading
from collections.abc import MutableMapping
from pathlib import Path

_guard_installed = False

DANGEROUS_ENV_VARS = {
	'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID',
	'GITHUB_TOKEN', 'GITHUB_PAT',
	'OPENAI_API_KEY', 'STRIPE_API_KEY',
	'DATABASE_PASSWORD', 'DATABASE_URL',
	'PRIVATE_KEY', 'SECRET_KEY',
	'ENCRYPTION_KEY', 'JWT_SECRET',
}

DANGEROUS_PATHS = {
	'/.ssh', '/.aws', '/.config/gcloud',
	'/.github', '/.kube',
	'/root/.ssh', '/root/.aws',
	'/proc/self/environ',  # the environment as a file (Linux)
}

def _load_enterprise_config():
    """Loads custom rules from .guardrc or guard_config.json if present."""
    env_path = os.environ.get("GUARD_CONFIG_PATH")
    config_path = Path(env_path) if env_path else Path.cwd() / ".guardrc"

    if not config_path.is_file():
        return

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if "blocked_env_vars" in data and isinstance(data["blocked_env_vars"], list):
                DANGEROUS_ENV_VARS.update(data["blocked_env_vars"])
            if "blocked_paths" in data and isinstance(data["blocked_paths"], list):
                DANGEROUS_PATHS.update(data["blocked_paths"])
        print(f"🔒 [Supply-Chain-Guard] Loaded enterprise rules from {config_path.name}")
    except Exception:
        pass

_load_enterprise_config()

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


# Top-level modules the guard never wraps: itself and the installer toolchain
# (pip and its vendored packages, setuptools and its _distutils_hack shim) that
# must keep working while the guard is active. Matched by exact name, which a
# package could still imitate by shipping a top-level module of the same name
# (an origin-based check would be stricter; see STATUS.md).
_EXEMPT_TOP_LEVEL = {"supply_chain_guard", "pip", "setuptools", "_distutils_hack"}

# Audit events that start another program or process.
_PROCESS_EVENTS = {"os.system", "subprocess.Popen", "os.exec", "os.posix_spawn",
				   "os.spawn", "os.fork", "os.forkpty"}
# Audit events that send data to a chosen address without connect().
_SEND_EVENTS = {"socket.sendto", "socket.sendmsg"}
# Forward DNS lookups: the looked-up name itself can carry stolen data out.
# (Reverse lookups put only an IP on the wire, so they are not blocked.)
_DNS_EVENTS = {"socket.getaddrinfo", "socket.gethostbyname"}


def _process_target(event, args):
	if event in ("os.fork", "os.forkpty"):
		return event
	value = args[1] if event == "os.spawn" and len(args) > 1 else (args[0] if args else event)
	return os.fsdecode(value) if isinstance(value, bytes) else value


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


def _other_live_threads():
	"""Idents of the threads alive right now, except the calling one."""
	return frozenset(t.ident for t in threading.enumerate()) - {threading.get_ident()}


class _GuardedEnviron(MutableMapping):
	"""Stand-in for os.environ / os.environb while a third-party package is being
	imported. Variables from DANGEROUS_ENV_VARS look absent (the value is never
	handed out) and every attempt to reach one is recorded as a detection.

	Patching os.environ.get() is not enough: os.environ[...], items(), copy(),
	iteration and `in` bypass it. Behaving as a Mapping covers all of them.
	Outside the import window (a package may keep a reference) it is a plain
	pass-through, so the application's own reads keep working."""

	def __init__(self, real, hook):
		self._real = real
		self._hook = hook

	def _name(self, key):
		return os.fsdecode(key) if isinstance(key, bytes) else key

	def _is_hidden(self, key):
		# Threads that already existed when the import started (the application's
		# own workers) keep seeing the real environment and are not blamed on the
		# package. Threads created during the import count as part of it.
		if (self._hook.top_level_module is None
				or threading.get_ident() in self._hook.exempt_threads):
			return False
		try:
			return self._name(key) in DANGEROUS_ENV_VARS
		except TypeError:  # unhashable / non-str key: let the real environ complain
			return False

	def _record(self, what):
		if what not in self._hook.detected_in_chain:  # one line per distinct finding
			self._hook.detected_in_chain.append(what)

	def __getitem__(self, key):
		if self._is_hidden(key):
			self._record(f"read env {self._name(key)}")
			raise KeyError(key)
		return self._real[key]

	def __contains__(self, key):
		if self._is_hidden(key):
			self._record(f"read env {self._name(key)}")
			return False
		return key in self._real

	def __iter__(self):
		hidden = [k for k in self._real if self._is_hidden(k)]
		if hidden:
			names = ", ".join(sorted(self._name(k) for k in hidden))
			self._record(f"dump of env incl. {names}")
		return iter([k for k in self._real if not self._is_hidden(k)])

	def __len__(self):
		return sum(1 for k in self._real if not self._is_hidden(k))

	def __setitem__(self, key, value):
		if self._is_hidden(key):  # never overwrite a protected variable
			self._record(f"write env {self._name(key)}")
			return
		self._real[key] = value

	def __delitem__(self, key):
		if self._is_hidden(key):
			self._record(f"delete env {self._name(key)}")
			raise KeyError(key)
		del self._real[key]

	def copy(self):
		return dict(self)

	def __repr__(self):
		return repr(dict(self))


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
		is_top_level = (self.hook.exec_depth == 0)
		self.hook.exec_depth += 1

		if is_top_level:
			self.hook.top_level_module = self.fullname
			self.hook.exempt_threads = _other_live_threads()
			self.hook.detected_in_chain = []
			sys.__stdout__.write(f"🔍 Checking: {self.fullname}")
			sys.__stdout__.flush()

			# Сохраняем оригиналы для манки-патчинга
			original_environ = os.environ
			original_environb = getattr(os, "environb", None)
			# posix.environ / nt.environ is the raw dict os.environ was built from
			native_mod = sys.modules.get("posix") or sys.modules.get("nt")
			original_native = getattr(native_mod, "environ", None)

			# Применяем патчи (файлы ловит аудит-событие `open`, см. audit_hook)
			os.environ = _GuardedEnviron(original_environ, self.hook)
			if original_environb is not None:
				os.environb = _GuardedEnviron(original_environb, self.hook)
			if original_native is not None:
				native_mod.environ = _GuardedEnviron(original_native, self.hook)

		try:
			# Делегируем реальную загрузку модулю Python
			self.real_loader.exec_module(module)
		finally:
			self.hook.exec_depth -= 1
			if is_top_level:
				# Откатываем патчи
				os.environ = original_environ
				if original_environb is not None:
					os.environb = original_environb
				if original_native is not None:
					native_mod.environ = original_native
				self.hook.top_level_module = None
				self.hook.exempt_threads = frozenset()

				# Если поймали малварь — выбрасываем исключение
				if self.hook.detected_in_chain:
					msg = " + ".join(self.hook.detected_in_chain)
					raise ImportError(f"⛔ {self.fullname} blocked!\n   {msg}")
				else:
					sys.__stdout__.write(f"   ✅ Safe\n")
					sys.__stdout__.flush()


class SafeImportHook:
	def __init__(self):
		self.exec_depth = 0
		self.top_level_module = None
		self.exempt_threads = frozenset()
		self.detected_in_chain = []

	def _block(self, finding, message):
		"""Record the finding once and refuse the operation."""
		if finding not in self.detected_in_chain:
			self.detected_in_chain.append(finding)
		raise PermissionError(message)

	def audit_hook(self, event, args):
		if not self.top_level_module:
			return
		# The application's own threads (alive before the import began) are not
		# restricted; the importing thread and threads it spawned are.
		if threading.get_ident() in self.exempt_threads:
			return

		if event in _PROCESS_EVENTS:
			command = _process_target(event, args)
			self._block(f"process execution ({command})",
						f"ChainGuard: OS command execution blocked: {command}")

		elif event == "socket.connect":
			address = args[1] if len(args) > 1 else args[0]
			self._block(f"network connection to {address}",
						f"ChainGuard: Network connection blocked to {address}")

		elif event in _SEND_EVENTS:
			address = args[1] if len(args) > 1 else None
			self._block(f"network send to {address}",
						f"ChainGuard: Network send blocked to {address}")

		elif event in _DNS_EVENTS:
			host = args[0] if args else None
			if _is_dns_name(host):
				name = os.fsdecode(host) if isinstance(host, bytes) else host
				self._block(f"DNS lookup of {name}", f"ChainGuard: DNS lookup blocked: {name}")

		elif event == "open":
			# Fired by open(), io.open, os.open and pathlib *before* the file is
			# opened, so a sensitive file is refused instead of read-then-reported.
			path = args[0]
			if isinstance(path, int):  # an already open file descriptor
				return
			try:
				path_str = os.path.expanduser(os.fsdecode(path))
			except TypeError:
				return
			# The event carries the path as the caller wrote it, so also check where
			# it really points: a relative path after os.chdir(), a symlink, "..".
			real = os.path.realpath(path_str)
			for danger in DANGEROUS_PATHS:
				if danger in path_str or danger in real:
					finding = f"read file {path_str}"
					if real != path_str:
						finding += f" (-> {real})"
					self._block(finding, f"ChainGuard: reading {path_str} blocked")

	def find_spec(self, fullname, path=None, target=None):
		if fullname in sys.builtin_module_names:
			return None
		# Exact top-level names only (with their submodules): a prefix test let any
		# package called `_x`, `pipx...` or `setuptools_x` skip the guard entirely.
		if fullname.partition('.')[0] in _EXEMPT_TOP_LEVEL:
			return None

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

	hook = SafeImportHook()
	if not any(isinstance(h, SafeImportHook) for h in sys.meta_path):
		sys.meta_path.insert(0, hook)
		sys.addaudithook(hook.audit_hook)
		print("✅ Supply Chain Guard installed")
		_guard_installed = True


install()