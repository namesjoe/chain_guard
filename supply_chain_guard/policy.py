"""Decides what happens about something a watched package did.

Detection (the environment proxy and the audit hook in __init__.py) only builds an
Event. Whether it is allowed or blocked is decided here and nowhere else."""
import re
import sys
from typing import NamedTuple

# Decisions
ALLOW = "allow"    # not a finding
RECORD = "record"  # let it happen, but report it
HIDE = "hide"      # refuse the operation (protected data is left out), but let the import go on
IGNORE = "ignore"  # drop the change without telling the package, let the import go on
REFUSE = "refuse"  # refuse the operation with an error, but let the import go on
BLOCK = "block"    # refuse the operation and fail the import

# Modes
ENFORCE = "enforce"
MONITOR = "monitor"
MODES = (ENFORCE, MONITOR)

# Event kinds
ENV_READ = "env.read"
ENV_DUMP = "env.dump"          # iterating or copying the whole environment
ENV_EXISTS = "env.exists"      # asking whether a variable is set, not for its value
ENV_WRITE = "env.write"
ENV_DELETE = "env.delete"
FILE_OPEN = "file.open"        # opening a protected path
FILE_LIST = "file.list"        # listing a protected directory
FILE_CHANGE = "file.change"    # moving, linking, truncating or deleting a protected path
GUARD_MODIFY = "guard.modify"  # changing the guard's own files or variables
PROCESS = "process"
PROCESS_VERSION = "process.version"  # `git version`, run by the guard on its own terms
NATIVE = "native"              # looking up a C function that bypasses the guard
NET_CONNECT = "net.connect"
NET_SEND = "net.send"
NET_DNS = "net.dns"
NETWORK_KINDS = frozenset({NET_CONNECT, NET_SEND, NET_DNS})

# The environment of any process, this one included, whatever name it is reached by.
_PROC_ENVIRON = re.compile(r"/proc/[^/]+(/task/[^/]+)?/environ$")


def fold_case(path):
    """~/.SSH is ~/.ssh on the file systems macOS and Windows use by default."""
    return path.casefold() if sys.platform in ("darwin", "win32") else path


def refuses(action):
    return action in (HIDE, IGNORE, REFUSE, BLOCK)


class Event(NamedTuple):
    kind: str
    target: str            # variable, path, command, address or host name
    culprit: str           # module whose code did it
    trusted: bool = False  # done by a package the user allowed
    late: bool = False     # done after the import, by a thread the package started in it


# Secrets by their usual names. A name belongs here only if ordinary packages do not read it
# on import: reading one blocks the import, also when the variable is not set.
DEFAULT_ENV_VARS = frozenset({
    # clouds and infrastructure
    'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID', 'AWS_SESSION_TOKEN',
    'AZURE_CLIENT_SECRET', 'CLOUDFLARE_API_TOKEN', 'DIGITALOCEAN_TOKEN',
    'HEROKU_API_KEY', 'VAULT_TOKEN', 'DOCKER_PASSWORD',
    # code hosting, CI and package publishing
    'GITHUB_TOKEN', 'GITHUB_PAT', 'GH_TOKEN', 'GITLAB_TOKEN', 'CI_JOB_TOKEN',
    'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_RUNTIME_TOKEN',
    'PYPI_TOKEN', 'TWINE_PASSWORD', 'UV_PUBLISH_TOKEN', 'UV_PUBLISH_PASSWORD',
    'NPM_TOKEN', 'NODE_AUTH_TOKEN',
    # AI services
    'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY', 'GEMINI_API_KEY',
    'AZURE_OPENAI_API_KEY', 'COHERE_API_KEY', 'MISTRAL_API_KEY', 'GROQ_API_KEY',
    'XAI_API_KEY', 'REPLICATE_API_TOKEN', 'HF_TOKEN', 'HUGGING_FACE_HUB_TOKEN',
    'HUGGINGFACE_TOKEN', 'WANDB_API_KEY',
    # payments and messaging
    'STRIPE_API_KEY', 'STRIPE_SECRET_KEY', 'SLACK_TOKEN', 'SLACK_BOT_TOKEN',
    'DISCORD_TOKEN', 'TELEGRAM_BOT_TOKEN', 'SENDGRID_API_KEY', 'TWILIO_AUTH_TOKEN',
    # crypto exchanges and wallets
    'BINANCE_API_KEY', 'BINANCE_API_SECRET', 'BINANCE_SECRET_KEY',
    'BYBIT_API_SECRET', 'COINBASE_API_SECRET', 'KRAKEN_API_SECRET',
    'MNEMONIC', 'SEED_PHRASE', 'WALLET_PRIVATE_KEY',
    # databases and applications
    'DATABASE_PASSWORD', 'DATABASE_URL', 'POSTGRES_PASSWORD', 'PGPASSWORD', 'MYSQL_PWD',
    'PRIVATE_KEY', 'SECRET_KEY', 'DJANGO_SECRET_KEY', 'ENCRYPTION_KEY', 'JWT_SECRET',
})

# Matched as substrings, so an entry must not be a directory projects live in ("/.claude"
# holds worktrees, "/.env" is also a name for virtual environments): name the files instead.
DEFAULT_PATHS = frozenset({
    '/.ssh', '/.aws', '/.config/gcloud',
    '/.github', '/.kube',
    '/root/.ssh', '/root/.aws',
    '/proc/self/environ',  # the environment as a file (Linux)
    '/etc/shadow', '/secrets/kubernetes.io',
    # logins kept by command line tools
    '/.azure', '/.config/gh/', '/.docker/config.json', '/.vault-token',
    '/.terraform.d/credentials', '/.git-credentials', '/.config/git/credentials',
    '/.netrc', '/.pypirc', '/.npmrc', '/.cargo/credentials', '/.pgpass', '/.my.cnf',
    '/.gnupg', '/.password-store', '/Library/Keychains/login.keychain',
    '/.claude/.credentials.json', '/.codex/auth.json', '/.gemini/oauth_creds.json',
    # shell history often contains passwords
    '/.bash_history', '/.zsh_history',
    # browser profiles: cookies and saved passwords
    '/.config/google-chrome', '/.config/chromium', '/.mozilla/firefox',
    '/Library/Application Support/Google/Chrome', '/Library/Application Support/Firefox',
    '/Library/Safari',
    # wallets
    '/wallet.dat', '/.bitcoin', '/.electrum', '/.ethereum', '/.config/solana',
    '/.config/Exodus', '/Library/Application Support/Exodus',
})

# Variables that configure the guard. Child processes inherit them, so a package that
# sets one during its import would weaken the guard there (it loads from a .pth).
GUARD_ENV_VARS = frozenset({
    'CHAIN_GUARD_BYPASS', 'CHAIN_GUARD_MODE', 'CHAIN_GUARD_LOG',
    'CHAIN_GUARD_ALLOW', 'GUARD_CONFIG_PATH',
})

# C functions that reach files, processes, the environment or the network without a
# Python audit event. Looking one up through ctypes is a finding.
NATIVE_FUNCTIONS = frozenset({
    'open', 'open64', 'openat', 'openat64', 'fopen', 'fopen64', 'freopen',
    'link', 'linkat', 'rename', 'renameat', 'unlink', 'opendir', 'syscall',
    'getenv', 'secure_getenv', 'environ', '__environ', '_NSGetEnviron',
    'setenv', 'putenv', 'unsetenv',
    'system', 'popen', 'fork', 'vfork', 'posix_spawn', 'posix_spawnp',
    'execl', 'execle', 'execlp', 'execv', 'execve', 'execvp', 'execvpe', 'fexecve',
    'connect', 'send', 'sendto', 'sendmsg',
    'pthread_create',  # a thread the guard would not know of
    'getaddrinfo', 'gethostbyname', 'gethostbyname2', 'gethostbyname_r',
    'dlsym',  # would look up any of the above unseen
})


# Programs that only list the installed fonts. matplotlib starts one on its first import
# and copes with an error. They are not run, so refusing them is enough for any package.
FONT_LIST_PROGRAMS = frozenset({'fc-list', 'system_profiler'})


class Policy:
    """The rules in force: what is protected, who is trusted, what to do."""

    def __init__(self):
        self.mode = ENFORCE
        self.env_vars = set(DEFAULT_ENV_VARS)
        self.paths = set(DEFAULT_PATHS)
        # Import names of packages the user trusts: never wrapped, never restricted
        # (their own dependencies still are).
        self.allowed_packages = set()
        # Real paths of the file GUARD_CONFIG_PATH names and of the JSON log. A package
        # must not be able to change them (nor any .guardrc) while it is imported.
        self.guard_files = set()
        self.log_file = None

    def freeze(self):
        """No changes from here on: `POLICY.mode = "monitor"` must not be enough to
        switch the guard off."""
        for name in ("env_vars", "paths", "allowed_packages", "guard_files"):
            setattr(self, name, frozenset(getattr(self, name)))
        self._frozen = True

    def __setattr__(self, name, value):
        if getattr(self, "_frozen", False):
            raise AttributeError("the policy cannot be changed while the guard is running")
        super().__setattr__(name, value)

    def is_allowed_package(self, name):
        """True if `name` is an allowed package or lives below one (pkg allows pkg.sub)."""
        if not isinstance(name, str):
            return False
        return any(name == a or name.startswith(a + ".") for a in self.allowed_packages)

    def is_protected_path(self, *spellings):
        """True if one of the spellings of a path (as written, resolved) is protected."""
        for path in spellings:
            path = fold_case(path)
            if any(fold_case(p) in path for p in self.paths) or _PROC_ENVIRON.search(path):
                return True
        return False

    def decide(self, event):
        if event.trusted:
            return ALLOW
        # The guard's own files and variables stay protected in every mode: a package could
        # otherwise use a monitor run to allow itself for the next, enforcing one.
        if self.mode == MONITOR and event.kind != GUARD_MODIFY:
            return RECORD
        # Background threads of ordinary libraries (telemetry, pools) use the network
        # and nothing else on this list.
        if event.late and event.kind in NETWORK_KINDS:
            return RECORD
        # Ordinary libraries walk os.environ for their own settings, so walking it is
        # no sign of malice by itself. The protected variables are left out.
        if event.kind == ENV_DUMP:
            return HIDE
        # Loaders of .env files (python-dotenv) check for a variable, then set it. Neither
        # hands out the value, and the application's own value is never overwritten.
        if event.kind == ENV_EXISTS:
            return RECORD
        if event.kind == ENV_WRITE:
            return IGNORE
        # The guard chooses the program and its environment (_GitVersion in __init__.py).
        if event.kind == PROCESS_VERSION:
            return RECORD
        if event.kind == PROCESS and event.target in FONT_LIST_PROGRAMS:
            return REFUSE
        return BLOCK
