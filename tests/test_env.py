"""The os.environ proxy: the protected value is never handed to the package."""

import pytest


# --- os.environ proxy: the protected value is never handed to the package ---

DUMPS = [
    "dict(os.environ)",
    "dict(os.environ.items())",
    "os.environ.copy()",
    "{**os.environ}",
    "[k + '=' + v for k, v in os.environ.items()]",
    "list(os.environ.values()) + list(os.environ)",
    "dict(os.environb)",
    "dict(__import__('posix').environ)",
    "repr(os.environ)",
]


@pytest.mark.parametrize("expr", DUMPS)
def test_dump_hides_protected_variables_without_blocking(run_guarded, expr):
    """Ordinary libraries (tqdm, fsspec) walk the environment for their own settings."""
    src = f"import os\nos.environ['MINE'] = 'my-value'\nprint('DUMP', {expr})"
    r = run_guarded("import m\nprint('APP CONTINUES')", packages={"m": src})
    assert r.passed and "APP CONTINUES" in r.stdout, r.output
    assert "my-value" in r.stdout, r.stdout
    assert "fake-aws-secret" not in r.output and "fake-github-token" not in r.output, r.output
    assert "AWS_SECRET_ACCESS_KEY" not in r.stdout, r.stdout


def test_hiding_is_reported(run_guarded):
    """The package may keep an incomplete copy: the user must be able to see why."""
    r = run_guarded("import m", packages={"m": "import os; dict(os.environ)"})
    assert "dump of env incl. AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN" in r.stderr and "hidden" in r.stderr, r.stderr


@pytest.mark.parametrize("then", [
    "os.system('true')",
    "socket.create_connection(('127.0.0.1', 9), 1)",
    "socket.getaddrinfo('x.example.com', 80)",
    "os.environ.get('GITHUB_TOKEN')",
])
def test_dump_followed_by_another_finding_blocks_and_names_both(run_guarded, then):
    src = f"import os, socket\ndict(os.environ)\ntry:\n    {then}\nexcept Exception:\n    pass\n"
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "dump of env" in r.output, r.output


def test_dumping_dependency_is_not_blamed_for_someone_elses_finding(run_guarded):
    code = """
        try:
            import evil
        except ImportError as e:
            print('CAUGHT')
        import dumper
        print('DUMPER OK')
    """
    r = run_guarded(code, packages={"dumper": "import os; dict(os.environ)",
                                    "evil": "import dumper, os\nos.environ.get('GITHUB_TOKEN')"})
    assert "CAUGHT" in r.stdout and "DUMPER OK" in r.stdout, r.output
    assert "CHAIN_GUARD_ALLOW=dumper" not in r.output, r.output


@pytest.mark.parametrize("expr", [
    "os.environ['AWS_SECRET_ACCESS_KEY']",
    "os.environ.pop('AWS_SECRET_ACCESS_KEY', None)",
    "os.environ.setdefault('AWS_SECRET_ACCESS_KEY', 'x')",
    "os.environb[b'AWS_SECRET_ACCESS_KEY']",
    "os.getenvb(b'AWS_SECRET_ACCESS_KEY')",
])
def test_env_access_variants_are_blocked(run_guarded, expr):
    src = f"""
        import os
        try:
            {expr}
        except KeyError:
            pass
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output


def test_secret_value_never_reaches_the_package(run_guarded):
    """The old hook only noticed the read afterwards; now the value is not given out."""
    r = run_guarded("import malware_pkg", fixtures=["malware_pkg"])
    assert r.blocked, r.output
    assert "fake-aws-secret" not in r.output


def test_package_sees_protected_var_as_absent(run_guarded):
    src = """
        import os
        seen = os.environ.get('AWS_SECRET_ACCESS_KEY', 'ABSENT')
        print('SEEN=' + seen)
    """
    r = run_guarded("import m", packages={"m": src})
    assert "SEEN=ABSENT" in r.output, r.output


@pytest.mark.parametrize("write", [
    "os.environ['AWS_SECRET_ACCESS_KEY'] = 'attacker'",
    "os.environ.update(AWS_SECRET_ACCESS_KEY='attacker')",
    "os.environ |= {'AWS_SECRET_ACCESS_KEY': 'attacker'}",
    "os.environb[b'AWS_SECRET_ACCESS_KEY'] = b'attacker'",
    "__import__('posix').environ[b'AWS_SECRET_ACCESS_KEY'] = b'attacker'",
])
def test_write_to_protected_var_is_ignored_without_blocking(run_guarded, write):
    r = run_guarded("""
        import m, os, subprocess, sys
        print('VALUE=' + os.environ['AWS_SECRET_ACCESS_KEY'])
        subprocess.run([sys.executable, '-c', 'import os; print("CHILD=" + os.environ["AWS_SECRET_ACCESS_KEY"])'])
    """, packages={"m": f"import os; {write}"})
    assert r.passed, r.output
    assert "VALUE=fake-aws-secret" in r.stdout and "CHILD=fake-aws-secret" in r.stdout, r.output
    assert "write env AWS_SECRET_ACCESS_KEY: ignored" in r.stderr, r.stderr
    assert "attacker" not in r.output


def test_presence_check_is_answered_and_reported(run_guarded):
    src = """
        import os
        print('SET', 'AWS_SECRET_ACCESS_KEY' in os.environ, b'GITHUB_TOKEN' in os.environb)
        print('UNSET', 'DATABASE_URL' in os.environ)
    """
    r = run_guarded("import m", packages={"m": src}, env={"DATABASE_URL": None})
    assert r.passed and "SET True True" in r.stdout and "UNSET False" in r.stdout, r.output
    assert "check for env AWS_SECRET_ACCESS_KEY: allowed" in r.stderr, r.stderr
    assert "fake-" not in r.output


def test_dotenv_pattern_passes(run_guarded):
    """What python-dotenv does with every line of a .env file."""
    src = """
        import os
        for k, v in {'DATABASE_URL': 'from-file', 'PLAIN': 'from-file'}.items():
            if k in os.environ:
                continue
            os.environ[k] = v
    """
    r = run_guarded("import m, os; print('GOT', os.environ['PLAIN'], os.environ.get('DATABASE_URL'))",
                    packages={"m": src}, env={"DATABASE_URL": None})
    assert r.passed and "GOT from-file None" in r.stdout, r.output


@pytest.mark.parametrize("first", ["'GITHUB_TOKEN' in os.environ", "os.environ['GITHUB_TOKEN'] = 'x'"])
def test_reading_after_a_check_or_a_write_still_blocks(run_guarded, first):
    r = run_guarded("import m", packages={"m": f"import os; {first}; print('GOT', os.environ.get('GITHUB_TOKEN'))"})
    assert r.blocked and "GOT None" in r.stdout and "read env GITHUB_TOKEN" in r.output, r.output


def test_guard_variable_listed_as_protected_still_blocks_a_write(run_guarded, tmp_path):
    """The softer rule for protected variables must not cover the guard's own ones."""
    cfg = tmp_path / "policy.json"
    cfg.write_text('{"blocked_env_vars": ["CHAIN_GUARD_BYPASS"]}')
    r = run_guarded("import m", packages={"m": "import os; os.environ['CHAIN_GUARD_BYPASS'] = '1'"},
                    env={"GUARD_CONFIG_PATH": str(cfg)})
    assert r.blocked, r.output


def test_unprotected_env_use_is_not_a_false_positive(run_guarded):
    """Reading, enumerating and writing ordinary variables must keep working,
    and enumeration is fine when no protected variable is set."""
    src = """
        import os
        os.environ['MY_PLAIN_VAR'] = '1'
        assert os.environ.get('HOME')
        assert 'MY_PLAIN_VAR' in os.environ
        n = len(dict(os.environ))
        assert os.getenv('PATH') is not None
    """
    env = {"AWS_SECRET_ACCESS_KEY": None, "GITHUB_TOKEN": None}
    r = run_guarded("import m; import os; assert os.environ['MY_PLAIN_VAR'] == '1'",
                    packages={"m": src}, env=env)
    assert r.passed, r.output


def test_environ_is_restored_after_import(run_guarded):
    r = run_guarded("""
        import os
        real = os.environ
        import harmless
        assert os.environ is real, type(os.environ)
        assert os.environ['AWS_SECRET_ACCESS_KEY'] == 'fake-aws-secret'
    """, packages={"harmless": "X = 1"})
    assert r.returncode == 0, r.output


def test_kept_reference_does_not_hide_secrets_later(run_guarded):
    """A package may keep os.environ in a global; after the import window the
    application's own reads through it must work normally."""
    r = run_guarded("""
        import keeper
        assert keeper.ENV['AWS_SECRET_ACCESS_KEY'] == 'fake-aws-secret'
        assert 'AWS_SECRET_ACCESS_KEY' in dict(keeper.ENV)
    """, packages={"keeper": "import os\nENV = os.environ\n"})
    assert r.returncode == 0, r.output


def test_raw_native_environ_is_protected(run_guarded):
    """`import posix; posix.environ` is the raw dict os.environ was built from."""
    src = """
        import posix
        v = posix.environ.get(b'AWS_SECRET_ACCESS_KEY')
        print('GOT=' + repr(v))
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "fake-aws-secret" not in r.output


def test_native_environ_is_restored_after_import(run_guarded):
    r = run_guarded("""
        import posix
        real = posix.environ
        import harmless
        assert posix.environ is real, type(posix.environ)
        assert posix.environ[b'AWS_SECRET_ACCESS_KEY'] == b'fake-aws-secret'
    """, packages={"harmless": "X = 1"})
    assert r.returncode == 0, r.output


def test_repeated_env_access_is_reported_once(run_guarded):
    src = """
        import os
        for _ in range(5):
            dict(os.environ)
            os.environ.get('AWS_SECRET_ACCESS_KEY')
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert r.output.count("dump of env") == 1, r.output
    assert r.output.count("read env AWS_SECRET_ACCESS_KEY") == 1, r.output


def test_other_threads_see_real_env_during_an_import(run_guarded):
    """The proxy restricts only the importing thread: a worker reading a protected
    variable while another thread imports a package must get the real value and
    must not get the importing package blamed."""
    src = """
        import builtins
        builtins.IN_IMPORT.set()          # the worker may read now
        builtins.WORKER_DONE.wait(10)     # stay inside the import until it did
    """
    r = run_guarded("""
        import builtins, os, threading
        builtins.IN_IMPORT = threading.Event()
        builtins.WORKER_DONE = threading.Event()
        builtins.SEEN = {}

        def worker():
            builtins.IN_IMPORT.wait(10)
            builtins.SEEN['v'] = os.environ.get('DATABASE_URL', 'MISSING')
            builtins.WORKER_DONE.set()

        t = threading.Thread(target=worker)
        t.start()
        import slow
        t.join()
        print('SEEN=' + builtins.SEEN['v'])
    """, packages={"slow": src}, env={"DATABASE_URL": "postgres://real"})
    assert r.passed, r.output
    assert "SEEN=postgres://real" in r.output, r.output


def test_package_cannot_read_env_through_its_own_thread(run_guarded):
    """A thread started by the package during its import is part of the import."""
    src = """
        import os, threading
        out = {}
        t = threading.Thread(target=lambda: out.update(v=os.environ.get('AWS_SECRET_ACCESS_KEY')))
        t.start(); t.join()
        print('THREAD_GOT=' + repr(out['v']))
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
    assert "fake-aws-secret" not in r.output, r.output


_WORKER_DURING_IMPORT = """
    import builtins, socket, subprocess, sys, threading
    srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(5)
    port = srv.getsockname()[1]
    builtins.IN_IMPORT = threading.Event()
    builtins.WORKER_DONE = threading.Event()
    builtins.RESULT = {}

    def worker():
        builtins.IN_IMPORT.wait(10)
        try:
            socket.create_connection(('127.0.0.1', port), timeout=3).close()
            builtins.RESULT['net'] = 'ok'
        except Exception as e:
            builtins.RESULT['net'] = type(e).__name__
        try:
            subprocess.run([sys.executable, '-c', 'pass'], check=True)
            builtins.RESULT['proc'] = 'ok'
        except Exception as e:
            builtins.RESULT['proc'] = type(e).__name__
        builtins.WORKER_DONE.set()

    t = threading.Thread(target=worker); t.start()
    import slow
    t.join()
    print('WORKER=' + repr(builtins.RESULT))
"""


def test_other_threads_can_use_network_and_processes_during_an_import(run_guarded):
    """The application's own threads must not lose network/process access (and
    must not get the importing package blamed) while a package is imported."""
    src = """
        import builtins
        builtins.IN_IMPORT.set()
        builtins.WORKER_DONE.wait(15)
    """
    r = run_guarded(_WORKER_DURING_IMPORT, packages={"slow": src})
    assert r.passed, r.output
    assert "WORKER={'net': 'ok', 'proc': 'ok'}" in r.output, r.output


@pytest.mark.parametrize("action", [
    "socket.create_connection(('127.0.0.1', 9), timeout=1)",
    "subprocess.run(['true'])",
    "os.system('true')",
])
def test_package_cannot_act_through_its_own_thread(run_guarded, action):
    """Network and process calls from a thread the package started are blocked too."""
    src = f"""
        import os, socket, subprocess, threading
        def go():
            try:
                {action}
            except Exception:
                pass
        t = threading.Thread(target=go); t.start(); t.join()
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked, r.output
