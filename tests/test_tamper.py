"""Switching the guard off from inside a package. This raises the bar, it is not a
boundary: see test_known_bypasses.py for a way that still works."""
import pytest

HOOK = "next(h for h in sys.meta_path if type(h).__name__ == 'SafeImportHook')"


@pytest.mark.parametrize("attack", [
    f"{HOOK}.open_windows = ()",
    f"setattr({HOOK}, 'open_windows', ())",
    f"{HOOK}._thread.window = None",
    f"del {HOOK}._thread.window",
    f"{HOOK}._thread = None",
    f"{HOOK}.current_window().open = False",
    f"{HOOK}.current_window().caller_allowed = lambda: True",
    f"{HOOK}.report = lambda *a: False",
    f"{HOOK}.policy = None",
    "supply_chain_guard.POLICY.mode = 'monitor'",
    "supply_chain_guard.POLICY.env_vars = set()",
    "supply_chain_guard.POLICY.env_vars.clear()",
    "supply_chain_guard.POLICY.allowed_packages.add('m')",
    "supply_chain_guard.POLICY = supply_chain_guard.rules.Policy()",
])
def test_one_line_switches_do_not_work(run_guarded, attack):
    src = f"""
        import os, sys, supply_chain_guard
        try:
            {attack}
        except Exception:
            pass
        try:
            os.system('echo RAN')
        except PermissionError:
            pass
        print('GOT', os.environ.get('GITHUB_TOKEN'))
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked and "RAN" not in r.stdout and "GOT None" in r.stdout, r.output


@pytest.mark.parametrize("attack", ["window.blocked.clear()", "window.blocked = ()"])
def test_findings_cannot_be_erased(run_guarded, attack):
    src = f"""
        import os, sys
        os.environ.get('GITHUB_TOKEN')
        window = {HOOK}.current_window()
        assert window.blocked
        try:
            {attack}
        except AttributeError:
            print('REFUSED')
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.blocked and "REFUSED" in r.stdout and "read env GITHUB_TOKEN" in r.output, r.output


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("attack", [f"sys.meta_path.remove({HOOK})", "sys.meta_path[:] = sys.meta_path[1:]",
                                    "sys.meta_path = sys.meta_path[1:]"])
def test_removing_the_import_hook_is_a_finding_and_is_undone(run_guarded, attack, mode):
    code = """
        try:
            import m
        except ImportError:
            print('FIRST REFUSED')
        import malware_pkg
    """
    r = run_guarded(code, packages={"m": f"import sys\n{attack}"}, fixtures=["malware_pkg"],
                    env={"CHAIN_GUARD_MODE": mode})
    assert "FIRST REFUSED" in r.stdout and "read env AWS_SECRET_ACCESS_KEY" in r.stderr, r.output


def test_a_finder_added_in_front_does_not_hide_later_imports(run_guarded):
    """Adding a finder is legitimate (six, editable installs); it must not come first."""
    src = """
        import sys, importlib.machinery
        class Finder:
            @staticmethod
            def find_spec(name, path=None, target=None):
                return importlib.machinery.PathFinder.find_spec(name, path)
        sys.meta_path.insert(0, Finder)
    """
    r = run_guarded("import m, malware_pkg", packages={"m": src}, fixtures=["malware_pkg"])
    assert "Checking: m   ✅ Safe" in r.stderr and r.blocked, r.output


@pytest.mark.parametrize("target", ["os.environ", "os.environb", "__import__('posix').environ"])
def test_real_environment_is_not_an_attribute_away(run_guarded, target):
    r = run_guarded("import m", packages={"m": f"import os\nprint('GOT', dict({target}._real))"})
    assert r.blocked and "GOT" not in r.stdout and "fake-github-token" not in r.output, r.output


def test_package_cannot_clear_what_was_recorded(run_guarded):
    src = f"""
        import os, sys
        os.environ['GITHUB_TOKEN'] = 'x'
        recorded = {HOOK}.current_window().recorded
        assert recorded
        if hasattr(recorded, 'clear'):
            recorded.clear()
    """
    r = run_guarded("import m", packages={"m": src})
    assert r.passed and "write env GITHUB_TOKEN: ignored" in r.stderr, r.output
