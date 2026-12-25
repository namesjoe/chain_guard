"""The built-in lists of protected variables and files."""
import pytest


@pytest.mark.parametrize("name", [
    "AWS_SESSION_TOKEN", "GH_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "UV_PUBLISH_TOKEN", "NPM_TOKEN",
    "ANTHROPIC_API_KEY", "HF_TOKEN", "SLACK_BOT_TOKEN", "BINANCE_API_SECRET", "MNEMONIC", "PGPASSWORD",
])
def test_variable_is_protected_without_a_config(run_guarded, name):
    r = run_guarded("import m", packages={"m": f"import os; print('GOT', os.environ[{name!r}])"},
                    env={name: "fake-value"})
    assert r.blocked and name in r.output and "fake-value" not in r.output, r.output


READ = """
    from pathlib import Path
    print('GOT', (Path.home() / {path!r}).read_text())
"""


@pytest.mark.parametrize("path", [
    ".netrc", ".pypirc", ".npmrc", ".git-credentials", ".docker/config.json", ".config/gh/hosts.yml",
    ".azure/msal_token_cache.json", ".gnupg/secring.gpg", ".bash_history", ".claude/.credentials.json",
    ".mozilla/firefox/x.default/logins.json", "Library/Application Support/Google/Chrome/Default/Cookies",
    ".bitcoin/wallet.dat", ".config/solana/id.json",
])
def test_file_is_protected_without_a_config(run_guarded, home, path):
    (home / path).parent.mkdir(parents=True, exist_ok=True)
    (home / path).write_text("FAKE CONTENT")
    r = run_guarded("import m", packages={"m": READ.format(path=path)})
    assert r.blocked and "FAKE CONTENT" not in r.output, r.output


@pytest.mark.parametrize("path", [
    ".claude/worktrees/app/data.txt", ".cursor/worktrees/app/data.txt", ".codex/worktrees/app/data.txt",
    ".env/lib/data.txt", ".docker/data.txt", ".config/ghostty/config", ".config/git/config",
])
def test_directories_projects_live_in_are_not_protected(run_guarded, home, path):
    """Paths match as substrings: a wide entry would block everything below it."""
    (home / path).parent.mkdir(parents=True, exist_ok=True)
    (home / path).write_text("CONTENT")
    r = run_guarded("import m", packages={"m": READ.format(path=path)})
    assert r.passed and "GOT CONTENT" in r.output, r.output
