#!/usr/bin/env bash
# Cross-checks after a change: tests on several Python versions, a clean git
# worktree, a built and installed wheel, and the e2e script against that install.
# Usage: scripts/crosscheck.sh [quick]     ("quick" = only the current interpreter)
# Needs: uv. Works offline when uv has the interpreters cached. Never publishes anything.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSIONS=${CROSSCHECK_PYTHONS:-"3.9 3.10 3.11 3.12 3.13"}
QUICK=${1:-}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/crosscheck.XXXXXX")
trap 'git -C "$ROOT" worktree remove --force "$TMP/wt" >/dev/null 2>&1; rm -rf "$TMP"' EXIT
FAILED=()
UVFLAGS=${UV_FLAGS:---offline}

step() { printf '\n== %s\n' "$1"; }
fail() { FAILED+=("$1"); printf 'FAIL: %s\n' "$1"; }

step "tests in a clean git worktree (committed HEAD, no local junk)"
git worktree add -q --detach "$TMP/wt" HEAD || { fail "worktree"; }
if [ "$QUICK" = quick ]; then VERSIONS="current"; fi
for v in $VERSIONS; do
  if [ "$v" = current ]; then
    (cd "$TMP/wt" && uv run $UVFLAGS --no-project --with pytest \
        python -m pytest -q -p no:cacheprovider) || fail "pytest current python"
  else
    (cd "$TMP/wt" && uv run $UVFLAGS --no-project --python "$v" --with pytest \
        python -m pytest -q -p no:cacheprovider) || fail "pytest py$v"
  fi
done

step "build the wheel and sdist from the worktree"
(cd "$TMP/wt" && uv build $UVFLAGS --out-dir "$TMP/dist" >/dev/null) || fail "uv build"

step "install the wheel (not editable) and run the e2e script outside the repo"
if ls "$TMP"/dist/*.whl >/dev/null 2>&1; then
  uv venv -q "$TMP/venv" && \
  uv pip install -q --python "$TMP/venv/bin/python" "$TMP"/dist/*.whl \
    && (cd "$TMP" && "$TMP/venv/bin/python" "$TMP/wt/tests/e2e_installed.py") \
    || fail "e2e on installed wheel"
else
  fail "no wheel built"
fi

step "lint (ruff, if available)"
if command -v ruff >/dev/null 2>&1; then ruff check "$TMP/wt" || fail "ruff"
elif command -v uvx >/dev/null 2>&1; then uvx $UVFLAGS ruff check "$TMP/wt" || fail "ruff"
else echo "skipped: ruff not available"; fi

printf '\n== summary\n'
if [ ${#FAILED[@]} -eq 0 ]; then echo "all cross-checks passed"; exit 0; fi
printf 'failed: %s\n' "${FAILED[@]}"; exit 1
