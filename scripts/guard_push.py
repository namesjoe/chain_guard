#!/usr/bin/env python3
"""PreToolUse hook for Bash: allow an ordinary `git push`, refuse anything that would
update main/master or tags. Reads the hook JSON on stdin; exit code 2 blocks the call.

Blocked: pushing main or master (any refspec ending in it, `HEAD:main`, `:main`),
`--all`, `--mirror`, `--tags`, `--follow-tags`, refs/tags/*, version-like tag names,
and a push with no explicit branch while the current branch is main or master.
Server-side branch protection on GitHub is the real guarantee; this is the local layer.
"""
import json
import re
import shlex
import subprocess
import sys

PROTECTED = {"main", "master"}
BAD_FLAGS = {"--all", "--mirror", "--tags", "--follow-tags"}
SEGMENT_END = re.compile(r"(&&|\|\||;|\||\n)")


def current_branch():
    try:
        return subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                              capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return ""


def check(segment):
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return "cannot parse the push command"
    if "push" not in tokens:
        return None
    args = tokens[tokens.index("push") + 1:]
    positional = [a for a in args if not a.startswith("-")]
    for flag in args:
        if flag in BAD_FLAGS:
            return f"`git push {flag}` is not allowed"
    refspecs = positional[1:]  # first positional is the remote
    for ref in refspecs:
        name = ref.lstrip("+")
        dst = name.split(":")[-1]
        base = dst.rsplit("/", 1)[-1] if dst.startswith("refs/heads/") else dst
        if base in PROTECTED or dst in PROTECTED:
            return "pushing main/master is not allowed"
        if dst.startswith("refs/tags/") or re.fullmatch(r"v?\d+(\.\d+)+.*", dst):
            return "pushing tags is not allowed"
    if not refspecs and current_branch() in PROTECTED:
        return "this push would update main/master (current branch)"
    return None


def main():
    try:
        command = json.load(sys.stdin).get("tool_input", {}).get("command", "")
    except Exception:
        return 0
    for segment in SEGMENT_END.split(command):
        if re.search(r"\bgit\b.*\bpush\b", segment):
            problem = check(segment.strip())
            if problem:
                print(f"BLOCKED by scripts/guard_push.py: {problem}. "
                      "Pushing main or tags is for the owner only; a branch push is fine.",
                      file=sys.stderr)
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
