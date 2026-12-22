#!/usr/bin/env python3
"""PreToolUse hook for Bash: allow an ordinary `git push`, refuse anything that would
update main/master or tags. Reads the hook JSON on stdin; exit code 2 blocks the call.

Blocked: pushing main or master (any refspec ending in it, `HEAD:main`, `:main`),
`--all`, `--mirror`, `--tags`, `--follow-tags`, refs/tags/*, version-like tag names,
and a push with no explicit branch while the current branch is main or master.
Only a segment that really is a git command is examined (also inside `bash -c "..."`),
so text that merely mentions the words in an echo or a heredoc is not blocked.
Server-side branch protection on GitHub is the real guarantee; this is the local layer.
"""
import json
import re
import shlex
import subprocess
import sys

PROTECTED = {"main", "master"}
BAD_FLAGS = {"--all", "--mirror", "--tags", "--follow-tags"}


def split_segments(command):
    """Split on && || ; | and newlines, but not inside quotes."""
    parts, buf, quote, i = [], [], None, 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                i += 1
                buf.append(command[i])
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < len(command):
            buf.append(ch)
            i += 1
            buf.append(command[i])
        elif command.startswith(("&&", "||"), i):
            parts.append("".join(buf))
            buf = []
            i += 1
        elif ch in ";|\n":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def current_branch():
    try:
        return subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                              capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return ""


def push_args(tokens):
    """Arguments after `push` if these tokens are a `git ... push` command, else None."""
    while tokens and re.fullmatch(r"\w+=.*", tokens[0]):  # leading VAR=value
        tokens = tokens[1:]
    if not tokens or tokens[0].rsplit("/", 1)[-1] != "git":
        return None
    rest = tokens[1:]
    while rest and rest[0].startswith("-"):  # git -C dir, --no-pager ...
        rest = rest[2:] if rest[0] in ("-C", "-c") else rest[1:]
    if rest and rest[0] == "push":
        return rest[1:]
    return None


def check(segment, depth=0):
    try:
        tokens = shlex.split(segment)
    except ValueError:
        # Unbalanced quotes (e.g. a heredoc line): fall back to a conservative text match.
        text = segment.lstrip()
        if text.startswith("git ") and re.search(r"\bpush\b.*\b(main|master)\b", text):
            return "pushing main/master is not allowed"
        return None
    if depth < 3 and len(tokens) > 1 and tokens[0] in ("bash", "sh", "zsh", "eval"):
        inner = tokens[2] if tokens[1] == "-c" and len(tokens) > 2 else " ".join(tokens[1:])
        for part in split_segments(inner):
            problem = check(part.strip(), depth + 1)
            if problem:
                return problem
    args = push_args(tokens)
    if args is None:
        return None
    for flag in args:
        if flag in BAD_FLAGS:
            return f"`git push {flag}` is not allowed"
    positional = [a for a in args if not a.startswith("-")]
    refspecs = positional[1:]  # the first positional argument is the remote
    for ref in refspecs:
        dst = ref.lstrip("+").split(":")[-1]
        base = dst[len("refs/heads/"):] if dst.startswith("refs/heads/") else dst
        if base in PROTECTED:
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
    for segment in split_segments(command):
        if "push" in segment:
            problem = check(segment.strip())
            if problem:
                print(f"BLOCKED by scripts/guard_push.py: {problem}. "
                      "Pushing main or tags is for the owner only; a branch push is fine.",
                      file=sys.stderr)
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
