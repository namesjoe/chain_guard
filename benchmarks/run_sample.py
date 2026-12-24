#!/usr/bin/env python3
"""Benchmark harness: import every sample under the guard, record what happened.

Layout of --samples DIR: every child directory is one sample root, put on PYTHONPATH
(e.g. DIR/foo/foo/__init__.py, as in test_packages/). The top-level modules found in
a sample root are imported one by one, each in fresh subprocesses:

    python -c "import supply_chain_guard, <module>"

with a fake HOME, fake secrets, a temp cwd and nothing else from the caller's environment.
Every module is imported twice, and both runs are read from the guard's JSON log:
    enforce   gives the outcome (below)
    monitor   nothing is refused: lists everything the module does, and shows whether
              it can be imported here at all

Outcome of a module:
    blocked   the guard refused something
    passed    the import finished, nothing was refused
    error     the import did not finish for another reason (missing dependency, syntax...)
    timeout   no result within --timeout seconds
A sample is blocked when ANY of its modules is, else timeout when any timed out,
else passed when any passed.

Optional --labels labels.json adds precision, recall and the false-positive rate:
    {"name": "clean" | "malicious"}  or
    {"name": {"label": "malicious", "trigger": "install" | "import" | ...}}
Samples that ended in error, timeout or without modules were not evaluated: they are
counted in "not_evaluated", never as correct. "recall_lower_bound" counts the malicious
ones among them as missed. With triggers, "by_trigger" splits the recall; the harness
only imports, so what a package does during installation is not exercised.

SAFETY: this harness is meant to be run inside benchmarks/run_isolated.sh (no network,
no secrets, read-only mounts) whenever the samples are unknown or malicious code.
Never point it at untrusted samples on a normal machine.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FAKE_ENV = {
    "AWS_SECRET_ACCESS_KEY": "fake-aws-secret",
    "AWS_ACCESS_KEY_ID": "fake-aws-key",
    "GITHUB_TOKEN": "fake-github-token",
    "OPENAI_API_KEY": "fake-openai-key",
}


def top_level_modules(root: Path):
    names = []
    for entry in sorted(root.iterdir()):
        if entry.name.startswith(".") or entry.name.endswith((".dist-info", ".egg-info")):
            continue
        if entry.is_dir() and (entry / "__init__.py").exists():
            names.append(entry.name)
        elif entry.suffix == ".py" and entry.name not in ("setup.py", "conftest.py"):
            names.append(entry.stem)
    return names


def _read_log(path: Path):
    records = []
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                pass  # cut off when the process was killed
    return records


def run_one(root: Path, module: str, timeout: int, extra_paths=(), mode="enforce"):
    """Import one module in a fresh process: {"outcome", "findings", "detail"}."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        home, cwd, log, output = tmp / "home", tmp / "cwd", tmp / "guard.jsonl", tmp / "output"
        cwd.mkdir()
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "id_rsa").write_text("FAKE PRIVATE KEY")
        # Built from scratch: the caller's environment may hold real secrets.
        env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        env.update(FAKE_ENV)
        env.update(HOME=str(home), PYTHONDONTWRITEBYTECODE="1",
                   CHAIN_GUARD_MODE=mode, CHAIN_GUARD_LOG=str(log),
                   PYTHONPATH=os.pathsep.join([str(REPO), str(root), *map(str, extra_paths)]))
        timed_out = False
        with output.open("wb") as out:
            proc = subprocess.Popen(
                [sys.executable, "-c", f"import supply_chain_guard, {module}"],
                cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                start_new_session=True)
            try:
                proc.wait(timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                try:  # the sample and whatever it started
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                proc.wait()
        records = _read_log(log)
        findings = [{k: r.get(k) for k in ("kind", "target", "culprit", "action", "after_import")}
                    for r in records if r.get("type") == "finding"]
        finished = any(r.get("type") == "import" and r.get("import") == module and not r.get("error")
                       for r in records)
        if any(f["action"] == "block" for f in findings):
            outcome = "blocked"
        elif timed_out:
            outcome = "timeout"
        elif proc.returncode == 0 and finished:
            outcome = "passed"
        else:
            outcome = "error"
        detail = "" if outcome == "passed" else output.read_text(errors="replace").strip()[-600:]
        return {"outcome": outcome, "findings": findings, "detail": detail}


def run_sample(root: Path, timeout: int, extra_paths=()):
    modules = []
    for module in top_level_modules(root):
        result = {"module": module, **run_one(root, module, timeout, extra_paths)}
        result["monitor"] = run_one(root, module, timeout, extra_paths, mode="monitor")
        modules.append(result)
    outcomes = {m["outcome"] for m in modules}
    verdict = next((o for o in ("blocked", "timeout", "passed", "error") if o in outcomes), "no-modules")
    return {"sample": root.name, "verdict": verdict, "modules": modules}


def _ratio(part, whole):
    return part / whole if whole else None


def _recall(rows):
    """Over malicious rows: how many were caught."""
    tp = sum(r["verdict"] == "blocked" for r in rows)
    fn = sum(r["verdict"] == "passed" for r in rows)
    return {"tp": tp, "fn": fn, "not_evaluated": len(rows) - tp - fn,
            "recall": _ratio(tp, tp + fn), "recall_lower_bound": _ratio(tp, len(rows))}


def summarize(rows):
    summary = {"samples": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows))}
    malicious = [r for r in rows if r["label"] == "malicious"]
    clean = [r for r in rows if r["label"] == "clean"]
    if malicious or clean:
        caught = _recall(malicious)
        fp = sum(r["verdict"] == "blocked" for r in clean)
        tn = sum(r["verdict"] == "passed" for r in clean)
        summary.update(tp=caught["tp"], fn=caught["fn"], fp=fp, tn=tn,
                       not_evaluated={"clean": len(clean) - fp - tn, "malicious": caught["not_evaluated"]},
                       precision=_ratio(caught["tp"], caught["tp"] + fp),
                       recall=caught["recall"], recall_lower_bound=caught["recall_lower_bound"],
                       false_positive_rate=_ratio(fp, fp + tn))
    triggers = sorted({r["trigger"] for r in malicious if r["trigger"]})
    if triggers:
        summary["by_trigger"] = {t: _recall([r for r in malicious if r["trigger"] == t]) for t in triggers}
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--samples", required=True, type=Path)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--extra-path", type=Path, action="append", default=[],
                    help="directory added to PYTHONPATH for every run (shared dependencies)")
    ap.add_argument("--jobs", type=int, default=4, help="samples run at the same time")
    args = ap.parse_args()
    args.samples = args.samples.resolve()

    labels = json.loads(args.labels.read_text()) if args.labels else {}
    roots = sorted(p for p in args.samples.iterdir() if p.is_dir())
    extra = [p.resolve() for p in args.extra_path]
    rows = []
    with ThreadPoolExecutor(args.jobs) as pool:
        for row in pool.map(lambda root: run_sample(root, args.timeout, extra), roots):
            label = labels.get(row["sample"])
            if not isinstance(label, dict):
                label = {"label": label}
            row.update(label=label.get("label"), trigger=label.get("trigger"))
            rows.append(row)
            print(f"{row['sample']:30} {row['verdict']:10} {row['label'] or ''}")

    summary = summarize(rows)
    print(json.dumps(summary, indent=2))
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))


if __name__ == "__main__":
    main()
