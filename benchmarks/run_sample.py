#!/usr/bin/env python3
"""Benchmark harness: import every sample under the guard, record what happened.

Layout of --samples DIR: every child directory is one sample root, put on PYTHONPATH
(e.g. DIR/foo/foo/__init__.py, as in test_packages/). The top-level modules found in
a sample root are imported one by one, each in a fresh subprocess:

    python -c "import supply_chain_guard, <module>"

with a fake HOME, fake secrets and a temp cwd, so a real secret can never be read.
Per sample the outcome is one of:
    blocked   the guard stopped the import (exit != 0 and "blocked" in the output)
    passed    the import finished
    error     the import failed for another reason (missing dependency, syntax...)
    timeout   no result within --timeout seconds

Optional --labels labels.json ({"sample_name": "malicious" | "clean"}) adds precision,
recall and false-positive counts. A sample counts as detected when ANY of its modules
is blocked.

SAFETY: this harness is meant to be run inside benchmarks/run_isolated.sh (no network,
no secrets, read-only mounts) whenever the samples are unknown or malicious code.
Never point it at untrusted samples on a normal machine.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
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


def run_one(root: Path, module: str, timeout: int, extra_paths=()):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "id_rsa").write_text("FAKE PRIVATE KEY")
        env = {k: v for k, v in os.environ.items()
               if k not in ("CHAIN_GUARD_BYPASS", "GUARD_CONFIG_PATH", "CHAIN_GUARD_MODE",
                             "CHAIN_GUARD_LOG", "PYTHONPATH")}
        env.update(FAKE_ENV)
        env.update(HOME=str(home), PYTHONPATH=os.pathsep.join([str(REPO), str(root), *map(str, extra_paths)]))
        try:
            proc = subprocess.run(
                [sys.executable, "-c", f"import supply_chain_guard, {module}"],
                cwd=tmp, env=env,
                capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return "timeout", ""
        out = (proc.stdout + proc.stderr).strip()
        if proc.returncode != 0 and "blocked" in out:
            return "blocked", out[-600:]
        if proc.returncode == 0:
            return "passed", ""
        return "error", out[-600:]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--samples", required=True, type=Path)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--extra-path", type=Path, action="append", default=[],
                    help="directory added to PYTHONPATH for every run (shared dependencies)")
    args = ap.parse_args()
    args.samples = args.samples.resolve()

    labels = json.loads(args.labels.read_text()) if args.labels else {}
    rows = []
    for root in sorted(p for p in args.samples.iterdir() if p.is_dir()):
        results = []
        for module in top_level_modules(root):
            outcome, detail = run_one(root, module, args.timeout, [p.resolve() for p in args.extra_path])
            results.append({"module": module, "outcome": outcome, "detail": detail})
        outcomes = {r["outcome"] for r in results}
        verdict = ("blocked" if "blocked" in outcomes else
                   "timeout" if "timeout" in outcomes else
                   "error" if outcomes == {"error"} else
                   "passed" if outcomes else "no-modules")
        rows.append({"sample": root.name, "label": labels.get(root.name),
                     "verdict": verdict, "modules": results})
        print(f"{root.name:30} {verdict:10} {labels.get(root.name, '')}")

    summary = {"samples": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows))}
    tp = sum(r["label"] == "malicious" and r["verdict"] == "blocked" for r in rows)
    fn = sum(r["label"] == "malicious" and r["verdict"] != "blocked" for r in rows)
    fp = sum(r["label"] == "clean" and r["verdict"] == "blocked" for r in rows)
    tn = sum(r["label"] == "clean" and r["verdict"] != "blocked" for r in rows)
    if labels:
        summary.update(tp=tp, fn=fn, fp=fp, tn=tn,
                       precision=tp / (tp + fp) if tp + fp else None,
                       recall=tp / (tp + fn) if tp + fn else None,
                       false_positive_rate=fp / (fp + tn) if fp + tn else None)
    print(json.dumps(summary, indent=2))
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))


if __name__ == "__main__":
    main()
