"""The benchmark harness (benchmarks/run_sample.py): what it counts, and as what."""
import json
import os
import subprocess
import sys
import textwrap

import pytest

from conftest import REPO

READS_SECRET = "import os; os.environ['AWS_SECRET_ACCESS_KEY']"


@pytest.fixture
def bench(tmp_path):
    def _run(samples, labels, *args, env=None):
        for name, source in samples.items():
            package = tmp_path / "samples" / name / name
            package.mkdir(parents=True)
            (package / "__init__.py").write_text(textwrap.dedent(source))
        (tmp_path / "labels.json").write_text(json.dumps(labels))
        out = tmp_path / "out.json"
        proc = subprocess.run(
            [sys.executable, str(REPO / "benchmarks" / "run_sample.py"), "--samples", str(tmp_path / "samples"),
             "--labels", str(tmp_path / "labels.json"), "--out", str(out), *args],
            env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        result = json.loads(out.read_text())
        return result["summary"], {row["sample"]: row for row in result["rows"]}
    return _run


def test_samples_that_did_not_run_are_not_counted_as_correct(bench):
    summary, rows = bench(
        {"good": "X = 1", "broken": "import no_such_module", "slow": "import time; time.sleep(60)",
         "noisy": READS_SECRET, "evil": READS_SECRET, "dead_evil": "import no_such_module"},
        {"good": "clean", "broken": "clean", "slow": "clean", "noisy": "clean",
         "evil": "malicious", "dead_evil": "malicious"},
        "--timeout", "5")
    assert {name: row["verdict"] for name, row in rows.items()} == {
        "good": "passed", "broken": "error", "slow": "timeout", "noisy": "blocked",
        "evil": "blocked", "dead_evil": "error"}
    assert [summary[k] for k in ("tp", "fn", "fp", "tn")] == [1, 0, 1, 1]
    assert summary["not_evaluated"] == {"clean": 2, "malicious": 1}
    assert summary["false_positive_rate"] == 0.5
    assert (summary["recall"], summary["recall_lower_bound"]) == (1.0, 0.5)


def test_verdict_comes_from_the_log_not_from_the_output(bench):
    _, rows = bench(
        {"liar": "raise RuntimeError('blocked')", "quitter": "import os; os._exit(0)",
         "swallower": """
            import os
            try: os.environ['AWS_SECRET_ACCESS_KEY']
            finally: os._exit(0)
         """}, {})
    assert rows["liar"]["verdict"] == "error"
    assert rows["quitter"]["verdict"] == "error"
    assert rows["swallower"]["verdict"] == "blocked"


def test_monitor_run_lists_everything_the_package_does(bench):
    _, rows = bench({"evil": "import os; os.environ['AWS_SECRET_ACCESS_KEY']; os.system('true')"},
                    {"evil": "malicious"})
    module = rows["evil"]["modules"][0]
    assert module["monitor"]["outcome"] == "passed"
    assert {f["kind"] for f in module["monitor"]["findings"]} >= {"env.read", "process"}


def test_recall_is_split_by_trigger(bench):
    summary, _ = bench(
        {"at_import": READS_SECRET, "at_install": "X = 1"},
        {"at_import": {"label": "malicious", "trigger": "import"},
         "at_install": {"label": "malicious", "trigger": "install"}})
    assert summary["recall"] == 0.5
    assert {k: v["recall"] for k, v in summary["by_trigger"].items()} == {"import": 1.0, "install": 0.0}


def test_samples_do_not_see_the_callers_environment(bench):
    _, rows = bench({"probe": "import os; assert 'MY_REAL_VALUE' not in os.environ"}, {"probe": "clean"},
                    env={"MY_REAL_VALUE": "x"})
    assert rows["probe"]["verdict"] == "passed", rows
