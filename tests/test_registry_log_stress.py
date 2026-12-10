#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Opt-in acceptance stress test for the streaming recovery entry point.

Runs only when REGISTRY_LOG_STRESS=1 is set (the default `pytest tests/` run
stays fast).  It generates a ~1 GiB valid transaction log and a 64 MiB
primary, then runs the streaming recovery in a fresh subprocess via
``tests/log_factory.py bench-recover`` so the reported RSS reflects the
recovery process alone.

Acceptance thresholds (task requirement 2):
  * 1 GiB log recovered within 30 seconds;
  * peak additional memory <= 64 MiB (RSS delta and tracemalloc peak);
  * a truncated tail is rejected as an incomplete entry while all complete
    entries are applied.

Run:
    REGISTRY_LOG_STRESS=1 python3 -m pytest tests/test_registry_log_stress.py -s
"""
from __future__ import absolute_import

import json
import os
import subprocess
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

import log_factory as lf  # noqa: E402

pytestmark = pytest.mark.skipif(
    not os.environ.get("REGISTRY_LOG_STRESS"),
    reason="set REGISTRY_LOG_STRESS=1 to run the 1 GiB acceptance stress test")


def _run_bench_subprocess(primary_path, log_path):
    proc = subprocess.run(
        [sys.executable, "-I", os.path.join(TESTS_DIR, "log_factory.py"),
         "bench-recover", primary_path, log_path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        cwd=REPO_ROOT)
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("BENCH_JSON ")]
    assert proc.returncode == 0, proc.stdout
    assert lines, proc.stdout
    return json.loads(lines[-1][len("BENCH_JSON "):])


def test_one_gib_log_recovery_meets_time_and_memory_budget(tmp_path):
    directory = str(tmp_path / "big")
    primary_path, log_path, log_size, entry_count = lf.generate_stress_fixtures(
        directory, target_log_size=1 << 30, hbins_size=0x4000000,
        pages_per_entry=16)
    assert log_size >= (1 << 30)
    print("\ngenerated log: %.2f GiB across %d entries" %
          (log_size / (1 << 30), entry_count))

    report = _run_bench_subprocess(primary_path, log_path)
    print("clean 1 GiB recovery:", json.dumps(report, sort_keys=True))

    assert report["completed"] is True
    assert report["entries_applied"] == entry_count
    assert report["sequence"] == entry_count
    assert report["stop_reason"] == "end_of_log"
    assert report["elapsed_seconds"] < 30.0, report
    # Peak Python allocations during recovery must stay inside the 64 MiB
    # additional-memory budget.
    assert report["tracemalloc_peak_kb"] < 64 * 1024, report
    # Whole-process peak RSS of the recovery subprocess (VmHWM, which is not
    # contaminated by the pytest parent's fork accounting) minus its
    # post-import baseline is the operating-system view of the extra footprint.
    assert report["vm_hwm_delta_kb"] < 64 * 1024, report


def test_one_gib_tail_truncation_rejects_only_last_entry(tmp_path):
    directory = str(tmp_path / "big_tail")
    primary_path, log_path, log_size, entry_count = lf.generate_stress_fixtures(
        directory, target_log_size=1 << 30, hbins_size=0x4000000,
        pages_per_entry=16)

    truncated_log = os.path.join(directory, "big_truncated.LOG1")
    with open(log_path, "rb") as f:
        data = f.read()
    cut = 8192
    with open(truncated_log, "wb") as f:
        f.write(data[:len(data) - cut])

    truncated_primary = os.path.join(directory, "primary_trunc.SYSTEM")
    with open(primary_path, "rb") as f:
        primary_data = f.read()
    with open(truncated_primary, "wb") as f:
        f.write(primary_data)

    report = _run_bench_subprocess(truncated_primary, truncated_log)
    print("truncated-tail 1 GiB recovery:", json.dumps(report, sort_keys=True))

    # The final entry (large, ~tens of KiB) is cut and must be rejected;
    # every earlier complete entry is applied.
    assert report["entries_applied"] == entry_count - 1
    assert report["completed"] is False
    assert report["stop_reason"] in ("truncated_entry", "truncated_page")
    assert report["elapsed_seconds"] < 30.0, report
    assert report["tracemalloc_peak_kb"] < 64 * 1024, report
    assert report["vm_hwm_delta_kb"] < 64 * 1024, report


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v", "-s"]))
