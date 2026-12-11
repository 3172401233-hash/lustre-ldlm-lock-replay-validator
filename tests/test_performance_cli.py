import json
import tempfile
import unittest
from pathlib import Path

from lustre_ldlm_replay_validator.acceptance import main
from lustre_ldlm_replay_validator.performance import (
    LoadProfile,
    benchmark_recovery,
    measure_wallclock_io_path,
    run_slo_benchmark,
)


class PerformanceGateTest(unittest.TestCase):
    def test_deterministic_slo_meets_task_thresholds(self):
        report = run_slo_benchmark(LoadProfile(operations=1_000))
        slo = report["slo"]
        self.assertGreaterEqual(slo["throughput_ratio"], 0.75)
        self.assertLessEqual(slo["p99_ratio"], 1.20)
        self.assertTrue(slo["passed"])

    def test_wallclock_io_probe_is_clean(self):
        probe = measure_wallclock_io_path(operations=128)
        self.assertEqual(probe["invariant_errors"], [])
        self.assertEqual(probe["active_locks_after"], 0)
        self.assertEqual(probe["dirty_pages_after"], 0)
        self.assertTrue(probe["within_limits"])

    def test_recovery_probe_meets_deadline_and_releases_all(self):
        probe = benchmark_recovery(operations=16)
        self.assertTrue(probe["logical_deadline_passed"])
        self.assertLessEqual(probe["logical_recovery_duration_s"], 5.0)
        self.assertEqual(probe["invariant_errors"], [])
        self.assertEqual(probe["active_locks_after"], 0)
        self.assertEqual(probe["dirty_pages_after"], 0)
        self.assertEqual(probe["locks_released"], 16)
        self.assertTrue(probe["within_limits"])

    def test_cli_quick_acceptance_writes_passing_report(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            rc = main([
                "acceptance", "--quick", "--strict",
                "--output", str(report_path),
            ])
            self.assertEqual(rc, 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertGreaterEqual(report["passed_checks"], 35)
            self.assertGreaterEqual(report["total_checks"], report["passed_checks"])


if __name__ == "__main__":
    unittest.main()
