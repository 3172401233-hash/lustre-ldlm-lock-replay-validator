import unittest

from lustre_ldlm_replay_validator.legacy import run_legacy_incident
from lustre_ldlm_replay_validator.scenarios import (
    run_boundary_checks,
    run_consistent_replay_scenario,
    run_primary_scenario,
)
from lustre_ldlm_replay_validator.chaos import run_chaos_suite


class PrimaryScenarioTest(unittest.TestCase):
    def test_safe_coordinator_passes_all_primary_checks(self):
        result = run_primary_scenario()
        failed = [item for item in result["checks"] if not item["passed"]]
        self.assertTrue(result["ok"], msg=[(item["id"], item["detail"]) for item in failed])
        validator = result["validator"]
        self.assertEqual(validator.assert_invariants(), [])
        self.assertEqual(validator.usage().active_locks, 0)
        self.assertEqual(validator.usage().dirty_pages, 0)

    def test_legacy_control_reproduces_incident(self):
        incident = run_legacy_incident()
        self.assertTrue(incident.unsafe)
        for code in (
            "LOCK_OWNER_OVERLAP",
            "EVICTED_SESSION_AUTHORIZATION",
            "STALE_GENERATION_REQUEST",
            "DUPLICATE_WRITEBACK_EFFECT",
            "CROSS_GENERATION_LOCK_BUNDLE",
        ):
            self.assertIn(code, incident.violation_codes)
        self.assertIn(b"OLD-CLIENT", incident.final_file)
        self.assertEqual(incident.final_directory.get("report.txt"), "fid:old-a")
        self.assertIn(b"UNAFFECTED-FILESYSTEM", incident.unaffected_file)
        self.assertEqual(incident.recovery_duration_s, 4.0)

    def test_consistent_replay_is_exactly_once(self):
        result = run_consistent_replay_scenario()
        failed = [item for item in result["checks"] if not item["passed"]]
        self.assertTrue(result["ok"], msg=[(item["id"], item["detail"]) for item in failed])
        validator = result["validator"]
        self.assertEqual(len(validator.oracle.applied_writeback_ids), 1)
        self.assertEqual(validator.assert_invariants(), [])

    def test_boundary_checks_pass(self):
        result = run_boundary_checks()
        failed = [item for item in result["checks"] if not item["passed"]]
        self.assertTrue(result["passed"], msg=[(item["id"], item["detail"]) for item in failed])

    def test_deterministic_chaos_seeds(self):
        result = run_chaos_suite(case_count=8)
        self.assertTrue(result["ok"])
        self.assertEqual(result["passed_cases"], 8)
        for case in result["results"]:
            self.assertEqual(case["critical_violations"], 0, msg=case["errors"])
            self.assertLessEqual(case["recovery_duration_s"], 5.0)


if __name__ == "__main__":
    unittest.main()
