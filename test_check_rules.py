import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class RuleChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rules = json.loads((ROOT / "rules.example.json").read_text(encoding="utf-8"))
        self.events = [
            json.loads(line) for line in (ROOT / "events.example.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.expect = json.loads((ROOT / "expected.example.json").read_text(encoding="utf-8"))

    def run_suite(self, *, raw_events=None, structured=True):
        rules = self.root / "rules.json"
        rules.write_text(json.dumps(self.rules), encoding="utf-8")
        events = self.root / "events.jsonl"
        events.write_text(
            raw_events if raw_events is not None else "\n".join(map(json.dumps, self.events)), encoding="utf-8"
        )
        expect = self.root / "expected.json"
        expect.write_text(json.dumps(self.expect), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "check_rules.py"), "--rules", str(rules),
             "--events", str(events), "--expect", str(expect)] + (["--json"] if structured else []),
            capture_output=True, text=True, timeout=5, check=False,
        )

    def report(self, result, code):
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def invalid(self, result, message):
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn(message, result.stderr)

    def test_checked_in_fixtures_pass_via_cli(self):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "check_rules.py"), "--rules", "rules.example.json",
             "--events", "events.example.jsonl", "--expect", "expected.example.json"],
            cwd=ROOT, capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "PASS: 2 rules, 6 events, 3 matches")

    def test_threshold_regression_lists_missing_and_unexpected(self):
        self.rules[0]["all"][1]["value"] = 23
        self.events[2]["fields"]["age_hours"] = 22
        report = self.report(self.run_suite(), 1)
        self.assertEqual([row["event"] for row in report["missing"]], ["e-03"])
        self.assertEqual([row["event"] for row in report["unexpected"]], ["e-01"])

    def test_evidence_value_and_type_drift(self):
        self.expect[0]["evidence"]["age_hours"] = 24.0
        self.expect[1]["evidence"]["system"] = "different"
        report = self.report(self.run_suite(), 1)
        self.assertEqual([d["event"] for d in report["evidence_drift"]], ["e-02", "e-03"])
        self.assertIs(type(report["evidence_drift"][0]["expected"]["age_hours"]), float)

    def test_missing_field_does_not_match_null(self):
        self.rules[1]["all"][1] = {"field": "absent", "op": "eq", "value": None}
        report = self.report(self.run_suite(), 1)
        self.assertEqual([row["event"] for row in report["missing"]], ["e-04"])
        self.assertFalse(report["unexpected"])

    def test_boolean_is_not_a_number(self):
        self.events[1]["fields"]["age_hours"] = True
        self.rules[0]["all"][1]["value"] = 1
        report = self.report(self.run_suite(), 1)
        self.assertEqual([row["event"] for row in report["missing"]], ["e-02"])

    def test_incomplete_evidence_rejects_result(self):
        del self.events[3]["fields"]["reason"]
        self.invalid(self.run_suite(), "missing evidence fields: reason")

    def test_duplicate_event_id_rejected(self):
        self.events.append(self.events[0])
        self.invalid(self.run_suite(), "duplicate event id")

    def test_duplicate_json_key_rejected(self):
        self.invalid(self.run_suite(raw_events='{"id":"e-01","id":"e-02","fields":{}}'),
                     "duplicate JSON key")

    def test_non_finite_values_rejected(self):
        self.invalid(self.run_suite(raw_events='{"id":"e-01","fields":{"age_hours":NaN}}'),
                     "non-finite JSON number")

    def test_unknown_expectation_reference(self):
        self.expect[0]["event"] = "undefined"
        self.invalid(self.run_suite(), "unknown rule or event")

    def test_unsupported_rule_operator_rejected(self):
        self.rules[0]["all"][1]["op"] = "regex"
        self.invalid(self.run_suite(), "unsupported operator")

    def test_negative_only_suite_does_not_require_matches(self):
        self.expect = []
        self.events = [self.events[0], self.events[4]]
        self.assertEqual(self.report(self.run_suite(), 0)["matched"], 0)

    def test_text_report_names_the_regressed_event(self):
        self.rules[0]["all"][1]["value"] = 25
        result = self.run_suite(structured=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing: backup-stale / e-02", result.stdout)


if __name__ == "__main__":
    unittest.main()
