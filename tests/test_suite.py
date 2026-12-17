import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "preflight.py"


class SuiteCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.report = json.loads((ROOT / "evidence/wallet-v1.21.0-local.json").read_text())
        self.rows = []
        self.add_case("wallet", self.report["scenario_sha256"])
        self.add_case("second", "9" * 64)

    def add_case(self, name, pin):
        run = copy.deepcopy(self.report)
        run["scenario_sha256"] = pin
        a, b = name + "-before.json", name + "-after.json"
        self.rows.append({"name": name, "scenario_sha256": pin, "baseline": a, "candidate": b})
        for path in (a, b):
            (self.root / path).write_text(json.dumps(run))

    def cli(self, *args):
        path = self.root / "suite.json"
        path.write_text(json.dumps({"schema": 1, "comparisons": self.rows}))
        r = subprocess.run([sys.executable, str(APP), "--compare-suite", str(path), *args],
                           capture_output=True, timeout=30)
        return r.returncode, json.loads(r.stdout)

    def test_pins_distinct_scenarios_and_preserves_order(self):
        code, result = self.cli()
        self.assertEqual(code, 0)
        self.assertEqual(result["counts"], {"PASS": 2, "FAIL": 0, "INCONCLUSIVE": 0})
        self.assertEqual([x["name"] for x in result["comparisons"]], ["wallet", "second"])
        self.assertFalse(result["trusted_report_provenance_verified"])

    def test_report_fingerprints_bind_input_content_not_json_spacing(self):
        _, old = self.cli()
        old_pair = old["comparisons"][0]["result"]
        self.assertEqual(old_pair["baseline_canonical_sha256"], old_pair["candidate_canonical_sha256"])
        path = self.root / "wallet-after.json"
        data = json.loads(path.read_text())
        path.write_text(json.dumps(data, indent=3))
        self.assertEqual(self.cli()[1]["comparisons"][0]["result"], old_pair)
        data["steps"][1]["fuel_used"] += 1
        path.write_text(json.dumps(data))
        new_pair = self.cli()[1]["comparisons"][0]["result"]
        self.assertEqual(new_pair["baseline_canonical_sha256"], old_pair["baseline_canonical_sha256"])
        self.assertNotEqual(new_pair["candidate_canonical_sha256"], old_pair["candidate_canonical_sha256"])

    def test_failure_is_not_hidden_by_missing_evidence(self):
        data = copy.deepcopy(self.report)
        data["steps"][1]["fuel_used"] += 1
        (self.root / "wallet-after.json").write_text(json.dumps(data))
        (self.root / "second-after.json").unlink()
        code, result = self.cli()
        self.assertEqual((code, result["status"]), (1, "FAIL"))
        self.assertEqual(result["counts"], {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 1})

    def test_mislabeled_pair_and_same_file_inconclusive(self):
        self.rows[0]["candidate"] = self.rows[0]["baseline"]
        shutil.copyfile(self.root / "wallet-before.json", self.root / "second-after.json")
        code, result = self.cli()
        self.assertEqual(code, 2)
        self.assertIn("distinct files", result["comparisons"][0]["result"]["reason"])
        self.assertIn("pinned scenario", result["comparisons"][1]["result"]["reason"])

    def test_manifest_rejects_duplicate_required_scenario(self):
        self.rows[1]["scenario_sha256"] = self.rows[0]["scenario_sha256"]
        self.assertIn("distinct", self.cli()[1]["reason"])

    def test_path_escape_inconclusive(self):
        self.rows[0]["candidate"] = "../wallet.json"
        self.assertEqual(self.cli()[0], 2)


if __name__ == "__main__":
    unittest.main()
