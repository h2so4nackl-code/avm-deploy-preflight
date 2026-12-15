import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from preflight_compare import fingerprint


ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/"preflight.py"


class CompareCLI(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.left=json.loads((ROOT/"evidence/wallet.json").read_text())
        self.left["scenario_sha256"]="9"*64
        self.left["scenario_step_count"]=2
        self.right=copy.deepcopy(self.left)

    def cli(self, *args):
        a,b=self.root/"a.json",self.root/"b.json"
        a.write_text(json.dumps(self.left))
        b.write_text(json.dumps(self.right))
        r=subprocess.run([sys.executable,str(APP),"--compare-reports",str(a),str(b),*args],
                         capture_output=True, timeout=30)
        return r.returncode,json.loads(r.stdout)

    def test_comparison_succeeds_for_same_evidence_shape(self):
        c,r=self.cli()
        self.assertEqual((c,r["status"]),(0,"PASS"))
        self.assertEqual(r["steps"][1]["delta_fuel"],0)
        self.assertFalse(r["trusted_report_provenance_verified"])

    def test_regression_and_exact_boundary(self):
        self.left["steps"][1]["fuel_used"]=100
        self.right["steps"][1]["fuel_used"]=105
        self.assertEqual(self.cli("--max-fuel-increase-bps","500")[0],0)
        c,r=self.cli("--max-fuel-increase-bps","499")
        self.assertEqual(c,1)
        self.assertEqual(r["breaches"],[{"kind":"FUEL","step":2}])

    def test_zero_baseline_never_grants_growth(self):
        self.left["steps"][1]["fuel_used"]=0
        self.right["steps"][1]["fuel_used"]=1
        self.assertEqual(self.cli("--max-fuel-increase-bps","10000")[0],1)

    def test_optional_wasm_policy(self):
        self.right["static"]["artifacts"]["contract.wasm"]["bytes"]+=1
        self.right["static"]["artifacts"]["contract.wasm"]["sha256"]="5"*64
        c,r=self.cli()
        self.assertEqual(c,0)
        self.assertEqual(r["changed_artifacts"],["contract.wasm"])
        self.assertEqual(self.cli("--max-wasm-growth-bytes","0")[0],1)

    def test_stand_or_scenario_mismatch_is_not_regression(self):
        for k in ("scenario_sha256","runtime_config_hash"):
            with self.subTest(field=k):
                self.right=copy.deepcopy(self.left)
                self.right[k]="8"*64
                c,r=self.cli()
                self.assertEqual(c,2)
                self.assertIn(k,r["reason"])

    def test_legacy_or_failed_report_is_inconclusive(self):
        del self.right["scenario_sha256"]
        self.assertEqual(self.cli()[0],2)
        self.right=copy.deepcopy(self.left)
        self.right["status"]="FAIL"
        self.assertEqual(self.cli()[0],2)

    def test_coverage_of_every_step_required(self):
        self.right["steps"].pop()
        c,r=self.cli()
        self.assertEqual(c,2)
        self.assertIn("every expected step",r["reason"])

    def test_step_budget_and_method_must_match(self):
        for fld,val in (("fuel_budget",2999999), ("name","wallet.different"),("reserve_raw",1)):
            with self.subTest(field=fld):
                self.right=copy.deepcopy(self.left)
                self.right["steps"][1][fld]=val
                self.assertEqual(self.cli()[0],2)

    def test_scenario_fingerprint_stable_for_json_object_order(self):
        self.assertEqual(fingerprint({"x":1,"y":2}),fingerprint({"y":2,"x":1}))
        self.assertNotEqual(fingerprint({"x":1}),fingerprint({"x":2}))

    def test_requires_replay_success_and_bounded_numbers(self):
        for key,value in (("fuel_used",True),("vm_status",1)):
            with self.subTest(key=key):
                self.right=copy.deepcopy(self.left)
                self.right["steps"][0][key]=value
                self.assertEqual(self.cli()[0],2)
        self.right=copy.deepcopy(self.left)
        self.right["replay_passed"]=False
        self.assertEqual(self.cli()[0],2)

    def test_negative_thresholds_not_accepted(self):
        self.assertEqual(self.cli("--max-fuel-increase-bps","-1")[0],2)
        self.assertEqual(self.cli("--max-wasm-growth-bytes","-1")[0],2)


if __name__=="__main__":
    unittest.main()
