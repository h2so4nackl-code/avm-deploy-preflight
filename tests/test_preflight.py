import json
from pathlib import Path
import tempfile
import unittest

from preflight import (Refused, checked_receipt, guest_status, inspect_artifacts, parse_json, scenario,
                       trace_row, uint)


class Preflight(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def inputs(self):
        return dict(init=None, fund_shells_raw="1000", deploy_reserve_raw=8,
                    calls=[dict(method="wallet.receive", args=None, reserve_raw=5)])

    def test_default_scenario(self):
        spec = self.inputs()
        self.assertEqual(scenario(json.dumps(spec).encode()), spec)

    def test_no_arbitrary_verbs_or_files_in_scenario(self):
        x = self.inputs()
        x["calls"][0]["command"] = "network-call"
        with self.assertRaisesRegex(Refused, "invalid call fields"):
            scenario(json.dumps(x).encode())

    def test_rejects_bad_method_and_zero_funding(self):
        for field, value in (("method", "--flag"), ("reserve_raw", 0), ("reserve_raw", True)):
            with self.subTest(field=field), self.assertRaises(Refused):
                x = self.inputs()
                x["calls"][0][field] = value
                scenario(json.dumps(x).encode())

    def test_bad_json(self):
        for data in (b'{"x":1,"x":2}', b'{"a":NaN}'):
            with self.subTest(data=data), self.assertRaises(Refused):
                parse_json(data)

    def test_large_exact_number(self):
        self.assertEqual(uint(str(2**128-1), "number"), 2**128-1)
        with self.assertRaises(Refused):
            uint(str(2**128), "number")

    def test_static_controls_and_headroom(self):
        (self.root / "contract.wasm").write_bytes(b"\0asm\1\0\0\0")
        (self.root / "contract.acab").write_bytes(b"ACAB")
        (self.root / "contract.descriptor").write_bytes(b"D")
        doc = inspect_artifacts(self.root, 7)
        self.assertEqual(doc["wasm_headroom_bytes"], -1)
        self.assertEqual(doc["deploy_body_lower_bound_without_metadata_or_init_bytes"], 296)

    def test_static_invalid_magic(self):
        for f in ("contract.wasm", "contract.acab", "contract.descriptor"):
            (self.root / f).write_bytes(b"garbage")
        with self.assertRaisesRegex(Refused, "WebAssembly"):
            inspect_artifacts(self.root, 100)

    def trace(self, used="17", extra=""):
        p = self.root / "trace"
        p.write_text(f"code_hash={'a'*64}\tentrypoint=init\tfuel_used={used}\t"
                     f"fuel_budget=50\tresult=ok\tvm_status=0\tinput=SECRET{extra}\n")
        return p

    def test_trace_never_exports_raw_payload(self):
        x = trace_row(self.trace(), "init")[0]
        self.assertEqual(x["fuel_used"], 17)
        self.assertEqual(x["fuel_budget"], 50)
        self.assertNotIn("SECRET", str(x))

    def test_trace_wrong_entry_or_budget_or_duplicates(self):
        for used, extra, entry in (("51", "", "init"), ("17", "", "process_message"),
                                   ("17", "\tfuel_used=50", "init")):
            with self.subTest(used=used, extra=extra, entry=entry), self.assertRaises(Refused):
                trace_row(self.trace(used, extra), entry)

    def test_missing_trace(self):
        with self.assertRaisesRegex(Refused, "did not emit"):
            trace_row(self.root / "missing", "init")

    def test_receipt_shell_is_not_fuel(self):
        result = checked_receipt({"receipt": {"charged_shells": "12", "cumulative_fee_shells": "34"}})
        self.assertEqual(result, {"charged_shells_raw": 12, "cumulative_fee_shells_raw": 34})

    def test_application_status(self):
        self.assertEqual(guest_status({"raw_executor_output": b"ACMO\x05\0\0\0".hex()}), 5)
        with self.assertRaises(Refused):
            guest_status({"raw_executor_output": b"AAAA\x05\0\0\0".hex()})
