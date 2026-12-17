#!/usr/bin/env python3
"""Measure a deployment scenario on a fresh, isolated AVM SDK 0.6.8 stand."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from preflight_compare import MAX_BPS, compare, compare_suite, fingerprint, read_report

VERSION = "5.0.0"

SDK_COMMIT = "072352bac1c682505625d60ed6b92ce6618db63c"
RUNTIME_COMMIT = "11451d4a83c8dcf6731010b63157872a2f82c366"
PROFILE_SHA256 = "624bf6badeb1559bebdc50b11cadac4c8aa7cc8636521ffa26276e0759bad4db"
MAX_CODE = 3145440
MAX_DEPLOY_BODY = 3145728
BASE_TIME = 1800000000
FILES = ("contract.wasm", "contract.acab", "contract.descriptor")
SCOPE = "SDK 0.6.8 local stand only; no live deployment, Mainnet price, or network readiness claim"
METHOD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
ID = re.compile(r"[a-f0-9]{64}")


class Refused(ValueError):
    pass


class StandFailure(RuntimeError):
    def __init__(self, step, result):
        super().__init__(f"{step}: local stand rejected the operation")
        self.step, self.result = step, result


def require(condition, detail):
    if not condition:
        raise Refused(detail)


def sha(path):
    out = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            out.update(chunk)
    return out.hexdigest()


def uint(x, label, maximum=2**128-1):
    if isinstance(x, str):
        require(re.fullmatch(r"[0-9]{1,39}", x) is not None, f"invalid {label}")
        x = int(x)
    require(type(x) is int and 0 <= x <= maximum, f"invalid {label}")
    return x


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def parse_json(raw):
    def invalid(_):
        raise Refused("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def scenario(raw):
    require(len(raw) <= 256 * 1024, "scenario too large")
    doc = parse_json(raw)
    require(isinstance(doc, dict) and set(doc) == {"init", "fund_shells_raw", "deploy_reserve_raw", "calls"},
            "scenario needs init, fund_shells_raw, deploy_reserve_raw and calls")
    require(isinstance(doc["calls"], list) and 1 <= len(doc["calls"]) <= 64,
            "supply 1–64 successful-path calls")
    require(uint(doc["fund_shells_raw"], "synthetic funding") > 0, "funding must be positive")
    require(uint(doc["deploy_reserve_raw"], "deploy reserve", 2**64-1) > 0, "deploy reserve must be positive")
    for row in doc["calls"]:
        require(isinstance(row, dict) and {"method", "args", "reserve_raw"} <= set(row)
                and set(row) <= {"method", "args", "reserve_raw", "max_fuel"}, "invalid call fields")
        require(isinstance(row["method"], str) and METHOD.fullmatch(row["method"]), "invalid method name")
        require(uint(row["reserve_raw"], "call reserve", 2**64-1) > 0, "call reserve must be positive")
        if "max_fuel" in row:
            uint(row["max_fuel"], "call FUEL ceiling", 2**64-1)
    return doc


def load_sdk(root):
    meta = parse_json((root / "BUILD-MANIFEST.json").read_bytes())
    require(meta["bundle_version"] == "0.6.8" and meta["sdk_commit"] == SDK_COMMIT
            and meta["ackinacki_commit"] == RUNTIME_COMMIT, "expected the pinned SDK 0.6.8 build")
    profile = root / "profiles/wasmtime-release-profile.v1"
    require(sha(profile) == PROFILE_SHA256 and meta["wasmtime_profile_sha256"] == PROFILE_SHA256,
            "profile SHA-256 mismatch")
    stand = root / "bin/avm-local-stand"
    require(stand.is_file(), "local stand CLI missing")
    return stand.resolve(), profile.resolve()


def inspect_artifacts(root, wasm_limit):
    records = {}
    for file in FILES:
        path = root / file
        require(path.is_file() and not path.is_symlink(), f"missing or invalid {file}")
        size = path.stat().st_size
        require(0 < size <= MAX_DEPLOY_BODY, f"{file} exceeds absolute local input cap or is empty")
        records[file] = {"bytes": size, "sha256": sha(path)}
    with (root / "contract.wasm").open("rb") as f:
        require(f.read(8) == b"\x00asm\x01\x00\x00\x00", "not a WebAssembly v1 module")
    with (root / "contract.acab").open("rb") as f:
        require(f.read(4) == b"ACAB", "invalid ACAB header")
    size = records["contract.wasm"]["bytes"]
    return {"artifacts": records, "wasm_cap_bytes": MAX_CODE, "policy_wasm_cap_bytes": wasm_limit,
            "wasm_headroom_bytes": min(MAX_CODE, wasm_limit) - size,
            "deploy_body_cap_bytes": MAX_DEPLOY_BODY,
            "deploy_body_lower_bound_without_metadata_or_init_bytes": 288 + size}


def trace_row(path, expected_entry):
    require(path.is_file(), "local stand did not emit a FUEL trace")
    with path.open("rb") as f:
        raw = f.read(16 * 1024 * 1024 + 1)
    require(len(raw) <= 16 * 1024 * 1024, "trace over size cap")
    result = []
    for line in raw.decode("ascii").splitlines():
        fields = unique(tuple(cell.split("=", 1)) for cell in line.split("\t"))
        require(ID.fullmatch(fields["code_hash"]) is not None, "invalid code hash in trace")
        require(fields["entrypoint"] in ("init", "process_message", "process_batch"), "unknown trace entrypoint")
        used = uint(fields["fuel_used"], "FUEL used")
        budget = uint(fields["fuel_budget"], "FUEL budget")
        require(used <= budget, "trace FUEL exceeds recorded budget")
        result.append({"entrypoint": fields["entrypoint"], "code_hash": fields["code_hash"],
                       "fuel_used": used, "fuel_budget": budget,
                       "vm_status": uint(fields["vm_status"], "VM status"), "result": fields["result"]})
    require(len(result) > 0 and result[0]["entrypoint"] == expected_entry, "missing or mismatched first trace row")
    return result


def checked_receipt(value):
    receipt = value.get("receipt")
    require(isinstance(receipt, dict), "missing stand receipt")
    return {"charged_shells_raw": uint(receipt["charged_shells"], "charged SHELL"),
            "cumulative_fee_shells_raw": uint(receipt["cumulative_fee_shells"], "cumulative SHELL")}


def guest_status(value):
    output = bytes.fromhex(value["raw_executor_output"])
    require(len(output) >= 8 and output[:4] == b"ACMO", "missing canonical guest output")
    return int.from_bytes(output[4:8], "little")


class Stand:
    def __init__(self, cli, profile, work):
        self.cli, self.profile, self.work = cli, profile, work

    def run(self, action, *options, trace=None):
        # No network verbs, imported keys, inherited trace or live state.
        require(action in {"init", "inspect", "fund-user", "deploy", "call", "replay"}, "unsupported stand action")
        args = [str(self.cli), action, "--state", str(self.work / "state.json"),
                "--wasmtime-profile", str(self.profile), *map(str, options)]
        env = {"PATH": os.defpath, "LC_ALL": "C", "HOME": str(self.work), "TMPDIR": str(self.work)}
        if trace is not None:
            env["AVM_COMBINED_EXECUTION_PATH"] = str(trace)
        p = subprocess.run(args, cwd=self.work, env=env, capture_output=True, timeout=40)
        require(len(p.stdout) <= 16 * 1024 * 1024, "oversized stand response")
        value = parse_json(p.stdout)
        require(isinstance(value, dict), "malformed stand result")
        quote = action == "deploy" and "--quote-address" in options
        if p.returncode == 0 and quote and isinstance(value.get("address"), str):
            return value
        if p.returncode or value.get("status") != "ok":
            raise StandFailure("quote" if quote else action, value)
        return value


def timing(t, fee):
    return ["--block-time", t, "--created-at", t, "--expire-at", t + 3600, "--fuel-fee-shells", fee]


def evaluate(root, sdk, doc, wasm_limit):
    cli, profile = load_sdk(sdk)
    static = inspect_artifacts(root, wasm_limit)
    report = {"scope": SCOPE, "sdk_commit": SDK_COMMIT, "runtime_commit": RUNTIME_COMMIT,
              "profile_sha256": sha(profile), "static": static, "steps": [],
              "scenario_sha256": fingerprint(doc), "scenario_step_count": 1 + len(doc["calls"]),
              "shell_note": "Receipt totals are raw SHELL values from this fixture, not FUEL or a cost estimate."}
    if static["wasm_headroom_bytes"] < 0:
        return {**report, "status": "FAIL", "reason": "WASM exceeds the pinned local cap or user policy"}
    try:
        with tempfile.TemporaryDirectory(prefix="avm-preflight-") as directory:
            work = Path(directory)
            stand = Stand(cli, profile, work)
            init = stand.run("init", "--dapp-id", "22"*32)
            info = stand.run("inspect")
            report["stand_config"] = info["local_config"]
            report["runtime_config_hash"] = info["config_hash"]
            fund = uint(doc["fund_shells_raw"], "synthetic funding")
            reserved = uint(doc["deploy_reserve_raw"], "deploy reserve")
            report["synthetic_funding_raw"] = fund
            args = ["--wasm", root / FILES[0], "--acab", root / FILES[1], "--descriptor", root / FILES[2],
                    "--salt-hex", "01", "--init-json", json.dumps(doc["init"]),
                    "--owner-id", init["identities"]["user"], *timing(BASE_TIME, reserved)]
            quote = stand.run("deploy", *args, "--quote-address")["address"]
            require(re.fullmatch(r"[a-f0-9]{64}:[a-f0-9]{64}", quote), "invalid quoted local address")
            stand.run("fund-user", "--address", quote, "--shells", fund)
            category = "init"
            def add(name, entry, result, trace, reserve, limit=None):
                rows = trace_row(trace, entry)
                require(len(rows) == 1, "multi-invocation path unsupported; no aggregate FUEL attributed")
                combined = {"name": name, "reserve_raw": reserve, **checked_receipt(result), **rows[0]}
                if limit is not None:
                    combined["policy_max_fuel"] = limit
                report["steps"].append(combined)
                if rows[0]["vm_status"] != 0 or rows[0]["result"] != "ok":
                    return "VM execution did not succeed"
                if entry == "process_message" and guest_status(result) != 0:
                    return "Guest returned a nonzero application status"
                if limit is not None and rows[0]["fuel_used"] > limit:
                    return "Measured FUEL exceeds scenario policy"
            trace = work / "deploy.tsv"
            reason = add("deploy", category, stand.run("deploy", *args, trace=trace), trace, reserved)
            for i, row in enumerate(doc["calls"], 1):
                if reason:
                    break
                fee = uint(row["reserve_raw"], "call reserve")
                trace = work / f"call-{i}.tsv"
                result = stand.run("call", "--address", quote, "--method", row["method"], "--args-json",
                                   json.dumps(row["args"]), "--identity", "user", *timing(BASE_TIME+i*10, fee),
                                   trace=trace)
                limit = uint(row["max_fuel"], "call limit") if "max_fuel" in row else None
                reason = add(row["method"], "process_message", result, trace, fee, limit)
            if reason:
                return {**report, "status": "FAIL", "reason": reason}
            stand.run("replay")
            return {**report, "status": "PASS", "replay_passed": True}
    except StandFailure as exc:
        # Keep failure categories without emitting full raw state/payload.
        reason = " ".join(str(exc.result.get("error", "unknown")).split())[:300]
        return {**report, "status": "FAIL", "step": exc.step, "reason": reason}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--scenario", type=Path)
    parser.add_argument("--max-wasm-bytes", type=int)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--compare-reports", type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    modes.add_argument("--compare-suite", type=Path, metavar="MANIFEST", help="compare a pinned suite of saved reports")
    parser.add_argument("--max-fuel-increase-bps", type=int, help="offline comparison only; default zero")
    parser.add_argument("--max-wasm-growth-bytes", type=int, help="optional offline WASM growth limit")
    args = parser.parse_args()
    if args.compare_reports or args.compare_suite:
        if any(v is not None for v in (args.sdk, args.artifacts, args.scenario, args.max_wasm_bytes)):
            parser.error("offline comparison cannot start an SDK run")
    else:
        if not (args.sdk and args.artifacts and args.scenario):
            parser.error("--sdk, --artifacts and --scenario are required without --compare-reports")
        if args.max_fuel_increase_bps is not None or args.max_wasm_growth_bytes is not None:
            parser.error("comparison limits require an offline comparison mode")
    try:
        if args.compare_reports or args.compare_suite:
            identity = {"scope": SCOPE, "sdk_commit": SDK_COMMIT, "runtime_commit": RUNTIME_COMMIT,
                        "profile_sha256": PROFILE_SHA256}
            bps = uint(0 if args.max_fuel_increase_bps is None else args.max_fuel_increase_bps,
                       "FUEL increase basis points", MAX_BPS)
            growth = args.max_wasm_growth_bytes
            if growth is not None:
                uint(growth,"WASM growth limit",MAX_CODE)
            if args.compare_suite:
                result = compare_suite(args.compare_suite, parse_json, identity, bps, growth, require)
            else:
                baseline, candidate = [read_report(p, parse_json, require) for p in args.compare_reports]
                result = compare(baseline, candidate, identity, bps, growth, require)
        else:
            cap = MAX_CODE if args.max_wasm_bytes is None else args.max_wasm_bytes
            require(1 <= cap <= MAX_CODE, "invalid WASM limit")
            with args.scenario.open("rb") as f:
                raw = f.read(256 * 1024 + 1)
            result = evaluate(args.artifacts.resolve(), args.sdk.resolve(), scenario(raw), cap)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        result = {"scope": SCOPE, "status": "INCONCLUSIVE", "reason": str(exc)}
        if args.compare_reports or args.compare_suite:
            result["comparison_only"] = True
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
