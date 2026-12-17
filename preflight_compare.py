"""Offline comparison of matching AVM local-stand evidence."""
import hashlib
import json
import re

MAX_REPORT = 512 * 1024
MAX_BPS = 100_000
U128 = 2**128 - 1
COVERAGE_KEYS = ("scope", "sdk_commit", "runtime_commit", "profile_sha256",
                 "runtime_config_hash", "stand_config", "scenario_sha256",
                 "scenario_step_count", "synthetic_funding_raw")
ARTIFACTS = {"contract.wasm", "contract.acab", "contract.descriptor"}


def fingerprint(document):
    encoded = json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def read_report(path, parse, need):
    need(path.is_file(), "report must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT + 1)
    need(len(raw) <= MAX_REPORT, "report exceeds 512 KiB")
    obj = parse(raw)
    need(type(obj) is dict, "report must be a JSON object")
    return obj


def check_pass(report, identity, need, label):
    def exact_int(v, floor=0, limit=U128):
        return type(v) is int and floor <= v <= limit

    need(report.get("status") == "PASS" and report.get("replay_passed") is True,
         f"{label} lacks a successful local replay")
    need(set(COVERAGE_KEYS) <= report.keys(), f"{label} lacks v1.21 comparison metadata")
    need(all(report[k] == v for k, v in identity.items()), f"{label} has an unexpected pinned identity")
    for key in ("profile_sha256", "runtime_config_hash", "scenario_sha256"):
        need(type(report[key]) is str and re.fullmatch(r"[a-f0-9]{64}", report[key]),
             f"{label} has invalid {key}")
    need(type(report["stand_config"]) is dict and bool(report["stand_config"]),
         f"{label} lacks stand configuration")
    need(exact_int(report["synthetic_funding_raw"],1), f"{label} has invalid funding")
    count, steps = report["scenario_step_count"], report.get("steps")
    need(exact_int(count,2,65) and type(steps) is list and len(steps) == count,
         f"{label} did not record every expected step")
    for index, row in enumerate(steps):
        need(type(row) is dict, f"{label} has invalid step")
        expected = "init" if index == 0 else "process_message"
        need(row.get("entrypoint") == expected and row.get("result") == "ok"
             and exact_int(row.get("vm_status"),0,0), f"{label} has unsuccessful or unchecked execution")
        method = row.get("name")
        need(type(method) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",method)
             and (index != 0 or method == "deploy"), f"{label} has invalid step name")
        need(exact_int(row.get("fuel_used")) and exact_int(row.get("fuel_budget"),1)
             and row["fuel_used"] <= row["fuel_budget"], f"{label} has invalid FUEL measurements")
        need(exact_int(row.get("reserve_raw"),1), f"{label} has invalid step reserve")
        if "policy_max_fuel" in row:
            need(exact_int(row["policy_max_fuel"]) and row["fuel_used"] <= row["policy_max_fuel"],
                 f"{label} has invalid step FUEL policy")
    artifact = report["static"]["artifacts"]
    need(type(artifact) is dict and set(artifact) == ARTIFACTS, f"{label} lacks artifact measurements")
    for entry in artifact.values():
        need(type(entry) is dict and exact_int(entry.get("bytes"),1)
             and type(entry.get("sha256")) is str and re.fullmatch(r"[a-f0-9]{64}",entry["sha256"]),
             f"{label} has invalid artifact measurements")
    return artifact


def compare(before, after, identity, bps, wasm_growth, need):
    left = check_pass(before, identity, need, "baseline")
    right = check_pass(after, identity, need, "candidate")
    for k in COVERAGE_KEYS:
        need(before[k] == after[k], f"runs are not comparable: {k} differs")
    rows = []
    breaches = []
    for i, (a, b) in enumerate(zip(before["steps"], after["steps"]), 1):
        need(all(a.get(k) == b.get(k) for k in
                 ("name", "entrypoint", "reserve_raw", "policy_max_fuel", "fuel_budget")),
             f"runs are not comparable: step {i} identity or policy differs")
        used_before, used_after = a["fuel_used"], b["fuel_used"]
        # Exact integers: 1 basis point is 1/100 of a percentage point.
        # A zero baseline grants zero relative growth, not an infinite allowance.
        exceeded = used_after * 10_000 > used_before * (10_000 + bps)
        rows.append({"step":i,"name":a["name"],"baseline_fuel":used_before,
                     "candidate_fuel":used_after,"delta_fuel":used_after-used_before,
                     "within_growth_policy":not exceeded})
        if exceeded:
            breaches.append({"kind":"FUEL","step":i})
    wasm = right["contract.wasm"]["bytes"] - left["contract.wasm"]["bytes"]
    if wasm_growth is not None and wasm > wasm_growth:
        breaches.append({"kind":"WASM","delta_bytes":wasm})
    return {"schema":1,"comparison_only":True,"status":"FAIL" if breaches else "PASS",
            "scope":identity["scope"],"trusted_report_provenance_verified":False,
            "scenario_sha256":before["scenario_sha256"],"max_fuel_increase_bps":bps,
            "baseline_canonical_sha256":fingerprint(before),"candidate_canonical_sha256":fingerprint(after),
            "max_wasm_growth_bytes":wasm_growth,"wasm_delta_bytes":wasm,
            "changed_artifacts":sorted(k for k in ARTIFACTS if left[k]["sha256"] != right[k]["sha256"]),
            "steps":rows,"breaches":breaches}


def compare_suite(manifest, parse, identity, bps, wasm_growth, need):
    """A trusted manifest enumerates the distinct scenarios required for a suite."""
    manifest = manifest.resolve(strict=True)
    doc = read_report(manifest, parse, need)
    need(set(doc) == {"schema", "comparisons"} and type(doc["schema"]) is int
         and doc["schema"] == 1, "invalid suite manifest schema")
    items = doc["comparisons"]
    need(type(items) is list and 1 <= len(items) <= 16, "suite must contain 1 to 16 comparisons")
    names, fingerprints, results = set(), set(), []
    for row in items:
        need(type(row) is dict and set(row) == {"name", "scenario_sha256", "baseline", "candidate"},
             "invalid suite comparison fields")
        name, expected = row["name"], row["scenario_sha256"]
        need(type(name) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name)
             and name not in names, "suite names must be distinct safe labels")
        need(type(expected) is str and re.fullmatch(r"[a-f0-9]{64}", expected)
             and expected not in fingerprints, "suite scenario fingerprints must be valid and distinct")
        names.add(name)
        fingerprints.add(expected)
    def report_path(value):
        need(type(value) is str and 0 < len(value) <= 240 and chr(0) not in value, "invalid report path")
        from pathlib import Path
        relative = Path(value)
        need(not relative.is_absolute() and ".." not in relative.parts, "report must be manifest-relative")
        target = (manifest.parent / relative).resolve(strict=True)
        need(target.is_relative_to(manifest.parent), "report escapes the manifest directory")
        return target
    for row in items:
        name, expected = row["name"], row["scenario_sha256"]
        try:
            paths = [report_path(row[role]) for role in ("baseline", "candidate")]
            need(not paths[0].samefile(paths[1]), "baseline and candidate must be distinct files")
            before, after = [read_report(path, parse, need) for path in paths]
            need(before.get("scenario_sha256") == expected == after.get("scenario_sha256"),
                 "reports do not match the pinned scenario fingerprint")
            result = compare(before, after, identity, bps, wasm_growth, need)
        except (ValueError, KeyError, TypeError, OSError, RecursionError, RuntimeError) as exc:
            detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            result = {"status": "INCONCLUSIVE", "reason": detail[:300]}
        results.append({"name": name, "scenario_sha256": expected, "result": result})
    counts = {state: sum(row["result"]["status"] == state for row in results)
              for state in ("PASS", "FAIL", "INCONCLUSIVE")}
    return {"format": "avm-deploy-preflight/suite-v1", "comparison_only": True,
            "trusted_report_provenance_verified": False, "scope": identity["scope"],
            "status": "FAIL" if counts["FAIL"] else "INCONCLUSIVE" if counts["INCONCLUSIVE"] else "PASS",
            "max_fuel_increase_bps": bps, "max_wasm_growth_bytes": wasm_growth,
            "counts": counts, "comparisons": results}
