# AVM Deploy Preflight v5.0.0

A Python 3.10+ CLI that checks an AVM contract artifact triple and runs a
successful-path test deployment and owner calls on a fresh SDK 0.6.8 local
stand. No wallet keys, signatures or network deployment are required.

    python3 preflight.py --sdk /path/to/avm-sdk-linux-x86_64 \
      --artifacts /path/to/contract/target/avm --scenario scenarios/wallet.json

The artifact folder must contain contract.wasm, contract.acab and
contract.descriptor from one build. Verify the pinned SDK archive against
its official release before use. The tool also checks the profile against
the known 0.6.8 hash and shows the stand's local configuration identity.
Use trusted binaries and choose synthetic fixture inputs only.

- The code size cap and deploy body cap are distinct. The reported body
  lower bound excludes metadata and init data; the local deploy checks
  the actual assembled request. Optional --max-wasm-bytes is your stricter
  policy, not a network limit.
- Set one or more successful owner calls with AVM-encoded JSON arguments,
  the reserve as a raw stand unit, and optionally max_fuel. Scope is one
  traced guest invocation per step; synchronous paths with multiple
  invocations are reported as inconclusive, not misattributed.
- FUEL is measured from the SDK trace. Charged SHELL is reported separately
  from local stand receipts in raw units. Local fees depend on the fixture,
  including timing and rent. They are neither a FUEL conversion nor a
  forecast for Mainnet or Shellnet.
- Exit 0: PASS for this scenario; exit 1: a stand operation or policy test
  failed; exit 2: invalid inputs or missing/incompatible evidence.
  Unsupported scenarios do not pass. Local replay is required for PASS.

See [SDK runtime limits](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/runtime-limits.md)
and [FUEL and fees](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/fuel-and-fees.md).
The recorded runs use the SDK wallet and the Revenue Hub auditor artifacts,
not real funds. The audit example tests deploy and status only, not a
payment or cross-DApp scenario. The two failure-policy controls reuse the
same wallet fixture with an intentionally smaller explicit limit.

    python3 -m unittest discover -s tests -v

## Check for a resource regression (v1.21.0)

Save baseline and candidate JSON from two fresh local-stand runs using
the same scenario, then run:

    python3 preflight.py --compare-reports baseline.json candidate.json \
      --max-fuel-increase-bps 500 --max-wasm-growth-bytes 1024

This is an offline comparison and does not invoke the SDK. It requires two
PASS reports with successful local replay and matching scenario fingerprints,
pinned SDK/profile, funding, stand config, and step budgets and policies.
Older reports that do not contain the new comparison fields must be
recaptured. Exit 2 means the evidence cannot establish a comparison, not
that a regression was measured.

The default allowable FUEL increase is zero. In the example above 500
basis points permits 5% growth per step; comparison uses exact integers.
A zero-FUEL baseline permits no relative growth. WASM growth is reported
even without an optional WASM threshold. Charged SHELL is not compared by
this policy. Report files are data: the comparator checks compatibility
and consistency but does not authenticate where they came from. A PASS
is local-only and does not establish network deployment readiness.

The bundled [wallet run](evidence/wallet-v1.21.0-local.json) and
[comparison](evidence/wallet-v1.21.0-comparison.json) record two fresh SDK
0.6.8 local runs using byte-identical wallet builds from separate project
checkouts. The reports were byte-identical, with 21,772 FUEL at deploy
and 20,240 at `wallet.receive`. This is a repeatability check, not a
claim about a different build or SDK.

## Gate a suite of scenarios offline

Run `python3 preflight.py --compare-suite evidence-suite/suite.json` with
a reviewed JSON manifest such as:

```json
{
  "schema": 1,
  "comparisons": [
    {
      "name": "wallet",
      "scenario_sha256": "6dc692c9d001fe4dc1f15dd45376709712bff86f62fa342f06ed01b892617d26",
      "baseline": "wallet-before.json",
      "candidate": "wallet-after.json"
    }
  ]
}
```

Include 1–16 distinct scenario fingerprints, pinned in a manifest you trust.
Copy the independent baseline and candidate reports next to the manifest,
or into subdirectories beneath it. The suite rejects an accidental
comparison of a file against itself, scenario substitutions and paths
outside the manifest directory. The same optional FUEL and WASM flags apply
to every pair. Every scenario gets its own result, even if another one's
evidence is incomplete. Exit 1 means a measured regression in at least
one comparable pair. Otherwise, exit 2 means missing or incompatible
evidence, and exit 0 means every named pair passes. This authenticates
neither the manifest nor the saved local reports and does not qualify network deployment.

### Offline review safeguards

Comparison results include canonical SHA-256 fingerprints of both compared reports. Whitespace changes do not affect them; changed evidence does. These fingerprints identify the inputs, but do not authenticate their provenance.
