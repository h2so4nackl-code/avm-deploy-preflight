# AVM Deploy Preflight v0.1.0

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
