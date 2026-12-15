# policy-verifier

Standalone offline verifiers for GoodChoices **Evidence-Carrying Policy (ECP)** bundles and **Trust Pack** archives.

## ELI5: The problem in plain English

Suppose a data science team approves a new discount or retention rule and deploys it as SQL in Snowflake or PostgreSQL. Six months later, Finance, Risk, or an auditor asks two hard questions:

1. Does the SQL running in production match the Python rule that leadership approved?
2. Did anyone edit a threshold or file after sign-off?

`policy-verifier` is an independent, offline checker for exported policy bundles and Trust Pack ZIP archives. It verifies SHA-256 file hashes, checks cryptographic approval signatures, and executes the exported SQL and Python side by side on fixture rows to confirm zero mismatches before a rule reaches production.

## Concrete gains for your team

- **Prove zero-flip parity between SQL and Python:** Confirm that compiled SQL rules produce identical decisions to the reference Python policy on test fixtures before merging a pull request.
- **Catch silent tampering in CI or air-gapped environments:** Verify SHA-256 artifact manifests, RFC-9162 Merkle inclusion proofs, and FIPS 204 ML-DSA-65 approval signatures offline with zero vendor server calls.
- **Audit vendor Trust Packs in seconds:** Run `verify_trust_pack.py` (Python 3.12+ standard library only) to verify CycloneDX SBOM files, legal contract digests, and manifest integrity.
- **Keep permanent ownership of your exported rules:** Exported bundles run and verify cleanly on your own machines even if you never install or renew GoodChoices.

## Quickstart (Zero External Dependencies for Trust Pack)

```bash
python -I verify_trust_pack.py --zip samples/goodchoices-trust-pack.zip
python -I -m unittest discover -s tests -v
pip install . && trust-pack-verify --zip samples/goodchoices-trust-pack.zip
```

Extract and verify the bundled Evidence-Carrying Policy sample (requires `duckdb` and `cryptography`):

```bash
python -m zipfile -e samples/retention-policy-sample.zip ./unpacked_bundle
python ./unpacked_bundle/retention-policy-v7/verify.py
```

## Offline Verification Flow

```mermaid
flowchart LR
    Bundle["Exported Policy Bundle or Trust Pack ZIP"] --> Hash["SHA-256 & Merkle Proof Check"]
    Hash --> Parity["SQL vs. Standalone Python Parity Check"]
    Parity --> Verdict["PASS or Fail-Closed Tamper Rejection"]
```

## Included Scripts

- `verify_trust_pack.py`: Python 3.12+ standard library only. Verifies SHA-256 manifest hashes, CycloneDX SBOM structure, and legal contract integrity.
- `verify.py`: Standalone ECP bundle verifier with zero GoodChoices engine imports. Checks hash integrity, SQL-vs-Python row parity, exact Decimal budget compliance, and ML-DSA-65 approval signatures.
- `samples/`: Signed sample Trust Pack (`goodchoices-trust-pack.zip`) and Evidence-Carrying Policy archive (`retention-policy-sample.zip`).

Test SQL rule parity in your browser at https://goodchoices.ai/tools or inspect Gate 1 to Gate 5 checks at https://goodchoices.ai/playground.

License: Apache-2.0.
