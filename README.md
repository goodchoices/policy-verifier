# policy-verifier

Standalone offline verifiers for GoodChoices **Evidence-Carrying Policy (ECP)** bundles and **Trust Pack** archives.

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
- `verify.py`: Standalone ECP bundle verifier with zero GoodChoices engine imports. Checks hash integrity, SQL-vs-Python row parity, and ML-DSA-65 approval signatures.

Test SQL rule parity in your browser at https://goodchoices.ai/tools or inspect Gate 1 to Gate 5 checks at https://goodchoices.ai/playground.

License: Apache-2.0.
