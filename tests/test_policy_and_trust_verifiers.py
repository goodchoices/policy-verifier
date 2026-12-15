"""Standalone unittest smoke & negative tamper tests for policy-verifier."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestPolicyAndTrustVerifiers(unittest.TestCase):
    def test_trust_pack_verifier_passes_clean_and_rejects_tamper(self) -> None:
        trust_zip = ROOT / "samples" / "goodchoices-trust-pack.zip"
        script = ROOT / "verify_trust_pack.py"

        ok = subprocess.run(
            [sys.executable, "-I", str(script), "--zip", str(trust_zip)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)

        # Negative tamper check: mutate one file inside a copied ZIP -> must fail closed
        with tempfile.TemporaryDirectory() as td:
            tampered_zip = Path(td) / "tampered-trust-pack.zip"
            with zipfile.ZipFile(trust_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename == "legal/privacy_policy.md":
                        data = data + b"\nTAMPERED\n"
                    zout.writestr(info, data)
            bad = subprocess.run(
                [sys.executable, "-I", str(script), "--zip", str(tampered_zip)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)

    def test_ecp_bundle_archive_matches_and_runs_clean_plus_tamper(self) -> None:
        ecp_zip = ROOT / "samples" / "retention-policy-sample.zip"
        with zipfile.ZipFile(ecp_zip, "r") as zf:
            bundled = zf.read("retention-policy-v7/verify.py")
        exported = (ROOT / "verify.py").read_bytes()
        self.assertEqual(bundled, exported)

        has_deps = (
            importlib.util.find_spec("duckdb") is not None
            and importlib.util.find_spec("cryptography") is not None
        )
        if not has_deps:
            return

        with tempfile.TemporaryDirectory() as td:
            with zipfile.ZipFile(ecp_zip, "r") as zf:
                zf.extractall(td)
            bundle_dir = Path(td) / "retention-policy-v7"
            (bundle_dir / "verify.py").write_bytes(exported)
            ok = subprocess.run(
                [sys.executable, str(bundle_dir / "verify.py")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            orig_sql = (bundle_dir / "policy.sql").read_text(encoding="utf-8")
            (bundle_dir / "policy.sql").write_text(orig_sql + "\n-- TAMPERED\n", encoding="utf-8")
            bad = subprocess.run(
                [sys.executable, str(bundle_dir / "verify.py")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1)


if __name__ == "__main__":
    unittest.main()
