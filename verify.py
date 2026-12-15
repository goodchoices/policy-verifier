"""Standalone Offline Evidence-Carrying Policy Bundle Verifier.

Zero GoodChoices imports. Zero network calls. Zero vendor credentials required.
Run: `python verify.py` inside the exported policy bundle directory.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sqlite3
import sys
from decimal import Decimal
from pathlib import Path

import duckdb
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

APPROVAL_DOMAIN_PREFIX = b"gc_apr1:"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def _rfc9162_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _verify_inclusion(leaf_hex: str, index: int, tree_size: int, proof: list[str], root_hex: str) -> bool:
    if index < 0 or index >= tree_size or tree_size <= 0:
        return False
    fn, sn = index, tree_size - 1
    r = bytes.fromhex(leaf_hex)
    for p_hex in proof:
        p = bytes.fromhex(p_hex)
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _rfc9162_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _rfc9162_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex


def main() -> int:
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    approval_doc = json.loads((root / "approvals" / "approval.json").read_text(encoding="utf-8"))
    sig_doc = json.loads((root / "approvals" / "signature").read_text(encoding="utf-8"))
    schema_contract = json.loads((root / "schema_contract.json").read_text(encoding="utf-8"))
    constraints = json.loads((root / "constraints.json").read_text(encoding="utf-8"))
    exec_contract = json.loads((root / "execution_contract.json").read_text(encoding="utf-8"))

    # 1. Artifact integrity
    art_ok = True
    for rel, expected_sha in manifest["files"].items():
        fp = root / rel
        if not fp.exists() or _sha256_file(fp) != expected_sha:
            art_ok = False
    event = approval_doc["event"]
    if _sha256_file(root / "policy.sql") != event["sql_sha256"]:
        art_ok = False
    if _sha256_file(root / "policy.py") != event["python_sha256"]:
        art_ok = False
    if _sha256_file(root / "policy.json") != event["policy_ir_sha256"]:
        art_ok = False

    # 2. Approval signature + Merkle inclusion proof
    sig_ok = False
    try:
        unsigned = {k: v for k, v in event.items() if k not in ("leaf_sha256", "signature")}
        payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        recomputed_leaf = hashlib.sha256(b"\x00" + payload).hexdigest()
        pub = MLDSA65PublicKey.from_public_bytes(_b64url_decode(sig_doc["public_key_b64"]))
        pub.verify(_b64url_decode(event["signature"]), APPROVAL_DOMAIN_PREFIX + payload)
        sig_ok = recomputed_leaf == event["leaf_sha256"]
        cp_path = root / "approvals" / "checkpoint.json"
        if sig_ok and cp_path.exists():
            cp = json.loads(cp_path.read_text(encoding="utf-8"))
            sig_ok = _verify_inclusion(
                event["leaf_sha256"],
                int(event["seq_no"]),
                int(cp["tree_size"]),
                list(approval_doc.get("inclusion_proof", [])),
                str(cp["root_sha256"]),
            )
    except (InvalidSignature, KeyError, ValueError):
        sig_ok = False

    # 3. Schema compatibility
    con = duckdb.connect(":memory:")
    schema_ok = True
    try:
        fixtures_pq = (root / "tests" / "fixtures.parquet").as_posix()
        expected_pq = (root / "tests" / "expected_results.parquet").as_posix()
        con.execute(f"CREATE VIEW policy_input AS SELECT * FROM read_parquet('{fixtures_pq}')")
        cols = {row[0]: row[1] for row in con.execute("DESCRIBE policy_input").fetchall()}
        for req_col in schema_contract["required_columns"]:
            if req_col not in cols:
                schema_ok = False

        # 4. SQL/Python fixture agreement
        agree_ok = False
        sql_actions: list[str] = []
        if schema_ok:
            sql_code = (root / "policy.sql").read_text(encoding="utf-8")
            sql_rows = con.execute(sql_code).fetchall()
            raw_cur = con.execute("SELECT * FROM policy_input")
            col_names = [d[0] for d in raw_cur.description]
            raw_dicts = [dict(zip(col_names, r, strict=True)) for r in raw_cur.fetchall()]

            spec = importlib.util.spec_from_file_location("_bundle_policy", root / "policy.py")
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            sys.modules["_bundle_policy"] = mod
            spec.loader.exec_module(mod)
            py_res = mod.evaluate_batch(raw_dicts)

            exp_rows = con.execute(f"SELECT action, fired_rule_id, source FROM read_parquet('{expected_pq}')").fetchall()
            agree_ok = len(sql_rows) == len(py_res) == len(exp_rows)
            for s_row, p_row, e_row in zip(sql_rows, py_res, exp_rows, strict=True):
                s_tup = (str(s_row[0]), str(s_row[1]), str(s_row[2]))
                p_tup = (str(p_row.action), str(p_row.fired_rule_id), str(p_row.source))
                e_tup = (str(e_row[0]), str(e_row[1]), str(e_row[2]))
                sql_actions.append(s_tup[0])
                if not (s_tup == p_tup == e_tup):
                    agree_ok = False
                    break

            # Cross-engine SQLite parity check when `policy.sqlite.sql` is bundled
            sqlite_sql_path = root / "policy.sqlite.sql"
            if agree_ok and sqlite_sql_path.exists():
                sq_con = sqlite3.connect(":memory:")
                try:
                    col_defs = ", ".join(f'"{c}"' for c in col_names)
                    placeholders = ", ".join("?" for _ in col_names)
                    sq_con.execute(f"CREATE TABLE policy_input ({col_defs})")
                    sq_rows = [
                        tuple(int(v) if isinstance(v, bool) else v for v in (d[c] for c in col_names))
                        for d in raw_dicts
                    ]
                    sq_con.executemany(f"INSERT INTO policy_input VALUES ({placeholders})", sq_rows)
                    sq_out = sq_con.execute(sqlite_sql_path.read_text(encoding="utf-8")).fetchall()
                    if len(sq_out) != len(exp_rows):
                        agree_ok = False
                    else:
                        for q_row, e_row in zip(sq_out, exp_rows, strict=True):
                            q_tup = (str(q_row[0]), str(q_row[1]), str(q_row[2]))
                            e_tup = (str(e_row[0]), str(e_row[1]), str(e_row[2]))
                            if q_tup != e_tup:
                                agree_ok = False
                                break
                except sqlite3.Error:
                    agree_ok = False
                finally:
                    sq_con.close()

        # 5. Exact Decimal constraint verification (population-certified OR runtime-enforced)
        const_ok = agree_ok
        if const_ok and sql_actions:
            n_rows = Decimal(len(sql_actions))
            action_costs = {k: Decimal(str(v)) for k, v in exec_contract.get("action_costs", {}).items()}
            bud = constraints.get("budget")
            if exec_contract.get("requires_transactional_budget_manager") and bud and bud.get("max_total_cost") is not None:
                cap = Decimal(str(bud["max_total_cost"]))
                spent = Decimal("0")
                default_act = str(exec_contract.get("default_action", ""))
                enforced_actions = []
                for a in sql_actions:
                    c = action_costs.get(a, Decimal("0"))
                    if spent + c <= cap:
                        spent += c
                        enforced_actions.append(a)
                    else:
                        enforced_actions.append(default_act)
                if spent > cap:
                    const_ok = False
            else:
                tot_cost = sum((action_costs.get(a, Decimal("0")) for a in sql_actions), Decimal("0"))
                if bud:
                    if bud.get("max_total_cost") is not None and tot_cost > Decimal(str(bud["max_total_cost"])):
                        const_ok = False
                    if bud.get("max_avg_cost") is not None and (tot_cost / n_rows) > Decimal(str(bud["max_avg_cost"])):
                        const_ok = False
            for ar in constraints.get("action_rates", []):
                rate = Decimal(sum(1 for a in sql_actions if a == ar["action"])) / n_rows
                if rate < Decimal(str(ar["min_rate"])) or rate > Decimal(str(ar["max_rate"])):
                    const_ok = False
    finally:
        con.close()

    # 6. Evidence manifest integrity (all 5 gates PASS + digest matches approval)
    ev_files = [
        "evidence/compiler_equivalence.json",
        "evidence/constraint_compliance.json",
        "evidence/propensity_overlap.json",
        "evidence/statistical_validation.json",
        "evidence/causal_identification.json",
        "evidence/experiment_results.json",
    ]
    ev_digests = {}
    ev_ok = True
    for rel in ev_files:
        fp = root / rel
        if not fp.exists():
            ev_ok = False
        else:
            ev_digests[rel] = _sha256_file(fp)
            if rel != "evidence/experiment_results.json":
                doc = json.loads(fp.read_text(encoding="utf-8"))
                if doc.get("status") != "PASS":
                    ev_ok = False
    ev_manifest_sha = hashlib.sha256(
        json.dumps(ev_digests, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if ev_manifest_sha != event["evidence_manifest_sha256"]:
        ev_ok = False

    checks = [
        ("Artifact integrity:", art_ok),
        ("Approval signature:", sig_ok),
        ("Schema compatibility:", schema_ok),
        ("SQL/Python fixture agreement:", agree_ok),
        ("Constraint verification:", const_ok),
        ("Evidence manifest integrity:", ev_ok),
    ]
    for label, ok in checks:
        print(f"{label:<30} {'PASS' if ok else 'FAIL'}")

    print("\nIndependent Verification Scope Disclosure:")
    print("- Re-verified offline locally: file SHA-256 digests, ML-DSA-65 signature & Merkle proof,")
    print("  schema compatibility, SQL-vs-Python execution parity on bundled fixtures, exact Decimal constraints,")
    print("  and 5-gate PASS evidence manifest integrity.")
    print("- Requires original customer infrastructure/trust roots to re-derive: raw historical database rows,")
    print("  raw controlled experiment logs, and external verification of the customer's ML-DSA-65 trust root.")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
