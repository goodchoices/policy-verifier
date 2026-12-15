#!/usr/bin/env python3
"""Zero-dependency offline verifier for GoodChoices Trust Pack ZIP archives.

Usage:
    python -I verify_trust_pack.py --zip goodchoices-trust-pack.zip
    python -I verify_trust_pack.py            # verify extracted directory containing this script
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import re
import stat
import sys
import zipfile
from pathlib import Path

FORBIDDEN_LICENSE_TOKENS = (
    "gpl",
    "lgpl",
    "agpl",
    "sspl",
    "eupl",
    "copyleft",
    "gnu general public",
    "gnu lesser general public",
    "gnu affero",
)
PERMISSIVE_LICENSE_TOKENS = (
    "mit",
    "bsd",
    "apache",
    "isc",
    "psf",
    "python software foundation",
    "mpl-2.0",
    "mozilla public license 2.0",
    "public domain",
    "unlicense",
    "zero-clause",
    "0bsd",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _contains_forbidden(text: str) -> bool:
    low = text.lower()
    return any(re.search(rf"\b{re.escape(tok)}", low) for tok in FORBIDDEN_LICENSE_TOKENS)


def _contains_permissive(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in PERMISSIVE_LICENSE_TOKENS)


def _split_top_level_spdx_or(expr: str) -> list[str]:
    cleaned = expr.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        depth = 0
        wraps_all = True
        for idx, ch in enumerate(cleaned):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(cleaned) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            cleaned = cleaned[1:-1].strip()
        else:
            break

    branches: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
        elif depth == 0 and cleaned[i : i + 4] == " OR ":
            branches.append("".join(buf).strip())
            buf = []
            i += 4
        else:
            buf.append(ch)
            i += 1
    branches.append("".join(buf).strip())
    return [b for b in branches if b]


def _is_dual_or_permissive(expr: str) -> bool:
    stripped = expr.strip()
    if not stripped or "\n" in stripped or len(stripped) > 160:
        return False
    branches = _split_top_level_spdx_or(stripped)
    if len(branches) <= 1:
        return False
    return any(_contains_permissive(b) and not _contains_forbidden(b) for b in branches)


def _is_license_string_permissive(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    if _contains_forbidden(stripped):
        return _is_dual_or_permissive(stripped)
    return _contains_permissive(stripped)


def _validate_rel_path(rel_path: str, *, allow_trailing_slash: bool = False) -> bool:
    if not rel_path or "\x00" in rel_path or "\\" in rel_path or ":" in rel_path:
        return False
    if rel_path.startswith("/"):
        return False
    cleaned = rel_path[:-1] if (allow_trailing_slash and rel_path.endswith("/")) else rel_path
    if not cleaned or cleaned.endswith("/"):
        return False
    parts = cleaned.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            return False
    return True


def _parse_manifest(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise ValueError(f"Malformed MANIFEST.sha256 line {line_no}: {raw!r}")
        digest, rel_path = parts[0], parts[1].strip()
        if not _validate_rel_path(rel_path, allow_trailing_slash=False):
            raise ValueError(f"Unsafe path in MANIFEST.sha256 line {line_no}: {rel_path!r}")
        if rel_path in entries:
            raise ValueError(f"Duplicate MANIFEST.sha256 entry: {rel_path!r}")
        entries[rel_path] = digest
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty.")
    return entries


def _verify_semantic_payloads(files: dict[str, bytes]) -> list[str]:
    errors: list[str] = []

    # 1. CycloneDX 1.5 SBOM validation + strict paren-aware permissive license check (F3)
    sbom_raw = files.get("sbom.cdx.json")
    if sbom_raw is None:
        errors.append("Missing sbom.cdx.json")
    else:
        try:
            sbom = json.loads(sbom_raw.decode("utf-8"))
        except Exception as exc:
            errors.append(f"Invalid sbom.cdx.json: {exc}")
        else:
            if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
                errors.append("sbom.cdx.json must declare CycloneDX 1.5")
            comps = sbom.get("components")
            if not isinstance(comps, list) or len(comps) == 0:
                errors.append("sbom.cdx.json components list is empty")
            else:
                for comp in comps:
                    cname = comp.get("name", "<unknown>")
                    licenses = comp.get("licenses")
                    if not isinstance(licenses, list) or len(licenses) == 0:
                        errors.append(f"SBOM component {cname!r} is missing required licenses list")
                        continue
                    extracted: list[str] = []
                    for lic_entry in licenses:
                        if not isinstance(lic_entry, dict):
                            continue
                        if isinstance(lic_entry.get("expression"), str):
                            extracted.append(lic_entry["expression"].strip())
                        lic_obj = lic_entry.get("license")
                        if isinstance(lic_obj, dict):
                            if isinstance(lic_obj.get("id"), str):
                                extracted.append(lic_obj["id"].strip())
                            if isinstance(lic_obj.get("name"), str):
                                extracted.append(lic_obj["name"].strip())
                    extracted = [e for e in extracted if e]
                    if not extracted:
                        errors.append(f"SBOM component {cname!r} has empty license metadata")
                        continue
                    if not any(_is_license_string_permissive(e) for e in extracted):
                        errors.append(
                            f"Non-permissive or copyleft license on SBOM component {cname!r}: {extracted!r}"
                        )
                    for expr in extracted:
                        if _contains_forbidden(expr) and not _is_dual_or_permissive(expr):
                            errors.append(
                                f"Forbidden copyleft license on SBOM component {cname!r}: {expr!r}"
                            )

    # 2. Legal bundle manifest SHA-256 verification (must contain all 10 unique canonical docs, F4)
    legal_raw = files.get("legal/manifest.json")
    if legal_raw is None:
        errors.append("Missing legal/manifest.json")
    else:
        try:
            lman = json.loads(legal_raw.decode("utf-8"))
            docs = lman.get("documents")
            if not isinstance(docs, list) or len(docs) != 10:
                errors.append(
                    f"legal/manifest.json must declare exactly 10 standardized documents, got {len(docs) if isinstance(docs, list) else 'invalid'}"
                )
            else:
                seen_slugs: set[str] = set()
                bundle_hasher = hashlib.sha256()
                for doc in docs:
                    slug = str(doc.get("slug", "")).strip()
                    fname = str(doc.get("filename", "")).strip()
                    if not slug or slug in seen_slugs or not _validate_rel_path(f"legal/{fname}"):
                        errors.append(f"Invalid or duplicate legal manifest entry: {doc!r}")
                        continue
                    seen_slugs.add(slug)
                    rel = f"legal/{fname}"
                    doc_bytes = files.get(rel)
                    if doc_bytes is None:
                        errors.append(f"Missing legal document {rel}")
                        continue
                    actual = _sha256_bytes(doc_bytes.replace(b"\r\n", b"\n"))
                    if actual != doc.get("sha256"):
                        errors.append(f"Legal SHA-256 mismatch for {rel}")
                    bundle_hasher.update(f"{slug}:{actual}\n".encode("utf-8"))
                if bundle_hasher.hexdigest() != lman.get("contract_bundle_sha256"):
                    errors.append("Legal contract_bundle_sha256 mismatch")
        except Exception as exc:
            errors.append(f"Invalid legal/manifest.json: {exc}")

    # 3. Validate wheel_provenance.json and zero_egress_report.json semantics (F4)
    wp_raw = files.get("wheel_provenance.json")
    if wp_raw is None:
        errors.append("Missing wheel_provenance.json")
    else:
        try:
            wp = json.loads(wp_raw.decode("utf-8"))
            if wp.get("passed") is not True:
                errors.append("wheel_provenance.json does not report passed=true")
        except Exception as exc:
            errors.append(f"Invalid wheel_provenance.json: {exc}")

    ze_raw = files.get("zero_egress_report.json")
    if ze_raw is None:
        errors.append("Missing zero_egress_report.json")
    else:
        try:
            ze = json.loads(ze_raw.decode("utf-8"))
            if ze.get("all_operations_passed") is not True:
                errors.append("zero_egress_report.json does not report all_operations_passed=true")
            conn_val = ze.get("attempted_external_connections")
            if isinstance(conn_val, bool) or conn_val != 0:
                errors.append("zero_egress_report.json attempted_external_connections != 0")
        except Exception as exc:
            errors.append(f"Invalid zero_egress_report.json: {exc}")

    # 4. Required security docs, questionnaire & FAQ registry presence
    for req in (
        "security_questionnaire_caiq_sig.json",
        "security_questionnaire_caiq_sig.csv",
        "security_faq_registry.json",
        "security_faq_registry.csv",
        "security/zero_vendor_custody.md",
        "security/threat_model.md",
        "security/nist_ai_rmf_mapping.md",
        "security/vulnerability_disclosure_policy.md",
        "security/commercial_control_plane_threat_model.md",
        "security/advisories/index.yaml",
    ):
        if req not in files:
            errors.append(f"Missing required Trust Pack artifact: {req}")

    faq_raw = files.get("security_faq_registry.json")
    faq_csv_raw = files.get("security_faq_registry.csv")
    json_faq_rows: list[tuple[str, str, str, str, str, str, str]] = []
    formula_lead_re = re.compile(r"^[\s\x00-\x1f]*[=+\-@\t\r]")
    if faq_raw is not None:
        try:
            faq_data = json.loads(faq_raw.decode("utf-8"))
            entries = faq_data.get("entries")
            count_val = faq_data.get("entry_count")
            req_cats = {
                "data_custody",
                "permissions",
                "cryptography",
                "compliance",
                "billing",
                "deployment",
                "ai_governance",
            }
            valid_plats = {
                "local",
                "snowflake",
                "databricks",
                "aws",
                "bigquery",
                "fabric",
                "control_plane",
            }
            if not isinstance(entries, list) or len(entries) < 25:
                errors.append("security_faq_registry.json must contain at least 25 entries")
            elif isinstance(count_val, bool) or count_val != len(entries):
                errors.append("security_faq_registry.json entry_count mismatch")
            else:
                seen_faq_ids: set[str] = set()
                seen_faq_cats: set[str] = set()
                for idx, item in enumerate(entries):
                    if not isinstance(item, dict):
                        errors.append(f"security_faq_registry.json entry #{idx} is not an object")
                        continue
                    qid = item.get("question_id")
                    cat = item.get("category")
                    q_txt = item.get("question")
                    a_txt = item.get("answer")
                    ev_ref = item.get("evidence_ref")
                    added = item.get("added_date")
                    plats = item.get("platforms")
                    if not isinstance(qid, str) or not re.match(r"^SEC-FAQ-\d{3,}\Z", qid):
                        errors.append(f"security_faq_registry.json invalid question_id {qid!r}")
                        continue
                    if qid in seen_faq_ids:
                        errors.append(f"security_faq_registry.json duplicate question_id {qid!r}")
                        continue
                    seen_faq_ids.add(qid)
                    if not isinstance(cat, str) or cat not in req_cats:
                        errors.append(f"security_faq_registry.json invalid category {cat!r} on {qid}")
                        continue
                    seen_faq_cats.add(cat)
                    if (
                        not isinstance(q_txt, str)
                        or not q_txt.strip()
                        or not isinstance(a_txt, str)
                        or not a_txt.strip()
                        or not isinstance(ev_ref, str)
                        or not ev_ref.strip()
                    ):
                        errors.append(f"security_faq_registry.json incomplete text fields on {qid}")
                        continue
                    if not isinstance(added, str) or not re.match(r"^\d{4}-\d{2}-\d{2}\Z", added):
                        errors.append(f"security_faq_registry.json invalid added_date {added!r} on {qid}")
                        continue
                    try:
                        dt.date.fromisoformat(added)
                    except ValueError:
                        errors.append(f"security_faq_registry.json invalid calendar date {added!r} on {qid}")
                        continue
                    if (
                        not isinstance(plats, list)
                        or not plats
                        or not all(isinstance(p, str) and p in valid_plats for p in plats)
                        or len(set(plats)) != len(plats)
                    ):
                        errors.append(f"security_faq_registry.json invalid platforms on {qid}")
                        continue
                    json_faq_rows.append((qid, cat, q_txt, a_txt, ev_ref, ";".join(plats), added))
                if seen_faq_cats != req_cats:
                    errors.append(
                        f"security_faq_registry.json missing categories: {sorted(req_cats - seen_faq_cats)}"
                    )
        except Exception as exc:
            errors.append(f"Invalid security_faq_registry.json: {exc}")

    if faq_csv_raw is not None:
        try:
            rows = list(csv.reader(io.StringIO(faq_csv_raw.decode("utf-8"))))
            expected_header = [
                "question_id",
                "category",
                "question",
                "answer",
                "evidence_ref",
                "platforms",
                "added_date",
            ]
            if not rows or rows[0] != expected_header:
                errors.append("security_faq_registry.csv missing or invalid header row")
            else:
                data_rows = rows[1:]
                if len(data_rows) < 25:
                    errors.append("security_faq_registry.csv must contain at least 25 data rows")
                bad_shape = False
                for r_idx, row in enumerate(data_rows, start=1):
                    if len(row) != 7 or any(not cell.strip() for cell in row):
                        errors.append(
                            f"security_faq_registry.csv row #{r_idx} is truncated or has empty cells"
                        )
                        bad_shape = True
                        break
                if not bad_shape and json_faq_rows:
                    if len(data_rows) != len(json_faq_rows):
                        errors.append("security_faq_registry.csv row count does not match JSON registry")
                    else:
                        for r_idx, (csv_row, json_row) in enumerate(
                            zip(data_rows, json_faq_rows, strict=True), start=1
                        ):
                            for col_idx, (csv_cell_val, json_val) in enumerate(
                                zip(csv_row, json_row, strict=True)
                            ):
                                expected_cell = (
                                    f"'{json_val}" if formula_lead_re.match(json_val) else json_val
                                )
                                if csv_cell_val != expected_cell:
                                    errors.append(
                                        f"security_faq_registry.csv row #{r_idx} col #{col_idx} diverges from JSON registry"
                                    )
                                    bad_shape = True
                                    break
                            if bad_shape:
                                break
        except Exception as exc:
            errors.append(f"Invalid security_faq_registry.csv: {exc}")

    # 5. Validate AG2-6 vulnerability disclosure, control-plane threat model & advisories index
    vdp_raw = files.get("security/vulnerability_disclosure_policy.md")
    if vdp_raw is not None:
        try:
            vdp_txt = vdp_raw.decode("utf-8")
            for marker in ("security@goodchoices.ai", "/.well-known/security.txt", "Safe Harbor"):
                if marker not in vdp_txt:
                    errors.append(
                        f"security/vulnerability_disclosure_policy.md missing required marker {marker!r}"
                    )
        except Exception as exc:
            errors.append(f"Invalid security/vulnerability_disclosure_policy.md: {exc}")

    tm_raw = files.get("security/commercial_control_plane_threat_model.md")
    if tm_raw is not None:
        try:
            tm_txt = tm_raw.decode("utf-8")
            for marker in (
                "Air-Gap Isolation Proof",
                "Webhook Spoofing",
                "Price and Capacity Tampering",
                "ML-DSA-65",
                "scripts/verify_zero_egress.py",
            ):
                if marker not in tm_txt:
                    errors.append(
                        f"security/commercial_control_plane_threat_model.md missing required marker {marker!r}"
                    )
        except Exception as exc:
            errors.append(f"Invalid security/commercial_control_plane_threat_model.md: {exc}")

    adv_raw = files.get("security/advisories/index.yaml")
    if adv_raw is not None:
        try:
            adv_txt = adv_raw.decode("utf-8")
            adv_lines = [
                ln.strip()
                for ln in adv_txt.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            top_map: dict[str, str] = {}
            in_advisories_list = False
            list_entry_ids: list[str] = []
            for ln in adv_lines:
                if ln.startswith("- "):
                    if not in_advisories_list:
                        errors.append("security/advisories/index.yaml unexpected list item")
                        break
                    m_id = re.match(
                        r'^-\s+advisory_id:\s*"((?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|GC-SA-\d{4}-\d{3,}))"\Z',
                        ln,
                    )
                    if not m_id:
                        errors.append(
                            f"security/advisories/index.yaml invalid advisory list item: {ln!r}"
                        )
                        break
                    list_entry_ids.append(m_id.group(1))
                    continue
                if ":" not in ln:
                    errors.append(f"security/advisories/index.yaml malformed line: {ln!r}")
                    break
                k, v = ln.split(":", 1)
                k = k.strip()
                v = v.strip()
                if k == "advisories":
                    top_map[k] = v
                    if v == "":
                        in_advisories_list = True
                elif not in_advisories_list:
                    top_map[k] = v.strip('"')
            if top_map.get("schema_version") != "1.0":
                errors.append("security/advisories/index.yaml missing schema_version 1.0")
            upd = top_map.get("updated_at", "")
            if not re.match(r"^\d{4}-\d{2}-\d{2}\Z", upd):
                errors.append(f"security/advisories/index.yaml invalid updated_at {upd!r}")
            else:
                try:
                    dt.date.fromisoformat(upd)
                except ValueError:
                    errors.append(f"security/advisories/index.yaml invalid calendar date {upd!r}")
            if top_map.get("contact") != "security@goodchoices.ai":
                errors.append("security/advisories/index.yaml missing valid contact")
            if top_map.get("security_txt_url") != "https://goodchoices.ai/.well-known/security.txt":
                errors.append("security/advisories/index.yaml invalid security_txt_url")
            if top_map.get("policy_url") != "https://goodchoices.ai/trust#vulnerability-disclosure":
                errors.append("security/advisories/index.yaml invalid policy_url")
            if "advisories" not in top_map:
                errors.append("security/advisories/index.yaml missing advisories key")
            elif top_map["advisories"] not in ("[]", ""):
                errors.append(
                    f"security/advisories/index.yaml malformed advisories value {top_map['advisories']!r}"
                )
            elif top_map["advisories"] == "" and not list_entry_ids:
                errors.append("security/advisories/index.yaml empty advisories block without [] or entries")
        except Exception as exc:
            errors.append(f"Invalid security/advisories/index.yaml: {exc}")

    return errors


def verify_directory(root: Path) -> list[str]:
    errors: list[str] = []
    manifest_file = root / "MANIFEST.sha256"
    if not manifest_file.is_file():
        return [f"Missing MANIFEST.sha256 in {root}"]
    try:
        manifest = _parse_manifest(manifest_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return [str(exc)]

    files_bytes: dict[str, bytes] = {}
    actual_paths: set[str] = set()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            errors.append(f"Refusing symlink inside Trust Pack: {path}")
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in ("MANIFEST.sha256", "verify_trust_pack.py"):
            continue
        if not _validate_rel_path(rel):
            errors.append(f"Unsafe file path inside Trust Pack: {rel!r}")
            continue
        actual_paths.add(rel)
        files_bytes[rel] = path.read_bytes()

    expected_paths = set(manifest.keys())
    for missing in sorted(expected_paths - actual_paths):
        errors.append(f"Missing manifested file: {missing}")
    for extra in sorted(actual_paths - expected_paths):
        errors.append(f"Unmanifested extra file detected: {extra}")
    for rel in sorted(expected_paths & actual_paths):
        actual_sha = _sha256_bytes(files_bytes[rel])
        if actual_sha != manifest[rel]:
            errors.append(f"SHA-256 mismatch for {rel}: expected {manifest[rel]}, got {actual_sha}")

    errors.extend(_verify_semantic_payloads(files_bytes))
    return errors


def verify_zip(zip_path: Path) -> list[str]:
    if not zip_path.is_file():
        return [f"ZIP file not found: {zip_path}"]
    errors: list[str] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            seen_names: set[str] = set()
            file_infos: list[zipfile.ZipInfo] = []
            for info in infos:
                name = info.filename
                is_dir = name.endswith("/")
                if not _validate_rel_path(name, allow_trailing_slash=is_dir):
                    errors.append(f"Unsafe ZIP entry path: {name!r}")
                    continue
                if name in seen_names:
                    errors.append(f"Duplicate ZIP entry detected (shadowing attack): {name!r}")
                    continue
                seen_names.add(name)
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    errors.append(f"Symlink entry forbidden in ZIP archive: {name!r}")
                    continue
                if not is_dir:
                    file_infos.append(info)

            if errors:
                return errors

            if "MANIFEST.sha256" not in seen_names:
                return ["Missing MANIFEST.sha256 in ZIP archive"]
            if "verify_trust_pack.py" not in seen_names:
                return ["Missing verify_trust_pack.py in ZIP archive"]

            manifest = _parse_manifest(zf.read("MANIFEST.sha256").decode("utf-8"))
            files_bytes: dict[str, bytes] = {}
            actual_paths: set[str] = set()
            for info in file_infos:
                name = info.filename
                if name in ("MANIFEST.sha256", "verify_trust_pack.py"):
                    continue
                actual_paths.add(name)
                files_bytes[name] = zf.read(info)
    except (zipfile.BadZipFile, OSError, UnicodeDecodeError, ValueError) as exc:
        return [f"Failed to read Trust Pack ZIP: {exc}"]

    expected_paths = set(manifest.keys())
    for missing in sorted(expected_paths - actual_paths):
        errors.append(f"Missing manifested file: {missing}")
    for extra in sorted(actual_paths - expected_paths):
        errors.append(f"Unmanifested extra file detected: {extra}")
    for rel in sorted(expected_paths & actual_paths):
        actual_sha = _sha256_bytes(files_bytes[rel])
        if actual_sha != manifest[rel]:
            errors.append(f"SHA-256 mismatch for {rel}: expected {manifest[rel]}, got {actual_sha}")

    errors.extend(_verify_semantic_payloads(files_bytes))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify GoodChoices Trust Pack integrity offline.")
    parser.add_argument("--zip", type=Path, default=None, help="Verify a Trust Pack ZIP directly.")
    args = parser.parse_args(argv)

    errors = verify_zip(args.zip) if args.zip is not None else verify_directory(Path(__file__).resolve().parent)
    if errors:
        print("TRUST PACK VERIFICATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("TRUST PACK VERIFICATION PASS: all SHA-256 digests, CycloneDX SBOM, and legal manifest hashes verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
