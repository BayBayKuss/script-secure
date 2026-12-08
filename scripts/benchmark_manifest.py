"""Generate and validate benchmark provenance metadata and split isolation.

Run from the repository root:
    python scripts/benchmark_manifest.py generate
    python scripts/benchmark_manifest.py validate

The generator deliberately leaves provenance, framework, source/sink, and mitigation review
fields marked as unreviewed when the repository does not contain authoritative metadata.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.config import load_config, resolve
from vulnscan.languages import detect_language
from vulnscan.markers import strip_markers

MANIFEST = Path("benchmark/manifest.jsonl")
SPLITS = Path("benchmark/splits.json")
SAFE_SUFFIX = re.compile(r"(?:[_-](?:safe|vuln|vulnerable)|(?:Safe|Vuln|Vulnerable))$", re.I)


def labels_for(text: str) -> list[dict]:
    """Match evaluate.build_cases' rule for joining nearby markers of the same CWE."""
    _, marks = strip_markers(text)
    labels: list[dict] = []
    for line, cwes in marks:
        for cwe in cwes:
            previous = next((item for item in reversed(labels) if item["cwe"] == cwe), None)
            if previous and line - previous["lines"][-1] <= 8:
                previous["lines"].append(line)
            else:
                labels.append({"cwe": cwe, "lines": [line]})
    return labels


def case_group(rel: str, known_paths: set[str]) -> str:
    path = Path(rel)
    stem = path.stem
    normalized = SAFE_SUFFIX.sub("", stem)
    if normalized != stem:
        sibling = path.with_name(normalized + path.suffix)
        if sibling.as_posix() in known_paths:
            return f"pair:{path.parent.as_posix()}/{normalized}"
    return f"case:{rel}"


def generate() -> list[dict]:
    cfg = load_config()
    src = resolve(cfg["bench"]["src_dir"])
    split_data = json.loads(resolve("benchmark/splits.json").read_text(encoding="utf-8"))
    split_by_path = {path: split for split, paths in split_data.items() for path in paths}
    files = sorted(p for p in src.rglob("*") if p.is_file() and detect_language(p))
    rels = {p.relative_to(src).as_posix() for p in files}
    unknown = set(split_by_path) - rels
    if unknown:
        raise ValueError(f"split manifest has paths absent from benchmark/src: {sorted(unknown)}")

    records = []
    for path in files:
        rel = path.relative_to(src).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings = labels_for(raw)
        clean, _ = strip_markers(raw)
        group_id = case_group(rel, rels)
        is_v2 = "/holdout_v2/" in f"/{rel}/"
        records.append({
            "schema_version": 1,
            "case_id": rel,
            "path": rel,
            "split": split_by_path.get(rel, "unassigned"),
            "language": detect_language(path),
            "framework": "unreviewed",
            "expected": "vulnerable" if findings else "safe",
            "vulnerabilities": findings,
            "source_kind": "unreviewed",
            "sink_kind": "unreviewed",
            "mitigation": "unreviewed" if not findings else "not_applicable_or_unreviewed",
            "provenance": "team_authored_synthetic_fixture" if is_v2 else "local_fixture_origin_unverified",
            "source_url": "",
            "source_revision": "",
            "license": "repository-MIT; contributor/source attribution requires review" if is_v2 else "unverified",
            "case_group_id": group_id,
            "source_group_id": f"unverified:{group_id}",
            "source_group_verified": False,
            "review_status": "needs_manual_review",
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "normalized_code_sha256": hashlib.sha256(" ".join(clean.split()).encode("utf-8")).hexdigest(),
        })
    return records


def write_manifest(records: list[dict]) -> None:
    path = resolve(MANIFEST)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in records),
                    encoding="utf-8")


def validate() -> tuple[list[str], list[str], dict]:
    cfg = load_config()
    src = resolve(cfg["bench"]["src_dir"])
    split_data = json.loads(resolve(SPLITS).read_text(encoding="utf-8"))
    split_by_path = {path: split for split, paths in split_data.items() for path in paths}
    errors: list[str] = []
    warnings: list[str] = []
    records: dict[str, dict] = {}
    for number, line in enumerate(resolve(MANIFEST).read_text(encoding="utf-8").splitlines(), 1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"manifest line {number}: invalid JSON: {exc}")
            continue
        rel = record.get("path")
        if not rel or rel in records:
            errors.append(f"manifest line {number}: missing or duplicate path {rel!r}")
            continue
        records[rel] = record
        required = {"case_id", "path", "split", "language", "framework", "expected", "vulnerabilities",
                    "source_kind", "sink_kind", "mitigation", "provenance", "source_url", "source_revision",
                    "license", "case_group_id", "source_group_id", "source_group_verified", "review_status",
                    "sha256", "normalized_code_sha256"}
        missing = required - record.keys()
        if missing:
            errors.append(f"{rel}: missing keys {sorted(missing)}")
            continue
        path = src / rel
        if not path.is_file():
            errors.append(f"{rel}: source file missing")
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        clean, _ = strip_markers(raw)
        if record["sha256"] != hashlib.sha256(raw.encode("utf-8")).hexdigest():
            errors.append(f"{rel}: source content hash is stale")
        if record["normalized_code_sha256"] != hashlib.sha256(" ".join(clean.split()).encode("utf-8")).hexdigest():
            errors.append(f"{rel}: normalized code hash is stale")
        expected_split = split_by_path.get(rel, "unassigned")
        if record["split"] != expected_split:
            errors.append(f"{rel}: manifest split {record['split']!r} != splits.json {expected_split!r}")
        if record["language"] != detect_language(path):
            errors.append(f"{rel}: language metadata does not match extension")
        expected_labels = labels_for(raw)
        if record["vulnerabilities"] != expected_labels:
            errors.append(f"{rel}: vulnerability metadata does not match source markers")
        if record["expected"] != ("vulnerable" if expected_labels else "safe"):
            errors.append(f"{rel}: expected safe/vulnerable status does not match source markers")

    source_files = {p.relative_to(src).as_posix() for p in src.rglob("*")
                    if p.is_file() and detect_language(p)}
    for rel in sorted(source_files - records.keys()):
        errors.append(f"{rel}: missing manifest record")
    for rel in sorted(records.keys() - source_files):
        errors.append(f"{rel}: manifest path not present in benchmark source")

    verified_groups: dict[str, str] = {}
    case_groups: dict[str, str] = {}
    hashes: dict[str, str] = {}
    normalized_hashes: dict[str, str] = {}
    duplicate_groups = []
    duplicates = []
    distribution = defaultdict(Counter)
    for rel, record in records.items():
        split = record["split"]
        distribution[split][f"files:{record['language']}"] += 1
        distribution[split]["safe_files" if record["expected"] == "safe" else "vulnerable_files"] += 1
        for finding in record["vulnerabilities"]:
            distribution[split][f"cwe:{finding['cwe']}"] += 1
        previous_case_split = case_groups.setdefault(record["case_group_id"], split)
        if previous_case_split != split:
            duplicate_groups.append(f"case group {record['case_group_id']}: {previous_case_split} vs {split}")
        if record["source_group_verified"]:
            previous = verified_groups.setdefault(record["source_group_id"], split)
            if previous != split:
                duplicate_groups.append(f"{record['source_group_id']}: {previous} vs {split}")
        previous_hash = hashes.setdefault(record["sha256"], split)
        if previous_hash != split:
            duplicates.append(f"{rel}: exact-content duplicate across {previous_hash}/{split}")
        previous_normalized = normalized_hashes.setdefault(record["normalized_code_sha256"], split)
        if previous_normalized != split:
            duplicates.append(f"{rel}: normalized-code duplicate across {previous_normalized}/{split}")
    errors.extend(f"group crosses splits: {item}" for item in duplicate_groups)
    errors.extend(duplicates)
    unreviewed = [r for r in records.values() if r.get("review_status") != "reviewed"]
    if unreviewed:
        warnings.append(f"{len(unreviewed)} of {len(records)} cases still need manual metadata/provenance review")
    if records and all(not r["source_group_verified"] for r in records.values()):
        warnings.append("no upstream source groups are verified; current split isolation is only file/pair-level")
    return errors, warnings, {k: dict(v) for k, v in distribution.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "validate"))
    args = parser.parse_args()
    if args.action == "generate":
        records = generate()
        write_manifest(records)
        print(f"wrote {len(records)} records to {MANIFEST}")
        return 0
    errors, warnings, distribution = validate()
    for split, counts in sorted(distribution.items()):
        print(f"{split}: {json.dumps(counts, sort_keys=True)}")
    for warning in warnings:
        print(f"WARN: {warning}")
    for error in errors:
        print(f"ERROR: {error}")
    if not errors:
        print("manifest/schema/marker/hash/split checks passed")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
