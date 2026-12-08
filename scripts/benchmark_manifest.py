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
PAIR_SUFFIXES = ("_safe", "-safe", "safe", "_vulnerable", "-vulnerable", "vulnerable",
                 "_vuln", "-vuln", "vuln")
HOLDOUT_REVISION = "4291d907b9680ba6018e47151fba2bd4bccca739"
DEV_PAIR_REVISION = "153d988480bbb18bfc736e5415c6618260c56a3f"
DEV_INITIAL_REVISION = "bd1bc746e683c9b1913346b6897df34dbc93bb55"
DEV_PAIR_FILES = {
    "csharp/idor_holdout_safe.cs", "csharp/idor_holdout_vuln.cs",
    "java/path_holdout_safe.java", "java/path_holdout_vuln.java",
    "java/sql_dev_safe.java", "java/sql_dev_vuln.java",
    "javascript/idor_holdout_safe.js", "javascript/idor_holdout_vuln.js",
    "javascript/xss_holdout_safe.js", "javascript/xss_holdout_vuln.js",
    "php/sql_holdout_safe.php", "php/sql_holdout_vuln.php",
    "python/idor_dev_safe.py", "python/idor_dev_vuln.py",
    "python/path_dev_safe.py", "python/path_dev_vuln.py",
}
INITIAL_PROJECT_FILES = {
    "csharp/AccountControllerSafe.cs", "csharp/OrdersController.cs",
    "go/handlers_safe.go", "go/main.go",
    "java/DocumentController.java", "java/ReportControllerSafe.java",
    "javascript/server.js", "javascript/server_safe.js",
    "php/admin.php", "php/profile_safe.php",
    "python/notes_api_safe.py", "python/shop_api.py",
    "ruby/documents_controller.rb", "ruby/folders_controller_safe.rb",
}
HOLDOUT_CWE_METADATA = {
    "CWE-22": {
        "source_kind": "http_file_name_parameter",
        "sink_kind": "filesystem_read_returned_to_response",
        "mitigation": "canonicalized_path_with_root_boundary_check",
    },
    "CWE-78": {
        "source_kind": "http_host_query_parameter",
        "sink_kind": "operating_system_process_execution",
        "mitigation": "host_validation_and_argument_execution_without_shell",
    },
    "CWE-79": {
        "source_kind": "http_name_query_parameter",
        "sink_kind": "html_response_rendering",
        "mitigation": "contextual_template_escaping_or_htmlspecialchars",
    },
    "CWE-89": {
        "source_kind": "http_email_query_parameter",
        "sink_kind": "database_sql_execution",
        "mitigation": "parameterized_query_or_prepared_statement",
    },
    "CWE-639": {
        "source_kind": "user_controlled_object_identifier",
        "sink_kind": "object_lookup_and_response",
        "mitigation": "authenticated_owner_constraint_in_lookup",
    },
}
HOLDOUT_FRAMEWORKS = {
    ("csharp", "CWE-22"): "ASP.NET Core MVC (inferred from IActionResult and route attributes)",
    ("csharp", "CWE-89"): "ASP.NET Core MVC + ADO.NET SqlClient (inferred from SqlCommand)",
    ("go", "CWE-78"): "Go net/http",
    ("go", "CWE-639"): "Go net/http + chi + database/sql (inferred from APIs)",
    ("java", "CWE-22"): "Spring MVC (inferred from @GetMapping)",
    ("java", "CWE-78"): "Spring MVC (inferred from @GetMapping)",
    ("java", "CWE-79"): "Spring MVC + Thymeleaf (inferred from Model/template use)",
    ("java", "CWE-89"): "Spring JDBC (inferred from jdbcTemplate)",
    ("java", "CWE-639"): "Spring MVC + Spring Data style repository (inferred from APIs)",
    ("javascript", "CWE-22"): "Express (inferred from app.get/res.sendFile)",
    ("javascript", "CWE-78"): "Express (inferred from app.get/exec APIs)",
    ("javascript", "CWE-79"): "Express (inferred from app.get/res rendering)",
    ("javascript", "CWE-89"): "Express + SQL client (inferred from db.execute/db.query)",
    ("javascript", "CWE-639"): "Express + ORM (inferred from Document lookup APIs)",
    ("php", "CWE-22"): "PHP built-in filesystem APIs",
    ("php", "CWE-78"): "PHP built-in process APIs",
    ("php", "CWE-79"): "PHP built-in output APIs",
    ("php", "CWE-89"): "PDO",
    ("php", "CWE-639"): "Laravel Eloquent style ORM (inferred from model APIs)",
    ("python", "CWE-22"): "Flask (inferred from request/send_file)",
    ("python", "CWE-78"): "Flask (inferred from request/subprocess)",
    ("python", "CWE-79"): "Flask + Jinja (inferred from render_template)",
    ("python", "CWE-89"): "Flask + DB-API style database client",
    ("python", "CWE-639"): "Flask + DB-API style database client",
    ("ruby", "CWE-79"): "Ruby on Rails + ERB (inferred from controller/render APIs)",
}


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
    lowered = stem.lower()
    bases = [stem[:-len(suffix)] for suffix in PAIR_SUFFIXES if lowered.endswith(suffix)]
    # Also recognize an un-suffixed vulnerable filename paired with e.g. `server_safe.js`.
    bases.append(stem)
    for base in dict.fromkeys(bases):
        siblings = {path.with_name(base + path.suffix).as_posix()}
        siblings.update(path.with_name(base + suffix + path.suffix).as_posix() for suffix in PAIR_SUFFIXES)
        if any(candidate in known_paths and candidate != rel for candidate in siblings):
            return f"pair:{path.parent.as_posix()}/{base}"
    return f"case:{rel}"


def reviewed_holdout_metadata(rel: str, language: str, findings: list[dict], group_id: str) -> dict | None:
    """Curated metadata for the reviewed, synthetic holdout_v2 paired fixtures."""
    if "/holdout_v2/" not in f"/{rel}/":
        return None
    match = re.search(r"_cwe(\d+)_", Path(rel).name, re.I)
    if not match:
        raise ValueError(f"holdout_v2 file has no CWE in its name: {rel}")
    cwe = f"CWE-{int(match.group(1))}"
    if cwe not in HOLDOUT_CWE_METADATA:
        raise ValueError(f"holdout_v2 CWE metadata missing for {rel}: {cwe}")
    if (language, cwe) not in HOLDOUT_FRAMEWORKS:
        raise ValueError(f"holdout_v2 framework metadata missing for {rel}: {language}/{cwe}")
    details = HOLDOUT_CWE_METADATA[cwe]
    record = {
        "framework": HOLDOUT_FRAMEWORKS[(language, cwe)],
        "provenance": "team_authored_synthetic_fixture",
        "source_revision": HOLDOUT_REVISION,
        "license": "MIT (repository license; synthetic fixture)",
        "provenance_reviewed": True,
        "source_group_id": f"synthetic-pair:{group_id}",
        "source_group_verified": True,
        "review_status": "reviewed",
        "review_note": "Source, sink, CWE marker, safe control or vulnerable flow, and pair membership reviewed against fixture text; framework inferred from APIs where noted.",
    }
    if findings:
        if len(findings) != 1 or findings[0]["cwe"] != cwe:
            raise ValueError(f"holdout_v2 fixture markers disagree with its CWE/pair name: {rel}")
        record.update({
            "source_kind": details["source_kind"],
            "sink_kind": details["sink_kind"],
            "mitigation": "none_in_vulnerable_flow",
            "vulnerabilities": [{**findings[0], "source_kind": details["source_kind"],
                                 "sink_kind": details["sink_kind"],
                                 "mitigation": "none_in_vulnerable_flow"}],
        })
    else:
        record.update({
            "source_kind": details["source_kind"],
            "sink_kind": details["sink_kind"],
            "mitigation": details["mitigation"],
            "safe_counterexample": {"cwe": cwe, **details},
        })
    return record


def reviewed_dev_provenance(rel: str, group_id: str) -> dict | None:
    """Record what Git history establishes without claiming unknown upstream origins."""
    if rel in DEV_PAIR_FILES:
        return {
            "provenance": "team_authored_synthetic_fixture_pair",
            "source_revision": DEV_PAIR_REVISION,
            "license": "MIT (repository license; synthetic fixture)",
            "source_group_id": f"synthetic-pair:{group_id}",
            "source_group_verified": True,
            "provenance_reviewed": True,
            "provenance_note": "Added as a vulnerable/safe fixture pair in the recorded team project commit; no external source was used.",
        }
    if rel in INITIAL_PROJECT_FILES:
        return {
            "provenance": "repository_initial_commit; external origin unrecorded",
            "source_revision": DEV_INITIAL_REVISION,
            "license": "MIT (repository license; original source attribution unknown)",
            "source_group_id": "",
            "source_group_verified": False,
            "provenance_reviewed": True,
            "provenance_note": "Git history reaches the initial project commit, whose author is unknown; files contain no upstream URL, source revision, or template identifier.",
        }
    return None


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
        record = {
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
            "provenance_reviewed": False,
            "case_group_id": group_id,
            "source_group_id": f"unverified:{group_id}",
            "source_group_verified": False,
            "review_status": "needs_manual_review",
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "normalized_code_sha256": hashlib.sha256(" ".join(clean.split()).encode("utf-8")).hexdigest(),
        }
        record.update(reviewed_holdout_metadata(rel, detect_language(path), findings, group_id)
                      or reviewed_dev_provenance(rel, group_id) or {})
        records.append(record)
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
        actual_markers = [{"cwe": item.get("cwe"), "lines": item.get("lines")}
                          for item in record["vulnerabilities"]]
        if actual_markers != expected_labels:
            errors.append(f"{rel}: vulnerability metadata does not match source markers")
        if record["expected"] != ("vulnerable" if expected_labels else "safe"):
            errors.append(f"{rel}: expected safe/vulnerable status does not match source markers")
        for finding in record["vulnerabilities"]:
            if record.get("review_status") == "reviewed" and not all(
                    finding.get(key) for key in ("source_kind", "sink_kind", "mitigation")):
                errors.append(f"{rel}: vulnerability metadata lacks reviewed source/sink/mitigation")
        if record.get("expected") == "safe" and record.get("review_status") == "reviewed":
            safe = record.get("safe_counterexample") or {}
            if not all(safe.get(key) for key in ("cwe", "source_kind", "sink_kind", "mitigation")):
                errors.append(f"{rel}: reviewed safe case lacks target CWE/control metadata")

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
    pair_members: dict[str, list[dict]] = defaultdict(list)
    for rel, record in records.items():
        split = record["split"]
        distribution[split][f"files:{record['language']}"] += 1
        distribution[split]["safe_files" if record["expected"] == "safe" else "vulnerable_files"] += 1
        for finding in record["vulnerabilities"]:
            distribution[split][f"cwe:{finding['cwe']}"] += 1
        previous_case_split = case_groups.setdefault(record["case_group_id"], split)
        if record["case_group_id"].startswith("pair:"):
            pair_members[record["case_group_id"]].append(record)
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
    for group, members in sorted(pair_members.items()):
        if len(members) != 2 or {member["expected"] for member in members} != {"safe", "vulnerable"}:
            errors.append(f"pair group {group}: expected exactly one safe and one vulnerable fixture")
            continue
        safe = next(member for member in members if member["expected"] == "safe")
        vulnerable = next(member for member in members if member["expected"] == "vulnerable")
        cwes = {item["cwe"] for item in vulnerable["vulnerabilities"]}
        target_cwe = (safe.get("safe_counterexample") or {}).get("cwe")
        if target_cwe and cwes != {target_cwe}:
            errors.append(f"pair group {group}: safe target CWE {target_cwe} != vulnerable labels {sorted(cwes)}")
    unreviewed = [r for r in records.values() if r.get("review_status") != "reviewed"]
    if unreviewed:
        warnings.append(f"{len(unreviewed)} of {len(records)} cases still need code-flow metadata review")
    provenance_unreviewed = [r for r in records.values() if not r.get("provenance_reviewed", False)]
    if provenance_unreviewed:
        warnings.append(f"{len(provenance_unreviewed)} of {len(records)} cases still need provenance review")
    unverified_sources = [r for r in records.values() if not r["source_group_verified"]]
    if unverified_sources:
        warnings.append(f"{len(unverified_sources)} cases lack verified source groups; source-level split isolation remains incomplete")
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
