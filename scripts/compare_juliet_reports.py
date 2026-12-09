"""Compare a matched pair of Juliet Java benchmark JSON reports by template group."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.cwe_groups import same_family


MATCH_FIELDS = (
    "model", "embed_model", "dataset", "dataset_sha256", "manifest_sha256",
    "split_assignments_sha256", "config_sha256", "split", "files",
)


def read_report(path: Path) -> dict:
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("metrics"), dict):
        raise ValueError(f"not a Juliet benchmark report: {path}")
    return report


def _case_stats(case: dict) -> dict[str, int]:
    findings = case.get("findings") or []
    expected = case.get("expected")
    matched = sum(same_family(str(item.get("cwe", "")), "CWE-89") for item in findings)
    if expected == "safe":
        return {"tp": 0, "fp": len(findings), "fn": 0,
                "safe_files": 1, "safe_file_fp": int(bool(findings))}
    if expected == "vulnerable":
        return {"tp": int(bool(matched)), "fp": len(findings) - matched, "fn": int(not matched),
                "safe_files": 0, "safe_file_fp": 0}
    raise ValueError(f"unknown expected label: {expected!r}")


def _sum_stats(cases: dict[str, dict]) -> dict[str, int]:
    totals = {key: 0 for key in ("tp", "fp", "fn", "safe_files", "safe_file_fp")}
    for case in cases.values():
        stats = _case_stats(case)
        for key, value in stats.items():
            totals[key] += value
    return totals


def _per_group(report: dict) -> dict[str, dict[str, int]]:
    groups: dict[str, dict[str, dict]] = {}
    for case_id, case in report["metrics"]["files"].items():
        group = case.get("template_group")
        if not group:
            raise ValueError(f"case {case_id} has no template_group")
        groups.setdefault(group, {})[case_id] = case
    return {group: _sum_stats(cases) for group, cases in groups.items()}


def _summary(metrics: dict) -> dict:
    return {key: value for key, value in metrics.items() if key != "files"}


def _prediction_signature(case: dict) -> list[tuple]:
    return sorted((str(item.get("cwe", "")), item.get("line") or -1, item.get("end_line") or -1,
                   str(item.get("code", ""))) for item in (case.get("findings") or []))


def _predictions(case: dict) -> list[dict]:
    return [{key: item.get(key) for key in ("cwe", "line", "end_line", "code")}
            for item in (case.get("findings") or [])]


def compare(no_rag: dict, rag: dict) -> dict:
    if no_rag.get("condition") != "no-rag" or rag.get("condition") != "rag":
        raise ValueError("expected --no-rag report followed by --rag report")
    for field in MATCH_FIELDS:
        if no_rag.get(field) != rag.get(field):
            raise ValueError(f"reports are not paired: {field} differs")
    for report in (no_rag, rag):
        if report.get("errors"):
            raise ValueError(f"{report.get('condition')} report contains scan errors")

    no_cases = no_rag["metrics"].get("files", {})
    rag_cases = rag["metrics"].get("files", {})
    if not no_cases or no_cases.keys() != rag_cases.keys():
        raise ValueError("case IDs differ or are missing")

    no_groups = _per_group(no_rag)
    rag_groups = _per_group(rag)
    if no_groups.keys() != rag_groups.keys():
        raise ValueError("template group sets differ")

    group_delta = {}
    for group in sorted(no_groups):
        group_delta[group] = {
            key: rag_groups[group][key] - no_groups[group][key]
            for key in no_groups[group]
        }

    changed = []
    for case_id in sorted(no_cases):
        left, right = no_cases[case_id], rag_cases[case_id]
        left_state = _case_stats(left)
        right_state = _case_stats(right)
        if left_state != right_state or _prediction_signature(left) != _prediction_signature(right):
            changed.append({
                "case_id": case_id,
                "template_group": left.get("template_group"),
                "expected": left.get("expected"),
                "no_rag": left_state,
                "rag": right_state,
                "no_rag_predictions": _predictions(left),
                "rag_predictions": _predictions(right),
            })

    return {
        "model": no_rag.get("model"),
        "dataset": no_rag.get("dataset"),
        "dataset_sha256": no_rag.get("dataset_sha256"),
        "manifest_sha256": no_rag.get("manifest_sha256"),
        "config_sha256": no_rag.get("config_sha256"),
        "files": no_rag.get("files"),
        "template_groups": len(no_groups),
        "no_rag": _summary(no_rag["metrics"]),
        "rag": _summary(rag["metrics"]),
        "delta_rag_minus_no_rag": {
            key: rag["metrics"][key] - no_rag["metrics"][key]
            for key in ("tp", "fp", "fn", "safe_file_fp")
        },
        "per_template_group_delta": group_delta,
        "changed_cases": changed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("no_rag", type=Path, help="completed no-rag JSON report")
    parser.add_argument("rag", type=Path, help="completed rag JSON report")
    args = parser.parse_args()
    try:
        result = compare(read_report(args.no_rag), read_report(args.rag))
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
