#!/usr/bin/env python3
"""Merge two blinded SQLi flow-review JSONL files and summarize agreement.

This tool never reads the separate benchmark answer key. Review inputs must be
completed independently before they are combined.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ASSESSMENTS = ("safe", "vulnerable", "uncertain")
TAXONOMY = {
    "trusted_constant", "parameterized_value", "allowlist_or_validation",
    "sanitizer_or_encoder", "unreachable_source_or_branch", "incomplete_context",
    "retrieval_mismatch", "model_flow_reasoning", "wrong_location", "other",
}


def _read(path: Path) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        ref = row.get("review_ref")
        if not isinstance(ref, str) or not ref:
            raise ValueError(f"{path}:{line_no}: missing review_ref")
        if ref in rows:
            raise ValueError(f"{path}:{line_no}: duplicate review_ref {ref}")
        rows[ref] = row
    return rows


def _category_kappa(pairs: list[tuple[Any, Any]], categories: tuple[Any, ...], *, weighted: bool = False) -> float | None:
    if not pairs:
        return None
    n = len(categories)
    index = {value: i for i, value in enumerate(categories)}
    observed = sum(a == b for a, b in pairs) / len(pairs)
    if weighted:
        observed = 1 - sum(((index[a] - index[b]) / max(n - 1, 1)) ** 2 for a, b in pairs) / len(pairs)
    left = [sum(a == value for a, _ in pairs) / len(pairs) for value in categories]
    right = [sum(b == value for _, b in pairs) / len(pairs) for value in categories]
    expected = 0.0
    for i in range(n):
        for j in range(n):
            weight = 1 - ((i - j) / max(n - 1, 1)) ** 2 if weighted else float(i == j)
            expected += weight * left[i] * right[j]
    return round((observed - expected) / (1 - expected), 4) if expected < 1 else 1.0


def _validated_review(row: dict[str, Any], reviewer: str, allow_incomplete: bool) -> tuple[dict, list[str]]:
    review = row.get("review")
    if not isinstance(review, dict):
        raise ValueError(f"{row['review_ref']}: missing review object for {reviewer}")
    errors = []
    assessment = review.get("assessment")
    if assessment not in ASSESSMENTS:
        errors.append(f"{reviewer}:{row['review_ref']}: assessment must be one of {ASSESSMENTS}")
    if not isinstance(review.get("source_to_sink"), str) or not review["source_to_sink"].strip():
        errors.append(f"{reviewer}:{row['review_ref']}: source_to_sink explanation is required")
    taxonomy = review.get("taxonomy")
    if not isinstance(taxonomy, list) or any(tag not in TAXONOMY for tag in taxonomy):
        errors.append(f"{reviewer}:{row['review_ref']}: taxonomy has invalid tag(s)")
        taxonomy = []
    elif not taxonomy:
        errors.append(f"{reviewer}:{row['review_ref']}: select at least one error taxonomy tag (use 'other' if needed)")
    scores = review.get("context_scores")
    if not isinstance(scores, list):
        errors.append(f"{reviewer}:{row['review_ref']}: context_scores must be a list")
        scores = []
    for item in scores:
        value = item.get("mechanism_relevance") if isinstance(item, dict) else None
        if type(value) is not int or value not in (0, 1, 2, 3):
            errors.append(f"{reviewer}:{row['review_ref']}: context score must be integer 0..3")
    if errors and not allow_incomplete:
        return review, errors
    return review, errors


def merge(left_rows: dict[str, dict], right_rows: dict[str, dict], allow_incomplete: bool = False) -> tuple[list[dict], dict]:
    if set(left_rows) != set(right_rows):
        missing_right = sorted(set(left_rows) - set(right_rows))
        missing_left = sorted(set(right_rows) - set(left_rows))
        raise ValueError(f"review_ref mismatch; missing reviewer_2={missing_right}, missing reviewer_1={missing_left}")

    merged = []
    errors = []
    assessment_pairs = []
    score_pairs = []
    taxonomy_exact = []
    taxonomy_jaccard = []
    context_keys = None
    for ref in sorted(left_rows):
        left, right = left_rows[ref], right_rows[ref]
        for key in ("code", "retrieved_contexts", "language", "review_scale"):
            if left.get(key) != right.get(key):
                raise ValueError(f"{ref}: reviewer packets differ at {key}")
        r1, err1 = _validated_review(left, "reviewer_1", allow_incomplete)
        r2, err2 = _validated_review(right, "reviewer_2", allow_incomplete)
        errors.extend(err1 + err2)

        def keyed_scores(review: dict) -> dict[tuple[str, int], int | None]:
            result = {}
            for item in review.get("context_scores", []):
                if not isinstance(item, dict):
                    continue
                condition, example_index = item.get("condition"), item.get("example_index")
                if not isinstance(condition, str) or type(example_index) is not int:
                    raise ValueError(f"{ref}: context score must include a string condition and integer example_index")
                key = (condition, example_index)
                if key in result:
                    raise ValueError(f"{ref}: duplicate context score row {key}")
                result[key] = item.get("mechanism_relevance")
            return result

        left_scores, right_scores = keyed_scores(r1), keyed_scores(r2)
        if set(left_scores) != set(right_scores):
            raise ValueError(f"{ref}: reviewers scored different retrieved examples")
        expected_keys = {
            (str(context.get("condition", "")), index)
            for context in left.get("retrieved_contexts", [])
            for index, _ in enumerate(context.get("examples", []))
        }
        if set(left_scores) != expected_keys:
            raise ValueError(f"{ref}: context score rows do not cover every retrieved example")
        if context_keys is None:
            context_keys = set(left_scores)
        for key in sorted(left_scores):
            a, b = left_scores[key], right_scores[key]
            if type(a) is int and a in (0, 1, 2, 3) and type(b) is int and b in (0, 1, 2, 3):
                score_pairs.append((a, b))
            else:
                errors.append(f"{ref}:{key}: one or both context scores missing")

        if r1.get("assessment") in ASSESSMENTS and r2.get("assessment") in ASSESSMENTS:
            assessment_pairs.append((r1["assessment"], r2["assessment"]))
        tags1, tags2 = set(r1.get("taxonomy", [])), set(r2.get("taxonomy", []))
        if tags1 or tags2:
            taxonomy_exact.append(tags1 == tags2)
            union = tags1 | tags2
            taxonomy_jaccard.append(len(tags1 & tags2) / len(union) if union else 1.0)
        merged.append({
            "review_ref": ref,
            "language": left.get("language"),
            "code": left.get("code"),
            "retrieved_contexts": left.get("retrieved_contexts"),
            "reviewer_1": r1,
            "reviewer_2": r2,
            "adjudication": {"assessment": "", "taxonomy": [], "notes": ""},
        })

    if errors and not allow_incomplete:
        raise ValueError(f"{len(errors)} incomplete/invalid review field(s); first: {errors[0]}")
    summary = {
        "review_items": len(merged),
        "complete_assessment_pairs": len(assessment_pairs),
        "assessment_exact_agreement": round(sum(a == b for a, b in assessment_pairs) / len(assessment_pairs), 4) if assessment_pairs else None,
        "assessment_cohen_kappa": _category_kappa(assessment_pairs, ASSESSMENTS),
        "complete_context_score_pairs": len(score_pairs),
        "context_score_exact_agreement": round(sum(a == b for a, b in score_pairs) / len(score_pairs), 4) if score_pairs else None,
        "context_score_weighted_kappa_quadratic": _category_kappa(score_pairs, (0, 1, 2, 3), weighted=True),
        "taxonomy_exact_agreement_items": sum(taxonomy_exact),
        "taxonomy_items_compared": len(taxonomy_exact),
        "taxonomy_mean_jaccard": round(sum(taxonomy_jaccard) / len(taxonomy_jaccard), 4) if taxonomy_jaccard else None,
        "missing_or_invalid_fields": errors,
        "answer_key_read": False,
        "note": "Agreement statistics do not replace adjudication or establish retrieval effectiveness.",
    }
    return merged, summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reviewer_1", type=Path)
    parser.add_argument("reviewer_2", type=Path)
    parser.add_argument("--output-jsonl", type=Path, required=True)
    parser.add_argument("--output-summary", type=Path, required=True)
    parser.add_argument("--allow-incomplete", action="store_true", help="write draft merge and agreement counts even if annotations remain incomplete")
    args = parser.parse_args()
    merged, summary = merge(_read(args.reviewer_1), _read(args.reviewer_2), args.allow_incomplete)
    args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    args.output_summary.parent.mkdir(parents=True, exist_ok=True)
    args.output_jsonl.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in merged), encoding="utf-8")
    args.output_summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
