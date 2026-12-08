"""Score adjudicated code-level relevance labels against retrieval rankings.

The candidate set is a pooled top-5 union, so reported hit rates and nDCG are
pool-based diagnostics, not corpus-wide recall estimates.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

METHODS = ("dense", "bm25", "hybrid_bm25_4x")
KS = (1, 3, 5)


def _dcg(gains: list[int]) -> float:
    return sum((2**gain - 1) / math.log2(rank + 1) for rank, gain in enumerate(gains, 1))


def _query_metrics(row: dict, method: str) -> dict:
    candidates = sorted(
        (candidate for candidate in row["candidates"] if candidate["ranks"].get(method) is not None),
        key=lambda candidate: candidate["ranks"][method],
    )
    ratings = [candidate.get("adjudicated_mechanism_relevance") for candidate in candidates]
    positive = [rating is not None and rating >= 2 for rating in ratings]
    first = next((rank for rank, is_relevant in enumerate(positive, 1) if is_relevant), None)
    graded = [int(rating or 0) for rating in ratings]
    ideal = sorted(graded, reverse=True)
    out = {
        "has_relevant_in_pool": any(rating is not None and rating >= 2 for rating in ratings),
        "reciprocal_rank": 1 / first if first else 0.0,
        "ndcg": _dcg(graded) / _dcg(ideal) if _dcg(ideal) else 0.0,
    }
    for k in KS:
        out[f"hit@{k}"] = int(any(positive[:k]))
        out[f"kind_matched_relevant_hit@{k}"] = int(any(
                positive[i] and candidates[i].get("adjudicated_kind_match") is True
                for i in range(min(k, len(candidates)))
            ))
    return out


def _summarize(rows: list[dict]) -> dict:
    if not rows:
        return {"queries": 0}
    metrics = {key: round(sum(row[key] for row in rows) / len(rows), 4)
               for key in ("reciprocal_rank", "ndcg", "hit@1", "hit@3", "hit@5",
                           "kind_matched_relevant_hit@1", "kind_matched_relevant_hit@3",
                           "kind_matched_relevant_hit@5")}
    return {"queries": len(rows), **metrics}


def _cohen_kappa(rows: list[dict]) -> float | None:
    pairs = []
    for row in rows:
        for candidate in row["candidates"]:
            reviews = candidate.get("reviews", {})
            left = reviews.get("reviewer_1", {}).get("mechanism_relevance")
            right = reviews.get("reviewer_2", {}).get("mechanism_relevance")
            if left is not None and right is not None:
                pairs.append((left, right))
    if not pairs:
        return None
    observed = sum(left == right for left, right in pairs) / len(pairs)
    categories = range(4)
    left_dist = {category: sum(left == category for left, _ in pairs) / len(pairs) for category in categories}
    right_dist = {category: sum(right == category for _, right in pairs) / len(pairs) for category in categories}
    expected = sum(left_dist[category] * right_dist[category] for category in categories)
    return round((observed - expected) / (1 - expected), 4) if expected < 1 else 1.0


def score(rows: list[dict], allow_incomplete: bool = False) -> dict:
    missing = []
    for row in rows:
        for candidate in row["candidates"]:
            rating = candidate.get("adjudicated_mechanism_relevance")
            if type(rating) is not int or rating not in (0, 1, 2, 3):
                missing.append((row["query_id"], candidate["candidate_id"]))
            if type(candidate.get("adjudicated_kind_match")) is not bool:
                missing.append((row["query_id"], candidate["candidate_id"]))
    if missing and not allow_incomplete:
        raise ValueError(f"{len(missing)} candidates still need adjudicated labels")

    report = {
        "queries": len(rows),
        "candidate_judgements": sum(len(row["candidates"]) for row in rows),
        "missing_label_fields": len(missing),
        "relevance_threshold": 2,
        "metrics_scope": "pooled union of each method's top-5 results; not corpus-wide recall",
        "reviewer_agreement_cohen_kappa": _cohen_kappa(rows),
        "by_method": {},
    }
    for method in METHODS:
        per_query = [(row, _query_metrics(row, method)) for row in rows]
        method_report = _summarize([metrics for _, metrics in per_query])
        for dimension in ("query_cwe", "query_language", "expected_kind"):
            groups: dict[str, list[dict]] = defaultdict(list)
            for row, metrics in per_query:
                groups[str(row.get(dimension, "unknown"))].append(metrics)
            method_report[f"by_{dimension}"] = {
                name: _summarize(group) for name, group in sorted(groups.items())
            }
        report["by_method"][method] = method_report
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("judgements", help="code-free JSONL sheet with adjudicated labels")
    parser.add_argument("--output", help="optional JSON report path")
    parser.add_argument("--allow-incomplete", action="store_true", help="score draft labels; missing labels count as zero")
    args = parser.parse_args()
    rows = [json.loads(line) for line in Path(args.judgements).read_text(encoding="utf-8").splitlines() if line.strip()]
    report = score(rows, allow_incomplete=args.allow_incomplete)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
