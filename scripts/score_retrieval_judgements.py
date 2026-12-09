"""Score adjudicated code-level relevance labels against retrieval rankings.

The candidate set is a pooled top-5 union, so reported hit rates and nDCG are
pool-based diagnostics, not corpus-wide recall estimates. Complete sheets also
receive exploratory case-group-clustered bootstrap intervals; they are not
repository-level generalization intervals.
"""
from __future__ import annotations

import argparse
import json
import math
import random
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


def _kappa(pairs: list[tuple], categories: tuple, weight: str | None = None) -> float | None:
    if not pairs:
        return None
    observed_disagreement = 0.0
    left_counts = {category: 0 for category in categories}
    right_counts = {category: 0 for category in categories}
    for left, right in pairs:
        if left not in left_counts or right not in right_counts:
            continue
        left_counts[left] += 1
        right_counts[right] += 1
        distance = abs(categories.index(left) - categories.index(right))
        if weight == "linear":
            cost = distance / max(len(categories) - 1, 1)
        elif weight == "quadratic":
            cost = (distance / max(len(categories) - 1, 1)) ** 2
        else:
            cost = float(left != right)
        observed_disagreement += cost
    n = sum(left_counts.values())
    if not n:
        return None
    observed_disagreement /= n
    expected_disagreement = 0.0
    for left in categories:
        for right in categories:
            distance = abs(categories.index(left) - categories.index(right))
            if weight == "linear":
                cost = distance / max(len(categories) - 1, 1)
            elif weight == "quadratic":
                cost = (distance / max(len(categories) - 1, 1)) ** 2
            else:
                cost = float(left != right)
            expected_disagreement += (left_counts[left] / n) * (right_counts[right] / n) * cost
    if expected_disagreement == 0:
        return 1.0 if observed_disagreement == 0 else None
    return round(1 - observed_disagreement / expected_disagreement, 4)


def _reviewer_agreement(rows: list[dict]) -> dict:
    relevance_pairs, kind_pairs = [], []
    for row in rows:
        for candidate in row["candidates"]:
            reviews = candidate.get("reviews", {})
            left = reviews.get("reviewer_1", {}).get("mechanism_relevance")
            right = reviews.get("reviewer_2", {}).get("mechanism_relevance")
            if type(left) is int and left in range(4) and type(right) is int and right in range(4):
                relevance_pairs.append((left, right))
            left_kind = reviews.get("reviewer_1", {}).get("kind_match")
            right_kind = reviews.get("reviewer_2", {}).get("kind_match")
            if type(left_kind) is bool and type(right_kind) is bool:
                kind_pairs.append((left_kind, right_kind))
    relevance = {
        "pairs": len(relevance_pairs),
        "unweighted_cohen_kappa": _kappa(relevance_pairs, (0, 1, 2, 3)),
        "linear_weighted_cohen_kappa": _kappa(relevance_pairs, (0, 1, 2, 3), "linear"),
        "quadratic_weighted_cohen_kappa": _kappa(relevance_pairs, (0, 1, 2, 3), "quadratic"),
    }
    kind = {"pairs": len(kind_pairs), "cohen_kappa": _kappa(kind_pairs, (False, True))}
    return {"mechanism_relevance": relevance, "kind_match": kind}


def _cluster_bootstrap_differences(rows: list[dict], per_query: dict[str, list[dict]],
                                   repetitions: int = 2000, seed: int = 42) -> dict:
    clusters: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        flow = row.get("query_flow") or {}
        cluster = str(flow.get("case_group_id") or row["query_id"])
        clusters[cluster].append(index)
    names = sorted(clusters)
    summary = {"unit": "case_group_id (query_id fallback)", "groups": len(names),
               "group_sizes": {name: len(clusters[name]) for name in names},
               "repetitions": repetitions, "seed": seed,
               "note": "Exploratory cluster bootstrap over fixture groups; it is not a repository-level generalization interval."}
    if len(names) < 2:
        summary["comparisons"] = {}
        return summary

    comparisons = (("bm25", "dense"), ("hybrid_bm25_4x", "bm25"), ("hybrid_bm25_4x", "dense"))
    metrics = ("hit@1", "hit@3", "hit@5", "ndcg")
    rng = random.Random(seed)
    out = {}
    for left_method, right_method in comparisons:
        by_metric = {}
        for metric in metrics:
            diffs = [per_query[left_method][i][metric] - per_query[right_method][i][metric]
                     for i in range(len(rows))]
            point = sum(diffs) / max(len(diffs), 1)
            samples = []
            for _ in range(repetitions):
                selected = [names[rng.randrange(len(names))] for _ in names]
                indexes = [index for group in selected for index in clusters[group]]
                samples.append(sum(diffs[index] for index in indexes) / max(len(indexes), 1))
            samples.sort()
            low = samples[int(0.025 * repetitions)]
            high = samples[min(int(0.975 * repetitions), repetitions - 1)]
            by_metric[metric] = {"mean_difference": round(point, 4),
                                 "cluster_bootstrap_95pct_interval": [round(low, 4), round(high, 4)]}
        out[f"{left_method}_minus_{right_method}"] = by_metric
    summary["comparisons"] = out
    return summary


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

    per_query = {method: [_query_metrics(row, method) for row in rows] for method in METHODS}
    reviewer_agreement = _reviewer_agreement(rows)
    report = {
        "queries": len(rows),
        "candidate_judgements": sum(len(row["candidates"]) for row in rows),
        "missing_label_fields": len(missing),
        "relevance_threshold": 2,
        "metrics_scope": "pooled union of each method's top-5 results; not corpus-wide recall",
        "reviewer_agreement": reviewer_agreement,
        "reviewer_agreement_cohen_kappa": reviewer_agreement["mechanism_relevance"]["unweighted_cohen_kappa"],
        "by_method": {},
    }
    for method in METHODS:
        method_rows = [(row, metrics) for row, metrics in zip(rows, per_query[method])]
        method_report = _summarize([metrics for _, metrics in method_rows])
        for dimension in ("query_cwe", "query_language", "expected_kind"):
            groups: dict[str, list[dict]] = defaultdict(list)
            for row, metrics in method_rows:
                groups[str(row.get(dimension, "unknown"))].append(metrics)
            method_report[f"by_{dimension}"] = {
                name: _summarize(group) for name, group in sorted(groups.items())
            }
        report["by_method"][method] = method_report
    if not missing:
        report["cluster_bootstrap_method_differences"] = _cluster_bootstrap_differences(rows, per_query)
    else:
        report["cluster_bootstrap_method_differences"] = {
            "status": "withheld_until_all_adjudicated_labels_are_present",
            "groups": len({str((row.get("query_flow") or {}).get("case_group_id") or row["query_id"]) for row in rows}),
        }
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
