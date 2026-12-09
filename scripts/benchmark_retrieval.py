"""Evaluate code-example retrieval against the repository's line-level CWE labels.

This is a retrieval-only experiment: it does not call the analysis LLM. It measures whether
the indexed examples for a vulnerable code window contain an example in the same CWE family.
Run from the repository root after `build` and `ingest`:

    python scripts/benchmark_retrieval.py --config config.toml
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.config import load_config, resolve
from vulnscan.cwe_groups import same_family
from vulnscan.evaluate import build_cases, select_split
from vulnscan.languages import family
from vulnscan.markers import strip_markers
from vulnscan.retriever import Retriever, rrf
from vulnscan.store import VectorStore


EXCLUSION_VIEWS = ("none", "self", "pair", "source-group", "all")


def load_queries(cfg: dict, include_safe: bool = False) -> list[dict]:
    labels = json.loads(resolve(cfg["bench"]["labels"]).read_text(encoding="utf-8"))
    root = resolve(cfg["bench"]["cases_dir"])
    manifest_path = resolve("benchmark/manifest.jsonl")
    manifest = [json.loads(line) for line in manifest_path.read_text(encoding="utf-8").splitlines()]
    by_path = {record["path"]: record for record in manifest}

    def provenance(record: dict, text: str) -> dict:
        return {
            "case_group_id": record.get("case_group_id", ""),
            "pair_id": record.get("case_group_id", ""),
            "source_group_id": record.get("source_group_id", ""),
            "source_group_verified": bool(record.get("source_group_verified", False)),
            "normalized_code_sha256": hashlib.sha256(" ".join(text.split()).encode("utf-8")).hexdigest(),
        }

    queries = []
    for rel, findings in labels.items():
        path = root / rel
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        lang = family(rel.split("/", 1)[0])
        record = by_path.get(rel, {})
        for finding in findings:
            vulnerable_lines = finding["lines"]
            center = vulnerable_lines[0]
            start, end = max(1, center - 6), min(len(lines), center + 6)
            snippet = "\n".join(lines[start - 1:end])
            queries.append({"file": rel, "language": lang, "cwe": finding["cwe"],
                            "expected_kind": "vulnerable", "lines": vulnerable_lines, "text": snippet,
                            **provenance(record, snippet)})
    if include_safe:
        source_root = resolve(cfg["bench"]["src_dir"])
        vulnerable_cwes_by_group = {}
        for record in manifest:
            if record.get("expected") == "vulnerable":
                vulnerable_cwes_by_group[record["case_group_id"]] = [
                    item["cwe"] for item in record.get("vulnerabilities", [])]
        for record in manifest:
            if record.get("expected") != "safe":
                continue
            rel = record["path"]
            path = source_root / rel
            clean, _ = strip_markers(path.read_text(encoding="utf-8", errors="replace"))
            paired_cwes = vulnerable_cwes_by_group.get(record.get("case_group_id"), [])
            safe_records = record.get("safe_counterexamples") or [record.get("safe_counterexample") or {}]
            cwes = [safe.get("cwe") for safe in safe_records if safe.get("cwe")]
            if not cwes and len(paired_cwes) == 1:
                cwes = paired_cwes
            # Safe fixtures are short paired examples; use their complete source so the
            # protected source-to-sink flow is present in the retrieval query.
            for cwe in cwes:
                text = clean[:3500]
                queries.append({"file": rel, "language": family(record["language"]), "cwe": cwe,
                                "expected_kind": "safe", "lines": [], "text": text,
                                **provenance(record, text)})
    return queries


def evaluate(ranked: list[list[dict]], queries: list[dict], ks=(1, 3, 5)) -> dict:
    out = {f"recall@{k}": 0 for k in ks}
    out.update({f"exact_cwe_recall@{k}": 0 for k in ks})
    out.update({f"target_kind_recall@{k}": 0 for k in ks})
    reciprocal_ranks = []
    for query, hits in zip(queries, ranked):
        def family_match(hit: dict) -> bool:
            return same_family(hit["metadata"].get("cwe", ""), query["cwe"])

        def exact_match(hit: dict) -> bool:
            return hit["metadata"].get("cwe", "") == query["cwe"]

        def kind_match(hit: dict) -> bool:
            return family_match(hit) and hit["metadata"].get("example_kind") == query.get("expected_kind", "vulnerable")

        first = next((i for i, hit in enumerate(hits, 1) if family_match(hit)), None)
        reciprocal_ranks.append(1 / first if first else 0.0)
        for k in ks:
            selected = hits[:k]
            out[f"recall@{k}"] += int(any(family_match(hit) for hit in selected))
            out[f"exact_cwe_recall@{k}"] += int(any(exact_match(hit) for hit in selected))
            out[f"target_kind_recall@{k}"] += int(any(kind_match(hit) for hit in selected))
    n = max(len(queries), 1)
    out = {key: round(value / n, 3) for key, value in out.items()}
    out["mrr"] = round(sum(reciprocal_ranks) / n, 3)
    out["queries"] = len(queries)
    return out


def evaluate_by(ranked: list[list[dict]], queries: list[dict], field: str) -> dict:
    groups: dict[str, list[int]] = {}
    for index, query in enumerate(queries):
        groups.setdefault(str(query.get(field, "unknown")), []).append(index)
    return {name: evaluate([ranked[i] for i in indexes], [queries[i] for i in indexes])
            for name, indexes in sorted(groups.items())}


def _exclusion_reason(hit: dict, query: dict, view: str) -> str | None:
    meta = hit.get("metadata") or {}
    if view in ("self", "all") and query.get("normalized_code_sha256") \
            and meta.get("normalized_code_sha256") == query["normalized_code_sha256"]:
        return "self"
    if view in ("pair", "all") and query.get("pair_id") \
            and meta.get("pair_id") == query["pair_id"]:
        return "pair"
    if (view in ("source-group", "all")
            and query.get("source_group_verified") is True
            and meta.get("source_group_verified") is True
            and query.get("source_group_id")
            and meta.get("source_group_id") == query["source_group_id"]):
        return "source_group"
    return None


def exclude_ranked(ranked: list[list[dict]], queries: list[dict], view: str) -> tuple[list[list[dict]], dict]:
    filtered, summary = [], {"self": 0, "pair": 0, "source_group": 0, "queries_with_exclusions": 0}
    for query, hits in zip(queries, ranked):
        kept, reasons = [], set()
        for hit in hits:
            reason = _exclusion_reason(hit, query, view)
            if reason:
                summary[reason] += 1
                reasons.add(reason)
            else:
                kept.append(hit)
        summary["queries_with_exclusions"] += bool(reasons)
        filtered.append(kept)
    return filtered, summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="config TOML path")
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--split", choices=["dev", "holdout", "all"], default="all")
    parser.add_argument("--include-safe-pairs", action="store_true",
                        help="include reviewed safe fixtures from benchmark/manifest.jsonl")
    parser.add_argument("--exclusion-view", choices=EXCLUSION_VIEWS, default="none",
                        help="compare a ranked view after exact self, pair, or verified source-group exclusions")
    parser.add_argument("--output", help="optional JSON output path")
    args = parser.parse_args()

    cfg = load_config(args.config)
    labels = select_split(cfg, build_cases(cfg), args.split)
    retriever = Retriever.from_config(cfg)
    retriever.check_ready()
    queries = load_queries(cfg, include_safe=args.include_safe_pairs)
    if args.split != "all":
        selected = set(labels)
        queries = [query for query in queries if query["file"] in selected]
    if not queries:
        raise SystemExit("No labeled vulnerable snippets found; run `python -m vulnscan build` first.")

    started = time.perf_counter()
    embed_started = time.perf_counter()
    vectors = retriever._embed("code_examples", [query["text"] for query in queries])
    embedding_seconds = round(time.perf_counter() - embed_started, 2)
    store = retriever.store
    dense, lexical, hybrid, hybrid_bm25_2x, hybrid_bm25_4x = [], [], [], [], []
    dense_pool, lexical_pool = [], []
    search_started = time.perf_counter()
    candidate_pool = store.count("code_examples") if args.exclusion_view != "none" else args.top_k
    index_rows = []
    if args.exclusion_view != "none":
        raw = store._collection("code_examples").get(include=["metadatas"])
        index_rows = raw.get("metadatas", [])
        needed = {
            "self": ("normalized_code_sha256",),
            "pair": ("pair_id",),
            "source-group": ("source_group_id", "source_group_verified"),
            "all": ("normalized_code_sha256", "pair_id", "source_group_id", "source_group_verified"),
        }[args.exclusion_view]
        if any(not isinstance(meta, dict) or any(field not in meta for field in needed) for meta in index_rows):
            raise SystemExit("Index lacks leakage metadata; re-run `build` and `ingest --only code_examples` before using --exclusion-view.")

    for query, vector in zip(queries, vectors):
        where = {"language": query["language"]}
        dense_hits = store.query("code_examples", vector, candidate_pool, where=where,
                                 include_documents=args.exclusion_view == "none")
        lexical_hits = store.bm25("code_examples", query["text"], candidate_pool, where=where)
        dense_pool.append(dense_hits)
        lexical_pool.append(lexical_hits)
        dense_top = dense_hits[:args.top_k]
        lexical_top = lexical_hits[:args.top_k]
        dense.append(dense_top)
        lexical.append(lexical_top)
        hybrid.append(rrf([dense_top, lexical_top]))
        hybrid_bm25_2x.append(rrf([dense_top, lexical_top], weights=[1.0, 2.0]))
        hybrid_bm25_4x.append(rrf([dense_top, lexical_top], weights=[1.0, 4.0]))

    search_seconds = round(time.perf_counter() - search_started, 2)
    elapsed = round(time.perf_counter() - started, 2)
    report_rankings = {
        "dense": dense,
        "bm25": lexical,
        "hybrid_rrf": hybrid,
        "hybrid_bm25_2x": hybrid_bm25_2x,
        "hybrid_bm25_4x": hybrid_bm25_4x,
    }
    report = {
        "embed_model": retriever.model,
        "top_k": args.top_k,
        "exclusion_view": args.exclusion_view,
        "seconds": elapsed,
        "embedding_seconds": embedding_seconds,
        "search_seconds": search_seconds,
        **{name: evaluate(ranked, queries) for name, ranked in report_rankings.items()},
        "by_language_hybrid_bm25_4x": evaluate_by(hybrid_bm25_4x, queries, "language"),
        "by_cwe_hybrid_bm25_4x": evaluate_by(hybrid_bm25_4x, queries, "cwe"),
    }
    if args.exclusion_view != "none":
        filtered_dense_all, dense_counts = exclude_ranked(dense_pool, queries, args.exclusion_view)
        filtered_lexical_all, lexical_counts = exclude_ranked(lexical_pool, queries, args.exclusion_view)
        filtered_dense = [hits[:args.top_k] for hits in filtered_dense_all]
        filtered_lexical = [hits[:args.top_k] for hits in filtered_lexical_all]
        filtered_hybrid = [rrf([d, b]) for d, b in zip(filtered_dense, filtered_lexical)]
        filtered_hybrid_2x = [rrf([d, b], weights=[1.0, 2.0]) for d, b in zip(filtered_dense, filtered_lexical)]
        filtered_hybrid_4x = [rrf([d, b], weights=[1.0, 4.0]) for d, b in zip(filtered_dense, filtered_lexical)]
        exclusion_summary = {}
        excluded_rankings = {
            "dense": filtered_dense,
            "bm25": filtered_lexical,
            "hybrid_rrf": filtered_hybrid,
            "hybrid_bm25_2x": filtered_hybrid_2x,
            "hybrid_bm25_4x": filtered_hybrid_4x,
        }
        for name, ranked in excluded_rankings.items():
            counts = dense_counts if name == "dense" else lexical_counts if name == "bm25" else {
                key: dense_counts[key] + lexical_counts[key] for key in ("self", "pair", "source_group")
            }
            counts = {**counts, "queries_with_exclusions": max(
                dense_counts["queries_with_exclusions"], lexical_counts["queries_with_exclusions"])}
            exclusion_summary[name] = {"metrics": evaluate(ranked, queries), **counts}
        report["by_language_hybrid_bm25_4x_excluded"] = evaluate_by(filtered_hybrid_4x, queries, "language")
        report["by_cwe_hybrid_bm25_4x_excluded"] = evaluate_by(filtered_hybrid_4x, queries, "cwe")
        report["excluded_view"] = exclusion_summary
        report["exclusion_diagnostics"] = {
            "queries": len(queries),
            "queries_with_verified_source_group": sum(q.get("source_group_verified") is True for q in queries),
            "queries_with_unverified_source_group": sum(bool(q.get("source_group_id")) and q.get("source_group_verified") is not True for q in queries),
            "candidate_records_with_verified_source_group": sum(meta.get("source_group_verified") is True for meta in index_rows),
            "candidate_records_with_unverified_source_group": sum(meta.get("source_group_verified") is not True for meta in index_rows),
            "candidate_pool_per_query": candidate_pool,
            "note": "The exclusion view is diagnostic; it does not change scanner retrieval defaults.",
        }
    print(json.dumps(report, indent=2))
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
