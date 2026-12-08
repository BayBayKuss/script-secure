"""Evaluate code-example retrieval against the repository's line-level CWE labels.

This is a retrieval-only experiment: it does not call the analysis LLM. It measures whether
the indexed examples for a vulnerable code window contain an example in the same CWE family.
Run from the repository root after `build` and `ingest`:

    python scripts/benchmark_retrieval.py --config config.toml
"""
from __future__ import annotations

import argparse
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


def load_queries(cfg: dict, include_safe: bool = False) -> list[dict]:
    labels = json.loads(resolve(cfg["bench"]["labels"]).read_text(encoding="utf-8"))
    root = resolve(cfg["bench"]["cases_dir"])
    queries = []
    for rel, findings in labels.items():
        path = root / rel
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        lang = family(rel.split("/", 1)[0])
        for finding in findings:
            vulnerable_lines = finding["lines"]
            center = vulnerable_lines[0]
            start, end = max(1, center - 6), min(len(lines), center + 6)
            snippet = "\n".join(lines[start - 1:end])
            queries.append({"file": rel, "language": lang, "cwe": finding["cwe"],
                            "expected_kind": "vulnerable", "lines": vulnerable_lines, "text": snippet})
    if include_safe:
        manifest_path = resolve("benchmark/manifest.jsonl")
        source_root = resolve(cfg["bench"]["src_dir"])
        manifest = [json.loads(line) for line in manifest_path.read_text(encoding="utf-8").splitlines()]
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
                queries.append({"file": rel, "language": family(record["language"]), "cwe": cwe,
                                "expected_kind": "safe", "lines": [], "text": clean[:3500]})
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="config TOML path")
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--split", choices=["dev", "holdout", "all"], default="all")
    parser.add_argument("--include-safe-pairs", action="store_true",
                        help="include reviewed safe fixtures from benchmark/manifest.jsonl")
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
    search_started = time.perf_counter()
    for query, vector in zip(queries, vectors):
        where = {"language": query["language"]}
        dense_hits = store.query("code_examples", vector, args.top_k, where=where)
        lexical_hits = store.bm25("code_examples", query["text"], args.top_k, where=where)
        dense.append(dense_hits)
        lexical.append(lexical_hits)
        hybrid.append(rrf([dense_hits, lexical_hits]))
        hybrid_bm25_2x.append(rrf([dense_hits, lexical_hits], weights=[1.0, 2.0]))
        hybrid_bm25_4x.append(rrf([dense_hits, lexical_hits], weights=[1.0, 4.0]))

    search_seconds = round(time.perf_counter() - search_started, 2)
    elapsed = round(time.perf_counter() - started, 2)
    report = {
        "embed_model": retriever.model,
        "top_k": args.top_k,
        "seconds": elapsed,
        "embedding_seconds": embedding_seconds,
        "search_seconds": search_seconds,
        "dense": evaluate(dense, queries),
        "bm25": evaluate(lexical, queries),
        "hybrid_rrf": evaluate(hybrid, queries),
        "hybrid_bm25_2x": evaluate(hybrid_bm25_2x, queries),
        "hybrid_bm25_4x": evaluate(hybrid_bm25_4x, queries),
        "by_language_hybrid_bm25_4x": evaluate_by(hybrid_bm25_4x, queries, "language"),
        "by_cwe_hybrid_bm25_4x": evaluate_by(hybrid_bm25_4x, queries, "cwe"),
    }
    print(json.dumps(report, indent=2))
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
