"""Prepare a balanced, code-level relevance review set from the dev benchmark.

The generated file belongs in ignored reports/ because candidate previews may include
third-party corpus snippets. Commit only the compact, code-free judgement annotations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.config import load_config, resolve
from vulnscan.retriever import Retriever, rrf
from benchmark_retrieval import load_queries


QUOTAS = {
    "CWE-22": 5,
    "CWE-78": 5,
    "CWE-79": 4,
    "CWE-89": 6,
    "CWE-639": 5,
}

REVIEW_SCALE = {
    "mechanism_relevance": {
        "0": "Unrelated weakness/mechanism, or misleading example.",
        "1": "Topically related or same CWE label, but source/sink/control flow does not match.",
        "2": "Relevant source/sink mechanism or safe control; useful as context.",
        "3": "Strong match to the mechanism and concrete code pattern; directly useful context.",
    },
    "kind_match": "Whether expected_kind (safe/vulnerable) matches candidate example_kind.",
}


def balanced_queries(queries: list[dict]) -> list[dict]:
    """Select 25 vulnerable and 25 safe queries across the five target CWE families."""
    selected: list[dict] = []
    for kind in ("vulnerable", "safe"):
        for cwe, quota in QUOTAS.items():
            by_language: dict[str, list[dict]] = defaultdict(list)
            for query in queries:
                if query.get("expected_kind") == kind and query.get("cwe") == cwe:
                    by_language[query["language"]].append(query)
            for group in by_language.values():
                group.sort(key=lambda q: (q["file"], q.get("lines", [0])[0] if q.get("lines") else 0))
            languages = sorted(by_language)
            chosen: list[dict] = []
            while len(chosen) < quota:
                moved = False
                for language in languages:
                    if by_language[language]:
                        chosen.append(by_language[language].pop(0))
                        moved = True
                        if len(chosen) == quota:
                            break
                if not moved:
                    raise ValueError(f"not enough {kind} dev queries for {cwe}: need {quota}")
            selected.extend(chosen)
    if len(selected) != 50:
        raise AssertionError(f"expected 50 balanced queries, got {len(selected)}")
    return selected


def _query_flow(query: dict, by_path: dict[str, dict]) -> dict:
    record = by_path.get(query["file"], {})
    if query["expected_kind"] == "safe":
        controls = record.get("safe_counterexamples") or [record.get("safe_counterexample") or {}]
        flow = next((item for item in controls if item.get("cwe") == query["cwe"]), {})
    else:
        findings = record.get("vulnerabilities") or []
        lines = query.get("lines") or []
        flow = next((item for item in findings
                     if item.get("cwe") == query["cwe"] and (not lines or item.get("lines") == lines)), {})
    return {
        "source_kind": flow.get("source_kind", "unknown"),
        "sink_kind": flow.get("sink_kind", "unknown"),
        "mitigation": flow.get("mitigation", "unknown"),
        "framework": record.get("framework", "unknown"),
        "case_group_id": record.get("case_group_id", "unknown"),
        "source_group_id": record.get("source_group_id", ""),
        "source_group_verified": record.get("source_group_verified", False),
    }


def _candidate(hit: dict, rank: int, expected_kind: str) -> dict:
    meta = hit.get("metadata") or {}
    try:
        record = json.loads(meta.get("record") or "{}")
    except json.JSONDecodeError:
        record = {}
    return {
        "id": hit.get("id", ""),
        "rank": rank,
        "cwe": meta.get("cwe", ""),
        "language": meta.get("language", ""),
        "framework": meta.get("framework", ""),
        "example_kind": meta.get("example_kind", ""),
        "kind_matches_expected": meta.get("example_kind") == expected_kind,
        "pair_id": meta.get("pair_id", ""),
        "source_group_id": meta.get("source_group_id", ""),
        "source_group_verified": meta.get("source_group_verified", False),
        "normalized_code_sha256": meta.get("normalized_code_sha256", ""),
        "title": meta.get("title", ""),
        "source": meta.get("source", ""),
        "code": (record.get("vulnerable_code") or hit.get("document", ""))[:3500],
        "explanation": record.get("explanation", ""),
        "fix": record.get("fix", ""),
        "mechanism_relevance": None,
        "reviewer_note": "",
    }


def prepare(cfg: dict, top_k: int = 5) -> list[dict]:
    labels = json.loads(resolve(cfg["bench"]["labels"]).read_text(encoding="utf-8"))
    from vulnscan.evaluate import select_split
    dev_files = set(select_split(cfg, labels, "dev"))
    queries = [q for q in load_queries(cfg, include_safe=True) if q["file"] in dev_files]
    queries = balanced_queries(queries)
    retriever = Retriever.from_config(cfg)
    retriever.check_ready()
    vectors = retriever._embed("code_examples", [q["text"] for q in queries])
    manifest = [json.loads(line) for line in resolve("benchmark/manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    by_path = {row["path"]: row for row in manifest}
    rows = []
    for query, vector in zip(queries, vectors):
        where = {"language": query["language"]}
        dense = retriever.store.query("code_examples", vector, top_k, where=where)
        bm25 = retriever.store.bm25("code_examples", query["text"], top_k, where=where)
        hybrid = rrf([dense, bm25], weights=[1.0, 4.0])
        methods = {"dense": dense[:top_k], "bm25": bm25[:top_k], "hybrid_bm25_4x": hybrid[:top_k]}
        candidates: dict[str, dict] = {}
        for method, hits in methods.items():
            for rank, hit in enumerate(hits, 1):
                candidate_id = hit.get("id", "")
                if candidate_id not in candidates:
                    candidates[candidate_id] = _candidate(hit, rank, query["expected_kind"])
                candidates[candidate_id][f"{method}_rank"] = rank
        code_free_query_id = f"{query['expected_kind']}:{query['cwe']}:{query['language']}:{query['file']}:{(query.get('lines') or [0])[0]}"
        rows.append({
            "query_id": code_free_query_id,
            "query_file": query["file"],
            "query_language": query["language"],
            "query_cwe": query["cwe"],
            "expected_kind": query["expected_kind"],
            "query_flow": _query_flow(query, by_path),
            "query_code": query["text"],
            "candidate_exclusion_note": "Compare query case_group_id/source_group_id with candidate pair_id/source_group_id; exclude source groups only when both sides mark them verified. Exact normalized code hashes support self-duplicate exclusion.",
            "review_scale": REVIEW_SCALE,
            "candidates": list(candidates.values()),
        })
    return rows


def code_free_sheet(rows: list[dict]) -> list[dict]:
    """Return a compact annotation sheet; source snippets stay in local reports."""
    sheet = []
    for row in rows:
        candidates = []
        for candidate in row["candidates"]:
            candidates.append({
                "candidate_id": candidate["id"],
                "ranks": {key: candidate.get(f"{key}_rank") for key in
                          ("dense", "bm25", "hybrid_bm25_4x")},
                "cwe": candidate["cwe"],
                "language": candidate["language"],
                "framework": candidate["framework"],
                "example_kind": candidate["example_kind"],
                "source": candidate["source"],
                "pair_id": candidate["pair_id"],
                "source_group_id": candidate["source_group_id"],
                "source_group_verified": candidate["source_group_verified"],
                "normalized_code_sha256": candidate["normalized_code_sha256"],
                "reviews": {
                    "reviewer_1": {"mechanism_relevance": None, "kind_match": None, "note": ""},
                    "reviewer_2": {"mechanism_relevance": None, "kind_match": None, "note": ""},
                },
                "adjudicated_mechanism_relevance": None,
                "adjudicated_kind_match": None,
                "reviewer_note": "",
            })
        sheet.append({
            "query_id": row["query_id"],
            "query_code_sha256": hashlib.sha256(row["query_code"].encode("utf-8")).hexdigest(),
            "query_language": row["query_language"],
            "query_cwe": row["query_cwe"],
            "expected_kind": row["expected_kind"],
            "query_flow": row["query_flow"],
            "candidates": candidates,
            "review_status": "pending",
        })
    return sheet


def _has_annotations(sheet: list[dict]) -> bool:
    for row in sheet:
        if row.get("review_status") not in (None, "pending") or row.get("reviewer_note"):
            return True
        for candidate in row.get("candidates", []):
            if (candidate.get("adjudicated_mechanism_relevance") is not None
                    or candidate.get("adjudicated_kind_match") is not None
                    or candidate.get("reviewer_note")):
                return True
            for review in candidate.get("reviews", {}).values():
                if (review.get("mechanism_relevance") is not None
                        or review.get("kind_match") is not None or review.get("note")):
                    return True
    return False


def _merge_existing_sheet(existing: list[dict], fresh: list[dict]) -> tuple[list[dict], int]:
    """Preserve annotations only when the exact query and candidate code packet matches."""
    old_rows = {row.get("query_id"): row for row in existing}
    new_rows = {row.get("query_id"): row for row in fresh}
    if len(old_rows) != len(existing) or old_rows.keys() != new_rows.keys():
        raise ValueError("existing judgement sheet belongs to a different query packet; choose new output paths")
    preserved = 0
    for query_id, new_row in new_rows.items():
        old_row = old_rows[query_id]
        if old_row.get("query_code_sha256") != new_row.get("query_code_sha256"):
            raise ValueError(f"query code changed for {query_id}; existing labels were not overwritten")
        old_candidates = {c.get("candidate_id"): c for c in old_row.get("candidates", [])}
        new_candidates = {c.get("candidate_id"): c for c in new_row.get("candidates", [])}
        if len(old_candidates) != len(old_row.get("candidates", [])) or old_candidates.keys() != new_candidates.keys():
            raise ValueError(f"candidate pool changed for {query_id}; existing labels were not overwritten")
        for candidate_id, new_candidate in new_candidates.items():
            old_candidate = old_candidates[candidate_id]
            if old_candidate.get("normalized_code_sha256") != new_candidate.get("normalized_code_sha256"):
                raise ValueError(f"candidate code changed for {candidate_id}; existing labels were not overwritten")
            for reviewer in ("reviewer_1", "reviewer_2"):
                old_review = old_candidate.get("reviews", {}).get(reviewer, {})
                new_review = new_candidate["reviews"][reviewer]
                for key in ("mechanism_relevance", "kind_match", "note"):
                    value = old_review.get(key)
                    if value is not None and value != "":
                        new_review[key] = value
                        preserved += 1
            for key in ("adjudicated_mechanism_relevance", "adjudicated_kind_match", "reviewer_note"):
                value = old_candidate.get(key)
                if value is not None and value != "":
                    new_candidate[key] = value
                    preserved += 1
        new_row["review_status"] = old_row.get("review_status", "pending")
        if old_row.get("reviewer_note"):
            new_row["reviewer_note"] = old_row["reviewer_note"]
            preserved += 1
    return fresh, preserved


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="config TOML path")
    parser.add_argument("--output", default="reports/retrieval_judgements_dev_candidates.jsonl")
    parser.add_argument("--sheet-output", default="reports/retrieval_judgements_dev_sheet.jsonl",
                        help="code-free rating sheet; keep local until reviewed")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--force-overwrite", action="store_true",
                        help="allow replacing an existing incompatible judgement sheet; this discards its labels")
    args = parser.parse_args()
    if resolve(args.output) == resolve(args.sheet_output):
        raise SystemExit("--output and --sheet-output must be different paths")
    rows = prepare(load_config(args.config), top_k=args.top_k)
    output = resolve(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    sheet_path = resolve(args.sheet_output)
    sheet_path.parent.mkdir(parents=True, exist_ok=True)
    sheet = code_free_sheet(rows)
    preserved = 0
    if sheet_path.exists():
        existing = [json.loads(line) for line in sheet_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        try:
            sheet, preserved = _merge_existing_sheet(existing, sheet)
        except ValueError:
            annotated = _has_annotations(existing)
            if annotated and not args.force_overwrite:
                raise
            print("existing sheet packet changed; " + ("discarding annotations because --force-overwrite was set"
                  if annotated else "replacing the unannotated sheet"))
    output.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    sheet_path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in sheet), encoding="utf-8")
    candidate_count = sum(len(row["candidates"]) for row in rows)
    print(f"wrote {len(rows)} queries and {candidate_count} candidates to {output}")
    print(f"wrote code-free annotation sheet to {sheet_path}; preserved {preserved} non-empty annotation fields")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
