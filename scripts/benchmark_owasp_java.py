"""Run a stratified, file-level development benchmark on a local OWASP BenchmarkJava checkout.

The GPL-2.0 upstream dataset is read in place under data/external/ and is not copied into this repo,
the MIT delivery ZIP, or the RAG index. This adapter uses expectedresults-1.2.csv for file-level truth;
it does not claim line-level localization or independent-repository holdout performance.

Example (200 files: 25 vulnerable and 25 safe per CWE):
    python scripts/benchmark_owasp_java.py --per-class 25 --condition both
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import subprocess
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rich.console import Console

from vulnscan.config import ROOT, load_config, resolve
from vulnscan.cwe_groups import same_family
from vulnscan.scanner import Scanner

DEFAULT_DATASET = Path("data/external/BenchmarkJava")
TARGET_CWES = ("CWE-22", "CWE-78", "CWE-79", "CWE-89")


def load_cases(dataset: Path, per_class: int, target_cwes: tuple[str, ...] = TARGET_CWES) -> list[dict]:
    expected = dataset / "expectedresults-1.2.csv"
    code_root = dataset / "src/main/java/org/owasp/benchmark/testcode"
    if not expected.is_file() or not code_root.is_dir():
        raise FileNotFoundError(f"OWASP BenchmarkJava checkout not found or incomplete: {dataset}")
    buckets: dict[tuple[str, bool], list[dict]] = defaultdict(list)
    with expected.open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if len(row) < 4 or not row[0].startswith("BenchmarkTest"):
                continue
            name, category, expected_vulnerable, cwe_id = row[:4]
            cwe = f"CWE-{int(cwe_id)}"
            if cwe not in target_cwes:
                continue
            vulnerable = expected_vulnerable.strip().lower() == "true"
            source = code_root / f"{name}.java"
            if not source.is_file():
                continue
            buckets[(cwe, vulnerable)].append({
                "case_id": name,
                "path": source,
                "cwe": cwe,
                "category": category,
                "expected": "vulnerable" if vulnerable else "safe",
                "group_id": "OWASP-BenchmarkJava-v1.2",
                "source_revision": "",
                "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            })
    missing = [(cwe, status, len(buckets[(cwe, status)]))
               for cwe in target_cwes for status in (True, False)
               if len(buckets[(cwe, status)]) < per_class]
    if missing:
        raise ValueError(f"not enough cases for requested stratified sample: {missing}")
    selected = []
    for cwe in target_cwes:
        for vulnerable in (True, False):
            # Expected-results order is stable for a pinned checkout; choose evenly across the list.
            bucket = buckets[(cwe, vulnerable)]
            if per_class == len(bucket):
                indices = list(range(len(bucket)))
            else:
                indices = sorted({round(i * (len(bucket) - 1) / (per_class - 1))
                                  for i in range(per_class)}) if per_class > 1 else [len(bucket) // 2]
                if len(indices) != per_class:
                    indices = list(range(per_class))
            selected.extend(bucket[i] for i in indices)
    return selected


def score_file_level(findings: list, cases: list[dict]) -> dict:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for finding in findings:
        by_file[Path(finding["file"]).name].append(finding)
    tp = fp = fn = 0
    safe_file_fp = 0
    per_cwe = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "safe_files": 0, "safe_file_fp": 0})
    files = {}
    for case in cases:
        preds = by_file.get(case["case_id"] + ".java", [])
        if case["expected"] == "safe":
            per_cwe[case["cwe"]]["safe_files"] += 1
            if preds:
                safe_file_fp += 1
                per_cwe[case["cwe"]]["safe_file_fp"] += 1
            fp += len(preds)
            per_cwe[case["cwe"]]["fp"] += len(preds)
            files[case["case_id"]] = {"expected": "safe", "findings": preds}
            continue
        matched = [p for p in preds if same_family(p["cwe"], case["cwe"])]
        if matched:
            tp += 1
            per_cwe[case["cwe"]]["tp"] += 1
        else:
            fn += 1
            per_cwe[case["cwe"]]["fn"] += 1
        wrong = [p for p in preds if p not in matched]
        fp += len(wrong)
        per_cwe[case["cwe"]]["fp"] += len(wrong)
        files[case["case_id"]] = {"expected": "vulnerable", "findings": preds,
                                  "matched": bool(matched), "wrong_cwe": wrong}
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "safe_file_fp": safe_file_fp,
            "per_cwe": dict(per_cwe), "files": files}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config")
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--per-class", type=int, default=25,
                        help="cases per CWE and label (default: 25; 200 total for four CWEs)")
    parser.add_argument("--cwe", choices=TARGET_CWES, help="run a single CWE subset for focused diagnostics")
    parser.add_argument("--condition", choices=("rag", "no-rag", "both"), default="both")
    parser.add_argument("--retrieval-trace", help="write per-chunk RAG retrieval details to this JSONL path")
    parser.add_argument("--model")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()
    if args.per_class < 1:
        parser.error("--per-class must be positive")
    cfg = load_config(args.config)
    dataset = resolve(args.dataset)
    target_cwes = (args.cwe,) if args.cwe else TARGET_CWES
    cases = load_cases(dataset, args.per_class, target_cwes)
    revision = ""
    git_dir = dataset / ".git"
    if git_dir.exists():
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=dataset, text=True).strip()

    try:
        project_revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                                    stderr=subprocess.DEVNULL, text=True).strip()
        project_dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"],
                                                     cwd=ROOT, stderr=subprocess.DEVNULL, text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        project_revision, project_dirty = None, None
    config_hash = hashlib.sha256(json.dumps(cfg, sort_keys=True, ensure_ascii=False, default=str)
                                  .encode("utf-8")).hexdigest()

    output_dir = resolve(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"owasp_java_{args.per_class}perclass_{datetime.now():%Y%m%d-%H%M%S}"
    manifest_path = output_dir / f"{stem}_cases.jsonl"
    manifest_path.write_text("".join(json.dumps({**case, "path": case["path"].relative_to(dataset).as_posix(),
                                                  "source_revision": revision}, ensure_ascii=False) + "\n"
                                    for case in cases), encoding="utf-8")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    conditions = [args.condition] if args.condition != "both" else ["no-rag", "rag"]
    reports = {}
    for condition in conditions:
        use_rag = condition == "rag"
        trace_path = None
        if args.retrieval_trace and use_rag:
            trace_path = resolve(args.retrieval_trace)
            if len(conditions) > 1:
                trace_path = trace_path.with_name(f"{trace_path.stem}_{condition}{trace_path.suffix or '.jsonl'}")
        scanner = Scanner(cfg, model=args.model, use_rag=use_rag, use_hints=True, out_language="en",
                          console=Console())
        scan = scanner.scan(dataset, files=[case["path"] for case in cases], retrieval_trace=trace_path)
        metrics = score_file_level([f.to_dict() for f in scan.findings], cases)
        report = {
            "model": scan.model, "embed_model": scan.embed_model, "condition": condition,
            "dataset": "OWASP BenchmarkJava 1.2", "dataset_revision": revision,
            "project_revision": project_revision, "project_tracked_tree_dirty": project_dirty,
            "config_sha256": config_hash, "sample_manifest_sha256": manifest_hash,
            "dataset_license": "GPL-2.0 (external files are not redistributed by this project)",
            "evaluation_unit": "file-level expectedresults label; no line-localization claim",
            "split_role": "development only; single upstream dataset group",
            "per_class": args.per_class, "files": len(cases), "seconds": scan.seconds,
            "retrieval_seconds": scan.retrieval_seconds,
            "retrieval_prefetch_seconds": scan.retrieval_prefetch_seconds,
            "retrieval_embedding_cache": scan.retrieval_embedding_cache,
            "llm_seconds": scan.llm_seconds,
            "prompt_tokens": sum(c.get("prompt_tokens", 0) for c in scan.chunk_stats),
            "context_chars": sum(c.get("context_chars", 0) for c in scan.chunk_stats),
            "truncated_chunks": scan.truncated_chunks, "errors": scan.errors,
            "cases_manifest": str(manifest_path),
            "retrieval_trace": str(trace_path) if trace_path else None,
            "metrics": metrics,
        }
        reports[condition] = report
        path = output_dir / f"{stem}_{condition}.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"condition": condition, "metrics": {k: v for k, v in metrics.items() if k != "files"},
                          "seconds": scan.seconds, "prompt_tokens": report["prompt_tokens"],
                          "context_chars": report["context_chars"], "report": str(path)}, ensure_ascii=False))
    if len(reports) == 2:
        print(f"paired deltas: TP {reports['rag']['metrics']['tp'] - reports['no-rag']['metrics']['tp']:+}, "
              f"FP {reports['rag']['metrics']['fp'] - reports['no-rag']['metrics']['fp']:+}, "
              f"FN {reports['rag']['metrics']['fn'] - reports['no-rag']['metrics']['fn']:+}, "
              f"F1 {reports['rag']['metrics']['f1'] - reports['no-rag']['metrics']['f1']:+.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
