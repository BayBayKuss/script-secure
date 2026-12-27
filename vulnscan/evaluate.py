"""Benchmark: labelled vulnerable / safe backend files -> precision, recall and F1 per model and mode."""
from __future__ import annotations

import json
import hashlib
import re
import shutil
import subprocess
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .config import ROOT, resolve
from .cwe_groups import same_family
from .languages import detect_language
from .markers import strip_markers
from .scanner import Scanner, ScanResult

FILENAME_POLICY = "neutral-v1"


def build_cases(cfg: dict) -> dict[str, list[dict]]:
    """Strip VULN markers from benchmark/src into benchmark/cases and write the ground-truth labels.

    Markers with the same CWE at most 8 lines apart describe ONE vulnerability spanning several lines
    (e.g. the check and the use of a race condition).
    """
    bench = cfg["bench"]
    src, cases = resolve(bench["src_dir"]), resolve(bench["cases_dir"])
    if cases.exists():
        shutil.rmtree(cases)
    labels: dict[str, list[dict]] = {}
    for path in sorted(src.rglob("*")):
        if not path.is_file() or detect_language(path) is None:
            continue
        rel = path.relative_to(src).as_posix()
        clean, marks = strip_markers(path.read_text(encoding="utf-8"))
        target = cases / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(clean, encoding="utf-8")
        file_labels: list[dict] = []
        for line, cwes in marks:
            for cwe in cwes:
                previous = next((lab for lab in reversed(file_labels) if lab["cwe"] == cwe), None)
                if previous and line - previous["lines"][-1] <= 8:
                    previous["lines"].append(line)
                else:
                    file_labels.append({"cwe": cwe, "lines": [line]})
        labels[rel] = file_labels
    resolve(bench["labels"]).write_text(json.dumps(labels, indent=1), encoding="utf-8")
    return labels


def select_split(cfg: dict, labels: dict[str, list[dict]], split: str | None) -> dict[str, list[dict]]:
    """Select whole source files from benchmark/splits.json; never split a file's labels."""
    if not split or split == "all":
        return labels
    split_path = resolve(cfg["bench"].get("splits", "benchmark/splits.json"))
    if not split_path.exists():
        raise RuntimeError(f"split manifest missing: {split_path}")
    manifest = json.loads(split_path.read_text(encoding="utf-8"))
    if split not in manifest:
        raise ValueError(f"unknown benchmark split {split!r}; available: {', '.join(manifest)}")
    files = set(manifest[split])
    unknown = files - labels.keys()
    if unknown:
        raise RuntimeError(f"split {split!r} references files absent from benchmark/src: {sorted(unknown)}")
    return {rel: truth for rel, truth in labels.items() if rel in files}


def _near(pred: dict, lines: list[int], tolerance: int) -> bool:
    return any(abs(pred["line"] - line) <= tolerance or pred["line"] <= line <= pred["end_line"] for line in lines)


def score(findings: list[dict], labels: dict[str, list[dict]], tolerance: int) -> dict:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_file[f["file"]].append(f)
    tp = fp = fn = dup = located = 0
    per_lang: dict[str, dict] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    per_cwe: dict[str, dict] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    per_lang_cwe: dict[str, dict[str, dict]] = defaultdict(
        lambda: defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0}))
    files: dict[str, dict] = {}
    for rel, truth in labels.items():
        lang = rel.split("/")[0]
        preds = sorted(by_file.get(rel, []), key=lambda f: -f["confidence"])
        matched = [False] * len(truth)
        detail: dict[str, list] = {"tp": [], "fp": [], "fn": [], "dup": []}
        for pred in preds:
            status = "fp"
            matched_index = None
            for i, gt in enumerate(truth):
                if _near(pred, gt["lines"], tolerance) and same_family(pred["cwe"], gt["cwe"]):
                    if not matched[i]:
                        matched[i] = True
                        status = "tp"
                        matched_index = i
                        break
                    status = "dup"
            brief = {"cwe": pred["cwe"], "line": pred["line"], "title": pred["title"], "confidence": pred["confidence"]}
            detail[status].append(brief)
            if status == "tp":
                tp += 1
                per_lang[lang]["tp"] += 1
                per_lang_cwe[lang][truth[matched_index]["cwe"]]["tp"] += 1
            elif status == "fp":
                fp += 1
                per_lang[lang]["fp"] += 1
                per_cwe[pred["cwe"]]["fp"] += 1
                per_lang_cwe[lang][pred["cwe"]]["fp"] += 1
            else:
                dup += 1
        for i, gt in enumerate(truth):
            per_cwe[gt["cwe"]]["tp" if matched[i] else "fn"] += 1
            if not matched[i]:
                per_lang_cwe[lang][gt["cwe"]]["fn"] += 1
            located += any(_near(p, gt["lines"], tolerance) for p in preds)
            if not matched[i]:
                fn += 1
                per_lang[lang]["fn"] += 1
                detail["fn"].append(gt)
        files[rel] = detail
    precision, recall, f1 = prf(tp, fp, fn)
    safe = [rel for rel, truth in labels.items() if not truth]
    return {
        "tp": tp, "fp": fp, "fn": fn, "duplicates": dup,
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
        "location_recall": round(located / (tp + fn), 3) if tp + fn else 0.0,
        "safe_files": len(safe), "safe_file_fp": sum(len(files[r]["fp"]) for r in safe),
        "safe_files_with_fp": sum(bool(files[r]["fp"]) for r in safe),
        "per_language": dict(per_lang), "per_cwe": dict(per_cwe),
        "per_language_cwe": {lang: dict(cwes) for lang, cwes in per_lang_cwe.items()}, "files": files,
    }


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Precision, recall and F1. Displays recompute them from the counts: formatting the stored, already
    rounded values again double-rounds (an F1 of 0.8046 is stored as 0.805 and would print as 0.81)."""
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def benchmark_provenance(cfg: dict, labels: dict[str, list[dict]], split: str | None) -> dict:
    """Stable hashes and dataset composition to make each benchmark JSON auditable."""
    config_bytes = json.dumps(cfg, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    corpus_hash = hashlib.sha256()
    source_root = resolve(cfg["bench"]["src_dir"])
    by_language: dict[str, int] = defaultdict(int)
    by_cwe: dict[str, int] = defaultdict(int)
    safe_files = 0
    for rel, findings in sorted(labels.items()):
        raw = (source_root / rel).read_bytes()
        corpus_hash.update(rel.encode("utf-8") + b"\0" + raw + b"\0")
        by_language[rel.split("/", 1)[0]] += 1
        if not findings:
            safe_files += 1
        for item in findings:
            by_cwe[item["cwe"]] += 1
    manifest_path = resolve(cfg["bench"].get("manifest", "benchmark/manifest.jsonl"))
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path.is_file() else None
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL,
                                         text=True).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"],
                                              cwd=ROOT, stderr=subprocess.DEVNULL, text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        commit, dirty = None, None
    return {
        "split": split or "all",
        "git_commit": commit,
        "git_tracked_tree_dirty": dirty,
        "config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "corpus_sha256": corpus_hash.hexdigest(),
        "manifest_sha256": manifest_hash,
        "dataset": {
            "files_by_language": dict(sorted(by_language.items())),
            "vulnerabilities_by_cwe": dict(sorted(by_cwe.items())),
            "safe_files": safe_files,
        },
    }


def _mode(use_rag: bool, use_hints: bool) -> str:
    return {(True, True): "rag+hints", (True, False): "rag", (False, True): "hints", (False, False): "llm-only"}[
        (use_rag, use_hints)]


def _scan_blind(scanner: Scanner, cases: Path, labels: dict[str, list[dict]],
                trace_path: Path | None) -> ScanResult:
    """Expose only language, an opaque number and extension to the scanner."""
    # Alphabetic numbering can encode safe/vulnerable pairs in even/odd IDs.
    ordered = sorted(labels, key=lambda rel: hashlib.sha256(rel.encode("utf-8")).digest())
    originals = {}
    with TemporaryDirectory(prefix="bench-") as directory:
        root = Path(directory)
        for number, rel in enumerate(ordered, 1):
            source = cases / rel
            alias = f"{detect_language(source)}/file_{number:03d}{source.suffix.lower()}"
            originals[alias] = rel
            target = root / alias
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(source, target)

        trace = root / "trace.jsonl" if trace_path else None
        result = scanner.scan(root, files=[root / alias for alias in originals], retrieval_trace=trace)
        if trace_path and trace:
            trace_path.parent.mkdir(parents=True, exist_ok=True)
            with trace_path.open("w", encoding="utf-8") as output:
                if trace.exists():
                    with trace.open(encoding="utf-8") as rows:
                        for row in rows:
                            record = json.loads(row)
                            record["file"] = originals[record["file"]]
                            output.write(json.dumps(record, ensure_ascii=False) + "\n")

    result.target = str(cases)
    result.files = [originals[path] for path in result.files]
    for finding in result.findings:
        finding.file = originals[finding.file]
    for record in result.chunk_stats + result.rejected_findings + result.verification.get("checks", []) + result.followup.get("checks", []):
        record["file"] = originals[record["file"]]
    for index, error in enumerate(result.errors):
        path, sep, detail = error.partition(":")
        result.errors[index] = originals.get(path, path) + sep + detail
    return result


def run_benchmark(cfg: dict, model: str | None = None, use_rag: bool = True, use_hints: bool = True,
                  only: str | None = None, split: str | None = None, console: Console | None = None,
                  retrieval_trace: str | Path | None = None) -> dict:
    console = console or Console()
    labels = build_cases(cfg)
    labels = select_split(cfg, labels, split)
    if only:
        labels = {rel: truth for rel, truth in labels.items() if only in rel}
    if not labels:
        raise RuntimeError("no benchmark files selected")
    cases = resolve(cfg["bench"]["cases_dir"])
    scanner = Scanner(cfg, model=model, use_rag=use_rag, use_hints=use_hints, out_language="en", console=console)
    mode = _mode(use_rag, use_hints) + ("+followup" if scanner.followup else "") + ("+verify" if scanner.verifier else "")
    console.print(f"[bold]benchmark[/] {len(labels)} files, {sum(len(v) for v in labels.values())} labelled "
                  f"vulnerabilities | model {escape(scanner.model)} | mode {mode}")
    trace_path = resolve(retrieval_trace) if retrieval_trace else None
    if trace_path and not use_rag:
        raise ValueError("retrieval trace requires RAG to be enabled")
    result = _scan_blind(scanner, cases, labels, trace_path)
    metrics = score([f.to_dict() for f in result.findings], labels, cfg["bench"]["line_tolerance"])
    report = {
        "model": scanner.model, "embed_model": result.embed_model, "mode": mode,
        "filename_policy": FILENAME_POLICY,
        "created": datetime.now().isoformat(timespec="seconds"), "files": len(labels),
        **benchmark_provenance(cfg, labels, split),
        "seconds": result.seconds, "llm_seconds": result.llm_seconds,
        "retrieval_seconds": result.retrieval_seconds,
        "retrieval_prefetch_seconds": result.retrieval_prefetch_seconds,
        "retrieval_embedding_cache": result.retrieval_embedding_cache,
        "retrieval_trace": str(trace_path) if trace_path else None,
        "prompt_tokens": sum(c.get("prompt_tokens", 0) for c in result.chunk_stats)
        + result.verification.get("prompt_tokens", 0) + result.followup.get("prompt_tokens", 0),
        "context_chars": sum(c.get("context_chars", 0) for c in result.chunk_stats),
        "output_tokens": result.output_tokens,
        "chunks": result.chunks, "truncated_chunks": result.truncated_chunks, "errors": result.errors,
        "metrics": metrics, "findings": [f.to_dict() for f in result.findings], "chunk_stats": result.chunk_stats,
        "rejected_findings": result.rejected_findings, "verification": result.verification, "followup": result.followup,
    }
    out_dir = resolve(cfg["bench"]["reports_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9.-]+", "-", scanner.model)
    path = out_dir / f"bench_{slug}_{mode.replace('+', '-')}_{datetime.now():%Y%m%d-%H%M%S}.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print_metrics(report, console)
    console.print(f"saved: {escape(str(path))}")
    return report


def print_metrics(report: dict, console: Console) -> None:
    m = report["metrics"]
    precision, recall, f1 = prf(m["tp"], m["fp"], m["fn"])
    console.print(
        f"\n[bold]{escape(report['model'])} ({report['mode']})[/]  precision [bold]{precision:.2f}[/]  "
        f"recall [bold]{recall:.2f}[/]  F1 [bold]{f1:.2f}[/]  | TP {m['tp']} FP {m['fp']} FN {m['fn']} "
        f"dup {m['duplicates']} | location recall {m['location_recall']:.2f} | FP on safe files {m['safe_file_fp']} "
        f"({m['safe_files_with_fp']}/{m['safe_files']} files affected) "
        f"| {report['seconds']}s")
    table = Table(title="per language")
    for col in ("language", "TP", "FP", "FN", "recall"):
        table.add_column(col)
    for lang, c in sorted(m["per_language"].items()):
        rec = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
        table.add_row(lang, str(c["tp"]), str(c["fp"]), str(c["fn"]), f"{rec:.2f}")
    console.print(table)
    cwe_table = Table(title="per CWE (rare categories need more labeled examples)")
    for col in ("CWE", "TP", "FP", "FN", "precision", "recall"):
        cwe_table.add_column(col)
    for cwe, c in sorted(m["per_cwe"].items()):
        cwe_precision = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
        cwe_recall = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
        cwe_table.add_row(cwe, str(c["tp"]), str(c["fp"]), str(c["fn"]),
                          f"{cwe_precision:.2f}", f"{cwe_recall:.2f}")
    console.print(cwe_table)
    matrix = Table(title="per language and CWE")
    for col in ("language", "CWE", "TP", "FP", "FN", "precision", "recall", "F1"):
        matrix.add_column(col)
    for lang, cwes in sorted(m.get("per_language_cwe", {}).items()):
        for cwe, counts in sorted(cwes.items()):
            p, r, f1 = prf(counts["tp"], counts["fp"], counts["fn"])
            matrix.add_row(lang, cwe, str(counts["tp"]), str(counts["fp"]), str(counts["fn"]),
                           f"{p:.2f}", f"{r:.2f}", f"{f1:.2f}")
    console.print(matrix)
    missed = [(rel, gt) for rel, d in m["files"].items() for gt in d["fn"]]
    if missed:
        console.print("[yellow]missed:[/] " + ", ".join(escape(f"{rel}:{gt['lines'][0]} {gt['cwe']}") for rel, gt in missed))
    false_pos = [(rel, p) for rel, d in m["files"].items() for p in d["fp"]]
    if false_pos:
        console.print("[red]false positives:[/] " + ", ".join(escape(f"{rel}:{p['line']} {p['cwe']}") for rel, p in false_pos))


def compare(files: list[Path], console: Console) -> None:
    rows = []
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("filename_policy") == FILENAME_POLICY:
            rows.append(data)
    if len(rows) != len(files):
        console.print(f"[yellow]Skipped {len(files) - len(rows)} report(s) without {FILENAME_POLICY} "
                      "filenames. Re-run bench for a blind comparison.[/]")
    if not rows:
        console.print("[yellow]no benchmark reports found - run `bench` first[/]")
        return
    table = Table(title="benchmark comparison")
    for col in ("model", "mode", "precision", "recall", "F1", "TP", "FP", "FN", "loc.recall", "safe FP",
                "s/file", "RAG s", "LLM s", "prompt tok", "date"):
        table.add_column(col)
    for r in sorted(rows, key=lambda d: -prf(d["metrics"]["tp"], d["metrics"]["fp"], d["metrics"]["fn"])[2]):
        m = r["metrics"]
        precision, recall, f1 = prf(m["tp"], m["fp"], m["fn"])
        table.add_row(escape(r["model"]), r["mode"], f"{precision:.2f}", f"{recall:.2f}", f"{f1:.2f}",
                      str(m["tp"]), str(m["fp"]), str(m["fn"]), f"{m['location_recall']:.2f}", str(m["safe_file_fp"]),
                      f"{r['seconds'] / max(r['files'], 1):.0f}", f"{r.get('retrieval_seconds', 0):.1f}",
                      f"{r.get('llm_seconds', 0):.1f}", str(r.get("prompt_tokens", "-")), r["created"][:16])
    console.print(table)
