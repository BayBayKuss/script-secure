"""Benchmark isolated Juliet CWE-89 Java flows with template-group splits.

The NIST suite is read from an external ZIP and is not copied into the project
archive or vector index. This adapter extracts one reachable ``bad()`` or
``good()`` method path at a time, removes suite labels/comments and renames the
entry/helper methods so expected labels do not appear in the prompt. Cases
from one source/sink template group always stay in one split.

This is a synthetic method-flow benchmark, not a real-repository or line-
localization evaluation. Do not treat the holdout as independent after tuning
against its results.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import subprocess
import zipfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rich.console import Console

from vulnscan.config import ROOT, load_config, resolve
from vulnscan.cwe_groups import same_family
from vulnscan.scanner import Scanner

SUITE_ID = "NIST SARD Juliet Java 1.1.1 suite #28"
SUITE_SHA256 = "d49fa8086bbaa395df2ab912b948929e13b4317950fbcb648e973ca70aab2e68"
DEFAULT_SUITE = Path("data/external/JulietJava-1.1.1.zip")
SOURCE_DIR = "src/testcases/CWE89_SQL_Injection/"
CURATED_TEMPLATE_GROUP = "CWE89_SQL_Injection__connect_tcp_executeBatch"

# The suite's flow variants normally end in _01.._45, with occasional letter
# suffixes. The separate _81_bad/_81_good files are a different layout and are
# deliberately inventoried but not treated as the same method-pair format.
CASE_FILE_RE = re.compile(r"^(CWE89_SQL_Injection__.+)_(\d{2})([a-z]?)$")
METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:public|protected|private)\s+"
    r"(?:(?:static|final|synchronized|native|strictfp|abstract)\s+)*"
    r"(?:<[^>\n]+>\s*)?[\w$.,<>\[\]?]+\s+"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*"
    r"(?:throws\s+[^{}]+)?\{"
)
CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
SINK_RE = re.compile(r"\b(?:execute(?:Query|Update|Batch)?|addBatch|prepareStatement)\s*\(")


def _balanced_method_end(source: str, opening_brace: int) -> int | None:
    depth = 0
    i = opening_brace
    state = "code"
    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                state = "line_comment"
                i += 2
                continue
            if char == "/" and nxt == "*":
                state = "block_comment"
                i += 2
                continue
            if char == '"':
                state = "string"
                i += 1
                continue
            if char == "'":
                state = "char"
                i += 1
                continue
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
        elif state in {"string", "char"}:
            if char == "\\":
                i += 2
                continue
            if (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
        i += 1
    return None


def _method_ranges(source: str) -> list[dict]:
    ranges = []
    previous_end = -1
    for match in METHOD_RE.finditer(source):
        if match.start() < previous_end:
            continue
        end = _balanced_method_end(source, match.end() - 1)
        if end is None:
            continue
        ranges.append({"name": match.group("name"), "start": match.start(), "end": end,
                       "text": source[match.start():end]})
        previous_end = end
    return ranges


def _strip_comments(source: str) -> str:
    """Remove Java line/block comments while preserving newlines and literals."""
    out = []
    i = 0
    state = "code"
    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                state = "line_comment"
                out.extend("  ")
                i += 2
                continue
            if char == "/" and nxt == "*":
                state = "block_comment"
                out.extend("  ")
                i += 2
                continue
            out.append(char)
            if char == '"':
                state = "string"
            elif char == "'":
                state = "char"
        elif state == "line_comment":
            if char == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "code"
                continue
            out.append("\n" if char == "\n" else " ")
        else:
            out.append(char)
            if char == "\\" and i + 1 < len(source):
                i += 1
                out.append(source[i])
            elif (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
        i += 1
    return "".join(out)


def _reachable_methods(methods: list[dict], entry: str) -> list[dict] | None:
    by_name: dict[str, list[dict]] = defaultdict(list)
    for method in methods:
        by_name[method["name"]].append(method)
    if entry not in by_name:
        return None
    selected = {}
    pending = [entry]
    while pending:
        name = pending.pop()
        for method in by_name.get(name, []):
            key = (method["start"], method["end"])
            if key in selected:
                continue
            selected[key] = method
            body = _strip_comments(method["text"])
            for call in CALL_RE.findall(body):
                if call in by_name and call not in pending:
                    pending.append(call)
    return sorted(selected.values(), key=lambda item: item["start"])


def _flow_source(source: str, methods: list[dict], selected: list[dict], class_name: str,
                 neutral_class: str, entry: str) -> str:
    selected_keys = {(method["start"], method["end"]) for method in selected}
    chars = list(source)
    for method in methods:
        if (method["start"], method["end"]) in selected_keys:
            continue
        for i in range(method["start"], method["end"]):
            if chars[i] != "\n":
                chars[i] = " "
    result = "".join(chars)
    # Discard the suite's CWE/source/sink description header and package label.
    result = re.sub(r"\A\s*/\*.*?\*/", "", result, count=1, flags=re.S)
    result = re.sub(r"(?m)^\s*package\s+[^;]+;", "", result)
    result = re.sub(rf"\b{re.escape(class_name)}\b", neutral_class, result)

    # Rename entry and helper methods so names such as badSource/goodSink do not
    # reveal expected labels. The generated class is an isolated single-flow case.
    helper_names = list(dict.fromkeys(method["name"] for method in selected))
    rename = {entry: "analyze"}
    for index, name in enumerate(helper_names):
        if name != entry:
            rename[name] = f"flowHelper{index}"
    for old, new in sorted(rename.items(), key=lambda pair: -len(pair[0])):
        result = re.sub(rf"\b{re.escape(old)}\b", new, result)
    return _strip_comments(result)


def _template_variant(path: str) -> tuple[str, str] | None:
    stem = Path(path).stem
    match = CASE_FILE_RE.match(stem)
    if not match:
        return None
    return match.group(1), f"{int(match.group(2)):02d}{match.group(3)}"


def _is_holdout_group(group: str) -> bool:
    if group == CURATED_TEMPLATE_GROUP:
        return False
    return int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16) % 5 == 0


def prepare_cases(suite_path: Path, output_dir: Path, split: str, per_group: int) -> tuple[list[dict], dict]:
    archive_hash = hashlib.sha256(suite_path.read_bytes()).hexdigest()
    if archive_hash != SUITE_SHA256:
        raise ValueError(f"unexpected Juliet archive SHA-256: {archive_hash}")
    with zipfile.ZipFile(suite_path) as archive:
        members = [name for name in archive.namelist()
                   if name.startswith(SOURCE_DIR) and name.endswith(".java")]
        grouped: dict[str, list[tuple[str, str]]] = defaultdict(list)
        unmatched = 0
        for member in members:
            key = _template_variant(member)
            if key is None:
                unmatched += 1
                continue
            grouped[key[0]].append((key[1], member))

        selected_groups = {group for group in grouped if _is_holdout_group(group)}
        if split == "dev":
            selected_groups = set(grouped) - selected_groups
        group_split = {group: ("holdout" if _is_holdout_group(group) else "dev")
                       for group in sorted(grouped)}
        generated = []
        output_dir.mkdir(parents=True, exist_ok=True)
        case_number = 0
        skipped_no_pair = 0
        groups_with_candidate_pairs = 0
        for group in sorted(selected_groups):
            candidates = []
            for variant, member in sorted(grouped[group]):
                # The canonical _81_* split files are inventoried but not mixed
                # into the classic bad()/good() method-pair format.
                if int(re.match(r"\d+", variant).group()) > 45:
                    continue
                source_bytes = archive.read(member)
                source = source_bytes.decode("utf-8", errors="replace")
                class_match = re.search(r"\bclass\s+([A-Za-z_$][\w$]*)", source)
                if not class_match:
                    continue
                methods = _method_ranges(source)
                bad_flow = _reachable_methods(methods, "bad")
                good_flow = _reachable_methods(methods, "good")
                if not bad_flow or not good_flow:
                    skipped_no_pair += 1
                    continue
                bad_code = "\n".join(method["text"] for method in bad_flow)
                good_code = "\n".join(method["text"] for method in good_flow)
                if not SINK_RE.search(bad_code) or not SINK_RE.search(good_code):
                    skipped_no_pair += 1
                    continue
                candidates.append((variant, member, source, source_bytes, class_match.group(1), methods,
                                   bad_flow, good_flow))
            if candidates:
                groups_with_candidate_pairs += 1
            for variant, member, source, source_bytes, class_name, methods, bad_flow, good_flow in candidates[:per_group]:
                for label, entry, flow in (("vulnerable", "bad", bad_flow), ("safe", "good", good_flow)):
                    case_number += 1
                    neutral_class = f"JulietCase{case_number:04d}"
                    code = _flow_source(source, methods, flow, class_name, neutral_class, entry)
                    case_id = f"case_{case_number:04d}"
                    case_path = output_dir / f"{case_id}.java"
                    case_path.write_text(code, encoding="utf-8")
                    generated.append({
                        "case_id": case_id,
                        "path": case_path,
                        "expected": label,
                        "cwe": "CWE-89",
                        "template_group": group,
                        "variant": variant,
                        "source_member": member,
                        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
                        "generated_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
                        "split": split,
                    })
        counts = {
            "archive_sha256": archive_hash,
            "files_in_cwe89_folder": len(members),
            "template_groups": len(grouped),
            "unmatched_filename_variants": unmatched,
            "groups_in_selected_split": len(selected_groups),
            "groups_with_candidate_pairs": groups_with_candidate_pairs,
            "source_files_skipped_without_extractable_pair": skipped_no_pair,
            "generated_cases": len(generated),
            "candidate_template_forced_to_dev": CURATED_TEMPLATE_GROUP,
            "template_group_split": group_split,
        }
    return generated, counts


def score_file_level(findings: list[dict], cases: list[dict]) -> dict:
    by_file: dict[str, list[dict]] = defaultdict(list)
    for finding in findings:
        by_file[Path(finding["file"]).stem].append(finding)
    tp = fp = fn = safe_file_fp = 0
    per_kind = {"vulnerable": {"tp": 0, "fn": 0}, "safe": {"files": 0, "safe_file_fp": 0}}
    files = {}
    for case in cases:
        predictions = by_file.get(case["case_id"], [])
        if case["expected"] == "safe":
            per_kind["safe"]["files"] += 1
            if predictions:
                safe_file_fp += 1
                per_kind["safe"]["safe_file_fp"] += 1
            fp += len(predictions)
        else:
            matched = [item for item in predictions if same_family(item.get("cwe", ""), "CWE-89")]
            if matched:
                tp += 1
                per_kind["vulnerable"]["tp"] += 1
            else:
                fn += 1
                per_kind["vulnerable"]["fn"] += 1
            fp += len(predictions) - len(matched)
        files[case["case_id"]] = {
            "expected": case["expected"],
            "template_group": case["template_group"],
            "findings": predictions,
        }
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4), "safe_file_fp": safe_file_fp,
            "per_label": per_kind, "files": files}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config")
    parser.add_argument("--suite", default=str(DEFAULT_SUITE))
    parser.add_argument("--split", choices=("dev", "holdout"), default="holdout")
    parser.add_argument("--per-group", type=int, default=1,
                        help="number of flow variants sampled per template group")
    parser.add_argument("--condition", choices=("rag", "no-rag", "both"), default="both")
    parser.add_argument("--model")
    parser.add_argument("--retrieval-trace")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--prepare-only", action="store_true",
                        help="materialize split cases and manifest, without invoking the LLM")
    args = parser.parse_args()
    if args.per_group < 1:
        parser.error("--per-group must be positive")
    suite = resolve(args.suite)
    if not suite.is_file():
        raise FileNotFoundError(f"Juliet archive not found: {suite}; see the NIST suite page")
    cfg = load_config(args.config)
    output_dir = resolve(args.output_dir)
    stem = f"juliet_java_cwe89_{args.split}_{args.per_group}pergroup_{datetime.now():%Y%m%d-%H%M%S}"
    generated_dir = output_dir / f"{stem}_cases"
    cases, inventory = prepare_cases(suite, generated_dir, args.split, args.per_group)
    if not cases:
        raise RuntimeError(f"no extractable cases for split {args.split}: {inventory}")
    manifest_path = output_dir / f"{stem}_manifest.jsonl"
    manifest_path.write_text("".join(json.dumps({key: value for key, value in case.items() if key != "path"}
                                                  | {"path": case["path"].relative_to(ROOT).as_posix()},
                                                  ensure_ascii=False) + "\n" for case in cases),
                             encoding="utf-8")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    split_path = output_dir / f"{stem}_split_assignments.json"
    split_record = {
        "dataset": SUITE_ID,
        "archive_sha256": inventory["archive_sha256"],
        "assignment_rule": "sha256(template_group) first 8 hex modulo 5 == 0 => holdout; curated source template forced dev",
        "assignments": inventory["template_group_split"],
    }
    split_path.write_text(json.dumps(split_record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    split_hash = hashlib.sha256(split_path.read_bytes()).hexdigest()
    config_hash = hashlib.sha256(json.dumps(cfg, sort_keys=True, ensure_ascii=False, default=str)
                                 .encode("utf-8")).hexdigest()
    try:
        project_revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL,
            text=True).strip()
        project_dirty = bool(subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
            stderr=subprocess.DEVNULL, text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        project_revision, project_dirty = None, None
    summary = {key: value for key, value in inventory.items() if key != "template_group_split"}
    print(json.dumps({"inventory": summary, "manifest_sha256": manifest_hash,
                      "manifest": str(manifest_path), "split_assignments_sha256": split_hash,
                      "split_assignments": str(split_path)}, ensure_ascii=False))
    if args.prepare_only:
        return 0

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
        scan = scanner.scan(generated_dir, files=[case["path"] for case in cases],
                            retrieval_trace=trace_path)
        metrics = score_file_level([finding.to_dict() for finding in scan.findings], cases)
        report = {
            "model": scan.model, "embed_model": scan.embed_model, "condition": condition,
            "dataset": SUITE_ID, "dataset_sha256": inventory["archive_sha256"],
            "dataset_license": "Public domain per NIST SARD suite page",
            "project_revision": project_revision, "project_tracked_tree_dirty": project_dirty,
            "config_sha256": config_hash, "manifest_sha256": manifest_hash,
            "split_assignments_sha256": split_hash,
            "split_assignments": str(split_path),
            "split": args.split,
            "split_role": "template-group split within one synthetic Juliet suite; not repository-independent",
            "files": len(cases), "source_groups": inventory["groups_in_selected_split"],
            "seconds": scan.seconds, "retrieval_seconds": scan.retrieval_seconds,
            "retrieval_prefetch_seconds": scan.retrieval_prefetch_seconds,
            "retrieval_embedding_cache": scan.retrieval_embedding_cache,
            "llm_seconds": scan.llm_seconds,
            "prompt_tokens": sum(chunk.get("prompt_tokens", 0) for chunk in scan.chunk_stats),
            "context_chars": sum(chunk.get("context_chars", 0) for chunk in scan.chunk_stats),
            "truncated_chunks": scan.truncated_chunks, "errors": scan.errors,
            "constant_branches_folded": scan.constant_branches_folded,
            "static_flow_annotations": scan.static_flow_annotations,
            "statically_safe_sql_methods": scan.statically_safe_sql_methods,
            "manifest": str(manifest_path), "retrieval_trace": str(trace_path) if trace_path else None,
            "metrics": metrics,
        }
        reports[condition] = report
        report_path = output_dir / f"{stem}_{condition}.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"condition": condition,
                          "metrics": {key: value for key, value in metrics.items() if key != "files"},
                          "seconds": scan.seconds, "prompt_tokens": report["prompt_tokens"],
                          "report": str(report_path)}, ensure_ascii=False))
    if len(reports) == 2:
        left, right = reports["no-rag"]["metrics"], reports["rag"]["metrics"]
        print(f"paired deltas: TP {right['tp']-left['tp']:+}, FP {right['fp']-left['fp']:+}, "
              f"FN {right['fn']-left['fn']:+}, F1 {right['f1']-left['f1']:+.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
