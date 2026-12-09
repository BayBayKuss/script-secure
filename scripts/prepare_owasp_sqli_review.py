"""Prepare a blinded source-to-sink review packet for RAG-only SQLi false positives.

The generated source snippets and answer key belong under ignored reports/ and must
not be committed or added to the delivery archive (the upstream corpus is GPL-2.0).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.config import resolve
from vulnscan.dataset import read_jsonl
from vulnscan.ingest import example_doc


REVIEW_SCALE = {
    "mechanism_relevance": "0 unrelated/misleading; 1 same topic only; 2 useful related source/sink or safe-flow; 3 strong match to the concrete code pattern",
    "vulnerability_assessment": "safe / vulnerable / uncertain",
    "error_taxonomy": [
        "trusted_constant", "parameterized_value", "allowlist_or_validation",
        "sanitizer_or_encoder", "unreachable_source_or_branch", "incomplete_context",
        "retrieval_mismatch", "model_flow_reasoning", "wrong_location", "other",
    ],
}


def _blind_source(text: str, case_id: str) -> str:
    """Remove Java comments outside literals without damaging URL/string contents."""
    out = []
    i = 0
    state = "code"
    while i < len(text):
        char = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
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
            elif char == "'":
                state = "char"
            out.append(char)
            i += 1
            continue
        if state in ("string", "char"):
            out.append(char)
            if char == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
            i += 1
            continue
        if state == "line_comment":
            if char == "\n":
                out.append(char)
                state = "code"
            i += 1
            continue
        if state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                i += 2
            else:
                if char == "\n":
                    out.append(char)
                i += 1
    text = "".join(out)
    text = text.replace(case_id, "REVIEW_CASE")
    text = re.sub(r"/sqli-\d+/", "/review/", text)
    return "\n".join(line.rstrip() for line in text.splitlines()).strip() + "\n"


def _load_selected(no_rag_path: Path, rag_path: Path, cases_path: Path) -> list[tuple[dict, dict, dict]]:
    no_rag = json.loads(no_rag_path.read_text(encoding="utf-8"))
    rag = json.loads(rag_path.read_text(encoding="utf-8"))
    for field in ("model", "embed_model", "dataset_revision", "sample_manifest_sha256"):
        if no_rag.get(field) != rag.get(field):
            raise ValueError(f"no-RAG and RAG reports are not paired: {field} differs")
    cases = [json.loads(line) for line in cases_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    by_case = {row["case_id"]: row for row in cases}
    no_files = no_rag["metrics"]["files"]
    rag_files = rag["metrics"]["files"]
    selected = []
    for case_id, result in rag_files.items():
        baseline = no_files.get(case_id, {})
        metadata = by_case.get(case_id)
        if (metadata and metadata.get("expected") == "safe" and metadata.get("cwe") == "CWE-89"
                and result.get("findings") and not baseline.get("findings")):
            selected.append((metadata, baseline, result))
    selected.sort(key=lambda item: item[0]["case_id"])
    return selected


def prepare(args: argparse.Namespace) -> tuple[list[dict], list[dict], list[dict]]:
    reports = resolve("reports").resolve()
    output_dir = args.output_dir.resolve()
    if not output_dir.is_relative_to(reports):
        raise ValueError("output directory must remain under ignored reports/")

    selected = _load_selected(args.no_rag, args.rag, args.cases)
    if len(selected) != 5:
        raise ValueError(f"expected five new safe CWE-89 alarms in the paired run, found {len(selected)}")

    trace_rows = [json.loads(line) for line in args.trace.read_text(encoding="utf-8").splitlines() if line.strip()]
    example_records = {}
    processed = resolve(args.processed_dir)
    for record in read_jsonl(processed / "code_examples.jsonl"):
        for doc in example_doc(record):
            try:
                enriched = json.loads(doc[3].get("record", "{}"))
            except json.JSONDecodeError:
                continue
            if enriched.get("id"):
                example_records[enriched["id"]] = enriched

    blinded, answer_key = [], []
    for index, (metadata, baseline, result) in enumerate(selected, 1):
        case_id = metadata["case_id"]
        findings = [finding for finding in result.get("findings", []) if finding.get("cwe") == "CWE-89"]
        if not findings:
            raise ValueError(f"new alarm {case_id} has no CWE-89 finding")
        finding = findings[0]
        matching = [row for row in trace_rows
                    if row.get("file") == metadata["path"]
                    and row.get("start", 0) <= finding.get("line", 0) <= row.get("end", 0)
                    and any(hint.get("cwe") == "CWE-89" for hint in row.get("hints", []))]
        if len(matching) != 1:
            raise ValueError(f"expected one CWE-89 retrieval trace for {case_id}, found {len(matching)}")
        trace = matching[0]
        contexts = []
        scores = []
        for condition, source_trace in (("main_rag", trace),):
            examples = []
            for example_id in source_trace.get("selected_examples", []):
                record = example_records.get(example_id)
                if not record:
                    raise ValueError(f"retrieved example {example_id} is absent from processed corpus")
                examples.append({
                    "title": record.get("title", example_id),
                    "cwe": record.get("cwe", ""),
                    "language": record.get("language", ""),
                    "example_kind": record.get("example_kind", "vulnerable"),
                    "code": record.get("vulnerable_code", ""),
                    "fixed_code": record.get("fixed_code", ""),
                    "explanation": record.get("explanation", ""),
                })
                scores.append({"condition": condition, "example_index": len(examples) - 1,
                               "title": record.get("title", example_id),
                               "mechanism_relevance": None, "note": ""})
            contexts.append({"condition": condition, "examples": examples,
                             "knowledge_titles": source_trace.get("selected_knowledge", [])})

        source = (args.source_root / metadata["path"]).read_text(encoding="utf-8", errors="replace")
        blind = _blind_source(source, case_id)
        ref = f"FLOW-400-{index:02d}"
        blinded.append({
            "review_ref": ref,
            "language": "Java",
            "code": blind,
            "retrieved_contexts": contexts,
            "review_scale": REVIEW_SCALE,
            "review": {"assessment": "", "source_to_sink": "", "context_scores": scores,
                       "taxonomy": [], "notes": ""},
        })
        answer_key.append({
            "review_ref": ref,
            "case_id": case_id,
            "expected": metadata.get("expected"),
            "cwe": metadata.get("cwe"),
            "no_rag": {"finding_count": len(baseline.get("findings", [])),
                       "findings": baseline.get("findings", [])},
            "main_rag": {"finding_count": len(result.get("findings", [])),
                         "findings": result.get("findings", [])},
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "trace_selected_examples": trace.get("selected_examples", []),
        })

    reviewer_1, reviewer_2 = copy.deepcopy(blinded), copy.deepcopy(blinded)
    random.Random("owasp-sqli-review-400-r1").shuffle(reviewer_1)
    random.Random("owasp-sqli-review-400-r2").shuffle(reviewer_2)
    return reviewer_1, reviewer_2, answer_key


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-rag", type=Path, default=Path("reports/owasp_java_50perclass_20261209-032430_no-rag.json"))
    parser.add_argument("--rag", type=Path, default=Path("reports/owasp_java_50perclass_20261209-032430_rag.json"))
    parser.add_argument("--cases", type=Path, default=Path("reports/owasp_java_50perclass_20261209-032430_cases.jsonl"))
    parser.add_argument("--trace", type=Path, default=Path("reports/owasp_java_50perclass_trace_rag.jsonl"))
    parser.add_argument("--source-root", type=Path, default=Path("data/external/BenchmarkJava"))
    parser.add_argument("--processed-dir", default="data/processed")
    parser.add_argument("--output-dir", type=Path, default=Path("reports/owasp_sqli_review_400"))
    parser.add_argument("--force-overwrite", action="store_true",
                        help="replace an existing packet, discarding any reviewer annotations")
    args = parser.parse_args()
    out = args.output_dir.resolve()
    existing = [out / name for name in ("reviewer_1.jsonl", "reviewer_2.jsonl", "answer_key.jsonl") if (out / name).exists()]
    if existing and not args.force_overwrite:
        raise SystemExit("review packet files already exist; choose a new --output-dir or pass --force-overwrite only if annotations may be discarded")
    reviewer_1, reviewer_2, answer_key = prepare(args)
    out.mkdir(parents=True, exist_ok=True)
    reviewer_dir = Path("reports") / out.relative_to(resolve("reports").resolve())
    reviewer_dir = reviewer_dir.as_posix()
    _write_jsonl(out / "reviewer_1.jsonl", reviewer_1)
    _write_jsonl(out / "reviewer_2.jsonl", reviewer_2)
    _write_jsonl(out / "answer_key.jsonl", answer_key)
    (out / "README.md").write_text(
        "# OWASP 400-vaka CWE-89 safe-flow incelemesi\n\n"
        "İki reviewer kendi JSONL formunu bağımsız doldursun. Beklenen etiket ve model kararlarını içeren `answer_key.jsonl` iki form tamamlanana kadar açmayın. Bu beş vaka OWASP BenchmarkJava geliştirme setinden gelir; bağımsız holdout değildir. Reviewer kodundaki BenchmarkTest kimlikleri ve yorumlar temizlenmiştir. GPL-2.0 kaynak kodu yalnızca ignore edilen `reports/` altında tutulur; Git veya `rag.zip` içine almayın.\n\n"
        "UI üretimi:\n\n```bash\n"
        f"python scripts/build_sqli_flow_review_ui.py --input {reviewer_dir}/reviewer_1.jsonl --output {reviewer_dir}/reviewer_1.html\n"
        f"python scripts/build_sqli_flow_review_ui.py --input {reviewer_dir}/reviewer_2.jsonl --output {reviewer_dir}/reviewer_2.html\n"
        "```\n\n"
        "Her reviewer safe/vulnerable/uncertain assessment, source-to-sink gerekçesi, retrieved örnek başına 0–3 relevance ve error taxonomy seçimini tamamlasın. İki bağımsız export gelmeden answer key'i incelemeyin. Var olan reviewer JSONL dosyalarını bilerek yenilemek için generator'da `--force-overwrite` gerekir; bu reviewer annotations siler.\n", encoding="utf-8")
    print(f"prepared 5 blinded cases: {out}; answer key is separate; no code was added to Git")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
