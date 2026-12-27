"""Scan orchestration: discover files -> chunk -> hints -> retrieve -> LLM -> de-duplicate."""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from .analyzer import Analyzer, Finding
from .chunker import chunk_spans, header_lines, number_lines
from .config import resolve
from .cwe_groups import same_family
from .hints import Hint, find_hints
from .languages import detect_language
from .java_reachability import (
    annotate_java_method_constants,
    fold_java_constant_branches,
    find_statically_safe_java_sql_methods,
    propagate_java_method_constants,
)
from .ollama_client import OllamaClient, OllamaError
from .retriever import RetrievedContext, Retriever
from .verifier import Verifier
from .followup import HintFollowup


@dataclass
class Job:
    path: Path
    rel: str
    language: str
    start: int
    end: int
    total: int
    lines: list[str]
    numbered: str
    hints: list[Hint]
    context: RetrievedContext | None = None
    constant_branches_folded: int = 0
    static_flow_annotations: int = 0
    statically_safe_sql_methods: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    model: str
    embed_model: str
    use_rag: bool
    use_hints: bool
    started_at: str
    files: list[str] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    chunks: int = 0
    seconds: float = 0.0
    llm_seconds: float = 0.0
    retrieval_seconds: float = 0.0
    retrieval_prefetch_seconds: float = 0.0
    retrieval_embedding_cache: dict = field(default_factory=dict)
    output_tokens: int = 0
    truncated_chunks: int = 0
    errors: list[str] = field(default_factory=list)
    chunk_stats: list[dict] = field(default_factory=list)
    constant_branches_folded: int = 0
    static_flow_annotations: int = 0
    statically_safe_sql_methods: int = 0
    rejected_findings: list[dict] = field(default_factory=list)   # finding + control_line/control_code/rejection_reason
    followup: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)              # second-pass cost and outcomes; empty when off

    def to_dict(self) -> dict:
        data = {k: v for k, v in self.__dict__.items() if k != "findings"}
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def discover_files(target: Path, scan_cfg: dict, skipped_files: list[Path] | None = None) -> list[Path]:
    if target.is_file():
        return [target] if detect_language(target) else []
    exclude = set(scan_cfg["exclude_dirs"])
    max_bytes = scan_cfg["max_file_kb"] * 1024
    found = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in exclude and not d.startswith("."))
        for name in sorted(files):
            path = Path(root) / name
            if detect_language(path) is None or name.endswith((".min.js", ".bundle.js")):
                continue
            if path.stat().st_size > max_bytes:
                if skipped_files is not None:
                    skipped_files.append(path)
                continue
            found.append(path)
    return found


def dedupe(findings: list[Finding]) -> list[Finding]:
    kept: list[Finding] = []
    for f in sorted(findings, key=lambda x: -x.confidence):
        if any(k.file == f.file and abs(k.line - f.line) <= 2 and same_family(k.cwe, f.cwe) for k in kept):
            continue
        kept.append(f)
    return sorted(kept, key=lambda x: (x.file, x.line))


def filter_statically_safe_java_sql_findings(findings: list[Finding], jobs: list[Job]) -> list[Finding]:
    """Remove SQL-injection findings only inside methods with proven-safe SQL sinks."""
    safe_ranges = {
        job.rel: job.statically_safe_sql_methods
        for job in jobs if job.language == "java" and job.statically_safe_sql_methods
    }
    def is_sql_injection(finding: Finding) -> bool:
        if same_family(finding.cwe, "CWE-89"):
            return True
        text = f"{finding.title} {finding.explanation}"
        return bool(re.search(r"\bsql\b", text, re.IGNORECASE)
                    and re.search(r"\b(?:inject(?:ion|ed|ing)?|enjeksiyon|enjekte)\b",
                                  text, re.IGNORECASE))

    return [finding for finding in findings
            if not (is_sql_injection(finding) and finding.file in safe_ranges
                    and any(start <= finding.line <= end
                            for start, end in safe_ranges[finding.file]))]


def filter_statically_safe_argv_findings(findings: list[Finding], jobs: list[Job]) -> list[Finding]:
    """Drop CWE-78 claims only when the nearby sink uses a direct argv API, not a shell.

    This is intentionally a narrow false-positive guard, not a general taint analysis.
    Ambiguous calls and shell invocation are retained for the model/reviewer.
    """
    by_file = {job.rel: job for job in jobs}
    direct_argv = {
        "python": r"\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\(\s*\[",
        "javascript": r"\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(",
        "typescript": r"\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(",
        "java": r"\bnew\s+ProcessBuilder\s*\(",
        "kotlin": r"\bProcessBuilder\s*\(",
        "go": r"\bexec\.Command\s*\(",
        "csharp": r"\bArgumentList\.Add\s*\(",
        "php": r"\bproc_open\s*\(\s*\[",
    }
    shells = re.compile(r"(?:\b(?:sh|bash|dash|zsh)\b.{0,30}(?:-c|/c)|\bcmd(?:\.exe)?\b.{0,20}/c|\bshell\s*=\s*true|\bUseShellExecute\s*=\s*true)", re.I)
    retained = []
    for finding in findings:
        job = by_file.get(finding.file)
        if not job or finding.cwe != "CWE-78" or job.language not in direct_argv:
            retained.append(finding)
            continue
        lo, hi = max(1, finding.line - 5), min(len(job.lines), finding.end_line + 5)
        window = "\n".join(job.lines[lo - 1:hi])
        if re.search(direct_argv[job.language], window) and not shells.search(window):
            continue
        retained.append(finding)
    return retained


def _load_cwe_names(cfg: dict) -> dict:
    path = resolve(cfg["data"]["processed_dir"]) / "cwe_names.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def build_jobs(paths: list[Path], base: Path, scan_cfg: dict) -> tuple[list[str], list[Job]]:
    """Numbered, overlapping chunks with static hints for every file (shared by `scan` and `context`)."""
    files, jobs = [], []
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        language = detect_language(path)
        fold_events = []
        flow_annotations = 0
        safe_sql_methods = []
        if language == "java":
            text, fold_events = fold_java_constant_branches(text)
            if scan_cfg.get("static_suppression", False):
                text, flow_annotations = annotate_java_method_constants(text)
                proof_source, _ = propagate_java_method_constants(text)
                safe_sql_methods = find_statically_safe_java_sql_methods(proof_source)
        lines = text.splitlines()
        if not any(line.strip() for line in lines):
            continue
        rel = path.relative_to(base).as_posix() if path != base else path.name
        files.append(rel)
        header = header_lines(lines)
        for job_index, (start, end) in enumerate(chunk_spans(lines, scan_cfg["max_chunk_lines"], scan_cfg["chunk_overlap"])):
            body = [(n, lines[n - 1]) for n in range(start, end + 1)]
            context_header = [h for h in header if h[0] < start] if start > 1 else []
            code = "\n".join(lines[start - 1:end])
            jobs.append(Job(path, rel, language, start, end, len(lines), lines,
                            number_lines(context_header + body), find_hints(code, language, start),
                            constant_branches_folded=len(fold_events) if job_index == 0 else 0,
                            static_flow_annotations=flow_annotations if job_index == 0 else 0,
                            statically_safe_sql_methods=safe_sql_methods if job_index == 0 else []))
    return files, jobs


class Scanner:
    def __init__(self, cfg: dict, model: str | None = None, use_rag: bool = True, use_hints: bool = True,
                 out_language: str | None = None, console: Console | None = None):
        self.cfg = cfg
        self.console = console or Console()
        self.model = model or cfg["ollama"]["llm_model"]
        self.use_rag = use_rag
        self.use_hints = use_hints
        self.out_language = out_language or cfg["scan"]["report_language"]
        self.client = OllamaClient.from_config(cfg)
        if not self.client.has_model(self.model):
            raise OllamaError(f"model {self.model} is not installed - run: ollama pull {self.model}")
        self.retriever: Retriever | None = None
        if use_rag:
            self.retriever = Retriever.from_config(cfg)
            self.retriever.check_ready()
        self.analyzer = Analyzer(cfg, self.client, self.model, self.out_language, use_hints)
        self.verifier = Verifier(self.client, self.model, self.analyzer.options, self.analyzer.think,
                                 self.out_language) if cfg["scan"].get("verify_findings", False) else None
        self.followup = HintFollowup(self.client, self.model, self.analyzer.options, self.analyzer.think,
                                     self.out_language) if use_hints and cfg["scan"].get("followup_hints", False) else None
        self.cwe_names = _load_cwe_names(cfg)

    def _followup(self, result: ScanResult, jobs: list[Job]) -> None:
        pending = []
        for job in jobs:
            for hint in job.hints:
                if any(f.file == job.rel and abs(f.line - hint.line) <= 4
                       and same_family(f.cwe, hint.cwe) for f in result.findings):
                    continue
                if any(j.rel == job.rel and abs(h.line - hint.line) <= 2
                       and same_family(h.cwe, hint.cwe) for j, h in pending):
                    continue
                pending.append((job, hint))
        checks = []
        for initial, hint in pending:
            job = max((j for j in jobs if j.rel == initial.rel and j.start <= hint.line <= j.end),
                      key=lambda j: min(hint.line - j.start, j.end - hint.line))
            started = time.perf_counter()
            finding, stats = self.followup.check(job, hint)
            checks.append({"file": job.rel, "line": hint.line, "cwe": hint.cwe,
                           "seconds": time.perf_counter() - started, **stats})
            if "error" in stats:
                result.errors.append(f"{job.rel}:{hint.line}: follow-up failed: {stats['error']}")
            if finding:
                result.findings.append(finding)
        result.followup = {"calls": len(checks), "added": sum(c["outcome"] == "added" for c in checks),
                           **{key: round(sum(c[key] for c in checks), 2 if key == "seconds" else 0)
                              for key in ("seconds", "prompt_tokens", "output_tokens")}, "checks": checks}
        result.llm_seconds += result.followup["seconds"]
        result.output_tokens += result.followup["output_tokens"]

    def _verify(self, result: ScanResult, jobs: list[Job]) -> None:
        """Second pass: move findings blocked by a control that exists in the source to `rejected_findings`."""
        kept, checks = [], []
        for f in result.findings:
            # overlapping chunks: use the one that shows the most code around the finding
            job = max((j for j in jobs if j.rel == f.file and j.start <= f.line <= j.end),
                      key=lambda j: min(f.line - j.start, j.end - f.line), default=None)
            if job is None:
                kept.append(f)
                continue
            started = time.perf_counter()
            rejection, stats = self.verifier.verify(f, job.numbered, job.lines)
            checks.append({"file": f.file, "line": f.line, "cwe": f.cwe,
                           "seconds": round(time.perf_counter() - started, 2), **stats})
            if "error" in stats:
                result.errors.append(f"{f.file}:{f.line}: verification failed, finding kept: {stats['error']}")
            if rejection:
                result.rejected_findings.append({**f.to_dict(), **rejection})
            else:
                kept.append(f)
        result.findings = kept
        result.verification = {"calls": len(checks), "rejected": len(result.rejected_findings),
                               **{key: round(sum(c[key] for c in checks), 1)
                                  for key in ("seconds", "prompt_tokens", "output_tokens")},
                               "checks": checks}
        result.llm_seconds += result.verification["seconds"]
        result.output_tokens += result.verification["output_tokens"]

    def scan(self, target: Path, files: list[Path] | None = None,
             retrieval_trace: Path | None = None) -> ScanResult:
        """Scan a file or directory; `files` restricts a directory scan to the given paths."""
        target = target.resolve()
        base = target if target.is_dir() else target.parent
        started = time.time()
        result = ScanResult(target=str(target), model=self.model, embed_model=self.cfg["ollama"]["embed_model"],
                            use_rag=self.use_rag, use_hints=self.use_hints,
                            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        skipped: list[Path] = []
        paths = [p.resolve() for p in files] if files is not None else discover_files(target, self.cfg["scan"], skipped)
        result.skipped_files = [p.relative_to(base).as_posix() for p in skipped]
        for path in result.skipped_files:
            self.console.print(f"[yellow]skipped oversized file[/] {escape(path)}")
        result.files, jobs = build_jobs(paths, base, self.cfg["scan"])
        result.chunks = len(jobs)
        result.constant_branches_folded = sum(job.constant_branches_folded for job in jobs)
        result.static_flow_annotations = sum(job.static_flow_annotations for job in jobs)
        result.statically_safe_sql_methods = sum(len(job.statically_safe_sql_methods) for job in jobs)
        if not jobs:
            self.console.print("[yellow]no supported source files found[/]")
            return result

        columns = (TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(), TimeElapsedColumn())
        trace_records: list[dict] = []
        with Progress(*columns, console=self.console, transient=False) as progress:
            if self.retriever:                     # phase 1: retrieval (embedding model)
                task = progress.add_task("retrieving context", total=len(jobs))
                retrieval_batch_size = 64
                for batch_start in range(0, len(jobs), retrieval_batch_size):
                    batch = jobs[batch_start:batch_start + retrieval_batch_size]
                    codes = ["\n".join(job.lines[job.start - 1:job.end]) for job in batch]
                    prefetch_started = time.perf_counter()
                    self.retriever.prefetch_chunks([(code, job.start, job.hints)
                                                   for job, code in zip(batch, codes)])
                    prefetch_elapsed = time.perf_counter() - prefetch_started
                    result.retrieval_prefetch_seconds += prefetch_elapsed
                    result.retrieval_seconds += prefetch_elapsed
                    for job, code in zip(batch, codes):
                        retrieval_started = time.perf_counter()
                        job.context = self.retriever.for_chunk(job.language, code, job.start, job.hints,
                                                               include_trace=retrieval_trace is not None)
                        result.retrieval_seconds += time.perf_counter() - retrieval_started
                        if retrieval_trace is not None:
                            trace_records.append({
                                "file": job.rel, "language": job.language, "start": job.start, "end": job.end,
                                "hints": [{"line": h.line, "cwe": h.cwe, "rule": h.rule} for h in job.hints],
                                "retrieval_seconds": round(time.perf_counter() - retrieval_started, 4),
                                "selected_examples": job.context.summary()["examples"],
                                "selected_knowledge": job.context.summary()["knowledge"],
                                "trace": job.context.trace,
                            })
                        progress.advance(task)
            task = progress.add_task(f"analyzing with {self.model}", total=len(jobs))
            raw: list[Finding] = []
            for job in jobs:                        # phase 2: LLM analysis
                progress.update(task, description=f"analyzing {escape(job.rel)}:{job.start}-{job.end}")
                context_text = job.context.render(self.cfg["rag"]["max_context_chars"]) if job.context else ""
                findings, stats = self.analyzer.analyze(
                    rel_path=job.rel, language=job.language, numbered=job.numbered, start=job.start, end=job.end,
                    total=job.total, hints=job.hints, context_text=context_text, lines=job.lines)
                if "error" in stats:
                    result.errors.append(f"{job.rel}:{job.start}-{job.end}: {stats['error']}")
                result.llm_seconds += stats.get("seconds", 0)
                result.output_tokens += stats.get("output_tokens", 0)
                result.truncated_chunks += int(bool(stats.get("truncated")))
                result.chunk_stats.append({"file": job.rel, "start": job.start, "end": job.end,
                                           "hints": len(job.hints),
                                           "context_chars": len(context_text),
                                           "retrieved": job.context.summary() if job.context else None, **stats})
                raw.extend(findings)
                progress.advance(task)
        if retrieval_trace is not None:
            retrieval_trace.parent.mkdir(parents=True, exist_ok=True)
            retrieval_trace.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n"
                                                     for item in trace_records), encoding="utf-8")

        if self.retriever:
            result.retrieval_embedding_cache = self.retriever.embedding_cache_summary()

        if self.cfg["scan"].get("static_suppression", False):
            raw = filter_statically_safe_java_sql_findings(raw, jobs)
            raw = filter_statically_safe_argv_findings(raw, jobs)
        result.findings = dedupe(raw)
        if getattr(self, "followup", None):
            self._followup(result, jobs)
        for f in result.findings:
            f.cwe_name = self.cwe_names.get(f.cwe, "")
        if self.verifier and result.findings:
            self._verify(result, jobs)
        if self.retriever and self.cfg["rag"]["top_k_cves"] > 0 and result.findings:
            retrieval_started = time.perf_counter()
            similar = self.retriever.similar_cves([(f.cwe, f"{f.title}. {f.explanation}") for f in result.findings],
                                                  self.cfg["rag"]["top_k_cves"])
            result.retrieval_seconds += time.perf_counter() - retrieval_started
            for f, cves in zip(result.findings, similar):
                f.similar_cves = cves
        result.seconds = round(time.time() - started, 1)
        result.llm_seconds = round(result.llm_seconds, 1)
        result.retrieval_seconds = round(result.retrieval_seconds, 1)
        result.retrieval_prefetch_seconds = round(result.retrieval_prefetch_seconds, 1)
        return result
