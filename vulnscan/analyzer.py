"""LLM analysis of one code chunk -> validated findings."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field

from .hints import Hint, format_hints
from .ollama_client import OllamaClient, OllamaError
from .prompts import build_messages, findings_schema

CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.I)
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Finding:
    file: str
    language: str
    cwe: str
    title: str
    severity: str
    line: int
    end_line: int
    explanation: str
    exploit: str
    fix: str
    confidence: float
    source: str = ""
    cwe_name: str = ""
    code: str = ""
    similar_cves: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_cwe(value) -> str:
    match = CWE_RE.search(str(value))
    if match:
        return f"CWE-{int(match.group(1))}"
    text = str(value).strip()
    return f"CWE-{int(text)}" if text.isdigit() else "CWE-UNKNOWN"


def normalize_finding_cwe(item: dict) -> str:
    """Prefer the specific IDOR weakness when a model emits its obsolete CWE-264 parent."""
    cwe = normalize_cwe(item.get("cwe", ""))
    if cwe == "CWE-264":
        description = f"{item.get('title', '')} {item.get('explanation', '')}"
        if re.search(r"\bIDOR\b|insecure direct object reference", description, re.IGNORECASE):
            return "CWE-639"
    return cwe


def _loads(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def parse_findings(content: str) -> list[dict]:
    """Parse the model answer; salvages complete findings from a truncated JSON answer."""
    start, end = content.find("{"), content.rfind("}")
    if start == -1 or end <= start:
        return []
    data = _loads(content[start:end + 1])
    if data is None:
        body = content[start:end + 1]
        for _ in range(20):                    # close the array after the last complete object, else cut back
            data = _loads(body + "]}")
            if data is not None:
                break
            cut = body.rfind("}", 0, len(body) - 1)
            if cut <= 0:
                break
            body = body[:cut + 1]
    if isinstance(data, dict):
        items = data.get("findings", [])
    elif isinstance(data, list):
        items = data
    else:
        items = []
    return [item for item in items if isinstance(item, dict)]


def _int(value) -> int | None:
    try:
        return int(str(value).strip().split("-")[0])
    except (TypeError, ValueError):
        return None


class Analyzer:
    def __init__(self, cfg: dict, client: OllamaClient, model: str, out_language: str = "en",
                 use_hints: bool = True):
        o = cfg["ollama"]
        self.client = client
        self.model = model
        self.out_language = out_language
        self.use_hints = use_hints
        self.think = o["think"]
        self.min_confidence = cfg["scan"]["min_confidence"]
        self.max_context_chars = cfg["rag"]["max_context_chars"]
        self.grounding_instructions = cfg["rag"].get("grounding_instructions", "")
        self.require_source_for_finding = cfg["rag"].get("require_source_for_finding", False)
        # presence_penalty 0: a positive value penalizes repeated JSON tokens (quotes, braces) and breaks the
        # structured output. Temperature stays at the model default unless configured: thinking models loop at
        # low temperatures ("Wait, I should check ..." until num_predict is exhausted).
        self.options = {"num_ctx": o["num_ctx"], "num_predict": o["num_predict"], "seed": o["seed"],
                        "presence_penalty": 0.0}
        if o.get("temperature") is not None:
            self.options["temperature"] = o["temperature"]

    def analyze(self, *, rel_path: str, language: str, numbered: str, start: int, end: int, total: int,
                hints: list[Hint], context_text: str = "", lines: list[str] | None = None) -> tuple[list[Finding], dict]:
        messages = build_messages(
            out_language=self.out_language, grounding_instructions=self.grounding_instructions,
            path=rel_path, language=language, numbered_code=numbered,
            start=start, end=end, total=total,
            hints_text=format_hints(hints) if self.use_hints else "",
            context_text=context_text,
        )
        result = None
        for attempt in range(2):
            # Ollama aborts degenerate generations ("token repeat limit reached"); a new seed usually avoids the loop
            options = dict(self.options, seed=self.options["seed"] + attempt)
            try:
                result = self.client.chat(self.model, messages, schema=findings_schema(self.require_source_for_finding), think=self.think,
                                          options=options)
                break
            except OllamaError as exc:
                if attempt == 1 or "not reachable" in str(exc):
                    return [], {"error": str(exc), "seconds": 0, "output_tokens": 0, "prompt_tokens": 0}

        findings: list[Finding] = []
        for item in parse_findings(result.content):
            line = _int(item.get("line"))
            if line is None or not 1 <= line <= total:
                continue
            end_line = _int(item.get("end_line")) or line
            end_line = min(max(end_line, line), total)
            try:
                confidence = max(0.0, min(1.0, float(item.get("confidence", 0.5))))
            except (TypeError, ValueError):
                confidence = 0.5
            if confidence < self.min_confidence:
                continue
            severity = str(item.get("severity", "medium")).lower()
            findings.append(Finding(
                file=rel_path, language=language, cwe=normalize_finding_cwe(item),
                title=str(item.get("title", "")).strip()[:200],
                severity=severity if severity in SEVERITIES else "medium",
                line=line, end_line=end_line,
                explanation=str(item.get("explanation", "")).strip(),
                exploit=str(item.get("exploit", "")).strip(),
                fix=str(item.get("fix", "")).strip(),
                confidence=round(confidence, 2),
                source=str(item.get("source", "")).strip(),
                code="\n".join(lines[line - 1:end_line]) if lines else "",
            ))
        stats = {
            "seconds": round(result.seconds, 1),
            "prompt_tokens": result.prompt_tokens,
            "output_tokens": result.output_tokens,
            "thinking_chars": len(result.thinking),
            "truncated": result.done_reason == "length",
            "raw_findings": len(findings),
        }
        return findings, stats
