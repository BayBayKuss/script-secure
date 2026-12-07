"""Split source files into line-numbered chunks that fit the LLM context."""
from __future__ import annotations

import re

HEADER_RE = re.compile(
    r"^\s*(import\s|from\s+\S+\s+import\s|package\s|using\s|require[\s(]|require_once|include_once|"
    r"const\s+\w+\s*=\s*require\(|const\s+\{[^}]*\}\s*=\s*require\(|<\?php|use\s+[\w\\]+)"
)


def number_lines(numbered: list[tuple[int, str]]) -> str:
    """Render [(line_no, text)] as `  12 | code`. A `...` row marks skipped lines."""
    if not numbered:
        return ""
    width = len(str(numbered[-1][0]))
    rows = []
    prev = None
    for number, text in numbered:
        if prev is not None and number != prev + 1:
            rows.append(" " * width + " | ...")
        rows.append(f"{number:>{width}} | {text}")
        prev = number
    return "\n".join(rows)


def header_lines(lines: list[str], limit: int = 30) -> list[tuple[int, str]]:
    """Import / package lines from the top of the file, used as context for later chunks."""
    out = []
    for number, text in enumerate(lines[:120], 1):
        if HEADER_RE.match(text):
            out.append((number, text))
            if len(out) >= limit:
                break
    return out


def chunk_spans(lines: list[str], max_lines: int, overlap: int) -> list[tuple[int, int]]:
    """1-based inclusive (start, end) spans; prefers to cut at blank lines."""
    total = len(lines)
    if total <= max_lines:
        return [(1, total)]
    spans = []
    start = 1
    while start <= total:
        end = min(total, start + max_lines - 1)
        if end < total:
            floor = start + (max_lines * 3) // 4
            for j in range(end, floor, -1):
                if not lines[j - 1].strip():
                    end = j
                    break
        spans.append((start, end))
        if end >= total:
            break
        start = max(end - overlap + 1, start + 1)
    return spans
