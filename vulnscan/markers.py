"""`VULN` markers used to label curated samples and benchmark sources.

A marker is an end-of-line comment: `# VULN` (curated samples, CWE comes from the metadata) or
`// VULN:CWE-89` / `# VULN:CWE-89,CWE-79` (benchmark sources). Markers are stripped before any
code is shown to a model, so the labels never leak into the prompt.
"""
from __future__ import annotations

import re

MARKER_RE = re.compile(r"\s*(?:#|//)\s*VULN(?::(?P<cwes>CWE-\d+(?:\s*,\s*CWE-\d+)*))?\s*$")


def strip_markers(code: str) -> tuple[str, list[tuple[int, list[str]]]]:
    """Return (clean code, [(line_number, [cwe, ...]), ...])."""
    clean: list[str] = []
    marks: list[tuple[int, list[str]]] = []
    for number, line in enumerate(code.splitlines(), 1):
        match = MARKER_RE.search(line)
        if match:
            line = line[:match.start()].rstrip()
            cwes = [c.strip() for c in match.group("cwes").split(",")] if match.group("cwes") else []
            marks.append((number, cwes))
        clean.append(line)
    text = "\n".join(clean)
    if code.endswith("\n"):
        text += "\n"
    return text, marks
