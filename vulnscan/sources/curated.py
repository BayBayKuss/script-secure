"""Hand-written, reviewed vulnerable/fixed code pairs for backend languages (data/curated/*.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml

from ..markers import strip_markers

REQUIRED = ("id", "language", "cwe", "severity", "title", "vulnerable", "fixed", "explanation", "exploit", "fix")


def load(curated_dir: Path) -> list[dict]:
    records: list[dict] = []
    seen: set[str] = set()
    problems: list[str] = []
    for path in sorted(curated_dir.glob("*.yaml")):
        with path.open(encoding="utf-8") as fh:
            items = yaml.safe_load(fh) or []
        for item in items:
            missing = [k for k in REQUIRED if not item.get(k)]
            if missing:
                problems.append(f"{path.name}:{item.get('id', '?')} missing {missing}")
                continue
            if item["id"] in seen:
                problems.append(f"{path.name}: duplicate id {item['id']}")
                continue
            seen.add(item["id"])
            code, marks = strip_markers(item["vulnerable"])
            if not marks:
                problems.append(f"{path.name}:{item['id']} has no VULN marker")
            fixed, _ = strip_markers(item["fixed"])
            records.append({
                "id": item["id"],
                "source": "curated",
                "language": item["language"],
                "framework": item.get("framework", ""),
                "cwe": item["cwe"],
                "cwe_name": "",
                "severity": item["severity"],
                "title": item["title"].strip(),
                "vulnerable_code": code.rstrip() + "\n",
                "vulnerable_lines": [line for line, _ in marks],
                "fixed_code": fixed.rstrip() + "\n",
                "explanation": " ".join(item["explanation"].split()),
                "exploit": item["exploit"].strip(),
                "fix": " ".join(item["fix"].split()),
                "url": "",
            })
    if problems:
        raise ValueError("curated dataset problems:\n  " + "\n  ".join(problems))
    return records
