"""Dataset pipeline: download public sources -> normalized JSONL (+ fine-tuning export)."""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .chunker import number_lines
from .config import resolve
from .languages import EXT_FOR_LANG
from .prompts import build_messages
from .sources import curated, cwe, http_session, kev, nvd, owasp

SOURCES = ("cwe", "owasp", "kev", "nvd")


def write_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def download(cfg: dict, only: list[str] | None = None, log=print) -> dict[str, str]:
    raw = resolve(cfg["data"]["raw_dir"])
    session = http_session()
    data = cfg["data"]
    steps = {
        "cwe": lambda: cwe.download(raw, session),
        "owasp": lambda: owasp.download(raw, session),
        "kev": lambda: kev.download(raw, session),
        "nvd": lambda: nvd.download(raw, session, data["nvd_cwes"], data["nvd_per_cwe"],
                                    os.environ.get("NVD_API_KEY"), log=log),
    }
    results: dict[str, str] = {}
    for name in only or SOURCES:
        log(f"[download] {name} ...")
        try:
            results[name] = f"ok -> {steps[name]()}"
        except Exception as exc:  # one failing source must not block the others
            results[name] = f"FAILED: {exc}"
        log(f"[download] {name}: {results[name]}")
    return results


def export_finetune(records: list[dict], out_dir: Path, val_percent: int = 15) -> dict:
    """Chat-format SFT data (same prompt format as the scanner): vulnerable -> finding, fixed -> []."""
    train, val = [], []
    for rec in records:
        ext = EXT_FOR_LANG.get(rec["language"], "txt")
        for variant in ("vulnerable", "fixed"):
            code = rec["vulnerable_code"] if variant == "vulnerable" else rec["fixed_code"]
            lines = code.rstrip("\n").splitlines()
            messages = build_messages(path=f"example.{ext}", language=rec["language"],
                                      numbered_code=number_lines(list(enumerate(lines, 1))),
                                      start=1, end=len(lines), total=len(lines))
            if variant == "vulnerable":
                marked = rec["vulnerable_lines"] or [1]
                answer = {"findings": [{
                    "cwe": rec["cwe"], "title": rec["title"], "severity": rec["severity"],
                    "line": marked[0], "end_line": marked[-1], "explanation": rec["explanation"],
                    "exploit": rec["exploit"], "fix": rec["fix"], "confidence": 0.95,
                }]}
            else:
                answer = {"findings": []}
            messages.append({"role": "assistant", "content": json.dumps(answer, ensure_ascii=False)})
            # split by sample id so the vulnerable and fixed variant always land in the same split
            bucket = int(hashlib.sha256(rec["id"].encode()).hexdigest(), 16) % 100
            (val if bucket < val_percent else train).append({"id": f"{rec['id']}:{variant}", "messages": messages})
    write_jsonl(out_dir / "sft_train.jsonl", train)
    write_jsonl(out_dir / "sft_val.jsonl", val)
    return {"train": len(train), "val": len(val)}


def build(cfg: dict, log=print) -> dict:
    data = cfg["data"]
    raw = resolve(data["raw_dir"])
    out = resolve(data["processed_dir"])
    out.mkdir(parents=True, exist_ok=True)

    knowledge: list[dict] = []
    examples: list[dict] = []
    names: dict[str, str] = {}
    xml = raw / "cwe" / "cwec.xml"
    if xml.exists():
        docs, demos, names = cwe.parse(xml)
        knowledge += docs
        examples += demos
        log(f"[build] CWE: {len(names)} weaknesses, {len(docs)} knowledge docs, {len(demos)} code examples")
    else:
        log("[build] CWE XML missing - run `download` first")
    owasp_dir = raw / "owasp"
    if owasp_dir.is_dir():
        docs = owasp.parse(owasp_dir)
        knowledge += docs
        log(f"[build] OWASP: {len(docs)} cheat-sheet sections")

    cur = curated.load(resolve(data["curated_dir"]))
    for rec in cur:
        rec["cwe_name"] = names.get(rec["cwe"], "")
    examples = cur + examples
    log(f"[build] curated: {len(cur)} vulnerable/fixed pairs")

    cves = nvd.parse_dir(raw / "nvd") if (raw / "nvd").is_dir() else {}
    kev_path = raw / "kev" / "kev.json"
    kev_total = kev.merge(cves, kev_path) if kev_path.exists() else 0
    cve_list = sorted(cves.values(), key=lambda r: r["id"])
    log(f"[build] CVE: {len(cve_list)} records ({kev_total} in CISA KEV)")

    write_jsonl(out / "knowledge.jsonl", knowledge)
    write_jsonl(out / "code_examples.jsonl", examples)
    write_jsonl(out / "cves.jsonl", cve_list)
    (out / "cwe_names.json").write_text(json.dumps(names, ensure_ascii=False, indent=1), encoding="utf-8")
    finetune = export_finetune(cur, resolve(data["finetune_dir"]))

    stats = {
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cwe_entries": len(names),
        "knowledge": {"total": len(knowledge), "by_kind": dict(Counter(k["kind"] for k in knowledge))},
        "code_examples": {
            "total": len(examples),
            "by_source": dict(Counter(e["source"] for e in examples)),
            "by_language": dict(Counter(e["language"] for e in examples).most_common()),
            "curated_by_language": dict(Counter(e["language"] for e in cur).most_common()),
            "curated_by_cwe": dict(Counter(e["cwe"] for e in cur).most_common()),
        },
        "cves": {
            "total": len(cve_list),
            "kev": sum(1 for c in cve_list if c.get("kev")),
            "top_cwes": dict(Counter(c["cwes"][0] for c in cve_list if c["cwes"]).most_common(20)),
        },
        "finetune": finetune,
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    return stats
