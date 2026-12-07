"""NVD CVE API 2.0: the newest CVEs for each CWE we care about.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
Without an API key the NVD allows 5 requests / 30 s, so the downloader sleeps between calls.
Set the NVD_API_KEY environment variable to go ~10x faster.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import get_json

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def download(raw_dir: Path, session, cwes: list[str], per_cwe: int, api_key: str | None = None,
             log=print, max_age_days: int = 7) -> Path:
    out_dir = raw_dir / "nvd"
    out_dir.mkdir(parents=True, exist_ok=True)
    if api_key:
        session.headers["apiKey"] = api_key
    delay = 0.8 if api_key else 6.5
    for i, cwe in enumerate(cwes, 1):
        target = out_dir / f"{cwe}.json"
        if target.exists() and time.time() - target.stat().st_mtime < max_age_days * 86400:
            log(f"  [{i}/{len(cwes)}] {cwe}: cached")
            continue
        head = get_json(session, API, params={"cweId": cwe, "resultsPerPage": 1})
        total = int(head.get("totalResults", 0))
        time.sleep(delay)
        if total == 0:
            target.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
            log(f"  [{i}/{len(cwes)}] {cwe}: 0 CVEs")
            continue
        start = max(0, total - per_cwe)
        data = get_json(session, API, params={"cweId": cwe, "resultsPerPage": per_cwe, "startIndex": start})
        target.write_text(json.dumps(data), encoding="utf-8")
        log(f"  [{i}/{len(cwes)}] {cwe}: {len(data.get('vulnerabilities', []))} of {total} CVEs")
        time.sleep(delay)
    return out_dir


def _cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key, []):
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
            if score is not None:
                return float(score), severity.lower()
    return None, ""


def _products(cve: dict, limit: int = 6) -> list[str]:
    seen: list[str] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 5:
                    product = f"{parts[3]}:{parts[4]}"
                    if product not in seen:
                        seen.append(product)
                if len(seen) >= limit:
                    return seen
    return seen


def parse_dir(nvd_dir: Path) -> dict[str, dict]:
    records: dict[str, dict] = {}
    for path in sorted(nvd_dir.glob("CWE-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            if cve.get("vulnStatus") == "Rejected" or not cve.get("id"):
                continue
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            cwes = []
            for weakness in cve.get("weaknesses", []):
                for d in weakness.get("description", []):
                    value = d.get("value", "")
                    if value.startswith("CWE-") and value not in cwes:
                        cwes.append(value)
            if not cwes:
                cwes = [path.stem]
            score, severity = _cvss(cve.get("metrics", {}))
            records[cve["id"]] = {
                "id": cve["id"],
                "source": "NVD",
                "description": desc,
                "cwes": cwes,
                "cvss": score,
                "severity": severity,
                "published": cve.get("published", "")[:10],
                "products": _products(cve),
                "references": [r.get("url", "") for r in cve.get("references", [])[:5]],
                "kev": False,
            }
    return records
