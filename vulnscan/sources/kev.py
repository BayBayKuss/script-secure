"""CISA Known Exploited Vulnerabilities catalogue (CC0): CVEs that are exploited in the wild."""
from __future__ import annotations

import json
from pathlib import Path

from . import download_file

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def download(raw_dir: Path, session) -> Path:
    return download_file(session, URL, raw_dir / "kev" / "kev.json", max_bytes=50 * 1024 * 1024)


def merge(records: dict[str, dict], kev_path: Path) -> int:
    """Flag NVD records that are in KEV and add KEV-only CVEs. Returns the number of KEV entries."""
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    entries = data.get("vulnerabilities", [])
    for entry in entries:
        cve_id = entry.get("cveID")
        if not cve_id:
            continue
        kev_fields = {
            "kev": True,
            "kev_name": entry.get("vulnerabilityName", ""),
            "kev_date_added": entry.get("dateAdded", ""),
            "kev_ransomware": entry.get("knownRansomwareCampaignUse", "") == "Known",
            "vendor_product": f"{entry.get('vendorProject', '')} {entry.get('product', '')}".strip(),
        }
        if cve_id in records:
            records[cve_id].update(kev_fields)
            continue
        records[cve_id] = {
            "id": cve_id,
            "source": "CISA KEV",
            "description": f"{entry.get('vulnerabilityName', '')}. {entry.get('shortDescription', '')}".strip(),
            "cwes": [c for c in entry.get("cwes", []) if c.startswith("CWE-")],
            "cvss": None,
            "severity": "",
            "published": entry.get("dateAdded", ""),
            "products": [kev_fields["vendor_product"]],
            "references": [],
            **kev_fields,
        }
    return len(entries)
