"""MITRE CWE catalogue: weakness descriptions, mitigations and demonstrative code examples."""
from __future__ import annotations

import re
import shutil
import zipfile
from collections import defaultdict
from pathlib import Path

from defusedxml import ElementTree as ET

from . import clip, download_file

URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
MAX_XML_BYTES = 200 * 1024 * 1024
BLOCK_TAGS = {"div", "p", "ul", "ol", "li", "table", "tr", "pre", "blockquote", "br"}

# CWE example languages -> our ids (backend-relevant languages only)
LANG_MAP = {
    "java": "java", "jsp": "java", "php": "php", "python": "python", "javascript": "javascript",
    "c#": "csharp", "asp.net": "csharp", "go": "go", "ruby": "ruby", "perl": "perl", "kotlin": "kotlin",
}


def download(raw_dir: Path, session) -> Path:
    out_dir = raw_dir / "cwe"
    archive = download_file(session, URL, out_dir / "cwec_latest.xml.zip")
    with zipfile.ZipFile(archive) as zf:
        members = [m for m in zf.infolist() if m.filename.lower().endswith(".xml") and not m.is_dir()]
        if not members:
            raise RuntimeError("CWE archive contains no XML file")
        member = max(members, key=lambda m: m.file_size)
        if member.file_size > MAX_XML_BYTES:
            raise RuntimeError("CWE XML is unexpectedly large - refusing to extract")
        target = out_dir / "cwec.xml"           # fixed name: archive paths are never used (zip-slip safe)
        with zf.open(member) as src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst)
    return target


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _ws(text: str | None) -> str:
    return re.sub(r"\s*\n\s*", " ", text or "")


def _text(elem) -> str:
    """Flatten an XHTML-rich CWE element into readable plain text."""
    if elem is None:
        return ""
    parts: list[str] = []

    def walk(node, root=False):
        tag = _local(node.tag)
        block = tag in BLOCK_TAGS and not root
        if block:
            parts.append("\n")
        if tag == "li":
            parts.append("- ")
        parts.append(_ws(node.text))
        for child in node:
            walk(child)
            parts.append(_ws(child.tail))
        if block:
            parts.append("\n")

    walk(elem, root=True)
    text = re.sub(r"[ \t]+", " ", "".join(parts))
    text = re.sub(r" ?\n ?", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _code(elem) -> str:
    """Rebuild source code from CWE Example_Code markup (<br/> = newline, margin-left div = indent)."""
    out: list[str] = []
    cur = {"text": "", "depth": 0}

    def flush():
        if cur["text"].strip():
            out.append("    " * cur["depth"] + cur["text"].strip())
        cur["text"] = ""

    def add(text, depth):
        if not text:
            return
        if not cur["text"].strip():
            cur["depth"] = depth
        cur["text"] += _ws(text)

    def walk(node, depth):
        for child in node:
            tag = _local(child.tag)
            if tag == "br":
                flush()
            elif tag in BLOCK_TAGS:
                flush()
                d = depth + (1 if "margin-left" in (child.get("style") or "") else 0)
                add(child.text, d)
                walk(child, d)
                flush()
            else:
                add(child.text, depth)
                walk(child, depth)
            add(child.tail, depth)

    add(elem.text, 0)
    walk(elem, 0)
    flush()
    return "\n".join(out)


def parse(xml_path: Path) -> tuple[list[dict], list[dict], dict[str, str]]:
    """Return (knowledge docs, demonstrative code examples, {CWE-ID: name})."""
    root = ET.parse(str(xml_path)).getroot()
    ns = root.tag[1:].split("}")[0] if root.tag.startswith("{") else ""

    def q(tag: str) -> str:
        return f"{{{ns}}}{tag}" if ns else tag

    version = root.get("Version", "")
    source = f"MITRE CWE {version}".strip()
    knowledge: list[dict] = []
    examples: list[dict] = []
    names: dict[str, str] = {}

    for weakness in root.iter(q("Weakness")):
        if weakness.get("Status") == "Deprecated":
            continue
        number = weakness.get("ID")
        cwe_id = f"CWE-{number}"
        name = weakness.get("Name", "")
        names[cwe_id] = name
        url = f"https://cwe.mitre.org/data/definitions/{number}.html"
        header = f"{cwe_id}: {name}"
        meta = {"kind": "cwe", "cwe": cwe_id, "url": url, "source": source, "language": ""}

        aliases = [_text(t.find(q("Term"))) for t in weakness.iter(q("Alternate_Term"))]
        langs = sorted({(lang.get("Name") or lang.get("Class") or "") for lang in weakness.iter(q("Language"))} - {""})
        consequences = []
        for cons in weakness.iter(q("Consequence")):
            scopes = "/".join(_text(s) for s in cons.findall(q("Scope")))
            impacts = ", ".join(_text(i) for i in cons.findall(q("Impact")))
            consequences.append(f"{scopes}: {impacts}")

        summary = [header, f"Abstraction: {weakness.get('Abstraction', '')} | Status: {weakness.get('Status', '')}"]
        if any(aliases):
            summary.append("Also known as: " + ", ".join(a for a in aliases if a))
        if langs:
            summary.append("Applicable platforms: " + ", ".join(langs))
        summary.append("Description: " + _text(weakness.find(q("Description"))))
        extended = _text(weakness.find(q("Extended_Description")))
        if extended:
            summary.append(clip(extended, 1500))
        if consequences:
            summary.append("Consequences: " + "; ".join(consequences[:6]))
        knowledge.append({**meta, "id": f"{cwe_id.lower()}-summary", "section": "summary",
                          "title": header, "text": "\n".join(summary)})

        mitigations = []
        for mit in weakness.iter(q("Mitigation")):
            phase = ", ".join(_text(p) for p in mit.findall(q("Phase")))
            desc = _text(mit.find(q("Description")))
            if desc:
                mitigations.append(f"- [{phase}] {desc}" if phase else f"- {desc}")
        if mitigations:
            knowledge.append({**meta, "id": f"{cwe_id.lower()}-mitigations", "section": "mitigations",
                              "title": f"{header} - potential mitigations", "text": clip("\n".join(mitigations), 3000)})

        observed = []
        for obs in weakness.iter(q("Observed_Example")):
            observed.append(f"{_text(obs.find(q('Reference')))}: {_text(obs.find(q('Description')))}")
        if observed:
            knowledge.append({**meta, "id": f"{cwe_id.lower()}-observed", "section": "observed",
                              "title": f"{header} - observed real-world examples",
                              "text": clip("\n".join(observed[:15]), 2500)})

        for n, demo in enumerate(weakness.iter(q("Demonstrative_Example")), 1):
            bad: dict[str, list[str]] = defaultdict(list)
            good: dict[str, list[str]] = defaultdict(list)
            attacks: list[str] = []
            prose: list[str] = []
            for child in demo:
                tag = _local(child.tag)
                if tag in ("Intro_Text", "Body_Text"):
                    prose.append(_text(child))
                elif tag == "Example_Code":
                    code = _code(child)
                    nature = (child.get("Nature") or "").lower()
                    lang = LANG_MAP.get((child.get("Language") or "").lower())
                    if not code:
                        continue
                    if nature == "attack":
                        attacks.append(code)
                    elif lang and nature == "bad":
                        bad[lang].append(code)
                    elif lang and nature in ("good", "mitigation"):
                        good[lang].append(code)
            for lang, codes in bad.items():
                examples.append({
                    "id": f"{cwe_id.lower()}-demo{n}-{lang}",
                    "source": "MITRE CWE",
                    "language": lang,
                    "framework": "",
                    "cwe": cwe_id,
                    "cwe_name": name,
                    "severity": "",
                    "title": f"{name} (CWE demonstrative example {n})",
                    "vulnerable_code": clip("\n\n".join(codes), 4000),
                    "vulnerable_lines": [],
                    "fixed_code": clip("\n\n".join(good.get(lang, [])), 3000),
                    "explanation": clip(" ".join(p for p in prose if p), 1500),
                    "exploit": clip("\n".join(attacks), 600),
                    "fix": "",
                    "url": url,
                })
    return knowledge, examples, names
