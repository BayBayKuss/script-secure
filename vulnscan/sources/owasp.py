"""OWASP Cheat Sheet Series (CC BY-SA 4.0): secure-coding guidance split into sections."""
from __future__ import annotations

import re
import time
from pathlib import Path

from . import download_file, get_json

API = "https://api.github.com/repos/OWASP/CheatSheetSeries/contents/cheatsheets"
RAW_PREFIX = "https://raw.githubusercontent.com/OWASP/CheatSheetSeries/"
SITE = "https://cheatsheetseries.owasp.org/cheatsheets/"
NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.md$")
HEADING = re.compile(r"^(#{1,4})\s+(.*?)\s*#*\s*$")
MAX_CHUNK = 1800

CWE_BY_KEYWORD = [
    ("SQL_Injection", "CWE-89"), ("Query_Parameterization", "CWE-89"), ("OS_Command_Injection", "CWE-78"),
    ("Cross_Site_Scripting", "CWE-79"), ("DOM_based_XSS", "CWE-79"), ("XSS_Filter_Evasion", "CWE-79"),
    ("Content_Security_Policy", "CWE-79"), ("Deserialization", "CWE-502"), ("XML_External_Entity", "CWE-611"),
    ("XML_Security", "CWE-611"), ("Server_Side_Request_Forgery", "CWE-918"), ("File_Upload", "CWE-434"),
    ("Password_Storage", "CWE-916"), ("Cryptographic_Storage", "CWE-327"), ("Unvalidated_Redirects", "CWE-601"),
    ("Cross-Site_Request_Forgery", "CWE-352"), ("LDAP_Injection", "CWE-90"), ("Mass_Assignment", "CWE-915"),
    ("Insecure_Direct_Object_Reference", "CWE-639"), ("Authorization", "CWE-862"),
    ("Authentication", "CWE-287"), ("JSON_Web_Token", "CWE-347"), ("Prototype_Pollution", "CWE-1321"),
    ("Injection_Prevention", "CWE-74"), ("Logging", "CWE-117"), ("Secrets_Management", "CWE-798"),
    ("Transport_Layer", "CWE-295"), ("Input_Validation", "CWE-20"), ("Error_Handling", "CWE-209"),
    ("Session_Management", "CWE-384"), ("Forgot_Password", "CWE-640"), ("Denial_of_Service", "CWE-400"),
    ("NoSQL", "CWE-943"), ("Clickjacking", "CWE-1021"), ("Multifactor", "CWE-308"),
]
LANG_BY_TOKEN = {"django": "python", "python": "python", "nodejs": "javascript", "php": "php",
                 "laravel": "php", "symfony": "php", "java": "java", "dotnet": "csharp", "ruby": "ruby",
                 "rails": "ruby"}


def download(raw_dir: Path, session) -> Path:
    out_dir = raw_dir / "owasp"
    listing = get_json(session, API, params={"ref": "master"})
    count = 0
    for item in listing or []:
        name, url = item.get("name", ""), item.get("download_url") or ""
        if item.get("type") != "file" or not NAME_RE.match(name) or not url.startswith(RAW_PREFIX):
            continue
        download_file(session, url, out_dir / name, max_bytes=5 * 1024 * 1024)
        count += 1
        time.sleep(0.05)
    if not count:
        raise RuntimeError("no cheat sheets downloaded (GitHub API rate limit?)")
    return out_dir


def _cwe_for(stem: str) -> str:
    for keyword, cwe in CWE_BY_KEYWORD:
        if keyword.lower() in stem.lower():
            return cwe
    return ""


def _lang_for(stem: str) -> str:
    for token in re.split(r"[_\-]", stem.lower()):
        if token in LANG_BY_TOKEN:
            return LANG_BY_TOKEN[token]
    return ""


def _paragraphs(lines: list[str]) -> list[str]:
    paras, buf, in_code = [], [], False
    for line in lines:
        if line.strip().startswith("```"):
            in_code = not in_code
        if not line.strip() and not in_code:
            if buf:
                paras.append("\n".join(buf))
                buf = []
            continue
        buf.append(line)
    if buf:
        paras.append("\n".join(buf))
    return paras


def _pack(paras: list[str]) -> list[str]:
    chunks, cur = [], ""
    for para in paras:
        while len(para) > MAX_CHUNK:                       # very long paragraph / code block
            if cur:
                chunks.append(cur)
                cur = ""
            cut = para.rfind("\n", 0, MAX_CHUNK)
            cut = cut if cut > MAX_CHUNK // 2 else MAX_CHUNK
            chunks.append(para[:cut])
            para = para[cut:].lstrip("\n")
        if cur and len(cur) + len(para) + 2 > MAX_CHUNK:
            chunks.append(cur)
            cur = para
        else:
            cur = f"{cur}\n\n{para}" if cur else para
    if cur:
        chunks.append(cur)
    return chunks


def parse(owasp_dir: Path) -> list[dict]:
    docs: list[dict] = []
    for md in sorted(owasp_dir.glob("*.md")):
        stem = md.stem
        title = stem.replace("_", " ")
        cwe, lang = _cwe_for(stem), _lang_for(stem)
        sections: list[tuple[str, list[str]]] = []
        path: list[str] = []
        body: list[str] = []
        in_code = False
        for line in md.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("```"):
                in_code = not in_code
            match = None if in_code else HEADING.match(line)
            if not match:
                body.append(line)
                continue
            sections.append((" > ".join(path), body))
            body = []
            level, heading = len(match.group(1)), match.group(2).strip()
            if level == 1:
                title, path = heading, []
            else:
                path = path[:level - 2] + [heading]
        sections.append((" > ".join(path), body))

        n = 0
        for section, lines in sections:
            for chunk in _pack(_paragraphs(lines)):
                if len(chunk.strip()) < 80:
                    continue
                n += 1
                docs.append({
                    "id": f"owasp-{stem.lower()}-{n}",
                    "kind": "owasp",
                    "source": "OWASP Cheat Sheet Series",
                    "cwe": cwe,
                    "language": lang,
                    "section": section,
                    "title": f"{title} - {section}" if section else title,
                    "text": chunk.strip(),
                    "url": SITE + stem + ".html",
                })
    return docs
