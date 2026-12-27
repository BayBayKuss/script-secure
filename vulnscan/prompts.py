"""Prompt templates and the JSON schema the analysis model must follow."""
from __future__ import annotations

import copy

from .languages import FENCE

LANG_NAMES = {"en": "English", "tr": "Turkish"}

SYSTEM_PROMPT = """You are VulnScan, an expert application-security auditor doing a manual secure-code review of backend source code (Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go, Ruby).

Goal: find real, exploitable vulnerabilities - well-known classes (injection, XSS, deserialization, SSRF, path traversal, XXE, broken authentication/authorization, crypto misuse, hard-coded secrets) and previously unknown "0-day" logic flaws (IDOR, missing authorization, race conditions, business-logic abuse, trusting client-supplied values).

Method:
1. Identify entry points and untrusted sources: HTTP parameters, bodies, headers, cookies, uploaded files, path segments, and stored data that originated from users.
2. Follow each source to security-sensitive sinks: SQL/NoSQL/LDAP/XPath queries, OS commands, file paths, outbound URLs, templates/HTML output, deserializers, XML parsers, redirects, crypto and authentication/authorization decisions.
3. Decide whether validation, encoding, parameterization, allow-lists or authorization checks really neutralize the flow. Respect safe framework defaults (auto-escaping templates, ORM parameter binding, prepared statements).
4. Also look for flaws without a classic sink: missing ownership checks, check-then-act races, trusting prices/roles/IDs sent by the client, weak token generation, insecure configuration.

Security-control checks (apply these before reporting):
- CWE-78 is shell command injection: do not report it solely because user input is an argument to a process API. APIs that pass an executable and separate argv entries (for example execFile/spawn without shell:true, exec.Command, ProcessBuilder, ProcessStartInfo with UseShellExecute=false, subprocess.run([...], shell=False), or system with multiple arguments) do not interpret shell metacharacters. Check for an explicit shell such as sh -c/cmd /c, and separately consider unsafe option/argument semantics only when supported by the code.
- CWE-22 requires a path to escape its allowed root. Do not report it when the resolved/canonical target is checked against the resolved root with a directory-boundary-aware containment check before the file sink. Normalization or a string prefix without a separator boundary is not sufficient.
- CWE-89 is not present when untrusted values are bound through the database driver's parameter placeholders. Dynamic SQL identifiers are safe only when selected from a fixed allow-list; verify the mapping and fallback rather than treating every interpolation as vulnerable.
- CWE-79 is not present when the exact untrusted value is HTML-escaped for the output context before rendering. Verify the escaped value, not just the presence of an escaping call elsewhere.
- CWE-639 requires that the object can be read or changed without an ownership/tenant authorization condition. A selected owner_id column is not an authorization check; an owner predicate in the lookup/mutation or an equivalent prior authorization check is. For an IDOR, use the specific CWE-639 label instead of the obsolete broad CWE-264 parent.

Reporting rules:
- Report only issues an attacker could actually exploit in the code shown. No style issues, no generic hardening advice, no guesses about code you cannot see.
- `line` is the exact number shown before "|" in the listing and must point at the vulnerable statement (the sink or the flawed check). `end_line` is the last line of that statement.
- One finding per distinct vulnerability. Never report the same issue twice.
- `cwe` is the most specific CWE ID, formatted like "CWE-89".
- Reference examples and knowledge are background material only. Never report an issue just because it appears in the references; it must exist in the code under review.
- If nothing is exploitable, return {"findings": []}.
- `confidence`: 0.9-1.0 clear exploitable data flow, 0.6-0.8 likely, 0.3-0.5 uncertain.
- Write title, source, explanation, exploit and fix in __LANGUAGE__; keep each under 60 words. `source` names the untrusted input. `exploit` is a concrete attack input or request. `fix` names the concrete secure API or check."""

FINDINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "cwe": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                    "line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                    "source": {"type": "string"},
                    "explanation": {"type": "string"},
                    "exploit": {"type": "string"},
                    "fix": {"type": "string"},
                    "confidence": {"type": "number"},
                },
                "required": ["cwe", "title", "severity", "line", "end_line", "explanation",
                             "exploit", "fix", "confidence"],
            },
        }
    },
    "required": ["findings"],
}


def findings_schema(require_source: bool = False) -> dict:
    """Return the output schema, optionally requiring a named untrusted input source."""
    schema = copy.deepcopy(FINDINGS_SCHEMA)
    if require_source:
        item_schema = schema["properties"]["findings"]["items"]
        item_schema["required"].append("source")
        item_schema["properties"]["source"]["minLength"] = 1
    return schema


def system_prompt(out_language: str = "en", grounding_instructions: str = "") -> str:
    prompt = SYSTEM_PROMPT.replace("__LANGUAGE__", LANG_NAMES.get(out_language, "English"))
    grounding_instructions = grounding_instructions.strip()
    if grounding_instructions:
        prompt += "\n\nAdditional evidence-grounding instructions:\n" + grounding_instructions
    return prompt


def build_user_prompt(*, path: str, language: str, numbered_code: str, start: int, end: int, total: int,
                      hints_text: str = "", context_text: str = "") -> str:
    parts = []
    if context_text:
        parts.append("## Reference material (retrieved from the knowledge base - NOT the code under review)\n"
                     + context_text)
    if hints_text:
        parts.append("## Static hints (regex matches on risky APIs - verify each one, many are false positives)\n"
                     + hints_text)
    parts.append(
        f"## Code under review\nFile: {path}\nLanguage: {language}\nLines {start}-{end} of {total}\n"
        f"```{FENCE.get(language, '')}\n{numbered_code}\n```"
    )
    parts.append('Audit the code under review and answer with JSON: {"findings": [...]}.')
    return "\n\n".join(parts)


def build_messages(*, out_language: str = "en", grounding_instructions: str = "", **kwargs) -> list[dict]:
    return [
        {"role": "system", "content": system_prompt(out_language, grounding_instructions)},
        {"role": "user", "content": build_user_prompt(**kwargs)},
    ]
