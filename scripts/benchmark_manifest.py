"""Generate and validate benchmark provenance metadata and split isolation.

Run from the repository root:
    python scripts/benchmark_manifest.py generate
    python scripts/benchmark_manifest.py validate

The generator deliberately leaves provenance, framework, source/sink, and mitigation review
fields marked as unreviewed when the repository does not contain authoritative metadata.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnscan.config import load_config, resolve
from vulnscan.languages import detect_language
from vulnscan.markers import strip_markers

MANIFEST = Path("benchmark/manifest.jsonl")
SPLITS = Path("benchmark/splits.json")
PAIR_SUFFIXES = ("_safe", "-safe", "safe", "_vulnerable", "-vulnerable", "vulnerable",
                 "_vuln", "-vuln", "vuln")
HOLDOUT_REVISION = "4291d907b9680ba6018e47151fba2bd4bccca739"
DEV_V3_REVISION = "script-secure synthetic development fixtures v3"
HOLDOUT_V4_REVISION = "script-secure synthetic holdout fixtures v4"
DEV_V5_REVISION = "script-secure synthetic development fixtures v5"
HOLDOUT_V6_REVISION = "script-secure synthetic holdout fixtures v6"
DEV_PAIR_REVISION = "153d988480bbb18bfc736e5415c6618260c56a3f"
DEV_INITIAL_REVISION = "bd1bc746e683c9b1913346b6897df34dbc93bb55"
DEV_PAIR_FILES = {
    "csharp/idor_holdout_safe.cs", "csharp/idor_holdout_vuln.cs",
    "java/path_holdout_safe.java", "java/path_holdout_vuln.java",
    "java/sql_dev_safe.java", "java/sql_dev_vuln.java",
    "javascript/idor_holdout_safe.js", "javascript/idor_holdout_vuln.js",
    "javascript/xss_holdout_safe.js", "javascript/xss_holdout_vuln.js",
    "php/sql_holdout_safe.php", "php/sql_holdout_vuln.php",
    "python/idor_dev_safe.py", "python/idor_dev_vuln.py",
    "python/path_dev_safe.py", "python/path_dev_vuln.py",
}
INITIAL_PROJECT_FILES = {
    "csharp/AccountControllerSafe.cs", "csharp/OrdersController.cs",
    "go/handlers_safe.go", "go/main.go",
    "java/DocumentController.java", "java/ReportControllerSafe.java",
    "javascript/server.js", "javascript/server_safe.js",
    "php/admin.php", "php/profile_safe.php",
    "python/notes_api_safe.py", "python/shop_api.py",
    "ruby/documents_controller.rb", "ruby/folders_controller_safe.rb",
}
DEV_REVIEWED_PAIR_METADATA = {
    "csharp/idor_holdout": {
        "cwe": "CWE-639", "source_kind": "HTTP route document identifier",
        "sink_kind": "ORM object lookup returned to caller",
        "mitigation": "owner identifier included in database lookup",
        "framework": "ASP.NET Core MVC + Entity Framework style API (inferred)",
    },
    "java/path_holdout": {
        "cwe": "CWE-22", "source_kind": "HTTP query parameter name",
        "sink_kind": "filesystem path opened and returned as a resource",
        "mitigation": "normalized path constrained to root and regular-file check",
        "framework": "Spring MVC (inferred from annotations and ResponseEntity)",
    },
    "java/sql_dev": {
        "cwe": "CWE-89", "source_kind": "HTTP query parameter email",
        "sink_kind": "SQL query executed by JdbcTemplate",
        "mitigation": "prepared query placeholder with bound email parameter",
        "framework": "Spring MVC + Spring JDBC (inferred from annotations/API)",
    },
    "javascript/idor_holdout": {
        "cwe": "CWE-639", "source_kind": "HTTP route document identifier",
        "sink_kind": "ORM object lookup returned as JSON",
        "mitigation": "owner identifier included in ORM lookup predicate",
        "framework": "Express + ORM-style API (inferred; ORM unspecified)",
    },
    "javascript/xss_holdout": {
        "cwe": "CWE-79", "source_kind": "HTTP query parameter bio",
        "sink_kind": "HTML response rendering",
        "mitigation": "template renderer auto-escapes interpolated data",
        "framework": "Express + auto-escaping template renderer (engine unspecified)",
    },
    "php/sql_holdout": {
        "cwe": "CWE-89", "source_kind": "HTTP GET parameter email",
        "sink_kind": "PDO SQL query execution",
        "mitigation": "prepared statement with bound email parameter",
        "framework": "PHP PDO",
    },
    "python/idor_dev": {
        "cwe": "CWE-639", "source_kind": "HTTP route project identifier",
        "sink_kind": "SQL object lookup returned as JSON",
        "mitigation": "owner identifier included in parameterized lookup",
        "framework": "Flask + DB-API style database client",
    },
    "python/path_dev": {
        "cwe": "CWE-22", "source_kind": "HTTP query parameter name",
        "sink_kind": "filesystem path served by send_file",
        "mitigation": "resolved path constrained under root and regular-file check",
        "framework": "Flask (inferred from route decorators and send_file)",
    },
}
INITIAL_PAIR_GROUPS = {
    "csharp/AccountControllerSafe.cs": "pair:initial/csharp-orders",
    "csharp/OrdersController.cs": "pair:initial/csharp-orders",
    "go/handlers_safe.go": "pair:initial/go-service",
    "go/main.go": "pair:initial/go-service",
    "java/ReportControllerSafe.java": "pair:initial/java-documents",
    "java/DocumentController.java": "pair:initial/java-documents",
    "javascript/server_safe.js": "pair:initial/javascript-server",
    "javascript/server.js": "pair:initial/javascript-server",
    "php/profile_safe.php": "pair:initial/php-admin",
    "php/admin.php": "pair:initial/php-admin",
    "python/notes_api_safe.py": "pair:initial/python-shop",
    "python/shop_api.py": "pair:initial/python-shop",
    "ruby/folders_controller_safe.rb": "pair:initial/ruby-documents",
    "ruby/documents_controller.rb": "pair:initial/ruby-documents",
}
INITIAL_FRAMEWORKS = {
    "csharp": "ASP.NET Core MVC (inferred from controller/route APIs)",
    "go": "Go net/http",
    "java": "Spring MVC (inferred from annotations and repository APIs)",
    "javascript": "Express",
    "php": "PHP built-in APIs + PDO",
    "python": "Flask",
    "ruby": "Ruby on Rails + ActiveRecord",
}
INITIAL_CWE_METADATA = {
    "CWE-22": ("HTTP path or filename input", "filesystem path read/response", "no canonical root-boundary validation"),
    "CWE-78": ("HTTP-controlled command argument", "OS command execution", "shell command contains untrusted input"),
    "CWE-79": ("HTTP-controlled content", "HTML response rendering", "untrusted output is not contextually escaped"),
    "CWE-89": ("HTTP-controlled SQL value or identifier", "SQL statement construction/execution", "untrusted SQL input is interpolated or concatenated"),
    "CWE-98": ("HTTP-controlled template/page name", "PHP file include", "include target is not restricted to a fixed allow-list"),
    "CWE-1321": ("HTTP JSON object keys and values", "recursive assignment to JavaScript object properties", "dangerous prototype keys are not filtered"),
    "CWE-295": ("TLS client security configuration", "outbound HTTPS connection", "certificate verification is disabled"),
    "CWE-347": ("HTTP bearer token", "JWT claims trusted for authentication", "token is decoded without signature verification"),
    "CWE-367": ("HTTP coupon code and database state", "wallet credit after separate coupon check", "check and state update are not atomic"),
    "CWE-434": ("HTTP uploaded file", "file stored in public upload directory", "file type and size are not safely constrained"),
    "CWE-502": ("Untrusted serialized request or archive", "unsafe object deserialization", "untrusted data is deserialized into runtime objects"),
    "CWE-601": ("HTTP return or target URL", "HTTP redirect response", "redirect target is not restricted to local/allowed destinations"),
    "CWE-602": ("Client-submitted item prices and quantities", "order total persisted as trusted transaction value", "price is trusted from the client instead of recomputed server-side"),
    "CWE-611": ("Uploaded XML document", "XML parser entity resolution", "external entity and DTD protections are not configured"),
    "CWE-639": ("HTTP object identifier", "database/ORM object lookup exposed to caller", "lookup is not constrained by authenticated owner"),
    "CWE-697": ("Submitted password and stored hash", "password equality decision", "loose equality is used for a security-sensitive comparison"),
    "CWE-915": ("HTTP object attributes", "ORM model update", "mass assignment permits unreviewed attributes"),
    "CWE-916": ("Submitted password and stored hash", "password hash verification", "fast MD5 hash is used for passwords"),
    "CWE-918": ("HTTP-controlled URL or host", "server-side outbound HTTP request", "destination is not constrained to an allow-list"),
}
INITIAL_SAFE_CWES = {
    "pair:initial/csharp-orders": ("CWE-89", "CWE-22", "CWE-78", "CWE-502", "CWE-639", "CWE-601"),
    "pair:initial/go-service": ("CWE-89", "CWE-78", "CWE-22", "CWE-918", "CWE-79", "CWE-367", "CWE-295"),
    "pair:initial/java-documents": ("CWE-89", "CWE-639", "CWE-22", "CWE-611", "CWE-502", "CWE-601"),
    "pair:initial/javascript-server": ("CWE-347", "CWE-89", "CWE-79", "CWE-22", "CWE-78", "CWE-1321", "CWE-639"),
    "pair:initial/php-admin": ("CWE-697", "CWE-916", "CWE-89", "CWE-98", "CWE-502", "CWE-434", "CWE-79", "CWE-78"),
    "pair:initial/python-shop": ("CWE-89", "CWE-639", "CWE-78", "CWE-502", "CWE-918"),
    "pair:initial/ruby-documents": ("CWE-89", "CWE-639", "CWE-915", "CWE-22", "CWE-78", "CWE-502", "CWE-601"),
}
INITIAL_SAFE_CONTROLS = {
    "CWE-22": "canonicalized and root-boundary-checked path; safe filename handling",
    "CWE-78": "validated/allow-listed input and argument-vector command execution without shell composition",
    "CWE-79": "contextual HTML escaping or auto-escaped template output",
    "CWE-89": "parameterized SQL; dynamic identifiers restricted to a fixed allow-list",
    "CWE-98": "fixed allow-list maps accepted page keys to known templates",
    "CWE-1321": "prototype-related keys rejected and recursive merge restricted to plain objects",
    "CWE-295": "normal TLS certificate verification with destination restrictions",
    "CWE-347": "JWT signature verified with a configured secret and explicit algorithm",
    "CWE-367": "coupon state transition and wallet credit performed atomically in a transaction",
    "CWE-434": "MIME type and size checked; storage name generated by the server",
    "CWE-502": "fixed-schema JSON parsing instead of unsafe runtime-object deserialization",
    "CWE-601": "redirect target constrained to local or fixed allowed destinations",
    "CWE-611": "DTD/external entity processing disabled and secure parser features enabled",
    "CWE-639": "authenticated owner predicate included in object lookup or mutation",
    "CWE-697": "password hash verified with password_verify rather than loose equality",
    "CWE-915": "only explicitly permitted model attributes are mass-assigned",
    "CWE-916": "password verified with a deliberately slow password hashing algorithm",
    "CWE-918": "scheme and destination host restricted to an allow-list; redirects disabled",
}
REQUIRED_BENCHMARK_LANGUAGES = (
    "python", "javascript", "typescript", "java", "kotlin", "php", "csharp", "go", "ruby",
)
REQUIRED_BENCHMARK_CWES = ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-639")
HOLDOUT_CWE_METADATA = {
    "CWE-22": {
        "source_kind": "http_file_name_parameter",
        "sink_kind": "filesystem_read_returned_to_response",
        "mitigation": "canonicalized_path_with_root_boundary_check",
    },
    "CWE-78": {
        "source_kind": "http_host_query_parameter",
        "sink_kind": "operating_system_process_execution",
        "mitigation": "host_validation_and_argument_execution_without_shell",
    },
    "CWE-79": {
        "source_kind": "http_name_query_parameter",
        "sink_kind": "html_response_rendering",
        "mitigation": "contextual_template_escaping_or_htmlspecialchars",
    },
    "CWE-89": {
        "source_kind": "http_email_query_parameter",
        "sink_kind": "database_sql_execution",
        "mitigation": "parameterized_query_or_prepared_statement",
    },
    "CWE-639": {
        "source_kind": "user_controlled_object_identifier",
        "sink_kind": "object_lookup_and_response",
        "mitigation": "authenticated_owner_constraint_in_lookup",
    },
}
HOLDOUT_FRAMEWORKS = {
    ("csharp", "CWE-22"): "ASP.NET Core MVC (inferred from IActionResult and route attributes)",
    ("csharp", "CWE-89"): "ASP.NET Core MVC + ADO.NET SqlClient (inferred from SqlCommand)",
    ("go", "CWE-78"): "Go net/http",
    ("go", "CWE-639"): "Go net/http + chi + database/sql (inferred from APIs)",
    ("java", "CWE-22"): "Spring MVC (inferred from @GetMapping)",
    ("java", "CWE-78"): "Spring MVC (inferred from @GetMapping)",
    ("java", "CWE-79"): "Spring MVC + Thymeleaf (inferred from Model/template use)",
    ("java", "CWE-89"): "Spring JDBC (inferred from jdbcTemplate)",
    ("java", "CWE-639"): "Spring MVC + Spring Data style repository (inferred from APIs)",
    ("javascript", "CWE-22"): "Express (inferred from app.get/res.sendFile)",
    ("javascript", "CWE-78"): "Express (inferred from app.get/exec APIs)",
    ("javascript", "CWE-79"): "Express (inferred from app.get/res rendering)",
    ("javascript", "CWE-89"): "Express + SQL client (inferred from db.execute/db.query)",
    ("javascript", "CWE-639"): "Express + ORM (inferred from Document lookup APIs)",
    ("php", "CWE-22"): "PHP built-in filesystem APIs",
    ("php", "CWE-78"): "PHP built-in process APIs",
    ("php", "CWE-79"): "PHP built-in output APIs",
    ("php", "CWE-89"): "PDO",
    ("php", "CWE-639"): "Laravel Eloquent style ORM (inferred from model APIs)",
    ("python", "CWE-22"): "Flask (inferred from request/send_file)",
    ("python", "CWE-78"): "Flask (inferred from request/subprocess)",
    ("python", "CWE-79"): "Flask + Jinja (inferred from render_template)",
    ("python", "CWE-89"): "Flask + DB-API style database client",
    ("python", "CWE-639"): "Flask + DB-API style database client",
    ("ruby", "CWE-79"): "Ruby on Rails + ERB (inferred from controller/render APIs)",
}
HOLDOUT_LANGUAGE_FRAMEWORKS = {
    "csharp": "ASP.NET Core MVC + .NET security APIs (synthetic fixture)",
    "go": "Go net/http + standard library (synthetic fixture)",
    "java": "Spring MVC + Java standard/database APIs (synthetic fixture)",
    "javascript": "Express + Node.js APIs (synthetic fixture)",
    "typescript": "Express + Node.js APIs with TypeScript (synthetic fixture)",
    "kotlin": "Kotlin/JVM + Spring-style APIs (synthetic fixture)",
    "php": "PHP built-in APIs + PDO (synthetic fixture)",
    "python": "Flask + Python standard/database APIs (synthetic fixture)",
    "ruby": "Ruby on Rails + standard APIs (synthetic fixture)",
}


# The sealed final_v1 archive uses opaque names. Keep its pair assignments
# independent of the model's predictions and of file ordering.
# (language, CWE): (positive ID, negative ID, input, operation, safe control)
FINAL_PAIRS = {
    ("go", "CWE-22"): ("e9fe0208c8", "82247a0109", "icon key", "icon read", "os.OpenRoot confines reads"),
    ("go", "CWE-78"): ("6b9ace0a78", "1e7468202e", "chart label", "chart process", "direct argv execution"),
    ("go", "CWE-79"): ("adf4011512", "d01b563157", "search query", "HTML output", "html.EscapeString"),
    ("go", "CWE-89"): ("22fc771de2", "3f4f6d9906", "stop", "SQL query", "bound stop parameter"),
    ("go", "CWE-639"): ("70a4e596d5", "5a6644d3ed", "entry ID", "entry deletion", "author predicate"),
    ("java", "CWE-22"): ("d05b4bc33f", "20e8d424da", "edition", "bulletin read", "real path boundary check"),
    ("java", "CWE-78"): ("054fdd471f", "b55c693164", "caption", "renderer process", "direct ProcessBuilder arguments"),
    ("java", "CWE-79"): ("016d724aca", "3999e526f9", "course", "HTML output", "HTML text escaping"),
    ("java", "CWE-89"): ("bbbc34f3ff", "a3ab191ec7", "city", "JDBC query", "bound city parameter"),
    ("java", "CWE-639"): ("de7949e945", "b3244d16c2", "export reference", "export lookup", "member predicate"),
    ("javascript", "CWE-22"): ("349a3bc864", "2e808e5faf", "locale", "translation read", "fixed filename map"),
    ("javascript", "CWE-78"): ("5349675ed8", "a87aa9b9d5", "term", "whatis process", "execFile argument array"),
    ("javascript", "CWE-79"): ("0bc30e3b5d", "68e6d56798", "collection", "DOM output", "textContent"),
    ("javascript", "CWE-89"): ("f252860d5b", "df62264120", "track", "SQL query", "bound track parameter"),
    ("javascript", "CWE-639"): ("c2eea7c5e3", "6e6d7c1e56", "reminder key", "reminder update", "owner predicate"),
    ("python", "CWE-22"): ("d99627cae6", "fe39cb93b1", "chapter name", "manual read", "resolved path boundary check"),
    ("python", "CWE-78"): ("caad69f5f1", "e25735c993", "word", "grep process", "argument list with shell disabled"),
    ("python", "CWE-79"): ("2258db8967", "adb6839b60", "visitor", "HTML output", "html.escape"),
    ("python", "CWE-89"): ("028ec39ee6", "51a2903aa4", "sort key", "SQL ordering", "fixed sort expression map"),
    ("python", "CWE-639"): ("ad3ef35545", "82a68469a3", "claim ID", "claim lookup", "employee predicate"),
}


def final_metadata(rel: str, language: str, findings: list[dict]) -> dict:
    stem = Path(rel).stem
    for (lang, cwe), (positive, negative, source, sink, control) in FINAL_PAIRS.items():
        if lang != language or stem not in (f"case_{positive}", f"case_{negative}"):
            continue
        expected = [cwe] if stem == f"case_{positive}" else []
        if [item["cwe"] for item in findings] != expected:
            raise ValueError(f"final_v1 markers disagree with archived labels: {rel}")
        group = f"pair:{lang}/final_v1/{cwe}"
        framework = {"go": "Go net/http", "java": "Java SE", "python": "Flask",
                     "javascript": "Browser DOM" if cwe == "CWE-79" else "Node.js"}[lang]
        flow = {"source_kind": source, "sink_kind": sink,
                "mitigation": "none_in_vulnerable_flow" if findings else control}
        record = {
            **flow, "framework": framework, "case_group_id": group,
            "provenance": "team_authored_synthetic_fixture", "source_revision": "final_v1",
            "license": "MIT (repository license; synthetic fixture)",
            "source_group_id": f"synthetic-pair:{group}", "source_group_verified": True,
            "provenance_reviewed": True, "review_status": "reviewed",
            "review_note": "Checked archived labels and compared the paired input, operation and control.",
        }
        if findings:
            record["vulnerabilities"] = [{**findings[0], **flow}]
        else:
            record["safe_counterexample"] = {"cwe": cwe, **flow}
        return record
    raise ValueError(f"unknown final_v1 fixture: {rel}")


def labels_for(text: str) -> list[dict]:
    """Match evaluate.build_cases' rule for joining nearby markers of the same CWE."""
    _, marks = strip_markers(text)
    labels: list[dict] = []
    for line, cwes in marks:
        for cwe in cwes:
            previous = next((item for item in reversed(labels) if item["cwe"] == cwe), None)
            if previous and line - previous["lines"][-1] <= 8:
                previous["lines"].append(line)
            else:
                labels.append({"cwe": cwe, "lines": [line]})
    return labels


def case_group(rel: str, known_paths: set[str]) -> str:
    path = Path(rel)
    stem = path.stem
    lowered = stem.lower()
    bases = [stem[:-len(suffix)] for suffix in PAIR_SUFFIXES if lowered.endswith(suffix)]
    # Also recognize an un-suffixed vulnerable filename paired with e.g. `server_safe.js`.
    bases.append(stem)
    for base in dict.fromkeys(bases):
        siblings = {path.with_name(base + path.suffix).as_posix()}
        siblings.update(path.with_name(base + suffix + path.suffix).as_posix() for suffix in PAIR_SUFFIXES)
        if any(candidate in known_paths and candidate != rel for candidate in siblings):
            return f"pair:{path.parent.as_posix()}/{base}"
    return f"case:{rel}"


def reviewed_synthetic_fixture_metadata(rel: str, language: str, findings: list[dict], group_id: str) -> dict | None:
    """Curated metadata for the reviewed, synthetic paired fixtures."""
    version = next((version for version in ("v2", "v3", "v4", "v5", "v6")
                    if f"/holdout_{version}/" in f"/{rel}/"), None)
    if version is None:
        return None
    match = re.search(r"_cwe(\d+)_", Path(rel).name, re.I)
    if not match:
        raise ValueError(f"holdout_v2 file has no CWE in its name: {rel}")
    cwe = f"CWE-{int(match.group(1))}"
    if cwe not in HOLDOUT_CWE_METADATA:
        raise ValueError(f"holdout_v2 CWE metadata missing for {rel}: {cwe}")
    framework = HOLDOUT_FRAMEWORKS.get((language, cwe), HOLDOUT_LANGUAGE_FRAMEWORKS.get(language))
    if not framework:
        raise ValueError(f"holdout framework metadata missing for {rel}: {language}/{cwe}")
    details = HOLDOUT_CWE_METADATA[cwe]
    record = {
        "framework": framework,
        "provenance": "team_authored_synthetic_fixture",
        "source_revision": {"v2": HOLDOUT_REVISION, "v3": DEV_V3_REVISION,
                             "v4": HOLDOUT_V4_REVISION,
                             "v5": DEV_V5_REVISION,
                             "v6": HOLDOUT_V6_REVISION}[version],
        "license": "MIT (repository license; synthetic fixture)",
        "provenance_reviewed": True,
        "source_group_id": f"synthetic-pair:{group_id}",
        "source_group_verified": True,
        "review_status": "reviewed",
        "review_note": "Synthetic vulnerable/safe pair; source, sink, CWE marker and mitigation manually reviewed. Framework is illustrative and may be inferred from APIs.",
    }
    if findings:
        if len(findings) != 1 or findings[0]["cwe"] != cwe:
            raise ValueError(f"holdout_v2 fixture markers disagree with its CWE/pair name: {rel}")
        record.update({
            "source_kind": details["source_kind"],
            "sink_kind": details["sink_kind"],
            "mitigation": "none_in_vulnerable_flow",
            "vulnerabilities": [{**findings[0], "source_kind": details["source_kind"],
                                 "sink_kind": details["sink_kind"],
                                 "mitigation": "none_in_vulnerable_flow"}],
        })
    else:
        record.update({
            "source_kind": details["source_kind"],
            "sink_kind": details["sink_kind"],
            "mitigation": details["mitigation"],
            "safe_counterexample": {"cwe": cwe, **details},
        })
    return record


def reviewed_dev_provenance(rel: str, group_id: str) -> dict | None:
    """Record what Git history establishes without claiming unknown upstream origins."""
    if rel in DEV_PAIR_FILES:
        return {
            "provenance": "team_authored_synthetic_fixture_pair",
            "source_revision": DEV_PAIR_REVISION,
            "license": "MIT (repository license; synthetic fixture)",
            "source_group_id": f"synthetic-pair:{group_id}",
            "source_group_verified": True,
            "provenance_reviewed": True,
            "provenance_note": "Added as a vulnerable/safe fixture pair in the recorded team project commit; no external source was used.",
        }
    if rel in INITIAL_PROJECT_FILES:
        return {
            "provenance": "repository_initial_commit; external origin unrecorded",
            "source_revision": DEV_INITIAL_REVISION,
            "license": "MIT (repository license; original source attribution unknown)",
            "source_group_id": "",
            "source_group_verified": False,
            "provenance_reviewed": True,
            "provenance_note": "Git history reaches the initial project commit, whose author is unknown; files contain no upstream URL, source revision, or template identifier.",
        }
    return None


def reviewed_dev_pair_metadata(rel: str, language: str, findings: list[dict], group_id: str) -> dict | None:
    """Source/sink/control review for the eight commit-traced dev safe/vulnerable pairs."""
    key = group_id.removeprefix("pair:")
    details = DEV_REVIEWED_PAIR_METADATA.get(key)
    if details is None:
        return None
    cwe = details["cwe"]
    if (findings and (len(findings) != 1 or findings[0]["cwe"] != cwe)):
        raise ValueError(f"dev pair labels disagree with reviewed CWE {cwe}: {rel}")
    base = {
        "framework": details["framework"],
        "source_kind": details["source_kind"],
        "sink_kind": details["sink_kind"],
        "mitigation": "none_in_vulnerable_flow" if findings else details["mitigation"],
        "review_status": "reviewed",
        "review_note": "Source, sink, expected CWE, paired membership, and vulnerable flow/safe control manually checked against both fixture files.",
    }
    if findings:
        base["vulnerabilities"] = [{**findings[0], "source_kind": details["source_kind"],
                                   "sink_kind": details["sink_kind"],
                                   "mitigation": "none_in_vulnerable_flow"}]
    else:
        base["safe_counterexample"] = {"cwe": cwe, "source_kind": details["source_kind"],
                                       "sink_kind": details["sink_kind"],
                                       "mitigation": details["mitigation"]}
    return base


def reviewed_initial_pair_metadata(rel: str, findings: list[dict], group_id: str) -> dict | None:
    """Review multi-finding examples and their safe counterparts from the initial fixture set."""
    if rel not in INITIAL_PROJECT_FILES:
        return None
    if group_id not in INITIAL_SAFE_CWES:
        raise ValueError(f"initial fixture has no reviewed safe/vulnerable group: {rel} -> {group_id}")
    language = rel.split("/", 1)[0]
    cwes = {item["cwe"] for item in findings}
    controls = INITIAL_SAFE_CWES[group_id]
    if findings:
        if not cwes or not cwes.issubset(INITIAL_CWE_METADATA):
            raise ValueError(f"initial fixture contains an unreviewed CWE: {rel}: {sorted(cwes)}")
        enriched = []
        for finding in findings:
            source_kind, sink_kind, _ = INITIAL_CWE_METADATA[finding["cwe"]]
            item = {**finding, "source_kind": source_kind, "sink_kind": sink_kind,
                    "mitigation": "none_in_vulnerable_flow"}
            enriched.append(item)
        return {
            "framework": INITIAL_FRAMEWORKS[language],
            "source_kind": "multiple source kinds; see per-finding metadata",
            "sink_kind": "multiple sink kinds; see per-finding metadata",
            "mitigation": "none_in_vulnerable_flows",
            "vulnerabilities": enriched,
            "review_status": "reviewed",
            "review_note": "All CWE-marked source/sink flows manually reviewed; group safe controls compared against counterpart fixture. Framework inferred from imports and APIs.",
        }
    safe_items = []
    for cwe in controls:
        source_kind, sink_kind, _ = INITIAL_CWE_METADATA[cwe]
        safe_items.append({"cwe": cwe, "source_kind": source_kind, "sink_kind": sink_kind,
                           "mitigation": INITIAL_SAFE_CONTROLS[cwe]})
    return {
        "framework": INITIAL_FRAMEWORKS[language],
        "source_kind": "multiple source kinds; see safe_counterexamples",
        "sink_kind": "multiple sink kinds; see safe_counterexamples",
        "mitigation": "multiple reviewed safe controls; see safe_counterexamples",
        "safe_counterexamples": safe_items,
        "review_status": "reviewed",
        "review_note": "Listed safe controls manually checked against marker-labeled vulnerable flows in the pair; only listed CWE categories are claimed. Framework inferred from imports and APIs.",
    }


def generate() -> list[dict]:
    cfg = load_config()
    src = resolve(cfg["bench"]["src_dir"])
    split_data = json.loads(resolve("benchmark/splits.json").read_text(encoding="utf-8"))
    split_by_path = {path: split for split, paths in split_data.items() for path in paths}
    # Keep manifest order identical on Windows and Linux.
    files = sorted((p for p in src.rglob("*") if p.is_file() and detect_language(p)), key=lambda p: p.parts)
    rels = {p.relative_to(src).as_posix() for p in files}
    unknown = set(split_by_path) - rels
    if unknown:
        raise ValueError(f"split manifest has paths absent from benchmark/src: {sorted(unknown)}")

    records = []
    for path in files:
        rel = path.relative_to(src).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings = labels_for(raw)
        clean, _ = strip_markers(raw)
        group_id = INITIAL_PAIR_GROUPS.get(rel, case_group(rel, rels))
        is_v2 = "/holdout_v2/" in f"/{rel}/"
        record = {
            "schema_version": 1,
            "case_id": rel,
            "path": rel,
            "split": split_by_path.get(rel, "unassigned"),
            "language": detect_language(path),
            "framework": "unreviewed",
            "expected": "vulnerable" if findings else "safe",
            "vulnerabilities": findings,
            "source_kind": "unreviewed",
            "sink_kind": "unreviewed",
            "mitigation": "unreviewed" if not findings else "not_applicable_or_unreviewed",
            "provenance": "team_authored_synthetic_fixture" if is_v2 else "local_fixture_origin_unverified",
            "source_url": "",
            "source_revision": "",
            "license": "repository-MIT; contributor/source attribution requires review" if is_v2 else "unverified",
            "provenance_reviewed": False,
            "case_group_id": group_id,
            "source_group_id": f"unverified:{group_id}",
            "source_group_verified": False,
            "review_status": "needs_manual_review",
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "normalized_code_sha256": hashlib.sha256(" ".join(clean.split()).encode("utf-8")).hexdigest(),
        }
        record.update(reviewed_synthetic_fixture_metadata(rel, detect_language(path), findings, group_id)
                      or reviewed_dev_provenance(rel, group_id) or {})
        record.update(reviewed_dev_pair_metadata(rel, detect_language(path), findings, group_id) or {})
        record.update(reviewed_initial_pair_metadata(rel, findings, group_id) or {})
        if path.parent.name == "final_v1":
            record.update(final_metadata(rel, record["language"], findings))
        records.append(record)
    return records


def write_manifest(records: list[dict]) -> None:
    path = resolve(MANIFEST)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in records),
                    encoding="utf-8")


def validate() -> tuple[list[str], list[str], dict]:
    cfg = load_config()
    src = resolve(cfg["bench"]["src_dir"])
    split_data = json.loads(resolve(SPLITS).read_text(encoding="utf-8"))
    split_by_path = {path: split for split, paths in split_data.items() for path in paths}
    errors: list[str] = []
    warnings: list[str] = []
    records: dict[str, dict] = {}
    for number, line in enumerate(resolve(MANIFEST).read_text(encoding="utf-8").splitlines(), 1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"manifest line {number}: invalid JSON: {exc}")
            continue
        rel = record.get("path")
        if not rel or rel in records:
            errors.append(f"manifest line {number}: missing or duplicate path {rel!r}")
            continue
        records[rel] = record
        required = {"case_id", "path", "split", "language", "framework", "expected", "vulnerabilities",
                    "source_kind", "sink_kind", "mitigation", "provenance", "source_url", "source_revision",
                    "license", "case_group_id", "source_group_id", "source_group_verified", "review_status",
                    "provenance_reviewed", "sha256", "normalized_code_sha256"}
        missing = required - record.keys()
        if missing:
            errors.append(f"{rel}: missing keys {sorted(missing)}")
            continue
        path = src / rel
        if not path.is_file():
            errors.append(f"{rel}: source file missing")
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        clean, _ = strip_markers(raw)
        if record["sha256"] != hashlib.sha256(raw.encode("utf-8")).hexdigest():
            errors.append(f"{rel}: source content hash is stale")
        if record["normalized_code_sha256"] != hashlib.sha256(" ".join(clean.split()).encode("utf-8")).hexdigest():
            errors.append(f"{rel}: normalized code hash is stale")
        expected_split = split_by_path.get(rel, "unassigned")
        if record["split"] != expected_split:
            errors.append(f"{rel}: manifest split {record['split']!r} != splits.json {expected_split!r}")
        if record["language"] != detect_language(path):
            errors.append(f"{rel}: language metadata does not match extension")
        expected_labels = labels_for(raw)
        actual_markers = [{"cwe": item.get("cwe"), "lines": item.get("lines")}
                          for item in record["vulnerabilities"]]
        if actual_markers != expected_labels:
            errors.append(f"{rel}: vulnerability metadata does not match source markers")
        if record["expected"] != ("vulnerable" if expected_labels else "safe"):
            errors.append(f"{rel}: expected safe/vulnerable status does not match source markers")
        for finding in record["vulnerabilities"]:
            if record.get("review_status") == "reviewed" and not all(
                    finding.get(key) for key in ("source_kind", "sink_kind", "mitigation")):
                errors.append(f"{rel}: vulnerability metadata lacks reviewed source/sink/mitigation")
        if record.get("expected") == "safe" and record.get("review_status") == "reviewed":
            safe_items = record.get("safe_counterexamples") or [record.get("safe_counterexample") or {}]
            if not safe_items or any(not all(safe.get(key) for key in
                                             ("cwe", "source_kind", "sink_kind", "mitigation"))
                                     for safe in safe_items):
                errors.append(f"{rel}: reviewed safe case lacks target CWE/control metadata")

    source_files = {p.relative_to(src).as_posix() for p in src.rglob("*")
                    if p.is_file() and detect_language(p)}
    for rel in sorted(source_files - records.keys()):
        errors.append(f"{rel}: missing manifest record")
    for rel in sorted(records.keys() - source_files):
        errors.append(f"{rel}: manifest path not present in benchmark source")

    verified_groups: dict[str, str] = {}
    case_groups: dict[str, str] = {}
    hashes: dict[str, str] = {}
    normalized_hashes: dict[str, str] = {}
    duplicate_groups = []
    duplicates = []
    distribution = defaultdict(Counter)
    pair_members: dict[str, list[dict]] = defaultdict(list)
    coverage = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
    for rel, record in records.items():
        split = record["split"]
        distribution[split][f"files:{record['language']}"] += 1
        distribution[split]["safe_files" if record["expected"] == "safe" else "vulnerable_files"] += 1
        for finding in record["vulnerabilities"]:
            distribution[split][f"cwe:{finding['cwe']}"] += 1
        previous_case_split = case_groups.setdefault(record["case_group_id"], split)
        if record["case_group_id"].startswith("pair:"):
            pair_members[record["case_group_id"]].append(record)
        if previous_case_split != split:
            duplicate_groups.append(f"case group {record['case_group_id']}: {previous_case_split} vs {split}")
        if record["source_group_verified"]:
            previous = verified_groups.setdefault(record["source_group_id"], split)
            if previous != split:
                duplicate_groups.append(f"{record['source_group_id']}: {previous} vs {split}")
        previous_hash = hashes.setdefault(record["sha256"], split)
        if previous_hash != split:
            duplicates.append(f"{rel}: exact-content duplicate across {previous_hash}/{split}")
        previous_normalized = normalized_hashes.setdefault(record["normalized_code_sha256"], split)
        if previous_normalized != split:
            duplicates.append(f"{rel}: normalized-code duplicate across {previous_normalized}/{split}")
    errors.extend(f"group crosses splits: {item}" for item in duplicate_groups)
    errors.extend(duplicates)
    for group, members in sorted(pair_members.items()):
        if len(members) != 2 or {member["expected"] for member in members} != {"safe", "vulnerable"}:
            errors.append(f"pair group {group}: expected exactly one safe and one vulnerable fixture")
            continue
        safe = next(member for member in members if member["expected"] == "safe")
        vulnerable = next(member for member in members if member["expected"] == "vulnerable")
        cwes = {item["cwe"] for item in vulnerable["vulnerabilities"]}
        safe_targets = {item["cwe"] for item in safe.get("safe_counterexamples") or []}
        if not safe_targets and (safe.get("safe_counterexample") or {}).get("cwe"):
            safe_targets = {safe["safe_counterexample"]["cwe"]}
        if safe_targets and not safe_targets.issubset(cwes):
            errors.append(f"pair group {group}: safe target CWEs {sorted(safe_targets)} not covered by vulnerable labels {sorted(cwes)}")
        # Coverage depends on reviewed safe/vulnerable semantics and pair membership;
        # source provenance is tracked separately and can remain unknown for legacy pairs.
        if all(member.get("review_status") == "reviewed" for member in members):
            language = members[0]["language"]
            split = members[0]["split"]
            for cwe in cwes & safe_targets:
                coverage[split][language][cwe].update(("safe", "vulnerable"))

    for split in ("dev", "holdout"):
        for language in REQUIRED_BENCHMARK_LANGUAGES:
            for cwe in REQUIRED_BENCHMARK_CWES:
                observed = coverage[split][language][cwe]
                if observed != {"safe", "vulnerable"}:
                    errors.append(
                        f"{split} coverage missing paired safe/vulnerable case for {language}/{cwe}"
                    )
    unreviewed = [r for r in records.values() if r.get("review_status") != "reviewed"]
    if unreviewed:
        warnings.append(f"{len(unreviewed)} of {len(records)} cases still need code-flow metadata review")
    provenance_unreviewed = [r for r in records.values() if not r.get("provenance_reviewed", False)]
    if provenance_unreviewed:
        warnings.append(f"{len(provenance_unreviewed)} of {len(records)} cases still need provenance review")
    unverified_sources = [r for r in records.values() if not r["source_group_verified"]]
    if unverified_sources:
        warnings.append(
            f"{len(unverified_sources)} legacy cases have unknown upstream source provenance; "
            "case groups, hashes, and split assignment are still validated"
        )
    return errors, warnings, {k: dict(v) for k, v in distribution.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "validate"))
    args = parser.parse_args()
    if args.action == "generate":
        records = generate()
        write_manifest(records)
        print(f"wrote {len(records)} records to {MANIFEST}")
        return 0
    errors, warnings, distribution = validate()
    for split, counts in sorted(distribution.items()):
        print(f"{split}: {json.dumps(counts, sort_keys=True)}")
    for warning in warnings:
        print(f"WARN: {warning}")
    for error in errors:
        print(f"ERROR: {error}")
    if not errors:
        print("manifest/schema/marker/hash/split checks passed")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
