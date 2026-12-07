"""Families of closely related CWEs.

Models often pick a parent/sibling CWE (e.g. CWE-77 instead of CWE-78). For de-duplication and for
benchmark scoring two CWEs count as "the same vulnerability" when they share a family.
"""
from __future__ import annotations

GROUPS: list[set[str]] = [
    {"CWE-89", "CWE-564", "CWE-943"},                                  # SQL / data query injection
    {"CWE-90", "CWE-943"},                                             # LDAP injection
    {"CWE-643", "CWE-652", "CWE-943"},                                 # XPath / XQuery injection
    {"CWE-78", "CWE-77", "CWE-88"},                                    # OS command injection
    {"CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-116"},               # XSS / output encoding
    {"CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73", "CWE-98", "CWE-552"},  # path traversal / LFI
    {"CWE-98", "CWE-94", "CWE-829"},                                   # PHP include -> code execution
    {"CWE-94", "CWE-95", "CWE-96", "CWE-1336", "CWE-917", "CWE-470", "CWE-913"},  # code/template/expr injection
    {"CWE-502"},                                                       # deserialization
    {"CWE-918"},                                                       # SSRF
    {"CWE-611", "CWE-776", "CWE-827", "CWE-112"},                      # XXE
    {"CWE-798", "CWE-259", "CWE-321", "CWE-547", "CWE-1394"},          # hard-coded secrets
    {"CWE-327", "CWE-328", "CWE-916", "CWE-759", "CWE-760", "CWE-326", "CWE-261"},  # weak crypto / hashing
    {"CWE-330", "CWE-338", "CWE-331", "CWE-340", "CWE-341"},           # weak randomness
    {"CWE-639", "CWE-862", "CWE-863", "CWE-285", "CWE-284", "CWE-566", "CWE-425"},  # access control / IDOR
    {"CWE-287", "CWE-306", "CWE-347", "CWE-345", "CWE-290", "CWE-1390", "CWE-303", "CWE-288"},  # authn
    {"CWE-601"},                                                       # open redirect
    {"CWE-1321", "CWE-915", "CWE-913"},                                # prototype pollution
    {"CWE-915", "CWE-621", "CWE-473"},                                 # mass assignment / variable extraction
    {"CWE-434", "CWE-430"},                                            # unrestricted upload
    {"CWE-352"},                                                       # CSRF
    {"CWE-295", "CWE-297", "CWE-599"},                                 # TLS validation
    {"CWE-1333", "CWE-400", "CWE-730", "CWE-770", "CWE-789"},          # ReDoS / resource exhaustion
    {"CWE-209", "CWE-200", "CWE-497", "CWE-532", "CWE-215", "CWE-489", "CWE-11"},  # info exposure / debug
    {"CWE-117", "CWE-93"},                                             # log injection
    {"CWE-113", "CWE-93", "CWE-644"},                                  # header injection
    {"CWE-362", "CWE-367", "CWE-366", "CWE-820", "CWE-821"},           # race conditions
    {"CWE-697", "CWE-1024", "CWE-843", "CWE-1025", "CWE-1023", "CWE-287"},  # PHP loose comparison
    {"CWE-208", "CWE-203", "CWE-385"},                                 # timing side channel
    {"CWE-942", "CWE-346", "CWE-183"},                                 # CORS
    {"CWE-602", "CWE-472", "CWE-1284", "CWE-20", "CWE-840", "CWE-841", "CWE-807", "CWE-682",
     "CWE-345", "CWE-670"},                                            # business logic / client-trusted values
    {"CWE-625", "CWE-185", "CWE-20", "CWE-777"},                       # permissive regex
]

_INDEX: dict[str, set[int]] = {}
for _i, _group in enumerate(GROUPS):
    for _cwe in _group:
        _INDEX.setdefault(_cwe, set()).add(_i)


def same_family(a: str, b: str) -> bool:
    if a == b:
        return True
    return bool(_INDEX.get(a, set()) & _INDEX.get(b, set()))


def family_members(cwe: str) -> list[str]:
    members = {cwe}
    for i in _INDEX.get(cwe, set()):
        members |= GROUPS[i]
    return sorted(members)
