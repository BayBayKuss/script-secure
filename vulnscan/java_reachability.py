"""Conservative Java constant-branch folding for security-review prompts.

This is deliberately not a general Java data-flow analyzer. It only removes the
body of a braced branch when its condition is provably a literal boolean or a
comparison between numeric/boolean literals. Unknown expressions stay intact.
Line breaks are preserved so scanner finding locations remain aligned with the
original file.
"""
from __future__ import annotations

import re


def _code_mask(source: str) -> str:
    """Blank comments and literals while preserving offsets and newlines."""
    out = list(source)
    i = 0
    state = "code"
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "line"
                continue
            if ch == "/" and nxt == "*":
                out[i] = out[i + 1] = " "
                i += 2
                state = "block"
                continue
            if ch == '"':
                out[i] = " "
                state = "string"
            elif ch == "'":
                out[i] = " "
                state = "char"
        elif state == "line":
            if ch == "\n":
                state = "code"
            else:
                out[i] = " "
        elif state == "block":
            if ch == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "code"
                continue
            if ch != "\n":
                out[i] = " "
        else:
            if ch == "\\":
                out[i] = " "
                if i + 1 < len(source):
                    if source[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
            elif (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                out[i] = " "
                state = "code"
            elif ch != "\n":
                out[i] = " "
        i += 1
    return "".join(out)


def _matching(mask: str, start: int, opening: str, closing: str) -> int | None:
    if start >= len(mask) or mask[start] != opening:
        return None
    depth = 0
    for i in range(start, len(mask)):
        if mask[i] == opening:
            depth += 1
        elif mask[i] == closing:
            depth -= 1
            if depth == 0:
                return i
    return None


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and _matching(expr, 0, "(", ")") == len(expr) - 1:
        expr = expr[1:-1].strip()
    return expr


_NUMBER = re.compile(r"[+-]?(?:\d[\d_]*)(?:\.[\d_]+)?(?:[fFdDlL])?\Z")


def _literal_number(text: str) -> float | int | None:
    text = text.strip()
    if not _NUMBER.fullmatch(text):
        return None
    value = text.rstrip("fFdDlL").replace("_", "")
    try:
        return float(value) if "." in value else int(value)
    except ValueError:
        return None


def evaluate_java_constant_condition(condition: str) -> bool | None:
    """Return a value only for a narrow, side-effect-free constant expression."""
    expr = _strip_outer_parens(condition)
    if expr in {"true", "false"}:
        return expr == "true"
    if expr.startswith("!"):
        value = evaluate_java_constant_condition(expr[1:])
        return not value if value is not None else None

    # Keep this intentionally narrow: no identifiers, method calls, casts, or
    # arithmetic are evaluated, avoiding assumptions about program state.
    match = re.fullmatch(r"(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)", expr, flags=re.S)
    if not match:
        return None
    left_text, operator, right_text = (part.strip() for part in match.groups())
    if left_text in {"true", "false"} and right_text in {"true", "false"}:
        left, right = left_text == "true", right_text == "true"
    else:
        left, right = _literal_number(left_text), _literal_number(right_text)
        if left is None or right is None:
            return None
    return {
        "==": lambda: left == right,
        "!=": lambda: left != right,
        "<": lambda: left < right,
        "<=": lambda: left <= right,
        ">": lambda: left > right,
        ">=": lambda: left >= right,
    }[operator]()


def _skip_space(mask: str, index: int) -> int:
    while index < len(mask) and mask[index].isspace():
        index += 1
    return index


def _braced_statement(mask: str, index: int) -> tuple[int, int] | None:
    """Return opening/closing brace offsets for a braced statement only."""
    index = _skip_space(mask, index)
    if index >= len(mask) or mask[index] != "{":
        return None
    end = _matching(mask, index, "{", "}")
    return (index, end) if end is not None else None


def fold_java_constant_branches(source: str) -> tuple[str, list[dict[str, int | bool | str]]]:
    """Mask unreachable braced branch bodies for literal Java conditions.

    The result has exactly the same newline positions as ``source``. Only a
    known-dead branch body is blanked; unknown conditions and unbraced bodies
    are left untouched.
    """
    mask = _code_mask(source)
    dead_bodies: list[tuple[int, int, int, bool, str]] = []
    for match in re.finditer(r"\bif\b", mask):
        open_paren = _skip_space(mask, match.end())
        if open_paren >= len(mask) or mask[open_paren] != "(":
            continue
        close_paren = _matching(mask, open_paren, "(", ")")
        if close_paren is None:
            continue
        condition = source[open_paren + 1:close_paren]
        value = evaluate_java_constant_condition(condition)
        if value is None:
            continue
        then_block = _braced_statement(mask, close_paren + 1)
        if then_block is None:
            continue
        then_open, then_close = then_block
        dead = None
        branch = "then"
        if not value:
            dead = (then_open, then_close)
        else:
            after_then = _skip_space(mask, then_close + 1)
            if re.match(r"else\b", mask[after_then:]):
                else_block = _braced_statement(mask, after_then + len("else"))
                if else_block is not None:
                    dead = else_block
                    branch = "else"
        if dead:
            dead_open, dead_close = dead
            line = source.count("\n", 0, match.start()) + 1
            dead_bodies.append((dead_open + 1, dead_close, line, value, branch))

    if not dead_bodies:
        return source, []

    out = list(source)
    events = []
    for body_start, body_end, condition_line, value, branch in sorted(dead_bodies):
        # Nested dead regions may overlap; applying the outer mask first is safe.
        if any(ch not in " \t\r\n" for ch in out[body_start:body_end]):
            for i in range(body_start, body_end):
                if out[i] != "\n":
                    out[i] = " "
            events.append({"if_line": condition_line, "branch": branch, "condition": value})
    folded = "".join(out)
    assert folded.count("\n") == source.count("\n")
    return folded, events


_METHOD = re.compile(
    r"\b(?:public|protected|private)\s+"
    r"(?:(?:static|final|synchronized|native|strictfp|abstract)\s+)*"
    r"[\w$.,<>\[\]?]+\s+[A-Za-z_$][\w$]*\s*\([^;{}]*\)\s*"
    r"(?:throws\s+[^{}]+)?\{"
)
_ASSIGNMENT = re.compile(r"\b([A-Za-z_$][\w$]*)\s*=(?!=)")
_STRING_LITERAL = re.compile(r'\s*("(?:\\.|[^"\\])*"\s*;)')
_SINK = re.compile(r"\b(?:execute(?:Query|Update|Batch)?|addBatch|prepareStatement)\s*\(")


def annotate_java_method_constants(source: str) -> tuple[str, int]:
    """Add a short prompt annotation when a method-local string is provably constant.

    This is a conservative aid for the model: after unreachable literal branches
    have been masked, a variable must have exactly one assignment in its method,
    that assignment must be a string literal, and the variable cannot be a
    parameter. No code is rewritten or executed.
    """
    mask = _code_mask(source)
    annotations: list[tuple[int, str]] = []
    for method in _METHOD.finditer(mask):
        opening = method.end() - 1
        closing = _matching(mask, opening, "{", "}")
        if closing is None:
            continue
        method_mask = mask[opening + 1:closing]
        method_source = source[opening + 1:closing]
        declared_locals = set(re.findall(
            r"\b(?:final\s+)?(?:java\.lang\.)?(?:String|var)\s+([A-Za-z_$][\w$]*)\b",
            method_mask,
        ))
        parameters = set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*(?:,|$)",
                                    method.group(0)[method.group(0).find("(") + 1:
                                                   method.group(0).rfind(")")]))
        assignments: dict[str, list[tuple[int, str | None]]] = {}
        for assignment in _ASSIGNMENT.finditer(method_mask):
            name = assignment.group(1)
            tail = method_source[assignment.end():]
            literal = _STRING_LITERAL.match(tail)
            assignments.setdefault(name, []).append(
                (assignment.start(1), literal.group(1)[:-1].strip() if literal else None))

        constants = {name: values[0][1] for name, values in assignments.items()
                     if len(values) == 1 and values[0][1] is not None
                     and name not in parameters and name in declared_locals}
        if not constants:
            continue
        for sink in _SINK.finditer(method_mask):
            line_start = method_mask.rfind("\n", 0, sink.start()) + 1
            statement_end = method_mask.find(";", sink.start())
            if statement_end < 0:
                statement_end = closing - opening - 1
            statement = method_mask[sink.start():statement_end]
            for name, literal in constants.items():
                if re.search(rf"\b{re.escape(name)}\b", statement):
                    absolute_line_start = opening + 1 + line_start
                    line_end = source.find("\n", absolute_line_start)
                    if line_end < 0:
                        line_end = len(source)
                    annotation = f" /* static-flow: {name} is constant {literal} in this method */"
                    annotations.append((line_end, annotation))
                    break
    if not annotations:
        return source, 0
    out = source
    for offset, annotation in sorted(set(annotations), reverse=True):
        out = out[:offset] + annotation + out[offset:]
    return out, len(set(annotations))
