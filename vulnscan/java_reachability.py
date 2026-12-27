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
_ASSIGNMENT = re.compile(r"\b([A-Za-z_$][\w$]*)(?:\s*\[\s*\])?\s*(?P<op>>>>=|>>=|<<=|[+\-*/%&|^]=|=(?!=))")
_STRING_LITERAL = re.compile(r'\s*("(?:\\.|[^"\\])*"\s*;)')
_SINK = re.compile(r"\b(?:execute(?:Query|Update|Batch)?|addBatch|prepareStatement)\s*\(")
_SPLIT_LITERAL = re.compile(r'\s*([A-Za-z_$][\w$]*)\s*\.split\s*\(\s*("(?:\\.|[^"\\])*")\s*\)\s*;')
_SQL_CALL = re.compile(
    r"\b(?P<receiver>[A-Za-z_$][\w$]*)\s*\.\s*"
    r"(?P<name>prepareStatement|execute(?:Query|Update|Batch)?|addBatch)\s*\("
)
_SQL_SINK_NAME = re.compile(
    r"\b(?:prepareStatement|prepareCall|execute(?:LargeUpdate|LargeBatch|Query|Update|Batch)?|addBatch)\s*\("
)
_CONSTANT_ARRAY_LOOKUP = re.compile(
    r'\(\s*"(?:\\.|[^"\\])*"\s*\.\s*split\s*\(\s*'
    r'"(?:\\.|[^"\\])*"\s*\)\s*\)\s*\[\s*[A-Za-z_$][\w$]*\s*\]'
)


def _first_argument(arguments: str) -> str:
    mask = _code_mask(arguments)
    depth = 0
    for index, char in enumerate(mask):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            return arguments[:index]
    return arguments


def _is_constant_sql_expression(expression: str) -> bool:
    """Recognize a Java SQL argument made only from string literals and +."""
    mask = list(_code_mask(expression))
    for match in _CONSTANT_ARRAY_LOOKUP.finditer(expression):
        for index in range(match.start(), match.end()):
            mask[index] = " "
    return re.fullmatch(r"[\s()+]*", "".join(mask)) is not None


def find_statically_safe_java_sql_methods(source: str) -> list[tuple[int, int]]:
    """Find methods whose SQL sinks are provably constant or parameterized.

    This supports a narrow post-analysis CWE-89 false-positive filter. A method
    is returned only when it has at least one recognized SQL call and every
    call is proven safe; any dynamic SQL expression makes the whole method
    ineligible.
    """
    mask = _code_mask(source)
    safe_ranges = []
    for method in _METHOD.finditer(mask):
        opening = method.end() - 1
        closing = _matching(mask, opening, "{", "}")
        if closing is None:
            continue
        body_mask = mask[opening + 1:closing]
        body_source = source[opening + 1:closing]
        calls = list(_SQL_CALL.finditer(body_mask))
        sink_names = list(_SQL_SINK_NAME.finditer(body_mask))
        # If any likely SQL sink has an expression receiver or an API variant
        # this recognizer does not model, the method is not safe to suppress.
        if not calls or len(calls) != len(sink_names):
            continue
        prepared_statements: set[str] = set()
        safe_batch_statements: dict[str, int] = {}
        safe = True
        for call in calls:
            call_open = _skip_space(body_mask, call.end() - 1)
            call_close = _matching(body_mask, call_open, "(", ")")
            if call_close is None:
                safe = False
                break
            name = call.group("name")
            receiver = call.group("receiver")
            arguments = body_source[call_open + 1:call_close]
            first_arg = _first_argument(arguments).strip()
            if name == "prepareStatement":
                if not _is_constant_sql_expression(first_arg):
                    safe = False
                    break
                prefix = body_mask[:call.start()]
                assignment = re.search(r"([A-Za-z_$][\w$]*)\s*=\s*$", prefix)
                if assignment:
                    prepared_statements.add(assignment.group(1))
                else:
                    safe = False
                    break
            elif first_arg:
                if not _is_constant_sql_expression(first_arg):
                    safe = False
                    break
                if name == "addBatch":
                    safe_batch_statements.setdefault(receiver, call.end())
            elif name == "executeBatch" and receiver in safe_batch_statements:
                start = safe_batch_statements[receiver]
                if any(match.group(1) == receiver
                       for match in _ASSIGNMENT.finditer(body_mask, start, call.start())):
                    safe = False
                    break
            elif receiver not in prepared_statements:
                safe = False
                break
        # A PreparedStatement variable must not be reassigned through an alias
        # or another expression after its safe construction. The lightweight
        # recognizer cannot prove what that alias contains, so reject the
        # method instead of accidentally treating the later execute as safe.
        if safe and prepared_statements:
            assignments = list(_ASSIGNMENT.finditer(body_mask))
            for variable in prepared_statements:
                variable_assignments = [match for match in assignments
                                        if match.group(1) == variable]
                construction_positions = []
                for call in calls:
                    if call.group("name") != "prepareStatement":
                        continue
                    prefix = body_mask[:call.start()]
                    assignment = re.search(r"([A-Za-z_$][\w$]*)\s*=\s*$", prefix)
                    if assignment and assignment.group(1) == variable:
                        construction_positions.append(call.start())
                if not construction_positions:
                    safe = False
                    break
                first_construction = min(construction_positions)
                null_initializers = 0
                for assignment in variable_assignments:
                    rhs = body_source[assignment.end():]
                    if (assignment.start() < first_construction
                            and re.match(r"\s*null\s*;", rhs)):
                        null_initializers += 1
                if len(variable_assignments) != len(construction_positions) + null_initializers:
                    safe = False
                    break
        if safe:
            start_line = source.count("\n", 0, method.start()) + 1
            end_line = source.count("\n", 0, closing) + 1
            safe_ranges.append((start_line, end_line))
    return safe_ranges


def propagate_java_method_constants(source: str) -> tuple[str, int]:
    """Substitute proven local string constants into sink statements.

    Also propagates a literal through String.split into a local String array,
    which covers safe Juliet flows that build an array from a trusted constant.
    Only source-copy text is rewritten; line breaks and original files are kept.
    """
    mask = _code_mask(source)
    edits: list[tuple[int, int, str]] = []
    for method in _METHOD.finditer(mask):
        opening = method.end() - 1
        closing = _matching(mask, opening, "{", "}")
        if closing is None:
            continue
        method_mask = mask[opening + 1:closing]
        method_source = source[opening + 1:closing]
        declared_strings = set(re.findall(
            r"\b(?:final\s+)?(?:java\.lang\.)?(?:String|var)\s+([A-Za-z_$][\w$]*)\b",
            method_mask,
        ))
        declared_arrays = set(re.findall(
            r"\bString\s+([A-Za-z_$][\w$]*)\s*\[\s*\]|"
            r"\bString\s*\[\s*\]\s*([A-Za-z_$][\w$]*)\b",
            method_mask,
        ))
        declared_arrays = {name for pair in declared_arrays for name in pair if name}
        params_text = method.group(0)[method.group(0).find("(") + 1:method.group(0).rfind(")")]
        parameters = set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*(?:,|$)", params_text))

        assignments: dict[str, list[tuple[int, str | None]]] = {}
        for assignment in _ASSIGNMENT.finditer(method_mask):
            name = assignment.group(1)
            tail = method_source[assignment.end():]
            literal = _STRING_LITERAL.match(tail) if assignment.group("op") == "=" else None
            assignments.setdefault(name, []).append((
                assignment.start(1),
                literal.group(1)[:-1].strip() if literal else None,
            ))

        constants = {
            name: values[0][1]
            for name, values in assignments.items()
            if len(values) == 1 and values[0][1] is not None
            and name in declared_strings and name not in parameters
        }
        arrays: dict[str, tuple[str, str]] = {}
        for name, values in assignments.items():
            if len(values) != 1 or name not in declared_arrays or name in parameters:
                continue
            assignment = next((m for m in _ASSIGNMENT.finditer(method_mask)
                               if m.group(1) == name and m.start(1) == values[0][0]), None)
            if assignment is None:
                continue
            split = _SPLIT_LITERAL.match(method_source[assignment.end():])
            if split and split.group(1) in constants:
                arrays[name] = (constants[split.group(1)], split.group(2))

        for sink in _SINK.finditer(method_mask):
            statement_end = method_mask.find(";", sink.start())
            if statement_end < 0:
                statement_end = len(method_mask)
            statement_mask = method_mask[sink.start():statement_end]
            absolute_start = opening + 1 + sink.start()
            for name, literal in constants.items():
                for ref in re.finditer(rf"\b{re.escape(name)}\b", statement_mask):
                    start = absolute_start + ref.start()
                    end = absolute_start + ref.end()
                    edits.append((start, end, f"({literal})"))
            for name, (literal, delimiter) in arrays.items():
                pattern = re.compile(rf"\b{re.escape(name)}\s*\[\s*([^\]\n]+)\s*\]")
                for ref in pattern.finditer(statement_mask):
                    index = ref.group(1).strip()
                    replacement = f"({literal}.split({delimiter}))[{index}]"
                    start = absolute_start + ref.start()
                    end = absolute_start + ref.end()
                    edits.append((start, end, replacement))

    if not edits:
        return source, 0
    out = source
    unique_edits = sorted(set(edits), reverse=True)
    for start, end, replacement in unique_edits:
        out = out[:start] + replacement + out[end:]
    assert out.count("\n") == source.count("\n")
    return out, len(unique_edits)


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
            literal = _STRING_LITERAL.match(tail) if assignment.group("op") == "=" else None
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
