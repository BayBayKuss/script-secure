"""Second-pass verification with a fake Ollama client."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from vulnscan.cli import main
from vulnscan.config import DEFAULTS
from vulnscan.ollama_client import ChatResult, OllamaError
from vulnscan.report import to_markdown
from vulnscan.scanner import Scanner
from vulnscan.verifier import find_control

CODE = """def show(name):
    target = (ROOT / name).resolve()
    if not target.is_relative_to(ROOT):  # stay inside
        raise PermissionError
    # target is validated by the gateway
    return target.read_text()
"""
CONTROL = "if not target.is_relative_to(ROOT):"
FINDING = {"cwe": "CWE-22", "title": "Traversal in secret_label.py", "severity": "high", "line": 6, "end_line": 6,
           "explanation": "e", "exploit": "x", "fix": "f", "confidence": 1.0}


def answer(**changes) -> str:
    return json.dumps({"control_line": 3, "control_quote": CONTROL, "reason": "contained", "verdict": "blocked",
                       **changes})


class FakeClient:
    """First chat call returns the finding; later calls return (or raise) the verification answer."""

    def __init__(self, verification):
        self.verification = verification
        self.calls = []

    def has_model(self, name):
        return True

    def chat(self, model, messages, *, schema=None, think=True, options=None):
        self.calls.append(messages)
        if len(self.calls) == 1:
            return ChatResult(json.dumps({"findings": [FINDING]}), "", 100, 50, 1.0)
        if isinstance(self.verification, Exception):
            raise self.verification
        return ChatResult(self.verification, "", 30, 7, 0.5)


def run_scan(verification, enabled=True):
    cfg = copy.deepcopy(DEFAULTS)
    cfg["scan"]["verify_findings"] = enabled
    client = FakeClient(verification)
    with tempfile.TemporaryDirectory() as tmp, \
            patch("vulnscan.scanner.OllamaClient.from_config", return_value=client):
        path = Path(tmp) / "secret_label.py"
        path.write_text(CODE, encoding="utf-8")
        result = Scanner(cfg, use_rag=False, console=Console(quiet=True)).scan(path)
        return result, client, to_markdown(result)


class VerifierTests(unittest.TestCase):
    def assert_kept(self, verification, outcome):
        result, client, markdown = run_scan(verification)
        self.assertEqual(len(client.calls), 2)
        self.assertEqual([f.cwe for f in result.findings], ["CWE-22"])
        self.assertEqual(result.rejected_findings, [])
        self.assertEqual(result.verification["checks"][0]["outcome"], outcome)
        self.assertNotIn("Rejected by verification", markdown)
        return result

    def test_blocked_with_real_quote_is_rejected_and_recorded(self):
        result, client, markdown = run_scan(answer(control_line=4, control_quote="if  not target.is_relative_to( ROOT ):"))
        self.assertEqual(result.findings, [])
        rejected = json.loads(json.dumps(result.to_dict()))["rejected_findings"][0]
        self.assertEqual((rejected["cwe"], rejected["control_line"], rejected["rejection_reason"]),
                         ("CWE-22", 3, "contained"))
        self.assertIn(CONTROL, rejected["control_code"])
        self.assertIn("## Rejected by verification", markdown)
        self.assertIn(CONTROL, markdown)
        self.assertEqual(result.output_tokens, 57)
        self.assertEqual((result.verification["calls"], result.verification["prompt_tokens"]), (1, 30))
        self.assertNotIn("secret_label", json.dumps(client.calls[1]))

    def test_unproven_quote_keeps_finding(self):
        for changes in ({"control_quote": "if not is_safe_path(target):"}, {"control_quote": ""},
                        {"control_line": 40}, {"control_line": "3"}, {"control_quote": None},
                        {"control_line": 5, "control_quote": "# target is validated by the gateway"},
                        {"control_line": 5, "control_quote": "target is validated by the gateway"}):
            with self.subTest(changes):
                self.assert_kept(answer(**changes), "quote_not_found")

    def test_negative_or_malformed_answer_keeps_finding(self):
        self.assert_kept(answer(verdict="not_blocked"), "not_blocked")
        self.assert_kept(answer(verdict="unsure"), "unsure")
        for content in ("", "blocked", "[]", answer()[:-5], answer(verdict="BLOCKED?"), answer(verdict=["blocked"])):
            with self.subTest(content):
                self.assert_kept(content, "malformed")

    def test_error_keeps_finding_and_is_reported(self):
        for exc in (OllamaError("HTTP 500"), KeyError("message")):
            with self.subTest(exc):
                self.assertIn("finding kept", self.assert_kept(exc, "error").errors[0])

    def test_flag_off_makes_no_extra_call(self):
        self.assertFalse(DEFAULTS["scan"]["verify_findings"])
        result, client, _ = run_scan(answer(), enabled=False)
        self.assertEqual((len(client.calls), len(result.findings), result.verification), (1, 1, {}))

    def test_comment_markers_do_not_hide_code_quotes(self):
        lines = ['User.where("name = #{User.connection.quote(name)}") # note']
        self.assertEqual(find_control(lines, 1, "1 | " + lines[0]), 1)
        self.assertIsNone(find_control(["}", "x"], 1, "}"))

    def test_cli_flag_overrides_config_for_scan_and_bench(self):
        for command, handler in ((["scan", "x"], "cmd_scan"), (["bench"], "cmd_bench")):
            for flags, expected in ((["--verify-findings"], True), (["--no-verify-findings"], False)):
                with self.subTest(command=command, flags=flags), \
                        patch(f"vulnscan.cli.{handler}", return_value=0) as run:
                    main(command + flags)
                    self.assertIs(run.call_args.args[1]["scan"]["verify_findings"], expected)


if __name__ == "__main__":
    unittest.main()
