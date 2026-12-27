"""Uncovered hints are independently checked and evidence must exist."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console
from vulnscan.cli import main
from vulnscan.config import DEFAULTS
from vulnscan.ollama_client import ChatResult
from vulnscan.scanner import Scanner, ScanResult
from vulnscan.evaluate import _scan_blind

CODE = 'import pickle\ndef load(request):\n    return pickle.loads(request.data)\n'
ANSWER = {"source_line": 3, "source_quote": "return pickle.loads(request.data)", "explanation": "untrusted data",
          "exploit": "crafted pickle", "fix": "avoid pickle", "severity": "high", "verdict": "vulnerable"}

class Client:
    def __init__(self, answers):
        self.answers = iter(answers)
        self.calls = []
    def has_model(self, name):
        return True
    def chat(self, model, messages, **kwargs):
        self.calls.append(messages)
        answer = next(self.answers)
        if isinstance(answer, Exception):
            raise answer
        return ChatResult(answer if isinstance(answer, str) else json.dumps(answer), "", 10, 5, 0)


def scan(answers, enabled=True, verify=False, hints=True):
    cfg = copy.deepcopy(DEFAULTS)
    cfg['scan'].update(followup_hints=enabled, verify_findings=verify)
    client = Client(answers)
    with tempfile.TemporaryDirectory(dir='.') as directory, patch('vulnscan.scanner.OllamaClient.from_config', return_value=client):
        path = Path(directory) / 'private_filename.py'
        path.write_text(CODE)
        result = Scanner(cfg, use_rag=False, use_hints=hints, console=Console(quiet=True)).scan(path)
    return result, client


class FollowupTests(unittest.TestCase):
    def test_added_and_verified(self):
        result, client = scan([{'findings': []}, ANSWER,
                               {'control_line': 0, 'control_quote': '', 'reason': '', 'verdict': 'not_blocked'}], verify=True)
        self.assertEqual([(f.cwe, f.line) for f in result.findings], [('CWE-502', 3)])
        self.assertEqual(result.followup['added'], 1)
        self.assertEqual(result.verification['calls'], 1)
        self.assertEqual(result.output_tokens, 15)
        self.assertNotIn('private_filename', json.dumps(client.calls[1]))

    def test_invalid_and_negative(self):
        for answer, outcome in [({**ANSWER, 'source_quote': 'invented code here'}, 'quote_not_found'),
                                ({**ANSWER, 'verdict': 'not_vulnerable'}, 'not_vulnerable'),
                                ('{}', 'malformed'), (RuntimeError('failed'), 'error')]:
            with self.subTest(outcome=outcome):
                result, _ = scan([{'findings': []}, answer])
                self.assertEqual(result.findings, [])
                self.assertEqual(result.followup['checks'][0]['outcome'], outcome)
                self.assertEqual(bool(result.errors), outcome == 'error')

    def test_disabled_and_covered(self):
        for enabled, hints, initial in [(False, True, {'findings': []}), (True, False, {'findings': []}),
                                       (True, True, {'findings': [{'line': 3, 'cwe': 'CWE-502'}]})]:
            result, client = scan([initial], enabled=enabled, hints=hints)
            self.assertEqual(len(client.calls), 1)
            if enabled and hints:
                self.assertEqual(result.followup['calls'], 0)

    def test_cli(self):
        for command, handler in [(['scan', 'x'], 'cmd_scan'), (['bench'], 'cmd_bench')]:
            for flag, expected in [('--followup-hints', True), ('--no-followup-hints', False)]:
                with patch('vulnscan.cli.' + handler, return_value=0) as run:
                    main(command + [flag])
                    self.assertIs(run.call_args.args[1]['scan']['followup_hints'], expected)

    def test_blind_mapping(self):
        class BlindScanner:
            def scan(self, root, files, retrieval_trace):
                alias = files[0].relative_to(root).as_posix()
                result = ScanResult(str(root), "model", "embed", False, True, "now")
                result.files = [alias]
                result.followup = {"checks": [{"file": alias, "line": 1, "cwe": "CWE-502", "outcome": "error"}]}
                result.errors = [f"{alias}:1: follow-up failed: error"]
                return result
        with tempfile.TemporaryDirectory(dir='.') as directory:
            root = Path(directory)
            (root / 'original.py').write_text(CODE)
            result = _scan_blind(BlindScanner(), root, {'original.py': []}, None)
        self.assertEqual(result.followup['checks'][0]['file'], 'original.py')
        self.assertTrue(result.errors[0].startswith('original.py:'))
