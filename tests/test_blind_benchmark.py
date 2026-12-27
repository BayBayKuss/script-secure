"""Exercise the real scanner and prompt builder without a model or vector database."""
import io
import json
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rich.console import Console

from vulnscan.config import load_config
from vulnscan.evaluate import compare, run_benchmark, score
from vulnscan.ollama_client import ChatResult, OllamaError
from vulnscan.retriever import RetrievedContext


class BlindBenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cfg = load_config()
        self.cfg["bench"].update(src_dir=self.root / "src", cases_dir=self.root / "cases",
                                 labels=self.root / "labels.json", reports_dir=self.root / "reports",
                                 splits=self.root / "splits.json")
        self.cfg["rag"]["top_k_cves"] = 0
        self.console = Console(file=io.StringIO())
        self.positive = "java/CWE79/round_vuln.java"
        self.negative = "java/Safe/round_safe.java"
        sources = {
            self.positive: "class First {}  // VULN:CWE-79\n",
            self.negative: "class Second {}\n",
            "python/not_selected.py": "value = 1\n",
        }
        for rel, code in sources.items():
            path = self.root / "src" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code, encoding="utf-8")
        (self.root / "splits.json").write_text(json.dumps({"dev": [self.positive, self.negative]}))

    @patch("vulnscan.scanner.Retriever.from_config")
    @patch("vulnscan.scanner.OllamaClient.from_config")
    def test_model_receives_only_neutral_paths_and_reports_use_source_paths(self, client, retriever):
        seen = []

        def chat(model, messages, **kwargs):
            prompt = messages[-1]["content"]
            path = re.search(r"^File: (.+)$", prompt, re.MULTILINE).group(1)
            self.assertNotRegex(path, r"(?i)cwe|vuln|safe")
            self.assertRegex(path, r"^java/file_\d{3}\.java$")
            self.assertNotIn("VULN:", prompt)
            seen.append(path)
            items = [{"line": 1, "cwe": "CWE-79"}] if "class First" in prompt else []
            return ChatResult(json.dumps({"findings": items}), "", 5, 1, 0)

        client.return_value.chat.side_effect = chat
        retriever.return_value.for_chunk.return_value = RetrievedContext()
        retriever.return_value.embedding_cache_summary.return_value = {}
        trace = self.root / "traces" / "dev.jsonl"
        report = run_benchmark(self.cfg, split="dev", console=self.console, retrieval_trace=trace)
        self.assertEqual(len(set(seen)), 2)
        self.assertEqual(report["filename_policy"], "neutral-v1")
        self.assertEqual(report["metrics"]["tp"], 1)
        self.assertEqual(report["metrics"]["safe_files"], 1)
        self.assertEqual(report["findings"][0]["file"], self.positive)
        paths = {self.positive, self.negative}
        self.assertEqual(set(report["metrics"]["files"]), paths)
        self.assertEqual({row["file"] for row in report["chunk_stats"]}, paths)
        self.assertEqual({json.loads(row)["file"] for row in trace.read_text().splitlines()}, paths)

    @patch("vulnscan.scanner.OllamaClient.from_config")
    def test_filter_and_model_errors_keep_original_paths(self, client):
        client.return_value.chat.side_effect = OllamaError("not reachable: offline")
        report = run_benchmark(self.cfg, only="round_safe", use_rag=False, console=self.console)
        self.assertEqual(report["files"], 1)
        self.assertEqual(report["errors"], [f"{self.negative}:1-1: not reachable: offline"])

    @patch("vulnscan.scanner.OllamaClient.from_config")
    def test_rejected_findings_use_source_paths(self, client):
        self.cfg["scan"]["verify_findings"] = True
        finding = {"findings": [{"line": 1, "cwe": "CWE-79"}]}
        verdict = {"control_line": 1, "control_quote": "class Second {}", "reason": "r", "verdict": "blocked"}
        client.return_value.chat.side_effect = [ChatResult(json.dumps(item), "", 5, 1, 0) for item in (finding, verdict)]
        report = run_benchmark(self.cfg, only="round_safe", use_rag=False, console=self.console)
        self.assertEqual([r["file"] for r in report["rejected_findings"]], [self.negative])
        self.assertEqual([c["file"] for c in report["verification"]["checks"]], [self.negative])

    def test_two_alarms_on_one_safe_file_count_as_one_affected_file(self):
        findings = [{"file": self.negative, "line": n, "cwe": "CWE-79", "confidence": 1, "title": ""}
                    for n in (1, 10)]
        metrics = score(findings, {self.negative: [], "java/other.java": []}, tolerance=0)
        self.assertEqual(metrics["safe_file_fp"], 2)
        self.assertEqual(metrics["safe_files_with_fp"], 1)
        self.assertEqual(metrics["safe_files"], 2)

    def test_unblinded_reports_are_not_ranked(self):
        legacy = self.root / "old.json"
        legacy.write_text(json.dumps({"model": "leaky-model", "metrics": {"f1": 1}}))
        compare([legacy], self.console)
        self.assertIn("Skipped 1", self.console.file.getvalue())
        self.assertNotIn("leaky-model", self.console.file.getvalue())
