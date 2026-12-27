"""Unit tests for human-written fix guidance and report integration."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnscan.analyzer import Finding
from vulnscan.cwe_groups import same_family
from vulnscan.fix_guidance import GUIDANCE, guidance
from vulnscan.report import LABELS, to_json, to_markdown, to_sarif, write_reports
from vulnscan.scanner import ScanResult

REQUIRED_CWES = (
    "CWE-22",
    "CWE-78",
    "CWE-79",
    "CWE-89",
    "CWE-639",
    "CWE-502",
    "CWE-601",
    "CWE-611",
    "CWE-798",
    "CWE-918",
    "CWE-1321",
    "CWE-915",
    "CWE-916",
    "CWE-328",
    "CWE-338",
    "CWE-347",
    "CWE-295",
    "CWE-352",
    "CWE-434",
    "CWE-95",
)


def _sample_result(findings: list[Finding], target: str = "/tmp/sample.py") -> ScanResult:
    return ScanResult(
        target=target,
        model="qwen2.5-coder:7b",
        embed_model="bge-m3:latest",
        use_rag=True,
        use_hints=True,
        started_at="2026-12-27T12:00:00+00:00",
        files=["sample.py"],
        findings=findings,
        chunks=1,
        seconds=1.2,
    )


class FixGuidanceTests(unittest.TestCase):
    def test_related_weakness_with_different_remedy_gets_no_guidance(self):
        for cwe in ("CWE-943", "CWE-327", "CWE-306", "CWE-913"):
            self.assertEqual(guidance(cwe), "")

    def test_en_and_tr_entries_exist_for_every_required_cwe(self):
        for cwe in REQUIRED_CWES:
            self.assertIn(cwe, GUIDANCE, f"missing exact entry for {cwe}")
            en = guidance(cwe, "en")
            tr = guidance(cwe, "tr")
            self.assertTrue(en.strip(), f"empty English guidance for {cwe}")
            self.assertTrue(tr.strip(), f"empty Turkish guidance for {cwe}")
            self.assertNotEqual(en, tr, f"English and Turkish guidance should differ for {cwe}")

    def test_family_fallback_matches_related_cwes(self):
        cases = [
            ("CWE-77", "CWE-78"),
            ("CWE-88", "CWE-78"),
            ("CWE-23", "CWE-22"),
            ("CWE-80", "CWE-79"),
            ("CWE-564", "CWE-89"),
            ("CWE-862", "CWE-639"),
            ("CWE-776", "CWE-611"),
            ("CWE-259", "CWE-798"),
            ("CWE-330", "CWE-338"),
            ("CWE-297", "CWE-295"),
            ("CWE-430", "CWE-434"),
            ("CWE-94", "CWE-95"),
            ("CWE-621", "CWE-915"),
        ]
        for sibling, canonical in cases:
            self.assertTrue(same_family(sibling, canonical))
            self.assertEqual(guidance(sibling, "en"), guidance(canonical, "en"))
            self.assertEqual(guidance(sibling, "tr"), guidance(canonical, "tr"))

    def test_exact_entry_preferred_over_family_member(self):
        self.assertTrue(same_family("CWE-1321", "CWE-915"))
        self.assertNotEqual(guidance("CWE-1321", "en"), guidance("CWE-915", "en"))
        self.assertNotEqual(guidance("CWE-1321", "tr"), guidance("CWE-915", "tr"))

        self.assertTrue(same_family("CWE-916", "CWE-328"))
        self.assertNotEqual(guidance("CWE-916", "en"), guidance("CWE-328", "en"))
        self.assertNotEqual(guidance("CWE-916", "tr"), guidance("CWE-328", "tr"))

    def test_cwe_normalization(self):
        self.assertEqual(guidance("89", "en"), guidance("CWE-89", "en"))
        self.assertEqual(guidance("cwe_089", "tr"), guidance("CWE-89", "tr"))

    def test_unknown_cwe_returns_empty_string(self):
        for unknown in ("CWE-99999", "CWE-1333", "CWE-UNKNOWN", "", None):
            self.assertEqual(guidance(unknown, "en"), "")
            self.assertEqual(guidance(unknown, "tr"), "")


class ReportGuidanceTests(unittest.TestCase):
    def setUp(self):
        self.sqli = Finding(
            file="shop_api.py",
            language="python",
            cwe="CWE-89",
            title="SQL Injection in sort order",
            severity="high",
            line=32,
            end_line=32,
            explanation="Sort column is interpolated into the SQL query.",
            exploit="GET /products?sort=price;DROP TABLE products",
            fix="Use ORDER BY ? to parameterize the sort column.",
            confidence=0.92,
            cwe_name="SQL Injection",
        )
        self.unknown = Finding(
            file="shop_api.py",
            language="python",
            cwe="CWE-99999",
            title="Custom issue",
            severity="low",
            line=50,
            end_line=50,
            explanation="Example without a guidance entry.",
            exploit="N/A",
            fix="Review manually.",
            confidence=0.5,
            cwe_name="Custom",
        )

    def test_markdown_contains_model_fix_and_reviewed_guidance_en_and_tr(self):
        result = _sample_result([self.sqli])

        md_en = to_markdown(result, "en")
        self.assertIn(f"**{LABELS['en']['fix']}:** {self.sqli.fix}", md_en)
        self.assertIn(f"**General guidance for this weakness:** {guidance('CWE-89', 'en')}", md_en)
        self.assertLess(md_en.index(self.sqli.fix), md_en.index("General guidance for this weakness"))

        md_tr = to_markdown(result, "tr")
        self.assertIn(f"**{LABELS['tr']['fix']}:** {self.sqli.fix}", md_tr)
        self.assertIn(f"**Bu açık türü için genel öneri:** {guidance('CWE-89', 'tr')}", md_tr)
        self.assertLess(md_tr.index(self.sqli.fix), md_tr.index("Bu açık türü için genel öneri"))

    def test_markdown_omits_guidance_label_when_no_entry(self):
        result = _sample_result([self.unknown])
        md_en = to_markdown(result, "en")
        self.assertIn(self.unknown.fix, md_en)
        self.assertNotIn("General guidance for this weakness", md_en)

    def test_json_contains_both_model_fix_and_guidance_without_changing_existing_fields(self):
        result = _sample_result([self.sqli, self.unknown])
        baseline_finding = self.sqli.to_dict()

        payload_en = to_json(result, "en")
        self.assertEqual(len(payload_en["findings"]), 2)
        first, second = payload_en["findings"]
        for key, value in baseline_finding.items():
            self.assertEqual(first[key], value)
        self.assertEqual(first["fix"], self.sqli.fix)
        self.assertEqual(first["guidance"], guidance("CWE-89", "en"))
        self.assertEqual(second["fix"], self.unknown.fix)
        self.assertEqual(second["guidance"], "")

        payload_tr = to_json(result, "tr")
        self.assertEqual(payload_tr["findings"][0]["guidance"], guidance("CWE-89", "tr"))
        self.assertNotIn("guidance", result.to_dict()["findings"][0])

    def test_sarif_includes_guidance_in_rule_help_and_preserves_fix(self):
        result = _sample_result([self.sqli, self.unknown])
        sarif = to_sarif(result, "en")
        run = sarif["runs"][0]
        rules_by_id = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(rules_by_id["CWE-89"]["help"]["text"], guidance("CWE-89", "en"))
        self.assertNotIn("help", rules_by_id["CWE-99999"])

        results_by_id = {item["ruleId"]: item for item in run["results"]}
        self.assertEqual(results_by_id["CWE-89"]["properties"]["fix"], self.sqli.fix)
        self.assertEqual(results_by_id["CWE-89"]["properties"]["guidance"], guidance("CWE-89", "en"))
        self.assertNotIn("guidance", results_by_id["CWE-99999"]["properties"])

    def test_write_reports_persists_model_fix_and_guidance_in_md_json_and_sarif(self):
        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            result = _sample_result([self.sqli], target=str(out_dir / "shop_api.py"))
            paths = write_reports(result, out_dir, formats=("md", "json", "sarif"), out_language="tr")
            by_ext = {p.suffix: p for p in paths}

            md_text = by_ext[".md"].read_text(encoding="utf-8")
            self.assertIn(self.sqli.fix, md_text)
            self.assertIn("Bu açık türü için genel öneri", md_text)
            self.assertIn(guidance("CWE-89", "tr"), md_text)

            json_data = json.loads(by_ext[".json"].read_text(encoding="utf-8"))
            self.assertEqual(json_data["findings"][0]["fix"], self.sqli.fix)
            self.assertEqual(json_data["findings"][0]["guidance"], guidance("CWE-89", "tr"))

            sarif_data = json.loads(by_ext[".sarif"].read_text(encoding="utf-8"))
            self.assertEqual(
                sarif_data["runs"][0]["tool"]["driver"]["rules"][0]["help"]["text"],
                guidance("CWE-89", "tr"),
            )


if __name__ == "__main__":
    unittest.main()
