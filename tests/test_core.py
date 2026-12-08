"""Unit tests for the parts that do not need Ollama: python -m unittest discover -s tests"""
import unittest

from vulnscan.analyzer import normalize_cwe, parse_findings
from vulnscan.chunker import chunk_spans, number_lines
from vulnscan.cwe_groups import same_family
from vulnscan.evaluate import score
from vulnscan.hints import find_hints
from vulnscan.markers import strip_markers
from vulnscan.store import BM25, tokenize


class MarkerTests(unittest.TestCase):
    def test_strip_and_locate(self):
        code = "a = 1\nrun(x)  # VULN\nq(y)  // VULN:CWE-89, CWE-79\n"
        clean, marks = strip_markers(code)
        self.assertEqual(clean, "a = 1\nrun(x)\nq(y)\n")
        self.assertEqual(marks, [(2, []), (3, ["CWE-89", "CWE-79"])])

    def test_hash_inside_string_is_not_a_marker(self):
        clean, marks = strip_markers('color = "#fff VULN"\n')
        self.assertEqual(marks, [])
        self.assertIn("#fff", clean)


class ParseTests(unittest.TestCase):
    def test_valid_json(self):
        items = parse_findings('{"findings": [{"cwe": "CWE-89", "line": 3}]}')
        self.assertEqual(items[0]["line"], 3)

    def test_truncated_json_is_salvaged(self):
        items = parse_findings('{"findings": [{"cwe": "CWE-89", "line": 3}, {"cwe": "CWE-78", "li')
        self.assertEqual([i["cwe"] for i in items], ["CWE-89"])

    def test_garbage(self):
        self.assertEqual(parse_findings("no json here"), [])

    def test_normalize_cwe(self):
        self.assertEqual(normalize_cwe("CWE-78: OS Command Injection"), "CWE-78")
        self.assertEqual(normalize_cwe("cwe_089"), "CWE-89")
        self.assertEqual(normalize_cwe("89"), "CWE-89")
        self.assertEqual(normalize_cwe("n/a"), "CWE-UNKNOWN")


class FamilyTests(unittest.TestCase):
    def test_related_cwes(self):
        self.assertTrue(same_family("CWE-77", "CWE-78"))
        self.assertTrue(same_family("CWE-1321", "CWE-915"))
        self.assertFalse(same_family("CWE-89", "CWE-79"))


class HintTests(unittest.TestCase):
    def cwes(self, code, lang):
        return {h.cwe for h in find_hints(code, lang)}

    def test_python_positive(self):
        code = ('sql = f"SELECT * FROM users WHERE name = \'{name}\'"\n'
                "subprocess.run(cmd, shell=True)\n"
                "data = yaml.load(body)\n")
        self.assertEqual(self.cwes(code, "python"), {"CWE-89", "CWE-78", "CWE-502"})

    def test_python_parameterized_query_is_quiet(self):
        self.assertEqual(self.cwes('db.execute("SELECT * FROM t WHERE id = ?", (uid,))', "python"), set())

    def test_safe_yaml_is_quiet(self):
        self.assertEqual(self.cwes("data = yaml.safe_load(body)", "python"), set())

    def test_object_lookup_hints_authorization_review(self):
        self.assertIn("CWE-639", self.cwes(
            "document = await Document.findByPk(req.params.id);", "javascript"))
        self.assertIn("CWE-639", self.cwes(
            "row = db.execute('SELECT id FROM invoices WHERE id = ?', (invoice_id,))", "python"))
        self.assertNotIn("CWE-639", self.cwes(
            "row = db.execute('SELECT id FROM invoices WHERE id = ? AND user_id = ?', (invoice_id, uid))", "python"))
        self.assertIn("CWE-639", self.cwes(
            "var document = await _db.Documents.FindAsync(id);", "csharp"))
        self.assertNotIn("CWE-639", self.cwes(
            "var document = await _db.Documents.SingleOrDefaultAsync(d => d.Id == id && d.OwnerId == userId);",
            "csharp"))

    def test_comment_lines_are_skipped(self):
        self.assertEqual(self.cwes("// eval(userInput)", "javascript"), set())

    def test_typescript_uses_javascript_rules(self):
        self.assertIn("CWE-95", self.cwes("const r = eval(req.body.expr);", "typescript"))

    def test_redos_rule(self):
        self.assertIn("CWE-1333", self.cwes(r"const re = /^([a-zA-Z0-9]+\.?)+@x\.com$/;", "javascript"))

    def test_java_path_rule_matches_fully_qualified_file_input_stream(self):
        code = ("String fileName = TESTFILES_DIR + param;\n"
                "fis = new java.io.FileInputStream(new java.io.File(fileName));")
        self.assertIn("CWE-22", self.cwes(code, "java"))


class ChunkTests(unittest.TestCase):
    def test_small_file_single_chunk(self):
        self.assertEqual(chunk_spans(["x"] * 50, 220, 30), [(1, 50)])

    def test_large_file_overlaps_and_covers_everything(self):
        spans = chunk_spans(["x"] * 500, 220, 30)
        self.assertEqual(spans[0][0], 1)
        self.assertEqual(spans[-1][1], 500)
        for (_, end), (start, _) in zip(spans, spans[1:]):
            self.assertLess(start, end)            # overlapping windows

    def test_number_lines_marks_gaps(self):
        text = number_lines([(1, "import os"), (40, "x = 1")])
        self.assertIn("...", text)
        self.assertIn("40 | x = 1", text)


class ScoreTests(unittest.TestCase):
    def test_tp_fp_fn_and_safe_files(self):
        labels = {"py/app.py": [{"cwe": "CWE-89", "lines": [10]}, {"cwe": "CWE-78", "lines": [20]}],
                  "py/safe.py": []}
        findings = [
            {"file": "py/app.py", "cwe": "CWE-89", "line": 11, "end_line": 11, "title": "", "confidence": 0.9},
            {"file": "py/app.py", "cwe": "CWE-89", "line": 12, "end_line": 12, "title": "", "confidence": 0.5},
            {"file": "py/safe.py", "cwe": "CWE-79", "line": 3, "end_line": 3, "title": "", "confidence": 0.7},
        ]
        m = score(findings, labels, tolerance=4)
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["duplicates"]), (1, 1, 1, 1))
        self.assertEqual(m["safe_file_fp"], 1)
        self.assertAlmostEqual(m["recall"], 0.5)


class BM25Tests(unittest.TestCase):
    def test_identifier_parts_match(self):
        index = BM25([tokenize("executeQuery userName"), tokenize("os.system ping"), tokenize("render template")])
        scores = index.scores(tokenize("execute query"))
        self.assertEqual(int(scores.argmax()), 0)


if __name__ == "__main__":
    unittest.main()
