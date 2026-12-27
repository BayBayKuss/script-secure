"""Unit tests for the parts that do not need Ollama: python -m unittest discover -s tests"""
import unittest

from vulnscan.analyzer import normalize_cwe, normalize_finding_cwe, parse_findings
from vulnscan.chunker import chunk_spans, number_lines
from vulnscan.config import ROOT
from vulnscan.cwe_groups import same_family
from vulnscan.evaluate import score
from vulnscan.hints import find_hints
from vulnscan.markers import strip_markers
from vulnscan.store import BM25, tokenize
from vulnscan.languages import detect_language


class MarkerTests(unittest.TestCase):
    def test_demo_is_the_unlabelled_shop_source(self):
        source = (ROOT / "benchmark/src/python/shop_api.py").read_text(encoding="utf-8")
        demo = (ROOT / "demo/shop_api.py").read_text(encoding="utf-8")
        clean, marks = strip_markers(source)
        self.assertTrue(marks)
        self.assertEqual(demo, clean)
        self.assertNotRegex(demo, r"(?i)\bVULN\b|CWE-\d+")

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

    def test_idor_uses_specific_weakness_instead_of_deprecated_parent(self):
        self.assertEqual(normalize_finding_cwe({"cwe": "CWE-264", "title": "IDOR on project"}), "CWE-639")
        self.assertEqual(
            normalize_finding_cwe({"cwe": "CWE-264", "title": "Insecure Direct Object Reference"}),
            "CWE-639",
        )
        self.assertEqual(normalize_finding_cwe({"cwe": "CWE-264", "title": "Access control issue"}),
                         "CWE-264")

    def test_cwe89_relabelled_to_cwe79_for_clear_html_xss_english(self):
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Untrusted input in HTML output",
                "explanation": "User input is concatenated directly into the response.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Reflected XSS",
                "explanation": "Unsanitized input is echoed back to the browser.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Cross-site scripting",
                "explanation": "Input is rendered as raw HTML.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "cwe_089",
                "title": "Injection",
                "explanation": "Untrusted value is inserted into an HTML page without HTML escaping.",
            }),
            "CWE-79",
        )

    def test_cwe89_relabelled_to_cwe79_for_clear_html_xss_turkish(self):
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "HTML çıktısında güvenilmeyen girdi",
                "explanation": "Kullanıcı girdisi kaçış uygulanmadan HTML yanıtına eklenmektedir.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Siteler arası betik çalıştırma",
                "explanation": "Doğrulanmamış veri sayfada gösteriliyor.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "SİTELER ARASI BETİK ÇALIŞTIRMA",
                "explanation": "Girdi ham HTML olarak döndürülüyor.",
            }),
            "CWE-79",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "HTML Enjeksiyonu",
                "explanation": "Kullanıcı verisi doğrudan HTML içeriğine yerleştiriliyor.",
            }),
            "CWE-79",
        )

    def test_cwe89_true_sqli_and_ambiguous_unchanged(self):
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "SQL Injection",
                "explanation": "User input is concatenated into the SQL query.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "SQL Enjeksiyonu",
                "explanation": "Kullanıcı girdisi doğrudan veritabanı sorgusuna ekleniyor.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Untrusted input from HTML form",
                "explanation": "User input submitted via an HTML form is not validated.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Injection vulnerability",
                "explanation": "Untrusted input is concatenated without validation.",
            }),
            "CWE-89",
        )

    def test_http_query_parameter_is_not_sql_context(self):
        item = {"cwe": "CWE-89", "title": "HTML injection", "explanation": "The query parameter reaches the page."}
        self.assertEqual(normalize_finding_cwe(item), "CWE-79")
        item["explanation"] = "The query parameter is concatenated into the query."
        self.assertEqual(normalize_finding_cwe(item), "CWE-89")

    def test_cwe89_mixed_sql_and_html_unchanged(self):
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Untrusted input in HTML output",
                "explanation": "User input is interpolated into a SQL query and rendered as HTML.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "Reflected XSS",
                "explanation": "Data retrieved from the database is returned in the HTML response.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "HTML çıktısında güvenilmeyen girdi",
                "explanation": "Veritabanı sorgusu sonucunda dönen veri HTML çıktısına ekleniyor.",
            }),
            "CWE-89",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-89",
                "title": "HTML Enjeksiyonu",
                "explanation": "Veri tabanı katmanından gelen girdi HTML içine yazılıyor.",
            }),
            "CWE-89",
        )

    def test_other_cwes_unchanged_for_html_xss_text(self):
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-78",
                "title": "Untrusted input in HTML output",
                "explanation": "Reflected XSS in HTML response.",
            }),
            "CWE-78",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-94",
                "title": "HTML çıktısında güvenilmeyen girdi",
                "explanation": "Siteler arası betik çalıştırma.",
            }),
            "CWE-94",
        )
        self.assertEqual(
            normalize_finding_cwe({
                "cwe": "CWE-22",
                "title": "HTML injection",
                "explanation": "Cross-site scripting.",
            }),
            "CWE-22",
        )


class HintSpeedTests(unittest.TestCase):
    def test_object_lookup_rules_stay_fast_on_hostile_lines(self):
        import time
        for language, line in (("javascript", "db.query('" + "select where id " * 120), ("go", "db.Query(" + "where id " * 200)):
            started = time.perf_counter()
            find_hints(line + "req.params", language)
            self.assertLess(time.perf_counter() - started, 1.0)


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

    def test_object_lookup_hints_cover_sql_and_ruby_without_misreading_selected_owner_column(self):
        self.assertIn("CWE-639", self.cwes(
            'row = db.execute("SELECT id, owner_id FROM projects WHERE id = ?", (project_id,))', "python"))
        self.assertNotIn("CWE-639", self.cwes(
            'row = db.execute("SELECT id FROM projects WHERE id = ? AND owner_id = ?", (project_id, user_id))',
            "python"))
        self.assertIn("CWE-639", self.cwes(
            'db.query("DELETE FROM posts WHERE id = ?", [req.params.id], callback)', "javascript"))
        self.assertNotIn("CWE-639", self.cwes(
            'db.query("DELETE FROM posts WHERE id = ? AND author_id = ?", [req.params.id, req.user.id])',
            "javascript"))
        self.assertIn("CWE-639", self.cwes(
            'db.QueryRow("SELECT id, owner_id FROM invoices WHERE id = ?", id).Scan(&row.ID)', "go"))
        self.assertNotIn("CWE-639", self.cwes(
            'db.QueryRow("SELECT id FROM invoices WHERE id = ? AND owner_id = ?", id, userID).Scan(&row.ID)',
            "go"))
        self.assertIn("CWE-639", self.cwes("document = Document.find(params[:id])", "ruby"))
        self.assertNotIn("CWE-639", self.cwes("document = current_user.documents.find(params[:id])", "ruby"))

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

    def test_metrics_keep_language_aliases_and_cwe_false_positives_separate(self):
        labels = {
            "python/sql.py": [{"cwe": "CWE-89", "lines": [4]}],
            "typescript/page.ts": [{"cwe": "CWE-79", "lines": [5]}],
            "kotlin/query.kt": [{"cwe": "CWE-89", "lines": [6]}],
            "go/safe.go": [],
        }
        findings = [
            {"file": "python/sql.py", "cwe": "CWE-89", "line": 4, "end_line": 4, "title": "", "confidence": 1},
            {"file": "typescript/page.ts", "cwe": "CWE-79", "line": 5, "end_line": 5, "title": "", "confidence": 1},
            {"file": "kotlin/query.kt", "cwe": "CWE-89", "line": 6, "end_line": 6, "title": "", "confidence": 1},
            {"file": "go/safe.go", "cwe": "CWE-22", "line": 2, "end_line": 2, "title": "", "confidence": 1},
        ]
        metrics = score(findings, labels, tolerance=0)
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["fn"]), (3, 1, 0))
        self.assertEqual(metrics["per_language"]["typescript"]["tp"], 1)
        self.assertEqual(metrics["per_language"]["kotlin"]["tp"], 1)
        self.assertEqual(metrics["per_cwe"]["CWE-89"]["tp"], 2)
        self.assertEqual(metrics["per_cwe"]["CWE-22"]["fp"], 1)
        self.assertEqual(metrics["per_language_cwe"]["typescript"]["CWE-79"]["tp"], 1)
        self.assertEqual(metrics["per_language_cwe"]["go"]["CWE-22"]["fp"], 1)

    def test_benchmark_alias_extensions_are_recognized(self):
        self.assertEqual(detect_language("src/route.ts"), "typescript")
        self.assertEqual(detect_language("src/route.kt"), "kotlin")


class BM25Tests(unittest.TestCase):
    def test_identifier_parts_match(self):
        index = BM25([tokenize("executeQuery userName"), tokenize("os.system ping"), tokenize("render template")])
        scores = index.scores(tokenize("execute query"))
        self.assertEqual(int(scores.argmax()), 0)


if __name__ == "__main__":
    unittest.main()
