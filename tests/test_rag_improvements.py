import unittest
from types import SimpleNamespace

from vulnscan.evaluate import benchmark_provenance, select_split
from vulnscan.ingest import example_doc
from vulnscan.markers import strip_markers
from vulnscan.config import resolve
from vulnscan.hints import Hint
from vulnscan.retriever import Retriever
from vulnscan.scanner import filter_statically_safe_argv_findings, filter_statically_safe_java_sql_findings
from vulnscan.java_reachability import (annotate_java_method_constants,
                                        evaluate_java_constant_condition,
                                        find_statically_safe_java_sql_methods,
                                        fold_java_constant_branches,
                                        propagate_java_method_constants)


class JavaConstantBranchTests(unittest.TestCase):
    def test_static_sql_filter_is_line_file_and_cwe_scoped(self):
        job = SimpleNamespace(language="java", rel="Example.java",
                              statically_safe_sql_methods=[(10, 20)])
        findings = [
            SimpleNamespace(cwe="CWE-89", title="SQL finding", explanation="", file="Example.java", line=15),
            SimpleNamespace(cwe="CWE-94", title="SQL Injection", explanation="Input enters SQL.",
                            file="Example.java", line=16),
            SimpleNamespace(cwe="CWE-94", title="Code Injection", explanation="Executes code.",
                            file="Example.java", line=17),
            SimpleNamespace(cwe="CWE-89", title="SQL finding", explanation="", file="Example.java", line=21),
            SimpleNamespace(cwe="CWE-78", title="Path Traversal", explanation="File path traversal.",
                            file="Example.java", line=15),
            SimpleNamespace(cwe="CWE-89", title="SQL finding", explanation="", file="Other.java", line=15),
        ]
        self.assertEqual(filter_statically_safe_java_sql_findings(findings, [job]),
                         [findings[2], findings[3], findings[4], findings[5]])

    def test_direct_argv_proof_filters_command_injection_but_keeps_shell(self):
        safe_job = SimpleNamespace(language="javascript", rel="safe.js",
                                    lines=['execFile("ping", [host], callback);'])
        shell_job = SimpleNamespace(language="javascript", rel="shell.js",
                                     lines=['exec(`ping ${host}`, callback);'])
        safe = SimpleNamespace(file="safe.js", line=1, end_line=1, cwe="CWE-78")
        shell = SimpleNamespace(file="shell.js", line=1, end_line=1, cwe="CWE-78")
        self.assertEqual(filter_statically_safe_argv_findings([safe, shell], [safe_job, shell_job]), [shell])

    def test_direct_argv_proof_does_not_filter_non_command_findings(self):
        job = SimpleNamespace(language="go", rel="safe.go", lines=['exec.Command("ping", host)'])
        finding = SimpleNamespace(file="safe.go", line=1, end_line=1, cwe="CWE-22")
        self.assertEqual(filter_statically_safe_argv_findings([finding], [job]), [finding])

    def test_static_sql_proof_accepts_literal_and_parameterized_queries(self):
        source = '''class Demo {
    private void literal(Statement statement) throws Exception {
        statement.executeQuery("SELECT * FROM users");
    }
    private void parameterized(Connection connection, String input) throws Exception {
        PreparedStatement query = connection.prepareStatement("SELECT * FROM users WHERE name=?");
        query.setString(1, input);
        query.executeQuery();
    }
}
'''
        self.assertEqual(len(find_statically_safe_java_sql_methods(source)), 2)

    def test_static_sql_proof_accepts_null_initialized_statement_before_binding(self):
        source = '''class Demo {
    private void run(Connection connection, String input) throws Exception {
        PreparedStatement query = null;
        query = connection.prepareStatement("SELECT * FROM users WHERE name=?");
        query.setString(1, input);
        query.executeQuery();
    }
}
'''
        self.assertEqual(len(find_statically_safe_java_sql_methods(source)), 1)

    def test_static_sql_proof_rejects_null_reassignment_after_construction(self):
        source = '''class Demo {
    private void run(Connection connection) throws Exception {
        PreparedStatement query = connection.prepareStatement("SELECT * FROM users");
        query = null;
        query.executeQuery();
    }
}
'''
        self.assertEqual(find_statically_safe_java_sql_methods(source), [])

    def test_static_sql_proof_rejects_dynamic_sql_and_reassigned_statement(self):
        source = '''class Demo {
    private void dynamic(Statement statement, String input) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE name='" + input);
    }
    private void reassigned(Connection connection, PreparedStatement query,
                            String input) throws Exception {
        query = connection.prepareStatement("SELECT * FROM users WHERE name=?");
        query = input;
        query.executeQuery();
    }
}
'''
        self.assertEqual(find_statically_safe_java_sql_methods(source), [])

    def test_static_sql_proof_accepts_literal_batches_but_rejects_dynamic_batches(self):
        safe = '''class Demo {
    private void run(Statement statement) throws Exception {
        statement.addBatch("INSERT INTO users VALUES ('guest')");
        statement.executeBatch();
    }
}
'''
        unsafe = '''class Demo {
    private void run(Statement statement, String input) throws Exception {
        statement.addBatch("INSERT INTO users VALUES ('" + input);
        statement.executeBatch();
    }
}
'''
        self.assertEqual(len(find_statically_safe_java_sql_methods(safe)), 1)
        self.assertEqual(find_statically_safe_java_sql_methods(unsafe), [])

    def test_static_sql_proof_rejects_unknown_or_chained_sql_sinks(self):
        source = '''class Demo {
    private void run(Statement statement, Connection connection, String input) throws Exception {
        statement.executeQuery("SELECT 1");
        connection.createStatement().executeQuery(input);
        statement.executeLargeUpdate(input);
    }
}
'''
        self.assertEqual(find_statically_safe_java_sql_methods(source), [])

    def test_static_sql_proof_rejects_batch_receiver_reassignment(self):
        source = '''class Demo {
    private void run(Statement statement, Statement other) throws Exception {
        statement.addBatch("INSERT INTO users VALUES ('guest')");
        statement = other;
        statement.executeBatch();
    }
}
'''
        self.assertEqual(find_statically_safe_java_sql_methods(source), [])

    def test_masks_unreachable_user_input_assignment_and_preserves_line_numbers(self):
        source = '''class Demo {
    String name;
    void run(HttpServletRequest request) {
        if (false) {
            name = request.getParameter("name");
        } else {
            name = "guest";
        }
        query("SELECT * FROM users WHERE name='" + name + "'");
    }
}
'''
        folded, events = fold_java_constant_branches(source)
        self.assertEqual(folded.count("\n"), source.count("\n"))
        self.assertEqual(len(events), 1)
        self.assertNotIn('name = request.getParameter', folded)
        self.assertNotIn("unreachable", folded)
        self.assertIn('name = "guest"', folded)
        self.assertEqual(folded.splitlines().index(next(line for line in folded.splitlines()
                                                        if 'query(' in line)), 8)

    def test_masks_dead_else_but_keeps_live_user_input(self):
        source = 'if (true) { value = request.getParameter("x"); } else { value = "safe"; }'
        folded, events = fold_java_constant_branches(source)
        self.assertEqual(len(events), 1)
        self.assertIn('request.getParameter("x")', folded)
        self.assertNotIn('value = "safe"', folded)

    def test_unknown_conditions_and_unbraced_branches_are_untouched(self):
        for source in ('if (flag) { value = "x"; }', 'if (false) value = "x";'):
            self.assertEqual(fold_java_constant_branches(source), (source, []))

    def test_ignores_if_text_in_comments_and_string_literals(self):
        source = '// if (false) { hidden(); }\nString s = "if (false) { hidden(); }";'
        self.assertEqual(fold_java_constant_branches(source), (source, []))

    def test_evaluates_only_literal_boolean_and_numeric_comparisons(self):
        self.assertIs(evaluate_java_constant_condition('(5 == 5)'), True)
        self.assertIs(evaluate_java_constant_condition('5 != 5'), False)
        self.assertIs(evaluate_java_constant_condition('flag == 5'), None)

    def test_annotates_single_literal_assignment_after_dead_branch_folding(self):
        source = '''class Demo {
    private void run() {
        String data;
        if (false) { data = getInput(); } else { data = "guest"; }
        statement.execute("SELECT " + data);
    }
}
'''
        folded, _ = fold_java_constant_branches(source)
        annotated, count = annotate_java_method_constants(folded)
        self.assertEqual(count, 1)
        self.assertIn('static-flow: data is constant "guest"', annotated)

    def test_does_not_annotate_parameter_or_multiple_live_assignments(self):
        parameter = 'class X { private void run(String data) { statement.execute(data); } }'
        multiple = ('class X { private void run() { String data; data = "x"; '
                    'data = getInput(); statement.execute(data); } }')
        field = ('class X { private String data; private void run() { '
                 'if (flag) { data = "x"; } statement.execute(data); } }')
        self.assertEqual(annotate_java_method_constants(parameter), (parameter, 0))
        self.assertEqual(annotate_java_method_constants(multiple), (multiple, 0))
        self.assertEqual(annotate_java_method_constants(field), (field, 0))

    def test_propagates_only_proven_string_literal_into_sink_statement(self):
        source = '''class Demo {
    private void run() {
        String data;
        if (false) { data = getInput(); } else { data = "guest"; }
        statement.execute("SELECT * FROM users WHERE name='" + data + "'");
    }
}
'''
        folded, _ = fold_java_constant_branches(source)
        propagated, count = propagate_java_method_constants(folded)
        self.assertEqual(count, 1)
        self.assertIn('+ ("guest") +', propagated)
        self.assertNotIn("+ data +", propagated)
        self.assertEqual(propagated.count("\\n"), source.count("\\n"))

    def test_propagates_constant_through_split_array_into_sink(self):
        source = '''class Demo {
    private void run() {
        String data = "alice-bob";
        String names[] = data.split("-");
        statement.addBatch("SELECT * FROM users WHERE name='" + names[i] + "'");
    }
}
'''
        propagated, count = propagate_java_method_constants(source)
        self.assertEqual(count, 1)
        self.assertIn('("alice-bob".split("-"))[i]', propagated)
        self.assertNotIn('names[i]', propagated)
        self.assertEqual(propagated.count("\\n"), source.count("\\n"))

    def test_does_not_propagate_unknown_sources_or_method_parameters(self):
        parameter = 'class Demo { private void run(String data) { statement.execute(data); } }'
        unknown = ('class Demo { private void run() { String data = getInput(); '
                   'statement.execute("SELECT " + data); } }')
        self.assertEqual(propagate_java_method_constants(parameter), (parameter, 0))
        self.assertEqual(propagate_java_method_constants(unknown), (unknown, 0))


class SafeExampleIndexTests(unittest.TestCase):
    def test_curated_pair_emits_separate_vulnerable_and_safe_documents(self):
        record = {
            "id": "demo", "source": "curated", "language": "python", "cwe": "CWE-89",
            "title": "SQL interpolation", "vulnerable_code": "db.execute(f\"SELECT {name}\")",
            "fixed_code": "db.execute('SELECT ?', (name,))", "vulnerable_lines": [1],
        }
        docs = example_doc(record)
        self.assertEqual([doc[0] for doc in docs], ["demo", "demo:safe"])
        self.assertIn("vulnerable", docs[0][3]["example_kind"])
        self.assertEqual(docs[1][3]["example_kind"], "safe")
        self.assertEqual(docs[1][2], record["fixed_code"])
        self.assertEqual(record["id"], "demo")  # input record is not mutated

    def test_non_curated_record_does_not_invent_safe_example(self):
        record = {"id": "external", "source": "cwe", "language": "python", "cwe": "CWE-89",
                  "title": "Example", "vulnerable_code": "query(x)", "fixed_code": "", "vulnerable_lines": []}
        self.assertEqual(len(example_doc(record)), 1)


class SplitTests(unittest.TestCase):
    def test_selects_whole_file_membership(self):
        cfg = {"bench": {"splits": "benchmark/splits.json"}}
        import json
        manifest = json.loads(resolve(cfg["bench"]["splits"]).read_text())
        labels = {name: [] for files in manifest.values() for name in files}
        self.assertEqual(set(select_split(cfg, labels, "dev")), set(manifest["dev"]))
        self.assertEqual(set(select_split(cfg, labels, "holdout")), set(manifest["holdout"]))
        self.assertEqual(set(select_split(cfg, labels, "baseline")), set(manifest["baseline"]))

    def test_fresh_holdout_has_one_vulnerable_and_safe_pair_per_language_cwe(self):
        import json
        manifest = json.loads(resolve("benchmark/splits.json").read_text())
        dev, holdout = set(manifest["dev"]), set(manifest["holdout"])
        baseline = set(manifest["baseline"])
        self.assertFalse(dev & holdout)
        self.assertFalse(dev & baseline)
        self.assertFalse(holdout & baseline)
        self.assertEqual(len(holdout), 90)
        self.assertEqual(len(dev), 84)
        self.assertEqual(len(manifest["baseline"]), 50)
        # Ensure the manifest labels provide one reviewed vulnerable and safe case
        # for every target CWE in every advertised language.
        target_cwes = ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-639")
        target_languages = ("python", "javascript", "typescript", "java", "kotlin",
                           "php", "csharp", "go", "ruby")
        records = [json.loads(line) for line in resolve("benchmark/manifest.jsonl").read_text().splitlines()]
        for language in target_languages:
            for cwe in target_cwes:
                vulnerable = [r for r in records if r["split"] == "holdout" and r["language"] == language
                              and r["expected"] == "vulnerable"
                              and any(item["cwe"] == cwe for item in r["vulnerabilities"])]
                safe = [r for r in records if r["split"] == "holdout" and r["language"] == language
                        and r["expected"] == "safe"
                        and any(item["cwe"] == cwe for item in
                                (r.get("safe_counterexamples") or [r.get("safe_counterexample", {})]))]
                self.assertEqual(len(vulnerable), 1, (language, cwe, "vulnerable"))
                self.assertEqual(len(safe), 1, (language, cwe, "safe"))

    def test_unknown_split_file_is_rejected(self):
        cfg = {"bench": {"splits": "benchmark/splits.json"}}
        with self.assertRaises(RuntimeError):
            select_split(cfg, {"python/not_in_manifest.py": []}, "dev")

    def test_benchmark_manifest_matches_markers_and_has_no_detected_split_leaks(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, str(resolve("scripts/benchmark_manifest.py")), "validate"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('"safe_files": 42', result.stdout)
        self.assertIn('"safe_files": 45', result.stdout)
        self.assertIn('"safe_files": 25', result.stdout)
        self.assertNotIn("still need code-flow metadata review", result.stdout)
        # Initial-project fixtures still have unknown upstream origins; newer authored pairs are grouped.
        self.assertIn("14 legacy cases have unknown upstream source provenance", result.stdout)

    def test_expanded_holdout_manifest_contains_reviewed_flow_and_mitigation_metadata(self):
        import json
        records = [json.loads(line) for line in resolve("benchmark/manifest.jsonl").read_text().splitlines()]
        holdout = [r for r in records if r["split"] == "holdout"]
        self.assertEqual(len(holdout), 90)
        self.assertTrue(all(r["review_status"] == "reviewed" for r in holdout))
        self.assertTrue(all(r["source_group_verified"] for r in holdout))
        self.assertTrue(all(r["provenance_reviewed"] for r in holdout))
        pair_counts = {}
        for record in holdout:
            pair_counts[record["case_group_id"]] = pair_counts.get(record["case_group_id"], 0) + 1
        self.assertEqual(len(pair_counts), 45)
        self.assertEqual(set(pair_counts.values()), {2})
        for record in holdout:
            if record["expected"] == "vulnerable":
                finding, = record["vulnerabilities"]
                self.assertTrue(finding["source_kind"])
                self.assertTrue(finding["sink_kind"])
                self.assertEqual(finding["mitigation"], "none_in_vulnerable_flow")
            else:
                safe, = [record["safe_counterexample"]]
                self.assertTrue(safe["mitigation"])

    def test_final_v1_has_one_pair_per_language_and_cwe(self):
        import json
        from collections import Counter
        splits = json.loads(resolve("benchmark/splits.json").read_text())
        records = [json.loads(line) for line in resolve("benchmark/manifest.jsonl").read_text().splitlines()]
        final = [r for r in records if r["split"] == "final_v1"]
        self.assertEqual(sorted(r["path"] for r in final), sorted(splits["final_v1"]))
        for name in ("dev", "holdout", "baseline"):
            self.assertTrue(set(splits["final_v1"]).isdisjoint(splits[name]))
        observed = Counter()
        for r in final:
            self.assertIn("/final_v1/", r["path"])
            self.assertTrue(r["source_group_verified"] and r["provenance_reviewed"])
            item, = r["vulnerabilities"] or [r["safe_counterexample"]]
            observed[r["language"], item["cwe"], r["expected"]] += 1
        expected = Counter((lang, cwe, label)
                           for lang in ("go", "java", "javascript", "python")
                           for cwe in ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-639")
                           for label in ("safe", "vulnerable"))
        self.assertEqual(observed, expected)

    def test_legacy_dev_provenance_records_git_evidence_and_unknown_origin(self):
        import json
        records = [json.loads(line) for line in resolve("benchmark/manifest.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 264)
        self.assertTrue(all(r["review_status"] == "reviewed" for r in records))
        dev = [r for r in records if r["split"] == "dev"]
        self.assertTrue(all(r["provenance_reviewed"] for r in dev))
        paired_revision = "153d988480bbb18bfc736e5415c6618260c56a3f"
        initial_revision = "bd1bc746e683c9b1913346b6897df34dbc93bb55"
        team_pairs = [r for r in dev if r["source_revision"] == paired_revision]
        initial_files = [r for r in dev if r["source_revision"] == initial_revision]
        self.assertEqual(len(team_pairs), 16)
        self.assertTrue(all(r["source_group_verified"] for r in team_pairs))
        self.assertTrue(all(r["review_status"] == "reviewed" for r in team_pairs))
        self.assertEqual(len({r["source_group_id"] for r in team_pairs}), 8)
        for record in team_pairs:
            if record["expected"] == "vulnerable":
                finding, = record["vulnerabilities"]
                self.assertTrue(finding["source_kind"] and finding["sink_kind"])
                self.assertEqual(finding["mitigation"], "none_in_vulnerable_flow")
            else:
                safe = record["safe_counterexample"]
                self.assertTrue(safe["cwe"] and safe["mitigation"])
        self.assertEqual(len(initial_files), 14)
        self.assertTrue(all(not r["source_group_verified"] for r in initial_files))
        self.assertTrue(all("author is unknown" in r["provenance_note"] for r in initial_files))
        self.assertTrue(all(r["review_status"] == "reviewed" for r in initial_files))

    def test_manifest_records_benchmark_hashes_and_dataset_distribution(self):
        from vulnscan.config import load_config
        cfg = load_config()
        labels = {"python/idor_dev_safe.py": [],
                  "python/idor_dev_vuln.py": [{"cwe": "CWE-639", "lines": [9]}]}
        first = benchmark_provenance(cfg, labels, "dev")
        second = benchmark_provenance(cfg, labels, "dev")
        self.assertEqual(first["corpus_sha256"], second["corpus_sha256"])
        self.assertEqual(first["manifest_sha256"], second["manifest_sha256"])
        self.assertEqual(first["dataset"]["files_by_language"], {"python": 2})
        self.assertEqual(first["dataset"]["vulnerabilities_by_cwe"], {"CWE-639": 1})


class RetrievalTraceTests(unittest.TestCase):
    def test_grounding_instructions_are_optional_system_prompt_content(self):
        from vulnscan.prompts import build_messages

        kwargs = {"path": "example.java", "language": "java", "numbered_code": "1 | x();",
                  "start": 1, "end": 1, "total": 1}
        baseline = build_messages(**kwargs)
        candidate = build_messages(**kwargs, grounding_instructions="Trace concrete source to sink.")
        self.assertNotIn("Trace concrete source to sink", baseline[0]["content"])
        self.assertIn("Trace concrete source to sink", candidate[0]["content"])
        self.assertEqual(baseline[1], candidate[1])

    def test_finding_source_can_be_required_without_mutating_default_schema(self):
        from vulnscan.prompts import findings_schema

        default = findings_schema()
        required = findings_schema(require_source=True)
        self.assertNotIn("source", default["properties"]["findings"]["items"]["required"])
        self.assertIn("source", required["properties"]["findings"]["items"]["required"])
        self.assertEqual(required["properties"]["findings"]["items"]["properties"]["source"]["minLength"], 1)
        self.assertNotIn("minLength", default["properties"]["findings"]["items"]["properties"]["source"])

    def test_local_retrieval_review_ui_escapes_embedded_code_and_includes_both_review_slots(self):
        import sys
        sys.path.insert(0, str(resolve("scripts")))
        from build_retrieval_review_ui import render

        sheet = [{"query_id": "vulnerable:CWE-89:python:case.py:1", "query_language": "python",
                  "query_cwe": "CWE-89", "expected_kind": "vulnerable", "query_flow": {},
                  "candidates": [{"candidate_id": "candidate", "ranks": {"dense": 1, "bm25": 1,
                                   "hybrid_bm25_4x": 1}, "reviews": {
                                       "reviewer_1": {"mechanism_relevance": None, "kind_match": None, "note": ""},
                                       "reviewer_2": {"mechanism_relevance": None, "kind_match": None, "note": ""}},
                                   "adjudicated_mechanism_relevance": None, "adjudicated_kind_match": None,
                                   "reviewer_note": ""}]}]
        previews = [{"query_id": sheet[0]["query_id"], "query_code": "print('</script><script>bad</script>')",
                     "query_flow": {}, "candidates": [{"id": "candidate", "code": "db.query(x)",
                                    "explanation": "", "fix": ""}]}]
        html = render(sheet, previews)
        self.assertIn("reviewer_1", html)
        self.assertIn("reviewer_2", html)
        self.assertNotIn("</script><script>bad", html)
        self.assertIn("\\u003c/script>", html)

    def test_retrieval_metrics_require_matching_safe_or_vulnerable_example_kind(self):
        import sys
        sys.path.insert(0, str(resolve("scripts")))
        from benchmark_retrieval import evaluate

        def hit(kind):
            return {"metadata": {"cwe": "CWE-89", "example_kind": kind}}

        queries = [
            {"cwe": "CWE-89", "expected_kind": "safe"},
            {"cwe": "CWE-89", "expected_kind": "vulnerable"},
        ]
        ranked = [[hit("vulnerable"), hit("safe")], [hit("safe"), hit("vulnerable")]]
        result = evaluate(ranked, queries, ks=(1, 2))
        self.assertEqual(result["recall@1"], 1.0)
        self.assertEqual(result["exact_cwe_recall@1"], 1.0)
        self.assertEqual(result["target_kind_recall@1"], 0.0)
        self.assertEqual(result["target_kind_recall@2"], 1.0)

    def test_example_rrf_weights_change_ranker_contribution(self):
        import json
        safe = {"id": "pair:safe", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "safe", "title": "Parameterized query", "source": "curated"}
        vuln = {"id": "pair", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "vulnerable", "title": "Interpolated query", "source": "curated"}

        def hit(record, rank):
            return {"id": record["id"], "document": "example code", "score": 1 / rank,
                    "metadata": {**record, "record": json.dumps(record)}}

        dense_hits = [hit(vuln, 1), hit(safe, 2)]
        lexical_hits = [hit(safe, 1), hit(vuln, 2)]

        class FakeClient:
            def embed(self, model, texts):
                return [[0.1, 0.2] for _ in texts]

        class FakeStore:
            def query_many(self, collection, embeddings, k, where=None):
                return [dense_hits for _ in embeddings]

            def bm25(self, collection, text, k, where=None):
                return lexical_hits

        def primary(dense_weight, bm25_weight):
            cfg = {"ollama": {"embed_model": "fake"}, "rag": {
                "top_k_examples": 2, "top_k_knowledge": 0,
                "example_dense_language_weight": dense_weight,
                "example_dense_global_weight": dense_weight,
                "example_bm25_weight": bm25_weight,
            }}
            result = Retriever(cfg, FakeClient(), FakeStore()).for_chunk(
                "python", "db.execute(query)", 1,
                [Hint(1, "CWE-89", "fake-sql", "SQL query", "db.execute(query)")], include_trace=True)
            return result.trace["fused"][0]["id"]

        self.assertEqual(primary(1.0, 0.0), "pair")
        self.assertEqual(primary(0.0, 1.0), "pair:safe")

    def test_adjudicated_retrieval_judgements_score_pooled_rankings_and_require_complete_labels(self):
        import sys
        sys.path.insert(0, str(resolve("scripts")))
        from score_retrieval_judgements import score

        def candidate(candidate_id, dense, bm25, hybrid, relevance, kind_match=True):
            return {
                "candidate_id": candidate_id,
                "ranks": {"dense": dense, "bm25": bm25, "hybrid_bm25_4x": hybrid},
                "adjudicated_mechanism_relevance": relevance,
                "adjudicated_kind_match": kind_match,
                "reviews": {
                    "reviewer_1": {"mechanism_relevance": relevance},
                    "reviewer_2": {"mechanism_relevance": relevance},
                },
            }

        rows = [{
            "query_id": "safe:CWE-89:python:case.py:0",
            "query_cwe": "CWE-89", "query_language": "python", "expected_kind": "safe",
            "candidates": [candidate("relevant", 2, 1, 1, 3), candidate("irrelevant", 1, 2, 2, 0)],
        }]
        report = score(rows)
        self.assertEqual(report["by_method"]["bm25"]["hit@1"], 1.0)
        self.assertEqual(report["by_method"]["dense"]["hit@1"], 0.0)
        self.assertAlmostEqual(report["by_method"]["dense"]["ndcg"], 1 / 1.5849625007, places=3)
        self.assertEqual(report["reviewer_agreement_cohen_kappa"], 1.0)
        self.assertIn("not corpus-wide recall", report["metrics_scope"])

        rows[0]["candidates"][0]["adjudicated_mechanism_relevance"] = None
        with self.assertRaisesRegex(ValueError, "need adjudicated labels"):
            score(rows)

    def test_unhinted_chunk_does_not_receive_unrelated_generic_knowledge(self):
        class FakeClient:
            def embed(self, model, texts):
                self.fail("no-hint retrieval must not embed unsupported generic queries")

        class FakeStore:
            def query(self, *args, **kwargs):
                self.fail("no-hint retrieval must not search ungrounded knowledge")

            def get(self, *args, **kwargs):
                self.fail("no-hint retrieval must not search CWE-specific knowledge")

        cfg = {"ollama": {"embed_model": "fake"},
               "rag": {"top_k_examples": 2, "top_k_knowledge": 2}}
        context = Retriever(cfg, FakeClient(), FakeStore()).for_chunk(
            "java", "String value = request.getParameter(\"value\");", 1, [], include_trace=True)
        self.assertEqual(context.examples, [])
        self.assertEqual(context.knowledge, [])
        self.assertEqual(context.trace["knowledge_status"], "suppressed_no_cwe_hint")

    def test_hinted_chunk_does_not_fill_knowledge_budget_with_another_cwe(self):
        import json
        cwe_knowledge = {"id": "cwe-22", "document": "Path traversal guidance",
                         "metadata": {"title": "CWE-22 summary", "source": "MITRE", "cwe": "CWE-22",
                                      "section": "summary"}}
        unrelated = {"id": "xss", "document": "HTML escaping guidance",
                     "metadata": {"title": "CWE-79 XSS references", "source": "OWASP", "cwe": "CWE-79"}}

        class FakeClient:
            def embed(self, model, texts):
                return [[0.1, 0.2] for _ in texts]

        class FakeStore:
            def query_many(self, collection, embeddings, k, where=None):
                return [[] for _ in embeddings]

            def bm25(self, collection, text, k, where=None):
                return []

            def get(self, collection, where, limit=5):
                return [cwe_knowledge]

            def query(self, collection, embedding, k, where=None):
                return [] if where else [unrelated]

        cfg = {"ollama": {"embed_model": "fake"},
               "rag": {"top_k_examples": 2, "top_k_knowledge": 2}}
        context = Retriever(cfg, FakeClient(), FakeStore()).for_chunk(
            "java", "Path p = new FileInputStream(name);", 1,
            [Hint(1, "CWE-22", "java-path", "dynamic path", "new FileInputStream(name)")], include_trace=True)
        self.assertEqual([item["title"] for item in context.knowledge], ["CWE-22 summary"])
        self.assertEqual(context.trace["knowledge_selected"][0]["cwe"], "CWE-22")

    def test_trace_exposes_rankings_and_safe_vulnerable_pair_selection(self):
        import json

        safe = {"id": "pair:safe", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "safe", "title": "Parameterized query", "source": "curated"}
        vuln = {"id": "pair", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "vulnerable", "title": "Interpolated query", "source": "curated"}

        def hit(record, rank):
            return {"id": record["id"], "document": "example code", "score": 1 / rank,
                    "metadata": {**record, "record": json.dumps(record)}}

        hits = [hit(safe, 1), hit(vuln, 2)]

        class FakeClient:
            def embed(self, model, texts):
                return [[0.1, 0.2] for _ in texts]

        class FakeStore:
            def query_many(self, collection, embeddings, k, where=None):
                return [hits for _ in embeddings]

            def bm25(self, collection, text, k, where=None):
                return hits

        cfg = {"ollama": {"embed_model": "fake"},
               "rag": {"top_k_examples": 2, "top_k_knowledge": 0}}
        retriever = Retriever(cfg, FakeClient(), FakeStore())
        context = retriever.for_chunk("python", "db.execute(query)", 1,
                                      [Hint(1, "CWE-89", "fake-sql", "SQL query", "db.execute(query)")],
                                      include_trace=True)
        self.assertEqual(len(context.trace["rankings"]), 2)  # hint window + complete chunk
        self.assertTrue(context.trace["rankings"][0]["dense_language"])
        self.assertEqual(context.trace["selection"][0]["selected_primary"], "pair:safe")
        self.assertEqual(context.trace["selection"][0]["selected_pair"], "pair")

    def test_paired_selection_fetches_counterpart_when_fusion_returns_only_one_side(self):
        import json
        vuln = {"id": "pair", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "vulnerable", "title": "Interpolated query", "source": "curated"}
        safe = {"id": "pair:safe", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "safe", "title": "Parameterized query", "source": "curated"}

        def hit(record, rank=1):
            return {"id": record["id"], "document": "example code", "score": 1 / rank,
                    "metadata": {**record, "record": json.dumps(record)}}

        vuln_hit, safe_hit = hit(vuln), hit(safe)

        class FakeClient:
            def embed(self, model, texts):
                return [[0.1, 0.2] for _ in texts]

        class FakeStore:
            def query_many(self, collection, embeddings, k, where=None):
                return [[vuln_hit] for _ in embeddings]

            def bm25(self, collection, text, k, where=None):
                return [vuln_hit]

            def query(self, collection, embedding, k, where=None):
                if where and {"example_kind": "safe"} in where.get("$and", []):
                    return [safe_hit]
                return []

        cfg = {"ollama": {"embed_model": "fake"},
               "rag": {"top_k_examples": 2, "top_k_knowledge": 0}}
        context = Retriever(cfg, FakeClient(), FakeStore()).for_chunk(
            "python", "db.execute(f'SELECT {name}')", 1,
            [Hint(1, "CWE-89", "fake-sql", "SQL query", "db.execute(query)")], include_trace=True)
        self.assertEqual([item["id"] for item in context.examples], ["pair", "pair:safe"])
        self.assertEqual(context.trace["selection"][0]["selected_pair"], "pair:safe")
        self.assertIn("paired_counterpart_fallback", context.trace["selection"][0]["strategy"])

    def test_safe_only_policy_does_not_fill_the_budget_with_a_vulnerable_pair(self):
        import json
        safe = {"id": "pair:safe", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "safe", "title": "Parameterized query", "source": "curated"}
        vuln = {"id": "pair", "language": "python", "framework": "flask", "cwe": "CWE-89",
                "example_kind": "vulnerable", "title": "Interpolated query", "source": "curated"}
        hits = [{"id": rec["id"], "document": "example", "score": 1.0,
                 "metadata": {**rec, "record": json.dumps(rec)}} for rec in (safe, vuln)]

        class FakeClient:
            def embed(self, model, texts):
                return [[0.1, 0.2] for _ in texts]

        class FakeStore:
            def query_many(self, collection, embeddings, k, where=None):
                return [hits for _ in embeddings]

            def bm25(self, collection, text, k, where=None):
                return hits

        cfg = {"ollama": {"embed_model": "fake"},
               "rag": {"top_k_examples": 2, "top_k_knowledge": 0, "example_selection": "safe_only"}}
        context = Retriever(cfg, FakeClient(), FakeStore()).for_chunk(
            "python", "db.execute(query)", 1,
            [Hint(1, "CWE-89", "fake-sql", "SQL query", "db.execute(query)")], include_trace=True)
        self.assertEqual([item["id"] for item in context.examples], ["pair:safe"])
        self.assertIsNone(context.trace["selection"][0]["selected_pair"])


if __name__ == "__main__":
    unittest.main()
