import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from rich.console import Console

from vulnscan.analyzer import Finding
from vulnscan.config import DEFAULTS
from vulnscan.java_reachability import annotate_java_method_constants, propagate_java_method_constants
from vulnscan.report import to_markdown
from vulnscan.scanner import Scanner, build_jobs


class StaticSuppressionTests(unittest.TestCase):
    def scanner(self, scan_cfg, stream):
        scanner = Scanner.__new__(Scanner)
        scanner.cfg = {"scan": scan_cfg, "ollama": {"embed_model": "test"}, "rag": {"top_k_cves": 0}}
        scanner.console = Console(file=stream, force_terminal=False)
        scanner.model = "test"
        scanner.use_rag = False
        scanner.use_hints = False
        scanner.retriever = None
        scanner.verifier = None
        scanner.cwe_names = {}
        def analyze(**kwargs):
            cwe = "CWE-89" if kwargs["language"] == "java" and "sql" in kwargs["rel_path"] else "CWE-78"
            return [Finding(kwargs["rel_path"], kwargs["language"], cwe, "finding", "high",
                            1, 1, "explanation", "", "", 0.9)], {}
        scanner.analyzer = SimpleNamespace(analyze=analyze)
        return scanner

    def test_default_keeps_findings_for_unsafe_sinks(self):
        examples = {
            'spawn.js': 'spawn("ping "+h, {shell: true});',
            'bash.js': 'spawn("bash", ["-lc", cmd]);',
            'powershell.js': 'spawn("powershell", ["-Command", cmd]);',
            'python.js': 'spawn("python3", ["-c", cmd]);',
            'multi.java': 'new ProcessBuilder(\n"sh",\n"-c", x);',
            'near.py': 'os.system(x)\nsubprocess.run(["ping", h])',
            'runtime.java': 'Runtime.getRuntime().exec(x);\nnew ProcessBuilder("ping", h);',
            'chosen.js': 'spawn(userExecutable, args);',
            'sql.java': '''class Demo {
 private void run(Connection c, String n) {
  String sql = "SELECT ";
  sql += " WHERE name=" + n;
  c.prepareStatement(sql);
 }
}''',
            'mixed_sql.java': '''class Demo {
 private void run(Connection c, String n) {
  c.prepareStatement("SELECT 1");
  jdbcTemplate.queryForList("SELECT " + n);
 }
}''',
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, source in examples.items():
                (root / name).write_text(source)
            cfg = dict(DEFAULTS['scan'])
            cfg.pop('static_suppression', None)  # Missing configuration must also be safe.
            result = self.scanner(cfg, io.StringIO()).scan(root)
            self.assertEqual({f.file for f in result.findings}, set(examples))
            self.assertEqual(result.static_flow_annotations, 0)

    def test_compound_assignment_is_not_constant_when_enabled(self):
        source = '''class Demo {
 private void run(Connection c, String n) {
  String sql = "SELECT ";
  sql += " WHERE name=" + n;
  c.prepareStatement(sql);
 }
}'''
        self.assertEqual(annotate_java_method_constants(source), (source, 0))
        self.assertEqual(propagate_java_method_constants(source), (source, 0))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sql.java'
            path.write_text(source)
            cfg = {**DEFAULTS['scan'], 'static_suppression': True}
            _, jobs = build_jobs([path], path.parent, cfg)
            self.assertEqual(jobs[0].statically_safe_sql_methods, [])
            result = self.scanner(cfg, io.StringIO()).scan(path)
            self.assertEqual(len(result.findings), 1)

    def test_oversized_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'large.py').write_text('x' * 1025)
            cfg = {**DEFAULTS['scan'], 'max_file_kb': 1}
            stream = io.StringIO()
            result = self.scanner(cfg, stream).scan(root)
            self.assertEqual(result.skipped_files, ['large.py'])
            self.assertIn('large.py', stream.getvalue())
            self.assertIn('large.py', to_markdown(result))
            self.assertEqual(json.loads(json.dumps(result.to_dict()))['skipped_files'], ['large.py'])
            single = self.scanner(cfg, io.StringIO()).scan(root / 'large.py')
            # A file the user names explicitly is always scanned.
            self.assertEqual((single.files, single.skipped_files), (['large.py'], []))


if __name__ == '__main__':
    unittest.main()
