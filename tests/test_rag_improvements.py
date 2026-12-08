import unittest

from vulnscan.evaluate import select_split
from vulnscan.ingest import example_doc
from vulnscan.markers import strip_markers
from vulnscan.config import resolve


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

    def test_fresh_holdout_has_five_vulnerable_and_safe_pairs_per_target_cwe(self):
        import json
        manifest = json.loads(resolve("benchmark/splits.json").read_text())
        dev, holdout = set(manifest["dev"]), set(manifest["holdout"])
        self.assertFalse(dev & holdout)
        self.assertEqual(len(holdout), 50)
        counts = {}
        safe_files = 0
        for rel in holdout:
            text = (resolve("benchmark/src") / rel).read_text(encoding="utf-8")
            _, markers = strip_markers(text)
            labels = [cwe for _, cwes in markers for cwe in cwes]
            if not labels:
                safe_files += 1
            for cwe in labels:
                counts[cwe] = counts.get(cwe, 0) + 1
        self.assertEqual(safe_files, 25)
        self.assertEqual({cwe: counts.get(cwe, 0) for cwe in
                          ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-639")},
                         {cwe: 5 for cwe in ("CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-639")})

    def test_unknown_split_file_is_rejected(self):
        cfg = {"bench": {"splits": "benchmark/splits.json"}}
        with self.assertRaises(RuntimeError):
            select_split(cfg, {"python/not_in_manifest.py": []}, "dev")


if __name__ == "__main__":
    unittest.main()
