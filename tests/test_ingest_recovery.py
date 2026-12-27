"""Ollama occasionally emits NaN for short CVE records, even after reformatting."""
import unittest
from unittest.mock import Mock

from vulnscan.ingest import _embed_docs, cve_doc
from vulnscan.ollama_client import OllamaError


class EmbeddingRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.docs = [cve_doc({"id": key, "description": text, "cwes": ["CWE-89"]})
                     for key, text in (("first", "One"), ("second", "Two"))]

    def embed(self):
        return _embed_docs(self.client, "bge-m3:latest", self.docs, batch=48, collection="cves")

    def test_nan_retry_preserves_batch_order_and_records_only_recovered_id(self):
        nan = OllamaError("HTTP 500: unsupported value: NaN")
        self.client.embed.side_effect = [nan, [[1.0]], nan, [[float("nan")]], [[2.0]]]
        vectors, recovered = self.embed()
        self.assertEqual(vectors, [[1.0], [2.0]])
        self.assertEqual(recovered, ["second"])
        prompts = [call.args[1][0] for call in self.client.embed.call_args_list]
        self.assertIn("Title: second\nContent: Two", prompts)
        self.assertEqual(prompts[-1], "Security advisory: second (CWE-89): Two")

    def test_description_only_is_a_bounded_last_attempt(self):
        self.docs = self.docs[:1]
        nan = OllamaError("unsupported value: NaN")
        self.client.embed.side_effect = [nan, nan, nan, [[0.2]]]
        self.assertEqual(self.embed(), ([[0.2]], ["first"]))
        self.assertEqual(self.client.embed.call_args.args[1], ["One"])

    def test_persistent_nan_identifies_record_without_skipping_it(self):
        self.client.embed.side_effect = OllamaError("unsupported value: NaN")
        with self.assertRaisesRegex(OllamaError, "cves record first"):
            self.embed()
        self.assertEqual(self.client.embed.call_count, 5)  # batch, single, three layouts

    def test_unrelated_error_is_not_retried(self):
        self.client.embed.side_effect = OllamaError("connection error")
        with self.assertRaisesRegex(OllamaError, "connection error"):
            self.embed()
        self.client.embed.assert_called_once()
