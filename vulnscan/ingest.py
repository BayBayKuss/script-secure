"""Embed data/processed/*.jsonl into the vector store ("training" a RAG = building this index)."""
from __future__ import annotations

import json
import hashlib
import math
import re
from datetime import datetime, timezone

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from .config import resolve
from .dataset import read_jsonl
from .ollama_client import OllamaClient, OllamaError
from .retriever import document_text
from .store import COLLECTIONS, VectorStore


def _meta(**fields) -> dict:
    # Chroma metadata values must be str / int / float / bool
    out = {}
    for key, value in fields.items():
        if value is None:
            value = ""
        elif isinstance(value, (list, tuple)):
            value = ", ".join(map(str, value))
        out[key] = value
    return out


def knowledge_doc(rec: dict):
    return (rec["id"], f"{rec['title']}\n{rec['text']}", rec["text"],
            _meta(kind=rec["kind"], cwe=rec.get("cwe"), language=rec.get("language"), section=rec.get("section"),
                  title=rec["title"], source=rec.get("source"), url=rec.get("url")))


def _example_provenance(rec: dict, code: str) -> dict:
    """Attach pair/source-group identifiers for leakage-aware retrieval evaluation."""
    source = str(rec.get("source") or "unknown")
    record_id = str(rec.get("id") or "unknown")
    pair_id = str(rec.get("pair_id") or "")
    group_id = str(rec.get("source_group_id") or "")
    verified = bool(rec.get("source_group_verified", False))

    if source == "curated":
        pair_id = pair_id or (record_id[:-5] if record_id.endswith(":safe") else record_id)
        group_id = group_id or f"curated-pair:{pair_id}"
        verified = True
    elif source == "MITRE CWE":
        match = re.match(r"^(CWE-\d+)-demo(\d+)-[a-z0-9]+$", record_id, flags=re.IGNORECASE)
        if match:
            group_id = group_id or f"mitre-cwe-demo:{match.group(1).upper()}:demo{match.group(2)}"
            pair_id = pair_id or group_id
            verified = True

    if not group_id:
        group_id = f"unverified:{source}:{record_id}"
    enriched = {**rec, "pair_id": pair_id, "source_group_id": group_id,
                "source_group_verified": verified,
                "normalized_code_sha256": hashlib.sha256(" ".join(code.split()).encode("utf-8")).hexdigest()}
    return enriched


def example_doc(rec: dict):
    # Each curated vulnerable/fixed pair becomes two explicitly labeled retrieval records.
    # Keep a single vulnerable record for sources without a reviewed fixed counterpart.
    variants = [(rec, "vulnerable", rec["id"])]
    if rec.get("source") == "curated" and rec.get("fixed_code"):
        safe = {**rec, "id": f"{rec['id']}:safe", "vulnerable_code": rec["fixed_code"],
                "vulnerable_lines": [], "fixed_code": "", "example_kind": "safe",
                "title": f"Secure counterpart: {rec['title']}",
                "explanation": f"Reviewed safe counterpart. {rec.get('fix', '')}"}
        variants.append((safe, "safe", safe["id"]))
    docs = []
    for item, kind, doc_id in variants:
        enriched = _example_provenance(item, item["vulnerable_code"])
        enriched["example_kind"] = kind
        head = f"{kind} {item['language']} {item.get('framework') or ''} {item['cwe']} {item.get('cwe_name') or ''}: {item['title']}"
        docs.append((doc_id, f"{head}\n{item['vulnerable_code']}", item["vulnerable_code"],
                     _meta(language=item["language"], framework=item.get("framework"), cwe=item["cwe"],
                           example_kind=kind, severity=item.get("severity"), title=item["title"], source=item["source"],
                           pair_id=enriched["pair_id"], source_group_id=enriched["source_group_id"],
                           source_group_verified=enriched["source_group_verified"],
                           normalized_code_sha256=enriched["normalized_code_sha256"],
                           record=json.dumps(enriched, ensure_ascii=False))))
    return docs


def cve_doc(rec: dict):
    cwes = rec.get("cwes") or []
    return (rec["id"], f"{rec['id']} ({', '.join(cwes)}): {rec['description']}", rec["description"],
            _meta(cwe=cwes[0] if cwes else "", cwes=cwes, severity=rec.get("severity"), kev=bool(rec.get("kev")),
                  cvss=float(rec["cvss"]) if rec.get("cvss") is not None else -1.0,
                  published=rec.get("published"), title=rec["id"], source=rec.get("source")))


def _validate_vectors(vectors: list[list[float]], expected: int) -> None:
    if len(vectors) != expected:
        raise OllamaError(f"embedding response returned {len(vectors)} vectors for {expected} documents")
    dimension = None
    for index, vector in enumerate(vectors):
        if not vector:
            raise OllamaError(f"embedding response returned an empty vector at batch offset {index}")
        if dimension is None:
            dimension = len(vector)
        elif len(vector) != dimension:
            raise OllamaError(f"embedding response changed vector dimensions at batch offset {index}")
        if any(not math.isfinite(value) for value in vector):
            raise OllamaError(f"embedding response contains a non-finite vector at batch offset {index}")


def _nonfinite_error(exc: OllamaError) -> bool:
    message = str(exc).lower()
    return "unsupported value: nan" in message or "non-finite vector" in message


def _embed_docs(client: OllamaClient, model: str, docs: list[tuple], batch: int,
                collection: str) -> tuple[list[list[float]], list[str]]:
    """Embed document tuples, isolating Ollama NaN batches and recovering a single record.

    Ollama/BGE-M3 can return HTTP 500 with `unsupported value: NaN` for a batch
    containing one problematic input. Split only that specific failure until
    the record is identified. Retry alternate text layouts without dropping a
    record. Other failures abort before the existing collection is touched.
    """
    vectors: list[list[float]] = []
    fallback_ids: list[str] = []

    def embed_part(part: list[tuple]) -> list[list[float]]:
        inputs = [document_text(model, doc[1][:4000]) for doc in part]
        try:
            result = client.embed(model, inputs, batch_size=max(1, len(inputs)))
            _validate_vectors(result, len(part))
            return result
        except OllamaError as exc:
            if not _nonfinite_error(exc):
                raise
            if len(part) > 1:
                midpoint = len(part) // 2
                return embed_part(part[:midpoint]) + embed_part(part[midpoint:])

            doc = part[0]
            metadata = doc[3]
            title = str(metadata.get("title") or doc[0])
            body = str(doc[2] or doc[1])[:4000]
            layouts = [f"Title: {title}\nContent: {body}"]
            if collection == "cves":
                # Some short descriptions still yield NaN with title/content.
                # Keep the original ID and CWE in metadata for every layout.
                layouts.extend([f"Security advisory: {doc[1][:4000]}", body])
            for index, text in enumerate(layouts):
                try:
                    recovered = client.embed(model, [document_text(model, text)], batch_size=1)
                    _validate_vectors(recovered, 1)
                except OllamaError as retry_exc:
                    if _nonfinite_error(retry_exc) and index + 1 < len(layouts):
                        continue
                    raise OllamaError(
                        f"embedding failed for {collection} record {doc[0]}: {retry_exc}"
                    ) from retry_exc
                fallback_ids.append(doc[0])
                return recovered

    for start in range(0, len(docs), batch):
        vectors.extend(embed_part(docs[start:start + batch]))
    return vectors, fallback_ids


SPEC = {
    "knowledge": ("knowledge.jsonl", knowledge_doc),
    "code_examples": ("code_examples.jsonl", example_doc),
    "cves": ("cves.jsonl", cve_doc),
}


def ingest(cfg: dict, only: list[str] | None = None, console: Console | None = None, batch: int = 48) -> dict:
    console = console or Console()
    client = OllamaClient.from_config(cfg)
    model = cfg["ollama"]["embed_model"]
    if not client.has_model(model):
        raise OllamaError(f"embedding model {model} is not installed - run: ollama pull {model}")
    store = VectorStore(resolve(cfg["rag"]["db_dir"]))
    processed = resolve(cfg["data"]["processed_dir"])
    manifest = store.manifest()
    counts = manifest.get("counts", {}) if manifest.get("embed_model") == model else {}
    fallback_manifest = manifest.get("embedding_fallbacks", {}) if manifest.get("embed_model") == model else {}

    columns = (TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(), TimeElapsedColumn())
    with Progress(*columns, console=console) as progress:
        for name in only or COLLECTIONS:
            filename, to_doc = SPEC[name]
            docs, seen = [], set()
            for rec in read_jsonl(processed / filename):
                produced = to_doc(rec)
                for doc in produced if name == "code_examples" else [produced]:
                    if doc[0] not in seen:
                        seen.add(doc[0])
                        docs.append(doc)
            if not docs:
                console.print(f"[yellow]{filename} missing or empty - run `build` first[/]")
                continue
            task = progress.add_task(f"embedding {name}", total=len(docs))
            vectors = []
            fallback_ids = []
            for i in range(0, len(docs), batch):
                part = docs[i:i + batch]
                part_vectors, recovered = _embed_docs(client, model, part, batch, name)
                vectors.extend(part_vectors)
                fallback_ids.extend(recovered)
                progress.advance(task, len(part))
            # Do not destroy the previous collection until every input has a
            # validated vector. A model/API error therefore leaves the index intact.
            store.recreate(name)
            store.add(name, [d[0] for d in docs], vectors, [d[2] for d in docs], [d[3] for d in docs])
            counts[name] = len(docs)
            if fallback_ids:
                fallback_manifest[name] = fallback_ids
            else:
                fallback_manifest.pop(name, None)
    store.write_manifest({"embed_model": model, "counts": counts,
                          "embedding_fallbacks": fallback_manifest,
                          "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    console.print(f"[green]index ready[/] ({model}): {counts}")
    return counts
