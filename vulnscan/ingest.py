"""Embed data/processed/*.jsonl into the vector store ("training" a RAG = building this index)."""
from __future__ import annotations

import json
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
        head = f"{kind} {item['language']} {item.get('framework') or ''} {item['cwe']} {item.get('cwe_name') or ''}: {item['title']}"
        docs.append((doc_id, f"{head}\n{item['vulnerable_code']}", item["vulnerable_code"],
                     _meta(language=item["language"], framework=item.get("framework"), cwe=item["cwe"],
                           example_kind=kind, severity=item.get("severity"), title=item["title"], source=item["source"],
                           record=json.dumps(item, ensure_ascii=False))))
    return docs


def cve_doc(rec: dict):
    cwes = rec.get("cwes") or []
    return (rec["id"], f"{rec['id']} ({', '.join(cwes)}): {rec['description']}", rec["description"],
            _meta(cwe=cwes[0] if cwes else "", cwes=cwes, severity=rec.get("severity"), kev=bool(rec.get("kev")),
                  cvss=float(rec["cvss"]) if rec.get("cvss") is not None else -1.0,
                  published=rec.get("published"), title=rec["id"], source=rec.get("source")))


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
            store.recreate(name)
            task = progress.add_task(f"embedding {name}", total=len(docs))
            for i in range(0, len(docs), batch):
                part = docs[i:i + batch]
                vectors = client.embed(model, [document_text(model, d[1][:4000]) for d in part], batch_size=batch)
                store.add(name, [d[0] for d in part], vectors, [d[2] for d in part], [d[3] for d in part])
                progress.advance(task, len(part))
            counts[name] = len(docs)
    store.write_manifest({"embed_model": model, "counts": counts,
                          "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    console.print(f"[green]index ready[/] ({model}): {counts}")
    return counts
