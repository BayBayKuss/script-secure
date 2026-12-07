"""Hybrid retrieval (dense + BM25 with reciprocal-rank fusion) of code examples, knowledge and CVEs."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field

from .config import resolve
from .cwe_groups import family_members, same_family
from .hints import Hint
from .languages import FENCE, comment_prefix, family
from .ollama_client import OllamaClient
from .sources import clip
from .store import VectorStore

INSTRUCTIONS = {
    "code_examples": "Given a source code snippet, retrieve known-vulnerable code examples that contain the same kind of security weakness",
    "knowledge": "Given source code or a security question, retrieve secure-coding guidance and weakness descriptions relevant to it",
    "cves": "Given a vulnerability description, retrieve CVE records that describe similar vulnerabilities",
}


def query_text(model: str, collection: str, text: str) -> str:
    if "qwen3-embedding" in model:
        return f"Instruct: {INSTRUCTIONS[collection]}\nQuery: {text}"
    if "nomic-embed" in model:
        return f"search_query: {text}"
    return text


def document_text(model: str, text: str) -> str:
    return f"search_document: {text}" if "nomic-embed" in model else text


def rrf(lists: list[list[dict]], k: int = 60) -> list[dict]:
    scores: dict[str, float] = {}
    first: dict[str, dict] = {}
    for hits in lists:
        for rank, hit in enumerate(hits):
            scores[hit["id"]] = scores.get(hit["id"], 0.0) + 1.0 / (k + rank + 1)
            first.setdefault(hit["id"], hit)
    return [dict(first[i], score=s) for i, s in sorted(scores.items(), key=lambda kv: -kv[1])]


def _render_example(i: int, ex: dict) -> str:
    lang = ex.get("language", "")
    fence = FENCE.get(lang, "")
    marked = set(ex.get("vulnerable_lines") or [])
    lines = ex["vulnerable_code"].rstrip("\n").splitlines()[:40]
    shown = [text + (f"  {comment_prefix(lang)} <-- vulnerable" if n in marked else "") for n, text in enumerate(lines, 1)]
    where = f"{lang}/{ex['framework']}" if ex.get("framework") else lang
    parts = [f"[E{i}] {ex['cwe']} {ex.get('cwe_name') or ''} | {where} | {ex['source']}",
             f"Title: {ex['title']}",
             f"Vulnerable:\n```{fence}\n" + "\n".join(shown) + "\n```"]
    if ex.get("explanation"):
        parts.append("Why: " + clip(ex["explanation"], 500))
    if ex.get("fixed_code"):
        fixed = "\n".join(ex["fixed_code"].rstrip("\n").splitlines()[:30])
        parts.append(f"Secure version:\n```{fence}\n{fixed}\n```")
    return "\n".join(parts)


@dataclass
class RetrievedContext:
    examples: list[dict] = field(default_factory=list)
    knowledge: list[dict] = field(default_factory=list)

    def render(self, max_chars: int) -> str:
        blocks: list[str] = []
        budget = max_chars
        for header, items, render in (
            ("### Similar known-vulnerable code examples", self.examples, _render_example),
            ("### Relevant security knowledge", self.knowledge,
             lambda i, kn: f"[K{i}] {kn['title']} ({kn['source']})\n{clip(kn['text'], 1100)}"),
        ):
            rendered = []
            for i, item in enumerate(items, 1):
                block = render(i, item)
                if len(block) > budget:
                    break
                rendered.append(block)
                budget -= len(block)
            if rendered:
                blocks.append(header)
                blocks.extend(rendered)
        return "\n\n".join(blocks)

    def summary(self) -> dict:
        return {"examples": [e["id"] for e in self.examples], "knowledge": [k["title"] for k in self.knowledge]}


class Retriever:
    def __init__(self, cfg: dict, client: OllamaClient, store: VectorStore):
        self.cfg = cfg
        self.client = client
        self.store = store
        self.model = cfg["ollama"]["embed_model"]
        self.k_examples = cfg["rag"]["top_k_examples"]
        self.k_knowledge = cfg["rag"]["top_k_knowledge"]

    @classmethod
    def from_config(cls, cfg: dict) -> "Retriever":
        return cls(cfg, OllamaClient.from_config(cfg), VectorStore(resolve(cfg["rag"]["db_dir"])))

    def check_ready(self) -> None:
        empty = [c for c in ("knowledge", "code_examples") if self.store.count(c) == 0]
        if empty:
            raise RuntimeError(f"vector index is empty ({', '.join(empty)}) - run `python -m vulnscan ingest`")
        built_with = self.store.manifest().get("embed_model")
        if built_with and built_with != self.model:
            raise RuntimeError(f"index was built with {built_with} but config uses {self.model} - re-run ingest")

    def _embed(self, collection: str, texts: list[str]) -> list[list[float]]:
        return self.client.embed(self.model, [query_text(self.model, collection, t) for t in texts])

    def search(self, collection: str, text: str, k: int = 5, where: dict | None = None) -> list[dict]:
        emb = self._embed(collection, [text])[0]
        lists = [self.store.query(collection, emb, k * 2, where)]
        if collection != "cves":
            lists.append(self.store.bm25(collection, text, k * 2, where))
        return rrf(lists)[:k]

    def for_chunk(self, language: str, code: str, start: int, hints: list[Hint]) -> RetrievedContext:
        fam = family(language)
        lines = code.splitlines()

        # 1) code -> similar vulnerable examples: one query per risky line (+-6 lines) and one for the chunk
        queries: list[str] = []
        used: list[int] = []
        for hint in hints:
            idx = hint.line - start
            if not 0 <= idx < len(lines) or any(abs(idx - u) < 6 for u in used):
                continue
            used.append(idx)
            queries.append("\n".join(lines[max(0, idx - 6): idx + 7]))
            if len(queries) >= 6:
                break
        queries.append(code[:3500])
        embeddings = self._embed("code_examples", queries)
        lists = []
        for query, emb in zip(queries, embeddings):
            lists.append(self.store.query("code_examples", emb, 8, where={"language": fam}))
            lists.append(self.store.query("code_examples", emb, 4))
            lists.append(self.store.bm25("code_examples", query, 6, where={"language": fam}))
        records = [r for r in (json.loads(h["metadata"].get("record") or "{}") for h in rrf(lists)) if r]

        # sink-aware selection: first the best example for every hinted weakness, then fill by fused rank
        examples: list[dict] = []
        chosen: set[str] = set()
        for cwe in dict.fromkeys(h.cwe for h in hints):
            if len(examples) >= self.k_examples:
                break
            match = next((r for r in records if r["id"] not in chosen and same_family(r["cwe"], cwe)), None)
            if match is None:                       # nothing similar enough in the fused list: ask by CWE
                members = family_members(cwe)
                where = {"cwe": members[0]} if len(members) == 1 else {"cwe": {"$in": members}}
                hits = self.store.query("code_examples", embeddings[-1], 1, where=where)
                match = json.loads(hits[0]["metadata"].get("record") or "{}") if hits else None
            if match and match["id"] not in chosen:
                examples.append(match)
                chosen.add(match["id"])
        per_cwe: Counter = Counter(e["cwe"] for e in examples)
        for rec in records:
            if len(examples) >= self.k_examples:
                break
            if rec["id"] in chosen or per_cwe[rec["cwe"]] >= 2:
                continue
            examples.append(rec)
            chosen.add(rec["id"])
            per_cwe[rec["cwe"]] += 1

        # 2) knowledge: CWE entries for hinted weaknesses, matching OWASP guidance, then pure semantic matches
        knowledge: list[dict] = []
        seen: set[str] = set()

        def add(hit: dict) -> None:
            if hit["id"] in seen:
                return
            seen.add(hit["id"])
            meta = hit["metadata"]
            knowledge.append({"title": meta.get("title", ""), "text": hit["document"], "source": meta.get("source", ""),
                              "url": meta.get("url", ""), "cwe": meta.get("cwe", "")})

        candidates = list(dict.fromkeys(h.cwe for h in hints))[:3]
        for cwe in candidates:
            for hit in self.store.get("knowledge", where={"$and": [{"cwe": cwe}, {"section": "summary"}]}, limit=1):
                add(hit)
        emb = self._embed("knowledge", [code[:3500]])[0]
        for cwe in candidates:
            for hit in self.store.query("knowledge", emb, 1, where={"$and": [{"kind": "owasp"}, {"cwe": cwe}]}):
                add(hit)
        for hit in self.store.query("knowledge", emb, self.k_knowledge):
            if len(knowledge) >= self.k_knowledge + len(candidates):
                break
            add(hit)
        return RetrievedContext(examples, knowledge)

    def similar_cves(self, items: list[tuple[str, str]], k: int) -> list[list[dict]]:
        """items = [(cwe, finding text)] -> top-k CVEs of the same CWE family for each item."""
        if not items or k <= 0 or self.store.count("cves") == 0:
            return [[] for _ in items]
        out = []
        for (cwe, _), emb in zip(items, self._embed("cves", [text for _, text in items])):
            members = family_members(cwe)
            where = {"cwe": members[0]} if len(members) == 1 else {"cwe": {"$in": members}}
            hits = self.store.query("cves", emb, k, where=where)
            out.append([{
                "id": h["id"], "cvss": h["metadata"].get("cvss"), "severity": h["metadata"].get("severity", ""),
                "kev": bool(h["metadata"].get("kev")), "description": clip(h["document"], 220),
            } for h in hits])
        return out
