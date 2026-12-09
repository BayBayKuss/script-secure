"""Hybrid retrieval (dense + BM25 with reciprocal-rank fusion) of code examples, knowledge and CVEs."""
from __future__ import annotations

import json
from collections import OrderedDict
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


def rrf(lists: list[list[dict]], k: int = 60, weights: list[float] | None = None) -> list[dict]:
    """Reciprocal-rank fusion; optional per-list weights default to equal contribution."""
    scores: dict[str, float] = {}
    first: dict[str, dict] = {}
    weights = weights or [1.0] * len(lists)
    if len(weights) != len(lists):
        raise ValueError("RRF weights must match the number of ranked lists")
    for hits, weight in zip(lists, weights):
        for rank, hit in enumerate(hits):
            scores[hit["id"]] = scores.get(hit["id"], 0.0) + weight / (k + rank + 1)
            first.setdefault(hit["id"], hit)
    return [dict(first[i], score=s) for i, s in sorted(scores.items(), key=lambda kv: -kv[1])]


def _render_example(i: int, ex: dict) -> str:
    lang = ex.get("language", "")
    fence = FENCE.get(lang, "")
    is_safe = ex.get("example_kind") == "safe"
    marked = set(ex.get("vulnerable_lines") or [])
    lines = ex["vulnerable_code"].rstrip("\n").splitlines()[:40]
    shown = [text + (f"  {comment_prefix(lang)} <-- vulnerable" if n in marked else "") for n, text in enumerate(lines, 1)]
    where = f"{lang}/{ex['framework']}" if ex.get("framework") else lang
    parts = [f"[E{i}] {'Secure counterexample' if is_safe else 'Known vulnerable example'} | {ex['cwe']} {ex.get('cwe_name') or ''} | {where} | {ex['source']}",
             f"Title: {ex['title']}",
             f"{'Secure' if is_safe else 'Vulnerable'} code:\n```{fence}\n" + "\n".join(shown) + "\n```"]
    if ex.get("explanation"):
        parts.append("Why: " + clip(ex["explanation"], 500))
    if ex.get("fixed_code") and not is_safe:
        fixed = "\n".join(ex["fixed_code"].rstrip("\n").splitlines()[:30])
        parts.append(f"Secure version:\n```{fence}\n{fixed}\n```")
    return "\n".join(parts)


@dataclass
class RetrievedContext:
    examples: list[dict] = field(default_factory=list)
    knowledge: list[dict] = field(default_factory=list)
    trace: dict = field(default_factory=dict)

    def render(self, max_chars: int) -> str:
        blocks: list[str] = []
        budget = max_chars
        for header, items, render in (
            ("### Similar vulnerable examples and secure counterexamples", self.examples, _render_example),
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
        self.knowledge_without_hints = cfg["rag"].get("knowledge_without_hints", False)
        self.knowledge_semantic_fallback = cfg["rag"].get("knowledge_semantic_fallback", False)
        self.example_selection = cfg["rag"].get("example_selection", "paired")
        self.example_dense_language_weight = float(cfg["rag"].get("example_dense_language_weight", 0.5))
        self.example_dense_global_weight = float(cfg["rag"].get("example_dense_global_weight", 0.5))
        self.example_bm25_weight = float(cfg["rag"].get("example_bm25_weight", 4.0))
        self.embedding_cache_limit = max(0, int(cfg["rag"].get("embedding_cache_size", 512)))
        self._embedding_cache: OrderedDict[tuple[str, str], list[float]] = OrderedDict()
        self.embedding_cache_hits = 0
        self.embedding_cache_misses = 0
        self.embedding_cache_evictions = 0
        if self.example_selection not in {"paired", "safe_only"}:
            raise ValueError("rag.example_selection must be 'paired' or 'safe_only'")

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
        prepared = [query_text(self.model, collection, t) for t in texts]
        if not self.embedding_cache_limit:
            self.embedding_cache_misses += len(prepared)
            return self.client.embed(self.model, prepared)

        keys = [(collection, text) for text in prepared]
        missing: list[tuple[str, str]] = []
        seen_missing: set[tuple[str, str]] = set()
        for key in keys:
            if key in self._embedding_cache:
                self.embedding_cache_hits += 1
                self._embedding_cache.move_to_end(key)
            elif key not in seen_missing:
                missing.append(key)
                seen_missing.add(key)
            else:
                # Repeated inputs in one request batch also reuse the first vector.
                self.embedding_cache_hits += 1

        self.embedding_cache_misses += len(missing)
        if missing:
            vectors = self.client.embed(self.model, [text for _, text in missing])
            if len(vectors) != len(missing):
                raise RuntimeError(f"embedding count mismatch: expected {len(missing)}, got {len(vectors)}")
            for key, vector in zip(missing, vectors):
                self._embedding_cache[key] = vector
                self._embedding_cache.move_to_end(key)
                while len(self._embedding_cache) > self.embedding_cache_limit:
                    self._embedding_cache.popitem(last=False)
                    self.embedding_cache_evictions += 1
        return [self._embedding_cache[key] for key in keys]

    def embedding_cache_summary(self) -> dict:
        return {"size": len(self._embedding_cache), "limit": self.embedding_cache_limit,
                "hits": self.embedding_cache_hits, "misses": self.embedding_cache_misses,
                "evictions": self.embedding_cache_evictions}

    def _build_code_queries(self, code: str, start: int, hints: list[Hint]) -> tuple[list[str], list[dict]]:
        if not hints or self.k_examples <= 0:
            return [], []
        lines = code.splitlines()
        queries: list[str] = []
        specs: list[dict] = []
        used: list[int] = []
        used_cwes: set[str] = set()
        for hint in hints:
            idx = hint.line - start
            if (not 0 <= idx < len(lines) or any(abs(idx - u) < 6 for u in used)
                    or hint.cwe in used_cwes):
                continue
            used.append(idx)
            used_cwes.add(hint.cwe)
            queries.append("\n".join(lines[max(0, idx - 6): idx + 7]))
            specs.append({"kind": "hint_window", "cwe": hint.cwe, "line": hint.line})
            if len(queries) >= 3:
                break
        queries.append(code[:3500])
        specs.append({"kind": "full_chunk", "cwe": None, "line": None})
        return queries, specs

    def prefetch_chunks(self, chunks: list[tuple[str, int, list[Hint]]]) -> None:
        """Embed one small scan batch at once to avoid one Ollama request per code chunk.

        Each tuple is (code, absolute_start_line, static_hints). Query construction is shared
        with for_chunk so this only changes request batching, not the query text or ranking.
        """
        if not self.embedding_cache_limit:
            return
        code_queries: list[str] = []
        knowledge_queries: list[str] = []
        for code, start, hints in chunks:
            queries, _ = self._build_code_queries(code, start, hints)
            code_queries.extend(queries)
            candidates = list(dict.fromkeys(h.cwe for h in hints))[:3]
            if self.k_knowledge > 0 and (candidates or self.knowledge_without_hints):
                knowledge_queries.append(code[:3500])
        if code_queries:
            self._embed("code_examples", code_queries)
        if knowledge_queries:
            self._embed("knowledge", knowledge_queries)

    def _paired_example(self, cwe: str, language: str, kind: str, embedding: list[float]) -> dict | None:
        """Fetch the best indexed counterpart when fusion omitted one side of a safe/vuln pair."""
        members = [cwe] + [member for member in family_members(cwe) if member != cwe]
        for language_filter in (language, None):
            for member in members:
                filters = [{"cwe": member}, {"example_kind": kind}]
                if language_filter:
                    filters.append({"language": language_filter})
                hits = self.store.query("code_examples", embedding, 1, where={"$and": filters})
                if hits:
                    record = json.loads(hits[0]["metadata"].get("record") or "{}")
                    if record:
                        record.setdefault("example_kind", hits[0]["metadata"].get("example_kind", kind))
                    if record and record.get("example_kind") == kind:
                        return record
        return None

    def search(self, collection: str, text: str, k: int = 5, where: dict | None = None) -> list[dict]:
        emb = self._embed(collection, [text])[0]
        lists = [self.store.query(collection, emb, k * 2, where)]
        if collection != "cves":
            lists.append(self.store.bm25(collection, text, k * 2, where))
        return rrf(lists)[:k]

    def for_chunk(self, language: str, code: str, start: int, hints: list[Hint],
                  include_trace: bool = False) -> RetrievedContext:
        fam = family(language)
        lines = code.splitlines()

        # 1) Code -> similar vulnerable examples. A small number of distinct hinted regions plus
        # the full chunk preserves CWE coverage while avoiding many repeated embedding/DB calls.
        queries, query_specs = self._build_code_queries(code, start, hints)
        embeddings = self._embed("code_examples", queries) if queries else []
        # Batch dense retrieval for all query windows (language-aware and cross-language); BM25
        # remains per-window because each query has its own lexical ranking.
        if queries:
            dense_language = self.store.query_many("code_examples", embeddings, 8, where={"language": fam})
            dense_global = self.store.query_many("code_examples", embeddings, 4)
            lexical = [self.store.bm25("code_examples", query, 6, where={"language": fam}) for query in queries]
            lists = dense_language + dense_global + lexical
            # Dev retrieval ablation favored BM25: retain dense semantic fallback, but give exact
            # code-token overlap four times the weight of either dense channel.
            weights = ([self.example_dense_language_weight] * len(queries)
                       + [self.example_dense_global_weight] * len(queries)
                       + [self.example_bm25_weight] * len(queries))
            fused_hits = rrf(lists, weights=weights)
            records = []
            for hit in fused_hits:
                record = json.loads(hit["metadata"].get("record") or "{}")
                if record:
                    record.setdefault("example_kind", hit["metadata"].get("example_kind", "vulnerable"))
                    records.append(record)
        else:
            embeddings, records, fused_hits = [], [], []

        def brief(hit: dict, rank: int) -> dict:
            meta = hit.get("metadata") or {}
            return {"rank": rank, "id": hit.get("id"), "score": round(float(hit.get("score", 0)), 6),
                    "cwe": meta.get("cwe", ""), "language": meta.get("language", ""),
                    "framework": meta.get("framework", ""), "example_kind": meta.get("example_kind", ""),
                    "title": meta.get("title", "")}

        trace = {"query_specs": query_specs, "rankings": [], "fused": [], "selection": [],
                 "knowledge_selected": [], "knowledge_status": None}
        if include_trace and queries:
            for qidx, spec in enumerate(query_specs):
                trace["rankings"].append({
                    **spec,
                    "dense_language": [brief(h, rank) for rank, h in enumerate(dense_language[qidx], 1)],
                    "dense_global": [brief(h, rank) for rank, h in enumerate(dense_global[qidx], 1)],
                    "bm25_language": [brief(h, rank) for rank, h in enumerate(lexical[qidx], 1)],
                })
            trace["fused"] = [brief(hit, rank) for rank, hit in enumerate(fused_hits[:20], 1)]

        # Select only examples tied to a hinted CWE family; prefer paired safe + vulnerable
        # evidence when available so the model can compare the security-relevant distinction.
        examples: list[dict] = []
        chosen: set[str] = set()
        hinted_cwes = list(dict.fromkeys(h.cwe for h in hints))
        if self.example_selection == "safe_only":
            # Cover distinct hinted CWE families before spending the prompt budget on pairs.
            for cwe in hinted_cwes:
                if len(examples) >= self.k_examples:
                    break
                candidates = [r for r in records if r["id"] not in chosen and same_family(r["cwe"], cwe)]
                local = [r for r in candidates if family(r.get("language", "")) == fam]
                ordered = local + [r for r in candidates if r not in local]
                match = next((r for r in ordered if r.get("example_kind") == "safe"), None)
                if match is None:
                    match = next((r for r in ordered if r.get("example_kind") != "safe"), None)
                strategy = "safe_counterexample" if match and match.get("example_kind") == "safe" else "vulnerable_fallback"
                if match is None and embeddings:
                    members = family_members(cwe)
                    where = {"cwe": members[0]} if len(members) == 1 else {"cwe": {"$in": members}}
                    hits = self.store.query("code_examples", embeddings[-1], 1, where=where)
                    match = json.loads(hits[0]["metadata"].get("record") or "{}") if hits else None
                    strategy = "cwe_filtered_dense_fallback"
                if match and match["id"] not in chosen:
                    examples.append(match)
                    chosen.add(match["id"])
                if include_trace:
                    trace["selection"].append({"hinted_cwe": cwe,
                                               "selected_primary": match.get("id") if match else None,
                                               "primary_kind": match.get("example_kind") if match else None,
                                               "strategy": strategy, "selected_pair": None})
        else:
            for cwe in hinted_cwes:
                if len(examples) >= self.k_examples:
                    break
                candidates = [r for r in records if r["id"] not in chosen and same_family(r["cwe"], cwe)]
                # Prefer examples written in the target language; cross-language examples are fallback.
                local = [r for r in candidates if family(r.get("language", "")) == fam]
                ordered = local + [r for r in candidates if r not in local]
                safe_match = next((r for r in ordered if r.get("example_kind") == "safe"), None)
                vuln_match = next((r for r in ordered if r.get("example_kind") != "safe"), None)
                match = safe_match or vuln_match
                strategy = ("safe_preferred" if match is safe_match else
                            "same_language_vulnerable" if match in local and match else "cross_language_fallback")
                if match is None and embeddings:
                    members = family_members(cwe)
                    where = {"cwe": members[0]} if len(members) == 1 else {"cwe": {"$in": members}}
                    hits = self.store.query("code_examples", embeddings[-1], 1, where=where)
                    match = json.loads(hits[0]["metadata"].get("record") or "{}") if hits else None
                    strategy = "cwe_filtered_dense_fallback"
                if match and match["id"] not in chosen:
                    examples.append(match)
                    chosen.add(match["id"])
                paired = vuln_match if match is safe_match else safe_match
                if paired is None and match and len(examples) < self.k_examples and embeddings:
                    hint_idx = next((idx for idx, spec in enumerate(query_specs)
                                     if spec.get("kind") == "hint_window" and spec.get("cwe") == cwe), None)
                    query_embedding = embeddings[hint_idx] if hint_idx is not None else embeddings[-1]
                    partner_kind = "vulnerable" if match.get("example_kind") == "safe" else "safe"
                    paired = self._paired_example(cwe, fam, partner_kind, query_embedding)
                    if paired:
                        strategy += "+paired_counterpart_fallback"
                if paired and len(examples) < self.k_examples and paired["id"] not in chosen:
                    examples.append(paired)
                    chosen.add(paired["id"])
                if include_trace:
                    trace["selection"].append({"hinted_cwe": cwe,
                                               "selected_primary": match.get("id") if match else None,
                                               "primary_kind": match.get("example_kind") if match else None,
                                               "strategy": strategy,
                                               "selected_pair": paired.get("id") if paired else None})
        # 2) Knowledge: CWE entries for hinted weaknesses and only OWASP guidance mapped to those CWEs.
        knowledge: list[dict] = []
        seen: set[str] = set()

        def add(hit: dict) -> None:
            if hit["id"] in seen:
                return
            seen.add(hit["id"])
            meta = hit["metadata"]
            knowledge.append({"title": meta.get("title", ""), "text": hit["document"], "source": meta.get("source", ""),
                              "url": meta.get("url", ""), "cwe": meta.get("cwe", ""),
                              "score": hit.get("score")})

        candidates = list(dict.fromkeys(h.cwe for h in hints))[:3]
        if self.k_knowledge > 0 and (candidates or self.knowledge_without_hints):
            trace["knowledge_status"] = "retrieved_for_hints" if candidates else "retrieved_without_hints"
            for cwe in candidates:
                if len(knowledge) >= self.k_knowledge:
                    break
                for hit in self.store.get("knowledge", where={"$and": [{"cwe": cwe}, {"section": "summary"}]}, limit=1):
                    add(hit)
            emb = self._embed("knowledge", [code[:3500]])[0]
            # Fetch likely OWASP documents once, then select the best matching CWE per hint locally.
            owasp_hits = self.store.query("knowledge", emb, max(8, len(candidates) * 4), where={"kind": "owasp"})
            for cwe in candidates:
                if len(knowledge) >= self.k_knowledge:
                    break
                hit = next((item for item in owasp_hits if item["metadata"].get("cwe") == cwe), None)
                if hit:
                    add(hit)
            if self.knowledge_semantic_fallback and len(knowledge) < self.k_knowledge:
                for hit in self.store.query("knowledge", emb, self.k_knowledge):
                    if len(knowledge) >= self.k_knowledge:
                        break
                    add(hit)
        elif not candidates:
            trace["knowledge_status"] = "suppressed_no_cwe_hint"
        else:
            trace["knowledge_status"] = "disabled_by_top_k"
        if include_trace:
            trace["knowledge_selected"] = [{"title": item["title"], "cwe": item["cwe"], "source": item["source"],
                                            "score": item["score"]}
                                            for item in knowledge]
        return RetrievedContext(examples, knowledge, trace if include_trace else {})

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
