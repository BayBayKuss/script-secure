"""Vector store (ChromaDB, cosine) plus an in-memory BM25 index for hybrid retrieval."""
from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

import chromadb
import numpy as np
from chromadb.config import Settings

COLLECTIONS = ("knowledge", "code_examples", "cves")

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")
_PART = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def tokenize(text: str) -> list[str]:
    """Code-aware tokens: full identifiers plus their camelCase / snake_case parts."""
    tokens: list[str] = []
    for word in _WORD.findall(text):
        low = word.lower()
        if len(low) > 1:
            tokens.append(low)
        parts = [p.lower() for p in _PART.findall(word.replace("_", " "))]
        if len(parts) > 1:
            tokens.extend(p for p in parts if len(p) > 1)
    return tokens


class BM25:
    def __init__(self, corpus: list[list[str]], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.n = len(corpus)
        self.doc_len = np.array([len(doc) for doc in corpus], dtype=np.float32)
        self.avgdl = float(self.doc_len.mean()) if self.n else 1.0
        postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for i, doc in enumerate(corpus):
            for term, tf in Counter(doc).items():
                postings[term].append((i, tf))
        self.postings = {
            term: (np.array([d for d, _ in plist], dtype=np.int64), np.array([f for _, f in plist], dtype=np.float32))
            for term, plist in postings.items()
        }
        self.idf = {t: math.log(1 + (self.n - len(p[0]) + 0.5) / (len(p[0]) + 0.5)) for t, p in self.postings.items()}

    def scores(self, query: list[str]) -> np.ndarray:
        out = np.zeros(self.n, dtype=np.float32)
        for term in set(query):
            if term not in self.postings:
                continue
            idx, tf = self.postings[term]
            norm = self.k1 * (1 - self.b + self.b * self.doc_len[idx] / self.avgdl)
            out[idx] += self.idf[term] * tf * (self.k1 + 1) / (tf + norm)
        return out


def _hit(id_: str, document: str, metadata: dict, score: float) -> dict:
    return {"id": id_, "document": document or "", "metadata": metadata or {}, "score": float(score)}


def _matches(meta: dict, where: dict | None) -> bool:
    if not where:
        return True
    if "$and" in where:
        return all(_matches(meta, w) for w in where["$and"])
    return all(meta.get(k) == v for k, v in where.items())


class VectorStore:
    def __init__(self, db_dir: Path):
        db_dir.mkdir(parents=True, exist_ok=True)
        self.db_dir = db_dir
        self.client = chromadb.PersistentClient(path=str(db_dir), settings=Settings(anonymized_telemetry=False))
        self._bm25: dict[str, tuple[BM25, list[str], list[str], list[dict]]] = {}

    # -- management -----------------------------------------------------------------------------
    def recreate(self, name: str):
        try:
            self.client.delete_collection(name)
        except Exception:  # collection did not exist
            pass
        self._bm25.pop(name, None)
        return self.client.create_collection(name, embedding_function=None, configuration={"hnsw": {"space": "cosine"}})

    def _collection(self, name: str):
        return self.client.get_collection(name, embedding_function=None)

    def count(self, name: str) -> int:
        try:
            return self._collection(name).count()
        except Exception:
            return 0

    def add(self, name: str, ids, embeddings, documents, metadatas, batch: int = 1000) -> None:
        col = self._collection(name)
        for i in range(0, len(ids), batch):
            col.add(ids=ids[i:i + batch], embeddings=embeddings[i:i + batch],
                    documents=documents[i:i + batch], metadatas=metadatas[i:i + batch])

    def write_manifest(self, data: dict) -> None:
        (self.db_dir / "manifest.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    def manifest(self) -> dict:
        path = self.db_dir / "manifest.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    # -- retrieval ------------------------------------------------------------------------------
    def query(self, name: str, embedding: list[float], k: int, where: dict | None = None,
              include_documents: bool = True) -> list[dict]:
        include = ["metadatas", "distances"]
        if include_documents:
            include.append("documents")
        res = self._collection(name).query(query_embeddings=[embedding], n_results=k, where=where,
                                           include=include)
        documents = res.get("documents")
        if not documents or documents[0] is None:
            documents = [[None] * len(res["ids"][0])]
        return [_hit(i, d, m, 1.0 - dist)
                for i, d, m, dist in zip(res["ids"][0], documents[0],
                                         res["metadatas"][0], res["distances"][0])]

    def query_many(self, name: str, embeddings: list[list[float]], k: int,
                   where: dict | None = None) -> list[list[dict]]:
        """Run a batch of dense queries in one Chroma request."""
        if not embeddings:
            return []
        res = self._collection(name).query(query_embeddings=embeddings, n_results=k, where=where,
                                           include=["documents", "metadatas", "distances"])
        return [[_hit(i, d, m, 1.0 - dist)
                 for i, d, m, dist in zip(ids, docs, metas, distances)]
                for ids, docs, metas, distances in zip(
                    res["ids"], res["documents"], res["metadatas"], res["distances"])]

    def get(self, name: str, where: dict, limit: int = 5) -> list[dict]:
        res = self._collection(name).get(where=where, limit=limit, include=["documents", "metadatas"])
        return [_hit(i, d, m, 1.0) for i, d, m in zip(res["ids"], res["documents"], res["metadatas"])]

    def bm25(self, name: str, text: str, k: int, where: dict | None = None) -> list[dict]:
        if name not in self._bm25:
            res = self._collection(name).get(include=["documents", "metadatas"])
            corpus = [tokenize(f"{(m or {}).get('title', '')} {d or ''}") for d, m in zip(res["documents"], res["metadatas"])]
            self._bm25[name] = (BM25(corpus), res["ids"], res["documents"], res["metadatas"])
        index, ids, docs, metas = self._bm25[name]
        query = tokenize(text)
        if not query or not index.n:
            return []
        scores = index.scores(query)
        hits = []
        for i in np.argsort(-scores):
            if scores[i] <= 0:
                break
            if _matches(metas[i], where):
                hits.append(_hit(ids[i], docs[i], metas[i], scores[i]))
                if len(hits) >= k:
                    break
        return hits
