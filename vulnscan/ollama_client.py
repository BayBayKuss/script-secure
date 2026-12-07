"""Minimal Ollama HTTP client: chat with structured output + embeddings."""
from __future__ import annotations

import time
from dataclasses import dataclass

import requests


class OllamaError(RuntimeError):
    pass


@dataclass
class ChatResult:
    content: str
    thinking: str
    prompt_tokens: int
    output_tokens: int
    seconds: float
    done_reason: str = ""

    @property
    def tokens_per_s(self) -> float:
        return self.output_tokens / self.seconds if self.seconds else 0.0


def _think_value(model: str, think: bool):
    # gpt-oss only understands reasoning levels, every other thinking model takes a boolean
    if model.startswith("gpt-oss"):
        return "medium" if think else "low"
    return bool(think)


class OllamaClient:
    def __init__(self, host: str = "http://localhost:11434", timeout: float = 900, keep_alive: str = "20m",
                 embed_num_ctx: int = 4096):
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.keep_alive = keep_alive
        self.embed_num_ctx = embed_num_ctx
        self.session = requests.Session()
        self._no_think: set[str] = set()

    @classmethod
    def from_config(cls, cfg: dict) -> "OllamaClient":
        o = cfg["ollama"]
        return cls(o["host"], o["timeout_s"], o["keep_alive"], o.get("embed_num_ctx", 4096))

    def _post(self, path: str, body: dict) -> dict:
        try:
            resp = self.session.post(f"{self.host}{path}", json=body, timeout=self.timeout)
        except requests.ConnectionError as exc:
            raise OllamaError(f"Ollama is not reachable at {self.host} - is it running?") from exc
        except requests.Timeout as exc:
            raise OllamaError(f"{path} timed out after {self.timeout}s") from exc
        if resp.status_code != 200:
            raise OllamaError(f"{path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json()

    def list_models(self) -> list[str]:
        try:
            resp = self.session.get(f"{self.host}/api/tags", timeout=30)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise OllamaError(f"Ollama is not reachable at {self.host}: {exc}") from exc
        return [m["name"] for m in resp.json().get("models", [])]

    def has_model(self, name: str) -> bool:
        names = set(self.list_models())
        return name in names or (":" not in name and f"{name}:latest" in names)

    def embed(self, model: str, texts: list[str], batch_size: int = 32) -> list[list[float]]:
        vectors: list[list[float]] = []
        for i in range(0, len(texts), batch_size):
            data = self._post("/api/embed", {
                "model": model,
                "input": texts[i:i + batch_size],
                "truncate": True,
                "keep_alive": self.keep_alive,
                # a small context keeps the embedding model at ~1 GB VRAM next to the LLM (default ctx: ~4 GB)
                "options": {"num_ctx": self.embed_num_ctx},
            })
            vectors.extend(data["embeddings"])
        return vectors

    def chat(self, model: str, messages: list[dict], *, schema: dict | None = None,
             think: bool = True, options: dict | None = None) -> ChatResult:
        body = {
            "model": model,
            "messages": messages,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": options or {},
        }
        if schema is not None:
            body["format"] = schema
        if model not in self._no_think:
            # always explicit: omitting "think" lets thinking models fall back to their own default (on)
            body["think"] = _think_value(model, think)
        start = time.time()
        try:
            data = self._post("/api/chat", body)
        except OllamaError as exc:
            if "think" in body and "thinking" in str(exc):
                self._no_think.add(model)
                body.pop("think")
                data = self._post("/api/chat", body)
            else:
                raise
        msg = data.get("message", {})
        return ChatResult(
            content=msg.get("content", "") or "",
            thinking=msg.get("thinking", "") or "",
            prompt_tokens=data.get("prompt_eval_count", 0) or 0,
            output_tokens=data.get("eval_count", 0) or 0,
            seconds=time.time() - start,
            done_reason=data.get("done_reason", "") or "",
        )
