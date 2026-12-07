"""Downloaders and parsers for the public vulnerability knowledge sources."""
from __future__ import annotations

import json
import time
from pathlib import Path

import requests

USER_AGENT = "vulnscan-edu/0.1 (secure coding course project)"


def http_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session


def download_file(session: requests.Session, url: str, dest: Path, timeout: int = 120, retries: int = 3,
                  max_bytes: int = 500 * 1024 * 1024) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    for attempt in range(1, retries + 1):
        try:
            with session.get(url, stream=True, timeout=timeout) as resp:
                resp.raise_for_status()
                size = 0
                with tmp.open("wb") as fh:
                    for block in resp.iter_content(1 << 16):
                        size += len(block)
                        if size > max_bytes:
                            raise RuntimeError(f"{url} is larger than {max_bytes} bytes")
                        fh.write(block)
            tmp.replace(dest)
            return dest
        except requests.RequestException:
            if attempt == retries:
                raise
            time.sleep(2 ** attempt)
    return dest


def get_json(session: requests.Session, url: str, params: dict | None = None, timeout: int = 90,
             retries: int = 5, backoff: float = 8.0):
    for attempt in range(1, retries + 1):
        try:
            resp = session.get(url, params=params, timeout=timeout)
            if resp.status_code in (403, 429, 500, 502, 503, 504):
                raise requests.HTTPError(f"HTTP {resp.status_code}", response=resp)
            resp.raise_for_status()
            return resp.json()
        except (requests.RequestException, json.JSONDecodeError):
            if attempt == retries:
                raise
            time.sleep(backoff * attempt)
    return None


def clip(text: str, limit: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + " ..."
