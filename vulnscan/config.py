"""Configuration: built-in defaults overridden by config.toml."""
from __future__ import annotations

import copy
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 and earlier
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent

NVD_CWES = [
    "CWE-89", "CWE-78", "CWE-77", "CWE-79", "CWE-22", "CWE-98", "CWE-502", "CWE-918", "CWE-611",
    "CWE-94", "CWE-1336", "CWE-917", "CWE-798", "CWE-327", "CWE-328", "CWE-916", "CWE-330", "CWE-338",
    "CWE-639", "CWE-862", "CWE-863", "CWE-287", "CWE-306", "CWE-347", "CWE-601", "CWE-943", "CWE-1321",
    "CWE-434", "CWE-915", "CWE-352", "CWE-90", "CWE-643", "CWE-295", "CWE-1333", "CWE-362", "CWE-209",
    "CWE-400", "CWE-770", "CWE-117", "CWE-113", "CWE-697", "CWE-942", "CWE-602", "CWE-640",
]

DEFAULTS: dict = {
    "ollama": {
        "host": "http://localhost:11434",
        "llm_model": "gemma4:12b-it-qat",
        "embed_model": "qwen3-embedding:0.6b",
        "embed_num_ctx": 4096,
        "num_ctx": 24576,
        "num_predict": 16000,
        "temperature": None,          # None = the model's recommended default
        "seed": 42,
        "think": True,
        "timeout_s": 900,
        "keep_alive": "20m",
    },
    "rag": {
        "db_dir": "vectordb",
        "top_k_examples": 4,
        "top_k_knowledge": 4,
        "top_k_cves": 3,
        "embedding_cache_size": 512,
        "max_context_chars": 14000,
        "grounding_instructions": "",
        "require_source_for_finding": False,
    },
    "scan": {
        "static_suppression": False,
        "max_chunk_lines": 220,
        "chunk_overlap": 30,
        "max_file_kb": 400,
        "min_confidence": 0.3,
        "followup_hints": False,
        "verify_findings": False,     # second LLM pass that rejects findings blocked by a quoted control
        "report_language": "en",
        "exclude_dirs": [".git", "node_modules", "vendor", "venv", ".venv", "__pycache__",
                         "dist", "build", "target", "bin", "obj", "migrations"],
    },
    "data": {
        "raw_dir": "data/raw",
        "processed_dir": "data/processed",
        "curated_dir": "data/curated",
        "finetune_dir": "data/finetune",
        "nvd_per_cwe": 120,
        "nvd_cwes": NVD_CWES,
    },
    "bench": {
        "src_dir": "benchmark/src",
        "cases_dir": "benchmark/cases",
        "labels": "benchmark/labels.json",
        "line_tolerance": 4,
        "reports_dir": "reports",
    },
}


def _merge(base: dict, override: dict) -> None:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def load_config(path: str | Path | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    cfg_path = Path(path) if path else ROOT / "config.toml"
    if cfg_path.exists():
        with cfg_path.open("rb") as fh:
            _merge(cfg, tomllib.load(fh))
    return cfg


def resolve(path: str | Path) -> Path:
    """Resolve a config path relative to the project root."""
    p = Path(path)
    return p if p.is_absolute() else ROOT / p
