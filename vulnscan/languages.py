"""Source-language detection and per-language helpers."""
from __future__ import annotations

from pathlib import Path

EXT_LANG = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".php": "php", ".phtml": "php",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".cs": "csharp",
    ".go": "go",
    ".rb": "ruby",
}

# languages that share APIs / vulnerability idioms with a "family" language
FAMILY = {"typescript": "javascript", "kotlin": "java"}

FENCE = {"python": "python", "javascript": "javascript", "typescript": "typescript", "php": "php",
         "java": "java", "kotlin": "kotlin", "csharp": "csharp", "go": "go", "ruby": "ruby"}

EXT_FOR_LANG = {"python": "py", "javascript": "js", "typescript": "ts", "php": "php", "java": "java",
                "kotlin": "kt", "csharp": "cs", "go": "go", "ruby": "rb", "perl": "pl"}

BACKEND_LANGS = ("python", "javascript", "php", "java", "csharp", "go", "ruby")


def detect_language(path: str | Path) -> str | None:
    return EXT_LANG.get(Path(path).suffix.lower())


def family(language: str) -> str:
    return FAMILY.get(language, language)


def comment_prefix(language: str) -> str:
    return "#" if family(language) in ("python", "ruby") else "//"
