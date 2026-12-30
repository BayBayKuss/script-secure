# VulnScan: Code Security Scanning with a Local LLM and RAG

## Course and team

- Course: joint project for Script Language and Secure Coding
- Group: 1
- Members:
  - 22118080085 — Muhammed Aksoy
  - 22118080047 — Ömer Furkan Tümkaya
- License: MIT (`LICENSE`)

## Project

VulnScan analyzes source code with a local language model running on Ollama. Its RAG layer indexes CWE and OWASP security sources together with vulnerable/safe code examples. During a scan, it finds the relevant entries and gives them to the model as context. Code is not sent to a cloud-based model.

Supported target languages: Python, JavaScript/TypeScript, Java/Kotlin, PHP, C#, Go and Ruby. The tool reports potentially risky code paths and suggests fixes. A developer should review the results.

## RAG workflow

1. Download the security sources and convert them to a common format (`download`, `build`).
2. Create embeddings for the text chunks and build the local ChromaDB index (`ingest`).
3. Scan a code file: static hints and hybrid search select the relevant context, the local LLM analyzes the code, and the results are written as Markdown, JSON and SARIF reports.
4. Ask the model separately about each line that has a static hint but no finding (can be turned off with `--no-followup-hints`).
5. Ask the model a second question about each finding: does the code contain a control that blocks this flow? A finding is rejected only if the control line quoted by the model really exists in the code. Rejected findings are listed separately in the JSON and Markdown reports. This step can be turned off with `--no-verify-findings`.

RAG does not train the model or change its weights. The indexing and sample scan steps are described in the [Ubuntu/WSL guide](HOW_TO_RAG_UBUNTU_WSL.md) (in Turkish).

## Submission files

- [`rag.zip`](rag.zip): portable project sources
- [`HOW_TO_RAG_UBUNTU_WSL.md`](HOW_TO_RAG_UBUNTU_WSL.md): guide to installation, RAG indexing, search and scanning sample code (in Turkish)
- [Review of 18 suggested fixes](DUZELTME_INCELEMESI.md) (in Turkish) and a [script that tests two of the suggestions with SQLite](scripts/check_demo_fixes.py)

The archive does not include local model files, downloaded datasets or the ChromaDB index. The guide explains how to recreate them.

## Quick start

For the Ubuntu/WSL setup, the Ollama models and a first sample scan, follow the [setup guide](HOW_TO_RAG_UBUNTU_WSL.md). Run the commands below after activating the virtual environment and indexing the `knowledge` and `code_examples` collections with `bge-m3:latest`.

```bash
python -m vulnscan search "untrusted input concatenated into SQL query" -c knowledge
python -m vulnscan context demo/shop_api.py --lang tr --prompt
python -m vulnscan scan demo/shop_api.py --lang tr
```

The first command searches the indexed security knowledge. `context` uses the embedding model to retrieve the context and writes the full message to `reports/prompt_shop_api.md`. This step does not call the code model. `scan` runs the local LLM analysis and writes reports to `reports/`. `--lang tr` gives Turkish results; leave it out for English. The unlabelled `demo/shop_api.py` is only meant for source code review. Do not run that file.

## Tests

Run the tests that do not need an Ollama model from the project root:

```bash
python -m unittest discover -s tests
```

See the [benchmark protocol](BENCHMARK_PROTOCOL.md) (in Turkish) for the scope of the multi-language benchmark, the dev/holdout split, label validation and the commands for repeatable model runs. The benchmark covers five CWE families in the nine target languages. The protocol explains the test depth and the number of cases.

**Final result.** On 40 files that were not used for tuning (20 vulnerable, 20 safe; 4 languages, 5 CWEs):

| Run | Precision | Recall | F1 |
|---|---:|---:|---:|
| First final run (`6584587`) | 0.846 | 0.550 | 0.667 |
| Submitted version | 0.706 | 0.600 | 0.649 |

The tool misses nearly half of the vulnerabilities and does not replace human review. Details and limits are in the [protocol](BENCHMARK_PROTOCOL.md).

**Measurement note.** Do not use the old benchmark results: in those runs, the file names gave away the expected answer. `bench` now sends neutral names to the model. `compare` only compares `neutral-v1` reports.

## License and data sources

The project is MIT licensed. CWE, OWASP and other external sources have their own license and attribution terms, which also apply. Downloaded sources and the generated index stay in the local installation and are not added to the submission archive.
