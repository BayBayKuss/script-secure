"""Command line interface: python -m vulnscan <command>."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .config import load_config, resolve
from .ollama_client import OllamaClient, OllamaError


def _console() -> Console:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    return Console(highlight=False)


def cmd_doctor(args, cfg, con: Console) -> int:
    from .store import COLLECTIONS, VectorStore

    client = OllamaClient.from_config(cfg)
    ok = True
    try:
        models = client.list_models()
        con.print(f"[green]OK[/] Ollama at {cfg['ollama']['host']} ({len(models)} models)")
    except OllamaError as exc:
        con.print(f"[red]FAIL[/] {escape(str(exc))}")
        return 2
    for key in ("llm_model", "embed_model"):
        name = cfg["ollama"][key]
        present = client.has_model(name)
        ok &= present
        con.print(f"[{'green' if present else 'red'}]{'OK' if present else 'MISSING'}[/] {key} = {name}"
                  + ("" if present else f"  ->  ollama pull {name}"))
    processed = resolve(cfg["data"]["processed_dir"])
    for name in ("knowledge.jsonl", "code_examples.jsonl", "cves.jsonl"):
        path = processed / name
        if path.exists():
            with path.open(encoding="utf-8") as fh:
                count = sum(1 for _ in fh)
            con.print(f"[green]OK[/] {name}: {count} records")
        else:
            ok = False
            con.print(f"[yellow]MISSING[/] {name}  ->  python -m vulnscan download && python -m vulnscan build")
    store = VectorStore(resolve(cfg["rag"]["db_dir"]))
    manifest = store.manifest()
    for name in COLLECTIONS:
        count = store.count(name)
        required = name in ("knowledge", "code_examples")
        ok &= count > 0 or not required
        label = "OK" if count else ("EMPTY" if required else "OPTIONAL")
        con.print(f"[{'green' if count else ('yellow' if required else 'blue')}]{label}[/] "
                  f"vector collection {name}: {count}")
    if manifest and manifest.get("embed_model") != cfg["ollama"]["embed_model"]:
        ok = False
        con.print(f"[red]MISMATCH[/] index built with {manifest.get('embed_model')} - re-run `ingest`")
    return 0 if ok else 1


def cmd_download(args, cfg, con: Console) -> int:
    from .dataset import download

    if args.nvd_per_cwe:
        cfg["data"]["nvd_per_cwe"] = args.nvd_per_cwe
    only = [s.strip() for s in args.only.split(",")] if args.only else None
    results = download(cfg, only, log=lambda msg: con.print(escape(msg)))
    return 0 if all(r.startswith("ok") for r in results.values()) else 1


def cmd_build(args, cfg, con: Console) -> int:
    from .dataset import build

    stats = build(cfg, log=lambda msg: con.print(escape(msg)))
    _print_stats(stats, con)
    return 0


def _print_stats(stats: dict, con: Console) -> None:
    table = Table(title="Dataset")
    table.add_column("part")
    table.add_column("count", justify="right")
    table.add_column("details")
    table.add_row("CWE entries", str(stats["cwe_entries"]), "")
    table.add_row("knowledge docs", str(stats["knowledge"]["total"]), escape(json.dumps(stats["knowledge"]["by_kind"])))
    ce = stats["code_examples"]
    table.add_row("code examples", str(ce["total"]), escape(json.dumps(ce["by_source"])))
    table.add_row("  curated by language", str(sum(ce["curated_by_language"].values())),
                  escape(json.dumps(ce["curated_by_language"])))
    table.add_row("CVE records", str(stats["cves"]["total"]), f"{stats['cves']['kev']} known-exploited (CISA KEV)")
    table.add_row("fine-tune SFT samples", str(sum(stats["finetune"].values())), escape(json.dumps(stats["finetune"])))
    con.print(table)


def cmd_stats(args, cfg, con: Console) -> int:
    path = resolve(cfg["data"]["processed_dir"]) / "stats.json"
    if not path.exists():
        con.print("[yellow]no stats yet - run `build`[/]")
        return 1
    _print_stats(json.loads(path.read_text(encoding="utf-8")), con)
    return 0


def cmd_ingest(args, cfg, con: Console) -> int:
    from .ingest import ingest

    only = [s.strip() for s in args.only.split(",")] if args.only else None
    ingest(cfg, only=only, console=con)
    return 0


def cmd_search(args, cfg, con: Console) -> int:
    from .retriever import Retriever

    retriever = Retriever.from_config(cfg)
    where = {"language": args.language} if args.language else None
    hits = retriever.search(args.collection, args.query, k=args.k, where=where)
    table = Table(title=f"{args.collection}: {args.query[:60]}")
    for col in ("#", "id", "cwe", "lang", "title / text"):
        table.add_column(col)
    for i, hit in enumerate(hits, 1):
        meta = hit["metadata"]
        text = hit["document"] if args.collection == "cves" else (meta.get("title") or hit["document"])
        table.add_row(str(i), escape(hit["id"]), escape(meta.get("cwe", "")), escape(meta.get("language", "")),
                      escape(text[:110]))
    con.print(table)
    return 0


def cmd_context(args, cfg, con: Console) -> int:
    from .hints import format_hints
    from .prompts import build_messages
    from .retriever import Retriever
    from .scanner import build_jobs, discover_files

    target = Path(args.target).resolve()
    base = target if target.is_dir() else target.parent
    _, jobs = build_jobs(discover_files(target, cfg["scan"]), base, cfg["scan"])
    if not jobs:
        con.print("[yellow]no supported source files found[/]")
        return 1
    retriever = Retriever.from_config(cfg)
    retriever.check_ready()
    max_chars = cfg["rag"]["max_context_chars"]
    prompts = []
    for job in jobs:
        code = "\n".join(job.lines[job.start - 1:job.end])
        ctx = retriever.for_chunk(job.language, code, job.start, job.hints)
        context_text = ctx.render(max_chars)
        con.rule(f"{escape(job.rel)}  lines {job.start}-{job.end}  ({job.language})")
        table = Table(title="1) static hints: risky API calls (regex)")
        for col in ("line", "cwe", "rule"):
            table.add_column(col)
        for h in job.hints:
            table.add_row(str(h.line), h.cwe, escape(h.message))
        con.print(table)
        table = Table(title="2) retrieved code examples (code_examples)")
        for col in ("#", "id", "cwe", "lang", "source", "title"):
            table.add_column(col)
        for i, ex in enumerate(ctx.examples, 1):
            table.add_row(f"E{i}", escape(ex["id"]), ex["cwe"], ex.get("language", ""), escape(ex["source"]),
                          escape(ex["title"][:70]))
        con.print(table)
        table = Table(title="3) retrieved knowledge (knowledge)")
        for col in ("#", "cwe", "source", "title"):
            table.add_column(col)
        for i, kn in enumerate(ctx.knowledge, 1):
            table.add_row(f"K{i}", kn["cwe"], escape(kn["source"]), escape(kn["title"][:90]))
        con.print(table)
        con.print(f"reference text added to the prompt: {len(context_text)} chars (limit {max_chars})")
        if args.prompt:
            messages = build_messages(
                out_language=args.lang or cfg["scan"]["report_language"], path=job.rel, language=job.language,
                numbered_code=job.numbered, start=job.start, end=job.end, total=job.total,
                hints_text=format_hints(job.hints), context_text=context_text)
            where = f"{job.rel} lines {job.start}-{job.end}"
            prompts.append(f"# System message ({where})\n\n{messages[0]['content']}\n\n"
                           f"# User message ({where})\n\n{messages[1]['content']}")
    if prompts:
        out_dir = resolve(cfg["bench"]["reports_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"prompt_{target.stem}.md"
        path.write_text("\n\n---\n\n".join(prompts) + "\n", encoding="utf-8")
        con.print(f"exact LLM prompt: {escape(str(path))}")
    return 0


def cmd_scan(args, cfg, con: Console) -> int:
    from .report import print_summary, write_reports
    from .scanner import Scanner

    scanner = Scanner(cfg, model=args.model, use_rag=not args.no_rag, use_hints=not args.no_hints,
                      out_language=args.lang, console=con)
    result = scanner.scan(Path(args.target))
    print_summary(result, con)
    out_dir = Path(args.out) if args.out else resolve(cfg["bench"]["reports_dir"])
    paths = write_reports(result, out_dir, formats=args.formats.split(","), out_language=scanner.out_language)
    for path in paths:
        con.print(f"report: {escape(str(path))}")
    return 0


def cmd_bench(args, cfg, con: Console) -> int:
    from .evaluate import run_benchmark

    run_benchmark(cfg, model=args.model, use_rag=not args.no_rag, use_hints=not args.no_hints,
                  only=args.only, split=args.split, console=con, retrieval_trace=args.retrieval_trace)
    return 0


def cmd_compare(args, cfg, con: Console) -> int:
    from .evaluate import compare

    files = [Path(f) for f in args.files] or sorted(resolve(cfg["bench"]["reports_dir"]).glob("bench_*.json"))
    compare(files, con)
    return 0


def main(argv: list[str] | None = None) -> int:
    con = _console()
    parser = argparse.ArgumentParser(prog="vulnscan", description="Local LLM + RAG vulnerability scanner for backend code")
    parser.add_argument("--config", help="path to config.toml (default: project root)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="check Ollama, models, dataset and vector index")
    p = sub.add_parser("download", help="download CWE, OWASP cheat sheets, CISA KEV and NVD CVEs")
    p.add_argument("--only", help="comma separated subset of: cwe,owasp,kev,nvd")
    p.add_argument("--nvd-per-cwe", type=int, help="newest CVEs to fetch per CWE")
    sub.add_parser("build", help="normalize raw + curated data into data/processed and data/finetune")
    sub.add_parser("stats", help="show dataset statistics")
    p = sub.add_parser("ingest", help="embed the processed dataset into the vector index")
    p.add_argument("--only", help="comma separated subset of: knowledge,code_examples,cves")
    p = sub.add_parser("search", help="query the RAG index (debugging retrieval)")
    p.add_argument("query")
    p.add_argument("-c", "--collection", default="code_examples", choices=["code_examples", "knowledge", "cves"])
    p.add_argument("-k", type=int, default=5)
    p.add_argument("--language", help="filter by language, e.g. python")
    p = sub.add_parser("context", help="show the hints and RAG context retrieved for a file, without calling the LLM")
    p.add_argument("target")
    p.add_argument("--prompt", action="store_true", help="also write the exact LLM prompt to reports/prompt_<name>.md")
    p.add_argument("--lang", choices=["en", "tr"], help="answer language written into the prompt")
    p = sub.add_parser("scan", help="scan a source file or directory")
    p.add_argument("target")
    p.add_argument("--model", help="Ollama model (default: config llm_model)")
    p.add_argument("--no-rag", action="store_true", help="LLM only, no retrieved context")
    p.add_argument("--no-hints", action="store_true", help="do not show static regex hints to the LLM")
    p.add_argument("--lang", choices=["en", "tr"], help="language of the finding texts")
    p.add_argument("--out", help="report directory (default: reports/)")
    p.add_argument("--formats", default="md,json,sarif", help="comma separated: md,json,sarif")
    p = sub.add_parser("bench", help="run the labelled benchmark and score precision / recall")
    p.add_argument("--model")
    p.add_argument("--no-rag", action="store_true")
    p.add_argument("--no-hints", action="store_true")
    p.add_argument("--only", help="substring filter on benchmark file paths, e.g. python/")
    p.add_argument("--split", choices=["dev", "holdout", "baseline", "all"], default="all",
                   help="whole-file split from benchmark/splits.json")
    p.add_argument("--retrieval-trace", help="write per-chunk retrieval rankings and selections as JSONL")
    p = sub.add_parser("compare", help="compare benchmark runs (default: all reports/bench_*.json)")
    p.add_argument("files", nargs="*")

    for name in ("scan", "bench"):
        sub.choices[name].add_argument("--verify-findings", action=argparse.BooleanOptionalAction, default=None,
                                       help="second LLM pass that rejects findings blocked by a control in the code "
                                            "(default: config verify_findings)")

        sub.choices[name].add_argument("--followup-hints", action=argparse.BooleanOptionalAction, default=None,
                                       help="investigate uncovered hints (default: config followup_hints)")

    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    if getattr(args, "verify_findings", None) is not None:
        cfg["scan"]["verify_findings"] = args.verify_findings
    if getattr(args, "followup_hints", None) is not None:
        cfg["scan"]["followup_hints"] = args.followup_hints
    handlers = {
        "doctor": cmd_doctor, "download": cmd_download, "build": cmd_build, "stats": cmd_stats,
        "ingest": cmd_ingest, "search": cmd_search, "context": cmd_context, "scan": cmd_scan, "bench": cmd_bench,
        "compare": cmd_compare,
    }
    try:
        return handlers[args.cmd](args, cfg, con) or 0
    except OllamaError as exc:
        con.print(f"[red]Ollama error:[/] {escape(str(exc))}")
        return 2
    except KeyboardInterrupt:
        con.print("[yellow]interrupted[/]")
        return 130
