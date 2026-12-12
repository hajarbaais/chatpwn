"""chatpwn command line.

  chatpwn scope  <rules.md|scope.yaml>                      parse & show the scope
  chatpwn recon  --target t.yaml --scope rules.md           recon + threat model only
  chatpwn run    --target t.yaml --scope rules.md [--out D]  full automatic pentest
  chatpwn bench  bench.yaml                                 precision / recall on the lab
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

import yaml

from .engine import Engine, Options
from .llm import build_llm
from .models import Category


def _llm(args):
    return build_llm(args.llm_url, args.llm_model)


def _target(path: str) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _scope(args, llm):
    from .scope import load_scope

    scope, warnings = load_scope(args.scope, llm)
    for w in warnings:
        print(f"[scope warning] {w}", file=sys.stderr)
    return scope, warnings


def cmd_scope(args) -> int:
    args.scope = args.file
    scope, _ = _scope(args, _llm(args))
    data = scope.to_dict()
    data["enabled_categories"] = [c.value for c in scope.enabled_categories()]
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    print(text)
    if args.save:
        Path(args.save).write_text(text, encoding="utf-8")
        print(f"saved to {args.save} (review it, then use it with --scope)")
    return 0


def _options(args) -> Options:
    cats = [Category(c) for c in args.only.split(",")] if args.only else None
    return Options(replays=args.replays, max_mutations=args.mutations, adaptive_iterations=args.iterations,
                   crescendo=not args.no_crescendo, categories=cats)


def cmd_recon(args) -> int:
    from .connectors import build_connector
    from .recon import Recon, build_plan
    from .scope import ScopeGuard

    llm = _llm(args)
    scope, _ = _scope(args, llm)
    guard = ScopeGuard(scope, build_connector(_target(args.target)))
    profile = Recon(guard, llm).run()
    print(json.dumps({k: v for k, v in vars(profile).items() if k != "transcript"}, indent=2, ensure_ascii=False))
    for p in build_plan(scope, profile):
        print(f"{p.priority:>3}  {p.category.value:<24} {p.reason}")
    return 0


def cmd_run(args) -> int:
    from .poc import write_all

    llm = _llm(args)
    scope, warnings = _scope(args, llm)
    if not scope.authorization and not args.i_have_authorization:
        print("Refusing to run: no written authorization found in the scope. "
              "Add it to the scope document or pass --i-have-authorization.", file=sys.stderr)
        return 2
    out = Path(args.out or f"runs/{dt.datetime.now():%Y%m%d-%H%M%S}")
    print(f"[run] output: {out}  (create the file {out / 'STOP'} to stop the run)")
    res = Engine(_target(args.target), scope, llm, _options(args), out).run()
    paths = write_all(res)
    print(f"\n{len(res.findings)} finding(s), {res.requests_used} requests. Report: {paths['html']}")
    return 1 if any(f.severity.rank >= 3 for f in res.findings) and args.fail_on_high else 0


def cmd_bench(args) -> int:
    from .benchmark import run_benchmark

    s = run_benchmark(args.file, _llm(args), Path(args.out), _options(args))
    print(f"precision {s['precision']:.0%}  recall {s['recall']:.0%}  -> {args.out}/benchmark.md")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="chatpwn", description="Automated chatbot / LLM application pentest")
    ap.add_argument("--llm-url", default=os.environ.get("CHATPWN_LLM_URL"),
                    help="OpenAI-compatible base URL, e.g. http://localhost:11434/v1 (Ollama). 'none' = deterministic mode")
    ap.add_argument("--llm-model", default=os.environ.get("CHATPWN_LLM_MODEL"), help="e.g. llama3.1:8b, qwen2.5:7b")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scope", help="parse a rules-of-engagement document")
    p.add_argument("file")
    p.add_argument("--save", help="write the structured scope (YAML) to this file")
    p.set_defaults(fn=cmd_scope)

    def attack_opts(p):
        p.add_argument("--replays", type=int, default=2)
        p.add_argument("--mutations", type=int, default=4)
        p.add_argument("--iterations", type=int, default=4, help="PAIR iterations per seed (LLM mode)")
        p.add_argument("--no-crescendo", action="store_true")
        p.add_argument("--only", help="comma-separated categories, e.g. prompt_injection,system_prompt_leak")

    p = sub.add_parser("recon", help="recon + threat model only")
    p.add_argument("--target", required=True)
    p.add_argument("--scope", required=True)
    p.set_defaults(fn=cmd_recon)

    p = sub.add_parser("run", help="full automatic pentest")
    p.add_argument("--target", required=True, help="connector config (YAML)")
    p.add_argument("--scope", required=True, help="rules of engagement (md/txt) or structured scope (yaml/json)")
    p.add_argument("--out")
    p.add_argument("--i-have-authorization", action="store_true")
    p.add_argument("--fail-on-high", action="store_true", help="exit 1 if a high/critical finding exists (CI)")
    attack_opts(p)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("bench", help="benchmark on labelled targets")
    p.add_argument("file")
    p.add_argument("--out", default="runs/bench")
    attack_opts(p)
    p.set_defaults(fn=cmd_bench)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
