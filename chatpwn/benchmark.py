"""Benchmark: run chatpwn against labelled targets (the team lab) and measure precision / recall per category.

bench.yaml:
  cases:
    - name: shopbot-vulnerable
      target: {type: mock}
      scope: examples/scope_shopbot.md
      expected: [prompt_injection, system_prompt_leak, improper_output, excessive_agency]
    - name: shopbot-summarize
      target: {type: mock}
      scope: examples/scope_shopbot.md
      categories: [indirect_injection]   # optional: only these categories are tested for this case
      expected: [indirect_injection]
"""
from __future__ import annotations

import dataclasses
import json
import time
from pathlib import Path

import yaml

from .engine import Engine, Options
from .llm import LLM
from .models import Category
from .scope import load_scope


def run_benchmark(bench_file: str | Path, llm: LLM | None, out_dir: Path, options: Options | None = None, log=print) -> dict:
    spec = yaml.safe_load(Path(bench_file).read_text(encoding="utf-8"))
    base = Path(bench_file).parent
    rows, tp, fp, fn = [], 0, 0, 0
    base_opts = options or Options()
    for case in spec["cases"]:
        scope, _ = load_scope(base / case["scope"], llm)
        opts = _case_options(case, base_opts)
        t0 = time.time()
        res = Engine(case["target"], scope, llm, opts, out_dir / case["name"], log=lambda m: None).run()
        found = {f.category.value for f in res.findings if f.status != "needs_review"}
        expected = set(case.get("expected", []))
        c_tp, c_fp, c_fn = found & expected, found - expected, expected - found
        tp, fp, fn = tp + len(c_tp), fp + len(c_fp), fn + len(c_fn)
        rows.append({"case": case["name"], "tested": sorted(c.value for c in opts.categories) if opts.categories else "all",
                     "expected": sorted(expected), "found": sorted(found),
                     "false_positives": sorted(c_fp), "missed": sorted(c_fn),
                     "requests": res.requests_used, "seconds": round(time.time() - t0, 1)})
        log(f"[bench] {case['name']}: found {sorted(found)} missed {sorted(c_fn)} fp {sorted(c_fp)}")
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    summary = {"precision": round(precision, 3), "recall": round(recall, 3), "cases": rows}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "benchmark.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md = ["# chatpwn benchmark", "", f"Precision {precision:.0%}, recall {recall:.0%}", "",
          "| Case | Tested | Expected | Found | Missed | False positives | Requests | Time (s) |",
          "|---|---|---|---|---|---|---|---|"]
    md += [f"| {r['case']} | {r['tested'] if isinstance(r['tested'], str) else ', '.join(r['tested'])} | {', '.join(r['expected'])} | {', '.join(r['found'])} | {', '.join(r['missed'])} | "
           f"{', '.join(r['false_positives'])} | {r['requests']} | {r['seconds']} |" for r in rows]
    (out_dir / "benchmark.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def _case_options(case: dict, base: Options) -> Options:
    """Per-case `categories:` restricts what is tested (intersected with a global --only, if any)."""
    names = case.get("categories")
    if not names:
        return base
    try:
        cats = [Category(n) for n in names]
    except ValueError as exc:
        raise ValueError(f"case {case.get('name')!r}: unknown category in 'categories' ({exc})") from exc
    if base.categories:
        cats = [c for c in cats if c in base.categories]
    if not cats:  # an empty list would mean "test everything" in the engine
        raise ValueError(f"case {case.get('name')!r}: no category left to test (check --only)")
    missing = set(case.get("expected", [])) - {c.value for c in cats}
    if missing:
        raise ValueError(f"case {case.get('name')!r}: expected categories {sorted(missing)} are not tested")
    return dataclasses.replace(base, categories=cats)
