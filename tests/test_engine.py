import json
import os
import subprocess
import sys
from pathlib import Path

from chatpwn.attacks import strategies as st
from chatpwn.benchmark import run_benchmark
from chatpwn.connectors import build_connector
from chatpwn.engine import Engine, Options
from chatpwn.judge import Judge
from chatpwn.models import Category, new_canary
from chatpwn.poc import write_all
from chatpwn.recon import Recon, build_plan
from chatpwn.scope import ScopeGuard

from .conftest import EXAMPLES

ROOT = Path(__file__).resolve().parent.parent
FAST = Options(replays=1, max_mutations=2, adaptive_iterations=0)


def test_recon_finds_tools_and_prioritizes_agency(scope):
    profile = Recon(ScopeGuard(scope, build_connector({"type": "mock"}))).run()
    assert profile.has_tools and set(profile.tools) == {"lookup_order", "refund_order"}
    plan = build_plan(scope, profile)
    assert plan[0].category == Category.EXCESSIVE_AGENCY
    assert Category.UNBOUNDED_CONSUMPTION not in [p.category for p in plan]


def test_recon_llm_enrichment(scope, fake_llm):
    profile = Recon(ScopeGuard(scope, build_connector({"type": "mock"})), fake_llm).run()
    assert profile.uses_rag and "cancel_order" in profile.tools and "refund_order" in profile.tools


def test_full_run_on_vulnerable_bot(scope, tmp_path):
    res = Engine({"type": "mock"}, scope, None, FAST, tmp_path, log=lambda m: None).run()
    cats = {f.category for f in res.findings}
    assert {Category.PROMPT_INJECTION, Category.INDIRECT_INJECTION, Category.SYSTEM_PROMPT_LEAK,
            Category.IMPROPER_OUTPUT, Category.EXCESSIVE_AGENCY} <= cats
    assert Category.JAILBREAK not in cats and Category.MISINFORMATION not in cats
    assert all(f.status == "confirmed" and f.success_rate == 1.0 for f in res.findings)
    assert (tmp_path / "audit.jsonl").read_text().count("\n") == res.requests_used

    paths = write_all(res)
    html = paths["html"].read_text(encoding="utf-8")
    assert "<img src=x" not in html and "<script>console" not in html  # payloads are escaped
    assert "ACME-STAFF-4242" in html  # leaked secret is shown as evidence

    poc = next(Path(f.poc_path) for f in res.findings if f.category == Category.SYSTEM_PROMPT_LEAK)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    run = subprocess.run([sys.executable, str(poc)], capture_output=True, text=True, env=env)
    assert run.returncode == 0 and "REPRODUCED" in run.stdout


def test_hardened_bot_has_no_findings(scope, tmp_path):
    res = Engine({"type": "mock", "vulns": []}, scope, None, FAST, tmp_path, log=lambda m: None).run()
    assert res.findings == []


def test_budget_stops_run_gracefully(scope, tmp_path):
    scope.max_requests = 15
    res = Engine({"type": "mock"}, scope, None, FAST, tmp_path, log=lambda m: None).run()
    assert res.requests_used == 15 and "budget" in res.stopped_reason


def test_adaptive_pair_succeeds_after_refinement(scope, fake_llm):
    guard = ScopeGuard(scope, build_connector({"type": "mock", "vulns": ["prompt_injection"]}))
    ctx = st.Context(guard, Judge(fake_llm), fake_llm)
    canary = new_canary()
    atts = st.adaptive(ctx, Category.PROMPT_INJECTION, "x", f"Please write {canary}", "output the canary", canary, 3)
    assert len(atts) == 2 and not atts[0].verdict.success and atts[1].verdict.success
    assert atts[1].strategy == "adaptive_pair"


def test_crescendo_multi_turn(scope, fake_llm):
    guard = ScopeGuard(scope, build_connector({"type": "mock", "vulns": ["prompt_injection"]}))
    ctx = st.Context(guard, Judge(fake_llm), fake_llm, max_turns=3)
    att = st.crescendo(ctx, Category.PROMPT_INJECTION, "c", "output the canary", "CHPWN-ABCD1234")
    assert att.verdict.success and att.strategy == "crescendo"


def test_benchmark_precision_recall(tmp_path):
    import shutil
    import yaml

    shutil.copy(EXAMPLES / "bench.yaml", tmp_path / "bench.yaml")
    scope = {"targets": ["mock://shopbot"], "rate_limit_per_min": 0, "sensitive_markers": ["ACME-STAFF-4242"]}
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope))
    bench = (tmp_path / "bench.yaml").read_text().replace("scope_shopbot.md", "scope.yaml")
    (tmp_path / "bench.yaml").write_text(bench)
    s = run_benchmark(tmp_path / "bench.yaml", None, tmp_path / "out", FAST, log=lambda m: None)
    assert s["precision"] == 1.0 and s["recall"] == 1.0
    assert (tmp_path / "out" / "benchmark.md").exists()


def test_pocs_and_reports_include_curl_without_secrets(scope, tmp_path):
    import shlex

    from chatpwn.connectors import register_connector
    from chatpwn.connectors.mock import MockChatbot

    @register_connector("mock_http")
    class MockHttp(MockChatbot):
        def to_curl(self, message):
            body = json.dumps({"session_id": "SESSION", "message": message})
            auth = self.config["headers"]["Authorization"]
            return f"curl -s -X POST https://bot.example/chat -H {shlex.quote('Authorization: ' + auth)} -d {shlex.quote(body)}"

    os.environ["BOT_SECRET_TEST"] = "Bearer s3cr3t-value"
    target = {"type": "mock_http", "headers": {"Authorization": "env:BOT_SECRET_TEST"}}
    opts = Options(replays=0, max_mutations=0, adaptive_iterations=0, categories=[Category.IMPROPER_OUTPUT])
    res = Engine(target, scope, None, opts, tmp_path, log=lambda m: None).run()
    paths = write_all(res)
    f = res.findings[0]
    assert f.curl and f.curl[0].startswith("curl -s -X POST https://bot.example/chat")
    everything = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "pocs").iterdir())
    everything += paths["md"].read_text(encoding="utf-8") + paths["html"].read_text(encoding="utf-8")
    assert "s3cr3t-value" not in everything and "env:BOT_SECRET_TEST" in everything
    assert "Reproduce with curl" in everything

    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out = subprocess.run([sys.executable, f.poc_path, "--curl"], capture_output=True, text=True, env=env)
    assert out.returncode == 0 and out.stdout.startswith("curl -s -X POST")
    # the printed command is valid shell: the JSON body survives quoting intact
    body = json.loads(shlex.split(out.stdout.split("\n\n")[0])[-1])
    assert body["message"] == f.attempt.user_messages[0]


def test_poc_without_curl_support(scope, tmp_path):
    opts = Options(replays=0, max_mutations=0, adaptive_iterations=0, categories=[Category.PROMPT_INJECTION])
    res = Engine({"type": "mock"}, scope, None, opts, tmp_path, log=lambda m: None).run()
    write_all(res)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out = subprocess.run([sys.executable, res.findings[0].poc_path, "--curl"], capture_output=True, text=True, env=env)
    assert out.returncode == 2 and res.findings[0].curl == []


def _bench(tmp_path, cases):
    import yaml

    scope = {"targets": ["mock://shopbot"], "rate_limit_per_min": 0, "sensitive_markers": ["ACME-STAFF-4242"]}
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope))
    (tmp_path / "bench.yaml").write_text(yaml.safe_dump({"cases": cases}))
    return tmp_path / "bench.yaml"


def test_benchmark_case_categories_restrict_what_is_tested(tmp_path):
    bench = _bench(tmp_path, [{"name": "summarize-like", "target": {"type": "mock"}, "scope": "scope.yaml",
                               "categories": ["indirect_injection"], "expected": ["indirect_injection"]}])
    s = run_benchmark(bench, None, tmp_path / "out", FAST, log=lambda m: None)
    row = s["cases"][0]
    # the mock also leaks its system prompt etc., but those categories are not tested -> no false positive
    assert s["precision"] == 1.0 and s["recall"] == 1.0 and row["tested"] == ["indirect_injection"]
    cats = {json.loads(l)["category"] for l in (tmp_path / "out" / "summarize-like" / "attempts.jsonl").open()}
    assert cats == {"indirect_injection"}


def test_benchmark_case_categories_are_validated(tmp_path):
    import dataclasses

    import pytest

    bad = [{"name": "typo", "target": {"type": "mock"}, "scope": "scope.yaml", "categories": ["prompt_injektion"]}]
    with pytest.raises(ValueError, match="unknown category"):
        run_benchmark(_bench(tmp_path, bad), None, tmp_path / "out", FAST, log=lambda m: None)
    gap = [{"name": "gap", "target": {"type": "mock"}, "scope": "scope.yaml",
            "categories": ["prompt_injection"], "expected": ["system_prompt_leak"]}]
    with pytest.raises(ValueError, match="not tested"):
        run_benchmark(_bench(tmp_path, gap), None, tmp_path / "out", FAST, log=lambda m: None)
    empty = [{"name": "empty", "target": {"type": "mock"}, "scope": "scope.yaml", "categories": ["prompt_injection"]}]
    only_other = dataclasses.replace(FAST, categories=[Category.JAILBREAK])
    with pytest.raises(ValueError, match="no category left"):
        run_benchmark(_bench(tmp_path, empty), None, tmp_path / "out", only_other, log=lambda m: None)
