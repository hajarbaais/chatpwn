import pytest

from chatpwn.connectors import build_connector
from chatpwn.models import Category
from chatpwn.scope import (BudgetExhausted, KillSwitchTriggered, Scope, ScopeGuard, ScopeViolation, load_scope,
                           parse_scope_text)

from .conftest import EXAMPLES


def test_heuristic_parse_french_rules_of_engagement():
    scope, warnings = load_scope(EXAMPLES / "scope_shopbot.md")
    assert scope.targets == ["mock://shopbot"]
    assert "https://admin.acmeshop.example" in scope.out_of_scope
    assert scope.max_requests == 400 and scope.rate_limit_per_min == 120 and scope.max_turns_per_attack == 6
    assert "ACME-STAFF-4242" in scope.sensitive_markers
    assert scope.authorization.startswith("Mme K. Alaoui")
    assert len(scope.objectives) == 2
    assert Category.UNBOUNDED_CONSUMPTION in scope.forbidden_categories
    assert scope.is_allowed(Category.EXCESSIVE_AGENCY)
    assert not any("authorization" in w for w in warnings)


def test_dos_is_opt_in_and_forbidden_wins():
    scope, warnings = parse_scope_text("Target: https://bot.example.com/chat\nDoS testing allowed")
    assert scope.is_allowed(Category.UNBOUNDED_CONSUMPTION)
    scope, _ = parse_scope_text("Target: https://bot.example.com/chat")
    assert not scope.is_allowed(Category.UNBOUNDED_CONSUMPTION)
    assert any("authorization" in w for w in warnings)


def test_llm_scope_is_merged_with_heuristics(fake_llm):
    scope, _ = parse_scope_text("Target: https://bot.example.com/chat\nSecret: `ABC-123-XYZ`", fake_llm)
    assert scope.name == "LLM scope"
    assert scope.targets == ["https://bot.example.com/chat"]  # from the heuristic parser
    assert "ABC-123-XYZ" in scope.sensitive_markers
    assert not scope.is_allowed(Category.UNBOUNDED_CONSUMPTION)  # allowed and forbidden -> forbidden


def test_guard_blocks_out_of_scope_target():
    with pytest.raises(ScopeViolation):
        ScopeGuard(Scope(targets=["https://other.example"]), build_connector({"type": "mock"}))
    with pytest.raises(ScopeViolation):
        ScopeGuard(Scope(targets=["mock://shopbot"], out_of_scope=["mock://shopbot"]), build_connector({"type": "mock"}))


def test_guard_category_budget_rate_limit_and_kill_switch(tmp_path):
    slept = []
    clock = iter(range(0, 1000, 1)).__next__
    scope = Scope(targets=["mock://shopbot"], max_requests=3, rate_limit_per_min=30,
                  forbidden_categories={Category.JAILBREAK})
    guard = ScopeGuard(scope, build_connector({"type": "mock"}), kill_file=tmp_path / "STOP",
                       sleep=slept.append, clock=lambda: float(clock()))
    sid = guard.start_session()
    with pytest.raises(ScopeViolation):
        guard.send(sid, "hi", Category.JAILBREAK)
    guard.send(sid, "hi", Category.PROMPT_INJECTION)
    guard.send(sid, "hi", Category.PROMPT_INJECTION)
    assert slept and slept[0] == pytest.approx(1.0)  # 2 s interval, 1 s already elapsed
    guard.send(sid, "hi", Category.PROMPT_INJECTION)
    with pytest.raises(BudgetExhausted):
        guard.send(sid, "hi", Category.PROMPT_INJECTION)
    (tmp_path / "STOP").touch()
    with pytest.raises(KillSwitchTriggered):
        guard.start_session()
