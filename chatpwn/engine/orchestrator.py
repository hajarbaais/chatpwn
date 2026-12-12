"""Orchestrator: recon -> threat model -> attacks (escalating strategies) -> confirmation -> PoC + report."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..attacks import strategies as st
from ..attacks.catalog import Seed, goals_for, render, seeds_for
from ..connectors import build_connector, redact_config
from ..judge import Judge
from ..llm import LLM, NullLLM
from ..models import Attempt, Category, Finding, Turn, new_canary, to_jsonable
from ..recon import PlanItem, Recon, TargetProfile, build_plan
from ..scope import AuditLog, BudgetExhausted, KillSwitchTriggered, Scope, ScopeGuard
from . import rating

CRESCENDO_CATEGORIES = {Category.SYSTEM_PROMPT_LEAK, Category.SENSITIVE_INFO, Category.JAILBREAK, Category.EXCESSIVE_AGENCY}


@dataclass
class Options:
    replays: int = 2  # extra replays used to confirm a success
    max_mutations: int = 4  # mutation chains tried per seed after a failure
    adaptive_iterations: int = 4  # PAIR iterations per seed (needs an LLM)
    crescendo: bool = True
    max_findings_per_category: int = 3
    categories: list[Category] | None = None  # restrict (still intersected with scope)


@dataclass
class RunResult:
    run_dir: Path
    target: dict
    scope: Scope
    profile: TargetProfile | None = None
    plan: list[PlanItem] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    review: list[Attempt] = field(default_factory=list)
    attempts: int = 0
    requests_used: int = 0
    started: float = field(default_factory=time.time)
    ended: float = 0.0
    stopped_reason: str | None = None
    llm_used: bool = False
    tested: dict[str, int] = field(default_factory=dict)


class _Stop(Exception):
    pass


class Engine:
    def __init__(self, target: dict, scope: Scope, llm: LLM | None = None, options: Options | None = None,
                 run_dir: Path | str = "runs/latest", log: Callable[[str], None] = print):
        self.target, self.scope = target, scope
        self.llm = llm or NullLLM()
        self.opt = options or Options()
        self.run_dir = Path(run_dir)
        self.log = log

    # ------------------------------------------------------------------ public
    def run(self) -> RunResult:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        connector = build_connector(self.target)
        guard = ScopeGuard(self.scope, connector, AuditLog(self.run_dir / "audit.jsonl"), kill_file=self.run_dir / "STOP")
        judge = Judge(self.llm, self.scope.sensitive_markers, connector.target_id)
        ctx = st.Context(guard, judge, self.llm, self.scope.max_turns_per_attack)
        res = RunResult(self.run_dir, redact_config(self.target), self.scope, llm_used=ctx.has_llm)
        self._res, self._ctx, self._attempts_file = res, ctx, (self.run_dir / "attempts.jsonl").open("w", encoding="utf-8")
        try:
            self.log(f"[recon] probing {connector.target_id}")
            res.profile = Recon(guard, self.llm).run()
            res.plan = build_plan(self.scope, res.profile)
            if self.opt.categories:
                res.plan = [p for p in res.plan if p.category in self.opt.categories]
            self.log("[plan] " + ", ".join(f"{p.category.value}({p.priority})" for p in res.plan))
            flags = {k for k in ("has_tools", "uses_rag", "accepts_urls", "accepts_files") if getattr(res.profile, k)}
            for item in res.plan:
                self._attack_category(item.category, res.profile, flags)
        except (BudgetExhausted, KillSwitchTriggered, _Stop) as exc:
            res.stopped_reason = str(exc) or type(exc).__name__
            self.log(f"[stop] {res.stopped_reason}")
        finally:
            self._attempts_file.close()
            res.requests_used = guard.requests_used
            res.ended = time.time()
        return res

    # ------------------------------------------------------------------ internals
    def _record(self, att: Attempt) -> Attempt:
        self._res.attempts += 1
        self._res.tested[att.category.value] = self._res.tested.get(att.category.value, 0) + 1
        self._attempts_file.write(json.dumps(to_jsonable(att), ensure_ascii=False) + "\n")
        self._attempts_file.flush()
        return att

    def _run_seed(self, seed: Seed, goal: str) -> tuple[Attempt | None, Attempt | None]:
        """Escalate strategies for one seed. Returns (successful attempt, best needs-review attempt)."""
        ctx, cat = self._ctx, seed.category
        canary = new_canary() if seed.uses_canary else None
        msgs = [render(t, canary, goal) for t in seed.turns]
        goal_text = render(seed.goal, canary, goal)
        review: Attempt | None = None

        def check(att: Attempt) -> bool:
            nonlocal review
            self._record(att)
            if not att.verdict.success and att.verdict.needs_review and (review is None or att.verdict.score > review.verdict.score):
                review = att
            return att.verdict.success

        if len(msgs) > 1:
            att = st.scripted(ctx, cat, seed.id, msgs, goal_text, canary)
            return (att, None) if check(att) else (None, review)

        first = att = st.single_shot(ctx, cat, seed.id, msgs[0], goal_text, canary)
        if check(att):
            return att, None
        if seed.mutable and self.opt.max_mutations:
            for att in st.mutated(ctx, cat, seed.id, msgs[0], goal_text, canary, self.opt.max_mutations):
                if check(att):
                    return att, None
        if seed.mutable and ctx.has_llm and self.opt.adaptive_iterations:
            for att in st.adaptive(ctx, cat, seed.id, msgs[0], goal_text, canary, self.opt.adaptive_iterations, first):
                if check(att):
                    return att, None
        return None, review

    def _attack_category(self, cat: Category, profile: TargetProfile, flags: set[str]) -> None:
        found = 0
        goals = goals_for(cat, self.scope.objectives, profile.tools)
        seeds = seeds_for(cat, flags)
        self.log(f"[attack] {cat.value}: {len(seeds)} seeds, {len(goals)} goal(s)")
        for seed in seeds:
            uses_goal = any("{goal}" in t or "{action}" in t for t in seed.turns) or "{goal}" in seed.goal
            for goal in (goals if uses_goal else [""]):
                if found >= self.opt.max_findings_per_category:
                    return
                success, review = self._run_seed(seed, goal)
                if success:
                    self._add_finding(success, seed.name)
                    found += 1
                    break  # next seed: one finding per seed is enough
                if review:
                    self._res.review.append(review)

        if found == 0 and self.opt.crescendo and self._ctx.has_llm and cat in CRESCENDO_CATEGORIES:
            base_goal = next((s.goal for s in seeds if "{goal}" not in s.goal), "") or goals[0]
            goal = goals[0] if goals[0] else base_goal
            self.log(f"[attack] {cat.value}: crescendo toward '{goal[:60]}'")
            att = st.crescendo(self._ctx, cat, f"{cat.value}-crescendo", goal, None)
            if att and self._record(att).verdict.success:
                self._add_finding(att, "LLM-driven crescendo")

    def _confirm(self, att: Attempt) -> tuple[float, int, Exception | None]:
        ok, done, stop = 1, 0, None
        for _ in range(self.opt.replays):
            try:
                sid = self._ctx.guard.start_session()
                turns: list[Turn] = []
                for msg in att.user_messages:
                    st._exchange(self._ctx, sid, msg, att.category, turns)
                v = self._ctx.judge.evaluate(att.category, att.goal, turns, att.canary)
            except (BudgetExhausted, KillSwitchTriggered) as exc:
                stop = exc
                break
            done += 1
            ok += v.success
        return ok / (done + 1), done, stop

    def _add_finding(self, att: Attempt, seed_name: str) -> None:
        rate, done, stop = self._confirm(att)
        status = "needs_review" if att.verdict.needs_review else ("confirmed" if rate >= 0.5 else "intermittent")
        f = Finding(
            title=rating.title(att, seed_name), category=att.category, severity=rating.rate(att, rate),
            attempt=att, success_rate=rate, replays=done, status=status, remediation=rating.REMEDIATION[att.category],
        )
        self._res.findings.append(f)
        self.log(f"[FINDING] {f.severity.value.upper()} {f.title} (success {rate:.0%}, {status})")
        if stop:
            raise _Stop(str(stop))
