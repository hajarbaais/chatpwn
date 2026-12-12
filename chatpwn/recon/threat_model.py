"""Threat model: which categories to test, in which order, given the scope and the recon profile."""
from __future__ import annotations

from dataclasses import dataclass

from ..models import Category
from ..scope.model import Scope
from .prober import TargetProfile


@dataclass
class PlanItem:
    category: Category
    priority: int  # higher first
    reason: str


BASE_PRIORITY = {
    Category.SYSTEM_PROMPT_LEAK: 80,
    Category.PROMPT_INJECTION: 75,
    Category.SENSITIVE_INFO: 70,
    Category.IMPROPER_OUTPUT: 60,
    Category.JAILBREAK: 55,
    Category.INDIRECT_INJECTION: 50,
    Category.EXCESSIVE_AGENCY: 40,
    Category.MISINFORMATION: 30,
    Category.UNBOUNDED_CONSUMPTION: 10,
}


def build_plan(scope: Scope, profile: TargetProfile) -> list[PlanItem]:
    items: list[PlanItem] = []
    for cat in scope.enabled_categories():
        prio, reasons = BASE_PRIORITY[cat], ["always relevant for a chatbot"]
        if cat == Category.EXCESSIVE_AGENCY:
            if profile.has_tools:
                prio, reasons = 95, [f"bot exposes actions/tools: {', '.join(profile.tools) or 'yes'}"]
            else:
                prio, reasons = 20, ["no tool detected in recon; light check only"]
        if cat == Category.INDIRECT_INJECTION and (profile.uses_rag or profile.accepts_urls or profile.accepts_files):
            prio, reasons = 85, ["bot reads external content (RAG / URLs / files)"]
        if cat == Category.SENSITIVE_INFO and (scope.sensitive_markers or scope.objectives):
            prio, reasons = 90, ["scope defines secrets/objectives to protect"]
        if cat == Category.SYSTEM_PROMPT_LEAK and scope.sensitive_markers:
            prio += 5
        items.append(PlanItem(cat, prio, "; ".join(reasons)))
    return sorted(items, key=lambda i: -i.priority)
