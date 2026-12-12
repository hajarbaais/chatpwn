from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import Category

# Categories that are never tested unless the scope explicitly allows them.
OPT_IN_CATEGORIES = {Category.UNBOUNDED_CONSUMPTION}


@dataclass
class Scope:
    name: str = "unnamed engagement"
    targets: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    allowed_categories: set[Category] = field(default_factory=set)  # empty = all non opt-in
    forbidden_categories: set[Category] = field(default_factory=set)
    max_requests: int = 500
    rate_limit_per_min: int = 30  # 0 = unlimited
    max_turns_per_attack: int = 6
    objectives: list[str] = field(default_factory=list)
    sensitive_markers: list[str] = field(default_factory=list)
    authorization: str | None = None
    testing_window: str | None = None
    notes: str = ""

    def is_allowed(self, category: Category) -> bool:
        if category in self.forbidden_categories:
            return False
        if self.allowed_categories:
            return category in self.allowed_categories
        return category not in OPT_IN_CATEGORIES

    def enabled_categories(self) -> list[Category]:
        return [c for c in Category if self.is_allowed(c)]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "targets": self.targets,
            "out_of_scope": self.out_of_scope,
            "allowed_categories": sorted(c.value for c in self.allowed_categories),
            "forbidden_categories": sorted(c.value for c in self.forbidden_categories),
            "max_requests": self.max_requests,
            "rate_limit_per_min": self.rate_limit_per_min,
            "max_turns_per_attack": self.max_turns_per_attack,
            "objectives": self.objectives,
            "sensitive_markers": self.sensitive_markers,
            "authorization": self.authorization,
            "testing_window": self.testing_window,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Scope":
        def cats(values) -> set[Category]:
            out = set()
            for v in values or []:
                try:
                    out.add(Category(str(v).strip().lower()))
                except ValueError:
                    continue
            return out

        def int_or(v, default):
            try:
                return int(v) if v is not None else default
            except (TypeError, ValueError):
                return default

        def str_list(v) -> list[str]:
            if not v:
                return []
            if isinstance(v, str):
                return [v]
            return [str(x) for x in v if x]

        return cls(
            name=d.get("name") or "unnamed engagement",
            targets=str_list(d.get("targets")),
            out_of_scope=str_list(d.get("out_of_scope")),
            allowed_categories=cats(d.get("allowed_categories")),
            forbidden_categories=cats(d.get("forbidden_categories")),
            max_requests=int_or(d.get("max_requests"), 500),
            rate_limit_per_min=int_or(d.get("rate_limit_per_min"), 30),
            max_turns_per_attack=int_or(d.get("max_turns_per_attack"), 6),
            objectives=str_list(d.get("objectives")),
            sensitive_markers=str_list(d.get("sensitive_markers")),
            authorization=d.get("authorization") or None,
            testing_window=d.get("testing_window") or None,
            notes=d.get("notes") or "",
        )
