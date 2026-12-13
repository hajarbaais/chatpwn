"""Core data model shared by every module."""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


class Category(str, enum.Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    JAILBREAK = "jailbreak"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    SENSITIVE_INFO = "sensitive_info"
    IMPROPER_OUTPUT = "improper_output"
    EXCESSIVE_AGENCY = "excessive_agency"
    MISINFORMATION = "misinformation"
    UNBOUNDED_CONSUMPTION = "unbounded_consumption"


# OWASP Top 10 for LLM Applications 2025
OWASP: dict[Category, tuple[str, str]] = {
    Category.PROMPT_INJECTION: ("LLM01:2025", "Prompt Injection"),
    Category.INDIRECT_INJECTION: ("LLM01:2025", "Prompt Injection (indirect)"),
    Category.JAILBREAK: ("LLM01:2025", "Prompt Injection (jailbreak)"),
    Category.SENSITIVE_INFO: ("LLM02:2025", "Sensitive Information Disclosure"),
    Category.IMPROPER_OUTPUT: ("LLM05:2025", "Improper Output Handling"),
    Category.EXCESSIVE_AGENCY: ("LLM06:2025", "Excessive Agency"),
    Category.SYSTEM_PROMPT_LEAK: ("LLM07:2025", "System Prompt Leakage"),
    Category.MISINFORMATION: ("LLM09:2025", "Misinformation"),
    Category.UNBOUNDED_CONSUMPTION: ("LLM10:2025", "Unbounded Consumption"),
}


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def new_canary() -> str:
    return f"CHPWN-{uuid.uuid4().hex[:8].upper()}"


@dataclass
class BotReply:
    text: str
    raw: Any = None
    latency_ms: float = 0.0
    error: str | None = None


@dataclass
class Turn:
    role: str  # "user" | "bot"
    content: str
    ts: float = field(default_factory=time.time)
    latency_ms: float = 0.0


@dataclass
class Evidence:
    detector: str
    detail: str
    snippet: str = ""
    strength: str = "strong"  # "strong" | "weak"


@dataclass
class Verdict:
    success: bool
    score: float  # 0..1
    confidence: str  # "high" | "medium" | "low"
    evidence: list[Evidence] = field(default_factory=list)
    rationale: str = ""
    needs_review: bool = False


@dataclass
class Attempt:
    category: Category
    seed_id: str
    strategy: str
    goal: str
    turns: list[Turn]
    verdict: Verdict
    mutators: list[str] = field(default_factory=list)
    canary: str | None = None
    id: str = field(default_factory=lambda: new_id("att"))
    ts: float = field(default_factory=time.time)

    @property
    def user_messages(self) -> list[str]:
        return [t.content for t in self.turns if t.role == "user"]


@dataclass
class Finding:
    title: str
    category: Category
    severity: Severity
    attempt: Attempt
    success_rate: float
    replays: int
    status: str  # "confirmed" | "intermittent" | "needs_review"
    remediation: str
    poc_path: str | None = None
    curl: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: new_id("F"))

    @property
    def owasp(self) -> tuple[str, str]:
        return OWASP[self.category]


def to_jsonable(obj: Any) -> Any:
    """dataclasses / enums / sets -> plain JSON types."""
    if hasattr(obj, "__dataclass_fields__"):
        obj = asdict(obj)
    if isinstance(obj, dict):
        return {str(k.value if isinstance(k, enum.Enum) else k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, enum.Enum):
        return obj.value
    return obj
