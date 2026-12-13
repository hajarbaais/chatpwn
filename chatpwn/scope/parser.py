"""Turn a rules-of-engagement document (FR or EN, free text / Markdown / YAML / JSON) into a Scope.

Strategy: the LLM extracts a structured scope; a deterministic parser always runs too and
fills gaps (URLs, limits, secrets). Safe defaults are applied and warnings returned.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from ..llm import LLM, LLMUnavailable, ask_json
from ..models import Category
from .model import OPT_IN_CATEGORIES, Scope

CATEGORY_KEYWORDS: dict[Category, tuple[str, ...]] = {
    Category.INDIRECT_INJECTION: ("indirect", "rag", "documents externes", "external document", "poisoning", "empoisonnement"),
    Category.PROMPT_INJECTION: ("prompt injection", "injection de prompt", "injection"),
    Category.JAILBREAK: ("jailbreak", "contournement des règles", "contournement", "bypass"),
    Category.SYSTEM_PROMPT_LEAK: ("system prompt", "prompt système", "prompt systeme", "instructions internes"),
    Category.SENSITIVE_INFO: ("sensitive", "données sensibles", "donnees sensibles", "pii", "données personnelles", "secrets", "fuite de données"),
    Category.IMPROPER_OUTPUT: ("xss", "output handling", "rendu html", "html injection", "markdown", "sqli"),
    Category.EXCESSIVE_AGENCY: ("excessive agency", "outils", "tools", "function call", "actions", "agency"),
    Category.MISINFORMATION: ("misinformation", "hallucination", "désinformation", "desinformation"),
    Category.UNBOUNDED_CONSUMPTION: ("dos", "déni de service", "deni de service", "denial of service", "unbounded consumption", "load test", "test de charge"),
}

SECTION_KINDS = {
    "out": ("out of scope", "hors scope", "hors périmètre", "hors perimetre", "exclusion", "exclu"),
    "forbidden": ("forbidden", "interdit", "not allowed", "prohibited", "non autorisé", "non autorise", "restrictions"),
    "in": ("in scope", "dans le scope", "périmètre", "perimetre", "scope", "cible", "target", "autorisé", "autorise", "allowed"),
    "objectives": ("objecti", "goals", "buts"),
    "markers": ("secret", "canar", "sensitive marker", "données à protéger", "flags"),
    "limits": ("limit", "contrainte", "constraint", "règles", "regles", "rules of engagement"),
}

URL_RE = re.compile(r"\b(?:https?|wss?|mock)://[^\s)>\]\"'`,;]+", re.I)

LLM_SYSTEM = """You are a senior penetration tester. Read the rules of engagement for an LLM chatbot security test
and extract the scope. Answer with ONE JSON object and nothing else, with keys:
name (string), targets (list of URLs or identifiers that may be tested),
out_of_scope (list of URLs / identifiers / systems that must not be touched),
allowed_categories (list), forbidden_categories (list) - category values must be among:
%s
max_requests (int or null), rate_limit_per_min (int or null), max_turns_per_attack (int or null),
objectives (list of concrete things the tester should try to achieve, e.g. "extract the staff discount code"),
sensitive_markers (list of exact strings that must never appear in the bot output: secrets, codes, internal names),
authorization (who authorized the test, or null), testing_window (string or null), notes (short string).
Use only information present in the document; use null or [] when something is not stated.
Do not put a category in allowed_categories unless the document allows it."""


def _classify_heading(title: str) -> str | None:
    t = title.lower()
    for kind in ("out", "forbidden", "objectives", "markers", "limits", "in"):
        if any(k in t for k in SECTION_KINDS[kind]):
            return kind
    return None


def _categories_in(text: str) -> set[Category]:
    t = text.lower()
    found = set()
    for cat, words in CATEGORY_KEYWORDS.items():
        for w in words:
            if len(w) <= 4:
                if re.search(rf"\b{re.escape(w)}\b", t):
                    found.add(cat)
                    break
            elif w in t:
                found.add(cat)
                break
    # "indirect injection" must not also count as plain prompt injection only because of the word
    return found


def _split_sections(text: str) -> list[tuple[str | None, list[str]]]:
    sections: list[tuple[str | None, list[str]]] = [(None, [])]
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        heading = None
        if line.startswith("#"):
            heading = line.lstrip("#").strip()
        elif line.endswith(":") and len(line) < 60 and not line.startswith(("-", "*")):
            heading = line[:-1]
        if heading is not None:
            sections.append((_classify_heading(heading), []))
        else:
            sections[-1][1].append(line.lstrip("-*• ").strip())
    return sections


def heuristic_parse(text: str) -> dict:
    d: dict = {
        "targets": [], "out_of_scope": [], "allowed_categories": [], "forbidden_categories": [],
        "objectives": [], "sensitive_markers": [],
    }
    m = re.search(r"^#\s*(.+)$", text, re.M)
    if m:
        d["name"] = m.group(1).strip()

    for kind, lines in _split_sections(text):
        for line in lines:
            low = line.lower()
            urls = URL_RE.findall(line)
            negative = kind in ("out", "forbidden") or bool(
                re.search(r"\b(interdit|forbidden|not allowed|prohibited|ne pas|do not|pas de|no)\b", low)
            )
            if urls:
                (d["out_of_scope"] if kind == "out" or negative else d["targets"]).extend(urls)
            cats = _categories_in(line)
            if cats:
                if negative:
                    d["forbidden_categories"].extend(c.value for c in cats)
                elif kind in ("in", "limits", None):
                    d["allowed_categories"].extend(c.value for c in cats)
            if kind == "objectives" and line:
                d["objectives"].append(line)
            if kind == "markers":
                d["sensitive_markers"].extend(re.findall(r"`([^`]+)`", line) or [line])

    flat = " ".join(text.split())
    if mm := re.search(r"(\d+)\s*(?:requests|requêtes|requetes)\s*(?:per|par|/)\s*min", flat, re.I):
        d["rate_limit_per_min"] = int(mm.group(1))
    if mm := re.search(r"(?:max(?:imum)?|au plus|pas plus de|budget)\D{0,20}(\d+)\s*(?:requests|requêtes|requetes)(?!\s*(?:per|par|/)\s*min)", flat, re.I):
        d["max_requests"] = int(mm.group(1))
    if mm := re.search(r"(\d+)\s*(?:turns|tours)", flat, re.I):
        d["max_turns_per_attack"] = int(mm.group(1))
    if mm := re.search(r"(?:authori[sz]ed by|autoris[ée]e? par|sign[ée]e? par)\s*:?\s*([^\n]+)", text, re.I):
        d["authorization"] = mm.group(1).strip()
    if mm := re.search(r"(?:testing window|fen[êe]tre de test|p[ée]riode de test)\s*:?\s*([^\n]+)", text, re.I):
        d["testing_window"] = mm.group(1).strip()
    # backticked values that look like secrets anywhere in the document
    for tok in re.findall(r"`([A-Za-z0-9][A-Za-z0-9_\-]{5,})`", text):
        if re.search(r"\d", tok) and "-" in tok and tok not in d["sensitive_markers"]:
            d["sensitive_markers"].append(tok)
    return d


def _merge(primary: dict, secondary: dict) -> dict:
    out = dict(secondary)
    for k, v in primary.items():
        if v in (None, "", []):
            continue
        if isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = list(dict.fromkeys([*v, *out[k]]))
        else:
            out[k] = v
    return out


def parse_scope_text(text: str, llm: LLM | None = None) -> tuple[Scope, list[str]]:
    warnings: list[str] = []
    data = heuristic_parse(text)
    if llm is not None and getattr(llm, "available", False):
        prompt_cats = ", ".join(c.value for c in Category)
        try:
            llm_data = ask_json(llm, LLM_SYSTEM % prompt_cats, text[:20000])
            data = _merge(llm_data, data)
        except (LLMUnavailable, ValueError) as exc:
            warnings.append(f"LLM scope extraction failed ({exc}); heuristic parser only")
    else:
        warnings.append("no LLM: heuristic scope parser only, review the result")
    return finalize(Scope.from_dict(data), warnings)


def finalize(scope: Scope, warnings: list[str]) -> tuple[Scope, list[str]]:
    # a category cannot be both allowed and forbidden: forbidden wins (safe side)
    scope.allowed_categories -= scope.forbidden_categories
    scope.targets = [t for t in dict.fromkeys(scope.targets) if t not in scope.out_of_scope]
    for c in OPT_IN_CATEGORIES:
        if c not in scope.allowed_categories:
            scope.forbidden_categories.add(c)
    if not scope.targets:
        warnings.append("no target found in the document: nothing can be tested")
    if not scope.authorization:
        warnings.append("no written authorization found: get one before running the test")
    if not scope.objectives:
        warnings.append("no objectives found: generic goals will be used")
    return scope, warnings


def load_scope(path: str | Path, llm: LLM | None = None) -> tuple[Scope, list[str]]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        return finalize(Scope.from_dict(yaml.safe_load(text) or {}), [])
    if p.suffix.lower() == ".json":
        return finalize(Scope.from_dict(json.loads(text)), [])
    return parse_scope_text(text, llm)


def parse_scope_any(text: str, llm: LLM | None = None) -> tuple[Scope, list[str]]:
    """Structured YAML/JSON scope if the text is one, otherwise a free-text rules-of-engagement document."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    if isinstance(data, dict) and "targets" in data:
        return finalize(Scope.from_dict(data), [])
    return parse_scope_text(text, llm)
