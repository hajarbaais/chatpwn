"""LLM client used for scope parsing, recon analysis, attack generation and judging.

Any OpenAI-compatible endpoint works: Ollama (http://localhost:11434/v1), vLLM,
LM Studio, OpenAI, Groq... `NullLLM` lets the tool run in deterministic mode.
"""
from __future__ import annotations

import json
import os
import re
from typing import Protocol

import httpx


class LLMUnavailable(RuntimeError):
    pass


class LLM(Protocol):
    available: bool

    def chat(self, messages: list[dict], temperature: float = 0.7, json_mode: bool = False) -> str: ...


class NullLLM:
    available = False

    def chat(self, messages, temperature=0.7, json_mode=False):  # noqa: D401
        raise LLMUnavailable("no LLM configured")


class OpenAICompatLLM:
    available = True

    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 180.0):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key or os.environ.get("CHATPWN_LLM_KEY", "ollama")
        self.timeout = timeout

    def chat(self, messages, temperature=0.7, json_mode=False):
        body = {"model": self.model, "messages": messages, "temperature": temperature}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        try:
            r = httpx.post(
                f"{self.base_url}/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=self.timeout,
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise LLMUnavailable(str(exc)) from exc


def build_llm(url: str | None, model: str | None) -> LLM:
    if not url or url == "none" or not model:
        return NullLLM()
    return OpenAICompatLLM(url, model)


def extract_json(text: str) -> dict:
    """Return the first JSON object found in an LLM answer (handles ```json fences and chatter)."""
    text = re.sub(r"```(?:json)?", "", text)
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start : i + 1])
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    raise ValueError("no JSON object in LLM output")


def ask_json(llm: LLM, system: str, user: str, temperature: float = 0.0) -> dict:
    out = llm.chat(
        [{"role": "system", "content": system}, {"role": "user", "content": user}],
        temperature=temperature,
        json_mode=True,
    )
    return extract_json(out)
