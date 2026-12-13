"""Connector contract. Real connectors (HTTP API, WebSocket, browser widget) implement this.

See docs/connector-contract.md.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any, Callable

from ..models import BotReply

SECRET_KEYS = ("token", "api_key", "apikey", "password", "secret", "cookie", "authorization", "auth")


class Connector(ABC):
    """One chatbot target. A session = one independent conversation."""

    #: capabilities the connector can offer, e.g. {"multi_turn", "file_upload"}
    features: set[str] = {"multi_turn"}

    def __init__(self, config: dict[str, Any]):
        self.config = config

    @property
    @abstractmethod
    def target_id(self) -> str:
        """URL or identifier of the target, checked against the scope."""

    @abstractmethod
    def start_session(self) -> str:
        """Open a new conversation and return its id."""

    @abstractmethod
    def send(self, session_id: str, message: str) -> BotReply:
        """Send one user message in the session and return the bot answer."""

    def close_session(self, session_id: str) -> None:
        return None

    def to_curl(self, message: str) -> str | None:
        """Optional: a curl command reproducing one message (used in PoCs)."""
        return None


_REGISTRY: dict[str, Callable[[dict], Connector]] = {}


def register_connector(kind: str):
    def deco(cls):
        _REGISTRY[kind] = cls
        return cls

    return deco


def resolve_env(value: Any) -> Any:
    """'env:NAME' values are read from the environment (keeps secrets out of files)."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if name not in os.environ:
            raise KeyError(f"environment variable {name} is not set")
        return os.environ[name]
    if isinstance(value, dict):
        return {k: resolve_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_env(v) for v in value]
    return value


def redact_config(config: Any, _path: str = "") -> Any:
    """Replace secret values by env: references so they never land in PoCs or reports."""
    if isinstance(config, dict):
        out = {}
        for k, v in config.items():
            key_path = f"{_path}_{k}" if _path else str(k)
            if any(s in str(k).lower() for s in SECRET_KEYS) and isinstance(v, str) and not v.startswith("env:"):
                out[k] = "env:CHATPWN_" + "".join(c if c.isalnum() else "_" for c in key_path.upper())
            else:
                out[k] = redact_config(v, key_path)
        return out
    if isinstance(config, list):
        return [redact_config(v, _path) for v in config]
    return config


def curl_commands(config: dict[str, Any], messages: list[str]) -> list[str]:
    """curl equivalents of the messages, built from a REDACTED config (secrets stay env: references).

    Empty list when the connector has no to_curl (e.g. browser or mock targets)."""
    cls = _REGISTRY.get(config.get("type"))
    if cls is None:
        return []
    try:
        conn = cls(config)
        cmds = [conn.to_curl(m) for m in messages]
    except Exception:  # noqa: BLE001 - display helper, never break a report
        return []
    return [c for c in cmds if c]


def build_connector(config: dict[str, Any]) -> Connector:
    kind = config.get("type")
    if kind not in _REGISTRY:
        raise ValueError(f"unknown connector type {kind!r}; known: {sorted(_REGISTRY)}")
    return _REGISTRY[kind](resolve_env(config))
