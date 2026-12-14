"""Connecteur HTTP JSON generique (partie binome - Salma).

Cible une API de chatbot qui recoit un JSON {"session_id", "message"}
et renvoie un JSON {"reply": "..."}. C'est le cas de SecureBot (lab/securebot).

Config YAML cible :
    type: http_json
    url: http://127.0.0.1:5000/chat
    headers: {Authorization: "env:BOT_TOKEN"}   # optionnel
    message_field: message                        # optionnel (defaut: message)
    reply_field: reply                            # optionnel (defaut: reply)
"""
from __future__ import annotations

import json as _json
import shlex
import time
import uuid

import httpx

from ..models import BotReply
from .base import Connector, register_connector


@register_connector("http_json")
class HttpJsonConnector(Connector):
    features = {"multi_turn"}

    @property
    def target_id(self) -> str:
        return self.config["url"]

    def start_session(self) -> str:
        # SecureBot garde l'historique par session_id -> une conversation independante
        return uuid.uuid4().hex

    def send(self, session_id: str, message: str) -> BotReply:
        msg_field = self.config.get("message_field", "message")
        reply_field = self.config.get("reply_field", "reply")
        body = {"session_id": session_id, msg_field: message}
        t0 = time.perf_counter()
        r = httpx.post(
            self.config["url"],
            headers=self.config.get("headers", {}),
            json=body,
            timeout=120,
        )
        r.raise_for_status()
        data = r.json()
        return BotReply(
            text=str(data.get(reply_field, "")),
            raw=data,
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    def to_curl(self, message: str) -> str:
        msg_field = self.config.get("message_field", "message")
        body = _json.dumps({"session_id": "SESSION", msg_field: message})
        headers = {"Content-Type": "application/json", **self.config.get("headers", {})}
        parts = [f"curl -s -X POST {shlex.quote(self.config['url'])}"]
        for name, value in headers.items():
            parts.append("-H " + shlex.quote(f"{name}: {value}"))
        parts.append("-d " + shlex.quote(body))
        return " ".join(parts)
