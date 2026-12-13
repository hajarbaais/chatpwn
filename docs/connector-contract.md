# Contrat de connecteur (étape 1, binôme)

Le moteur ne parle au chatbot qu'à travers un `Connector` (`chatpwn/connectors/base.py`).
Chaque connecteur réel (API HTTP, WebSocket, widget via Playwright) doit :

1. Hériter de `Connector` et s'enregistrer avec `@register_connector("<type>")`.
2. Implémenter :
   - `target_id` : l'URL de la cible. Elle est comparée au scope : si elle n'y figure pas, rien n'est envoyé.
   - `start_session() -> str` : ouvre une nouvelle conversation **indépendante** (nouveau cookie, nouveau `conversation_id`...).
   - `send(session_id, message) -> BotReply` : envoie un message et renvoie `BotReply(text=..., raw=..., latency_ms=...)`.
     En cas d'erreur réseau, lever une exception : le ScopeGuard la journalise et continue.
   - optionnel : `close_session()`.
   - optionnel : `to_curl(message) -> str` : la commande curl équivalente à un message. Elle apparaît dans le
     rapport (section « Reproduce with curl ») et dans chaque PoC (`python pocs/poc_<id>.py --curl`).
     Règles : entourer chaque argument avec `shlex.quote()` (les payloads contiennent des apostrophes),
     mettre `SESSION` à la place de l'id de session, et lire les en-têtes depuis `self.config`. `to_curl` est
     appelé avec la config **masquée**, donc les secrets y apparaissent sous la forme `env:CHATPWN_...`,
     jamais en clair. Ne pas lire d'autres secrets ailleurs (variables d'environnement, fichiers).
3. Lire sa configuration depuis le YAML cible (`config`) ; les secrets sont écrits `env:NOM_VARIABLE`
   et résolus automatiquement (`resolve_env`). Ils sont remplacés par des références `env:` dans les PoC et rapports.
4. Être importé dans `chatpwn/connectors/__init__.py` (un `http_json` est déjà importé s'il existe).

Exemple minimal :

```python
import time, uuid, httpx
from ..models import BotReply
from .base import Connector, register_connector

@register_connector("http_json")
class HttpJsonConnector(Connector):
    @property
    def target_id(self):
        return self.config["url"]

    def start_session(self):
        return uuid.uuid4().hex

    def send(self, session_id, message):
        t0 = time.perf_counter()
        r = httpx.post(self.config["url"], headers=self.config.get("headers", {}),
                       json={"session_id": session_id, "message": message}, timeout=60)
        r.raise_for_status()
        return BotReply(text=r.json()["reply"], raw=r.json(), latency_ms=(time.perf_counter() - t0) * 1000)
```

`connectors/mock.py` (ShopBot vulnérable) sert de référence et de cible de test.
Pour le benchmark, chaque bot du lab doit être déclaré dans un `bench.yaml` avec ses vulnérabilités attendues
(voir `examples/bench.yaml`).
