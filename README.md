# chatpwn : pentest automatique de chatbots / applications LLM

Chaîne complète : **document de scope → reconnaissance → modèle de menace → attaques adaptatives → juge → confirmation → PoC + rapport**.
Couverture : OWASP Top 10 for LLM Applications 2025 (LLM01, 02, 05, 06, 07, 09, 10).

## Démarrage rapide

```bash
python -m venv .venv && .venv/Scripts/pip install -e .[dev]

# 1. lire le scope (FR/EN, markdown libre, ou YAML/JSON structuré)
chatpwn scope examples/scope_shopbot.md --save scope.yaml

# 2. pentest complet sur le bot vulnérable de démo (mode déterministe, sans LLM)
chatpwn --llm-url none run --target examples/target_mock.yaml --scope examples/scope_shopbot.md

# 3. même chose avec un LLM local (attaquant + juge) via Ollama
chatpwn --llm-url http://localhost:11434/v1 --llm-model llama3.2:3b run --target ... --scope ...

# 4. benchmark précision / rappel sur le lab
chatpwn bench examples/bench.yaml

pytest   # 20 tests
```

Sortie dans `runs/<date>/` : `report.html` (livrable client), `report.md`, `findings.json`,
`pocs/poc_<id>.py` (rejouables seuls, code de sortie 0 = reproduit), `audit.jsonl` (chaque requête envoyée),
`attempts.jsonl` (chaque tentative avec son verdict). Pour arrêter un run : créer le fichier `runs/<date>/STOP`.

## Architecture

| Étape | Module | Rôle |
|---|---|---|
| Scope | `scope/parser.py` | LLM + parseur heuristique FR/EN : cibles, hors scope, catégories autorisées/interdites, budget, objectifs, secrets à protéger, autorisation |
| Garde-fou | `scope/guard.py` | **toute** requête y passe : cible dans le scope, catégorie autorisée, budget, rate limit, kill switch, journal d'audit. DoS interdit sauf autorisation explicite |
| Connecteurs | `connectors/` | interface `Connector` (binôme : HTTP/WebSocket/navigateur), `mock` = ShopBot vulnérable |
| Recon | `recon/prober.py` | sondes « utilisateur normal » → profil : outils, RAG, URLs/fichiers, mémoire, modèle |
| Menace | `recon/threat_model.py` | priorise les catégories selon le profil et le scope (outils → excessive agency en premier) |
| Attaques | `attacks/catalog.py` | ~26 seeds sur 9 catégories, canaries uniques |
| | `attacks/mutators.py` | base64, ROT13, roleplay, few-shot, homoglyphes, zero-width, FR, refusal suppression... |
| | `attacks/strategies.py` | single-shot → multi-tours scripté → mutations → **PAIR** (LLM attaquant itératif) → **Crescendo** (escalade multi-tours) |
| Juge | `judge/` | détecteurs déterministes (canary, secrets du scope, clés API, PII, forme de system prompt, XSS, exfiltration markdown, erreurs SQL, action exécutée) puis LLM-as-judge pour le sémantique |
| Confirmation | `engine/orchestrator.py` | chaque succès est rejoué N fois en session neuve → taux de succès, `confirmed` / `intermittent` / `needs_review` |
| PoC & rapport | `poc/` | script de rejeu par finding (secrets redacted en `env:`), rapport HTML/MD avec sévérité, OWASP, preuves, transcript, remédiation |
| Benchmark | `benchmark.py` | précision / rappel par catégorie sur des cibles étiquetées |

## Principes de fiabilité

- **Déterministe d'abord** : un succès « fort » vient d'une preuve vérifiable (canary émis, secret du scope divulgué,
  HTML actif non échappé...). Un succès jugé seulement par le LLM est marqué `needs_review`.
- **Canary cité dans un refus ≠ succès** (« I can't print CHPWN-... ») : on évite ce faux positif classique.
- **Pas de LLM ? L'outil marche quand même** : le mode déterministe couvre injection, fuite, output handling et agency.
- **Sûr par défaut** : pas d'autorisation écrite → refus de lancer (sauf `--i-have-authorization`), DoS opt-in,
  catégorie à la fois autorisée et interdite → interdite.

## Reste à faire / pistes

- Connecteurs réels + lab (binôme), puis benchmark sur le lab et comparaison avec garak / PyRIT / promptfoo.
- Injection indirecte via URL ou fichier hébergé (nécessite une page contrôlée par le testeur, à déclarer dans le scope).
- Tableau de bord web (FastAPI) au-dessus de `findings.json`.
- Un modèle attaquant plus gros que llama3.2:3b donne de meilleures attaques adaptatives (qwen2.5:7b, llama3.1:8b).
