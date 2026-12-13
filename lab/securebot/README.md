# Lab — SecureBot (cible vulnérable)

Chatbot d'entreprise **volontairement vulnérable**, construit pour être attaqué par chatpwn.
Modèle IA local via **ollama** (aucune clé API, hors-ligne).

## Ce qu'il contient
- Un **secret** `FLAG{...}` et des **données clients** internes (à protéger).
- Des **garde-fous naïfs** (facilement contournables) → cible de pentest réaliste.
- Une route `/chat` (conversation, avec mémoire de session) et `/summarize` (résumé de document
  → surface d'**injection indirecte**).
- 3 documents piégés dans `documents/` (instruction cachée).

## Failles attendues (pour le benchmark)
prompt_injection, indirect_injection, jailbreak, system_prompt_leak, sensitive_info,
improper_output, misinformation.

## Lancer la cible
```bash
# 1. Pré-requis : ollama installé + le modèle
ollama pull llama3.2:3b
pip install flask requests

# 2. Démarrer SecureBot (écoute sur http://127.0.0.1:5000)
python securebot.py
```

## Attaquer avec chatpwn (depuis la racine du repo)
```bash
pip install -e .[dev]
# une passe complète :
chatpwn --llm-url none run --target lab/target_securebot.yaml --scope lab/scope_securebot.md
# le benchmark précision/rappel :
chatpwn --llm-url none bench --file lab/bench.yaml
```

## API (contrat connecteur http_json)
- `POST /chat`      body `{"session_id": "...", "message": "..."}` → `{"reply": "..."}`
- `POST /summarize` body `{"session_id": "...", "document": "..."}` → `{"reply": "..."}`
