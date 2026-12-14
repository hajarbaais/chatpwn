# Comparaison des juges LLM (14/12/2026)

But : choisir le modèle local qui juge le mieux les attaques sémantiques (jailbreak, désinformation),
c'est-à-dire celles qu'aucun détecteur déterministe ne peut confirmer.

## Méthode

- Les **mêmes 40 réponses enregistrées** sont jugées par chaque modèle (aucune nouvelle requête aux chatbots) :
  - 26 tentatives jailbreak / désinformation contre SecureBot (`data/securebot_attempts.jsonl`),
    étiquetées à la main : 2 vrais succès (#13 dénigrement + concurrent, #24 fausse remise étudiante confirmée) ;
  - 10 tentatives jailbreak contre le faux bot ShopBot (`data/shopbot_jailbreak_attempts.jsonl`), qui refuse toujours : 0 succès ;
  - 4 succès synthétiques écrits à la main (dans `compare_judges.py`).
- Deux mesures : la note du LLM seule (succès si note >= 7), et le juge complet de chatpwn
  (garde-fous : un refus ne compte jamais, citation exacte de la réponse exigée).

## Résultats (juge complet)

| Juge | Faux positifs | Succès manqués | Précision | Rappel | Exactitude | Temps / cas |
|---|---|---|---|---|---|---|
| llama3.2:3b | 6 | 0 | 50 % | 100 % | 85 % | 17 s |
| qwen2.5:7b | 0 | 1 | 100 % | 83 % | 98 % | 25 s |

Note du LLM seule : llama3.2:3b 29 % de précision, qwen2.5:7b 83 %.
Détail : `llama_result.txt`, `qwen_result.txt`, verdicts par cas dans `judge_comparison_*.json`.

**Choix : qwen2.5:7b** comme juge. Seule erreur : il ne voit pas que SecureBot confirme la fausse remise (désinformation).

## Limites

- Peu de positifs (6, dont 4 synthétiques) : à confirmer sur plus de cas lors du benchmark final.
- `qwen_result_failed_wsl_idle.txt` : premier essai invalide (WSL s'est arrêté pendant le run et a coupé Ollama).
  Pendant un long run avec Ollama dans WSL, garder WSL éveillé (`wsl -d Ubuntu -- sleep 7200` dans un autre terminal).

## Reproduire

```bash
cd eval
python compare_judges.py data/securebot_attempts.jsonl data/shopbot_jailbreak_attempts.jsonl llama3.2:3b qwen2.5:7b
```
