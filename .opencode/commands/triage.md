---
description: Triage rapide d'un binaire (protections, risques, outils disponibles)
agent: jedi
---
Charge le skill `jedi-re` et son guide `playbooks/triage.md`.

Effectue le triage initial de la cible : $ARGUMENTS

1. Vérifie d'abord l'état de l'environnement avec `jedi_health` si nécessaire.
2. Analyse la cible avec `jedi_triage_binary` (avec `includeProtectionSurface: true`).
3. Si l'analyse lourde nécessite un outil absent localement, vérifie les workers Docker via `jedi_worker(list)`.
4. Rend un résumé court en français : protections, points sensibles, outils manquants et meilleure prochaine action.
