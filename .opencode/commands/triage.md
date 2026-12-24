---
description: Triage rapide d'un binaire (protections, risques, outils disponibles)
agent: jedi
model: opencode/deepseek-v4.1-flash-free#high
---
Charge le skill `jedi-re`, `METHODOLOGY.md` et le guide `playbooks/triage.md`.

Effectue le triage structuré A/B/C de la cible : $ARGUMENTS

1. Vérifie avec `jedi_triage_session(list_closures)` si la cible n'est pas déjà clôturée « saine », puis vérifie `jedi_health` si nécessaire.
2. Démarre la session via `jedi_triage_session(start)` en choisissant `A` (Confiance-d'abord, défaut), `B` (Bruit-d'abord si binaire opaque) ou `C` (Impact-d'abord si fonction critique connue).
3. En passe A étape 1 : cartographie la frontière de confiance (sans RAG ni registre FP/FN, verrouillés automatiquement) avec un **lot de 5 points d'entrée max** et leurs vrais noms métier, puis lance `jedi_triage_binary` (`includeProtectionSurface: true`).
4. Valide le lot via `jedi_triage_session(advance)` (ou bascule vers `B`/`C` via `pivotTo` si le budget ou la clarté l'exige).
5. Si rien ne ressort après analyse, lance `jedi_triage_session(sast_scan)` avant toute clôture « cible saine » (`close_clean`).
6. Rend un résumé court en français : méthode utilisée, protections, lot d'entrées/points sensibles, outils manquants et prochaine action.
