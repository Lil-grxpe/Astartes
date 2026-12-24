---
description: Audit ciblé d'un fichier source dans le bac à sable isolé
agent: jedi
model: opencode/deepseek-v4.1-flash-free#max
---
Charge le skill `jedi-re`, `METHODOLOGY.md` et les guides pertinents (`playbooks/xrefs.md`, `playbooks/exploit_poc.md`, `playbooks/report.md`).

Audite la cible : $1 (fonction cible optionnelle : $2 — contexte complet : $ARGUMENTS).

1. Démarre une session `jedi_triage_session(start)` en méthode A (ou C si la fonction cible est déjà critique), en gardant les vrais noms métier.
2. Inspecte le fichier avec `jedi_inspect_source`, valide le lot via `jedi_triage_session(advance)` puis lance un audit hors-ligne via `jedi_audit_and_verify` (`action: "audit"`, `offlineOnly: true`, `async: true` si le fichier est gros).
3. Lance systématiquement le scan indépendant `jedi_triage_session(sast_scan)` en complément.
4. Si une faille est prouvée (`evidenceId` + extrait exact), propose de l'enregistrer avec `jedi_save_report` (en précisant `method`, `triageSessionId` et `postRagDelta` éventuel en 1 ligne). Sinon, ne clôture « cible saine » via `jedi_triage_session(close_clean)` qu'avec zones couvertes, scan indépendant et 2–3 points sensibles à relire.
5. Rend le Verdict court en français.
