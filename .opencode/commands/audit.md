---
description: Audit ciblé d'un fichier source dans le bac à sable isolé
agent: jedi
---
Charge le skill `jedi-re` et les guides pertinents (`playbooks/xrefs.md`, `playbooks/exploit_poc.md`, `playbooks/report.md`).

Audite la cible : $1 (fonction cible optionnelle : $2 — contexte complet : $ARGUMENTS).

1. Inspecte d'abord le fichier avec `jedi_inspect_source`.
2. Lance un audit complet hors-ligne via `jedi_audit_and_verify` (`action: "audit"`, `offlineOnly: true`, `async: true` si le fichier est gros).
3. Vérifie que chaque anomalie annoncée repose sur une preuve réelle (`evidenceId` + extrait exact).
4. Si une faille est prouvée, propose de l'enregistrer avec `jedi_save_report`.
5. Rend le Verdict court en français.
