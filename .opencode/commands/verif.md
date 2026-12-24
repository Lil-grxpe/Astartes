---
description: Vérifie qu'un correctif élimine réellement une faille avant/après
agent: jedi
model: opencode/deepseek-v4.1-flash-free#max
---
Charge le skill `jedi-re` et son guide `playbooks/report.md`.

Vérifie le correctif : $ARGUMENTS

1. Utilise `jedi_audit_and_verify` (`action: "verify_patch"`) pour confirmer que le problème se produit avant correctif et disparaît après.
2. Si le correctif est validé, enregistre uniquement les anomalies prouvées via `jedi_save_report` (avec `evidenceId` et extrait exact).
3. Rend un Verdict clair en français : Corrigé / Non corrigé / Inconclusif + limites éventuelles.
