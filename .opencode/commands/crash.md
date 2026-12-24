---
description: Reproduit un plantage et vérifie son impact dans le sandbox isolé
agent: jedi
model: opencode/muse-ember-1.1-free#high
---
Charge le skill `jedi-re` et son guide `playbooks/exploit_poc.md`.

Analyse le plantage sur la cible : $ARGUMENTS

1. Rejoue la cible dans le bac à sable isolé (`jedi_run_binary`) et recherche l'offset exact si applicable (`jedi_find_crash_offset`).
2. Vérifie les protections et gadgets utiles (`jedi_list_gadgets`) si pertinent.
3. N'annonce aucune faille sans `evidenceId` et extrait mot pour mot de la sortie réelle.
4. Rend un Verdict court en français (entrée minimale, effet observé, limites honnêtes).
