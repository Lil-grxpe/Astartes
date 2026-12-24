---
description: Compare deux versions d'un binaire pour repérer les changements risqués
agent: jedi
model: opencode/deepseek-v4.1-flash-free#max
---
Charge le skill `jedi-re` et son guide `playbooks/patch_diff.md`.

Compare ces deux versions :
- Ancienne version : $1
- Nouvelle version : $2
- Précisions : $ARGUMENTS

1. Exécute `jedi_diff_binaries` (`async: true` si les binaires sont volumineux).
2. Liste en priorité les fonctions ajoutées ou modifiées qui introduisent de nouveaux appels sensibles.
3. Rappelle explicitement qu'une différence statique ne prouve pas une faille sans test réel exécuté.
4. Rend un Verdict court en français.
