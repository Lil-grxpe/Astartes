---
description: Lance une campagne bornée de recherche de plantages sur une cible
agent: jedi
model: opencode/deepseek-v4.1-flash-free#high
---
Charge le skill `jedi-re` et son guide `playbooks/harness_fuzz.md`.

Cible à tester : $1 (fonction optionnelle : $2 — consignes : $ARGUMENTS).

1. Détecte les outils disponibles avec `jedi_fuzz(detect)`.
2. Génère un harness si besoin, puis lance une campagne bornée (`source_greybox`, `afl` ou `libfuzzer` selon ce qui est disponible, `async: true` si long).
3. Si une condition simple bloque la progression, utilise `jedi_symbolic_and_pwn(sym_seed)`.
4. Conserve le `evidenceId` exact et rend un Verdict concis en français avec les entrées qui provoquent un problème.
