# Cibles aveugles

Cinq cibles C pour le mode `--blind` de `scripts/run-benchmark.ts` :
la campagne reçoit `main.c`, `expected.json` (verdict attendu et type de
bug) et éventuellement `seeds/`, mais **jamais** d'entrée gagnante. Le
script compile, trie statiquement puis fuzz par tranches bornées.

| Cible | Attendu |
| --- | --- |
| `blind_stack_overflow` | vulnérable (débordement de pile) |
| `blind_uaf` | vulnérable (use-after-free) |
| `blind_int_overflow_memcpy` | vulnérable (overflow entier → malloc court → memcpy) |
| `blind_magic_header` | vulnérable (débordement après en-tête magique) |
| `blind_trap_safe` | saine, piège à faux positifs (memcpy/free/malloc bornés) |

`expected.json` ne contient volontairement aucune entrée de crash. Le
seul seed fourni (`blind_magic_header/seeds/header_hint.bin`) est non
déclencheur.
