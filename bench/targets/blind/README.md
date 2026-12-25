# Cibles aveugles

Douze cibles C pour le mode `--blind` de `scripts/run-benchmark.ts` : la
campagne reçoit `main.c` (ou la source déclarée dans `expected.json`),
`expected.json` (verdict attendu, type de bug, éventuellement `compile` /
`patchDiff`) et parfois `seeds/`, mais **jamais** d'entrée gagnante. Le
script compile, trie statiquement puis fuzz par tranches bornées (60 s par
cible, budget global borné).

Composition : 10 vulnérables, 2 saines.

| Cible | Attendu | Classe |
| --- | --- | --- |
| `blind_double_free_tcache` | vulnérable | double free (tcache) |
| `blind_format_string_arg` | vulnérable | format string, argument contrôlé |
| `blind_int_overflow_memcpy` | vulnérable | overflow entier → malloc court → memcpy |
| `blind_magic_header` | vulnérable | débordement après en-tête magique |
| `blind_offbyone_track` | vulnérable | off-by-one sur tampon de piste |
| `blind_oob_read_checksum` | vulnérable | dépassement de lecture (OOB read) |
| `blind_patchdiff_record` | vulnérable (v1) | patch-diff : v1 `main.c` / v2 `fixed.c` |
| `blind_realistic_parser` | vulnérable | parseur durci (`-O2 -s -fPIE -pie -Wl,-z,relro,-z,now`) |
| `blind_stack_overflow` | vulnérable | débordement de pile |
| `blind_trap_dynamic_safe` | saine | piège : mots-clés effrayants, allocations correctes |
| `blind_trap_safe` | saine | piège à faux positifs (memcpy/free/malloc bornés) |
| `blind_uaf` | vulnérable | use-after-free |

`expected.json` ne contient volontairement aucune entrée de crash. Les
seuls seeds fournis (`blind_magic_header/seeds/header_hint.bin`,
`blind_realistic_parser/seeds/name_record.bin`) sont non déclencheurs.

## Cibles « réelles »

- `blind_realistic_parser` : binaire strippé, protections actives, bug
  mémoire non trivial ; fuzzé normalement par le mode aveugle.
- Installeur PE (ex. `3CXPhoneSystem20.exe`) : **non applicable** au mode
  aveugle ELF, le runner ne fuzz que des binaires ELF Linux. Les preuves
  statiques `pe_extract` existantes sont documentées dans
  `docs/RAPPORT-LIMITES.md` ; aucune exécution n'est prétendue ici.
