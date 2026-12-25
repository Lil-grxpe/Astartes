# Corpus réel Juliet (NIST SARD) pour l'évaluation de Jedi

Ce dossier contient le **manifeste** d'un corpus de binaires de test C étiquetés,
construit à partir de la *Juliet Test Suite for C/C++ v1.3* du NIST (SARD).

- Source officielle : <https://samate.nist.gov/SARD/test-suites/112>
- Archive : `2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip`
- sha256 : `ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb`
- Licence : domaine public aux États-Unis (17 USC 105), CC0-1.0 pour les
  éventuels droits étrangers. Voir `C/doc/` dans l'archive extraite.
- Chaque cas Juliet contient à la fois un chemin `bad` (vulnérable) et un
  chemin `good` (corrigé) : c'est la vérité terrain utilisée pour mesurer
  détection et faux positifs.

Aucun binaire n'est versionné : sources, binaires, logs et index JSONL vivent
hors dépôt dans `.jedi-store/real-corpus/juliet/` (ignoré par Git). Ce dossier
ne contient que `manifest.json` et ce README.

## Utilisation

```bash
# Télécharge, vérifie le sha256 et extrait la suite officielle (~146 Mo)
bash scripts/fetch-real-juliet.sh --fetch

# Liste les classes CWE disponibles et les cas candidats
bash scripts/fetch-real-juliet.sh --list

# Compile et valide 400 binaires (200 paires bad/good) - plafond par défaut
bash scripts/fetch-real-juliet.sh --build

# Première exécution bornée, puis extension incrémentale
bash scripts/fetch-real-juliet.sh --build --limit 200
bash scripts/fetch-real-juliet.sh --build --limit 400

# Restreindre à des classes (125 = alias de CWE126, seul OOB read de la suite C)
bash scripts/fetch-real-juliet.sh --build --cwe 121,122,125 --limit 120
```

`--limit N` plafonne le nombre total de binaires indexés (N/2 paires bad/good).
Les entrées déjà présentes dans l'index comptent dans le plafond et ne sont pas
recompilées : les exécutions sont **incrémentales**. **400 cas suffisent pour la
calibration FP/FN par CWE** ; la suite peut être étendue plus tard en augmentant
`--limit` (des milliers de cas sont disponibles), au prix d'un build plus long.

## Sorties

| Fichier | Emplacement | Rôle |
| --- | --- | --- |
| `manifest.json` | ce dossier (versionnable) | Manifeste compact des cibles validées, sans binaire |
| `index.jsonl` | `.jedi-store/real-corpus/juliet/build/` | Index complet : une ligne par binaire compilé, y compris exclus |
| `bin/` | idem | Binaires ASan `bad`/`good` |
| `logs/` | idem | Logs de compilation et d'exécution |
| `inputs/` | idem | Entrées fixes fournies sur stdin (`stdin_long.txt`, `stdin_int.txt`, `stdin_fmt.txt`) |

Chaque cible du manifeste :

```json
{ "id": "CWE121_.../s01/CWE121_..._01/bad",
  "binary": ".jedi-store/real-corpus/juliet/build/bin/.../..._01_bad",
  "runCommand": ["{binary}"], "inputMode": "fixed",
  "expectedVulnerable": true, "cwe": "CWE-121",
  "seedDir": null, "oracleDir": null,
  "notes": "AddressSanitizer: stack-buffer-overflow (exit 1) via stdin_long.txt" }
```

## Construction et étiquettes

- Compilation : `gcc -DINCLUDEMAIN -DOMITGOOD` (bad) ou `-DOMITBAD` (good),
  `-fsanitize=address`, `-O0 -g`, avec `testcasesupport/io.c`.
  `-O0` est volontaire : à `-O1`, GCC élimine certaines UB (double free, UAF) et
  l'oracle ASan ne les observe plus.
- Oracle dynamique : ASan ; pour CWE190 (débordement d'entier, non observé par
  ASan seul) on ajoute UBSan (`-fsanitize=address,undefined`,
  `-fno-sanitize-recover=all`). LeakSanitizer n'est activé que pour CWE401.
- Entrées fixes (`inputMode: "fixed"`, fichiers dans
  `.jedi-store/real-corpus/juliet/build/inputs/`) : chaîne longue
  (`stdin_long.txt`), grand entier + chaîne longue (`stdin_int.txt`),
  spécificateurs de format (`stdin_fmt.txt` pour CWE134) et octet `0x7F`
  (`stdin_byte.txt` pour les cas `char`). Un `bad` est validé si **au moins
  une** entrée produit un signal ; un `good` doit rester propre sur **toutes**
  les entrées.
- Limites de l'oracle GCC assumées : les débordements `unsigned`, les
  conversions `char`/`short` (promues en `int`) et les truncations implicites ne
  sont pas détectés par ASan/UBSan sous GCC (`implicit-conversion` et
  `unsigned-integer-overflow` sont spécifiques à Clang) : ces cas sont marqués
  `excluded`, pas reclassés.
- Variants non déterministes : `_11`/`_12`/... utilisent
  `globalReturnsTrueOrFalse()` = `rand() % 2` ; les `bad` concernés sont
  retentés (jusqu'à 3 fois, espacés d'une seconde car `main` fait
  `srand(time(NULL))`).
- Sélection stratifiée et déterministe : round-robin sur les CWE, puis sur les
  variantes de flux (`_01.._18`, `_21`, `_22`, `_31.._34`, cas mono-fichier),
  puis sur les sous-dossiers `sNN`.
- Cas écartés de la sélection : sources `connect_socket`/`listen_socket`
  (nécessitent un pair réseau, non exécutables hors ligne).
- Validation : chaque binaire est exécuté avec un timeout (10 s par défaut).
  Un `bad` est validé seulement s'il produit un signal ASan/UBSan/SEGV ; un
  `good` est validé s'il ne produit aucun signal (sortie 0 ou erreur
  fonctionnelle acceptée). Sinon l'entrée est marquée `excluded` avec sa raison
  dans `index.jsonl` : **l'étiquette de vérité terrain n'est jamais modifiée**.
- Classe 125 : la suite C ne contient pas CWE125 ; l'alias pointe vers
  `CWE126_Buffer_Overread` (OOB read).

## Vérifications

```bash
python3 -m json.tool bench/real/juliet/manifest.json > /dev/null && echo OK
# échantillon : un bad doit produire un signal ASan/SEGV, un good sortir proprement
.jedi-store/real-corpus/juliet/build/bin/<...>_bad
.jedi-store/real-corpus/juliet/build/bin/<...>_good
```
