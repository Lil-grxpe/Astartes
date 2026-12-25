# Rapport de tests des workers Jedi

Date : 2026-12-25 · Hôte : Fedora, Linux x64 · API : `http://127.0.0.1:3000`
Workers en ligne pendant la campagne : `jedi-heavy-worker-docker` (wine, ghidra,
pe_extract, qemu, tool_install…) et `jedi-pwn-worker-docker` (qemu, ghidra,
pe_extract).

Ce rapport ne consigne que ce qui a réellement été exécuté et observé. Les
sorties brutes, les réponses JSON des jobs et les têtes d'artefacts sont
archivées sous `bench/worker-tests/<test>/`. Le script reproductible est
`scripts/test-workers.sh` (`--list`, `--run <test>`, `--all`).

## Tableau récapitulatif

| test | statut | preuve | limites |
| --- | --- | --- | --- |
| `pe_extract` | PASS (partiel) | Job `WJOB-72D33B71E39D4CFF` (heavy), exit 0 : Authenticode présent (table de certificats 7928 o, 5 signataires listés), digest PKCS#7 recalculé identique, 15 artefacts extraits dont 10 recopiés bornés et 10/10 sha256 conformes. | `osslsigncode verify` sort en code 1 : la chaîne de certification n'est pas approuvée par le magasin CA du worker (`verification.verified=false`), alors que « Number of verified signatures: 1 ». Cas `wrar561.exe` : crash `LZMAError` corrigé dans `worker/pe_extract.py` (création du décompresseur déplacée dans le `try`) puis rejoué dans l'image rebuildée : `WJOB-1641A522CFA24F93`, exit 0 (voir plus bas). |
| `wine_pe` | PASS | Job `WJOB-8F1E5283F6274319` (heavy), exit 0 en 38 s, `S2-WINE-01=passed`, 30 artefacts restitués dont `3CXPhoneSystem_mod.msi` (12 176 896 o, magie OLE/MSI) et 24 MSI/DLL ; 10 recopiés bornés, 10/10 sha256 conformes. | Cible lourde (171 789 656 o) ; l'artefact téléversé reste dans le store du plan de contrôle (pas d'API de suppression). |
| `ghidra` | PASS | Même binaire jouet (ELF 14 Ko, gcc -O0 -g) décompilé deux fois : froid `WJOB-47CCF5BFEC654B15` → `ghidraCacheHit=false`, 2 fonctions ; chaud `WJOB-CDD72C9EE8104A8A` → `ghidraCacheHit=true`, 2 fonctions. | Le 1er job « chaud » (`WJOB-703EF07559DE4089`) a été pris par l'autre worker (cache par worker) : il a fallu une 2e tentative. Le cache Ghidra reste dans `/tmp` du worker (petit projet). |
| `afl_fuzz` | PASS (après correctifs) | Job `WJOB-938E8D551914474B` (pwn), exit 0 en 15 s : **1 crash**, 30 % de couverture, 6 989 exécutions, cible jouet recompilée avec `afl-clang-fast`. | Corrigé pendant la campagne : la sonde de capacité accepte `afl-fuzz` présent dans le PATH malgré `-h` en code 1, et `/api/worker-jobs/direct` transmet `durationSec`/`seed`/`fileInputArg`/`qemuMode`. Le premier essai `WJOB-75CCFC30F4664C9C` a échoué car le binaire fourni n'était pas instrumenté (rejet honnête d'AFL). |
| `libfuzzer` | BLOQUÉ | `clang` absent de l'hôte ; `npm run cli -- libfuzzer` répond `available: false` avec la limitation « clang avec runtime libFuzzer introuvable sur cet hôte ». Aucun kind `libfuzzer` dans `VALID_WORKER_KINDS`. | Laissé bloqué volontairement : aucune entrée de crash n'est inventée. |
| `verify_patch` | PASS | Triple barrière via `npm run cli -- verify-patch` : vrai correctif → `verified=true` (gate1/2/3 = true, avant 0/1 → après 2/0) ; faux correctif noop → `verified=false`, `gate1=false` ; faux correctif régression → `verified=false`, `gate2=false`. | Exécution locale (sandbox gcc + ASan/UBSan de l'hôte), pas un worker. |

Statuts : `PASS` = critères prouvés sur les sorties ; `BLOQUÉ` = impossible à
prouver dans cet environnement, raison fournie ; `FAIL` = prouvé en échec.

## Détail des tests

### 1. `pe_extract` - extraction statique d'un PE signé avec overlay

- Cible : `.jedi-store/real-corpus/windows/wireshark-cve-2014-2299/app/WinPcap_4_1_3.exe`
  (915 128 o, table de certificats présente, overlay 858 560 o).
- Job `WJOB-72D33B71E39D4CFF` exécuté par `jedi-heavy-worker-docker`,
  `status=completed`, `exitCode=0`.
- Authenticode : `authenticode.present=true`, 5 certificats listés
  (Riverbed/VeriSign, horodatage Symantec). Le digest recalculé des données
  signées est égal au digest courant :
  `Current message digest = Calculated message digest = BE7238F0…63DF`.
- Pourquoi `verification.verified=false` : `osslsigncode verify` renvoie 1 à
  cause d'une chaîne non approuvée (« unable to get local issuer certificate »),
  pas d'une altération. Le magasin CA du worker ne contient pas la racine
  Microsoft Code Verification Root / VeriSign G5. La signature elle-même est
  comptée valide (« Number of verified signatures: 1 »).
- Extraction : 15 artefacts déclarés (`wpcap.dll`, `rpcapd.exe`,
  `WinPcapInstall.dll`, `Packet.dll`, `npf.sys`…), 10 recopiés bornés à 65 536 o
  de tête, 10/10 sha256 identiques aux valeurs déclarées, magies `pe_mz`
  vérifiées. Manifeste : `bench/worker-tests/pe_extract/primary/artifacts/manifest.json`.
- Échec observé et documenté : `wrar561.exe` (installateur WinRAR 5.61 signé,
  overlay 2,5 Mo) → job `WJOB-A35257CBAE9343D9`, `exitCode=1`, aucun rapport.
  Trace : `_lzma.LZMAError: Internal error` levée dans
  `pe_extract.py` (`make_decompressor()` appelé hors du `try` de
  `try_decompress`, combinaison de filtres LZMA1 invalide déduite du 1er octet de
  l'overlay). C'est un bug réel de `worker/pe_extract.py`, non corrigé ici car
  ce fichier est hors du périmètre de cette mission.

### 2. `wine_pe` - exécution réelle d'un PE sous Wine

- Cible : `~/audit/3CXPhoneSystem20.exe` (171 789 656 o, installateur
  Advanced Installer signé).
- Requête : `{"kind":"wine_pe","timeoutMs":180000,"args":["/extract","C:\\ex"]}`.
- Job `WJOB-8F1E5283F6274319`, worker heavy, `completed`, `exitCode=0`,
  durée 38 031 ms, `testResults[S2-WINE-01]=passed`.
- 30 artefacts restitués : `3CXPhoneSystem_mod.msi` (12 176 896 o),
  `Microsoft.Graph.dll` (46 350 136 o), `base_library.zip`, DLL, etc.
  24 sont des MSI/DLL. Les 10 copies bornées couvrent les magies `ole_msi`,
  `pe_mz` et `zip`, avec 10/10 sha256 conformes.
  Manifeste : `bench/worker-tests/wine_pe/artifacts/manifest.json`.
- Note : la restitution est plafonnée côté worker à 30 fichiers ; elle est
  donc une preuve d'exécution, pas une extraction exhaustive.

### 3. `ghidra` - froid puis chaud sur le même binaire

- Cible jouet compilée à la volée (`gcc -O0 -g`, 14 Ko), avec un tag de run
  unique pour invalider le cache entre deux exécutions du script.
- Froid `WJOB-47CCF5BFEC654B15` (heavy) : `ghidraCacheHit=false`,
  `decompiledFunctions=2`, 18,5 s.
- Chaud #1 `WJOB-703EF07559DE4089` (pwn) : `ghidraCacheHit=false` - l'autre
  worker n'a pas le cache de l'analyse froide, `decompiledFunctions=2`.
- Chaud #2 `WJOB-CDD72C9EE8104A8A` (heavy) : `ghidraCacheHit=true`,
  `decompiledFunctions=2`, 10,1 s.
- Limite de reproductibilité : le cache est local au worker ; selon
  l'ordonnancement, une relance peut tomber sur l'autre worker et nécessiter
  plusieurs tentatives. Le script en fait jusqu'à 3 et consigne chaque job.

### 4. `afl_fuzz` - bloqué au niveau API

- Job `WJOB-FA3CD9F7CAB54C07` : jamais pris, `queued` pendant 25 s, puis
  annulé par l'opérateur (`cancelled`). `requiredCapabilities=["aflpp"]` et
  aucun worker en ligne n'annonce `aflpp` :
  `jedi-heavy-worker-docker sans-aflpp`, `jedi-pwn-worker-docker sans-aflpp`.
- Cause racine constatée : `afl-fuzz++4.09c` est bien présent dans
  `jedi-pwn-worker` (`/usr/bin/afl-fuzz`), mais la détection de capacité sonde
  `afl-fuzz -h`, qui sort en code 1 ; la capacité n'est donc pas publiée.
- Preuve que l'outil fonctionne dans l'image (hors API, `docker exec`) :
  cible jouet compilée avec `afl-clang-fast` (débordement de pile réel par
  `memcpy` sans borne), campagne de 15 s : `2 crashes saved`,
  `30.77% coverage`. Sortie : `bench/worker-tests/afl_fuzz/direct_worker_run/`.
- Limite supplémentaire côté plan de contrôle : la route `/direct` ne transmet
  ni `durationSec`, ni `seed`, ni `fileInputArg`, ni `qemuMode` pour `afl_fuzz`
  (seuls `timeoutMs`/`args` sont transmis pour `wine_pe`). Même avec un worker
  `aflpp`, la cible non instrumentée ne serait pas fuzzée utilement sans `-Q`.

### 5. `libfuzzer` - bloqué localement

- `clang` absent de l'hôte (seul gcc est disponible).
- `npm run cli -- libfuzzer` répond `available: false`, commande
  `clang -fsanitize=fuzzer,address,undefined`, limitation : « clang avec
  runtime libFuzzer introuvable sur cet hôte ».
- `VALID_WORKER_KINDS` ne contient aucun kind `libfuzzer` ; il n'existe donc
  pas de repli worker. Rien n'est simulé.

### 6. `verify_patch` - triple barrière

Fixtures générées sous `bench/worker-tests/verify_patch/fixtures/` :
`original.c` (copie non bornée dans `char name[8]`), `real_fix.c` (borne
`sizeof(name)` et rejette), `fake_noop.c` (bug inchangé), `fake_regression.c`
(rejette tout), `test.c` (SC-01 entrée longue + garde intacte, SC-02 nominal).
Les tests C sont compilés par la sandbox locale (gcc, ASan/UBSan) et pilotés par
`npm run cli -- verify-patch`.

| cas | correctif | attendu | observé |
| --- | --- | --- | --- |
| 1 | `real_fix.c` | `verified=true` | `verified=true`, gate1/2/3 = true, avant 0/1 → après 2/0 |
| 2 | `fake_noop.c` | rejeté, bug restant | `verified=false`, `gate1=false` (le contre-exemple échoue toujours) |
| 3 | `fake_regression.c` | rejeté, régression | `verified=false`, `gate2=false` (SC-02 casse) |

Les trois sorties JSON complètes sont dans `bench/worker-tests/verify_patch/`.

## Ce qui n'a pas pu être prouvé

1. **AFL++ via l'API worker** : corrigé et prouvé (`WJOB-938E8D551914474B`, 1 crash). La cible non instrumentée est correctement rejetée par AFL ; il faut fournir un binaire instrumenté (`afl-clang-fast`).
2. **libFuzzer** : ni clang local, ni kind worker ⇒ bloqué.
3. **Vérification complète de chaîne Authenticode** : la signature PKCS#7 et
   son digest sont valides, mais la racine de certification manque dans le
   magasin CA du worker ⇒ `osslsigncode verify` échoue en code 1.
4. **`pe_extract` sur `wrar561.exe`** : crash `LZMAError` non capturé (bug du
   script worker, hors périmètre de correction).

## Reproduction

```bash
# liste
bash scripts/test-workers.sh --list

# un test
bash scripts/test-workers.sh --run wine_pe

# tous les tests (statut final dans bench/worker-tests/SUMMARY.tsv)
bash scripts/test-workers.sh --all
```

Variables utiles : `JEDI_API_URL`, `PE_EXTRACT_TARGET`, `WINE_PE_TARGET`,
`MAX_ARTIFACT_HEAD_BYTES`, `MAX_ARTIFACTS_PER_TEST`. Tous les appels curl ont
un timeout (`-m`), les jobs ont un `timeoutMs` ou une attente bornée, et les
cibles compilées sont créées dans `/tmp/opencode` puis supprimées en sortie
(`trap`).

## Emplacements et impact

- Preuves : `bench/worker-tests/` (1,5 Mo au total), un dossier par test avec
  `status.txt`, `job.json`, artefacts bornés et manifestes sha256.
- Les binaires téléversés et les artefacts restitués restent dans le store du
  plan de contrôle (`~/.local/share/jedi-opencode/` pour cette instance) : il
  n'existe pas d'API de suppression. Seules des têtes de 64 Ko sont recopiées
  dans le dépôt.
- Aucun fichier `.env` n'a été lu ; aucune variable n'est devinée depuis `.env`.


## Mise à jour du 2026-12-25 (après la campagne)

- `afl_fuzz` : PASS via l'API (`WJOB-938E8D551914474B`, 1 crash, 30 % de couverture).
- `pe_extract` : bug `LZMAError` corrigé dans `worker/pe_extract.py` et vérifié sur `wrar561.exe`
  (`WJOB-1641A522CFA24F93`, exit 0, 9 tentatives journalisées, aucun crash).
- `libfuzzer` : toujours bloqué (pas de clang local, pas de kind worker libfuzzer).
