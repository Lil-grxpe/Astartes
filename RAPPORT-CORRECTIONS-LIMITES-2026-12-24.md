# Rapport final — Corrections des limites Jedi-OpenCode (audit PE volumineux)

Date : 2026-12-24
Dépôt : `/home/lilgrxpe/Projets/JEDI-OPENCODE`
Cible de preuve : `/home/lilgrxpe/audit/3CXPhoneSystem20.exe` (171 789 656 o, bootstrapper Advanced Installer 20.0.10.1821)

## 1. Limites constatées et correctifs apportés

### 1.1 Plafonds d'envoi d'artefacts (blocage « 64 Mio » / « 10 Mio » / « 128 Mio »)

- `server/securityPolicy.ts` : `getMaxArtifactBytes()` — plafond unifié résolu par
  `JEDI_MAX_ARTIFACT_MB` puis `JEDI_MAX_UPLOAD_MB`, défaut **1024 Mio**, borne haute 16 384 Mio.
  Remplacé les constantes codées en dur :
  - serveur `POST /api/worker-jobs/direct` : 64 Mio (`server.ts`) ;
  - MCP `MAX_WORKER_ARTIFACT_BYTES` : 64 Mio (`mcp/tools.ts`) ;
  - worker `MAX_ARTIFACT_BYTES` : 128 Mio (`worker/jedi-worker.mjs`, résolu par
    `JEDI_WORKER_MAX_ARTIFACT_MB` / `JEDI_MAX_ARTIFACT_MB` / `JEDI_MAX_UPLOAD_MB`).
- Nouveau chemin de téléversement des gros binaires :
  - `POST /api/artifacts/upload` (streaming disque existant) est désormais utilisé automatiquement
    par le MCP hors du dépôt dès que le fichier dépasse `JEDI_MCP_JSON_MAX_MB` (défaut 10 Mio),
    via `duplex: 'half'` et timeout `JEDI_MCP_UPLOAD_TIMEOUT_MS` (défaut 600 s) ;
  - `POST /api/worker-jobs/direct` accepte désormais `artifactId` (artefact pré-téléversé) en plus
    de `binaryBase64` ;
  - le MCP expose le paramètre `binaryArtifactId` (réutiliser un artefact déjà téléversé ou
    restitué par un job précédent) ;
  - le mode MCP local utilise `saveBinaryArtifactFromStream` au lieu de charger tout le fichier en RAM.
- `worker/jedi-worker.mjs` : `downloadArtifactToSandbox` passe du chargement en RAM (concat de chunks)
  au streaming disque via `pipeline(Readable.fromWeb(...), Transform, createWriteStream)` ; timeout
  `JEDI_ARTIFACT_DOWNLOAD_TIMEOUT_MS` (défaut 600 s).
- Restitution worker → plan de contrôle : nouveau `POST /api/workers/artifacts/upload`
  (authentifié par jeton worker, streaming, plafonné par `JEDI_MAX_UPLOAD_MB`) ; le worker renvoie
  les fichiers extraits sous forme d'`artifactId` réutilisables.

### 1.2 Nouveau kind `pe_extract` (extraction statique PE, sans exécution)

- `worker/pe_extract.py` (stdlib uniquement, `mmap`) :
  - parse PE (sections, overlay, table de certificats `DataDirectory[4]`) ;
  - scan des signatures embarquées : OLE/MSI, ZIP, 7z, XZ, CAB, RAR, GZIP ;
  - tentative 7-Zip (`7z l` puis `7z x`) si l'archive est reconnue ;
  - décompression XZ aux offsets signés ;
  - LZMA « alone » (candidats bornés par en-tête) et LZMA1/LZMA2 bruts à l'offset d'overlay ;
  - carve des conteneurs signés jusqu'à la fin de l'overlay (table de certificats exclue), puis
    extraction 7z du conteneur carvé ;
  - Authenticode : table de certificats, SHA-256 du PKCS7, `osslsigncode verify` (si présent),
    extraction des signataires via `openssl pkcs7` ;
  - chaque tentative est journalisée (`attempts`: méthode, offset, résultat, détail), aucune
    n'est présentée comme réussie sans sortie réelle.
- `worker/jedi-worker.mjs` : `runPeExtractJob`, capabilité `pe_extract` (détectée si `python3` +
  `lzma`), restitution des 30 plus gros fichiers extraits au plan de contrôle.
- `server/workerManager.ts` : `pe_extract` recommandé pour les PE avant `wine_pe`.
- Images worker : `p7zip-full` + `osslsigncode` ajoutés à `worker/Dockerfile` et
  `worker/Dockerfile.pwn`.

### 1.3 Wine (`wine_pe`)

- Gate séparé : `isWinePeEnabled()` / `assertPwnNativeExecutionAllowed()` dans
  `server/securityPolicy.ts` — `JEDI_WINE_PE_EXEC=true` suffit pour `wine_pe` sans débloquer les
  autres jobs natifs ; repli sur `JEDI_PWN_NATIVE_EXEC`. Message d'erreur détaillé avec la marche à suivre.
- Image heavy : `wine32:i386`, `wine64`, `xvfb`, `xauth` en plus de `wine`.
- Handler `runWinePeJob` :
  - `wineboot -i` avant l'exécution ;
  - préfixe dédié 32/64 bits selon la machine PE (`0x14c` → `WINEARCH=win32`) ;
  - timeout configurable : `timeoutMs` du job (MCP `execTimeoutMs`),
    sinon `JEDI_WINE_TIMEOUT_MS` (défaut 120 s, max 900 s) au lieu des 12 s fixes ;
  - arguments `wineArgs` passés au PE (aucun shell) ;
  - repli `xvfb-run -a -s "-screen 0 1280x800x24"` si `DISPLAY` absent (les installeurs GUI
    échouaient sinon immédiatement avec `nodrv_CreateWindow`) ;
  - inventaire du préfixe et du jobDir avec exclusion des fichiers système Wine
    (`drive_c/windows` sauf Temp, Program Files, ProgramData, registres, dosdevices) ;
  - photographie avant/après de `os.tmpdir()` et `/var/tmp` pour capturer les extractions faites
    par l'installeur dans `%TEMP%` (sous Wine : `/tmp/<dossier>` ou `<jobDir>/<dossier>`) ;
  - restitution de 30 fichiers max (priorité MSI/MSP/CAB/MSM, puis ZIP/7z, EXE/DLL, INI/XML/JSON),
    nettoyage des dossiers temporaires créés, inventaire retourné dans `prefixInventory`.
- `worker/docker-compose.yml` : tmpfs `/tmp` du heavy porté de 1g à **3g** (préfixe Wine win32
  ~580 Mo + artefact 171 Mo + extraction ~590 Mo).

### 1.4 Ghidra (blocage « 0 fonction », timeout 180 s, `maxBuffer exceeded`)

- `server/ghidraRunner.ts` et `worker/jedi-worker.mjs` :
  - timeout par défaut **600 s** (max 1800 s) au lieu de 180 s, via `JEDI_GHIDRA_TIMEOUT_MS` ;
  - `maxBuffer` **64 Mio** (max 1024 Mio) au lieu de 8 Mio, via `JEDI_GHIDRA_MAX_BUFFER_MB`.
- `worker/ghidra/DecompileAll.java` :
  - correction de la boucle de collecte : la condition `ordered.size() >= 80 && matchedTarget.size() >= 8`
    ne s'arrêtait jamais lorsque `targetFn` était vide (parcours de toute la table de fonctions) ;
    désormais `ordered.size() >= 80 && (targetFn.isEmpty() || !matchedTarget.isEmpty())` + borne
    `scanned > 50000` ;
  - si `targetFn` désigne un symbole importé (ex. `CreateNamedPipeW`), les **appelants** de cet import
    sont résolus via `ReferenceManager` et décompilés.

### 1.5 objdump sur gros binaires (`maxBuffer exceeded` sur xref)

- `server/xrefSurfaceAnalyzer.ts` et `worker/jedi-worker.mjs` : remplacement de
  `execFile(objdump …, maxBuffer)` par un streaming ligne par ligne (`spawn` + parsing incrémental),
  timeout par défaut 120 s (`JEDI_OBJDUMP_TIMEOUT_MS`), limite 20 millions de lignes.
  La sortie n'est plus entièrement mise en mémoire.

### 1.6 Divers

- `scripts/jedi-up.sh` : ajoute `--profile pwn` si `JEDI_PWN_NATIVE_EXEC=true` dans `.env`.
- `scripts/doctor.sh` : affiche `JEDI_WINE_PE_EXEC`, `JEDI_GHIDRA_TIMEOUT_MS`, `JEDI_MAX_ARTIFACT_MB`.
- `.env.example`, `README.md`, `worker/README.md` : nouvelles variables et kind `pe_extract` documentés.
- `.env` local : `JEDI_PWN_NATIVE_EXEC=true`, `JEDI_WINE_PE_EXEC=true`, `JEDI_GHIDRA_TIMEOUT_MS=600000`.
- `worker/.env` (ignoré par git) : `GHIDRA_SHA256` (repris de `~/Projets/Jedi/worker/.env`),
  `JEDI_GHIDRA_TIMEOUT_MS`, `JEDI_WINE_TIMEOUT_MS`, `JEDI_PE_EXTRACT_TIMEOUT_MS`, `JEDI_MAX_ARTIFACT_MB`.
- `~/.config/opencode/opencode.json` et `opencode.json` du dépôt : env MCP aligné
  (`JEDI_PWN_NATIVE_EXEC`, `JEDI_WINE_PE_EXEC`, `JEDI_GHIDRA_TIMEOUT_MS`, `JEDI_MAX_ARTIFACT_MB`).

## 2. Vérifications réalisées

| Vérification | Résultat |
|---|---|
| `npx tsc --noEmit` | OK |
| `npm test` | 120/120 |
| `npm run test:mcp` | 10/10 |
| `node --check worker/jedi-worker.mjs` | OK |
| `python3 -m py_compile worker/pe_extract.py` | OK |
| `npm run test:isolation:static` | 32 pass, 2 fail **préexistants** (`pwn_net_internal`, `pwn:isolated_network_only`, liés au `network_mode: host` local) |
| `/api/health` après redémarrage API | `pwnNativeExecEnabled: true`, `winePeEnabled: true`, `maxArtifactBytes: 1073741824` |
| Téléversement streaming 171 789 656 o | OK, 2,4 s (`POST /api/artifacts/upload`) |

### Jobs réels

- **`pe_extract` — `WJOB-4FB6EE8256994A44`** (jedi-heavy-worker, exit 0, 10,4 s)
  - 30 artefacts restitués, 10 tentatives journalisées ;
  - Authenticode vérifié par `osslsigncode verify` (exit 0), signataire `3CX LTD`
    (DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1) ;
  - archive 7z embarquée dans l'overlay carvée et extraite (103 membres : ressources UI
    Advanced Installer — Setup.exe, SetupEngine.dll, SetupUi.dll, icônes, LocalizedData.xml…) ;
  - les tentatives LZMA brut/alone sur l'overlay principal échouent proprement
    (« Corrupt input data ») et sont rapportées telles quelles.
- **`wine_pe` — `WJOB-EA285A884D994FAF`** (stub tronqué, exit 1, timeout) : Xvfb opérationnel,
  filtre d'inventaire propre (0 fichier parasite), erreur « This archive is corrupted »
  (attendu : stub sans overlay).
- **`wine_pe` — `WJOB-DA4E83F6AE1F4AE7`** (installeur 3CX complet, `args: ["/extract", "C:\\ex"]`,
  exit 0 en 53 s via Xvfb)
  - 2 001 fichiers non-système détectés (préfixe/jobDir/temp) ;
  - 30 fichiers restitués au plan de contrôle, dont en premier :
    - `3CXPhoneSystem_mod.msi` — 12 176 896 o, sha256
      `043c7e72fdc564750867aa1f1451e89712173c7c5d9877edd6366d236265b8cc`,
      artifact `1cb307fa-53bc-403d-9c11-f44ebd9d6875` ;
    - `3CXPhoneSystem.exe`, `nginx.exe`, `3CXAI.exe`, `3CXPhoneSystem.exe`, `postgres.exe`,
      `Microsoft.Graph.dll`, etc.
  - Les fichiers sont extraits dans `%TEMP%\231D15D` (sous Wine : `<jobDir>/231D15D` ou `/tmp/231D15D`),
    récupérés par la photographie des dossiers temporaires.
  - Copie complète sur l'hôte : `~/audit/3cx_extracted_20.0.10.1821/` (591 Mo : MSI + `Bin/` avec
    628 fichiers).

## 3. Découvertes utiles pour l'audit 3CX

- Le stub `3CXPhoneSystem20.exe` est un bootstrapper Advanced Installer qui embarque les codecs
  7-Zip SDK (LZMA, LZMA2, BCJ2, BCJ, AES) ; le footer de l'overlay contient le magic `ADVINSTSFX`
  et un index d'entrées (`231D15D\FILES.7z`, `231D15D\3CXPhoneSystem_mod.7z`,
  `231D15D\3CXPhoneSystem_mod.inid`, `.NET Framework 4.8\ndp48-web.exe`).
- Switches de ligne de commande présents dans les chaînes du stub :
  `/extract <path>`, `/extractlzma`, `/deletelzma`, `/out`, `/originalPath`, `/quiet`,
  `/exenoui`, `/exebasicui`, `/exefullui`, `/exelang`, `/exelog`, `/listlangs`,
  `/aespassword`, `/password`, `/username`, `/prereqs`, `/noprereqs`, `/newinst`,
  `/uninstallinst`, `/upgrdinst`, `/selinst`, `/groupsextract`, `/callbackid`, `/debugfile`,
  `/forcecleanup`, `/wintime`.
- `/extract <path>` sur l'installeur complet extrait sous Wine le MSI et l'arborescence `Bin/`
  (le `SetupEngine.dll` du bootstrapper référence aussi `Binary.lzmaextractor.dll`).
- Le MSI contient 86 fichiers, dont `Binary.lzmaextractor.dll`,
  `Binary.file_deleter.ps1`, `Binary.SoftwareDetector.dll`, `Binary.aipackagechainer.exe`,
  `Binary.InstallerAnalytics.dll`, et une signature `[5]DigitalSignature`.

## 4. Points restants / à savoir

- Le processus MCP de la session OpenCode en cours a été lancé avant les modifications : relancer
  OpenCode pour charger `dist/jedi-mcp-server.mjs` reconstruit.
- L'overlay principal du 3CX reste un conteneur propriétaire `ADVINSTSFX` non décodé statiquement ;
  l'extraction passe par Wine + `/extract` (validé). Le canal statique `pe_extract` journalise
  honnêtement les tentatives infructueuses et réussit sur les conteneurs 7z/ZIP/OLE/LZMA/XZ reconnus.
- Deux échecs `test:isolation:static` préexistants dus au `network_mode: host` local.
- Les conteneurs Firecrawl ne démarrent pas sur cet hôte (`setpriv: setresuid failed` dans
  l'image `redis:7-alpine`) : problème préexistant, hors périmètre, conteneurs laissés arrêtés.
