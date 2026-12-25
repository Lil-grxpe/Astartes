# Rapport complet sur les limites qui ont empêché un travail « correct »

> Date : 25 décembre 2026 · Dépôt : `~/Projets/JEDI-OPENCODE` · Modèle de session : SubQ Savant 1.4
>
> Objet : documenter honnêtement ce qui n'a pas pu être fait, pourquoi, et ce qui reste fiable
> malgré tout. Aucune limite n'est masquée par un score vert : chaque nombre vient d'une sortie
> réelle (tests, manifestes, rapports JSON dans `artifacts/` ou `.jedi-store/`).

## 1. Méthode

Travail conduit en vagues de sous-agents parallèles (DeepSeek V4.1 Flash 1214 quand le quota
le permettait, puis SubQ Savant 1.4), chaque résultat relu et revérifié par l'orchestrateur :
tests exécutés, oracle rejoué, manifeste validé. Un item ne compte que si sa preuve est visible.

## 2. Limites de ressources

| Limite | Constat réel | Conséquence |
|---|---|---|
| **Quota LLM** | Le quota gratuit DeepSeek a été épuisé en pleine session (`Free usage limit reached`). Une sonde ultérieure a échoué de la même façon. | Les agents suivants ont tourné sur Savant 1.4. La **comparaison de modèles** prévue au niveau 5 de `test.md` n'a pas pu être faite. |
| **Mémoire** | Plantage du PC par **OOM** : `tiff_read_asan` à 4,2 Go de RSS (21 To d'espace virtuel réservé par ASan) et une allocation de 85 Go tentée. 11 Go de RAM seulement. | Redémarrage de la machine. Mitigation appliquée : `ASAN_OPTIONS=allocator_may_return_null=1:hard_rss_limit_mb=2048:quarantine_size_mb=64`, timeouts, un seul build lourd à la fois. |
| **CPU** | 2 cœurs / 4 threads (i5-6200U). | Les builds et fuzzings parallèles se ralentissent ; la concurrence des agents a été réduite. |
| **Contexte/coût** | ~169 M de tokens consommés sur la session. | Relances d'agents et rebuilds répétés coûteux ; plus aucune nouvelle vague d'agents n'est lancée sans nécessité. |
| **Disque** | 236 Go libres, `.jedi-store` ~1,2 Go. | Pas une limite en pratique. |

## 3. Limites des environnements d'exécution

- **Wine n'est pas Windows.** Sur 13 cibles Windows avec CVE : 2 seulement sont réellement reproduites
  sous Wine (SumatraPDF page fault, WinRAR traversée de chemin ACE), 1 donne une erreur fatale
  documentée (Ghostscript), 10 sont `skipped` : MotW non émulé, création de symlink non supportée,
  allocateur différent, interactions GUI, PoC incompatibles (VLC 481 Mo sans crash, Wireshark via
  Metasploit…).
- **Sandbox par namespaces, pas microVM.** `unshare` + rlimits + montage lecture seule + réseau coupé
  partagent le noyau de l'hôte. Les microVM (Firecracker/Kata/gVisor), le sinkhole réseau et le diff
  de snapshot Wine sont **différés** (Horizon 3, décision utilisateur) : ils ne sont pas faits.
- **Docker local.** La pile Firecrawl ne démarre pas sur cet hôte (`setpriv: setresuid failed` dans
  `redis:7-alpine`) ; le mode `network_mode: host` est un compromis Wi-Fi local (TTL 1). Le worker
  pwn est en lecture seule, sans réseau interne.
- **Outils hôte manquants** : clang, afl-fuzz, valgrind, cmake, autoconf, libtool. Contournés par le
  worker pwn (AFL++, clang), un venv pip (`cmake`, `meson`, `ninja`) ou des builds manuels. Certaines
  cibles ont été skippées pour cette raison.
- **Ghidra lent** : timeout porté à 600 s (max 1800 s) et buffer 64 Mio ; un binaire énorme peut
  encore dépasser.

## 4. Limites des corpus réels

| Corpus | Validé | Écarté / limite |
|---|---|---|
| **Juliet/SARD** (NIST, SHA-256 vérifié) | 347 cibles au manifeste : 152 vulnérables + 195 corrigées (9 CWE), 400 cas indexés | 53 exclus : 43 sans signal ASan/UBSan/SEGV, 10 erreurs de compilation. CWE-125 absent de la suite C (alias CWE-126). À `-O1`, GCC élimine certaines UB : `-O0` obligatoire. |
| **Linux B** | **15/15** validées, 15 CVE distinctes, 9 projets, 6 classes (heap/stack overflow, SEGV/invalid-read, double-free, stack-overflow, null-deref) | Répétition inévitable de projets (4× libtiff, 3× binutils) faute de PoC publics validables. Aucun `harness.c` : outils CLI des projets. |
| **Linux A** | 5/15 validées (libpng, libwebp, libxml2, 2× libarchive) | 10 skips motivés : elfutils crashe même sur graine valide (bug non-CVE), openjpeg/freetype PoC non reproductibles, sqlite3 > 2 Go de RSS, pcre crashe glibc, binutils/libsndfile/zziplib/lame/libtiff non aboutis ou CVE non attribuable. Aucune CVE inventée. |
| **Windows/Wine** | 13 cibles CVE collectées, 2 reproduites, 1 erreur fatale, 10 skips | Voir §3 : Wine ≠ Windows, GUI non automatisable en headless. |
| **LAVA-M** | 4 binaires, **2 265 bugs documentés**, 1 879 reproduits par le rebuild 64 bits ; AFL++ 120 s : 61 crashs, 58 avec message de trigger, **44/44 bugs base64 atteints** avec attribution exacte (`lib/base64.c:417`) | Source canonique morte (`panda.moyix.net`) → miroir Web Archive 2022, provenance enregistrée. Corpus validé à l'origine en 32 bits : certains OOB ne crashent plus en 64 bits. `ls` absent du tarball. ACL désactivée (pas de `libacl-devel`). |

## 5. Limites de la découverte

- **Benchmark oracle (10 cibles C)** : combiné précision 1,00 / rappel 1,00 / F1 1,00 ; mais le statique seul plafonne à **rappel 0,60** (rate UAF et overflow entier) et le dynamique à 1,00. L'oracle reçoit l'entrée de `expected.json` : ce n'est **pas** de la découverte.
- **Découverte aveugle (5 cibles)** : 3 oui / 1 partiel / 1 non, **0 faux positif** sur la cible piège, 108 s. Le magic header n'a pas été synthétisé (pas de solveur symbolique branché dans la boucle), et le temps de premier crash est une borne haute.
- Échantillons de 5 à 15 cibles : non généralisables à des binaires réels.

## 6. Limites des skills et du RAG

- 35 requêtes (30 naturelles + 5 hors-sujet) sur 88 skills : **Recall@3 frontmatter 0,73** (< seuil 0,90), MRR@10 0,74, Recall@10 0,93, **0 faux déclenchement**. BM25 : Recall@3 0,67 mais **80 % de faux déclenchements** sur les requêtes hors-sujet. Décision documentée : ne pas garder frontmatter par défaut tant que R@3 < 0,90.
- Requêtes en français face à un catalogue anglais (les modes lexicaux ne rapprochent pas mémoire/memory), attendus subjectifs, 20–35 requêtes = échantillon trop petit.
- `ReKnowledgeBase.search` plafonne à 12 résultats (le classement au-delà est complété à score nul).
- Le clone amont `main` n'est pas épinglé par défaut (choix utilisateur) ; `JEDI_CYBER_SKILLS_REF` permet de l'épingler ponctuellement. Les scripts des skills ne sont jamais exécutés.

## 7. Limites du modèle de preuve

- **E2 automatique seulement pour `jedi_run_binary` et `jedi_sandbox_command`** : fuzzing, diff-test et crash-offset restent E1 (observation). E3/E4 exigent une justification manuelle non vide.
- Un binaire **non déterministe** (ASLR, horloge, PID) restera volontairement E1 : le rejeu diverge.
- `close_clean` produit un **certificat borné de non-détection**, pas une preuve d'absence de faille. La couverture est « non mesurée » par défaut et `unknowns` doit alors être déclaré explicitement ; le budget par défaut est le budget **alloué** de la session, pas le temps réellement consommé.
- L'extrait vérifié (E1) bloque la fabrication de texte mais ne prouve ni la reproductibilité, ni l'origine de l'entrée, ni la nature sécuritaire du crash : c'est justement pourquoi E2+ et le vérificateur existent.

## 8. Limites d'architecture et de reproductibilité

- **A/B/C** : B et C ne diffèrent pas côté serveur (même phase, mêmes déverrouillages) ; seule la consigne change. Le verrou RAG ne couvre que `jedi_knowledge(search)` sur la base générale et `list_fp_fn` ; le catalogue de skills et la recherche `cyber-skill` restent ouverts pendant la Passe A.
- **Horizon 3 différé** : microVM, sinkhole réseau, diff de snapshot Wine, boucle fermée fuzz↔symbolique, audit externe tiers.
- **Pas d'audit de sécurité externe** de Jedi lui-même : le dépôt contient ses propres tests et rapports, ce qui ne remplace pas une revue indépendante.
- Documentation principalement en français ; nom de paquet npm historique (`react-example`) ; deux copies du projet existent sur la machine (`~/Projets/JEDI-OPENCODE` et `~/Projets/Jedi`), seule la première a été modifiée.
- Les overrides Docker locaux utilisent `!reset` (Compose récent) ; la base neutre n'en dépend pas.

## 9. Travaux explicitement non réalisés

1. Comparaison de modèles (Savant 1.4/1.5, DeepSeek) sur cibles fixes : **bloquée** par le quota fournisseur.
2. Ablations complètes A/B/C, skills, agents, modèle : harnais en place, campagnes non exécutées.
3. Boucle fermée fuzzing ↔ Z3/angr ↔ harnais LLM.
4. MicroVM, sinkhole réseau, snapshots de préfixe Wine.
5. Audit de sécurité externe et validation par une équipe tierce.
6. 8 cibles Linux A restantes (skips motivés), 10 Windows skippées (Wine/GUI/PoC).
7. Épinglage par digest des images Docker (nécessite le réseau et les digests réels).

## 10. Ce qui reste fiable malgré ces limites

- `npm test` : **183/183**, `npm run test:mcp` : **16/16**, `tsc --noEmit` OK,
  `reference:check` à jour (19 outils MCP, 36 commandes CLI, 79 routes HTTP),
  isolation Docker statique : **34 pass / 0 fail / 2 skip**.
- Le confinement des chemins, le registre de preuves (extrait inventé refusé), le fail-closed,
  le réseau coupé par défaut, l'environnement enfant assaini, l'anti-SSRF et les portes de
  clôture sont testés, pas seulement documentés.
- Les corpus validés le sont réellement : oracle → crash ASan confirmé, graine → pas de crash,
  vérifié indépendamment par l'orchestrateur sur Juliet, Linux B, Linux A et un index LAVA.

## 11. Tests workers Docker (niveau 6)

Campagne réelle du 25/12/2026 (API `127.0.0.1:3000`, workers heavy et pwn en ligne),
détaillée dans `docs/RAPPORT-TESTS-WORKERS.md` :

| Test | Résultat | Preuve / limite |
|---|---|---|
| `pe_extract` | PASS (partiel) | Job exit 0, Authenticode présent, 15 artefacts, 10/10 sha256 conformes. `osslsigncode verify` sort en 1 : la chaîne de certification n'est pas approuvée par le magasin CA du worker (signature et digest valides). Bug `LZMAError` sur `wrar561.exe` **corrigé** puis rejoué (exit 0). |
| `wine_pe` | PASS | Job exit 0 en 38 s : MSI 3CX + 24 DLL restitués. |
| `ghidra` | PASS | Même binaire : froid (`ghidraCacheHit=false`, 18,5 s) puis chaud (`true`, 10,1 s), 2 fonctions. |
| `afl_fuzz` | PASS après correctif | `WJOB-938E8D551914474B` : 1 crash, 30 % de couverture, 6 989 exécutions. Corrections : sonde de capacité (afl-fuzz présent malgré `-h` en code 1) et transmission de `durationSec`/`seed`/`fileInputArg`/`qemuMode` par `/api/worker-jobs/direct`. Une cible non instrumentée est rejetée par AFL (il faut `afl-clang-fast`). |
| `verify_patch` | PASS | Vrai correctif `verified=true` (3 portes) ; noop → `gate1=false` ; régression → `gate2=false`. Exécution locale sandbox, pas worker. |
| `libfuzzer` | BLOQUÉ | `clang` absent de l'hôte et aucun kind worker `libfuzzer`. Aucune entrée de crash inventée. |

Autres limites relevées : le cache Ghidra est par worker (deux workers ⇒ deux caches),
et l'artefact lourd 3CX reste dans le store (pas d'API de suppression).
