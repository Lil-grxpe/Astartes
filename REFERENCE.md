<!-- Fichier généré automatiquement par scripts/generate-reference.mjs — ne pas éditer à la main. -->
# Référence technique de Jedi (générée)

> Ce document est extrait mécaniquement des sources par `scripts/generate-reference.mjs`.
> Ne pas le modifier à la main : lancer `npm run reference:generate`.
> Le contrôle `npm run reference:check` échoue si ce fichier est obsolète.

## Vue d’ensemble

- **Outils MCP** : 19 (source : `mcp/tools.ts`)
- **Commandes CLI** : 36 (source : `cli/jedi.ts`, bloc `printHelp`)
- **Routes HTTP** : 79 couples méthode + chemin, issus de 76 appels `app.*`
  (3 appels déclarent plusieurs chemins alias dans un tableau ; chaque chemin est listé séparément)
  (sources : `server.ts`, `server/atlasRoutes.ts`, `server/webApiSandbox.ts`)

## Outils MCP (19)

| Outil | Description |
| --- | --- |
| `jedi_analyze_ghidra` | Décompilation ciblée Ghidra Headless (cache SHA-256, renommage optionnel). Recommandé avec async=true sur les gros binaires. |
| `jedi_audit_and_verify` | Pipeline d’audit complet (hors-ligne par défaut), vérification de correctif (verify_patch), mutation testing (mutation_test), sondes Web locales (web_probe) et rejeu de preuve scellée (replay_evidence : E2 si identique, E1 sinon). Enregistre un evidenceId. |
| `jedi_diff_binaries` | Compare deux versions d’un binaire (patch diffing v1 vs v2) via Ghidra ou fallback objdump normalisé. Supporte async=true. |
| `jedi_diff_test` | Test différentiel entre deux implémentations binaires sur le même corpus/mutations (crashs asymétriques, ASan/UBSan, timeouts, divergences). Enregistre un evidenceId. |
| `jedi_find_crash_offset` | Exécute un binaire ELF sous gdb dans un contexte isolé (fail-closed sans unshare) avec motif cyclique De Bruijn afin de capturer signal, registres et offset de contrôle RIP. |
| `jedi_fuzz` | Fuzzing guidé par couverture : détection (detect), génération de harness C/C++ (harness), campagne source greybox (source_greybox), AFL++ (afl) ou libFuzzer (libfuzzer). Enregistre un evidenceId et supporte async=true. |
| `jedi_health` | Vérifie l’état du sandbox (unshare et politique réseau), la disponibilité des outils d’analyse/fuzzing/pwn, la politique de sécurité active et les statistiques SQLite. |
| `jedi_inspect_source` | Extrait un slice AST minimal d’une fonction cible (signature, complexité, dépendances, prédicats) ou interroge un graphe d’architecture JSON (search/khop/paths) sans saturer le contexte. |
| `jedi_job` | Gère les tâches de fond lancées avec async=true (list, status, cancel). |
| `jedi_knowledge` | Interroge la base de connaissances locale RE (SQLite FTS5), catalogue les compétences cybersécurité indexées (action "catalog", accessible dès le début y compris en Passe A), filtre la recherche par tags/sous-domaine, importe un fichier Markdown sûr, liste les campagnes récentes ou exporte les trajectoires vérifiées. |
| `jedi_list_gadgets` | Énumère les gadgets ROP d’un binaire ELF en lecture seule (ROPgadget, ropper ou scan intégré x86-64 limité). |
| `jedi_run_binary` | Exécute un binaire ELF dans le sandbox Linux isolé (fail-closed sans unshare, sauf JEDI_ALLOW_UNISOLATED_EXEC=1 explicite). Retourne un evidenceId utilisable dans jedi_save_report. |
| `jedi_sandbox_command` | Exécute un outil de diagnostic confiné dans le sandbox Jedi (pas de shell, cible montée en lecture seule 0444, réseau bloqué par CLONE_NEWNET par défaut ; accès réseau hôte complet si JEDI_SANDBOX_NETWORK=full). Utiliser {target} dans args pour désigner la cible. |
| `jedi_save_report` | Enregistre un rapport Verdict vérifié dans SQLite et génère les exports Markdown, SARIF 2.1.0 et JUnit XML. Chaque bug EXIGE un evidenceId issu d’une vraie exécution de cette session et un pocExcerpt exact présent dans sa sortie réelle. |
| `jedi_symbolic_and_pwn` | Outils spécialisés groupés : sym_seed (aide Z3/angr légère), solve_constraints, inspect_heap, kernel_boot (QEMU-system, exige JEDI_PWN_NATIVE_EXEC=true), pwntools (fail-closed sans unshare en local, allowlist en remote), et remote_replay (allowlist JEDI_ALLOWED_REMOTE_HOSTS). |
| `jedi_triage_binary` | Triage binaire ELF/PE (protections PIE/NX/canary/RELRO/seccomp, glibc/tcache/safe-linking, imports risqués, packers/anti-debug/crypto en lecture seule). Ne fait aucun bypass DRM ni crack. |
| `jedi_triage_session` | Pilote la méthode de triage A/B/C (Confiance-d’abord par lots de 5, Bruit-d’abord, Impact-d’abord) : verrouillage séquentiel du RAG pendant la passe A étape 1, budget temps avec conseil de bascule, planification par score (plan), journalisation structurée, scan indépendant SAST/motifs, registre FP/FN et certificat borné de non-détection (close_clean : rien trouvé dans ces zones, avec ce budget). |
| `jedi_worker` | Délègue les analyses lourdes aux conteneurs Docker isolés (Ghidra, QEMU, Wine, APK, Playwright, AFL++, pwn) ou installe des outils espace utilisateur (pip/npm/cargo/go) dans le volume persistant de jedi-heavy-worker via kind="tool_install", suit ou annule les tâches. |
| `jedi_xref_surface` | Cartographie la surface d’attaque par cross-references et atteignabilité source→sink (Ghidra ou fallback objdump/ELF). Supporte async=true. |

## Commandes CLI (36)

| Commande | Aide extraite de `printHelp` |
| --- | --- |
| `afl-fuzz` | &lt;binaire&gt; [--duration 15] [M1] Fuzzing guidé par couverture AFL++ (--qemu, --file-arg, --triage, --detect) |
| `audit` | &lt;fichier&gt; --fn &lt;fonction&gt; Pipeline multi-agents complet + loopback HTTP/TCP + SQLite WAL [--binary] [--arch carte.json] [--profile targeted\|pbt_fuzz\|deep_coverage] [--notes "..."] [--provider google] [--model gemini-4-neon] [--subagent-provider google] [--subagent-model gemini-4-hydrogen] [--offline] [--sarif out.sarif.json] [--junit out.xml] [--md out.md] [--repro repro.sh] |
| `blackboard` | [--project id] [--node f.json\|json] [--edge f.json] [--query texte] [--neighbors id [--depth n]] [--export out.json] [--import in.json] [--summary] [--remove] Graphe d'état partagé entre agents (nœuds/arêtes typés + provenance) persisté dans SQLite |
| `corpus` | Affiche les statistiques du corpus de fuzzing continu (CAS) |
| `crash` | &lt;binaire&gt; [--cyclic] Triage crash gdb + offset cyclique De Bruijn (registres, faute, stack) [--mode stdin\|argv] [--input "..."] [--input-file f] [--len 512] [--timeout ms] |
| `debug` | &lt;script.py&gt; [--binary b] Lance un script pwntools (local\|gdb\|remote) via le sandbox Python [--mode local\|gdb\|remote] [--host h] [--port p] |
| `diff-bin` | &lt;v1&gt; &lt;v2&gt; [--no-ghidra] [M3] Binary diffing patch/versions majeures (Ghidra ou objdump normalisé) |
| `diff-test` | &lt;implA&gt; &lt;implB&gt; [--max 80] [M4] Test différentiel entre deux implémentations d'un même format/protocole |
| `emulate-elf` | &lt;binaire&gt; [--stdin s] Émulation Linux syscall-level x86/x86-64 (sans noyau) + journal |
| `fuzz` | &lt;fichier&gt; --fn &lt;fonction&gt; Fuzzing greybox guidé par couverture + shrinking + corpus CAS [--budget 2000] [--max-execs 400] [--seed 42] [--project Nom] [--json] |
| `fuzz-bin` | &lt;binaire&gt; [--mode stdin\|argv] Fuzzing binaire ELF local + déduplication crashes + backtrace gdb [--budget 4000] [--max-execs 200] [--seed 42] [--backtrace] |
| `gadgets` | &lt;binaire&gt; [--filter "pop rdi"] Énumère les gadgets ROP (ROPgadget/ropper/scan intégré) |
| `ghidra` | &lt;binaire&gt; [--fn f] [--rename "addr=nom"] Ghidra Headless enrichi avec cache projet persistant |
| `harness` | --fn &lt;nom&gt; [--mode libfuzzer\|afl_persistent] [M1] Génère un harness C/C++ prêt à compiler (libFuzzer ou __AFL_LOOP) |
| `health` | Vérifie les runtimes Linux, unshare, GCC, Python, SQLite WAL |
| `heap` | &lt;binaire&gt; [--libc path] Inspecte l'allocateur glibc/musl (tcache, safe-linking, hooks, FSOP) |
| `kernel` | &lt;fichier .ko\|vmlinux\|bzImage&gt; Analyse module/noyau + boot QEMU-system optionnel (--boot --image/--initrd) |
| `libfuzzer` | &lt;fichier.c&gt; [--duration 10] [M1] Compile et lance un harness libFuzzer (clang -fsanitize=fuzzer,address,undefined) |
| `mutate` | &lt;fichier&gt; --tests &lt;test&gt; --fn &lt;f&gt; Mutation Testing isolé (objectif &gt;= 85%) |
| `protect-info` | &lt;binaire&gt; [M6 LÉGER] Détection statique lecture seule (packers/VM, anti-debug, licence, crypto faible) |
| `pwn-triage` | &lt;binaire&gt; Triage pwn (checksec, ldd, seccomp, glibc, hooks, indices exploit) |
| `re-eval` | [--export out.jsonl] [--suite-dir dir] [--all] Exporte les trajectoires pocVerified (JSONL) et évalue contre FuzzingBrain/OSS-Fuzz |
| `re-kb` | [query] [--import file.md\|--import-dir dir\|--import-url url\|--import-urls manifest.txt] [--import-skills dir \| --import-skills repo/skills] [--export-skills dir [--bundle-dir dir]] [--subdomains a,b,c] [--all] [--match regex] [--list] [--source-prefix prefix] [--prune] [--catalog] [--subdomain s] [--cache-dir dir] [--strict] [--tags a,b] [--cat c] Interroge ou enrichit la base RAG locale SQLite FTS5 RE (--import-skills : dépôt agentskills.io, sélection dynamique par sous-domaine ; --catalog : liste les skills indexés, --subdomain/--tags : filtres exacts) |
| `remote` | &lt;host:port\|ssh://...&gt; [--file payload\|--payload "..."] [--expect "regex"] Rejeu distant TCP/SSH |
| `research-tools` | &lt;fichier&gt; --fn &lt;symbole&gt; Recherche web d'outils adaptés au format + install Phase 1 [--binary] [--subagent-provider google] [--subagent-model gemini-4-hydrogen] [--install] |
| `run-bin` | &lt;binaire&gt; [--mode stdin\|argv] Exécution locale sandboxée (stdin/hex/b64/argv/env/timeout) |
| `runs` | [--limit 15] Liste les campagnes persistées dans SQLite WAL |
| `sandbox-exec` | &lt;fichier&gt; --cmd &lt;outil&gt; Exécute une commande confinée sous CLONE_NEWNET (cible RO 0444) [--binary] [--args "..."] [--stdin "..."] [--session id] [--timeout ms] [--ro-syslibs] |
| `slice` | &lt;fichier&gt; --fn &lt;fonction&gt; Extrait le slice AST (backward/forward) et les prédicats de branche |
| `solve` | &lt;script.py&gt; [--kind z3\|angr\|custom] Résout des contraintes symboliques dans le sandbox Python |
| `solve-chain` | &lt;binaire&gt; Preuve de chaîne d'exploitation (triage → gdb → gadgets → scripts → preuve) [--mode stdin\|argv] [--input "..."] [--remote host:port] [--expect ...] [--run-script] [--z3] |
| `sym-seed` | --template &lt;t&gt; [--execute] [M5 LÉGER] Aide symbolique ciblée Z3/angr (magic_bytes\|linear_checksum\|angr_find_branch) |
| `triage` | &lt;binaire&gt; Triage statique multi-arch ELF (protections, RWX, imports, outils) |
| `verify-patch` | &lt;orig&gt; --patch &lt;fix&gt; --tests &lt;test&gt; --fn &lt;f&gt; Vérification APR triple barrière (contre-exemple + régression + fuzz différentiel) |
| `web-probe` | &lt;fichier&gt; [--timeout ms] Sondes web avancées (SQLi/SSTI/SSRF/JWT/CORS/race/traversal) |
| `xrefs` | &lt;binaire&gt; [--no-ghidra] [M2] Surface d'attaque xrefs &amp; atteignabilité source→sink (Ghidra ou objdump) |

## Routes HTTP (79)

| Méthode | Chemin | Source |
| --- | --- | --- |
| GET | `/` | server.ts |
| POST | `/api/architecture/query` | server.ts |
| POST | `/api/artifacts/upload` | server.ts |
| POST | `/api/ast/slice` | server.ts |
| POST | `/api/atlas/analyze-sources` | server/atlasRoutes.ts |
| POST | `/api/atlas/memory-dump` | server/atlasRoutes.ts |
| GET | `/api/atlas/projects` | server/atlasRoutes.ts |
| DELETE | `/api/atlas/projects/:id` | server/atlasRoutes.ts |
| GET | `/api/atlas/projects/:id` | server/atlasRoutes.ts |
| GET | `/api/atlas/projects/:id/all-code` | server/atlasRoutes.ts |
| GET | `/api/atlas/projects/:id/code/:nodeId` | server/atlasRoutes.ts |
| GET | `/api/atlas/projects/:id/graph` | server/atlasRoutes.ts |
| DELETE | `/api/atlas/projects/:id/renames` | server/atlasRoutes.ts |
| POST | `/api/atlas/projects/:id/renames` | server/atlasRoutes.ts |
| POST | `/api/atlas/unpack` | server/atlasRoutes.ts |
| POST | `/api/atlas/upload-binary` | server/atlasRoutes.ts |
| POST | `/api/audit/cover-gaps` | server.ts |
| POST | `/api/audit/coverage-gap` | server.ts |
| POST | `/api/audit/diagrams` | server/atlasRoutes.ts |
| POST | `/api/audit/mutation` | server.ts |
| POST | `/api/audit/mutation-test` | server.ts |
| POST | `/api/audit/run` | server.ts |
| POST | `/api/audit/verify-patch` | server.ts |
| GET | `/api/audits` | server/atlasRoutes.ts |
| DELETE | `/api/audits/:id` | server.ts |
| POST | `/api/audits/:id/worker-dispatch` | server.ts |
| GET | `/api/audits/:id/worker-recommendations` | server.ts |
| POST | `/api/binary/inspect` | server.ts |
| GET | `/api/corpus` | server.ts |
| POST | `/api/cve/analyze` | server/atlasRoutes.ts |
| POST | `/api/deepweb/research` | server/atlasRoutes.ts |
| POST | `/api/fuzz/run` | server.ts |
| GET | `/api/health` | server.ts |
| POST | `/api/projects/:id/emulate-function` | server/atlasRoutes.ts |
| POST | `/api/projects/:id/symbols/import` | server/atlasRoutes.ts |
| POST | `/api/projects/:id/traces/import` | server/atlasRoutes.ts |
| GET | `/api/providers` | server.ts |
| POST | `/api/providers/sync` | server.ts |
| GET | `/api/re/capabilities` | server.ts |
| POST | `/api/re/diff-bin` | server.ts |
| POST | `/api/re/diff-test` | server.ts |
| GET | `/api/re/eval` | server.ts |
| POST | `/api/re/eval/export` | server.ts |
| POST | `/api/re/fuzz` | server.ts |
| POST | `/api/re/harness` | server.ts |
| GET | `/api/re/kb` | server.ts |
| POST | `/api/re/kb` | server.ts |
| POST | `/api/re/protect-info` | server.ts |
| POST | `/api/re/sym-seed` | server.ts |
| POST | `/api/re/xrefs` | server.ts |
| GET | `/api/runs` | server.ts |
| DELETE | `/api/runs/:id` | server.ts |
| GET | `/api/runs/:id` | server.ts |
| POST | `/api/sandbox/binary-emulate` | server.ts |
| POST | `/api/sandbox/command` | server.ts |
| POST | `/api/sandbox/execute` | server.ts |
| GET | `/api/security/policy` | server.ts |
| GET | `/api/settings` | server.ts |
| POST | `/api/settings` | server.ts |
| GET | `/api/settings/firecrawl` | server/atlasRoutes.ts |
| POST | `/api/settings/firecrawl` | server/atlasRoutes.ts |
| POST | `/api/settings/ollama/test` | server.ts |
| POST | `/api/settings/reset` | server.ts |
| DELETE | `/api/storage/corpus` | server.ts |
| GET | `/api/storage/projects/:id/node/:nodeId/code` | server/atlasRoutes.ts |
| POST | `/api/tools/research` | server.ts |
| POST | `/api/web/probe` | server/atlasRoutes.ts |
| GET | `/api/worker-jobs` | server.ts |
| GET | `/api/worker-jobs/:id` | server.ts |
| POST | `/api/worker-jobs/:id/cancel` | server.ts |
| POST | `/api/worker-jobs/direct` | server.ts |
| GET | `/api/workers` | server.ts |
| DELETE | `/api/workers/:id` | server.ts |
| GET | `/api/workers/artifacts/:id` | server.ts |
| POST | `/api/workers/artifacts/upload` | server.ts |
| POST | `/api/workers/claim` | server.ts |
| POST | `/api/workers/jobs/:id/complete` | server.ts |
| POST | `/api/workers/register` | server.ts |
| POST | `/api/workers/token` | server.ts |
