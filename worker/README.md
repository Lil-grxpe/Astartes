# Jedi Système 2 — Worker Lourd Externe (Docker / Linux)

Ce dossier contient le **second système complet** qui complète la sandbox légère Web/Node :
- **Toolchains compilées** : Rust (`rustc`), Go (`go`), Java (`javac`/`java`), PHP (`php`)
- **Émulation multi-architecture** : `qemu-aarch64`, `qemu-arm`, `qemu-riscv64`, `qemu-mips`, `qemu-ppc`, `qemu-s390x`
- **Décompilation complète** : **Ghidra Headless** + script `DecompileAll.java` (pseudo-C complet multi-architectures)
- **Navigateur Headless** : **Playwright Chromium** (DOM, console errors, XSS réfléchi, URL de staging authentifiées)
- **Compatibilité non-Linux** : **Wine** (PE `.exe`/`.dll`, préfixe 32/64 bits, args, timeout configurable, inventaire du préfixe et restitution des fichiers extraits) et **apktool / javap** (Android APK / JAR)
- **Extraction statique PE** (`pe_extract`, sans exécution) : carve de l’overlay, scan des signatures (OLE/MSI, ZIP, CAB, 7z, XZ, RAR, GZIP), tentatives LZMA « alone »/LZMA1/LZMA2 brutes, extraction 7-Zip si l’archive est reconnue, analyse Authenticode (table de certificats, `osslsigncode verify` si présent) ; chaque tentative est journalisée (succès/échec/raison) et chaque fichier extrait est restitué au plan de contrôle comme artefact réutilisable par `binaryArtifactId`
- **Worker pwn/kernel** (profil compose `pwn`, image `Dockerfile.pwn`) : **pwntools, ROPgadget/ropper, z3, angr, capstone/keystone/unicorn, seccomp-tools, one_gadget, checksec, gdb+GEF, gdbserver, QEMU-user/system, afl++, kmod/modinfo, Ghidra Headless**
- **Deep Web Crawler** : **Firecrawl** + service Playwright intégré sur le port `3002`

Tous ces outils sont installés **dans les images Docker au moment du build** (aucune installation manuelle sur l’hôte en dehors de Docker et Docker Compose v2).

## Installation automatique (recommandée)

Depuis le dossier `worker/` (même si ce dossier a été copié seul sur un VPS dédié) :

```bash
chmod +x install.sh
./install.sh --control-url http://IP_SERVEUR_JEDI:3000 --worker-token VOTRE_JETON
```

Ou depuis la racine du dépôt :

```bash
./install.sh --mode system2
```

## Démarrage manuel

1. Générez un jeton Worker via l’API serveur ou la variable `JEDI_WORKER_TOKEN` dans `.env` côté serveur.
2. Copiez `.env.example` vers `.env` dans `worker/` :
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
   Renseignez au minimum :
   - `JEDI_CONTROL_URL` (URL de l’API headless Jedi, ex. `http://127.0.0.1:3000`)
   - `JEDI_WORKER_TOKEN` (obligatoire pour démarrer les workers)
   - `POSTGRES_PASSWORD` (obligatoire pour démarrer `nuq-postgres` et `firecrawl` — aucun mot de passe par défaut)
   - `FIRECRAWL_USE_DB_AUTH` (activé à `true` par défaut ; définir `false` uniquement sur déploiement loopback sans Supabase)
3. Démarrez la pile :
   ```bash
   docker compose up -d --build
   ```

> **Réseau & isolation** : par défaut, les services internes Firecrawl (Redis, RabbitMQ, PostgreSQL, Playwright) et le worker standard tournent sur le réseau pont Docker dédié `firecrawl_net` (seule l’API Firecrawl est liée à `127.0.0.1:3002`). Le service `jedi-pwn-worker` reste isolé sur le réseau interne `pwn_net` (`internal: true`), en lecture seule, sans `seccomp=unconfined`.
>
> **Compromis local (hôte Wi-Fi, forwarding Docker bloqué)** : les `network_mode: host` et URLs loopback propres à cette machine vivent dans `worker/docker-compose.override.yml` (et `docker-compose.override.yml` à la racine), ignorés par Git. Les scripts (`scripts/jedi-up.sh`, `scripts/jedi-down.sh`, `install.sh`) chargent l’override worker automatiquement s’il est présent. Manuellement : `docker compose -f worker/docker-compose.yml -f worker/docker-compose.override.yml up -d` pour le mode local, ou `docker compose -f worker/docker-compose.yml up -d` seul pour forcer la base neutre (`-f` n’ajoute pas l’override automatiquement avec Compose v5 ; à la racine, `docker compose` sans `-f` découvre `docker-compose.override.yml`).
>
> **Outils à la demande (sans root)** : `jedi-heavy-worker` monte le volume persistant `jedi-worker-tools` dans `/home/jedi/tools` (`JEDI_ALLOW_WORKER_TOOL_INSTALL=1` par défaut, désactivable à `0`). Jedi peut y installer des outils espace utilisateur via `pip`, `npm`, `cargo` ou `go` (sans `apt` ni droits root) via la tâche `tool_install`. Les outils installés survivent aux redémarrages du conteneur.

Le Worker apparaît aussitôt **En ligne** côté API et ses résultats (pseudo-C Ghidra, anomalies Playwright, tests Rust/Go/QEMU/Wine) sont disponibles pour OpenCode et les rapports d’audit.

Pour activer aussi le Worker pwn/kernel (profil `pwn`, image lourde — **vérification `GHIDRA_SHA256` obligatoire**) :
```bash
GHIDRA_SHA256=<sha256_archive_ghidra> docker compose --profile pwn up -d --build
# ou via le script :
./install.sh --ghidra-sha256 <sha256_archive_ghidra> --with-pwn
```
Si `GHIDRA_SHA256` n’est pas renseigné, les deux scripts `install.sh` (racine et `worker/`) ignorent automatiquement le profil `pwn` avec un avertissement afin de ne pas bloquer l’installation. Utilisez `--no-pwn` pour le désactiver explicitement.
