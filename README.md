# Jedi-REA

Plateforme locale et légère d’analyse défensive (Linux, Windows, Android) pilotée par **MCP** et **CLI**, sans SDK LLM embarqué ni pile web/scraping lourde.

## Démarrage rapide

### 1. En mode MCP local (0 conteneur Docker)
Générer la configuration pour votre client MCP (`claude`, `cursor`, `opencode`, `codex`) :

```bash
npm run cli -- setup --client opencode
# Ajouter --write (et --force si le fichier existe) pour écrire le fichier
```

### 2. Avec Docker (2 conteneurs workers : statique & dynamique)
- **`jedi-static`** (`worker/Dockerfile.static`) : analyse statique (Ghidra, JADX, `apktool`, `binutils`, `elfutils`, `osslsigncode`, `yara`, `7z`, Go, Rust, Node 22, Python 3).
- **`jedi-dynamic`** (`worker/Dockerfile.dynamic`) : analyse dynamique isolée (GDB + GEF, `strace`, `ltrace`, `valgrind`, `afl++`, QEMU user/system, Wine 32/64, `pwntools`, `ROPgadget`, `ropper`, `z3`, `angr`, `seccomp-tools`, Go, Rust, Node 22, Python 3) sur réseau interne `internal: true` avec `read_only: true` et `SYS_PTRACE`.

```bash
npm run docker:up     # Démarre jedi-control + jedi-static + jedi-dynamic
npm run docker:down   # Arrête la pile (volumes persistants conservés)
```

Via le script shell : `./scripts/jedi-up.sh` et `./scripts/jedi-down.sh` (qui gèrent `worker/docker-compose.yml` + l’API locale).

## Installer des outils additionnels dans chaque conteneur

### 1. À la compilation (`apt` / `pip`, recommandé pour `jedi-dynamic`)
Renseignez dans `.env` ou en variable d’environnement avant `docker compose build` :

```bash
# Paquets système ou Python additionnels dans jedi-static
STATIC_EXTRA_APT_PACKAGES="radare2" STATIC_EXTRA_PIP_PACKAGES="pefile" docker compose build jedi-static

# Paquets système ou Python additionnels dans jedi-dynamic (hors-ligne par défaut à l'exécution)
DYNAMIC_EXTRA_APT_PACKAGES="lsof tcpdump" DYNAMIC_EXTRA_PIP_PACKAGES="ipython" docker compose build jedi-dynamic
```

Les paquets installés au build sont immuables dans l’image.

### 2. À chaud en espace utilisateur (volume persistant `/home/jedi/tools`)
Chaque conteneur dispose d’un volume Docker persistant (`jedi-static-tools` et `jedi-dynamic-tools`) et accepte `pip`, `npm`, `cargo` et `go` sans privilèges root via `jedi_worker` :

```json
{
  "action": "dispatch",
  "kind": "tool_install",
  "target": "static",
  "manager": "pip",
  "packages": ["lief", "capstone"]
}
```

- `target: "static"` cible `jedi-static` (accès réseau standard).
- `target: "dynamic"` cible `jedi-dynamic` (par défaut réseau `internal: true`, donc sans accès Internet ; utilisez `DYNAMIC_EXTRA_*` au build ou un override réseau temporaire pour installer depuis un registre distant).
- `apt` / root, URLs directes, `git+` et drapeaux shell restent strictement refusés.

## Référence et vérification
- Catalogue auto-généré des outils MCP, commandes CLI et routes HTTP : [`REFERENCE.md`](./REFERENCE.md)
- Vérifications : `npm test`, `npm run test:mcp`, `npm run test:isolation:static`, `npm run reference:check`, `npm run build`
