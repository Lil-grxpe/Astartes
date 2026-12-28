# Jedi-REA

Plateforme locale et légère d’analyse défensive (Linux, Windows, Android) pilotée par **MCP** et **CLI**, sans SDK LLM embarqué ni pile web/scraping lourde.

## Démarrage rapide

### 1. En mode MCP local (0 conteneur Docker)
Générer la configuration pour votre client MCP (`claude`, `cursor`, `opencode`, `codex`) :

```bash
npm run cli -- setup --client opencode
# Ajouter --write (et --force si le fichier existe) pour écrire le fichier
```

### 2. Avec Docker (noyau léger par défaut)
- **Par défaut (2 conteneurs)** : `jedi-control` + `jedi-worker` (Ubuntu 24.04, Node 22, Python 3, `binutils`, `elfutils`, `gdb`, `strace`, `p7zip-full`, `osslsigncode`, `yara`).
  ```bash
  npm run docker:up
  ```
- **Optionnel `--profile heavy`** : ajoute `jedi-heavy-worker` (Ghidra, JADX, `apktool`, Wine, Go, Rust, QEMU).
  ```bash
  npm run docker:up:heavy
  ```
- **Optionnel `--profile pwn`** : ajoute `jedi-pwn-worker` (réseau `internal: true`, `read_only: true`, `SYS_PTRACE`).
  ```bash
  npm run docker:up:pwn
  ```
- **Tout activer / tout arrêter** :
  ```bash
  npm run docker:up:all
  npm run docker:down
  ```
- Via le script shell : `./scripts/jedi-up.sh [--heavy] [--pwn] [--all]` (ou `JEDI_HEAVY_WORKER=true` / `JEDI_PWN_NATIVE_EXEC=true` dans `.env`).

## Outils à la demande
L’installation de paquets est autorisée uniquement en **espace utilisateur** (non-root, `/home/jedi/tools`) dans le worker Docker :
- Worker léger : `pip`, `npm`.
- Worker `heavy` : `pip`, `npm`, `cargo`, `go`.
- `apt` / root, URLs directes, `git+` et drapeaux shell sont refusés.

## Référence et vérification
- Catalogue auto-généré des outils MCP, commandes CLI et routes HTTP : [`REFERENCE.md`](./REFERENCE.md)
- Vérifications : `npm test`, `npm run test:mcp`, `npm run test:isolation:static`, `npm run reference:check`, `npm run build`
