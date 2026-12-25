#!/usr/bin/env bash
# Garantit l'existence du jeton API local ($JEDI_STORE_DIR/api-token, 0600)
# sans jamais afficher le jeton. Respecte .env (JEDI_STORE_DIR) comme le serveur.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js absent : jeton API local non généré." >&2
  exit 1
fi

state="$(
  cd "$REPO_DIR"
  node --import tsx -e '
    (async () => {
      try {
        const dotenv = await import("dotenv");
        if (typeof dotenv.config === "function") dotenv.config({ quiet: true });
      } catch {}
      const fs = await import("node:fs");
      const path = await import("node:path");
      const { ensureApiTokenFile } = await import("./server/apiToken.ts");
      const rawStoreDir = (process.env.JEDI_STORE_DIR || "").trim();
      const storeDir = rawStoreDir || path.join(process.cwd(), ".jedi-store");
      const tokenPath = path.join(storeDir, "api-token");
      const existed = fs.existsSync(tokenPath);
      ensureApiTokenFile(storeDir);
      process.stdout.write(existed ? "existing" : "created");
    })().catch((err) => {
      console.error(err && err.message ? err.message : String(err));
      process.exit(1);
    });
  '
)" || {
  echo "Génération du jeton API local impossible (vérifiez tsx et les droits du store)." >&2
  exit 1
}

if [[ "$state" == "created" ]]; then
  echo "Jeton API local créé dans \$JEDI_STORE_DIR/api-token (défaut .jedi-store/api-token), permissions 0600."
else
  echo "Jeton API local présent dans \$JEDI_STORE_DIR/api-token (défaut .jedi-store/api-token), permissions 0600 vérifiées."
fi
