#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Jedi — Script d'installation complet (Système 1 + Système 2 Docker/Firecrawl)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

MODE=""
CONTROL_URL="http://127.0.0.1:3000"
CONTROL_URL_EXPLICIT=0
WORKER_TOKEN=""
WORKER_NAME="jedi-heavy-worker-docker"
AUTO_YES=0
INSTALL_SYS_DEPS=0
INSTALL_DOCKER=0
FETCH_RE_CORPUS=1
RE_CORPUS_READY=0
SKIP_BUILD=0
SKIP_TESTS=0
NO_START=0
WITH_PWN=1
WITH_PWN_EXPLICIT=0
GHIDRA_SHA256=""
PWN_SKIPPED_REASON=""

if [[ -t 1 ]]; then
  C_RESET='\033[0m'
  C_BOLD='\033[1m'
  C_BLUE='\033[0;34m'
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[0;33m'
  C_RED='\033[0;31m'
else
  C_RESET='' C_BOLD='' C_BLUE='' C_GREEN='' C_YELLOW='' C_RED=''
fi

info()  { printf "${C_BLUE}[INFO]${C_RESET} %s\n" "$*"; }
ok()    { printf "${C_GREEN}[OK]${C_RESET}   %s\n" "$*"; }
warn()  { printf "${C_YELLOW}[WARN]${C_RESET} %s\n" "$*"; }
err()   { printf "${C_RED}[ERR]${C_RESET}  %s\n" "$*" >&2; }

usage() {
  cat <<'EOF'
Jedi — Script d'installation complet (Système 1 + Système 2)

USAGE:
  ./install.sh [options]

OPTIONS:
  --mode <all|system1|system2>
                                Composants à installer :
                                  all     = Système 1 (API/Sandbox) + Système 2 (Worker Docker)
                                  system1 = API Node + Sandbox locale Linux
                                  system2 = Worker lourd Docker (Rust, Go, Java, PHP, QEMU, Ghidra, Playwright, Wine, Firecrawl)
  --control-url <url>           URL du serveur API Jedi pour le Worker (défaut: http://host.docker.internal:3000)
  --worker-token <token>        Jeton partagé Worker (sinon généré / récupéré automatiquement)
  --worker-name <nom>           Nom du nœud Worker affiché dans Jedi (défaut: jedi-heavy-worker-docker)
  --ghidra-sha256 <hash>        SHA-256 de l'archive Ghidra (requis pour construire le Worker pwn isolé)
  --install-sys-deps            Installe automatiquement les paquets système manquants (gcc, g++, gdb, python3, binutils, util-linux)
  --install-docker              Installe Docker Engine + Compose plugin si absent (Linux apt/dnf)
  --skip-build                  Ignore npm run lint && npm run build
  --skip-tests                  Ignore npm test
  --no-start                    Configure et build sans démarrer les conteneurs Docker
  --with-pwn                    Construit aussi le Worker pwn/kernel (profil pwn, requiert GHIDRA_SHA256)
  --no-pwn                      Ignore le Worker pwn/kernel (image pwn non construite)
  --fetch-re-corpus             Télécharge et indexe le corpus public RE (défaut en modes all/system1)
  --no-fetch-re-corpus          Ignore le téléchargement du corpus public RE
  -y, --yes                     Mode non-interactif (accepte les choix par défaut)
  -h, --help                    Affiche cette aide

EXEMPLES:
  ./install.sh
  ./install.sh --mode all --yes
  ./install.sh --mode system1 --install-sys-deps --yes
  ./install.sh --mode system2 --control-url http://192.168.1.50:3000 --worker-token MON_JETON --yes
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      [[ $# -ge 2 ]] || { err "Valeur manquante pour --mode"; exit 1; }
      MODE="${2:-}"
      shift 2
      ;;
    --control-url)
      [[ $# -ge 2 ]] || { err "Valeur manquante pour --control-url"; exit 1; }
      CONTROL_URL="${2:-}"
      CONTROL_URL_EXPLICIT=1
      shift 2
      ;;
    --worker-token)
      [[ $# -ge 2 ]] || { err "Valeur manquante pour --worker-token"; exit 1; }
      WORKER_TOKEN="${2:-}"
      shift 2
      ;;
    --worker-name)
      [[ $# -ge 2 ]] || { err "Valeur manquante pour --worker-name"; exit 1; }
      WORKER_NAME="${2:-}"
      shift 2
      ;;
    --ghidra-sha256)
      [[ $# -ge 2 ]] || { err "Valeur manquante pour --ghidra-sha256"; exit 1; }
      GHIDRA_SHA256="${2:-}"
      shift 2
      ;;
    --install-sys-deps)
      INSTALL_SYS_DEPS=1
      shift
      ;;
    --install-docker)
      INSTALL_DOCKER=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --with-pwn)
      WITH_PWN=1
      WITH_PWN_EXPLICIT=1
      shift
      ;;
    --no-pwn)
      WITH_PWN=0
      shift
      ;;
    --fetch-re-corpus)
      FETCH_RE_CORPUS=1
      shift
      ;;
    --no-fetch-re-corpus)
      FETCH_RE_CORPUS=0
      shift
      ;;
    -y|--yes)
      AUTO_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "Option inconnue : $1"
      usage
      exit 1
      ;;
  esac
done

confirm() {
  local prompt="$1"
  local default_yes="${2:-1}"
  if [[ "$AUTO_YES" -eq 1 ]]; then
    return 0
  fi
  local suffix="[O/n]"
  [[ "$default_yes" -eq 0 ]] && suffix="[o/N]"
  local reply=""
  read -r -p "$prompt $suffix " reply || true
  if [[ -z "$reply" ]]; then
    [[ "$default_yes" -eq 1 ]] && return 0 || return 1
  fi
  case "$reply" in
    o|O|oui|OUI|y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

run_privileged() {
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    err "Privilèges root ou sudo requis pour exécuter : $*"
    return 1
  fi
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

get_env_value() {
  local file="$1"
  local key="$2"
  [[ -f "$file" ]] || return 0
  awk -F= -v k="$key" '
    $0 !~ /^[[:space:]]*#/ && $1 == k {
      sub(/^[^=]*=/, "", $0)
      val = $0
    }
    END { print val }
  ' "$file"
}

set_env_value() {
  local file="$1"
  local key="$2"
  local val="$3"
  local tmp_file
  umask 077
  touch "$file"
  chmod 600 "$file"
  tmp_file="$(mktemp "${file}.XXXXXX")"
  awk -v k="$key" -v v="$val" '
    BEGIN { updated = 0 }
    {
      if ($0 !~ /^[[:space:]]*#/ && index($0, "=") > 0) {
        line_key = substr($0, 1, index($0, "=") - 1)
        if (line_key == k) {
          if (!updated) {
            print k "=" v
            updated = 1
          }
          next
        }
      }
      print $0
    }
    END {
      if (!updated) {
        print k "=" v
      }
    }
  ' "$file" > "$tmp_file"
  mv "$tmp_file" "$file"
  chmod 600 "$file"
}

init_env_from_example() {
  local example_file="$1"
  local target_file="$2"
  if [[ -f "$target_file" ]]; then
    chmod 600 "$target_file"
    return 0
  fi
  umask 077
  if [[ -f "$example_file" ]]; then
    awk '
      /^[[:space:]]*#/ || /^[[:space:]]*$/ { print; next }
      index($0, "=") > 0 {
        k = substr($0, 1, index($0, "=") - 1)
        if (!seen[k]++) print $0
        next
      }
      { print }
    ' "$example_file" > "$target_file"
  else
    : > "$target_file"
  fi
  chmod 600 "$target_file"
}

generate_random_token() {
  if has_cmd openssl; then
    openssl rand -hex 32
  elif has_cmd node; then
    node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"
  elif has_cmd python3; then
    python3 -c "import secrets; print(secrets.token_hex(32))"
  else
    LC_ALL=C tr -dc 'a-f0-9' </dev/urandom | head -c 64
  fi
}

select_mode_if_needed() {
  if [[ -n "$MODE" ]]; then
    case "$MODE" in
      all|system1|system2) return 0 ;;
      *)
        err "Mode invalide '$MODE'. Valeurs attendues : all, system1, system2."
        exit 1
        ;;
    esac
  fi

  if [[ "$AUTO_YES" -eq 1 ]]; then
    MODE="all"
    return 0
  fi

  printf "\n${C_BOLD}=== Installation de Jedi (OpenCode MCP + Sandbox + Workers) ===${C_RESET}\n"
  printf "  1) Complet   — Système 1 (API/MCP/Sandbox) + Système 2 (Worker Docker + Firecrawl)\n"
  printf "  2) Système 1 — API Node + MCP OpenCode + Sandbox locale uniquement\n"
  printf "  3) Système 2 — Worker lourd Docker + Firecrawl uniquement\n"
  local choice=""
  read -r -p "Votre choix [1/2/3] (défaut 1) : " choice || true
  case "${choice:-1}" in
    1) MODE="all" ;;
    2) MODE="system1" ;;
    3) MODE="system2" ;;
    *)
      err "Choix invalide."
      exit 1
      ;;
  esac
}

try_install_os_packages() {
  if has_cmd apt-get; then
    run_privileged apt-get update && run_privileged apt-get install -y "$@"
  elif has_cmd dnf; then
    run_privileged dnf install -y "$@"
  elif has_cmd pacman; then
    run_privileged pacman -Sy --noconfirm --needed "$@"
  elif has_cmd zypper; then
    run_privileged zypper --non-interactive install "$@"
  elif has_cmd apk; then
    run_privileged apk add --no-cache "$@"
  else
    return 1
  fi
}

install_system1_os_deps() {
  local missing=()
  for bin in python3 gcc g++ gcov readelf objdump unshare gdb; do
    if ! has_cmd "$bin"; then
      missing+=("$bin")
    fi
  done

  if [[ "${#missing[@]}" -eq 0 ]]; then
    ok "Outils Linux de compilation/sandbox présents (python3, gcc, g++, gcov, binutils, unshare, gdb)."
    return 0
  fi

  warn "Outils recommandés absents pour la sandbox C/C++/ELF : ${missing[*]}"
  if [[ "$INSTALL_SYS_DEPS" -eq 1 ]] || confirm "Installer les paquets système manquants maintenant ?" 1; then
    local installed=0
    if has_cmd apt-get; then
      try_install_os_packages build-essential gdb python3 binutils util-linux curl ca-certificates && installed=1 || true
    elif has_cmd dnf; then
      try_install_os_packages gcc gcc-c++ make gdb libasan libubsan python3 binutils util-linux curl && installed=1 || true
    elif has_cmd pacman; then
      try_install_os_packages base-devel gdb python binutils util-linux curl && installed=1 || true
    elif has_cmd zypper; then
      try_install_os_packages gcc gcc-c++ make gdb python3 binutils util-linux curl ca-certificates && installed=1 || true
    elif has_cmd apk; then
      try_install_os_packages build-base gdb python3 binutils util-linux curl ca-certificates && installed=1 || true
    fi
    if [[ "$installed" -eq 0 ]]; then
      warn "Impossible d'installer automatiquement les paquets système (droits root/sudo ou gestionnaire de paquets indisponible)."
      warn "Installez manuellement si besoin : ${missing[*]}"
    fi
  else
    warn "Installation des paquets système ignorée (certains tests C/C++ natifs seront limités)."
  fi
}

check_nodejs() {
  if ! has_cmd node || ! has_cmd npm; then
    err "Node.js (>= 22 recommandé, >= 20 requis) et npm sont requis pour le Système 1."
    err "Installez Node.js via https://nodejs.org ou nvm, puis relancez ./install.sh."
    exit 1
  fi

  local major
  major="$(node -p "parseInt(process.versions.node.split('.')[0], 10)")"
  if [[ "$major" -lt 20 ]]; then
    err "Node.js v$major détecté. Version >= 20 requise (>= 22 recommandée)."
    exit 1
  elif [[ "$major" -lt 22 ]]; then
    warn "Node.js $(node -v) détecté. Node.js 22+ est recommandé pour une compatibilité optimale."
  else
    ok "Node.js $(node -v) & npm $(npm -v) détectés."
  fi
}

install_system1() {
  printf "\n${C_BOLD}--- Installation du Système 1 (Web / Atlas / Arène / CLI) ---${C_RESET}\n"
  cd "$SCRIPT_DIR"

  check_nodejs
  install_system1_os_deps

  info "Installation des dépendances npm..."
  if [[ -f "$SCRIPT_DIR/package-lock.json" ]]; then
    npm ci
  else
    npm install
  fi
  ok "Dépendances npm installées."

  init_env_from_example "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
  ok "Fichier .env prêt (droits 0600)."

  # Jeton API local par défaut : $JEDI_STORE_DIR/api-token (fallback .jedi-store), jamais affiché.
  if bash "$SCRIPT_DIR/scripts/ensure-api-token.sh"; then
    ok "Jeton API local prêt (fichier api-token en 0600, non affiché)."
  else
    warn "Jeton API local non généré (l'API démarrera sans jeton local si JEDI_API_TOKEN est vide)."
  fi

  if [[ "$MODE" == "all" ]]; then
    local existing_fc
    existing_fc="$(get_env_value "$SCRIPT_DIR/.env" "FIRECRAWL_API_URL")"
    if [[ -z "$existing_fc" ]]; then
      set_env_value "$SCRIPT_DIR/.env" "FIRECRAWL_API_URL" "http://127.0.0.1:3002"
      info "FIRECRAWL_API_URL défini sur http://127.0.0.1:3002 dans .env."
    fi
  fi

  if [[ "$AUTO_YES" -eq 0 ]]; then
    local gemini_key
    gemini_key="$(get_env_value "$SCRIPT_DIR/.env" "GEMINI_API_KEY")"
    if [[ -z "$gemini_key" ]]; then
      printf "\n"
      info "Aucune clé GEMINI_API_KEY définie dans .env (Jedi reste utilisable en mode hors-ligne déterministe)."
      read -r -p "Entrez GEMINI_API_KEY (ou Entrée pour configurer plus tard dans .env) : " input_gemini || true
      if [[ -n "${input_gemini:-}" ]]; then
        set_env_value "$SCRIPT_DIR/.env" "GEMINI_API_KEY" "$input_gemini"
        ok "GEMINI_API_KEY enregistrée dans .env."
      fi
    fi
  fi

  if [[ "$SKIP_BUILD" -eq 0 ]]; then
    info "Vérification TypeScript et build frontend..."
    npm run lint
    npm run build
    ok "Build Système 1 validé."
  fi

  if [[ "$SKIP_TESTS" -eq 0 ]]; then
    info "Exécution de la suite de tests Jedi..."
    if npm test; then
      ok "Tous les tests Système 1 passent."
    elif ! has_cmd gdb; then
      warn "Certains tests ont échoué et gdb est absent (installez gdb puis relancez npm test)."
    else
      warn "Certains tests ont échoué (l'installation continue ; consultez la sortie ci-dessus ou relancez npm test)."
    fi
  fi
}

ensure_docker() {
  if has_cmd docker && docker compose version >/dev/null 2>&1; then
    ok "Docker ($(docker --version)) et Docker Compose v2 détectés."
  else
    warn "Docker et/ou le plugin Docker Compose v2 sont absents."
    if [[ "$INSTALL_DOCKER" -eq 1 ]] || confirm "Installer Docker Engine + Docker Compose v2 ?" 0; then
      if has_cmd apt-get; then
        run_privileged apt-get update
        run_privileged apt-get install -y ca-certificates curl gnupg
        if has_cmd apt-cache && apt-cache show docker.io >/dev/null 2>&1 && apt-cache show docker-compose-v2 >/dev/null 2>&1; then
          run_privileged apt-get install -y docker.io docker-compose-v2
        else
          local tmp_script
          tmp_script="$(mktemp)"
          curl -fsSL https://get.docker.com -o "$tmp_script"
          run_privileged sh "$tmp_script"
          rm -f "$tmp_script"
        fi
        run_privileged systemctl enable --now docker || true
      elif has_cmd dnf; then
        run_privileged dnf install -y dnf-plugins-core docker docker-compose docker-compose-switch docker-compose-plugin || {
          local tmp_script
          tmp_script="$(mktemp)"
          curl -fsSL https://get.docker.com -o "$tmp_script"
          run_privileged sh "$tmp_script"
          rm -f "$tmp_script"
        }
        run_privileged systemctl enable --now docker || true
        if [[ -n "${SUDO_USER:-}" ]] && getent group docker >/dev/null 2>&1; then
          run_privileged usermod -aG docker "$SUDO_USER"
          warn "Le groupe docker a été ajouté à $SUDO_USER; une nouvelle session est nécessaire."
        fi
      else
        err "Installation automatique de Docker non prise en charge sur cet OS. Installez Docker Desktop / Engine puis relancez."
        exit 1
      fi
    else
      err "Docker + Docker Compose v2 sont indispensables pour le Système 2."
      exit 1
    fi
  fi

  if ! docker info >/dev/null 2>&1; then
    warn "Le démon Docker ne répond pas pour l'utilisateur courant (vérifiez systemctl start docker ou le groupe docker)."
    if [[ "${EUID:-$(id -u)}" -ne 0 ]] && has_cmd sudo && sudo docker info >/dev/null 2>&1; then
      warn "Docker fonctionne via sudo — ajoutez votre utilisateur au groupe docker : sudo usermod -aG docker \$USER"
    else
      err "Démarrez le service Docker avant de lancer la pile Système 2."
      exit 1
    fi
  fi
}

try_fetch_token_from_server() {
  local base_url="$1"
  # Pour un appel local si host.docker.internal n'est pas résolu depuis l'hôte
  local probe_url="${base_url/host.docker.internal/127.0.0.1}"
  probe_url="${probe_url%/}"

  if ! has_cmd curl; then
    return 1
  fi
  if ! curl -fsS --max-time 2 "${probe_url}/api/health" >/dev/null 2>&1; then
    return 1
  fi

  local resp=""
  resp="$(curl -fsS --max-time 4 -X POST "${probe_url}/api/workers/token" 2>/dev/null || true)"
  [[ -n "$resp" ]] || return 1

  if has_cmd node; then
    node -e "try{const d=JSON.parse(process.argv[1]);if(d&&d.token)process.stdout.write(d.token)}catch{}" "$resp"
  elif has_cmd python3; then
    python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(d.get('token',''), end='')" "$resp"
  fi
}

resolve_worker_token() {
  local worker_env="$SCRIPT_DIR/worker/.env"
  local root_env="$SCRIPT_DIR/.env"

  if [[ -n "$WORKER_TOKEN" ]]; then
    if [[ "$MODE" == "all" && -f "$root_env" ]]; then
      local root_tok
      root_tok="$(get_env_value "$root_env" "JEDI_WORKER_TOKEN")"
      if [[ -z "$root_tok" ]]; then
        set_env_value "$root_env" "JEDI_WORKER_TOKEN" "$WORKER_TOKEN"
        info "JEDI_WORKER_TOKEN synchronisé dans .env (Système 1)."
      fi
    fi
    return 0
  fi

  local existing_worker_tok=""
  existing_worker_tok="$(get_env_value "$worker_env" "JEDI_WORKER_TOKEN")"
  if [[ -n "$existing_worker_tok" ]]; then
    WORKER_TOKEN="$existing_worker_tok"
    ok "Jeton Worker existant conservé dans worker/.env."
    if [[ "$MODE" == "all" && -f "$root_env" && -z "$(get_env_value "$root_env" "JEDI_WORKER_TOKEN")" ]]; then
      set_env_value "$root_env" "JEDI_WORKER_TOKEN" "$WORKER_TOKEN"
    fi
    return 0
  fi

  if [[ -f "$root_env" ]]; then
    local root_tok
    root_tok="$(get_env_value "$root_env" "JEDI_WORKER_TOKEN")"
    if [[ -n "$root_tok" ]]; then
      WORKER_TOKEN="$root_tok"
      ok "Jeton Worker repris depuis .env (Système 1)."
      return 0
    fi
  fi

  # Si le serveur Système 1 est déjà démarré, proposer/tenter l'appairage API direct
  local api_tok=""
  api_tok="$(try_fetch_token_from_server "$CONTROL_URL" || true)"
  if [[ -n "$api_tok" ]]; then
    WORKER_TOKEN="$api_tok"
    ok "Jeton d'appairage généré automatiquement via l'API Jedi active."
    return 0
  fi

  if [[ "$MODE" == "all" ]]; then
    WORKER_TOKEN="$(generate_random_token)"
    set_env_value "$root_env" "JEDI_WORKER_TOKEN" "$WORKER_TOKEN"
    ok "Jeton d'appairage dual-système généré et partagé entre .env et worker/.env."
    return 0
  fi

  if [[ "$AUTO_YES" -eq 0 ]]; then
    printf "\n"
    info "Aucun jeton Worker trouvé. Générez-en un dans Jedi -> Arène -> Système 2 (ou laissez vide pour le renseigner plus tard)."
    read -r -p "Entrez JEDI_WORKER_TOKEN : " input_tok || true
    WORKER_TOKEN="${input_tok:-}"
  fi

  if [[ -z "$WORKER_TOKEN" ]]; then
    warn "JEDI_WORKER_TOKEN non renseigné. Complétez worker/.env avant de démarrer le Worker si le serveur Jedi est distant."
  fi
}

install_system2() {
  printf "\n${C_BOLD}--- Installation du Système 2 (Worker Lourd Docker + Firecrawl) ---${C_RESET}\n"
  local worker_dir="$SCRIPT_DIR/worker"
  if [[ ! -f "$worker_dir/docker-compose.yml" ]]; then
    err "Fichier introuvable : $worker_dir/docker-compose.yml"
    exit 1
  fi

  ensure_docker

  if [[ "$CONTROL_URL_EXPLICIT" -eq 0 && "$AUTO_YES" -eq 0 && "$MODE" == "system2" ]]; then
    read -r -p "URL du serveur Web Jedi [$CONTROL_URL] : " input_url || true
    [[ -n "${input_url:-}" ]] && CONTROL_URL="$input_url"
  fi

  init_env_from_example "$worker_dir/.env.example" "$worker_dir/.env"
  set_env_value "$worker_dir/.env" "JEDI_CONTROL_URL" "$CONTROL_URL"
  set_env_value "$worker_dir/.env" "JEDI_WORKER_NAME" "$WORKER_NAME"

  resolve_worker_token
  if [[ -n "$WORKER_TOKEN" ]]; then
    set_env_value "$worker_dir/.env" "JEDI_WORKER_TOKEN" "$WORKER_TOKEN"
  fi
  if [[ -z "$GHIDRA_SHA256" ]]; then
    GHIDRA_SHA256="$(get_env_value "$worker_dir/.env" "GHIDRA_SHA256")"
  fi
  if [[ -z "$GHIDRA_SHA256" && -f "$SCRIPT_DIR/.env" ]]; then
    GHIDRA_SHA256="$(get_env_value "$SCRIPT_DIR/.env" "GHIDRA_SHA256")"
  fi
  if [[ -n "$GHIDRA_SHA256" ]]; then
    set_env_value "$worker_dir/.env" "GHIDRA_SHA256" "$GHIDRA_SHA256"
  fi
  ok "Configuration worker/.env prête (droits 0600)."

  if [[ "$WITH_PWN" -eq 1 && -z "$GHIDRA_SHA256" ]]; then
    if [[ "$WITH_PWN_EXPLICIT" -eq 1 ]]; then
      err "--with-pwn exige GHIDRA_SHA256 (définissez GHIDRA_SHA256 dans .env/worker/.env ou passez --ghidra-sha256 <hash>)."
      exit 1
    fi
    PWN_SKIPPED_REASON="GHIDRA_SHA256 non défini"
    warn "GHIDRA_SHA256 non défini : le worker pwn isolé est ignoré (renseignez GHIDRA_SHA256 puis relancez avec --with-pwn)."
    WITH_PWN=0
  fi

  local compose_args=(-f "$worker_dir/docker-compose.yml" --env-file "$worker_dir/.env")
  if [[ -f "$worker_dir/docker-compose.override.yml" ]]; then
    compose_args+=(-f "$worker_dir/docker-compose.override.yml")
  fi
  if [[ "$WITH_PWN" -eq 1 ]]; then
    compose_args+=(--profile pwn)
  fi

  if [[ "$NO_START" -eq 1 ]]; then
    info "Option --no-start active : construction des images sans démarrer les conteneurs..."
    docker compose "${compose_args[@]}" build
    ok "Images Système 2 construites."
    return 0
  fi

  local pwn_label=""
  if [[ "$WITH_PWN" -eq 1 ]]; then
    pwn_label=" + Worker pwn/kernel"
  fi
  info "Construction et démarrage de la pile Docker Système 2 (Ghidra, QEMU, Rust/Go/Java/PHP, Playwright, Wine, Firecrawl${pwn_label})..."
  info "Le premier build télécharge Ghidra, Playwright et les toolchains (plusieurs minutes)."
  docker compose "${compose_args[@]}" up -d --build
  ok "Conteneurs Système 2 démarrés."
  docker compose "${compose_args[@]}" ps
}

print_summary() {
  printf "\n${C_BOLD}=== Installation Jedi terminée ===${C_RESET}\n"
  if [[ "$MODE" == "all" || "$MODE" == "system1" ]]; then
    printf "  • Système 1 : démarrer le poste Web & API sur http://localhost:3000 :\n"
    printf "      npm run dev              (développement)\n"
    printf "      NODE_ENV=production npm start  (production après npm run build)\n"
  fi
  if [[ "$MODE" == "all" || "$MODE" == "system2" ]]; then
    printf "  • Système 2 : pile Docker configurée pour %s\n" "$CONTROL_URL"
    printf "      Logs Worker : docker compose -f worker/docker-compose.yml logs -f jedi-heavy-worker\n"
    if [[ "$WITH_PWN" -eq 1 ]]; then
      printf "      Logs Worker pwn : docker compose -f worker/docker-compose.yml --profile pwn logs -f jedi-pwn-worker\n"
    elif [[ -n "$PWN_SKIPPED_REASON" ]]; then
      printf "      Worker pwn : ignoré (%s — ajoutez GHIDRA_SHA256 puis relancez avec --with-pwn)\n" "$PWN_SKIPPED_REASON"
    fi
    printf "      Firecrawl   : http://localhost:3002\n"
  fi
  if [[ "$RE_CORPUS_READY" -eq 1 ]]; then
    printf "  • Corpus RAG RE (scripts/re-corpus-urls.txt) : .jedi-store/re-corpus/ + .jedi-store/jedi.sqlite\n"
  fi
  printf "\n"
}

port_in_use() {
  local port="$1"
  if has_cmd ss; then
    ss -ltn 2>/dev/null | awk -v p=":${port}" 'NR > 1 && index($4, p) { found=1 } END { exit(found ? 0 : 1) }'
    return $?
  fi
  if has_cmd lsof; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi
  (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1
}

preflight_installation() {
  local required_mb=2048
  local available_mb=0

  info "Préflight d'installation..."

  if ! has_cmd bash || [[ "$(uname -s)" != "Linux" ]]; then
    warn "Jedi est optimisé pour Linux. Certaines fonctions système peuvent être indisponibles."
  fi

  if [[ "$MODE" == "all" || "$MODE" == "system1" ]]; then
    check_nodejs
  fi

  if [[ "$MODE" == "all" || "$MODE" == "system2" ]]; then
    required_mb=8192
    [[ "$WITH_PWN" -eq 1 ]] && required_mb=15360

    if ! has_cmd docker || ! docker compose version >/dev/null 2>&1; then
      warn "Docker ou Docker Compose v2 sera vérifié avant le démarrage du Système 2."
    elif docker info >/dev/null 2>&1; then
      ok "Démon Docker accessible."
    else
      warn "Démon Docker indisponible pour l'utilisateur courant."
    fi

    if [[ "$CONTROL_URL_EXPLICIT" -eq 0 && "$CONTROL_URL" == "http://host.docker.internal:3000" && "$MODE" == "system2" ]]; then
      warn "Mode system2: utilisez --control-url avec l'adresse réelle du poste Jedi si celui-ci est distant."
    fi
    if [[ "$CONTROL_URL" != http://* && "$CONTROL_URL" != https://* ]]; then
      err "JEDI_CONTROL_URL doit commencer par http:// ou https:// : $CONTROL_URL"
      exit 1
    fi

    local worker_token=""
    worker_token="$(get_env_value "$SCRIPT_DIR/worker/.env" "JEDI_WORKER_TOKEN")"
    if [[ -z "$WORKER_TOKEN" && -z "$worker_token" && "$MODE" == "system2" ]]; then
      warn "Aucun JEDI_WORKER_TOKEN trouvé; le Worker n'apparaîtra pas dans Jedi sans appairage."
    fi
  fi

  if has_cmd df; then
    available_mb="$(df -Pm "$SCRIPT_DIR" 2>/dev/null | awk 'NR==2 { print $4 }')"
    if [[ "$available_mb" =~ ^[0-9]+$ ]] && (( available_mb < required_mb )); then
      warn "Espace disque faible: ${available_mb} MB disponibles, environ ${required_mb} MB recommandés."
    elif [[ "$available_mb" =~ ^[0-9]+$ ]]; then
      ok "Espace disque disponible: ${available_mb} MB."
    fi
  fi

  if [[ -r /proc/meminfo ]]; then
    local mem_kb=0
    mem_kb="$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo)"
    if [[ "$mem_kb" =~ ^[0-9]+$ ]] && (( mem_kb < 4096000 )); then
      warn "Mémoire disponible faible pour les Workers Docker (moins de 4 GB)."
    fi
  fi

  if [[ "$NO_START" -eq 0 ]]; then
    if [[ "$MODE" == "all" || "$MODE" == "system1" ]] && port_in_use 3000; then
      warn "Le port 3000 semble déjà occupé; vérifiez les conflits ou définissez JEDI_PORT."
    fi
    if [[ "$MODE" == "all" || "$MODE" == "system2" ]] && port_in_use 3002; then
      warn "Le port 3002 semble déjà occupé; Firecrawl risque de ne pas démarrer."
    fi
  fi

  for env_file in "$SCRIPT_DIR/.env" "$SCRIPT_DIR/worker/.env"; do
    if [[ -f "$env_file" ]]; then
      if [[ "$(stat -c '%a' "$env_file" 2>/dev/null || true)" != "600" ]]; then
        warn "Permissions recommandées 0600 absentes: $env_file"
      fi
    fi
  done

  ok "Préflight terminé."
}

main() {
  select_mode_if_needed

  case "$MODE" in
    all|system1|system2) ;;
    *)
      err "Mode invalide: ${MODE:-vide}. Attendu: all, system1 ou system2."
      exit 1
      ;;
  esac

  preflight_installation

  case "$MODE" in
    all)
      install_system1
      install_system2
      ;;
    system1)
      install_system1
      ;;
    system2)
      install_system2
      ;;
  esac

  if [[ "$FETCH_RE_CORPUS" == "1" ]]; then
    if [[ "$MODE" == "system2" ]]; then
      info "Corpus RAG RE non requis en mode $MODE (téléchargé et indexé par le Système 1)."
    elif [[ -x "$SCRIPT_DIR/scripts/fetch-re-corpus.sh" ]]; then
      if "$SCRIPT_DIR/scripts/fetch-re-corpus.sh"; then
        RE_CORPUS_READY=1
      else
        warn "Téléchargement du corpus RE incomplet ou hors-ligne (l'installation continue). Relancez plus tard : ./scripts/fetch-re-corpus.sh"
      fi
    else
      warn "Script introuvable : $SCRIPT_DIR/scripts/fetch-re-corpus.sh (corpus RE ignoré)."
    fi
  else
    info "Téléchargement du corpus RE ignoré (--no-fetch-re-corpus)."
  fi

  print_summary
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main
fi
