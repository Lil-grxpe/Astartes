import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const API_TOKEN_FILENAME = 'api-token';
export const API_TOKEN_MAX_LENGTH = 512;

type TokenEnv = Record<string, string | undefined>;

function normalizeToken(raw: string | undefined | null): string | null {
  const token = (raw ?? '').trim();
  if (!token || token.length > API_TOKEN_MAX_LENGTH) return null;
  return token;
}

function readTokenFile(tokenPath: string): string | null {
  try {
    return normalizeToken(fs.readFileSync(tokenPath, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Résout le jeton API du plan de contrôle :
 * 1. JEDI_API_TOKEN s'il est défini (non vide, <= 512 caractères) ;
 * 2. sinon le contenu de `$JEDI_STORE_DIR/api-token` (trim, <= 512) ;
 * 3. sinon null (fichier absent, illisible ou contenu invalide).
 */
export function resolveApiToken(env: TokenEnv, storeDir: string): string | null {
  const rawEnvToken = env.JEDI_API_TOKEN;
  if (typeof rawEnvToken === 'string' && rawEnvToken.trim() !== '') {
    return normalizeToken(rawEnvToken);
  }
  if (!storeDir) return null;
  return readTokenFile(path.join(storeDir, API_TOKEN_FILENAME));
}

/**
 * Garantit l'existence de `$storeDir/api-token` en 0600 et retourne le jeton.
 * - si absent : génère 32 octets aléatoires en hexadécimal (64 caractères) ;
 * - si présent et valide : conserve le jeton et corrige les permissions en 0600 ;
 * - si présent mais vide/trop long : le remplace par un nouveau jeton.
 */
export function ensureApiTokenFile(storeDir: string): string {
  if (!storeDir || !storeDir.trim()) {
    throw new Error('storeDir est requis pour générer le jeton API.');
  }
  const resolvedDir = path.resolve(storeDir);
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });

  const tokenPath = path.join(resolvedDir, API_TOKEN_FILENAME);
  if (fs.existsSync(tokenPath)) {
    // Corrige d'abord des permissions trop larges (ou un mode non lisible) avant de relire.
    try {
      fs.chmodSync(tokenPath, 0o600);
    } catch {
      // Si le chmod échoue (ex. fichier d'un autre propriétaire), la lecture échouera proprement plus bas.
    }
  }
  const existing = readTokenFile(tokenPath);
  if (existing) {
    fs.chmodSync(tokenPath, 0o600);
    return existing;
  }

  const token = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(tokenPath, token, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      const raced = readTokenFile(tokenPath);
      if (raced) {
        fs.chmodSync(tokenPath, 0o600);
        return raced;
      }
      fs.writeFileSync(tokenPath, token, { encoding: 'utf8', mode: 0o600 });
    } else {
      throw err;
    }
  }
  fs.chmodSync(tokenPath, 0o600);
  return token;
}
