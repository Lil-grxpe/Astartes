export const TOOL_INSTALL_MANAGERS = ['pip', 'npm', 'cargo', 'go'] as const;
export type ToolInstallManager = (typeof TOOL_INSTALL_MANAGERS)[number];

export const MAX_TOOL_INSTALL_PACKAGES = 15;
export const MAX_TOOL_PACKAGE_SPEC_LENGTH = 160;

const MANAGER_PACKAGE_PATTERNS: Record<ToolInstallManager, RegExp> = {
  // PEP 508 name + optional extras + optional comma-separated version constraints (no URLs/flags/spaces)
  pip: /^[a-zA-Z0-9][a-zA-Z0-9._\[\]-]*(?:(?:==|>=|<=|~=|!=|>|<)[a-zA-Z0-9._+-]+(?:,(?:==|>=|<=|~=|!=|>|<)[a-zA-Z0-9._+-]+)*)?$/,
  // npm registry package name (optional @scope/) + optional version/dist-tag (no URLs/tarballs/git/flags)
  npm: /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+(?:@[a-zA-Z0-9._+-]+)?$/,
  // crates.io crate name + optional @version
  cargo: /^[a-zA-Z0-9][a-zA-Z0-9_-]*(?:@[0-9][a-zA-Z0-9._+-]*)?$/,
  // Go module path + optional @version
  go: /^[a-zA-Z0-9][a-zA-Z0-9._~\/-]*(?:@[a-zA-Z0-9._+-]+)?$/,
};

const FORBIDDEN_SPEC_SUBSTRINGS = ['..', '://', 'git+', 'file:', 'ssh:', 'http:', 'https:'];

export interface ValidatedToolInstallRequest {
  manager: ToolInstallManager;
  packages: string[];
}

export function isToolInstallManager(value: unknown): value is ToolInstallManager {
  return (
    typeof value === 'string' &&
    (TOOL_INSTALL_MANAGERS as readonly string[]).includes(value.trim().toLowerCase())
  );
}

/**
 * Strict validation for user-space tool installations inside `jedi-static` and `jedi-dynamic`.
 * Blocks root package managers (`apt`, `apk`, etc.), CLI flags, URLs, path traversal, and shell characters.
 */
export function validateToolInstallRequest(
  rawManager: unknown,
  rawPackages: unknown,
): ValidatedToolInstallRequest {
  const manager = typeof rawManager === 'string' ? rawManager.trim().toLowerCase() : '';
  if (!isToolInstallManager(manager)) {
    throw new Error(
      `Gestionnaire refusé ("${manager || 'vide'}"). Seuls ${TOOL_INSTALL_MANAGERS.join(', ')} sont autorisés en espace utilisateur dans jedi-static / jedi-dynamic (les paquets système root comme apt se configurent via EXTRA_APT_PACKAGES au build Docker).`,
    );
  }

  if (!Array.isArray(rawPackages) || rawPackages.length === 0) {
    throw new Error('Indiquez entre 1 et 15 paquets à installer dans "packages".');
  }
  if (rawPackages.length > MAX_TOOL_INSTALL_PACKAGES) {
    throw new Error(`Trop de paquets demandés (${rawPackages.length}, maximum ${MAX_TOOL_INSTALL_PACKAGES}).`);
  }

  const pattern = MANAGER_PACKAGE_PATTERNS[manager];
  const packages: string[] = [];
  const seen = new Set<string>();

  for (const item of rawPackages) {
    if (typeof item !== 'string') {
      throw new Error('Chaque nom de paquet doit être une chaîne de caractères.');
    }
    const spec = item.trim();
    if (!spec) {
      throw new Error('Nom de paquet vide refusé.');
    }
    if (spec.length > MAX_TOOL_PACKAGE_SPEC_LENGTH) {
      throw new Error(`Spécification de paquet trop longue (max ${MAX_TOOL_PACKAGE_SPEC_LENGTH} caractères).`);
    }
    if (spec.startsWith('-')) {
      throw new Error(`Option/drapeau refusé dans le nom de paquet : "${spec}".`);
    }
    if (/[\s;|&$`\\'"(){}\r\n\0]/.test(spec)) {
      throw new Error(`Caractères interdits dans le nom de paquet : "${spec}".`);
    }
    const lower = spec.toLowerCase();
    if (FORBIDDEN_SPEC_SUBSTRINGS.some((sub) => lower.includes(sub))) {
      throw new Error(`Source de paquet non autorisée (URL/chemin/git interdit) : "${spec}".`);
    }
    if (!pattern.test(spec)) {
      throw new Error(`Nom de paquet invalide pour ${manager} : "${spec}".`);
    }
    if (!seen.has(spec)) {
      seen.add(spec);
      packages.push(spec);
    }
  }

  return { manager, packages };
}
