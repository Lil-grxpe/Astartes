/**
 * Defensive Cyber-Skills profiles, real subdomain alias normalization, and
 * bilingual FR <-> EN RE query expansion.
 *
 * Grounded directly in cloned mukul975/Anthropic-Cybersecurity-Skills (commit 80a9124, 818 skills).
 * Note: red-teaming / red-team / penetration-testing are strictly excluded from defensive profiles.
 */

export interface SkillProfileSpec {
  id: string;
  label: string;
  description: string;
  defaultEnabled: boolean;
  subdomains: readonly string[];
  platforms: readonly ('linux' | 'windows' | 'android' | 'firmware' | 'source' | 'infra')[];
}

/** Canonical alias normalization discovered in commit 80a9124. */
export const SUBDOMAIN_ALIASES: Readonly<Record<string, string>> = {
  'firmware-analysis': 'hardware-firmware-security',
  'firmware-security': 'hardware-firmware-security',
  'identity-and-access-management': 'identity-access-management',
  'identity-security': 'identity-access-management',
  'ot-security': 'ot-ics-security',
  'zero-trust': 'zero-trust-architecture',
  'red-team': 'red-teaming',
};

/** Offensive-only subdomains strictly excluded from defensive profiles by policy. */
export const OFFENSIVE_EXCLUDED_SUBDOMAINS: readonly string[] = [
  'red-teaming',
  'red-team',
  'penetration-testing',
];

export const RE_CORE_SUBDOMAINS: readonly string[] = [
  'malware-analysis',
  'digital-forensics',
  'hardware-firmware-security',
  'firmware-analysis',
  'firmware-security',
  'offensive-security',
];

export const CYBER_SKILL_PROFILES: readonly SkillProfileSpec[] = [
  {
    id: 're-core',
    label: 'RE Core (88 skills)',
    description: 'Socle par défaut : analyse de malwares, forensique numérique, firmware et analyse défensive de failles binaires.',
    defaultEnabled: true,
    subdomains: RE_CORE_SUBDOMAINS,
    platforms: ['linux', 'windows', 'firmware'],
  },
  {
    id: 'android-mobile',
    label: 'Android & Mobile',
    description: 'Ajoute mobile-security pour l’audit APK/AAB/DEX, JADX, signatures, Flutter/IL2CPP et pont JNI.',
    defaultEnabled: false,
    subdomains: ['mobile-security'],
    platforms: ['android'],
  },
  {
    id: 'windows-dfir',
    label: 'Windows & DFIR',
    description: 'Ajoute endpoint-security, incident-response, ransomware-defense, threat-hunting et threat-detection.',
    defaultEnabled: false,
    subdomains: ['endpoint-security', 'incident-response', 'ransomware-defense', 'threat-hunting', 'threat-detection'],
    platforms: ['windows', 'linux'],
  },
  {
    id: 'appsec-defense',
    label: 'AppSec & Crypto Defense',
    description: 'Ajoute application-security, web-application-security, api-security, cryptography, supply-chain-security et vulnerability-management.',
    defaultEnabled: false,
    subdomains: [
      'application-security',
      'web-application-security',
      'api-security',
      'cryptography',
      'supply-chain-security',
      'vulnerability-management',
    ],
    platforms: ['source', 'linux', 'windows'],
  },
  {
    id: 'infra-soc-defense',
    label: 'Infra, Containers & SOC',
    description: 'Ajoute container-security, network-security, cloud-security, soc-operations, security-operations et threat-intelligence.',
    defaultEnabled: false,
    subdomains: [
      'container-security',
      'network-security',
      'cloud-security',
      'soc-operations',
      'security-operations',
      'threat-intelligence',
    ],
    platforms: ['infra', 'linux'],
  },
  {
    id: 'ot-ai-defense',
    label: 'OT / ICS, AI & DevSecOps',
    description: 'Ajoute ot-ics-security (et alias ot-security), ai-security, devsecops et phishing-defense.',
    defaultEnabled: false,
    subdomains: ['ot-ics-security', 'ot-security', 'ai-security', 'devsecops', 'phishing-defense'],
    platforms: ['firmware', 'infra', 'source'],
  },
  {
    id: 'full-defensive',
    label: 'Full Defensive Catalog',
    description: 'Active tous les profils défensifs ci-dessus tout en excluant red-teaming, red-team et penetration-testing.',
    defaultEnabled: false,
    subdomains: [
      ...RE_CORE_SUBDOMAINS,
      'mobile-security',
      'endpoint-security',
      'incident-response',
      'ransomware-defense',
      'threat-hunting',
      'threat-detection',
      'application-security',
      'web-application-security',
      'api-security',
      'cryptography',
      'supply-chain-security',
      'vulnerability-management',
      'container-security',
      'network-security',
      'cloud-security',
      'soc-operations',
      'security-operations',
      'threat-intelligence',
      'ot-ics-security',
      'ot-security',
      'ai-security',
      'devsecops',
      'phishing-defense',
    ],
    platforms: ['linux', 'windows', 'android', 'firmware', 'source', 'infra'],
  },
];

export function normalizeSkillSubdomain(raw: string): string {
  const key = raw.trim().toLowerCase();
  return SUBDOMAIN_ALIASES[key] ?? key;
}

export function isOffensiveExcludedSubdomain(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return OFFENSIVE_EXCLUDED_SUBDOMAINS.includes(lower) || OFFENSIVE_EXCLUDED_SUBDOMAINS.includes(normalizeSkillSubdomain(lower));
}

export function resolveSkillProfileSubdomains(profileIds: string[]): {
  profiles: string[];
  subdomains: string[];
  excludedOffensive: string[];
} {
  const requested = profileIds.length > 0 ? profileIds : ['re-core'];
  const validProfiles: string[] = [];
  const subSet = new Set<string>();

  for (const id of requested) {
    const spec = CYBER_SKILL_PROFILES.find((p) => p.id === id.trim().toLowerCase());
    if (!spec) {
      throw new Error(`Unknown skill profile "${id}". Available: ${CYBER_SKILL_PROFILES.map((p) => p.id).join(', ')}`);
    }
    if (!validProfiles.includes(spec.id)) validProfiles.push(spec.id);
    for (const s of spec.subdomains) {
      if (!isOffensiveExcludedSubdomain(s)) subSet.add(s);
    }
  }

  return {
    profiles: validProfiles,
    subdomains: [...subSet],
    excludedOffensive: [...OFFENSIVE_EXCLUDED_SUBDOMAINS],
  };
}

/** Deterministic FR <-> EN synonym map for RE/DFIR/Android/Windows queries. */
const FR_EN_SYNONYMS: ReadonlyArray<readonly [RegExp, readonly string[]]> = [
  [/\b(m[eé]moire|tas|pile)\b/i, ['memory', 'heap', 'stack']],
  [/\bd[eé]bordement\b/i, ['overflow', 'buffer']],
  [/\b(cha[iî]ne|chaine|texte)\b/i, ['string', 'strings']],
  [/\b(d[eé]compil\w*|retro[- ]?ing\w*|r[eé]tro[- ]?ing\w*)\b/i, ['decompile', 'reverse', 'engineering', 'ghidra']],
  [/\bsignature\b/i, ['signature', 'authenticode', 'signing', 'certificate']],
  [/\b(journal|journaux)\b/i, ['log', 'logs', 'evtx', 'event']],
  [/\b(noyau|pilote)\b/i, ['kernel', 'driver']],
  [/\b(ran[cç]ongiciel|logiciel\s+malveillant|maliciel)\b/i, ['ransomware', 'malware']],
  [/\b(correctif|rustine)\b/i, ['patch', 'diff', 'fix']],
  [/\b(binaire|ex[eé]cutable)\b/i, ['binary', 'elf', 'pe', 'executable']],
  [/\b(fuite|vuln[eé]rabilit[eé]|faille)\b/i, ['vulnerability', 'leak', 'cve']],
  [/\b(r[eé]seau|paquet|trafic)\b/i, ['network', 'pcap', 'packet', 'traffic']],
  [/\b(enqu[eê]te|forensique)\b/i, ['forensics', 'dfir', 'incident']],
  [/\b(chiffr\w*|cryptograph\w*)\b/i, ['encryption', 'crypto', 'cipher']],
  [/\b(obsfuc\w*|obfusq\w*|empaquet\w*)\b/i, ['obfuscation', 'packer', 'unpack']],
  [/\bandroid|apk\b/i, ['android', 'apk', 'dex', 'jadx', 'mobile']],
  [/\bwindows|registre|prefetch\b/i, ['windows', 'registry', 'pe', 'evtx', 'dotnet']],
  [/\bdotnet|\.net|cil|csharp|c#\b/i, ['dotnet', 'cil', 'clr', 'managed']],
];

/**
 * Expands a natural-language French or English RE query with high-signal domain terms
 * so FTS5 lexical matching recovers relevant English skills from French queries.
 */
export function expandBilingualReQuery(query: string): {
  original: string;
  expanded: string;
  addedTerms: string[];
} {
  const original = query.trim();
  if (!original) return { original: '', expanded: '', addedTerms: [] };
  const lower = original.toLowerCase();
  const added = new Set<string>();

  for (const [pattern, terms] of FR_EN_SYNONYMS) {
    if (pattern.test(lower)) {
      for (const term of terms) {
        if (!lower.includes(term) && added.size < 12) added.add(term);
      }
    }
  }

  const addedTerms = [...added];
  return {
    original,
    expanded: addedTerms.length > 0 ? `${original} ${addedTerms.join(' ')}` : original,
    addedTerms,
  };
}
