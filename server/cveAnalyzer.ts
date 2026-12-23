import { Type } from '@google/genai';
import type { BugSeverity, CveFinding, SupportedLanguage } from '../src/types/audit.ts';
import { runDeepWebResearch } from './deepWebResearch.ts';
import { generateStructuredWithProvider, getProvidersSnapshot } from './llmProvidersRouter.ts';
import type { JediStore } from './storage.ts';

export interface PackageFingerprint {
  name: string;
  version?: string;
  ecosystem: 'npm' | 'PyPI' | 'crates.io' | 'Go' | 'Maven' | 'Packagist' | 'C/C++';
}

export interface SemanticPatternMatch {
  cweId: string;
  label: string;
  keyword: string;
  rationale: string;
  severity: BugSeverity;
}

export function extractPackageFingerprints(
  sourceCode: string,
  language: SupportedLanguage,
  importedSymbols: string[] = [],
  rodataStrings: string[] = [],
): PackageFingerprint[] {
  const pkgs: PackageFingerprint[] = [];
  const seen = new Set<string>();
  const add = (p: PackageFingerprint) => {
    const cleanName = p.name.trim();
    if (!cleanName) return;
    const key = `${p.ecosystem}:${cleanName.toLowerCase()}:${p.version || ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    pkgs.push({ ...p, name: cleanName });
  };

  // 1. package.json & package-lock.json dependencies
  const depsBlockRe = /"(?:dependencies|devDependencies|peerDependencies|optionalDependencies)"\s*:\s*\{([^}]+)\}/g;
  let m: RegExpExecArray | null;
  while ((m = depsBlockRe.exec(sourceCode)) !== null) {
    const entryRe = /"([^"]+)"\s*:\s*"([^"]+)"/g;
    let e: RegExpExecArray | null;
    while ((e = entryRe.exec(m[1])) !== null) {
      const ver = e[2].replace(/^[\^~>=<\s]+/, '').split(/\s+/)[0];
      if (ver && !ver.startsWith('{')) {
        add({ name: e[1], version: /^\d/.test(ver) ? ver : undefined, ecosystem: 'npm' });
      }
    }
  }
  const lockPkgRe = /"node_modules\/([^"]+)":\s*\{[\s\S]{0,160}?"version"\s*:\s*"(\d+[^"]+)"/g;
  while ((m = lockPkgRe.exec(sourceCode)) !== null) {
    add({ name: m[1], version: m[2], ecosystem: 'npm' });
  }

  // 2. JS/TS imports
  if (language === 'typescript' || language === 'javascript') {
    const impRe = /(?:from\s+['"]|require\(\s*['"])([a-zA-Z0-9@/_-]+)['"]/g;
    while ((m = impRe.exec(sourceCode)) !== null) {
      const mod = m[1];
      if (mod.startsWith('.') || mod.startsWith('node:')) continue;
      const pkgName = mod.startsWith('@') ? mod.split('/').slice(0, 2).join('/') : mod.split('/')[0];
      if (!pkgs.some((p) => p.ecosystem === 'npm' && p.name === pkgName)) {
        add({ name: pkgName, ecosystem: 'npm' });
      }
    }
  }

  // 3. Python requirements.txt / pyproject.toml / imports
  const reqRe = /^([a-zA-Z0-9._-]+)\s*(?:==|~=|>=|<=)\s*([0-9][a-zA-Z0-9._-]*)/gm;
  while ((m = reqRe.exec(sourceCode)) !== null) {
    add({ name: m[1], version: m[2], ecosystem: 'PyPI' });
  }
  if (language === 'python') {
    const pyImpRe = /^(?:from|import)\s+([a-zA-Z0-9_]+)/gm;
    while ((m = pyImpRe.exec(sourceCode)) !== null) {
      const mod = m[1].toLowerCase();
      if (/^(pyyaml|yaml|requests|urllib3|flask|django|fastapi|pillow|cryptography|pyjwt|jwt|jinja2|lxml|sqlalchemy|aiohttp|werkzeug|paramiko)$/.test(mod)) {
        add({ name: mod === 'yaml' ? 'PyYAML' : mod === 'jwt' ? 'PyJWT' : mod, ecosystem: 'PyPI' });
      }
    }
  }

  // 4. Go (go.mod), Rust (Cargo.toml), Maven (pom.xml), PHP (composer.json)
  const goModRe = /^\s*([a-zA-Z0-9.-]+\.[a-zA-Z0-9./_-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)/gm;
  while ((m = goModRe.exec(sourceCode)) !== null) {
    add({ name: m[1], version: m[2], ecosystem: 'Go' });
  }
  const cargoRe = /^([a-zA-Z0-9_-]+)\s*=\s*(?:"[\^~>=]*(\d+\.\d+[^"]*)"|\{[^}]*version\s*=\s*"[\^~>=]*(\d+\.\d+[^"]*)")/gm;
  while ((m = cargoRe.exec(sourceCode)) !== null) {
    const ver = m[2] || m[3];
    if (ver) add({ name: m[1], version: ver, ecosystem: 'crates.io' });
  }
  const pomRe = /<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>\s*<version>([^<]+)<\/version>/gi;
  while ((m = pomRe.exec(sourceCode)) !== null) {
    if (/^\d/.test(m[3].trim())) {
      add({ name: `${m[1].trim()}:${m[2].trim()}`, version: m[3].trim(), ecosystem: 'Maven' });
    }
  }
  const composerRe = /"([a-z0-9_.-]+\/[a-z0-9_.-]+)"\s*:\s*"[\^~>=]*(\d+\.\d+[^"]*)"/gi;
  while ((m = composerRe.exec(sourceCode)) !== null) {
    add({ name: m[1], version: m[2], ecosystem: 'Packagist' });
  }

  // 5. C/C++ #include, ELF shared libs, & .rodata version strings
  const cHeaderMap: Array<[RegExp, string]> = [
    [/#include\s*<openssl\//i, 'openssl'],
    [/#include\s*<zlib\.h>/i, 'zlib'],
    [/#include\s*<curl\//i, 'curl'],
    [/#include\s*<sqlite3\.h>/i, 'sqlite'],
    [/#include\s*<libxml\//i, 'libxml2'],
    [/#include\s*<expat\.h>/i, 'expat'],
    [/#include\s*<png\.h>/i, 'libpng'],
  ];
  for (const [re, libName] of cHeaderMap) {
    if (re.test(sourceCode)) {
      add({ name: libName, ecosystem: 'C/C++' });
    }
  }

  const allStrings = [...rodataStrings, ...importedSymbols, sourceCode.slice(0, 12000)].join('\n');
  const libVerRe = /\b(openssl|zlib|curl|libcurl|libpng|sqlite|expat|libxml2|busybox|dropbear|nginx|libssh|mbedtls|wolfssl|glibc|musl)[/\s_-]+v?(\d+\.\d+\.\d+[a-z0-9-]*)/gi;
  while ((m = libVerRe.exec(allStrings)) !== null) {
    add({
      name: m[1].toLowerCase().replace(/^lib/, ''),
      version: m[2],
      ecosystem: 'C/C++',
    });
  }

  return pkgs.slice(0, 14);
}

export function detectSemanticCwePatterns(sourceCode: string, suspicionNotes = ''): SemanticPatternMatch[] {
  const matches: SemanticPatternMatch[] = [];
  const text = `${sourceCode}\n${suspicionNotes}`;

  const rules: Array<{ re: RegExp; match: SemanticPatternMatch }> = [
    {
      re: /\b(strcpy|strcat|sprintf|vsprintf|gets|memcpy|memmove)\s*\(/i,
      match: {
        cweId: 'CWE-120',
        label: 'Buffer Copy without Checking Size of Input',
        keyword: 'buffer overflow memcpy strcpy',
        rationale: 'Copie mémoire potentiellement non bornée dans le slice cible.',
        severity: 'critique',
      },
    },
    {
      re: /\b(printf|fprintf|snprintf|syslog)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)/i,
      match: {
        cweId: 'CWE-134',
        label: 'Use of Externally-Controlled Format String',
        keyword: 'format string vulnerability printf',
        rationale: 'Chaîne de format contrôlable passée directement à une fonction printf.',
        severity: 'elevee',
      },
    },
    {
      re: /(eval\(|new Function\(|vm\.runIn|child_process\.exec\(|execSync\(|os\.system\(|subprocess\.(run|Popen).*shell\s*=\s*True)/i,
      match: {
        cweId: 'CWE-78',
        label: 'OS Command / Code Injection',
        keyword: 'command injection code execution',
        rationale: 'Exécution dynamique ou shell détectée dans la zone analysée.',
        severity: 'critique',
      },
    },
    {
      re: /(yaml\.load\(|pickle\.loads\(|unserialize\(|JSON\.parse.*__proto__|Object\.assign\([^,]+,\s*req\.|__proto__|constructor\.prototype)/i,
      match: {
        cweId: 'CWE-1321',
        label: 'Prototype Pollution / Unsafe Deserialization',
        keyword: 'prototype pollution unsafe deserialization',
        rationale: 'Désérialisation ou fusion d’objet non filtrée exposée aux clés __proto__/constructor.',
        severity: 'elevee',
      },
    },
    {
      re: /(SELECT|INSERT|UPDATE|DELETE)[\s\S]{0,80}(\$\{|\+\s*[a-zA-Z_]|%s|\.format\()/i,
      match: {
        cweId: 'CWE-89',
        label: 'SQL Injection',
        keyword: 'sql injection parameterized query',
        rationale: 'Construction dynamique de requête SQL par interpolation/concaténation.',
        severity: 'critique',
      },
    },
    {
      re: /(alg\s*===?\s*['"]none['"]|jwt\.decode\([^)]*verify\s*:\s*false|verify_signature['"]?\s*:\s*False)/i,
      match: {
        cweId: 'CWE-347',
        label: 'Improper Verification of Cryptographic Signature (JWT)',
        keyword: 'JWT algorithm none signature bypass',
        rationale: 'Vérification de signature absente ou contournable sur jeton.',
        severity: 'critique',
      },
    },
    {
      re: /(fetch\(|axios\.|http\.get\(|requests\.get\()[\s\S]{0,80}(url|endpoint|redirect|callback|targetUrl)/i,
      match: {
        cweId: 'CWE-918',
        label: 'Server-Side Request Forgery (SSRF)',
        keyword: 'SSRF server-side request forgery',
        rationale: 'Requête HTTP sortante construite depuis un paramètre contrôlable.',
        severity: 'elevee',
      },
    },
    {
      re: /(path\.join\(|path\.resolve\(|readFile|createReadStream|open\()[\s\S]{0,80}(req\.|params\.|query\.|filename|filePath)/i,
      match: {
        cweId: 'CWE-22',
        label: 'Improper Limitation of a Pathname (Path Traversal)',
        keyword: 'path traversal directory traversal',
        rationale: 'Accès fichier construit sans normalisation ni confinement de répertoire.',
        severity: 'elevee',
      },
    },
    {
      re: /(dangerouslySetInnerHTML|innerHTML\s*=|document\.write\()/i,
      match: {
        cweId: 'CWE-79',
        label: 'Cross-Site Scripting (XSS)',
        keyword: 'DOM XSS innerHTML',
        rationale: 'Injection HTML brute sans assainissement explicite.',
        severity: 'elevee',
      },
    },
  ];

  for (const r of rules) {
    if (r.re.test(text)) {
      matches.push(r.match);
    }
  }
  return matches;
}

function mapCvssToSeverity(score?: number): BugSeverity {
  if (typeof score !== 'number') return 'moyenne';
  if (score >= 9.0) return 'critique';
  if (score >= 7.0) return 'elevee';
  if (score >= 4.0) return 'moyenne';
  return 'faible';
}

async function queryOsvBatch(pkgs: PackageFingerprint[]): Promise<{ findings: CveFinding[]; reachable: boolean }> {
  const queryable = pkgs.filter((p) => p.ecosystem !== 'C/C++').slice(0, 8);
  if (queryable.length === 0) {
    return { findings: [], reachable: true };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: queryable.map((pkg) => ({
          package: { name: pkg.name, ecosystem: pkg.ecosystem },
          ...(pkg.version ? { version: pkg.version } : {}),
        })),
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) return { findings: [], reachable: false };

    const batchData = (await resp.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };

    const findings: CveFinding[] = [];
    const detailJobs: Array<{ pkg: PackageFingerprint; id: string }> = [];

    (batchData.results ?? []).forEach((res, idx) => {
      const pkg = queryable[idx];
      if (!pkg) return;
      for (const v of (res.vulns ?? []).slice(0, 3)) {
        if (v.id) detailJobs.push({ pkg, id: v.id });
      }
    });

    const details = await Promise.all(
      detailJobs.slice(0, 8).map(async ({ pkg, id }) => {
        try {
          const c = new AbortController();
          const t = setTimeout(() => c.abort(), 3500);
          const vr = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal: c.signal });
          clearTimeout(t);
          if (!vr.ok) return { pkg, id, vuln: null };
          const vuln = (await vr.json()) as {
            id?: string;
            aliases?: string[];
            summary?: string;
            details?: string;
            database_specific?: { severity?: string; cwe_ids?: string[] };
            affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>;
            references?: Array<{ url?: string }>;
          };
          return { pkg, id, vuln };
        } catch {
          return { pkg, id, vuln: null };
        }
      }),
    );

    for (const item of details) {
      const v = item.vuln;
      const pkg = item.pkg;
      const cveAlias = v?.aliases?.find((a) => a.startsWith('CVE-')) || v?.id || item.id;
      const fixed = v?.affected?.[0]?.ranges?.[0]?.events?.find((e) => e.fixed)?.fixed;
      const sevRaw = (v?.database_specific?.severity || '').toUpperCase();
      const severity: BugSeverity =
        sevRaw === 'CRITICAL' ? 'critique' : sevRaw === 'HIGH' ? 'elevee' : sevRaw === 'LOW' ? 'faible' : 'moyenne';

      findings.push({
        cveId: cveAlias,
        packageName: pkg.name,
        ecosystem: pkg.ecosystem,
        installedVersion: pkg.version,
        fixedVersion: fixed,
        severity,
        certainty: pkg.version ? 'confirmed' : 'probable',
        cweIds: v?.database_specific?.cwe_ids ?? [],
        summary: (v?.summary || v?.details || `Vulnérabilité ${cveAlias} répertoriée dans OSV.dev`).slice(0, 280),
        codeComparison: pkg.version
          ? `Dépendance \`${pkg.name}@${pkg.version}\` dans la plage affectée OSV${fixed ? ` (corrigé en ${fixed})` : ''}.`
          : `Import \`${pkg.name}\` détecté sans version épinglée — vérifier la version installée.`,
        references: (v?.references ?? []).map((r) => r.url).filter((u): u is string => Boolean(u)).slice(0, 3),
        sourceEngine: 'osv',
      });
    }

    return { findings, reachable: true };
  } catch {
    return { findings: [], reachable: false };
  }
}

async function queryNvdKeyword(keyword: string): Promise<{ findings: CveFinding[]; reachable: boolean }> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=3`;
    const resp = await fetch(url, {
      headers: { 'User-Agent': 'Jedi-CVE-Lookup/2.0' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) return { findings: [], reachable: false };
    const data = (await resp.json()) as {
      vulnerabilities?: Array<{
        cve?: {
          id?: string;
          descriptions?: Array<{ lang?: string; value?: string }>;
          weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
          };
          references?: Array<{ url?: string }>;
        };
      }>;
    };

    const findings: CveFinding[] = [];
    for (const item of (data.vulnerabilities ?? []).slice(0, 3)) {
      const cve = item.cve;
      if (!cve?.id) continue;
      const desc = cve.descriptions?.find((d) => d.lang === 'en')?.value || cve.descriptions?.[0]?.value || '';
      const score = cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore;
      const cweIds = (cve.weaknesses ?? [])
        .flatMap((w) => (w.description ?? []).map((d) => d.value || ''))
        .filter((v) => v.startsWith('CWE-'));

      findings.push({
        cveId: cve.id,
        packageName: keyword,
        ecosystem: 'NVD',
        severity: mapCvssToSeverity(score),
        cvssScore: score,
        certainty: 'probable',
        cweIds,
        summary: desc.slice(0, 280),
        codeComparison: `Correspondance NVD pour \`${keyword}\` (comparaison structurelle requise sur le slice).`,
        references: (cve.references ?? []).map((r) => r.url).filter((u): u is string => Boolean(u)).slice(0, 3),
        sourceEngine: 'nvd',
      });
    }
    return { findings, reachable: true };
  } catch {
    return { findings: [], reachable: false };
  }
}

/**
 * Reconnaissance de CVE post-analyse du bout de code :
 * 1. Extrait empreintes packages/versions multi-écosystèmes + motifs CWE structurels du slice analysé.
 * 2. Interroge en direct OSV.dev (/v1/querybatch) et NIST NVD v2.
 * 3. Vérifie/enrichit via Firecrawl local (ou fallback HTTP) + LLM si configuré, avec scanMeta honnête.
 */
export async function analyzeCvesPostSlice(params: {
  sourceCode: string;
  language: SupportedLanguage;
  targetFunction: string;
  suspicionNotes?: string;
  importedSymbols?: string[];
  rodataStrings?: string[];
  providerId?: string;
  modelId?: string;
  store?: JediStore;
}): Promise<{
  findings: CveFinding[];
  fingerprints: PackageFingerprint[];
  semanticPatterns: SemanticPatternMatch[];
  deepWebEngine: string;
  deepWebSources: Array<{ title: string; uri: string }>;
  scanMeta: {
    ecosystemsDetected: string[];
    versionedPackagesCount: number;
    unpinnedPackagesCount: number;
    osvQueried: boolean;
    osvReachable: boolean;
    nvdQueried: boolean;
    nvdReachable: boolean;
    deepWebEngine: string;
    honestNote?: string;
  };
}> {
  const fingerprints = extractPackageFingerprints(
    params.sourceCode,
    params.language,
    params.importedSymbols,
    params.rodataStrings,
  );
  const semanticPatterns = detectSemanticCwePatterns(params.sourceCode, params.suspicionNotes);

  const osvQueryable = fingerprints.filter((p) => p.ecosystem !== 'C/C++');
  const osvRes = await queryOsvBatch(osvQueryable);

  const nvdQueries = [
    ...fingerprints.filter((p) => p.ecosystem === 'C/C++' && p.version).map((p) => `${p.name} ${p.version}`),
    ...fingerprints.filter((p) => p.ecosystem === 'C/C++' && !p.version).slice(0, 1).map((p) => p.name),
    ...(fingerprints.length === 0 ? semanticPatterns.slice(0, 1).map((s) => s.cweId) : []),
  ].slice(0, 2);
  const nvdResults = await Promise.all(nvdQueries.map((q) => queryNvdKeyword(q)));
  const nvdReachable = nvdResults.length === 0 ? true : nvdResults.some((r) => r.reachable);

  let findings: CveFinding[] = [...osvRes.findings, ...nvdResults.flatMap((r) => r.findings)];

  const seen = new Set<string>();
  findings = findings.filter((f) => {
    if (seen.has(f.cveId)) return false;
    seen.add(f.cveId);
    return true;
  });

  // Add CWE analogues for patterns found directly in custom code when no official CVE matches
  for (const pat of semanticPatterns) {
    if (!findings.some((f) => f.cweIds.includes(pat.cweId))) {
      findings.push({
        cveId: `${pat.cweId} (Analogue)`,
        packageName: params.targetFunction || 'code-cible',
        ecosystem: params.language,
        severity: pat.severity,
        certainty: 'cwe_analogue',
        cweIds: [pat.cweId],
        summary: `${pat.label} — ${pat.rationale}`,
        codeComparison: `Motif détecté directement dans \`${params.targetFunction}\` ; épreuve sandbox recommandée pour prouver l'exploitabilité.`,
        references: [`https://cwe.mitre.org/data/definitions/${pat.cweId.replace('CWE-', '')}.html`],
        sourceEngine: 'llm_heuristic',
      });
    }
  }

  let deepWebEngine = 'none';
  const deepWebSources: Array<{ title: string; uri: string }> = [];
  const topRefs = findings
    .filter((f) => f.references.length > 0 && !f.cveId.includes('Analogue'))
    .slice(0, 2)
    .map((f) => f.references[0]);

  if (topRefs.length > 0) {
    const webRes = await runDeepWebResearch({
      urls: topRefs,
      store: params.store,
      providerId: params.providerId,
      modelId: params.modelId,
    });
    deepWebEngine = webRes.engineUsed;
    for (const doc of webRes.documents) {
      deepWebSources.push({ title: doc.title || doc.url, uri: doc.url });
    }
    const scraped = webRes.documents[0];
    if (scraped && params.providerId && params.modelId && findings[0]) {
      const snap = getProvidersSnapshot();
      const prov = snap.providers.find((p) => p.id === params.providerId);
      if (prov?.configured) {
        try {
          const parsed = await generateStructuredWithProvider<{
            certainty?: string;
            codeComparison?: string;
          }>({
            providerId: params.providerId,
            modelId: params.modelId,
            prompt: `Compare ce bulletin CVE avec le slice de code cible et réponds en JSON { "certainty": "confirmed"|"probable", "codeComparison": "1-2 phrases précises" }.\n\nCVE (${findings[0].cveId}):\n${scraped.markdown.slice(0, 2500)}\n\nSLICE (${params.targetFunction}):\n${params.sourceCode.slice(0, 3500)}`,
            googleResponseSchema: {
              type: Type.OBJECT,
              properties: {
                certainty: { type: Type.STRING },
                codeComparison: { type: Type.STRING },
              },
              required: ['certainty', 'codeComparison'],
            },
          });
          if (parsed.codeComparison) {
            findings[0].codeComparison = parsed.codeComparison;
            if (parsed.certainty === 'confirmed' || parsed.certainty === 'probable') {
              findings[0].certainty = parsed.certainty;
            }
            findings[0].sourceEngine = webRes.firecrawlReachable ? 'firecrawl' : findings[0].sourceEngine;
          }
        } catch {
          // keep deterministic advisory summary
        }
      }
    }
  }

  const versionedPackagesCount = fingerprints.filter((f) => Boolean(f.version)).length;
  const unpinnedPackagesCount = fingerprints.length - versionedPackagesCount;
  const ecosystemsDetected = Array.from(new Set(fingerprints.map((f) => f.ecosystem)));

  const notes: string[] = [];
  if (versionedPackagesCount === 0) {
    notes.push(
      fingerprints.length === 0
        ? 'Aucune dépendance ni version épinglée détectée dans la tranche (code propriétaire ou binaire strippé) : seuls des analogues CWE structurels peuvent être proposés.'
        : `${unpinnedPackagesCount} dépendance(s) identifiée(s) sans numéro de version exact : correspondance CVE probabiliste uniquement (importez package-lock.json / requirements.txt / go.mod / Cargo.toml pour une corrélation exacte).`,
    );
  }
  if (osvQueryable.length > 0 && !osvRes.reachable) {
    notes.push('API OSV.dev inaccessible ou timeout — résultats incomplets.');
  }
  if (nvdQueries.length > 0 && !nvdReachable) {
    notes.push('API NIST NVD v2 inaccessible ou limitée (rate-limit).');
  }

  return {
    findings: findings.slice(0, 12),
    fingerprints,
    semanticPatterns,
    deepWebEngine,
    deepWebSources,
    scanMeta: {
      ecosystemsDetected,
      versionedPackagesCount,
      unpinnedPackagesCount,
      osvQueried: osvQueryable.length > 0,
      osvReachable: osvRes.reachable,
      nvdQueried: nvdQueries.length > 0,
      nvdReachable,
      deepWebEngine,
      honestNote: notes.join(' ') || undefined,
    },
  };
}

