import fs from 'node:fs/promises';
import path from 'node:path';
import type { ElfDetailedMeta } from '../src/types/architecture.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { resolveGlibc, type LibcResolution } from './pwnBridge.ts';

export interface GlibcVersionInfo {
  version?: string;
  major?: number;
  minor?: number;
  maxReferencedGlbc?: string;
  hasTcache: boolean;
  hasSafeLinking: boolean;
  hasHooks: boolean;
  hasTcacheKey: boolean;
  hasPointerMangling: boolean;
  hasIoSropTargets: boolean;
  allocator: 'glibc' | 'musl' | 'unknown';
  source: string;
}

const GLIBC_SYMBOLS = {
  hooks: ['__free_hook', '__malloc_hook', '__realloc_hook', '__memalign_hook'],
  tcache: ['tcache_init', 'tcache_get', 'tcache_put', 'tcache_thread_shutdown'],
  tcacheKey: ['tcache_key', 'tcache_entry'],
  io: ['_IO_list_all', '_IO_str_jumps', '_IO_wfile_jumps', 'setcontext', '__printf_function_table'],
};

/**
 * Parses a glibc version out of a `--version` banner, ELF strings or GLIBC_2.x
 * symbol-version references and derives allocator mitigations (tcache >= 2.26,
 * safe-linking >= 2.32, hooks removed >= 2.34).
 */
export function parseGlibcVersion(input: string | Buffer): GlibcVersionInfo {
  const text = typeof input === 'string' ? input : input.toString('latin1');
  const allocator: GlibcVersionInfo['allocator'] = /musl libc|ld-musl/i.test(text)
    ? 'musl'
    : /GNU C Library|GLIBC_2\.|glibc/i.test(text)
      ? 'glibc'
      : 'unknown';

  const banner = text.match(/GNU C Library[^\n\0]{0,120}?(\d+)\.(\d+)(?:\.(\d+))?/);
  const fromSymbols = [...text.matchAll(/GLIBC_2\.(\d+)/g)].map((m) => Number(m[1]));
  const maxMinor = fromSymbols.length > 0 ? Math.max(...fromSymbols) : undefined;
  const maxReferencedGlbc = maxMinor !== undefined ? `2.${maxMinor}` : undefined;

  let major: number | undefined;
  let minor: number | undefined;
  let version: string | undefined;
  if (banner) {
    major = Number(banner[1]);
    minor = Number(banner[2]);
    version = `${banner[1]}.${banner[2]}${banner[3] ? `.${banner[3]}` : ''}`;
  } else if (maxMinor !== undefined) {
    major = 2;
    minor = maxMinor;
    version = `2.${maxMinor}`;
  }

  const atLeast = (maj: number, min: number): boolean => {
    if (major === undefined || minor === undefined) return false;
    return major > maj || (major === maj && minor >= min);
  };
  const glibcKnown = allocator === 'glibc' && major !== undefined && minor !== undefined;
  const hasSymbol = (list: string[]) => list.some((s) => text.includes(s));

  return {
    version,
    major,
    minor,
    maxReferencedGlbc,
    hasTcache: glibcKnown ? atLeast(2, 26) : hasSymbol(GLIBC_SYMBOLS.tcache),
    hasSafeLinking: glibcKnown ? atLeast(2, 32) : hasSymbol(['PROTECT_PTR', 'REVEAL_PTR', 'safe_link']),
    hasHooks: glibcKnown ? !atLeast(2, 34) : hasSymbol(GLIBC_SYMBOLS.hooks),
    hasTcacheKey: glibcKnown ? atLeast(2, 29) : glibcKnown || hasSymbol(GLIBC_SYMBOLS.tcacheKey),
    hasPointerMangling: glibcKnown ? atLeast(2, 32) : allocator === 'musl',
    hasIoSropTargets: hasSymbol(GLIBC_SYMBOLS.io),
    allocator,
    source: banner ? 'banner' : maxMinor !== undefined ? 'symbol-versions' : 'symbols',
  };
}

function scanElfMetadata(bytes: Uint8Array): { details?: ElfDetailedMeta; names: string[] } {
  if (!isElfBinary(bytes)) return { names: [] };
  try {
    const analysis = analyzeElfBinaryComplete(bytes, 'libc.bin');
    const details = analysis.project.carteMeta?.elfDetails;
    return { details, names: analysis.project.nodes.map((n) => n.name.replace(/@.*$/, '')) };
  } catch {
    return { names: [] };
  }
}

export interface HeapEnvironmentReport {
  binaryPath: string;
  libcPath?: string;
  glibc: LibcResolution;
  versionInfo: GlibcVersionInfo;
  allocator: 'glibc' | 'musl' | 'unknown';
  availableSymbols: {
    hooks: string[];
    tcache: string[];
    io: string[];
    winTargets: string[];
  };
  mitigations: {
    tcache: boolean;
    safeLinking: boolean;
    hooksPresent: boolean;
    tcacheKey: boolean;
    pointerMangling: boolean;
    ioFileTargets: boolean;
  };
  techniques: Array<{ name: string; applicable: boolean; reason: string }>;
  notes: string[];
}

/**
 * Inspects a binary (and optionally an explicit libc.so.6 path) to characterize
 * its heap allocator/glibc era and which heap exploitation techniques remain
 * applicable (tcache poisoning, safe-linking bypass, hook overwrite, FSOP).
 */
export async function inspectHeapEnvironment(params: {
  binaryPath: string;
  libcPath?: string;
}): Promise<HeapEnvironmentReport> {
  const resolved = path.resolve(params.binaryPath);
  const binBytes = await fs.readFile(resolved);
  const glibc = await resolveGlibc(resolved, binBytes);
  const libcPath = params.libcPath
    ? path.resolve(params.libcPath)
    : glibc.libcPath && (await fs.access(glibc.libcPath).then(() => true, () => false))
      ? glibc.libcPath
      : undefined;

  const binScan = scanElfMetadata(new Uint8Array(binBytes));
  let libcBytes: Buffer | undefined;
  if (libcPath) {
    libcBytes = await fs.readFile(libcPath).catch(() => undefined);
  }
  const libcScan = libcBytes ? scanElfMetadata(new Uint8Array(libcBytes)) : { names: [] };
  const combinedNames = [...new Set([...binScan.names, ...libcScan.names])];
  const libcText = libcBytes ? libcBytes.toString('latin1') : '';
  const binText = binBytes.toString('latin1');

  const availableSymbols = {
    hooks: GLIBC_SYMBOLS.hooks.filter((s) => combinedNames.includes(s) || libcText.includes(s)),
    tcache: GLIBC_SYMBOLS.tcache.filter((s) => combinedNames.includes(s) || libcText.includes(s)),
    io: GLIBC_SYMBOLS.io.filter((s) => combinedNames.includes(s) || libcText.includes(s)),
    winTargets: combinedNames
      .filter((n) => /^(system|execve|execvp|posix_spawn|__libc_system|environ|__environ)$/.test(n))
      .slice(0, 20),
  };
  const winTargets = [...new Set([...availableSymbols.winTargets, ...(binText.includes('system') ? ['system'] : []), ...(binText.includes('environ') ? ['environ'] : [])])].slice(0, 20);
  availableSymbols.winTargets = winTargets;

  const versionSource = libcBytes ?? (glibc.version ? `${glibc.version} GLIBC_2.${glibc.maxGlibcVersion?.split('.')[1] ?? '0'}` : binBytes);
  const versionInfo = parseGlibcVersion(versionSource);
  const versionInfoFallback = parseGlibcVersion(binBytes);
  const effective: GlibcVersionInfo = {
    ...versionInfo,
    version: versionInfo.version ?? glibc.version ?? versionInfoFallback.version,
    major: versionInfo.major ?? versionInfoFallback.major,
    minor: versionInfo.minor ?? versionInfoFallback.minor,
    maxReferencedGlbc: glibc.maxGlibcVersion ?? versionInfo.maxReferencedGlbc ?? versionInfoFallback.maxReferencedGlbc,
    hasTcache: glibc.hasTcache ?? versionInfo.hasTcache,
    hasSafeLinking: glibc.hasSafeLinking ?? versionInfo.hasSafeLinking,
    hasHooks: glibc.hasHooks ?? versionInfo.hasHooks,
  };
  if (!versionInfo.version && glibc.version) effective.version = glibc.version;

  const allocator = effective.allocator === 'unknown' ? (glibc.libcPath || glibc.version ? 'glibc' : 'unknown') : effective.allocator;
  const hooksPresent = effective.hasHooks && (availableSymbols.hooks.length > 0 || Boolean(effective.version));
  const mitigations = {
    tcache: effective.hasTcache,
    safeLinking: effective.hasSafeLinking,
    hooksPresent,
    tcacheKey: effective.hasTcacheKey,
    pointerMangling: effective.hasPointerMangling,
    ioFileTargets: availableSymbols.io.length > 0,
  };

  const techniques: HeapEnvironmentReport['techniques'] = [];
  if (mitigations.tcache) {
    techniques.push({
      name: 'tcache poisoning',
      applicable: !mitigations.safeLinking,
      reason: mitigations.safeLinking
        ? 'Safe-linking actif (glibc >= 2.32) : un leak heap ou un contournement PROTECT_PTR est requis.'
        : 'Pas de safe-linking : empoisonnement direct du next tcache possible.',
    });
    techniques.push({
      name: 'tcache dup / double free',
      applicable: true,
      reason: mitigations.tcacheKey
        ? 'Clé tcache présente (>=2.29) : double-free direct détecté, contournable via UAF/écrasement de clé.'
        : 'Clé tcache absente : double-free tcache classique possible.',
    });
  } else {
    techniques.push({
      name: 'fastbin dup',
      applicable: effective.hasHooks,
      reason: 'Tcache absent/indisponible : attaques fastbin/unsorted bin classiques.',
    });
  }
  techniques.push({
    name: 'hook overwrite (__free_hook/__malloc_hook)',
    applicable: mitigations.hooksPresent,
    reason: mitigations.hooksPresent
      ? 'Hooks malloc/free encore présents dans la libc cible.'
      : 'Hooks supprimés (glibc >= 2.34) ou absents : cibler exit_funcs / FSOP / GOT applicatif.',
  });
  techniques.push({
    name: 'FSOP (_IO_list_all / _IO_str_jumps)',
    applicable: mitigations.ioFileTargets,
    reason: mitigations.ioFileTargets
      ? 'Cibles FILE/vtable (_IO_list_all, setcontext, _IO_wfile_jumps) repérées.'
      : 'Aucune cible FSOP évidente détectée dans les symboles/strings analysés.',
  });

  const notes: string[] = [];
  if (!libcPath) notes.push('libc.so.6 non résolue sur l’hôte : les techniques sont déduites des versions GLIBC_* et symboles du binaire.');
  if (allocator === 'musl') notes.push('Allocateur musl détecté : les techniques tcache/hooks glibc ne s’appliquent pas.');
  if (effective.version) notes.push(`Glibc ${effective.version} (source=${effective.source}, safe-linking=${mitigations.safeLinking ? 'oui' : 'non'}, hooks=${mitigations.hooksPresent ? 'oui' : 'non'}).`);
  else notes.push('Version glibc non déterminable : classification heuristique par symboles uniquement.');

  return {
    binaryPath: resolved,
    libcPath,
    glibc,
    versionInfo: effective,
    allocator,
    availableSymbols,
    mitigations,
    techniques,
    notes,
  };
}
