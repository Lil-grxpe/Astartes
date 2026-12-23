import type { SoftwareProject } from '../types/architecture';
import { normalizeHexAddress } from './carteAdapter';

export interface ParsedSymbolEntry {
  vaHex: string;
  name: string;
  source: 'pdb_msf' | 'msvc_map' | 'nm_sym' | 'json';
}

export interface ApplySymbolsResult {
  matchedCount: number;
  totalParsed: number;
  format: ParsedSymbolEntry['source'];
  updatedProject: SoftwareProject;
}

/**
 * Extracts public symbol names and RVA/VA hints from raw Microsoft PDB 7.0 (MSF) binary buffers
 * by locating the MSF 7.0 superblock header (`Microsoft C/C++ MSF 7.00\r\n\x1aDS`) and parsing
 * the `S_PUB32` (0x110e) / `S_GPROC32` / `S_LPROC32` records across DBI symbol streams offline.
 */
export function parsePdbMsfSymbols(
  bytes: Uint8Array,
  imageBaseHex = '0x140000000',
  sectionRvas: number[] = []
): ParsedSymbolEntry[] {
  const magic = 'Microsoft C/C++ MSF 7.00';
  const headerStr = Buffer.from(bytes.subarray(0, Math.min(32, bytes.length))).toString('latin1');
  if (!headerStr.startsWith(magic) || bytes.length < 0x40) {
    return [];
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const blockSize = view.getUint32(0x20, true);
  if (blockSize < 512 || blockSize > 65536 || (blockSize & (blockSize - 1)) !== 0) {
    return [];
  }

  const imageBase = BigInt(normalizeHexAddress(imageBaseHex));
  const defaultTextRva = sectionRvas[0] ?? 0x1000;
  const entries: ParsedSymbolEntry[] = [];
  const seen = new Set<string>();

  // Scan CodeView symbol records (S_PUB32 = 0x110e, S_GPROC32 = 0x1110, S_LPROC32 = 0x110f)
  for (let off = blockSize; off + 16 < bytes.length; off += 2) {
    const recLen = view.getUint16(off, true);
    const recTyp = view.getUint16(off + 2, true);
    if (recLen < 12 || recLen > 512 || off + 2 + recLen > bytes.length) continue;

    if (recTyp === 0x110e) {
      // S_PUB32: pubsymflags(4), off(4), seg(2), name(cstr)
      const secOff = view.getUint32(off + 8, true);
      const seg = view.getUint16(off + 12, true);
      if (seg === 0 || seg > 64) continue;
      let name = '';
      for (let p = off + 14; p < off + 2 + recLen && bytes[p] !== 0; p++) {
        const ch = bytes[p];
        if (ch < 0x20 || ch > 0x7e) {
          name = '';
          break;
        }
        name += String.fromCharCode(ch);
      }
      if (name.length >= 2) {
        const secBase = sectionRvas[seg - 1] ?? (seg === 1 ? defaultTextRva : seg * 0x1000);
        const va = imageBase + BigInt(secBase + secOff);
        const vaHex = `0x${va.toString(16)}`;
        if (!seen.has(vaHex)) {
          seen.add(vaHex);
          entries.push({ vaHex, name, source: 'pdb_msf' });
        }
      }
    } else if ((recTyp === 0x110f || recTyp === 0x1110) && recLen >= 38) {
      // S_LPROC32 / S_GPROC32: pParent(4), pEnd(4), pNext(4), len(4), dbgStart(4), dbgEnd(4), typind(4), off(4), seg(2), flags(1), name(cstr)
      const secOff = view.getUint32(off + 32, true);
      const seg = view.getUint16(off + 36, true);
      if (seg === 0 || seg > 64) continue;
      let name = '';
      for (let p = off + 39; p < off + 2 + recLen && bytes[p] !== 0; p++) {
        const ch = bytes[p];
        if (ch < 0x20 || ch > 0x7e) {
          name = '';
          break;
        }
        name += String.fromCharCode(ch);
      }
      if (name.length >= 2) {
        const secBase = sectionRvas[seg - 1] ?? (seg === 1 ? defaultTextRva : seg * 0x1000);
        const va = imageBase + BigInt(secBase + secOff);
        const vaHex = `0x${va.toString(16)}`;
        if (!seen.has(vaHex)) {
          seen.add(vaHex);
          entries.push({ vaHex, name, source: 'pdb_msf' });
        }
      }
    }
  }

  return entries;
}

/**
 * Parses text-based companion symbol files:
 * - JSON array / map (`[{ va, name }]` or `{ "0x401000": "main" }`)
 * - MSVC `.map` files (`0001:00001230  fooBar  0000000140002230 f  obj.obj`)
 * - Linux `nm` / `objdump -t` / Ghidra / IDA symbol dumps (`0000000000401130 T main`)
 */
export function parseTextSymbolFile(
  rawText: string,
  imageBaseHex = '0x0'
): { format: ParsedSymbolEntry['source']; entries: ParsedSymbolEntry[] } {
  const trimmed = rawText.trim();
  if (!trimmed) return { format: 'nm_sym', entries: [] };

  const entries: ParsedSymbolEntry[] = [];
  const seen = new Set<string>();
  const baseVal = BigInt(normalizeHexAddress(imageBaseHex));

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (!item || typeof item !== 'object') continue;
          const rec = item as Record<string, unknown>;
          const rawVa = rec.va ?? rec.address ?? rec.addr ?? rec.rva;
          const name = typeof rec.name === 'string' ? rec.name.trim() : typeof rec.symbol === 'string' ? rec.symbol.trim() : '';
          if (!rawVa || !name) continue;
          const addrStr = String(rawVa).trim();
          let va = BigInt(normalizeHexAddress(addrStr.startsWith('0x') ? addrStr : `0x${addrStr}`));
          if (rec.rva && !rec.va && baseVal > 0n) va += baseVal;
          const vaHex = `0x${va.toString(16)}`;
          if (!seen.has(vaHex)) {
            seen.add(vaHex);
            entries.push({ vaHex, name, source: 'json' });
          }
        }
      } else if (parsed && typeof parsed === 'object') {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          if (typeof v !== 'string' || !v.trim()) continue;
          const vaHex = normalizeHexAddress(k.startsWith('0x') ? k : `0x${k}`);
          if (!seen.has(vaHex)) {
            seen.add(vaHex);
            entries.push({ vaHex, name: v.trim(), source: 'json' });
          }
        }
      }
      if (entries.length > 0) return { format: 'json', entries };
    } catch {
      // fall through to line-based parsing
    }
  }

  let detectedFormat: ParsedSymbolEntry['source'] = 'nm_sym';
  const lines = trimmed.split(/\r?\n/);

  for (const line of lines) {
    const l = line.trim();
    if (!l) continue;

    // MSVC .map format: 0001:00001040  symbolName   0000000140002040 f   foo.obj
    const msvcMatch = /^\d{4}:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{6,16})\b/i.exec(l);
    if (msvcMatch) {
      detectedFormat = 'msvc_map';
      const name = msvcMatch[1];
      const vaHex = normalizeHexAddress(`0x${msvcMatch[2]}`);
      if (!seen.has(vaHex) && !name.startsWith('??_C')) {
        seen.add(vaHex);
        entries.push({ vaHex, name, source: 'msvc_map' });
      }
      continue;
    }

    // nm / objdump / IDA style: 0000000000001140 T main   OR   0x401140 main
    const nmMatch = /^(?:0x)?([0-9a-f]{4,16})\s+(?:[TtWwRrDdBb]\s+)?([^\s;]+)$/i.exec(l);
    if (nmMatch) {
      const vaNum = BigInt(`0x${nmMatch[1]}`);
      const vaHex = `0x${vaNum.toString(16)}`;
      const name = nmMatch[2];
      if (!seen.has(vaHex)) {
        seen.add(vaHex);
        entries.push({ vaHex, name, source: 'nm_sym' });
      }
    }
  }

  return { format: detectedFormat, entries };
}

/**
 * Applies external symbols (PDB / MSVC .map / Linux nm / JSON) to rename matching functions
 * (`sub_0x...` or generic stubs) across project nodes and call edges.
 */
export function applySymbolsToProject(
  project: SoftwareProject,
  entries: ParsedSymbolEntry[],
  format: ParsedSymbolEntry['source']
): ApplySymbolsResult {
  const byVa = new Map<string, string>();
  const imageBase = project.carteMeta?.binaire.imageBase
    ? BigInt(normalizeHexAddress(project.carteMeta.binaire.imageBase))
    : 0n;

  for (const entry of entries) {
    const norm = normalizeHexAddress(entry.vaHex);
    byVa.set(norm, entry.name);
    // Also map RVA-adjusted VA in case symbols were relative to 0x0 while PE imageBase > 0
    const rawVal = BigInt(norm);
    if (imageBase > 0n && rawVal < 0x10000000n) {
      byVa.set(`0x${(imageBase + rawVal).toString(16)}`, entry.name);
    }
  }

  let matchedCount = 0;
  const oldToNewName = new Map<string, string>();

  const updatedNodes = project.nodes.map((node) => {
    const debut = node.carteMeta?.debut ? normalizeHexAddress(node.carteMeta.debut) : null;
    if (!debut) return node;
    const symName = byVa.get(debut);
    if (!symName || symName === node.name) return node;

    matchedCount++;
    oldToNewName.set(node.name, symName);
    return {
      ...node,
      name: symName,
      exports: [symName, ...node.exports.filter((e) => e !== node.name && e !== symName)],
      carteMeta: node.carteMeta
        ? {
            ...node.carteMeta,
            confiance: 'confirme' as const,
            moteurs: node.carteMeta.moteurs.includes(format)
              ? node.carteMeta.moteurs
              : [...node.carteMeta.moteurs, format],
          }
        : undefined,
    };
  });

  const updatedEdges = project.edges.map((edge) => {
    if (!edge.callBindings || edge.callBindings.length === 0) return edge;
    let changed = false;
    const nextBindings = edge.callBindings.map((b) => {
      const nextFrom = oldToNewName.get(b.fromFn) ?? b.fromFn;
      const nextTo = oldToNewName.get(b.toFn) ?? b.toFn;
      if (nextFrom !== b.fromFn || nextTo !== b.toFn) changed = true;
      return { fromFn: nextFrom, toFn: nextTo };
    });
    return changed ? { ...edge, callBindings: nextBindings } : edge;
  });

  return {
    matchedCount,
    totalParsed: entries.length,
    format,
    updatedProject: {
      ...project,
      nodes: updatedNodes,
      edges: updatedEdges,
    },
  };
}
