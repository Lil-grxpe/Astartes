import type {
  ArchEdge,
  ArchNode,
  ArchStratum,
  SoftwareProject,
} from '../types/architecture';
import { computeShannonEntropy } from './peAnalyzer';

export type UniversalBinaryKind = 'MACHO' | 'WASM' | 'APK_JAR_DEX' | 'RAW_BIN';

export interface UniversalCartographyOutput {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
  kind: UniversalBinaryKind;
}

function toHex(n: number, pad = 8): string {
  return `0x${(n >>> 0).toString(16).padStart(pad, '0')}`;
}

function readU32LE(b: Uint8Array, off: number): number {
  return ((b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0);
}

function readU32BE(b: Uint8Array, off: number): number {
  return (((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0);
}

function readU16LE(b: Uint8Array, off: number): number {
  return (b[off] | (b[off + 1] << 8)) & 0xffff;
}

function readAsciiZ(b: Uint8Array, off: number, maxLen = 64): string {
  let end = off;
  const limit = Math.min(b.length, off + maxLen);
  while (end < limit && b[end] !== 0) end++;
  return new TextDecoder('ascii', { fatal: false }).decode(b.subarray(off, end));
}

function extractBoundedStringsFromBytes(bytes: Uint8Array, maxStrings = 60): string[] {
  const results: string[] = [];
  let current = '';
  const limit = Math.min(bytes.length, 2 * 1024 * 1024);
  for (let i = 0; i < limit; i++) {
    const c = bytes[i];
    if (c >= 0x20 && c <= 0x7e) {
      current += String.fromCharCode(c);
    } else {
      if (current.length >= 5) {
        results.push(current.slice(0, 120));
        if (results.length >= maxStrings) break;
      }
      current = '';
    }
  }
  if (current.length >= 5 && results.length < maxStrings) {
    results.push(current.slice(0, 120));
  }
  return Array.from(new Set(results));
}

export function detectUniversalBinaryKind(bytes: Uint8Array, fileName: string): UniversalBinaryKind | null {
  if (bytes.length < 4) return null;
  const mBE = readU32BE(bytes, 0);
  const mLE = readU32LE(bytes, 0);

  // WebAssembly: \0asm
  if (bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d) {
    return 'WASM';
  }
  // Mach-O: 0xFEEDFACE / 0xFEEDFACF / 0xCEFAEDFE / 0xCFFAEDFE / Fat 0xCAFEBABE (when not Java class)
  if (
    mLE === 0xfeedface ||
    mLE === 0xfeedfacf ||
    mBE === 0xfeedface ||
    mBE === 0xfeedfacf ||
    (mBE === 0xcafebabe && bytes.length > 8 && readU32BE(bytes, 4) <= 16)
  ) {
    return 'MACHO';
  }
  // ZIP / APK / JAR / DEX
  if (
    (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) ||
    (bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a)
  ) {
    return 'APK_JAR_DEX';
  }
  // Not ELF and not PE => RAW / Firmware
  const isElf = bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46;
  const isPe = bytes[0] === 0x4d && bytes[1] === 0x5a;
  if (!isElf && !isPe) {
    return 'RAW_BIN';
  }
  void fileName;
  return null;
}

// ============================================================================
// 1. Mach-O Analyzer (macOS / iOS)
// ============================================================================
export function analyzeMachOToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256: string,
  totalSizeBytes = bytes.length,
): UniversalCartographyOutput {
  const magicLE = readU32LE(bytes, 0);
  const magicBE = readU32BE(bytes, 0);
  const isFat = magicBE === 0xcafebabe;
  let sliceOffset = 0;

  if (isFat && bytes.length >= 28) {
    sliceOffset = readU32BE(bytes, 16);
    if (sliceOffset >= bytes.length) sliceOffset = 0;
  }

  const slice = bytes.subarray(sliceOffset);
  const sMagic = slice.length >= 4 ? readU32LE(slice, 0) : magicLE;
  const is64 = sMagic === 0xfeedfacf || sMagic === 0xcffaedfe;
  const cpuTypeVal = slice.length >= 8 ? readU32LE(slice, 4) : 0;
  const fileTypeVal = slice.length >= 16 ? readU32LE(slice, 12) : 0;
  const ncmds = slice.length >= 20 ? readU32LE(slice, 16) : 0;

  const cpuType =
    cpuTypeVal === 0x0100000c
      ? 'ARM64 (Apple Silicon / iOS)'
      : cpuTypeVal === 0x01000007
        ? 'x86_64'
        : cpuTypeVal === 7
          ? 'x86'
          : `CPU(0x${cpuTypeVal.toString(16)})`;
  const fileType =
    fileTypeVal === 2
      ? 'MH_EXECUTE'
      : fileTypeVal === 6
        ? 'MH_DYLIB'
        : fileTypeVal === 8
          ? 'MH_BUNDLE'
          : `MH_TYPE_${fileTypeVal}`;

  const segments: Array<{ name: string; vmAddr: string; vmSize: number; entropy: number }> = [];
  const dylibs: string[] = [];
  let entryPoint = '0x0';
  let hasCodeSignature = false;

  let offset = is64 ? 32 : 28;
  for (let i = 0; i < Math.min(ncmds, 128) && offset + 8 <= slice.length; i++) {
    const cmd = readU32LE(slice, offset);
    const cmdsize = readU32LE(slice, offset + 4);
    if (cmdsize < 8 || offset + cmdsize > slice.length) break;

    if (cmd === 0x19 && cmdsize >= 72) {
      // LC_SEGMENT_64
      const segName = readAsciiZ(slice, offset + 8, 16) || '__SEG';
      const vmAddrLo = readU32LE(slice, offset + 24);
      const vmAddrHi = readU32LE(slice, offset + 28);
      const vmSizeLo = readU32LE(slice, offset + 32);
      const fileOff = readU32LE(slice, offset + 40);
      const fileSize = readU32LE(slice, offset + 48);
      const ent =
        fileOff < slice.length && fileSize > 0
          ? Math.round(computeShannonEntropy(slice.subarray(fileOff, Math.min(slice.length, fileOff + Math.min(fileSize, 65536)))) * 100) / 100
          : 0;
      segments.push({
        name: segName,
        vmAddr: `0x${((BigInt(vmAddrHi) << 32n) | BigInt(vmAddrLo)).toString(16)}`,
        vmSize: vmSizeLo,
        entropy: ent,
      });
    } else if (cmd === 0x01 && cmdsize >= 56) {
      // LC_SEGMENT
      const segName = readAsciiZ(slice, offset + 8, 16) || '__SEG';
      const vmAddr = readU32LE(slice, offset + 24);
      const vmSize = readU32LE(slice, offset + 28);
      segments.push({ name: segName, vmAddr: toHex(vmAddr), vmSize, entropy: 0 });
    } else if ((cmd === 0x0c || cmd === 0x18 || cmd === 0x8000001f) && cmdsize >= 24) {
      // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB
      const strOff = readU32LE(slice, offset + 8);
      if (strOff < cmdsize) {
        const dylib = readAsciiZ(slice, offset + strOff, cmdsize - strOff);
        if (dylib) dylibs.push(dylib);
      }
    } else if (cmd === 0x80000028 && cmdsize >= 24) {
      // LC_MAIN
      const entryOff = readU32LE(slice, offset + 8);
      entryPoint = toHex(entryOff);
    } else if (cmd === 0x1d) {
      hasCodeSignature = true;
    }

    offset += cmdsize;
  }

  const strings = extractBoundedStringsFromBytes(slice, 30);
  const strata: ArchStratum[] = [
    { id: 'macho-entry', label: 'Entrée & Mach-O Header', order: 0, description: `${fileType} · ${cpuType}` },
    { id: 'macho-segments', label: 'Segments & Sections', order: 1, description: 'Segments mémoire Mach-O' },
    { id: 'macho-dylibs', label: 'Bibliothèques Dylib', order: 2, description: 'Dépendances dynamiques liées' },
    { id: 'macho-data', label: 'Chaînes & Symboles', order: 3, description: 'Constantes et surfaces repérées' },
  ];

  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const codeByNodeId: Record<string, string> = {};

  const entryId = 'macho-main';
  nodes.push({
    id: entryId,
    name: `entry (${entryPoint})`,
    path: `${fileName}#LC_MAIN`,
    stratumId: 'macho-entry',
    kind: 'gateway',
    loc: Math.max(12, segments.length * 8),
    exports: ['LC_MAIN'],
    summary: `Point d'entrée Mach-O (${cpuType}, ${fileType}, signature=${hasCodeSignature ? 'oui' : 'non'}).`,
    hasFullCode: true,
    codeLanguage: 'asm',
    carteMeta: {
      debut: entryPoint,
      fin: entryPoint,
      taille: 64,
      fnType: 'interne',
      confiance: 'confirme',
      fragmentePossible: false,
      moteurs: ['jedi-macho-parser'],
      sectionName: '__TEXT',
      referencedStrings: strings.slice(0, 8),
    },
  });
  codeByNodeId[entryId] = [
    `; Mach-O Inspection — ${fileName}`,
    `; Architecture: ${cpuType} (${is64 ? '64-bit' : '32-bit'}${isFat ? ', Universal Fat' : ''})`,
    `; Format: ${fileType} | Entry Offset: ${entryPoint} | CodeSign: ${hasCodeSignature}`,
    `; Segments (${segments.length}):`,
    ...segments.map((s) => `  ${s.name.padEnd(14)} ${s.vmAddr}  size=${s.vmSize}  entropy=${s.entropy}`),
  ].join('\n');

  segments.forEach((seg, idx) => {
    const id = `macho-seg-${idx}`;
    nodes.push({
      id,
      name: seg.name,
      path: `${fileName}#${seg.name}`,
      stratumId: 'macho-segments',
      kind: seg.name === '__TEXT' ? 'service' : 'storage',
      loc: Math.max(10, Math.round(seg.vmSize / 32)),
      exports: [seg.name],
      summary: `Segment ${seg.name} @ ${seg.vmAddr} (entropie ${seg.entropy} bits/o).`,
      hasFullCode: true,
      codeLanguage: 'asm',
      carteMeta: {
        debut: seg.vmAddr,
        fin: seg.vmAddr,
        taille: seg.vmSize,
        fnType: 'interne',
        confiance: 'analyse',
        fragmentePossible: seg.entropy > 7.1,
        moteurs: ['jedi-macho-parser'],
        sectionName: seg.name,
      },
    });
    codeByNodeId[id] = `; Segment ${seg.name}\n; VM Addr: ${seg.vmAddr}\n; VM Size: ${seg.vmSize} octets\n; Shannon Entropy: ${seg.entropy} bits/octet`;
    edges.push({ id: `e-entry-${id}`, source: entryId, target: id, kind: 'import', weight: 1 });
  });

  dylibs.slice(0, 24).forEach((lib, idx) => {
    const id = `macho-dylib-${idx}`;
    const shortName = lib.split('/').pop() || lib;
    nodes.push({
      id,
      name: shortName,
      path: lib,
      stratumId: 'macho-dylibs',
      kind: 'utility',
      loc: 10,
      exports: [shortName],
      summary: `Bibliothèque dynamique Mach-O : ${lib}`,
      hasFullCode: true,
      codeLanguage: 'text',
      carteMeta: {
        debut: '0x0',
        fin: '0x0',
        taille: 0,
        fnType: 'externe',
        confiance: 'confirme',
        fragmentePossible: false,
        moteurs: ['jedi-macho-parser'],
      },
    });
    codeByNodeId[id] = `// Dépendance dynamique Mach-O\nPath: ${lib}`;
    edges.push({ id: `e-entry-lib-${idx}`, source: entryId, target: id, kind: 'rpc', weight: 1 });
  });

  if (strings.length > 0) {
    const sId = 'macho-strings';
    nodes.push({
      id: sId,
      name: `__cstring (${strings.length})`,
      path: `${fileName}#__cstring`,
      stratumId: 'macho-data',
      kind: 'storage',
      loc: strings.length,
      exports: [],
      summary: `${strings.length} chaîne(s) ASCII extraite(s) des sections Mach-O.`,
      hasFullCode: true,
      codeLanguage: 'text',
    });
    codeByNodeId[sId] = strings.join('\n');
    edges.push({ id: 'e-entry-strings', source: entryId, target: sId, kind: 'query', weight: 1 });
  }

  return {
    kind: 'MACHO',
    codeByNodeId,
    project: {
      id: `macho-${sha256.slice(0, 12)}`,
      name: fileName,
      language: `Mach-O · ${cpuType}`,
      description: `Cartographie binaire Mach-O (${fileType}, ${segments.length} segments, ${dylibs.length} dylibs).`,
      strata,
      nodes,
      edges,
      createdAt: new Date().toISOString(),
      carteMeta: {
        schema: 1,
        binaire: {
          nom: fileName,
          sha256,
          taille: totalSizeBytes,
          format: 'Mach-O',
          machine: cpuType,
          imageBase: segments[0]?.vmAddr ?? '0x100000000',
        },
        moteurs: { primaire: 'jedi-macho-parser', secondaire: null, versions: { 'jedi-macho-parser': '1.0' } },
        couverture: { instructionsDansFonctions: segments.length, instructionsTotal: Math.max(1, segments.length), pct: 100 },
        compteurs: {
          fonctions: nodes.length,
          appelsDirects: edges.length,
          appelsQueue: 0,
          sitesIndirects: 0,
          desaccords: 0,
          fragmentePossible: segments.filter((s) => s.entropy > 7.1).length,
          zonesNonCartographiees: 0,
          pointeursDonnees: strings.length,
          fonctionsSymbolesAjoutees: dylibs.length,
        },
        zonesNonCartographiees: [],
        desaccordsMoteurs: [],
        machoDetails: {
          is64,
          isFat,
          cpuType,
          fileType,
          entryPoint,
          dylibs,
          segments,
          hasCodeSignature,
        },
      },
    },
  };
}

// ============================================================================
// 2. WebAssembly (.wasm) Analyzer
// ============================================================================
function readLeb128U(bytes: Uint8Array, pos: { i: number }): number {
  let result = 0;
  let shift = 0;
  while (pos.i < bytes.length) {
    const byte = bytes[pos.i++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return result >>> 0;
}

function readWasmString(bytes: Uint8Array, pos: { i: number }): string {
  const len = readLeb128U(bytes, pos);
  const slice = bytes.subarray(pos.i, Math.min(bytes.length, pos.i + len));
  pos.i += len;
  return new TextDecoder('utf-8', { fatal: false }).decode(slice);
}

export function analyzeWasmToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256: string,
  totalSizeBytes = bytes.length,
): UniversalCartographyOutput {
  const version = bytes.length >= 8 ? readU32LE(bytes, 4) : 1;
  const pos = { i: 8 };
  const importedFuncs: Array<{ module: string; name: string; index: number }> = [];
  const exportedFuncs: Array<{ name: string; funcIndex: number; kind: number }> = [];
  const internalFuncBodies: Array<{ funcIndex: number; sizeBytes: number; calls: number[] }> = [];
  let internalCount = 0;
  let memoryInitialPages = 0;

  while (pos.i < bytes.length) {
    const secId = bytes[pos.i++];
    const secSize = readLeb128U(bytes, pos);
    const secEnd = Math.min(bytes.length, pos.i + secSize);

    if (secId === 2) {
      // Import section
      const count = readLeb128U(bytes, pos);
      for (let k = 0; k < count && pos.i < secEnd; k++) {
        const mod = readWasmString(bytes, pos);
        const name = readWasmString(bytes, pos);
        const kind = bytes[pos.i++];
        if (kind === 0) {
          readLeb128U(bytes, pos); // type idx
          importedFuncs.push({ module: mod, name, index: importedFuncs.length });
        } else if (kind === 1) {
          pos.i++; // elemtype
          const flags = bytes[pos.i++];
          readLeb128U(bytes, pos);
          if (flags & 1) readLeb128U(bytes, pos);
        } else if (kind === 2) {
          const flags = bytes[pos.i++];
          readLeb128U(bytes, pos);
          if (flags & 1) readLeb128U(bytes, pos);
        } else if (kind === 3) {
          pos.i += 2;
        }
      }
    } else if (secId === 3) {
      // Function section
      internalCount = readLeb128U(bytes, pos);
    } else if (secId === 5) {
      // Memory section
      const count = readLeb128U(bytes, pos);
      if (count > 0 && pos.i < secEnd) {
        const flags = bytes[pos.i++];
        memoryInitialPages = readLeb128U(bytes, pos);
        if (flags & 1) readLeb128U(bytes, pos);
      }
    } else if (secId === 7) {
      // Export section
      const count = readLeb128U(bytes, pos);
      for (let k = 0; k < count && pos.i < secEnd; k++) {
        const name = readWasmString(bytes, pos);
        const kind = bytes[pos.i++];
        const index = readLeb128U(bytes, pos);
        if (kind === 0) {
          exportedFuncs.push({ name, funcIndex: index, kind });
        }
      }
    } else if (secId === 10) {
      // Code section
      const count = readLeb128U(bytes, pos);
      for (let k = 0; k < count && pos.i < secEnd; k++) {
        const bodySize = readLeb128U(bytes, pos);
        const bodyStart = pos.i;
        const bodyEnd = Math.min(secEnd, bodyStart + bodySize);
        const calls: number[] = [];
        // Scan conservatively for `call` opcode (0x10) after locals
        const scanPos = { i: bodyStart };
        const localGroups = readLeb128U(bytes, scanPos);
        for (let g = 0; g < localGroups && scanPos.i < bodyEnd; g++) {
          readLeb128U(bytes, scanPos);
          scanPos.i++;
        }
        while (scanPos.i < bodyEnd) {
          const op = bytes[scanPos.i++];
          if (op === 0x10 && scanPos.i < bodyEnd) {
            const targetIdx = readLeb128U(bytes, scanPos);
            if (targetIdx < importedFuncs.length + Math.max(internalCount, count)) {
              calls.push(targetIdx);
            }
          }
        }
        internalFuncBodies.push({
          funcIndex: importedFuncs.length + k,
          sizeBytes: bodySize,
          calls: Array.from(new Set(calls)).slice(0, 12),
        });
        pos.i = bodyEnd;
      }
    }

    pos.i = secEnd;
  }

  const strata: ArchStratum[] = [
    { id: 'wasm-exports', label: 'Exports WebAssembly', order: 0, description: 'Fonctions exposées à l’hôte JS/WASI' },
    { id: 'wasm-internal', label: 'Fonctions internes', order: 1, description: 'Code section Wasm' },
    { id: 'wasm-imports', label: 'Imports Hôte / WASI', order: 2, description: 'Appels système et API hôtes importées' },
  ];

  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const codeByNodeId: Record<string, string> = {};
  const exportByFuncIdx = new Map<number, string>();
  for (const e of exportedFuncs) exportByFuncIdx.set(e.funcIndex, e.name);

  for (const imp of importedFuncs) {
    const id = `wasm-fn-${imp.index}`;
    nodes.push({
      id,
      name: `${imp.module}.${imp.name}`,
      path: `${fileName}#import/${imp.module}/${imp.name}`,
      stratumId: 'wasm-imports',
      kind: 'utility',
      loc: 6,
      exports: [imp.name],
      summary: `Import hôte Wasm : ${imp.module}.${imp.name} (index ${imp.index})`,
      hasFullCode: true,
      codeLanguage: 'wast',
    });
    codeByNodeId[id] = `(import "${imp.module}" "${imp.name}" (func (;${imp.index};)))`;
  }

  for (const body of internalFuncBodies.slice(0, 120)) {
    const exportName = exportByFuncIdx.get(body.funcIndex);
    const id = `wasm-fn-${body.funcIndex}`;
    const fnName = exportName || `func_${body.funcIndex}`;
    nodes.push({
      id,
      name: fnName,
      path: `${fileName}#func/${fnName}`,
      stratumId: exportName ? 'wasm-exports' : 'wasm-internal',
      kind: exportName ? 'gateway' : 'service',
      loc: Math.max(8, Math.round(body.sizeBytes / 4)),
      exports: exportName ? [exportName] : [],
      summary: `${exportName ? 'Export Wasm' : 'Fonction interne Wasm'} #${body.funcIndex} (${body.sizeBytes} octets, ${body.calls.length} appels).`,
      hasFullCode: true,
      codeLanguage: 'wast',
      carteMeta: {
        debut: `func[${body.funcIndex}]`,
        fin: `func[${body.funcIndex}]`,
        taille: body.sizeBytes,
        fnType: 'interne',
        confiance: 'confirme',
        fragmentePossible: false,
        moteurs: ['jedi-wasm-decoder'],
      },
    });
    codeByNodeId[id] = [
      `;; WebAssembly Function #${body.funcIndex} (${fnName})`,
      `;; Body size: ${body.sizeBytes} bytes | Direct calls: ${body.calls.join(', ') || 'none'}`,
      exportName ? `(export "${exportName}" (func $${fnName}))` : `(func $${fnName} ...)`,
    ].join('\n');

    for (const targetIdx of body.calls) {
      edges.push({
        id: `e-wasm-${body.funcIndex}-${targetIdx}`,
        source: id,
        target: `wasm-fn-${targetIdx}`,
        kind: targetIdx < importedFuncs.length ? 'rpc' : 'import',
        weight: 1,
      });
    }
  }

  return {
    kind: 'WASM',
    codeByNodeId,
    project: {
      id: `wasm-${sha256.slice(0, 12)}`,
      name: fileName,
      language: 'WebAssembly (wasm32)',
      description: `Module WebAssembly v${version} (${exportedFuncs.length} exports, ${internalFuncBodies.length} fonctions, ${importedFuncs.length} imports).`,
      strata,
      nodes,
      edges,
      createdAt: new Date().toISOString(),
      carteMeta: {
        schema: 1,
        binaire: {
          nom: fileName,
          sha256,
          taille: totalSizeBytes,
          format: 'WebAssembly',
          machine: 'wasm32',
          imageBase: '0x0',
        },
        moteurs: { primaire: 'jedi-wasm-decoder', secondaire: null, versions: { 'jedi-wasm-decoder': '1.0' } },
        couverture: { instructionsDansFonctions: internalFuncBodies.length, instructionsTotal: Math.max(1, internalFuncBodies.length), pct: 100 },
        compteurs: {
          fonctions: nodes.length,
          appelsDirects: edges.length,
          appelsQueue: 0,
          sitesIndirects: 0,
          desaccords: 0,
          fragmentePossible: 0,
          zonesNonCartographiees: 0,
          pointeursDonnees: memoryInitialPages,
          fonctionsSymbolesAjoutees: exportedFuncs.length,
        },
        zonesNonCartographiees: [],
        desaccordsMoteurs: [],
        wasmDetails: {
          version,
          importsCount: importedFuncs.length,
          exportsCount: exportedFuncs.length,
          functionsCount: internalFuncBodies.length,
          memoryPagesInitial: memoryInitialPages,
          importedModules: Array.from(new Set(importedFuncs.map((i) => i.module))),
          exportedNames: exportedFuncs.map((e) => e.name),
        },
      },
    },
  };
}

// ============================================================================
// 3. Android APK / JAR / DEX Analyzer
// ============================================================================
function parseZipEntriesList(bytes: Uint8Array): Array<{ name: string; compSize: number; uncompSize: number }> {
  const entries: Array<{ name: string; compSize: number; uncompSize: number }> = [];
  // Scan End of Central Directory (PK\x05\x06) from end
  const minOff = Math.max(0, bytes.length - 65560);
  let eocdOff = -1;
  for (let i = bytes.length - 22; i >= minOff; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
      eocdOff = i;
      break;
    }
  }
  if (eocdOff >= 0) {
    const cdOffset = readU32LE(bytes, eocdOff + 16);
    const totalEntries = readU16LE(bytes, eocdOff + 10);
    let p = cdOffset;
    for (let k = 0; k < Math.min(totalEntries, 400) && p + 46 <= bytes.length; k++) {
      if (bytes[p] !== 0x50 || bytes[p + 1] !== 0x4b || bytes[p + 2] !== 0x01 || bytes[p + 3] !== 0x02) break;
      const compSize = readU32LE(bytes, p + 20);
      const uncompSize = readU32LE(bytes, p + 24);
      const nameLen = readU16LE(bytes, p + 28);
      const extraLen = readU16LE(bytes, p + 30);
      const commentLen = readU16LE(bytes, p + 32);
      const name = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(p + 46, p + 46 + nameLen));
      entries.push({ name, compSize, uncompSize });
      p += 46 + nameLen + extraLen + commentLen;
    }
  }
  return entries;
}

export function analyzeApkJarDexToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256: string,
  totalSizeBytes = bytes.length,
): UniversalCartographyOutput {
  const isRawDex = bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a;
  const entries = isRawDex ? [] : parseZipEntriesList(bytes);
  const isApk =
    /\.apk$|\.aab$/i.test(fileName) ||
    entries.some((e) => e.name === 'AndroidManifest.xml' || /^classes\d*\.dex$/i.test(e.name));
  const containerKind: 'APK' | 'JAR' | 'DEX' = isRawDex ? 'DEX' : isApk ? 'APK' : 'JAR';

  const dexFiles = entries.filter((e) => /\.dex$/i.test(e.name)).map((e) => e.name);
  const nativeLibs = entries.filter((e) => /\.so$/i.test(e.name)).map((e) => e.name);
  const classFiles = entries.filter((e) => /\.class$/i.test(e.name)).map((e) => e.name);
  const strings = extractBoundedStringsFromBytes(bytes, 80);

  const jniSymbols = strings.filter((s) => /^(Java_|JNI_OnLoad)/.test(s)).slice(0, 24);
  const permissions = strings.filter((s) => /^android\.permission\.[A-Z0-9_]+$/.test(s)).slice(0, 24);
  const entryPoints = (isApk ? dexFiles : classFiles).slice(0, 24);

  const strata: ArchStratum[] = [
    { id: 'pkg-manifest', label: 'Manifest & Points d’entrée', order: 0, description: 'Surfaces exposées (Manifest / Main / Permissions)' },
    { id: 'pkg-bytecode', label: 'Bytecode DEX / Classes JVM', order: 1, description: 'Archives classes.dex ou classes .class' },
    { id: 'pkg-native', label: 'Bibliothèques Natives (.so JNI)', order: 2, description: 'Couche native ELF embarquée et symboles JNI' },
  ];

  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const codeByNodeId: Record<string, string> = {};

  const rootId = 'pkg-root';
  nodes.push({
    id: rootId,
    name: `${containerKind} · ${fileName}`,
    path: fileName,
    stratumId: 'pkg-manifest',
    kind: 'gateway',
    loc: Math.max(15, entries.length),
    exports: entryPoints.slice(0, 8),
    summary: `Conteneur ${containerKind} (${entries.length} entrées, ${dexFiles.length} DEX, ${nativeLibs.length} .so natifs).`,
    hasFullCode: true,
    codeLanguage: 'text',
  });
  codeByNodeId[rootId] = [
    `// Inspection ${containerKind} — ${fileName}`,
    `Entrées ZIP: ${entries.length}`,
    `Fichiers DEX: ${dexFiles.join(', ') || (isRawDex ? 'raw classes.dex' : 'aucun')}`,
    `Libs natives (.so): ${nativeLibs.join(', ') || 'aucune'}`,
    `Permissions repérées: ${permissions.join(', ') || 'aucune'}`,
    `Symboles JNI repérés: ${jniSymbols.join(', ') || 'aucun'}`,
  ].join('\n');

  const bytecodeList = isRawDex ? ['classes.dex'] : isApk ? dexFiles : classFiles.slice(0, 30);
  bytecodeList.forEach((item, idx) => {
    const id = `pkg-bc-${idx}`;
    const shortName = item.split('/').pop() || item;
    nodes.push({
      id,
      name: shortName,
      path: `${fileName}#${item}`,
      stratumId: 'pkg-bytecode',
      kind: 'service',
      loc: 40,
      exports: [shortName],
      summary: `Module bytecode ${item}`,
      hasFullCode: true,
      codeLanguage: 'java',
    });
    codeByNodeId[id] = `// Bytecode entry: ${item}\n// Container: ${fileName}`;
    edges.push({ id: `e-root-${id}`, source: rootId, target: id, kind: 'import', weight: 1 });
  });

  nativeLibs.slice(0, 24).forEach((lib, idx) => {
    const id = `pkg-so-${idx}`;
    const shortName = lib.split('/').pop() || lib;
    nodes.push({
      id,
      name: shortName,
      path: `${fileName}#${lib}`,
      stratumId: 'pkg-native',
      kind: 'domain',
      loc: 60,
      exports: jniSymbols.slice(0, 4),
      summary: `Bibliothèque native ARM/x86 embarquée (${lib}).`,
      hasFullCode: true,
      codeLanguage: 'asm',
    });
    codeByNodeId[id] = `; Native Shared Library inside ${containerKind}\n; Entry: ${lib}\n; JNI candidates: ${jniSymbols.join(', ') || 'JNI_OnLoad'}`;
    edges.push({ id: `e-bc-so-${idx}`, source: bytecodeList.length > 0 ? 'pkg-bc-0' : rootId, target: id, kind: 'rpc', weight: 1 });
  });

  return {
    kind: 'APK_JAR_DEX',
    codeByNodeId,
    project: {
      id: `pkg-${sha256.slice(0, 12)}`,
      name: fileName,
      language: containerKind === 'APK' ? 'Android APK (DEX + JNI)' : containerKind === 'DEX' ? 'Android DEX' : 'JVM Archive (JAR)',
      description: `Cartographie ${containerKind} (${entries.length} entrées, ${nativeLibs.length} libs natives .so).`,
      strata,
      nodes,
      edges,
      createdAt: new Date().toISOString(),
      carteMeta: {
        schema: 1,
        binaire: {
          nom: fileName,
          sha256,
          taille: totalSizeBytes,
          format: containerKind,
          machine: nativeLibs.some((l) => l.includes('arm64')) ? 'ARM64 / Dalvik' : 'JVM / Dalvik',
          imageBase: '0x0',
        },
        moteurs: { primaire: 'jedi-apk-jar-inspector', secondaire: null, versions: { 'jedi-apk-jar-inspector': '1.0' } },
        couverture: { instructionsDansFonctions: nodes.length, instructionsTotal: nodes.length, pct: 100 },
        compteurs: {
          fonctions: nodes.length,
          appelsDirects: edges.length,
          appelsQueue: 0,
          sitesIndirects: jniSymbols.length,
          desaccords: 0,
          fragmentePossible: 0,
          zonesNonCartographiees: 0,
          pointeursDonnees: permissions.length,
          fonctionsSymbolesAjoutees: jniSymbols.length,
        },
        zonesNonCartographiees: [],
        desaccordsMoteurs: [],
        apkJarDetails: {
          containerKind,
          dexCount: dexFiles.length || (isRawDex ? 1 : 0),
          nativeLibs,
          permissions,
          entryPoints,
          jniSymbols,
        },
      },
    },
  };
}

// ============================================================================
// 4. Raw Binary / Firmware Analyzer (Cortex-M, blobs, ROMs)
// ============================================================================
export function analyzeRawFirmwareToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256: string,
  totalSizeBytes = bytes.length,
): UniversalCartographyOutput {
  const overallEntropy = Math.round(computeShannonEntropy(bytes.subarray(0, Math.min(bytes.length, 512 * 1024))) * 100) / 100;
  const chunkSize = 65536;
  let highEntropyChunks = 0;
  const chunkCount = Math.min(32, Math.max(1, Math.ceil(bytes.length / chunkSize)));
  const chunkInfos: Array<{ idx: number; offset: string; size: number; entropy: number }> = [];

  for (let c = 0; c < chunkCount; c++) {
    const start = c * chunkSize;
    const slice = bytes.subarray(start, Math.min(bytes.length, start + chunkSize));
    const ent = Math.round(computeShannonEntropy(slice) * 100) / 100;
    if (ent >= 7.2) highEntropyChunks++;
    chunkInfos.push({ idx: c, offset: toHex(start), size: slice.length, entropy: ent });
  }

  // Scan embedded magic signatures
  const embeddedSignatures: Array<{ offset: string; signature: string }> = [];
  const scanLimit = Math.min(bytes.length - 4, 1024 * 1024);
  for (let i = 0; i < scanLimit; i++) {
    if (bytes[i] === 0x7f && bytes[i + 1] === 0x45 && bytes[i + 2] === 0x4c && bytes[i + 3] === 0x46) {
      embeddedSignatures.push({ offset: toHex(i), signature: 'Embedded ELF' });
    } else if (bytes[i] === 0x1f && bytes[i + 1] === 0x8b && bytes[i + 2] === 0x08) {
      embeddedSignatures.push({ offset: toHex(i), signature: 'GZIP stream' });
    } else if (bytes[i] === 0x68 && bytes[i + 1] === 0x73 && bytes[i + 2] === 0x71 && bytes[i + 3] === 0x73) {
      embeddedSignatures.push({ offset: toHex(i), signature: 'SquashFS (LE)' });
    } else if (bytes[i] === 0x27 && bytes[i + 1] === 0x05 && bytes[i + 2] === 0x19 && bytes[i + 3] === 0x56) {
      embeddedSignatures.push({ offset: toHex(i), signature: 'U-Boot uImage' });
    }
    if (embeddedSignatures.length >= 20) break;
  }

  // Heuristic ARM Cortex-M Vector Table check (SP in SRAM 0x20000000..0x20ffffff, Reset handler Thumb bit = 1)
  let cortexMVectorTable: { initialSp: string; resetHandler: string } | undefined;
  if (bytes.length >= 16) {
    const sp = readU32LE(bytes, 0);
    const reset = readU32LE(bytes, 4);
    if ((sp & 0xff000000) === 0x20000000 && (reset & 1) === 1 && reset > 8) {
      cortexMVectorTable = { initialSp: toHex(sp), resetHandler: toHex(reset) };
    }
  }

  const strings = extractBoundedStringsFromBytes(bytes, 40);
  const detectedArchHint = cortexMVectorTable
    ? 'ARM Cortex-M (Vector Table détectée)'
    : embeddedSignatures.length > 0
      ? `Firmware composite (${embeddedSignatures[0].signature})`
      : 'Firmware / Binaire brut générique';

  const strata: ArchStratum[] = [
    { id: 'raw-header', label: 'Vecteurs & En-tête', order: 0, description: detectedArchHint },
    { id: 'raw-regions', label: 'Régions d’entropie (64 Ko)', order: 1, description: 'Découpage par blocs et détection chiffrement' },
    { id: 'raw-embedded', label: 'Artefacts & Chaînes', order: 2, description: 'Signatures embarquées et constantes' },
  ];

  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const codeByNodeId: Record<string, string> = {};

  const rootId = 'raw-entry';
  nodes.push({
    id: rootId,
    name: cortexMVectorTable ? `Reset (${cortexMVectorTable.resetHandler})` : fileName,
    path: fileName,
    stratumId: 'raw-header',
    kind: 'gateway',
    loc: 16,
    exports: cortexMVectorTable ? ['Reset_Handler'] : [],
    summary: `${detectedArchHint} · Entropie globale ${overallEntropy} bits/o (${totalSizeBytes} o).`,
    hasFullCode: true,
    codeLanguage: 'asm',
  });
  codeByNodeId[rootId] = [
    `; Raw Firmware / Binary Inspection — ${fileName}`,
    `; Size: ${totalSizeBytes} bytes | Overall Entropy: ${overallEntropy} bits/byte`,
    cortexMVectorTable
      ? `; Cortex-M Initial SP: ${cortexMVectorTable.initialSp} | Reset Handler: ${cortexMVectorTable.resetHandler}`
      : `; No Cortex-M vector table at 0x0`,
    `; Embedded Signatures: ${embeddedSignatures.map((s) => `${s.signature}@${s.offset}`).join(', ') || 'none'}`,
  ].join('\n');

  chunkInfos.slice(0, 16).forEach((ch) => {
    const id = `raw-chunk-${ch.idx}`;
    nodes.push({
      id,
      name: `Bloc ${ch.offset}`,
      path: `${fileName}#${ch.offset}`,
      stratumId: 'raw-regions',
      kind: ch.entropy >= 7.2 ? 'domain' : 'storage',
      loc: 12,
      exports: [],
      summary: `Bloc ${ch.offset} (${ch.size} o) — entropie ${ch.entropy} bits/o${ch.entropy >= 7.2 ? ' [chiffré/compressé]' : ''}.`,
      hasFullCode: true,
      codeLanguage: 'text',
      carteMeta: {
        debut: ch.offset,
        fin: ch.offset,
        taille: ch.size,
        fnType: 'interne',
        confiance: ch.entropy >= 7.2 ? 'basse' : 'analyse',
        fragmentePossible: ch.entropy >= 7.2,
        moteurs: ['jedi-raw-entropy'],
      },
    });
    codeByNodeId[id] = `; Offset ${ch.offset} (${ch.size} bytes)\n; Shannon Entropy: ${ch.entropy} bits/byte`;
    edges.push({ id: `e-raw-${ch.idx}`, source: rootId, target: id, kind: 'import', weight: 1 });
  });

  if (strings.length > 0) {
    const sId = 'raw-strings';
    nodes.push({
      id: sId,
      name: `Chaînes (${strings.length})`,
      path: `${fileName}#strings`,
      stratumId: 'raw-embedded',
      kind: 'utility',
      loc: strings.length,
      exports: [],
      summary: `${strings.length} chaîne(s) ASCII extraite(s).`,
      hasFullCode: true,
      codeLanguage: 'text',
    });
    codeByNodeId[sId] = strings.join('\n');
    edges.push({ id: 'e-raw-strings', source: rootId, target: sId, kind: 'query', weight: 1 });
  }

  return {
    kind: 'RAW_BIN',
    codeByNodeId,
    project: {
      id: `raw-${sha256.slice(0, 12)}`,
      name: fileName,
      language: cortexMVectorTable ? 'ARM Cortex-M Firmware' : 'Firmware / RAW Binary',
      description: `${detectedArchHint} · ${chunkCount} régions analysées, ${embeddedSignatures.length} signature(s) embarquée(s).`,
      strata,
      nodes,
      edges,
      createdAt: new Date().toISOString(),
      carteMeta: {
        schema: 1,
        binaire: {
          nom: fileName,
          sha256,
          taille: totalSizeBytes,
          format: 'RAW_BIN',
          machine: detectedArchHint,
          imageBase: '0x0',
        },
        moteurs: { primaire: 'jedi-raw-firmware', secondaire: null, versions: { 'jedi-raw-firmware': '1.0' } },
        couverture: { instructionsDansFonctions: chunkCount - highEntropyChunks, instructionsTotal: chunkCount, pct: Math.round(((chunkCount - highEntropyChunks) / chunkCount) * 100) },
        compteurs: {
          fonctions: nodes.length,
          appelsDirects: edges.length,
          appelsQueue: 0,
          sitesIndirects: embeddedSignatures.length,
          desaccords: 0,
          fragmentePossible: highEntropyChunks,
          zonesNonCartographiees: highEntropyChunks,
          pointeursDonnees: strings.length,
          fonctionsSymbolesAjoutees: 0,
        },
        zonesNonCartographiees: chunkInfos
          .filter((c) => c.entropy >= 7.2)
          .map((c) => ({ debut: c.offset, fin: c.offset, taille: c.size })),
        desaccordsMoteurs: [],
        rawFirmwareDetails: {
          detectedArchHint,
          overallEntropy,
          highEntropyChunks,
          embeddedSignatures,
          cortexMVectorTable,
        },
      },
    },
  };
}

export function analyzeUniversalBinaryToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256: string,
  totalSizeBytes = bytes.length,
): UniversalCartographyOutput {
  const kind = detectUniversalBinaryKind(bytes, fileName) ?? 'RAW_BIN';
  if (kind === 'MACHO') return analyzeMachOToProject(bytes, fileName, sha256, totalSizeBytes);
  if (kind === 'WASM') return analyzeWasmToProject(bytes, fileName, sha256, totalSizeBytes);
  if (kind === 'APK_JAR_DEX') return analyzeApkJarDexToProject(bytes, fileName, sha256, totalSizeBytes);
  return analyzeRawFirmwareToProject(bytes, fileName, sha256, totalSizeBytes);
}
