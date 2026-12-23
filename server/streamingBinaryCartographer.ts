import fs from 'node:fs/promises';
import path from 'node:path';
import type { ArchNode, SoftwareProject } from '../src/types/architecture.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { analyzePeBinaryComplete, isPeBinary } from '../src/utils/peAnalyzer.ts';
import { analyzeUniversalBinaryToProject } from '../src/utils/universalBinaryCartographer.ts';
import { inspectAndSliceElfBinary } from './binaryAnalyzer.ts';

export interface StreamingCartographyResult {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
  format: string;
  sha256: string;
  streamedFromDisk: boolean;
}

const MAX_IN_MEMORY_BINARY_DECODE_BYTES = 48 * 1024 * 1024;

/**
 * Cartographie universelle adossée au disque (streaming CAS Jedi) :
 * couvre Linux ELF (x86/x64/ARM/multi-arch), Windows PE32/PE32+,
 * macOS/iOS Mach-O, WebAssembly (.wasm), Android APK/JAR/DEX et firmwares RAW_BIN.
 */
export async function cartographBinaryFromDisk(params: {
  diskPath: string;
  artifactId: string;
  fileName: string;
  sha256: string;
  sizeBytes: number;
  projectName?: string;
}): Promise<StreamingCartographyResult> {
  const cleanName = path.basename(params.fileName || 'target.bin');

  // Lecture bornée de l'en-tête pour identifier le format sans saturer la RAM
  const fh = await fs.open(params.diskPath, 'r');
  let headerSlice: Uint8Array;
  try {
    const readLen = Math.min(params.sizeBytes, 256 * 1024);
    const buf = Buffer.alloc(readLen);
    await fh.read(buf, 0, readLen, 0);
    headerSlice = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  } finally {
    await fh.close();
  }

  const isElf = isElfBinary(headerSlice);
  const isPe = isPeBinary(headerSlice);

  // Si <= 48 Mo, on peut lancer les analyseurs profonds complets (ELF/PE x86 désassemblage/CFG/unpacked ou universel)
  if (params.sizeBytes <= MAX_IN_MEMORY_BINARY_DECODE_BYTES) {
    const fullBuf = await fs.readFile(params.diskPath);
    const bytes = new Uint8Array(fullBuf.buffer, fullBuf.byteOffset, fullBuf.byteLength);

    if (isElf) {
      try {
        const res = analyzeElfBinaryComplete(bytes, cleanName, params.sha256);
        if (params.projectName?.trim()) res.project.name = params.projectName.trim();
        res.project.binaryArtifactId = params.artifactId;
        return {
          project: res.project,
          codeByNodeId: res.codeByNodeId,
          format: 'ELF',
          sha256: params.sha256,
          streamedFromDisk: true,
        };
      } catch {
        // Fallback multi-arch ELF (ARM64/ARM/MIPS/RISC-V) via readelf/objdump streamé
      }
    } else if (isPe) {
      try {
        const res = analyzePeBinaryComplete(bytes, cleanName, params.sha256);
        if (params.projectName?.trim()) res.project.name = params.projectName.trim();
        res.project.binaryArtifactId = params.artifactId;
        return {
          project: res.project,
          codeByNodeId: res.codeByNodeId,
          format: 'PE',
          sha256: params.sha256,
          streamedFromDisk: true,
        };
      } catch {
        // Fallback universel si PE atypique
      }
    }

    if (!isElf) {
      const uni = analyzeUniversalBinaryToProject(bytes, cleanName, params.sha256, params.sizeBytes);
      if (params.projectName?.trim()) uni.project.name = params.projectName.trim();
      uni.project.binaryArtifactId = params.artifactId;
      return {
        project: uni.project,
        codeByNodeId: uni.codeByNodeId,
        format: uni.kind,
        sha256: params.sha256,
        streamedFromDisk: true,
      };
    }
  }

  // Gros binaires (> 48 Mo) ou ELF multi-arch (ARM64, MIPS, etc.) : inspection streamée sans chargement RAM
  const summary = await inspectAndSliceElfBinary({
    binaryPath: params.diskPath,
    artifactId: params.artifactId,
    fileName: cleanName,
    targetSymbols: [],
  });

  if (summary.elfType === 'MACHO' || summary.elfType === 'WASM' || summary.elfType === 'ARCHIVE_JAR_APK' || summary.elfType === 'RAW_BIN') {
    const uni = analyzeUniversalBinaryToProject(headerSlice, cleanName, params.sha256, params.sizeBytes);
    if (params.projectName?.trim()) uni.project.name = params.projectName.trim();
    uni.project.binaryArtifactId = params.artifactId;
    return {
      project: uni.project,
      codeByNodeId: uni.codeByNodeId,
      format: summary.format,
      sha256: params.sha256,
      streamedFromDisk: true,
    };
  }

  // Fallback structuré pour très gros ELF/PE (> 48 Mo) ou ELF ARM64/RISC-V
  const codeByNodeId: Record<string, string> = {};
  const nodes: ArchNode[] = [
    ...summary.definedSymbols.slice(0, 100).map((sym, idx) => {
      const id = `bin-sym-${idx}`;
      codeByNodeId[id] = `; Symbole: ${sym.name} @ ${sym.address} (${sym.size} octets, section ${sym.section})\n; Format: ${summary.format} (${summary.arch})\n\n${summary.targetedSliceAsm}`;
      return {
        id,
        name: sym.name,
        path: `${cleanName}#${sym.section}`,
        stratumId: 'bin-defined',
        kind: (idx === 0 ? 'gateway' : 'service') as 'gateway' | 'service',
        loc: Math.max(8, Math.round(sym.size / 4)),
        exports: [sym.name],
        summary: `Symbole ${sym.type} @ ${sym.address} (${sym.size} o).`,
        hasFullCode: true,
        codeLanguage: 'asm',
        carteMeta: {
          debut: sym.address,
          fin: sym.address,
          taille: sym.size,
          fnType: 'interne' as const,
          confiance: 'confirme' as const,
          fragmentePossible: false,
          moteurs: ['jedi-streaming-readelf'],
          sectionName: sym.section,
        },
      };
    }),
    ...summary.importedSymbols.slice(0, 40).map((imp, idx) => {
      const id = `bin-imp-${idx}`;
      codeByNodeId[id] = `// Symbole importé: ${imp}`;
      return {
        id,
        name: imp,
        path: `extern#${imp}`,
        stratumId: 'bin-imports',
        kind: 'utility' as const,
        loc: 4,
        exports: [imp],
        summary: `Dépendance externe importée (${imp}).`,
        hasFullCode: true,
        codeLanguage: 'asm',
        carteMeta: {
          debut: '0x0',
          fin: '0x0',
          taille: 0,
          fnType: 'externe' as const,
          confiance: 'confirme' as const,
          fragmentePossible: false,
          moteurs: ['jedi-streaming-readelf'],
        },
      };
    }),
  ];

  if (nodes.length === 0) {
    nodes.push({
      id: 'bin-root',
      name: cleanName,
      path: cleanName,
      stratumId: 'bin-defined',
      kind: 'gateway',
      loc: 24,
      exports: [],
      summary: `${summary.platformLabel ?? summary.format} · ${summary.fileSizeBytes} o`,
      hasFullCode: true,
      codeLanguage: 'asm',
      carteMeta: {
        debut: summary.sections[0]?.address ?? '0x0',
        fin: summary.sections[0]?.address ?? '0x0',
        taille: summary.fileSizeBytes,
        fnType: 'interne',
        confiance: 'analyse',
        fragmentePossible: Boolean(summary.packerSuspected),
        moteurs: ['jedi-streaming-inspector'],
        sectionName: summary.sections[0]?.name ?? '.text',
      },
    });
    codeByNodeId['bin-root'] = summary.targetedSliceAsm;
  }

  const edges =
    nodes.length > 1
      ? summary.importedSymbols.slice(0, 20).map((_, idx) => ({
          id: `e-stream-${idx}`,
          source: nodes[0].id,
          target: `bin-imp-${idx}`,
          kind: 'rpc' as const,
          weight: 1,
        }))
      : [];

  const project: SoftwareProject = {
    id: `bin-${params.sha256.slice(0, 12)}`,
    name: params.projectName?.trim() || cleanName,
    language: `${summary.format} · ${summary.arch}`,
    description: `${summary.platformLabel ?? summary.format} (${(params.sizeBytes / (1024 * 1024)).toFixed(2)} Mo en streaming disque, entropie ${summary.shannonEntropy ?? 0} bits/o).`,
    strata: [
      { id: 'bin-defined', label: 'Fonctions & Symboles internes', order: 0, description: 'Symboles extraits en streaming' },
      { id: 'bin-imports', label: 'Imports & Dépendances OS', order: 1, description: 'Bibliothèques et appels externes' },
    ],
    nodes,
    edges,
    createdAt: new Date().toISOString(),
    binaryArtifactId: params.artifactId,
    carteMeta: {
      schema: 1,
      binaire: {
        nom: cleanName,
        sha256: params.sha256,
        taille: params.sizeBytes,
        format: summary.format,
        machine: summary.arch,
        imageBase: summary.sections[0]?.address ?? '0x0',
      },
      moteurs: { primaire: 'jedi-streaming-inspector', secondaire: null, versions: { 'jedi-streaming-inspector': '2.0' } },
      couverture: { instructionsDansFonctions: 0, instructionsTotal: 0, pct: 0 },
      compteurs: {
        fonctions: summary.definedSymbols.length,
        appelsDirects: edges.length,
        appelsQueue: 0,
        sitesIndirects: 0,
        desaccords: 0,
        fragmentePossible: summary.packerSuspected ? 1 : 0,
        zonesNonCartographiees: 0,
        pointeursDonnees: summary.rodataStrings.length,
        fonctionsSymbolesAjoutees: summary.importedSymbols.length,
      },
      zonesNonCartographiees: [],
      desaccordsMoteurs: [],
    },
  };

  return {
    project,
    codeByNodeId,
    format: summary.format,
    sha256: params.sha256,
    streamedFromDisk: true,
  };
}
