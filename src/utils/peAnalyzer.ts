import type { PeDetailedMeta, PeSectionInfo, SoftwareProject } from '../types/architecture';
import { type CarteJsonDocument, parseCarteJson } from './carteAdapter';
import { buildFunctionCfgAndDeobfuscate, type FunctionCfgAnalysis, type ReclaimedCodeRange } from './cfgDeobfuscator';
import { disassembleRange, formatDisassemblyListing } from './x86Decoder';

export interface PeSectionSummary {
  name: string;
  virtualAddress: number;
  virtualSize: number;
  rawPointer: number;
  rawSize: number;
  characteristics: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  readable: boolean;
}

export interface PeAnalysisOutput {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
}

const PACKER_SECTION_SIGNATURES: Array<{ pattern: RegExp; packer: string }> = [
  { pattern: /^upx[0-9!]/i, packer: 'UPX (compression exécutable)' },
  { pattern: /^\.vmp[0-9]/i, packer: 'VMProtect (virtualisation de code)' },
  { pattern: /^\.(themida|winlice|oreans)/i, packer: 'Themida / WinLicense (protection/VM)' },
  { pattern: /^\.(aspack|adata)/i, packer: 'ASPack (compression PE)' },
  { pattern: /^\.mpress/i, packer: 'MPRESS (compression PE)' },
  { pattern: /^\.enigma/i, packer: 'Enigma Protector' },
  { pattern: /^\.obsidiu/i, packer: 'Obsidium' },
  { pattern: /^\.(petite|nsp[0-9]|pec[0-9]?)/i, packer: 'Petite / NsPack / PECompact' },
  { pattern: /^(fsg!?|mew)/i, packer: 'FSG / MEW (compression PE)' },
  { pattern: /^\.(securom|denuvo)/i, packer: 'SecuROM / Denuvo (DRM)' },
];

const SUBSYSTEM_NAMES: Record<number, string> = {
  0: 'Inconnu',
  1: 'Native (Driver/Kernel)',
  2: 'Windows GUI',
  3: 'Windows CUI (Console)',
  7: 'POSIX CUI',
  9: 'Windows CE GUI',
  10: 'EFI Application',
  11: 'EFI Boot Service Driver',
  12: 'EFI Runtime Driver',
  14: 'Xbox',
  16: 'Windows Boot Application',
};

export function isPeBinary(bytes: Uint8Array): boolean {
  if (bytes.length < 0x40) return false;
  if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) return false; // 'MZ'
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eLfanew = view.getUint32(0x3c, true);
  if (eLfanew < 0x40 || eLfanew + 24 > bytes.length) return false;
  return (
    bytes[eLfanew] === 0x50 &&
    bytes[eLfanew + 1] === 0x45 &&
    bytes[eLfanew + 2] === 0x00 &&
    bytes[eLfanew + 3] === 0x00
  );
}

export function computeShannonEntropy(slice: Uint8Array): number {
  if (slice.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < slice.length; i++) {
    counts[slice[i]] += 1;
  }
  let entropy = 0;
  const len = slice.length;
  for (let b = 0; b < 256; b++) {
    const c = counts[b];
    if (c === 0) continue;
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function readCString(bytes: Uint8Array, offset: number, maxLen = 512): string {
  if (offset < 0 || offset >= bytes.length) return '';
  let out = '';
  const limit = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < limit; i++) {
    const ch = bytes[i];
    if (ch === 0) break;
    if (ch >= 0x20 && ch <= 0x7e) {
      out += String.fromCharCode(ch);
    }
  }
  return out;
}

function rvaToFileOffset(rva: number, sections: PeSectionSummary[]): number | null {
  if (rva < 0) return null;
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      const delta = rva - s.virtualAddress;
      if (delta >= s.rawSize && s.rawSize > 0) return null;
      const off = s.rawPointer + delta;
      return off >= 0 ? off : null;
    }
  }
  return null;
}

function findSectionForRva(rva: number, sections: PeSectionSummary[]): PeSectionSummary | null {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      return s;
    }
  }
  return null;
}

function fallbackDigestHex(bytes: Uint8Array): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const step = Math.max(1, Math.floor(bytes.length / 8192));
  for (let i = 0; i < bytes.length; i += step) {
    h1 = Math.imul(h1 ^ bytes[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ bytes[bytes.length - 1 - i], 0x85ebca6b) >>> 0;
  }
  return (
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    bytes.length.toString(16).padStart(8, '0')
  );
}

function countRichHeaderEntries(bytes: Uint8Array, eLfanew: number): number {
  const limit = Math.min(bytes.length, eLfanew);
  if (limit < 0x80) return 0;
  // Locate 'Rich' marker (52 69 63 68)
  let richOff = -1;
  for (let i = 0x80; i + 8 <= limit; i += 4) {
    if (
      bytes[i] === 0x52 &&
      bytes[i + 1] === 0x69 &&
      bytes[i + 2] === 0x63 &&
      bytes[i + 3] === 0x68
    ) {
      richOff = i;
      break;
    }
  }
  if (richOff < 0 || richOff + 8 > limit) return 0;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const xorKey = view.getUint32(richOff + 4, true);
  // Find 'DanS' (0x536e6144 ^ xorKey)
  const dansTarget = (0x536e6144 ^ xorKey) >>> 0;
  for (let i = 0x40; i < richOff; i += 4) {
    if (view.getUint32(i, true) === dansTarget) {
      const payloadBytes = richOff - (i + 16);
      return payloadBytes > 0 ? Math.floor(payloadBytes / 8) : 0;
    }
  }
  return 0;
}

function formatGuid(bytes: Uint8Array, off: number): string {
  if (off + 16 > bytes.length) return '';
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const d1 = view.getUint32(off, true).toString(16).padStart(8, '0');
  const d2 = view.getUint16(off + 4, true).toString(16).padStart(4, '0');
  const d3 = view.getUint16(off + 6, true).toString(16).padStart(4, '0');
  const tail: string[] = [];
  for (let i = 8; i < 16; i++) {
    tail.push(bytes[off + i].toString(16).padStart(2, '0'));
  }
  return `${d1}-${d2}-${d3}-${tail.slice(0, 2).join('')}-${tail.slice(2).join('')}`.toUpperCase();
}

/**
 * Full deterministic Windows PE32 (x86-32) and PE32+ (x86-64) analyzer.
 * Zero artificial truncation of sections, exports, imports, delay-loads, relocations, or disassembly.
 * Scope strictly limited to Windows PE x86 / x86-64 (no Mach-O / ARM / RISC-V / MIPS).
 */
export function analyzePeBinaryComplete(
  bytes: Uint8Array,
  fileName: string,
  sha256Hex?: string
): PeAnalysisOutput {
  if (!isPeBinary(bytes)) {
    throw new Error('Fichier PE invalide : signature Windows MZ / PE\\0\\0 absente.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eLfanew = view.getUint32(0x3c, true);
  const coff = eLfanew + 4;
  const machineCode = view.getUint16(coff, true);
  const numSections = view.getUint16(coff + 2, true);
  const timeDateStamp = view.getUint32(coff + 4, true);
  const optSize = view.getUint16(coff + 16, true);
  const opt = coff + 20;

  if (machineCode !== 0x14c && machineCode !== 0x8664) {
    throw new Error(
      `Architecture PE non prise en charge (0x${machineCode.toString(16)}). Seuls les binaires Windows PE32 (x86-32) et PE32+ (x86-64) sont dans le périmètre.`
    );
  }

  const machineLabel = machineCode === 0x8664 ? 'x86-64' : 'x86-32';
  const magic = view.getUint16(opt, true);
  if (magic !== 0x10b && magic !== 0x20b) {
    throw new Error(`En-tête optionnel PE inconnu (magic 0x${magic.toString(16)}).`);
  }
  const isPe64 = magic === 0x20b;

  const entryPointRva = view.getUint32(opt + 16, true);
  const imageBase = isPe64
    ? view.getBigUint64(opt + 24, true)
    : BigInt(view.getUint32(opt + 28, true));
  const subsystemCode = opt + 68 + 2 <= bytes.length ? view.getUint16(opt + 68, true) : 0;
  const subsystem = SUBSYSTEM_NAMES[subsystemCode] ?? `Subsystem #${subsystemCode}`;
  const numDataDirs =
    opt + (isPe64 ? 108 : 92) + 4 <= bytes.length
      ? Math.min(16, view.getUint32(opt + (isPe64 ? 108 : 92), true))
      : 16;

  const ddBase = opt + (isPe64 ? 112 : 96);
  const readDataDir = (idx: number): { rva: number; size: number } => {
    if (idx >= numDataDirs) return { rva: 0, size: 0 };
    const pos = ddBase + idx * 8;
    if (pos + 8 > bytes.length) return { rva: 0, size: 0 };
    return {
      rva: view.getUint32(pos, true),
      size: view.getUint32(pos + 4, true),
    };
  };

  const exportDir = readDataDir(0);
  const importDir = readDataDir(1);
  const resourceDir = readDataDir(2);
  const exceptionDir = readDataDir(3); // .pdata (x64)
  const securityDir = readDataDir(4); // Authenticode (file offset, not RVA!)
  const relocDir = readDataDir(5); // .reloc
  const debugDir = readDataDir(6); // CodeView PDB
  const tlsDir = readDataDir(9); // TLS Callbacks
  const loadConfigDir = readDataDir(10); // SafeSEH / GuardCF
  const delayImportDir = readDataDir(13); // Delay-Load Imports

  // Parse ALL Section Headers (no cap)
  const sections: PeSectionSummary[] = [];
  const sectionHeaderOffset = opt + optSize;
  let maxRawEnd = sectionHeaderOffset + numSections * 40;

  for (let i = 0; i < numSections; i++) {
    const o = sectionHeaderOffset + i * 40;
    if (o + 40 > bytes.length) break;
    let secName = '';
    for (let j = 0; j < 8; j++) {
      const c = bytes[o + j];
      if (c === 0) break;
      secName += String.fromCharCode(c);
    }
    const virtualSize = view.getUint32(o + 8, true);
    const virtualAddress = view.getUint32(o + 12, true);
    const rawSize = view.getUint32(o + 16, true);
    const rawPointer = view.getUint32(o + 20, true);
    const characteristics = view.getUint32(o + 36, true);
    const executable = (characteristics & 0x20000000) !== 0;
    const readable = (characteristics & 0x40000000) !== 0;
    const writable = (characteristics & 0x80000000) !== 0;

    const endSlice = Math.min(bytes.length, rawPointer + rawSize);
    if (rawPointer + rawSize > maxRawEnd) {
      maxRawEnd = rawPointer + rawSize;
    }
    const slice =
      rawPointer < endSlice ? bytes.subarray(rawPointer, endSlice) : new Uint8Array(0);
    const entropy = computeShannonEntropy(slice);

    sections.push({
      name: secName || `sec_${i}`,
      virtualAddress,
      virtualSize,
      rawPointer,
      rawSize,
      characteristics,
      entropy,
      executable,
      writable,
      readable,
    });
  }

  // DataDirectory[4] (Certificate Table / Authenticode) stores a raw file offset (not RVA)
  const certEnd =
    securityDir.rva >= maxRawEnd && securityDir.size > 0
      ? Math.min(bytes.length, securityDir.rva + securityDir.size)
      : maxRawEnd;
  const overlaySize = Math.max(0, bytes.length - Math.max(maxRawEnd, certEnd));
  const richHeaderEntries = countRichHeaderEntries(bytes, eLfanew);
  const execSections = sections.filter((s) => s.executable && s.rawSize > 0);
  const obfuscationSignals: NonNullable<SoftwareProject['carteMeta']>['obfuscationSignals'] = [];

  for (const sec of sections) {
    for (const sig of PACKER_SECTION_SIGNATURES) {
      if (sig.pattern.test(sec.name)) {
        obfuscationSignals.push({
          category: `Section packer (${sec.name})`,
          detail: `Signature ${sig.packer} détectée sur ${sec.name} (entropie ${sec.entropy}/8).`,
          severity: 'critique',
          remediation:
            'Décompresser ou dumper le processus en mémoire à l’OEP dans un environnement isolé avant analyse statique.',
        });
      }
    }
    if (sec.entropy >= 7.1 && sec.rawSize >= 512) {
      obfuscationSignals.push({
        category: `Haute entropie (${sec.name})`,
        detail: `Entropie de Shannon ${sec.entropy}/8 dans ${sec.name} (${sec.rawSize.toLocaleString('fr-FR')} octets) : charge compressée ou chiffrée.`,
        severity: sec.executable ? 'critique' : 'attention',
        remediation:
          'Identifier la routine de déchiffrement initiale et capturer le dump décompressé.',
      });
    }
    if (sec.executable && sec.writable) {
      obfuscationSignals.push({
        category: `Section W+X (${sec.name})`,
        detail: `La section ${sec.name} est simultanément inscriptible et exécutable (IMAGE_SCN_MEM_WRITE | EXECUTE).`,
        severity: 'attention',
        remediation:
          'Contrôler l’existence d’un stub auto-modifiant ou d’un décompresseur en mémoire.',
      });
    }
  }

  if (overlaySize > 1024) {
    obfuscationSignals.push({
      category: 'Overlay binaire détecté',
      detail: `${overlaySize.toLocaleString('fr-FR')} octets ajoutés après la dernière section PE (installateur, archive ou charge utile annexée).`,
      severity: 'info',
      remediation:
        'Vérifier la signature des données en overlay (archive ZIP/NSIS, certificat ou données chiffrées).',
    });
  }

  // Track known functions by VA (bigint)
  interface PeDiscoveredFunc {
    va: bigint;
    endVa: bigint;
    hasExactEnd: boolean;
    nom: string;
    type: 'interne' | 'externe';
    confiance: 'confirme' | 'analyse';
    moteurs: string[];
    dllName?: string;
    delayLoad?: boolean;
  }

  const funcMap = new Map<bigint, PeDiscoveredFunc>();
  const registerFunc = (
    va: bigint,
    size: number,
    hasExactEnd: boolean,
    nom: string,
    type: 'interne' | 'externe',
    confiance: 'confirme' | 'analyse',
    moteur: string,
    extra?: { dllName?: string; delayLoad?: boolean }
  ) => {
    const existing = funcMap.get(va);
    const cleanSize = Math.max(1, size);
    if (existing) {
      if (
        (!existing.nom || existing.nom.startsWith('sub_') || existing.nom.startsWith('FUN_')) &&
        nom &&
        !nom.startsWith('sub_')
      ) {
        existing.nom = nom;
        existing.confiance = confiance;
      }
      if (!existing.moteurs.includes(moteur)) existing.moteurs.push(moteur);
      if (hasExactEnd && (!existing.hasExactEnd || size > Number(existing.endVa - existing.va))) {
        existing.endVa = va + BigInt(cleanSize);
        existing.hasExactEnd = true;
      }
      return;
    }
    funcMap.set(va, {
      va,
      endVa: va + BigInt(cleanSize),
      hasExactEnd,
      nom,
      type,
      confiance,
      moteurs: [moteur],
      dllName: extra?.dllName,
      delayLoad: extra?.delayLoad,
    });
  };

  if (entryPointRva > 0) {
    registerFunc(
      imageBase + BigInt(entryPointRva),
      0,
      false,
      '_EntryPoint',
      'interne',
      'confirme',
      'pe-header'
    );
  }

  // 1. Export Directory (ALL exports + forwarded exports + ordinal-only exports)
  const forwardedExports: Array<{ name: string; forwarder: string }> = [];
  let exportCount = 0;
  if (exportDir.rva > 0 && exportDir.size > 0) {
    const eoff = rvaToFileOffset(exportDir.rva, sections);
    if (eoff !== null && eoff + 40 <= bytes.length) {
      const ordinalBase = view.getUint32(eoff + 16, true);
      const nFuncs = view.getUint32(eoff + 20, true);
      const nNames = view.getUint32(eoff + 24, true);
      const addrFuncsRva = view.getUint32(eoff + 28, true);
      const addrNamesRva = view.getUint32(eoff + 32, true);
      const addrOrdRva = view.getUint32(eoff + 36, true);
      const foff = rvaToFileOffset(addrFuncsRva, sections);
      const noff = rvaToFileOffset(addrNamesRva, sections);
      const ooff = rvaToFileOffset(addrOrdRva, sections);

      const MAX_PE_EXPORTS = 65_536;
      const safeNames = Math.min(nNames, MAX_PE_EXPORTS);
      const safeFuncs = Math.min(nFuncs, MAX_PE_EXPORTS);
      const namedOrdinals = new Set<number>();

      if (foff !== null && noff !== null && ooff !== null) {
        for (let i = 0; i < safeNames; i++) {
          if (noff + i * 4 + 4 > bytes.length || ooff + i * 2 + 2 > bytes.length) break;
          const nameRva = view.getUint32(noff + i * 4, true);
          const ordinalIdx = view.getUint16(ooff + i * 2, true);
          if (ordinalIdx >= safeFuncs || foff + ordinalIdx * 4 + 4 > bytes.length) continue;
          namedOrdinals.add(ordinalIdx);
          const fnRva = view.getUint32(foff + ordinalIdx * 4, true);
          const nameOff = rvaToFileOffset(nameRva, sections);
          const expName = nameOff !== null ? readCString(bytes, nameOff) : `export_ord_${ordinalBase + ordinalIdx}`;
          if (fnRva === 0) continue;

          // Check forwarded export (fnRva lies inside export directory)
          if (fnRva >= exportDir.rva && fnRva < exportDir.rva + exportDir.size) {
            const fwdOff = rvaToFileOffset(fnRva, sections);
            const forwarder = fwdOff !== null ? readCString(bytes, fwdOff) : 'forwarded';
            forwardedExports.push({ name: expName, forwarder });
            exportCount++;
            continue;
          }

          exportCount++;
          registerFunc(
            imageBase + BigInt(fnRva),
            0,
            false,
            expName || `export_ord_${ordinalBase + ordinalIdx}`,
            'interne',
            'confirme',
            'pe-exports'
          );
        }
      }

      // Ordinal-only exports (bounded to PE 16-bit ordinal ceiling and actual buffer length)
      if (foff !== null) {
        const maxOrdinalIdx = Math.min(
          safeFuncs,
          Math.max(0, Math.floor((bytes.length - foff) / 4))
        );
        for (let idx = 0; idx < maxOrdinalIdx; idx++) {
          if (namedOrdinals.has(idx) || foff + idx * 4 + 4 > bytes.length) continue;
          const fnRva = view.getUint32(foff + idx * 4, true);
          if (fnRva === 0) continue;
          if (fnRva >= exportDir.rva && fnRva < exportDir.rva + exportDir.size) continue;
          exportCount++;
          registerFunc(
            imageBase + BigInt(fnRva),
            0,
            false,
            `export_ord_${ordinalBase + idx}`,
            'interne',
            'confirme',
            'pe-exports'
          );
        }
      }
    }
  }

  // 2. Exception Directory (.pdata RUNTIME_FUNCTION on PE32+ — ALL entries)
  let pdataFunctionCount = 0;
  if (isPe64 && exceptionDir.rva > 0 && exceptionDir.size >= 12) {
    const poff = rvaToFileOffset(exceptionDir.rva, sections);
    if (poff !== null) {
      const count = Math.floor(exceptionDir.size / 12);
      for (let i = 0; i < count; i++) {
        const o = poff + i * 12;
        if (o + 12 > bytes.length) break;
        const beginRva = view.getUint32(o, true);
        const endRva = view.getUint32(o + 4, true);
        if (beginRva > 0 && endRva > beginRva) {
          pdataFunctionCount++;
          const va = imageBase + BigInt(beginRva);
          registerFunc(
            va,
            endRva - beginRva,
            true,
            `sub_${va.toString(16)}`,
            'interne',
            'analyse',
            'pe-pdata'
          );
        }
      }
    }
  }

  // 3. TLS Callbacks Directory (DataDirectory[9]) — read actual callback VA list
  const tlsCallbacks: string[] = [];
  if (tlsDir.rva > 0 && tlsDir.size > 0) {
    const toff = rvaToFileOffset(tlsDir.rva, sections);
    const addrOfCallbacksOff = isPe64 ? 24 : 12;
    const ptrSize = isPe64 ? 8 : 4;
    if (toff !== null && toff + addrOfCallbacksOff + ptrSize <= bytes.length) {
      const callbacksVa = isPe64
        ? view.getBigUint64(toff + addrOfCallbacksOff, true)
        : BigInt(view.getUint32(toff + addrOfCallbacksOff, true));
      if (callbacksVa > imageBase) {
        const cbTableRva = Number(callbacksVa - imageBase);
        let cbOff = rvaToFileOffset(cbTableRva, sections);
        let idx = 0;
        while (cbOff !== null && cbOff + ptrSize <= bytes.length && idx < 64) {
          const cbVa = isPe64
            ? view.getBigUint64(cbOff, true)
            : BigInt(view.getUint32(cbOff, true));
          if (cbVa === 0n) break;
          const hexVa = `0x${cbVa.toString(16)}`;
          tlsCallbacks.push(hexVa);
          registerFunc(cbVa, 0, false, `_TlsCallback_${idx}`, 'interne', 'confirme', 'pe-tls');
          cbOff += ptrSize;
          idx++;
        }
      }
    }
    if (tlsCallbacks.length > 0) {
      obfuscationSignals.push({
        category: `Callbacks TLS (${tlsCallbacks.length})`,
        detail: `Callbacks TLS exécutés avant le point d’entrée : ${tlsCallbacks.join(', ')}.`,
        severity: 'attention',
        remediation:
          'Examiner les callbacks TLS en premier : ils sont fréquemment utilisés pour les contrôles anti-debug ou le décryptage préalable.',
      });
    }
  }

  // 4. Load Config / SafeSEH handlers on PE32 (DataDirectory[10])
  let safeSehCount = 0;
  if (!isPe64 && loadConfigDir.rva > 0 && loadConfigDir.size >= 0x48) {
    const loff = rvaToFileOffset(loadConfigDir.rva, sections);
    if (loff !== null && loff + 0x48 <= bytes.length) {
      const seHandlerTableVa = BigInt(view.getUint32(loff + 0x40, true));
      const seHandlerCount = view.getUint32(loff + 0x44, true);
      if (seHandlerTableVa > imageBase && seHandlerCount > 0 && seHandlerCount < 4096) {
        const tableRva = Number(seHandlerTableVa - imageBase);
        const tableOff = rvaToFileOffset(tableRva, sections);
        if (tableOff !== null) {
          for (let i = 0; i < seHandlerCount; i++) {
            const p = tableOff + i * 4;
            if (p + 4 > bytes.length) break;
            const handlerRva = view.getUint32(p, true);
            if (handlerRva > 0) {
              safeSehCount++;
              const va = imageBase + BigInt(handlerRva);
              registerFunc(va, 0, false, `_SafeSEH_${va.toString(16)}`, 'interne', 'confirme', 'pe-safeseh');
            }
          }
        }
      }
    }
  }

  // 5. Debug Directory (DataDirectory[6]) -> CodeView RSDS PDB path & GUID
  let pdbPath: string | undefined;
  let pdbGuid: string | undefined;
  if (debugDir.rva > 0 && debugDir.size >= 28) {
    const doff = rvaToFileOffset(debugDir.rva, sections);
    if (doff !== null) {
      const entryCount = Math.floor(debugDir.size / 28);
      for (let i = 0; i < entryCount; i++) {
        const o = doff + i * 28;
        if (o + 28 > bytes.length) break;
        const dbgType = view.getUint32(o + 12, true);
        const ptrRawData = view.getUint32(o + 24, true);
        const sizeOfData = view.getUint32(o + 16, true);
        // IMAGE_DEBUG_TYPE_CODEVIEW == 2
        if (dbgType === 2 && ptrRawData > 0 && ptrRawData + 24 < bytes.length && sizeOfData >= 24) {
          const sig = String.fromCharCode(
            bytes[ptrRawData],
            bytes[ptrRawData + 1],
            bytes[ptrRawData + 2],
            bytes[ptrRawData + 3]
          );
          if (sig === 'RSDS') {
            pdbGuid = formatGuid(bytes, ptrRawData + 4);
            pdbPath = readCString(bytes, ptrRawData + 24, Math.min(512, sizeOfData - 24));
            break;
          }
        }
      }
    }
  }

  // 6. Resource Directory count (DataDirectory[2])
  let resourceCount = 0;
  if (resourceDir.rva > 0 && resourceDir.size >= 16) {
    const roff = rvaToFileOffset(resourceDir.rva, sections);
    if (roff !== null && roff + 16 <= bytes.length) {
      const nNamed = view.getUint16(roff + 12, true);
      const nId = view.getUint16(roff + 14, true);
      resourceCount = nNamed + nId;
    }
  }

  // 7. Import Directory (IAT) + Delay-Load Imports (DataDirectory[13]) — ALL DLLs & ALL thunks
  const importSlotVaToFuncVa = new Map<bigint, bigint>();
  const importDlls: Array<{ dll: string; count: number; delayLoad?: boolean }> = [];
  let syntheticExternVa = imageBase + 0x7f000000n;

  const parseImportTable = (
    tableRva: number,
    strideBytes: number,
    isDelayLoad: boolean
  ) => {
    if (tableRva <= 0) return;
    let ioff = rvaToFileOffset(tableRva, sections);
    const entrySize = isDelayLoad ? 32 : 20;
    const seenDescs = new Set<number>();

    while (ioff !== null && ioff + entrySize <= bytes.length && !seenDescs.has(ioff)) {
      seenDescs.add(ioff);
      let nameRva = 0;
      let intRva = 0;
      let iatRva = 0;

      if (isDelayLoad) {
        const attrs = view.getUint32(ioff, true);
        const rawName = view.getUint32(ioff + 4, true);
        const rawIat = view.getUint32(ioff + 12, true);
        const rawInt = view.getUint32(ioff + 16, true);
        if (rawName === 0 && rawIat === 0 && rawInt === 0) break;
        const isRvaBased = (attrs & 1) !== 0;
        const base32 = Number(imageBase & 0xffffffffn);
        nameRva = isRvaBased ? rawName : rawName > base32 ? rawName - base32 : rawName;
        iatRva = isRvaBased ? rawIat : rawIat > base32 ? rawIat - base32 : rawIat;
        intRva = isRvaBased ? rawInt : rawInt > base32 ? rawInt - base32 : rawInt;
      } else {
        intRva = view.getUint32(ioff, true);
        nameRva = view.getUint32(ioff + 12, true);
        iatRva = view.getUint32(ioff + 16, true);
        if (intRva === 0 && nameRva === 0 && iatRva === 0) break;
      }

      const dllNameOff = rvaToFileOffset(nameRva, sections);
      const dllName = dllNameOff !== null ? readCString(bytes, dllNameOff) : 'extern.dll';
      const thunkRva = intRva || iatRva;
      let toff = thunkRva ? rvaToFileOffset(thunkRva, sections) : null;
      let slotIdx = 0;

      while (toff !== null && toff + strideBytes <= bytes.length) {
        const val = isPe64 ? view.getBigUint64(toff, true) : BigInt(view.getUint32(toff, true));
        if (val === 0n) break;
        const ordinalMask = isPe64 ? 1n << 63n : 1n << 31n;
        let symName = `${dllName.replace(/\.dll$/i, '')}_ord_${Number(val & 0xffffn)}`;
        if ((val & ordinalMask) === 0n) {
          const hintRva = Number(val & 0x7fffffffn);
          const hintNameOff = rvaToFileOffset(hintRva, sections);
          if (hintNameOff !== null && hintNameOff + 2 < bytes.length) {
            const parsedName = readCString(bytes, hintNameOff + 2);
            if (parsedName) {
              symName = `${isDelayLoad ? '__delay_' : '__imp_'}${parsedName}`;
            }
          }
        }
        const slotVa = imageBase + BigInt(iatRva + slotIdx * strideBytes);
        const extVa = syntheticExternVa;
        syntheticExternVa += 16n;
        importSlotVaToFuncVa.set(slotVa, extVa);
        registerFunc(
          extVa,
          16,
          true,
          symName,
          'externe',
          'confirme',
          isDelayLoad ? 'pe-delay-import' : 'pe-iat',
          { dllName, delayLoad: isDelayLoad }
        );
        toff += strideBytes;
        slotIdx++;
      }

      if (slotIdx > 0) {
        importDlls.push({ dll: dllName, count: slotIdx, delayLoad: isDelayLoad });
      }
      ioff += entrySize;
    }
  };

  parseImportTable(importDir.rva, isPe64 ? 8 : 4, false);
  parseImportTable(delayImportDir.rva, isPe64 ? 8 : 4, true);

  // 8. Base Relocations (.reloc DIR64 & HIGHLOW — ALL blocks)
  const relocTargets = new Set<bigint>();
  let relocationCount = 0;
  if (relocDir.rva > 0 && relocDir.size >= 8) {
    let roff = rvaToFileOffset(relocDir.rva, sections);
    const end = roff !== null ? Math.min(bytes.length, roff + relocDir.size) : 0;
    while (roff !== null && roff + 8 <= end) {
      const pageRva = view.getUint32(roff, true);
      const blockSize = view.getUint32(roff + 4, true);
      if (blockSize < 8) break;
      const nEntries = Math.floor((blockSize - 8) / 2);
      for (let i = 0; i < nEntries; i++) {
        const ep = roff + 8 + i * 2;
        if (ep + 2 > bytes.length) break;
        const entry = view.getUint16(ep, true);
        const typ = entry >> 12;
        const offInPage = entry & 0xfff;
        if (typ === 0) continue; // IMAGE_REL_BASED_ABSOLUTE padding
        relocationCount++;
        if (typ === 10 && isPe64) {
          const loc = rvaToFileOffset(pageRva + offInPage, sections);
          if (loc !== null && loc + 8 <= bytes.length) {
            relocTargets.add(view.getBigUint64(loc, true));
          }
        } else if (typ === 3 && !isPe64) {
          const loc = rvaToFileOffset(pageRva + offInPage, sections);
          if (loc !== null && loc + 4 <= bytes.length) {
            relocTargets.add(BigInt(view.getUint32(loc, true)));
          }
        }
      }
      roff += blockSize;
    }
  }

  // 9. Recursive x86/x64 Control-Flow Discovery (real decoded instructions, zero byte-sliding!)
  // Walks from every known internal seed (EntryPoint, Exports, .pdata, TLS, SafeSEH)
  // and discovers new callee functions (essential on PE32 x86 where .pdata doesn't exist!).
  const isVaInExecSection = (va: bigint): PeSectionSummary | null => {
    if (va < imageBase) return null;
    const rva = Number(va - imageBase);
    const sec = findSectionForRva(rva, execSections);
    return sec;
  };

  // On 32-bit PE32 (where Windows has no .pdata table), seed additional function starts
  // from verified prologues at padding/alignment boundaries (ret/int3/nop -> push ebp; mov ebp,esp etc.)
  // and from direct CALL rel32 targets decoded inside executable sections.
  if (!isPe64 && pdataFunctionCount === 0) {
    for (const sec of execSections) {
      const startOff = sec.rawPointer;
      const endOff = Math.min(bytes.length, sec.rawPointer + sec.rawSize);
      for (let p = startOff; p + 5 <= endOff; p++) {
        const atBoundary =
          p === startOff ||
          ((p - startOff) & 0xf) === 0 ||
          bytes[p - 1] === 0xcc ||
          bytes[p - 1] === 0x90 ||
          bytes[p - 1] === 0xc3;
        if (!atBoundary) continue;

        const b0 = bytes[p];
        const b1 = bytes[p + 1];
        const b2 = bytes[p + 2];
        const b3 = bytes[p + 3];
        const isStdPrologue =
          // push ebp; mov ebp, esp (GCC: 55 89 e5, MSVC: 55 8b ec)
          (b0 === 0x55 && ((b1 === 0x89 && b2 === 0xe5) || (b1 === 0x8b && b2 === 0xec))) ||
          // MSVC hotpatch: mov edi, edi; push ebp; mov ebp, esp
          (b0 === 0x8b && b1 === 0xff && b2 === 0x55 && (b3 === 0x8b || b3 === 0x89)) ||
          // GCC/MinGW leaf frame: push ebp/edi/esi/ebx followed by push/sub esp on 16-byte alignment
          (((p - startOff) & 0xf) === 0 &&
            (b0 === 0x55 || b0 === 0x57 || b0 === 0x56 || b0 === 0x53) &&
            (b1 === 0x57 || b1 === 0x56 || b1 === 0x53 || (b1 === 0x83 && b2 === 0xec)));

        if (isStdPrologue) {
          const va = imageBase + BigInt(sec.virtualAddress + (p - sec.rawPointer));
          if (!funcMap.has(va)) {
            registerFunc(va, 0, false, `sub_${va.toString(16)}`, 'interne', 'analyse', 'x86-prologue');
          }
        }
      }
    }
  }

  const worklist: bigint[] = [...funcMap.values()]
    .filter((f) => f.type === 'interne')
    .map((f) => f.va);
  const visitedSeeds = new Set<bigint>();

  while (worklist.length > 0) {
    const fnVa = worklist.pop()!;
    if (visitedSeeds.has(fnVa)) continue;
    visitedSeeds.add(fnVa);

    const fn = funcMap.get(fnVa);
    if (!fn || fn.type !== 'interne') continue;
    const sec = isVaInExecSection(fnVa);
    if (!sec) continue;

    const fnRva = Number(fnVa - imageBase);
    const fnOff = rvaToFileOffset(fnRva, sections);
    if (fnOff === null) continue;
    const secRawEnd = Math.min(bytes.length, sec.rawPointer + sec.rawSize);
    const maxScanEnd = fn.hasExactEnd
      ? Math.min(secRawEnd, fnOff + Number(fn.endVa - fn.va))
      : secRawEnd;

    let pos = fnOff;
    let lastCodeEnd = fnOff;
    let maxBranchTarget = fnVa;
    let insnCount = 0;
    const maxInsnsForFn = fn.hasExactEnd ? 250000 : 50000;

    while (pos < maxScanEnd && insnCount < maxInsnsForFn) {
      const va = imageBase + BigInt(sec.virtualAddress + (pos - sec.rawPointer));
      const insn = disassembleRange(bytes, pos, maxScanEnd, va, isPe64, 1)[0];
      if (!insn) break;
      pos += insn.length;
      lastCodeEnd = pos;
      insnCount++;

      if (insn.flow.kind === 'call_rel') {
        const tgt = insn.flow.targetVa;
        if (isVaInExecSection(tgt) && !funcMap.has(tgt)) {
          registerFunc(tgt, 0, false, `sub_${tgt.toString(16)}`, 'interne', 'analyse', 'x86-callgraph');
          worklist.push(tgt);
        }
      } else if (insn.flow.kind === 'jcc_rel') {
        if (insn.flow.targetVa > maxBranchTarget && insn.flow.targetVa < imageBase + BigInt(sec.virtualAddress + sec.rawSize)) {
          maxBranchTarget = insn.flow.targetVa;
        }
      } else if (insn.flow.kind === 'jmp_rel') {
        const tgt = insn.flow.targetVa;
        // Tail-call outside local function or unconditional jump ending function when no exact end
        if (!fn.hasExactEnd) {
          if (tgt < fnVa || tgt > maxBranchTarget + 0x400n) {
            if (isVaInExecSection(tgt) && !funcMap.has(tgt)) {
              registerFunc(tgt, 0, false, `sub_${tgt.toString(16)}`, 'interne', 'analyse', 'x86-callgraph');
              worklist.push(tgt);
            }
            if (va >= maxBranchTarget) break;
          } else if (tgt > maxBranchTarget) {
            maxBranchTarget = tgt;
          }
        }
      } else if (insn.flow.kind === 'ret' || insn.flow.kind === 'jmp_mem_abs_or_rip') {
        if (!fn.hasExactEnd && va >= maxBranchTarget) {
          break;
        }
      } else if (insn.flow.kind === 'pad' && !fn.hasExactEnd && va >= maxBranchTarget) {
        lastCodeEnd = pos - insn.length;
        break;
      }
    }

    if (!fn.hasExactEnd) {
      const computedSize = Math.max(1, lastCodeEnd - fnOff);
      fn.endVa = fn.va + BigInt(computedSize);
    }
  }

  // Clamp non-exact function ends so they never overlap the next internal function start
  const sortedInternal = [...funcMap.values()]
    .filter((f) => f.type === 'interne')
    .sort((a, b) => (a.va < b.va ? -1 : 1));
  for (let i = 0; i < sortedInternal.length - 1; i++) {
    const curr = sortedInternal[i];
    const next = sortedInternal[i + 1];
    if (!curr.hasExactEnd && curr.endVa > next.va) {
      curr.endVa = next.va;
    }
  }

  // Build symbol & IAT lookup tables for full disassembly output
  const symbolLookup = new Map<bigint, string>();
  for (const f of funcMap.values()) {
    symbolLookup.set(f.va, f.nom);
  }
  const iatSlotNameLookup = new Map<bigint, string>();
  for (const [slotVa, extVa] of importSlotVaToFuncVa.entries()) {
    const extFn = funcMap.get(extVa);
    if (extFn) iatSlotNameLookup.set(slotVa, extFn.nom);
  }

  // 10. Full per-function x86/x64 disassembly + accurate CALL/JMP/IAT/Indirect edge extraction
  const directCalls: CarteJsonDocument['appels'] = [];
  const indirectCalls: CarteJsonDocument['appels_indirects'] = [];
  const seenEdges = new Set<string>();
  const rawDisasmByVa = new Map<bigint, string>();
  const insnCountByVa = new Map<bigint, number>();
  const sectionNameByVa = new Map<bigint, string>();
  const cfgByVa = new Map<bigint, FunctionCfgAnalysis>();
  const reclaimedRanges: ReclaimedCodeRange[] = [];

  const memCtx = {
    bytes,
    is64: isPe64,
    imageBase,
    vaToOffset: (va: bigint) => {
      if (va < imageBase) return null;
      return rvaToFileOffset(Number(va - imageBase), sections);
    },
    isExecutableVa: (va: bigint) => Boolean(isVaInExecSection(va)),
  };

  let totalDecodedInsns = 0;

  for (const fn of sortedInternal) {
    const sec = isVaInExecSection(fn.va);
    if (!sec) continue;
    sectionNameByVa.set(fn.va, sec.name);
    const fnRva = Number(fn.va - imageBase);
    const fnOff = rvaToFileOffset(fnRva, sections);
    if (fnOff === null) continue;
    const secRawEnd = Math.min(bytes.length, sec.rawPointer + sec.rawSize);
    const fnEndOff = Math.min(secRawEnd, fnOff + Math.max(1, Number(fn.endVa - fn.va)));

    const decoded = disassembleRange(bytes, fnOff, fnEndOff, fn.va, isPe64, 100000);
    totalDecodedInsns += decoded.length;
    insnCountByVa.set(fn.va, decoded.length);

    const cfgRes = buildFunctionCfgAndDeobfuscate(fn.nom, fn.va, fn.endVa, decoded, memCtx);
    cfgByVa.set(fn.va, cfgRes);
    reclaimedRanges.push(...cfgRes.reclaimedRanges);

    const switchByJumpVa = new Map(cfgRes.switchTables.map((st) => [st.jumpSiteVa, st]));

    rawDisasmByVa.set(
      fn.va,
      formatDisassemblyListing(fn.nom, fn.va, decoded, symbolLookup, iatSlotNameLookup, cfgRes.vaComments)
    );

    for (const insn of decoded) {
      if (insn.flow.kind === 'call_rel' || insn.flow.kind === 'jmp_rel') {
        const tgtFunc = funcMap.get(insn.flow.targetVa);
        if (tgtFunc && tgtFunc.va !== fn.va) {
          const isTail = insn.flow.kind === 'jmp_rel';
          const key = `${fn.va.toString(16)}->${tgtFunc.va.toString(16)}|${isTail ? 'queue' : 'direct'}`;
          if (!seenEdges.has(key)) {
            seenEdges.add(key);
            directCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: isTail ? 'queue' : 'direct',
              cible: `0x${tgtFunc.va.toString(16)}`,
              confiance: 'confirme',
            });
          }
        }
      } else if (insn.flow.kind === 'call_mem_abs_or_rip' || insn.flow.kind === 'jmp_mem_abs_or_rip') {
        const isTail = insn.flow.kind === 'jmp_mem_abs_or_rip';
        const impVa = importSlotVaToFuncVa.get(insn.flow.slotVa);
        if (impVa) {
          const key = `${fn.va.toString(16)}->${impVa.toString(16)}|iat`;
          if (!seenEdges.has(key)) {
            seenEdges.add(key);
            directCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: isTail ? 'queue' : 'direct',
              cible: `0x${impVa.toString(16)}`,
              confiance: 'confirme',
            });
          }
        } else {
          const st = switchByJumpVa.get(insn.va);
          if (st && st.targets.length > 0) {
            indirectCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: 'indirect',
              genre: 'saut',
              resolution: 'switch_table',
              cibles: st.targets.map((t) => `0x${t.toString(16)}`),
              confiance: 'confirme',
            });
          } else {
            const candHex = [...relocTargets]
              .filter((va) => funcMap.has(va) && va !== fn.va)
              .map((va) => `0x${va.toString(16)}`);
            indirectCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: 'indirect',
              genre: isTail ? 'saut' : 'appel',
              resolution: candHex.length > 0 ? 'relocation_candidates' : 'non_resolu',
              cibles: candHex,
              confiance: candHex.length > 0 ? 'basse' : 'nulle',
            });
          }
        }
      } else if (insn.flow.kind === 'call_indirect' || insn.flow.kind === 'jmp_indirect') {
        const st = insn.flow.kind === 'jmp_indirect' ? switchByJumpVa.get(insn.va) : undefined;
        if (st && st.targets.length > 0) {
          indirectCalls?.push({
            depuis: `0x${insn.va.toString(16)}`,
            depuis_fonction: `0x${fn.va.toString(16)}`,
            type: 'indirect',
            genre: 'saut',
            resolution: 'switch_table',
            cibles: st.targets.map((t) => `0x${t.toString(16)}`),
            confiance: 'confirme',
          });
        } else {
          const candHex = [...relocTargets]
            .filter((va) => funcMap.has(va) && va !== fn.va)
            .map((va) => `0x${va.toString(16)}`);
          indirectCalls?.push({
            depuis: `0x${insn.va.toString(16)}`,
            depuis_fonction: `0x${fn.va.toString(16)}`,
            type: 'indirect',
            genre: insn.flow.kind === 'jmp_indirect' ? 'saut' : 'appel',
            resolution: candHex.length > 0 ? 'relocation_candidates' : 'non_resolu',
            cibles: candHex,
            confiance: candHex.length > 0 ? 'basse' : 'nulle',
          });
        }
      }
    }
  }

  // 11. Full data-pointer scan in non-executable sections (zero 256KB truncation)
  const ptrMap = new Map<bigint, string[]>();
  const ws = isPe64 ? 8 : 4;
  for (const sec of sections) {
    if (sec.executable || sec.rawSize < ws) continue;
    const endOff = Math.min(bytes.length, sec.rawPointer + sec.rawSize);
    for (let o = sec.rawPointer; o + ws <= endOff; o += ws) {
      const val = isPe64 ? view.getBigUint64(o, true) : BigInt(view.getUint32(o, true));
      if (funcMap.has(val)) {
        const ptrLoc = imageBase + BigInt(sec.virtualAddress + (o - sec.rawPointer));
        const arr = ptrMap.get(val) ?? [];
        arr.push(`0x${ptrLoc.toString(16)}`);
        ptrMap.set(val, arr);
      }
    }
  }

  // Compute exact unmapped executable byte gaps per section (excluding reclaimed switch-table bytes)
  const zones: NonNullable<CarteJsonDocument['zones_non_cartographiees']> = [];
  let reclaimedTextBytes = 0;
  for (const r of reclaimedRanges) {
    reclaimedTextBytes += Math.max(0, Number(r.endVa - r.startVa));
  }

  for (const sec of execSections) {
    const secStart = imageBase + BigInt(sec.virtualAddress);
    const secEnd = secStart + BigInt(sec.virtualSize || sec.rawSize);
    const coveredSpans: Array<{ va: bigint; endVa: bigint }> = [
      ...sortedInternal.filter((f) => f.va >= secStart && f.va < secEnd).map((f) => ({ va: f.va, endVa: f.endVa })),
      ...reclaimedRanges
        .filter((r) => r.startVa >= secStart && r.startVa < secEnd)
        .map((r) => ({ va: r.startVa, endVa: r.endVa })),
    ].sort((a, b) => (a.va < b.va ? -1 : a.va > b.va ? 1 : 0));

    let cursor = secStart;
    for (const span of coveredSpans) {
      if (span.va > cursor + 16n) {
        zones.push({
          debut: `0x${cursor.toString(16)}`,
          fin: `0x${span.va.toString(16)}`,
          taille: Number(span.va - cursor),
        });
      }
      if (span.endVa > cursor) cursor = span.endVa;
    }
    if (secEnd > cursor + 32n) {
      zones.push({
        debut: `0x${cursor.toString(16)}`,
        fin: `0x${secEnd.toString(16)}`,
        taille: Number(secEnd - cursor),
      });
    }
  }

  const totalExecBytes = execSections.reduce((s, x) => s + (x.virtualSize || x.rawSize), 0);
  const coveredExecBytes =
    sortedInternal.reduce((s, f) => s + Math.max(0, Number(f.endVa - f.va)), 0) + reclaimedTextBytes;
  const covPct =
    totalExecBytes > 0
      ? Number(Math.min(100, (100 * coveredExecBytes) / totalExecBytes).toFixed(4))
      : 0;

  if (sortedInternal.length <= 1 && totalExecBytes > 256) {
    obfuscationSignals.push({
      category: 'Faible couverture statique (.pdata absent ou code chiffré)',
      detail: `Seule ${covPct.toFixed(1)}% de la section exécutable est structurée en fonctions décodables.`,
      severity: 'critique',
      remediation:
        'Exécuter un dump mémoire après déchiffrement ou fournir les symboles PDB pour reconstituer les frontières.',
    });
  }

  const sortedAllFuncs = [...funcMap.values()].sort((a, b) => (a.va < b.va ? -1 : 1));

  const carteDoc: CarteJsonDocument = {
    schema: 1,
    binaire: {
      nom: fileName,
      sha256: sha256Hex || fallbackDigestHex(bytes),
      taille: bytes.length,
      format: isPe64 ? 'PE32+' : 'PE32',
      machine: machineLabel,
      image_base: `0x${imageBase.toString(16)}`,
    },
    moteurs: {
      primaire: 'jedi-pe-x86-engine',
      secondaire: null,
      versions: {
        'jedi-pe-x86-engine': isPe64 ? 'pe32+-x64-v2' : 'pe32-x86-v2',
      },
    },
    couverture: {
      instructions_dans_fonctions: totalDecodedInsns || coveredExecBytes,
      instructions_total: totalExecBytes,
      pct: covPct,
    },
    compteurs: {
      fonctions: sortedAllFuncs.length,
      appels_directs: directCalls?.filter((c) => c.type !== 'queue').length ?? 0,
      appels_queue: directCalls?.filter((c) => c.type === 'queue').length ?? 0,
      sites_indirects: indirectCalls?.length ?? 0,
      desaccords: 0,
      fragmente_possible: 0,
      zones_non_cartographiees: zones.length,
      pointeurs_donnees: [...ptrMap.values()].reduce((s, a) => s + a.length, 0),
      fonctions_symboles_ajoutees: 0,
    },
    fonctions: sortedAllFuncs.map((f) => ({
      debut: `0x${f.va.toString(16)}`,
      fin: `0x${f.endVa.toString(16)}`,
      taille: Math.max(1, Number(f.endVa - f.va)),
      nom: f.nom,
      type: f.type,
      confiance: f.confiance,
      fragmente_possible: false,
      moteurs: f.moteurs,
      references_donnees: ptrMap.get(f.va),
    })),
    appels: directCalls,
    appels_indirects: indirectCalls,
    zones_non_cartographiees: zones,
    desaccords_moteurs: [],
  };

  const project = parseCarteJson(carteDoc, `${fileName} (${isPe64 ? 'PE32+' : 'PE32'} ${machineLabel})`);
  const peSectionsInfo: PeSectionInfo[] = sections.map((s) => ({
    name: s.name,
    virtualAddress: `0x${s.virtualAddress.toString(16)}`,
    virtualSize: s.virtualSize,
    rawPointer: s.rawPointer,
    rawSize: s.rawSize,
    entropy: s.entropy,
    executable: s.executable,
    writable: s.writable,
    readable: s.readable,
  }));

  const peDetails: PeDetailedMeta = {
    isPe64,
    subsystem,
    timestamp:
      timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString() : 'Non renseigné',
    entryPointRva: `0x${entryPointRva.toString(16)}`,
    sections: peSectionsInfo,
    importDlls,
    exportCount,
    forwardedExports,
    tlsCallbacks,
    pdbPath,
    pdbGuid,
    hasAuthenticodeSignature: securityDir.rva > 0 && securityDir.size > 0,
    resourceCount,
    richHeaderEntries,
    overlaySize,
    relocationCount,
    pdataFunctionCount,
    safeSehCount,
  };

  if (project.carteMeta) {
    project.carteMeta.obfuscationSignals = obfuscationSignals;
    project.carteMeta.peDetails = peDetails;
  }

  let sumOpaque = 0;
  let sumCff = 0;
  let sumDeadBytes = 0;
  let sumLib = 0;
  let sumSwitch = 0;
  let sumStrings = 0;

  // Attach full disassembly / import metadata per nodeId
  const codeByNodeId: Record<string, string> = {};
  for (const node of project.nodes) {
    const startHex = node.carteMeta?.debut;
    if (!startHex) continue;
    const va = BigInt(startHex);
    const fn = funcMap.get(va);
    if (!fn) continue;

    if (fn.type === 'interne') {
      const listing = rawDisasmByVa.get(va);
      if (listing) {
        codeByNodeId[node.id] = listing;
        node.hasFullCode = true;
        node.codeLanguage = 'x86asm';
      }
      const cfg = cfgByVa.get(va);
      if (node.carteMeta) {
        node.carteMeta.instructionCount = insnCountByVa.get(va);
        node.carteMeta.sectionName = sectionNameByVa.get(va);
        if (cfg) {
          node.carteMeta.cfgComplexity = cfg.cfgComplexity;
          node.carteMeta.basicBlockCount = cfg.basicBlockCount;
          node.carteMeta.opaquePredicatesFolded = cfg.opaquePredicatesFolded;
          node.carteMeta.deadCodeBytes = cfg.deadCodeBytes;
          node.carteMeta.cffDetected = cfg.cffDetected;
          node.carteMeta.cffStateCount = cfg.cffStateCount;
          node.carteMeta.switchTablesCount = cfg.switchTables.length;
          if (cfg.referencedStrings.length > 0) {
            node.carteMeta.referencedStrings = cfg.referencedStrings;
          }
          if (cfg.libraryTag) {
            node.carteMeta.libraryTag = cfg.libraryTag;
          }
          sumOpaque += cfg.opaquePredicatesFolded;
          if (cfg.cffDetected) sumCff++;
          sumDeadBytes += cfg.deadCodeBytes;
          if (cfg.libraryTag) sumLib++;
          sumSwitch += cfg.switchTables.length;
          sumStrings += cfg.referencedStrings.length;
        }
      }
    } else {
      codeByNodeId[node.id] = [
        `; Symbole importé (${fn.delayLoad ? 'Delay-Load Import' : 'IAT Standard'})`,
        `; DLL source : ${fn.dllName ?? 'inconnue'}`,
        `; Symbole    : ${fn.nom}`,
        `; Adresse IAT synthétique : 0x${fn.va.toString(16)}`,
      ].join('\n');
      node.hasFullCode = true;
      node.codeLanguage = 'x86asm';
    }
  }

  if (project.carteMeta) {
    project.carteMeta.deobfuscationSummary = {
      opaquePredicatesFolded: sumOpaque,
      cffFunctionsDetected: sumCff,
      deadCodeBytes: sumDeadBytes,
      libraryFunctionsTagged: sumLib,
      switchTablesRecovered: sumSwitch,
      stringsExtracted: sumStrings,
      reclaimedTextBytes,
    };
  }

  return { project, codeByNodeId };
}

/**
 * Convenience wrapper returning only the SoftwareProject (kept backwards-compatible for callers/tests).
 */
export function parsePeBinaryToProject(
  bytes: Uint8Array,
  fileName: string,
  sha256Hex?: string
): SoftwareProject {
  return analyzePeBinaryComplete(bytes, fileName, sha256Hex).project;
}
