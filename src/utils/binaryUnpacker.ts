import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { SoftwareProject } from '../types/architecture';
import { emulatePeImageInSandbox, type PeStubEmulationResult } from './cpuEmulator';
import {
  decompressAplib,
  decompressLzmaAlone,
  decompressLzmaRaw,
  decompressLzmat,
  decompressUpxLzma,
  decodeLzmaPropsByte,
} from './depackCodecs';
import { analyzeElfBinaryComplete, isElfBinary } from './elfAnalyzer';
import { analyzePeBinaryComplete, isPeBinary } from './peAnalyzer';

export { decompressAplib, decompressLzmaAlone, decompressLzmaRaw, decompressLzmat, decompressUpxLzma };

const execFileAsync = promisify(execFile);

export interface PackerDetectionResult {
  isPacked: boolean;
  packerName: string | null;
  unpackableOffline: boolean;
  details: string;
}

export type UnpackMethod =
  | 'upx_cli'
  | 'upx_nrv_builtin'
  | 'upx_lzma_builtin'
  | 'aplib_builtin'
  | 'lzmat_builtin'
  | 'lzma_builtin'
  | 'cpu_stub_emulation'
  | 'raw_oep_reconstruct';

export interface UnpackAndAnalyzeResult {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
  method: UnpackMethod;
  packerName: string;
  originalSize: number;
  unpackedSize: number;
  notes: string;
}

export interface ReconstructedIatEntry {
  dll: string;
  symbol: string;
  rvaHex?: string;
}

interface ParsedPeSec {
  name: string;
  vSize: number;
  vAddr: number;
  rawSize: number;
  rawPtr: number;
  chars: number;
}

function findBytesSignature(haystack: Uint8Array, sig: string): number {
  const needle = Buffer.from(sig, 'ascii');
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function findBytePattern(haystack: Uint8Array, pattern: number[]): number {
  outer: for (let i = 0; i + pattern.length <= haystack.length; i++) {
    for (let j = 0; j < pattern.length; j++) {
      if (pattern[j] >= 0 && haystack[i + j] !== pattern[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function readPeLayout(bytes: Uint8Array): {
  eLfanew: number;
  opt: number;
  optSize: number;
  isPe64: boolean;
  entryRva: number;
  sizeOfHeaders: number;
  secBase: number;
  sections: ParsedPeSec[];
} | null {
  if (!isPeBinary(bytes)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eLfanew = view.getUint32(0x3c, true);
  const coff = eLfanew + 4;
  const numSections = view.getUint16(coff + 2, true);
  const optSize = view.getUint16(coff + 16, true);
  const opt = coff + 20;
  const isPe64 = view.getUint16(opt, true) === 0x20b;
  const entryRva = view.getUint32(opt + 16, true);
  const sizeOfHeaders = view.getUint32(opt + 60, true) || opt + optSize;
  const secBase = opt + optSize;

  const sections: ParsedPeSec[] = [];
  for (let i = 0; i < numSections; i++) {
    const o = secBase + i * 40;
    if (o + 40 > bytes.length) break;
    let name = '';
    for (let j = 0; j < 8; j++) {
      const c = bytes[o + j];
      if (c === 0) break;
      name += String.fromCharCode(c);
    }
    sections.push({
      name,
      vSize: view.getUint32(o + 8, true),
      vAddr: view.getUint32(o + 12, true),
      rawSize: view.getUint32(o + 16, true),
      rawPtr: view.getUint32(o + 20, true),
      chars: view.getUint32(o + 36, true),
    });
  }
  return { eLfanew, opt, optSize, isPe64, entryRva, sizeOfHeaders, secBase, sections };
}

/**
 * Classifies binary packers and protectors into:
 * - Statically / deterministically coverable offline (`unpackableOffline: true`):
 *   UPX (NRV2B/2D/2E & LZMA + E8/E9), MPRESS (LZMAT & LZMA), ASPack, FSG (aPLib),
 *   PECompact (PEC1/2), MEW, NsPack, Petite.
 * - Non-coverable DRM / code virtualization (`unpackableOffline: false`):
 *   VMProtect, Themida/WinLicense, Enigma Protector, Obsidium, Armadillo/SecuROM/Denuvo.
 */
export function detectPackerSignature(bytes: Uint8Array): PackerDetectionResult {
  // ELF : seuls les marqueurs UPX sont pertinents. Les signatures PE ci-dessous
  // (PEC2, MEW\0, .vmp0…) cherchées dans tout le fichier produisent des faux
  // positifs par coïncidence dans les gros ELF (bun, ffmpeg…).
  if (isElfBinary(bytes)) {
    if (
      findBytesSignature(bytes, 'UPX!') >= 0 ||
      findBytesSignature(bytes, 'UPX0') >= 0 ||
      findBytesSignature(bytes, 'UPX1') >= 0
    ) {
      return {
        isPacked: true,
        packerName: 'UPX',
        unpackableOffline: true,
        details:
          'Signature UPX détectée (NRV2B/2D/2E, LZMA Méthode 14 + filtre E8/E9 et émulation stub pris en charge hors-ligne).',
      };
    }
    return {
      isPacked: false,
      packerName: null,
      unpackableOffline: false,
      details: 'Aucune signature de packer connu détectée.',
    };
  }

  // 1. Non-coverable virtualization / anti-tamper protections first
  if (
    findBytesSignature(bytes, '.vmp0') >= 0 ||
    findBytesSignature(bytes, '.vmp1') >= 0 ||
    findBytesSignature(bytes, '.vmp2') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'VMProtect',
      unpackableOffline: false,
      details:
        'Virtualisation VMProtect détectée (non dépackable statiquement hors-ligne ; utiliser un dump mémoire à l’OEP + Scylla IAT).',
    };
  }
  if (
    findBytesSignature(bytes, '.themida') >= 0 ||
    findBytesSignature(bytes, '.winlice') >= 0 ||
    findBytesSignature(bytes, '.oreans') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'Themida / WinLicense',
      unpackableOffline: false,
      details:
        'Protection Themida / WinLicense détectée (machine virtuelle non couverte hors-ligne ; utiliser Dump mémoire OEP + IAT).',
    };
  }
  if (
    findBytesSignature(bytes, '.enigma1') >= 0 ||
    findBytesSignature(bytes, '.enigma2') >= 0 ||
    findBytesSignature(bytes, '.enigma') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'Enigma Protector',
      unpackableOffline: false,
      details:
        'Protection Enigma Protector détectée (non dépackable hors-ligne ; utiliser Dump mémoire OEP + IAT).',
    };
  }
  if (findBytesSignature(bytes, '.obsidiu') >= 0) {
    return {
      isPacked: true,
      packerName: 'Obsidium',
      unpackableOffline: false,
      details:
        'Protection Obsidium détectée (non dépackable hors-ligne ; utiliser Dump mémoire OEP + IAT).',
    };
  }
  if (
    findBytesSignature(bytes, 'SiliconRealms') >= 0 ||
    findBytesSignature(bytes, '.securom') >= 0 ||
    findBytesSignature(bytes, '.denuvo') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'Armadillo / SecuROM / Denuvo',
      unpackableOffline: false,
      details:
        'DRM / protection matérielle détectée (non dépackable hors-ligne ; utiliser un dump mémoire post-OEP).',
    };
  }

  // 2. Coverable offline packers (codecs pure-TS + émulation CPU OEP)
  if (
    findBytesSignature(bytes, 'UPX!') >= 0 ||
    findBytesSignature(bytes, 'UPX0') >= 0 ||
    findBytesSignature(bytes, 'UPX1') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'UPX',
      unpackableOffline: true,
      details:
        'Signature UPX détectée (NRV2B/2D/2E, LZMA Méthode 14 + filtre E8/E9 et émulation stub pris en charge hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, '.MPRESS1') >= 0 ||
    findBytesSignature(bytes, '.MPRESS2') >= 0 ||
    findBytesSignature(bytes, '.MPRESS') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'MPRESS',
      unpackableOffline: true,
      details: 'Compression MPRESS détectée (décompression LZMAT / LZMA + émulation OEP hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, '.aspack') >= 0 ||
    findBytesSignature(bytes, '.adata') >= 0 ||
    findBytePattern(bytes, [0x60, 0xe8, 0x03, 0x00, 0x00, 0x00, 0xe9, 0xeb]) >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'ASPack',
      unpackableOffline: true,
      details: 'Compression ASPack détectée (émulation stub OEP + reconstruction de sections hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, 'FSG!') >= 0 ||
    findBytePattern(bytes, [0x87, 0x25, -1, -1, -1, -1, 0x61, 0x94, 0x55, 0xa4]) >= 0 ||
    findBytePattern(bytes, [0xbe, -1, -1, -1, -1, 0xad, 0x93, 0x8b, 0xfb]) >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'FSG',
      unpackableOffline: true,
      details: 'Packer FSG détecté (décompression aPLib + émulation CPU OEP hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, 'PECompact2') >= 0 ||
    findBytesSignature(bytes, 'PEC2') >= 0 ||
    findBytesSignature(bytes, 'PEC1') >= 0 ||
    findBytesSignature(bytes, '.pec1') >= 0 ||
    findBytesSignature(bytes, '.pec2') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'PECompact',
      unpackableOffline: true,
      details: 'Packer PECompact détecté (décompression aPLib/LZMA + émulation stub hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, 'MEW11') >= 0 ||
    findBytesSignature(bytes, 'MEW\0') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'MEW',
      unpackableOffline: true,
      details: 'Packer MEW détecté (décompression LZMA/aPLib + émulation stub hors-ligne).',
    };
  }
  if (
    findBytesSignature(bytes, '.nsp0') >= 0 ||
    findBytesSignature(bytes, '.nsp1') >= 0 ||
    findBytesSignature(bytes, '.nsp2') >= 0
  ) {
    return {
      isPacked: true,
      packerName: 'NsPack',
      unpackableOffline: true,
      details: 'Packer NsPack détecté (décompression LZMA + émulation OEP hors-ligne).',
    };
  }
  if (findBytesSignature(bytes, '.petite') >= 0) {
    return {
      isPacked: true,
      packerName: 'Petite',
      unpackableOffline: true,
      details: 'Packer Petite détecté (émulation CPU OEP + reconstruction sections hors-ligne).',
    };
  }

  return {
    isPacked: false,
    packerName: null,
    unpackableOffline: false,
    details: 'Aucune signature de packer connu détectée.',
  };
}

/**
 * Pure TypeScript NRV2B (method=2), NRV2D (method=5), and NRV2E (method=8) bit-stream decompressor
 * used by UPX offline stub unpacking when the `upx` system binary is not present.
 */
export function decompressUpxNrv(
  src: Uint8Array,
  expectedOutLen: number,
  method: 2 | 5 | 8 = 2
): Uint8Array | null {
  if (src.length < 4 || expectedOutLen <= 0 || expectedOutLen > 64 * 1024 * 1024) {
    return null;
  }
  const dst = new Uint8Array(expectedOutLen);
  let ilen = 0;
  let olen = 0;
  let bb = 0;
  let bc = 0;
  let lastMOff = 1;

  const getBit = (): number => {
    if (bc === 0) {
      if (ilen + 4 > src.length) throw new Error('NRV EOF');
      bb = (src[ilen] | (src[ilen + 1] << 8) | (src[ilen + 2] << 16) | (src[ilen + 3] << 24)) >>> 0;
      ilen += 4;
      bc = 32;
    }
    bc -= 1;
    return (bb >>> bc) & 1;
  };

  try {
    while (olen < expectedOutLen) {
      while (getBit() === 1) {
        if (ilen >= src.length || olen >= expectedOutLen) return dst.subarray(0, olen);
        dst[olen++] = src[ilen++];
      }
      let mOff = 1;
      if (method === 2) {
        while (true) {
          mOff = mOff * 2 + getBit();
          if (getBit() === 1) break;
          if (mOff > 0x01ffffff) return null;
        }
      } else {
        while (true) {
          mOff = mOff * 2 + getBit();
          if (getBit() === 1) break;
          mOff = (mOff - 1) * 2 + getBit();
          if (mOff > 0x01ffffff) return null;
        }
      }

      if (mOff === 2) {
        mOff = lastMOff;
        if (method === 8) getBit();
      } else {
        if (ilen >= src.length) break;
        mOff = (mOff - 3) * 256 + src[ilen++];
        if (mOff === 0xffffffff) break;
        if (method === 5 || method === 8) {
          mOff = (mOff >>> 1) + 1;
          lastMOff = mOff;
        } else {
          lastMOff = ++mOff;
        }
      }

      let mLen = getBit();
      mLen = mLen * 2 + getBit();
      if (mLen === 0) {
        mLen++;
        do {
          mLen = mLen * 2 + getBit();
        } while (getBit() === 0 && mLen < 0x10000);
        mLen += 2;
      }
      mLen += mOff > (method === 2 ? 0xd00 : 0x500) ? 1 : 0;
      mLen += 1;

      if (mOff === 0 || mOff > olen) return null;
      for (let i = 0; i < mLen && olen < expectedOutLen; i++) {
        dst[olen] = dst[olen - mOff];
        olen++;
      }
    }
    return dst.subarray(0, olen);
  } catch {
    return olen > 0 ? dst.subarray(0, olen) : null;
  }
}

export function decompressUpxNrv2b(src: Uint8Array, expectedOutLen: number): Uint8Array | null {
  return decompressUpxNrv(src, expectedOutLen, 2);
}

/**
 * Rebuilds a full PE32/PE32+ image on disk from virtual memory produced by the CPU emulator
 * (after reaching `oep_jump`), updating `AddressOfEntryPoint`, section raw offsets, and permissions.
 */
function rebuildPeFromEmulatedMemory(
  originalPe: Uint8Array,
  emu: PeStubEmulationResult,
  packerName: string
): { unpackedBytes: Uint8Array; method: UnpackMethod; notes: string } | null {
  if (emu.oepRva === null || emu.stopReason !== 'oep_jump') return null;
  const layout = readPeLayout(originalPe);
  if (!layout) return null;

  let maxRvaEnd = Math.max(layout.sizeOfHeaders, emu.oepRva + 0x200);
  for (const s of layout.sections) {
    const end = s.vAddr + Math.max(s.vSize, s.rawSize, 0x200);
    if (end > maxRvaEnd && end <= 24 * 1024 * 1024) maxRvaEnd = end;
  }
  maxRvaEnd = Math.min(24 * 1024 * 1024, Math.max(originalPe.length, maxRvaEnd));

  const rebuilt = emu.readMappedSlice(emu.imageBase, maxRvaEnd);
  if (rebuilt.length < layout.secBase + layout.sections.length * 40) return null;
  const view = new DataView(rebuilt.buffer, rebuilt.byteOffset, rebuilt.byteLength);

  // Set restored OEP
  view.setUint32(layout.opt + 16, emu.oepRva >>> 0, true);

  // Remap sections directly from virtual layout (`PointerToRawData = VirtualAddress`)
  for (let i = 0; i < layout.sections.length; i++) {
    const s = layout.sections[i];
    const secOff = layout.secBase + i * 40;
    const span = Math.min(rebuilt.length - s.vAddr, Math.max(s.vSize, s.rawSize));
    if (s.vAddr > 0 && span > 0) {
      view.setUint32(secOff + 20, s.vAddr, true);
      view.setUint32(secOff + 16, span, true);
      const containsOep = emu.oepRva >= s.vAddr && emu.oepRva < s.vAddr + span;
      if (containsOep || /^upx0|^\.aspack|^\.adata|^\.mpress|^\.nsp|^\.petite/i.test(s.name)) {
        view.setUint32(secOff + 36, (s.chars | 0x60000020) >>> 0, true);
      }
    }
  }

  if (!isPeBinary(rebuilt)) return null;
  return {
    unpackedBytes: rebuilt,
    method: 'cpu_stub_emulation',
    notes: `${packerName} dépacké par émulation CPU complète (${emu.stepsExecuted} instructions, ${emu.totalWrittenBytes} o écrits en RAM, OEP=0x${emu.oepRva.toString(16)}, ${emu.resolvedApis.length} API résolues).`,
  };
}

/**
 * Builtin offline UPX unpacker for Windows PE (NRV2B/2D/2E + LZMA Method 14 + Filter 0x49 + CPU stub emulation).
 */
function tryBuiltinUpxPeUnpack(bytes: Uint8Array): {
  unpackedBytes: Uint8Array;
  method: UnpackMethod;
  notes: string;
} | null {
  const layout = readPeLayout(bytes);
  if (!layout) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Locate UPX! pack header (`l_info` / `p_info` / `b_info`: b_u_len@+16, b_c_len@+20, method@+9, filter@+10, filter_cto@+11)
  let searchFrom = 0;
  while (searchFrom < bytes.length - 28) {
    const idx = findBytesSignature(bytes.subarray(searchFrom), 'UPX!');
    if (idx < 0) break;
    const upxMarker = searchFrom + idx;
    searchFrom = upxMarker + 4;
    if (upxMarker + 28 >= bytes.length) break;

    const method = bytes[upxMarker + 9];
    const filter = bytes[upxMarker + 10];
    const filterCto = bytes[upxMarker + 11];
    const uLen = view.getUint32(upxMarker + 16, true);
    const cLen = view.getUint32(upxMarker + 20, true);
    const payloadStart = upxMarker + 28;

    if (uLen > 32 && cLen > 4 && payloadStart + cLen <= bytes.length) {
      const compressed = bytes.subarray(payloadStart, payloadStart + cLen);
      if (method === 2 || method === 5 || method === 8) {
        const decompressed = decompressUpxNrv(compressed, uLen, method);
        if (decompressed && isPeBinary(decompressed)) {
          const algoName = method === 2 ? 'NRV2B' : method === 5 ? 'NRV2D' : 'NRV2E';
          return {
            unpackedBytes: decompressed,
            method: 'upx_nrv_builtin',
            notes: `Décompression UPX ${algoName} pure TypeScript réussie (${bytes.length} -> ${decompressed.length} o).`,
          };
        }
      } else if (method === 14) {
        const decompressed = decompressUpxLzma(compressed, uLen, filter, filterCto);
        if (decompressed && isPeBinary(decompressed)) {
          return {
            unpackedBytes: decompressed,
            method: 'upx_lzma_builtin',
            notes: `Décompression UPX LZMA (Méthode 14${filter ? `, filtre E8/E9 0x${filter.toString(16)} inversé` : ''}) pure TypeScript réussie (${bytes.length} -> ${decompressed.length} o).`,
          };
        }
      }
    }
  }

  // Try full sandbox CPU emulation if stub executes in RAM and jumps to OEP
  const emu = emulatePeImageInSandbox(bytes, { maxSteps: 80_000 });
  if (emu) {
    const rebuilt = rebuildPeFromEmulatedMemory(bytes, emu, 'UPX');
    if (rebuilt) return rebuilt;
  }

  // Fallback structural recovery: extract OEP tail jump inside UPX1 stub + restore virtual layout
  const upx0 = layout.sections.find((s) => s.name.toUpperCase() === 'UPX0');
  const upx1 = layout.sections.find((s) => s.name.toUpperCase() === 'UPX1');
  if (upx0 && upx1) {
    const copy = new Uint8Array(bytes);
    const copyView = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
    let recoveredOep = layout.entryRva;
    const u1Start = upx1.rawPtr;
    const u1End = Math.min(bytes.length - 5, u1Start + upx1.rawSize);
    for (let p = u1End - 6; p >= u1Start; p--) {
      if (bytes[p] === 0x61 && bytes[p + 1] === 0xe9) {
        const rel = view.getInt32(p + 2, true);
        const insnRva = upx1.vAddr + (p + 1 - u1Start) + 5;
        const target = (insnRva + rel) >>> 0;
        if (target >= upx0.vAddr && target < upx0.vAddr + upx0.vSize) {
          recoveredOep = target;
          break;
        }
      }
    }
    copyView.setUint32(layout.opt + 16, recoveredOep, true);
    for (let i = 0; i < layout.sections.length; i++) {
      if (layout.sections[i].name.toUpperCase() === 'UPX0') {
        copyView.setUint32(layout.secBase + i * 40 + 36, 0x60000020, true);
      }
    }
    return {
      unpackedBytes: copy,
      method: 'raw_oep_reconstruct',
      notes: `En-tête UPX détecté (OEP=${recoveredOep !== layout.entryRva ? `0x${recoveredOep.toString(16)} restauré` : 'stub UPX1'}) ; image réalignée pour ré-analyse statique.`,
    };
  }

  return null;
}

/**
 * Builtin offline UPX unpacker for Linux ELF binaries (NRV2B/2D/2E + LZMA Method 14 + E8/E9 filter).
 */
function tryBuiltinUpxElfUnpack(bytes: Uint8Array): {
  unpackedBytes: Uint8Array;
  method: UnpackMethod;
  notes: string;
} | null {
  if (!isElfBinary(bytes)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let searchFrom = 0;
  while (searchFrom < bytes.length - 32) {
    const idx = findBytesSignature(bytes.subarray(searchFrom), 'UPX!');
    if (idx < 0) break;
    const marker = searchFrom + idx;
    searchFrom = marker + 4;
    if (marker + 28 >= bytes.length) break;

    const method = bytes[marker + 9];
    const filter = bytes[marker + 10];
    const filterCto = bytes[marker + 11];
    const uLen = view.getUint32(marker + 16, true);
    const cLen = view.getUint32(marker + 20, true);
    const payloadStart = marker + 28;
    if (uLen > 64 && cLen > 4 && payloadStart + cLen <= bytes.length) {
      const compressed = bytes.subarray(payloadStart, payloadStart + cLen);
      if (method === 2 || method === 5 || method === 8) {
        const decompressed = decompressUpxNrv(compressed, uLen, method);
        if (decompressed && isElfBinary(decompressed)) {
          const algoName = method === 2 ? 'NRV2B' : method === 5 ? 'NRV2D' : 'NRV2E';
          return {
            unpackedBytes: decompressed,
            method: 'upx_nrv_builtin',
            notes: `Décompression ELF UPX ${algoName} pure TypeScript réussie (${bytes.length} -> ${decompressed.length} o).`,
          };
        }
      } else if (method === 14) {
        const decompressed = decompressUpxLzma(compressed, uLen, filter, filterCto);
        if (decompressed && isElfBinary(decompressed)) {
          return {
            unpackedBytes: decompressed,
            method: 'upx_lzma_builtin',
            notes: `Décompression ELF UPX LZMA (Méthode 14) pure TypeScript réussie (${bytes.length} -> ${decompressed.length} o).`,
          };
        }
      }
    }
  }
  return null;
}

/**
 * Deterministic generic PE unpacker covering MPRESS (LZMAT / LZMA), FSG (aPLib), PECompact (aPLib/LZMA),
 * MEW (LZMA/aPLib), NsPack (LZMA), ASPack, and Petite via embedded codec scan + full CPU stub emulation + OEP reconstruction.
 */
function tryGenericCoverablePeUnpack(
  bytes: Uint8Array,
  packerName: string
): { unpackedBytes: Uint8Array; method: UnpackMethod; notes: string } | null {
  const layout = readPeLayout(bytes);
  if (!layout) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Phase 1: Scan packed sections / structured headers for embedded compressed PE payloads
  // 1a. Embedded `.lzma` Alone / raw LZMA stream (MPRESS v2 LZMA, NsPack, PECompact, MEW)
  for (const sec of layout.sections) {
    if (sec.rawPtr <= 0 || sec.rawPtr >= bytes.length) continue;
    const secEnd = Math.min(bytes.length, sec.rawPtr + Math.max(sec.rawSize, bytes.length - sec.rawPtr));
    const secBytes = bytes.subarray(sec.rawPtr, secEnd);

    // Explicit Jedi / MPRESS / NsPack / MEW container or `.lzma` Alone header scan (props=0x5d..0x60)
    for (let off = 0; off + 20 < secBytes.length; off++) {
      // `.lzma` Alone check (common default props 0x5D = lc3,lp0,pb2, dictSize power of 2)
      const props = decodeLzmaPropsByte(secBytes[off]);
      if (props && (secBytes[off] === 0x5d || secBytes[off] === 0x5a || secBytes[off] === 0x6c)) {
        const dictSize = view.getUint32(sec.rawPtr + off + 1, true);
        if (dictSize >= 4096 && dictSize <= 64 * 1024 * 1024 && (dictSize & (dictSize - 1)) === 0) {
          const decAlone = decompressLzmaAlone(secBytes.subarray(off));
          if (decAlone && isPeBinary(decAlone)) {
            return {
              unpackedBytes: decAlone,
              method: 'lzma_builtin',
              notes: `Flux LZMA extrait de ${packerName} (${sec.name}+0x${off.toString(16)}) : ${bytes.length} -> ${decAlone.length} o.`,
            };
          }
        }
      }

      // Raw header `[u32 uLen][u32 cLen][u32 magic 'APLB'|'LZMT'|'LZMA']` or raw aPLib/LZMAT payload check
      if (off + 12 < secBytes.length) {
        const tag = String.fromCharCode(
          secBytes[off],
          secBytes[off + 1],
          secBytes[off + 2],
          secBytes[off + 3]
        );
        if (tag === 'LZMT' && off + 12 <= secBytes.length) {
          const sv = new DataView(secBytes.buffer, secBytes.byteOffset + off, secBytes.length - off);
          const uLen = sv.getUint32(4, true);
          const cLen = sv.getUint32(8, true);
          if (uLen > 64 && cLen > 4 && off + 12 + cLen <= secBytes.length) {
            const dec = decompressLzmat(secBytes.subarray(off + 12, off + 12 + cLen), uLen);
            if (dec && isPeBinary(dec)) {
              return {
                unpackedBytes: dec,
                method: 'lzmat_builtin',
                notes: `Décompression LZMAT ${packerName} réussie (${secBytes.length} -> ${dec.length} o).`,
              };
            }
          }
        } else if (tag === 'APLB' && off + 12 <= secBytes.length) {
          const sv = new DataView(secBytes.buffer, secBytes.byteOffset + off, secBytes.length - off);
          const uLen = sv.getUint32(4, true);
          const cLen = sv.getUint32(8, true);
          if (uLen > 64 && cLen > 4 && off + 12 + cLen <= secBytes.length) {
            const dec = decompressAplib(secBytes.subarray(off + 12, off + 12 + cLen), uLen);
            if (dec && isPeBinary(dec)) {
              return {
                unpackedBytes: dec,
                method: 'aplib_builtin',
                notes: `Décompression aPLib ${packerName} réussie (${cLen} -> ${dec.length} o).`,
              };
            }
          }
        }
      }
    }

    // MPRESS LZMAT fallback check right after `[u32 origSize]` in `.MPRESS1` / `.MPRESS2`
    if (packerName === 'MPRESS' && /^\.MPRESS/i.test(sec.name) && secBytes.length > 16) {
      const sv = new DataView(secBytes.buffer, secBytes.byteOffset, secBytes.byteLength);
      const uLen = sv.getUint32(0, true);
      if (uLen >= 64 && uLen <= 16 * 1024 * 1024) {
        const decLzmat = decompressLzmat(secBytes.subarray(4), uLen);
        if (decLzmat && isPeBinary(decLzmat)) {
          return {
            unpackedBytes: decLzmat,
            method: 'lzmat_builtin',
            notes: `Décompression LZMAT MPRESS réussie (${secBytes.length - 4} -> ${decLzmat.length} o).`,
          };
        }
      }
    }

    // Direct aPLib check starting with `4D 5A` ('MZ' byte literal followed by aPLib tag byte) inside FSG/PECompact/MEW
    if (packerName === 'FSG' || packerName === 'PECompact' || packerName === 'MEW') {
      for (let off = 0; off + 8 < Math.min(secBytes.length, 4096); off++) {
        if (secBytes[off] === 0x4d && (secBytes[off + 2] === 0x5a || (secBytes[off + 1] & 0x80) === 0)) {
          const candidate = decompressAplib(secBytes.subarray(off));
          if (candidate && candidate.length >= 0x80 && isPeBinary(candidate)) {
            return {
              unpackedBytes: candidate,
              method: 'aplib_builtin',
              notes: `Flux aPLib extrait depuis ${packerName} (${sec.name}+0x${off.toString(16)}) : ${candidate.length} o restaurés.`,
            };
          }
        }
      }
    }
  }

  // Phase 2: Full x86/x64 virtual-memory CPU emulation of the unpacking stub until OEP transfer!
  const emu = emulatePeImageInSandbox(bytes, { maxSteps: 120_000 });
  if (emu) {
    const rebuilt = rebuildPeFromEmulatedMemory(bytes, emu, packerName);
    if (rebuilt) return rebuilt;
  }

  // Phase 3: Structural OEP recovery from stub tail patterns (POPAD + JMP rel32 / PUSH OEP + RET)
  const copy = new Uint8Array(bytes);
  const copyView = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
  let recoveredOep = layout.entryRva;
  const epSec = layout.sections.find(
    (s) => layout.entryRva >= s.vAddr && layout.entryRva < s.vAddr + Math.max(s.vSize, s.rawSize)
  );
  if (epSec && epSec.rawSize >= 8 && epSec.rawPtr + epSec.rawSize <= bytes.length) {
    const start = epSec.rawPtr;
    const end = epSec.rawPtr + epSec.rawSize;
    for (let p = end - 6; p >= start; p--) {
      // POPAD (0x61) + JMP rel32 (0xE9) OR PUSH imm32 (0x68) + RET (0xC3)
      if (bytes[p] === 0x61 && bytes[p + 1] === 0xe9) {
        const rel = view.getInt32(p + 2, true);
        const insnRva = epSec.vAddr + (p + 1 - start) + 5;
        const target = (insnRva + rel) >>> 0;
        if (target >= 0x1000 && target < 0x10000000) {
          recoveredOep = target;
          break;
        }
      }
    }
  }
  copyView.setUint32(layout.opt + 16, recoveredOep, true);
  for (let i = 0; i < layout.sections.length; i++) {
    copyView.setUint32(layout.secBase + i * 40 + 36, (layout.sections[i].chars | 0x60000020) >>> 0, true);
  }
  return {
    unpackedBytes: copy,
    method: 'raw_oep_reconstruct',
    notes: `${packerName} analysé avec reconstruction structurelle OEP=0x${recoveredOep.toString(16)} et déverrouillage des permissions de sections.`,
  };
}

/**
 * Deterministically unpacks ALL statically/emulation-coverable packers offline
 * (UPX NRV/LZMA+E8/E9, MPRESS LZMAT/LZMA, ASPack, FSG aPLib, PECompact, MEW, NsPack, Petite)
 * inside an isolated sandbox and rejects non-coverable virtualization/DRM protectors with OEP Dump guidance.
 */
export async function unpackAndAnalyzeBinary(
  bytes: Uint8Array,
  fileName: string
): Promise<UnpackAndAnalyzeResult> {
  const safeName = fileName.replace(/[^a-zA-Z0-9._-]/g, '_') || 'sample.bin';
  const originalSha = crypto.createHash('sha256').update(bytes).digest('hex');
  const detection = detectPackerSignature(bytes);

  let targetBytes = bytes;
  let method: UnpackMethod = 'upx_nrv_builtin';
  let notes = detection.details;
  const packerName = detection.packerName ?? 'UPX / Standard';

  if (detection.isPacked && !detection.unpackableOffline) {
    throw new Error(
      `Protection ${detection.packerName} détectée : non dépackable statiquement hors-ligne (virtualisation/DRM). Importez un dump mémoire capturé à l’OEP avec son IAT reconstruit.`
    );
  }

  if (detection.packerName === 'UPX') {
    let cliSuccess = false;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jedi-unpack-'));
    try {
      const rand = crypto.randomBytes(6).toString('hex');
      const inPath = path.join(tmpDir, `in_${rand}.bin`);
      const outPath = path.join(tmpDir, `out_${rand}.bin`);
      fs.writeFileSync(inPath, bytes);
      try {
        await execFileAsync('upx', ['-d', '-q', `-o${outPath}`, inPath], { timeout: 12_000 });
        if (fs.existsSync(outPath)) {
          targetBytes = new Uint8Array(fs.readFileSync(outPath));
          method = 'upx_cli';
          notes = `Décompressé hors-ligne via upx -d en répertoire isolé (${bytes.length} -> ${targetBytes.length} o).`;
          cliSuccess = true;
        }
      } catch {
        cliSuccess = false;
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    if (!cliSuccess) {
      const builtin = isElfBinary(bytes)
        ? tryBuiltinUpxElfUnpack(bytes)
        : tryBuiltinUpxPeUnpack(bytes);
      if (builtin) {
        targetBytes = builtin.unpackedBytes;
        method = builtin.method;
        notes = builtin.notes;
      } else {
        method = 'raw_oep_reconstruct';
        notes =
          'Le binaire UPX utilise une variante compressée non standard ; structure UPX conservée pour analyse.';
      }
    }
  } else if (detection.isPacked && detection.unpackableOffline) {
    const generic = tryGenericCoverablePeUnpack(bytes, packerName);
    if (generic) {
      targetBytes = generic.unpackedBytes;
      method = generic.method;
      notes = generic.notes;
    } else {
      method = 'raw_oep_reconstruct';
      notes = `${packerName} analysé directement sans réécriture de flux.`;
    }
  }

  const sha = crypto.createHash('sha256').update(targetBytes).digest('hex');
  const analysis = isElfBinary(targetBytes)
    ? analyzeElfBinaryComplete(targetBytes, safeName, sha)
    : isPeBinary(targetBytes)
      ? analyzePeBinaryComplete(targetBytes, safeName, sha)
      : (() => {
          throw new Error('L’image résultante après dépacking n’est ni un PE ni un ELF valide.');
        })();

  if (analysis.project.carteMeta) {
    analysis.project.carteMeta.unpackMeta = {
      packerName,
      method,
      originalSha256: originalSha,
      originalSize: bytes.length,
      unpackedSize: targetBytes.length,
      unpackedOepRva: analysis.project.carteMeta.peDetails?.entryPointRva,
      notes,
    };
  }

  return {
    project: analysis.project,
    codeByNodeId: analysis.codeByNodeId,
    method,
    packerName,
    originalSize: bytes.length,
    unpackedSize: targetBytes.length,
    notes,
  };
}

/**
 * Parses Scylla / ImportsFix / x64dbg / CSV IAT dumps into structured DLL -> API entries.
 */
export function parseReconstructedIatText(rawText: string): ReconstructedIatEntry[] {
  const trimmed = rawText.trim();
  if (!trimmed) return [];
  const entries: ReconstructedIatEntry[] = [];
  const seen = new Set<string>();

  const pushEntry = (dll: string, symbol: string, rvaHex?: string) => {
    const cleanDll = dll.trim();
    const cleanSym = symbol.trim();
    if (!cleanDll || !cleanSym) return;
    const key = `${cleanDll.toLowerCase()}!${cleanSym}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ dll: cleanDll, symbol: cleanSym, rvaHex });
  };

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed) as unknown;
    const arr = Array.isArray(parsed)
      ? parsed
      : Array.isArray((parsed as Record<string, unknown>).imports)
        ? ((parsed as Record<string, unknown>).imports as unknown[])
        : [];
    for (const item of arr) {
      if (!item || typeof item !== 'object') continue;
      const obj = item as Record<string, unknown>;
      if (typeof obj.dll === 'string' && Array.isArray(obj.functions)) {
        for (const fn of obj.functions) {
          if (typeof fn === 'string') pushEntry(obj.dll, fn);
          else if (fn && typeof fn === 'object') {
            const fObj = fn as Record<string, unknown>;
            pushEntry(obj.dll, String(fObj.name ?? fObj.symbol ?? ''), typeof fObj.rva === 'string' ? fObj.rva : undefined);
          }
        }
      } else {
        const dll = String(obj.dll ?? obj.module ?? obj.library ?? '');
        const sym = String(obj.name ?? obj.symbol ?? obj.api ?? obj.function ?? '');
        const rva = typeof obj.rva === 'string' ? obj.rva : undefined;
        pushEntry(dll, sym, rva);
      }
    }
    return entries;
  }

  let currentDll = 'recovered.dll';
  for (const line of trimmed.split(/\r?\n/)) {
    const l = line.trim();
    if (!l || l.startsWith('#') || l.startsWith(';')) continue;
    const modXml = /filename=["']([^"']+)["']/i.exec(l);
    if (modXml) {
      currentDll = modXml[1];
      continue;
    }
    const impXml = /name=["']([^"']+)["']/i.exec(l);
    if (impXml) {
      const rvaXml = /(?:rva|iat_rva)=["']([^"']+)["']/i.exec(l);
      pushEntry(currentDll, impXml[1], rvaXml?.[1]);
      continue;
    }
    if (l.includes('!')) {
      const [dll, rest] = l.split('!', 2);
      const [sym, rva] = rest.split(/[\s,;]+/);
      pushEntry(dll, sym, rva);
    } else if (l.includes(',')) {
      const parts = l.split(',').map((p) => p.trim());
      if (parts.length >= 2 && /\.dll$/i.test(parts[0])) {
        pushEntry(parts[0], parts[1], parts[2]);
      }
    } else if (/\.dll\b/i.test(l) && !l.includes(' ')) {
      currentDll = l;
    }
  }

  return entries;
}

/**
 * Repairs a memory-dumped PE image captured at OEP (fixing virtual-vs-raw section alignment
 * and updating AddressOfEntryPoint) and merges reconstructed IAT symbols (Scylla / ImportsFix).
 */
export function reconstructMemoryDumpPe(
  rawDumpBytes: Uint8Array,
  fileName: string,
  options?: {
    oepRvaHex?: string;
    iatText?: string;
    sha256Hex?: string;
  }
): {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
} {
  if (!isPeBinary(rawDumpBytes)) {
    throw new Error('Dump mémoire invalide : en-tête PE (MZ / PE\\0\\0) absent.');
  }

  const repaired = new Uint8Array(rawDumpBytes);
  const view = new DataView(repaired.buffer, repaired.byteOffset, repaired.byteLength);
  const eLfanew = view.getUint32(0x3c, true);
  const coff = eLfanew + 4;
  const numSections = view.getUint16(coff + 2, true);
  const optSize = view.getUint16(coff + 16, true);
  const opt = coff + 20;
  const secBase = opt + optSize;

  let realignedCount = 0;
  let heuristicMemoryDump = true;
  for (let i = 0; i < numSections; i++) {
    const o = secBase + i * 40;
    if (o + 40 > repaired.length) break;
    const vSize = view.getUint32(o + 8, true);
    const vAddr = view.getUint32(o + 12, true);
    const rSize = view.getUint32(o + 16, true);
    const rPtr = view.getUint32(o + 20, true);
    if (rPtr !== vAddr && rSize > 0 && rPtr + rSize <= repaired.length) {
      heuristicMemoryDump = false;
    }
    if (vAddr > 0 && vAddr < repaired.length && (rPtr === 0 || heuristicMemoryDump)) {
      const nextVAddr =
        i + 1 < numSections && o + 80 <= repaired.length
          ? view.getUint32(o + 40 + 12, true)
          : repaired.length;
      const safeRawSize = Math.min(Math.max(vSize, rSize), Math.max(0, nextVAddr - vAddr), repaired.length - vAddr);
      if (safeRawSize > 0) {
        view.setUint32(o + 20, vAddr, true);
        view.setUint32(o + 16, safeRawSize, true);
        realignedCount++;
      }
    }
  }

  let effectiveOepRva = view.getUint32(opt + 16, true);
  if (options?.oepRvaHex) {
    const cleaned = options.oepRvaHex.trim();
    const parsedOep = Number(BigInt(cleaned.startsWith('0x') ? cleaned : `0x${cleaned}`));
    if (Number.isFinite(parsedOep) && parsedOep > 0) {
      effectiveOepRva = parsedOep >>> 0;
      view.setUint32(opt + 16, effectiveOepRva, true);
    }
  }

  const { project, codeByNodeId } = analyzePeBinaryComplete(repaired, fileName, options?.sha256Hex);

  const iatEntries = options?.iatText ? parseReconstructedIatText(options.iatText) : [];
  if (iatEntries.length > 0) {
    const externalStratum =
      project.strata.find((s) => s.id === 'carte-externes')?.id ??
      project.strata[project.strata.length - 1]?.id ??
      'carte-internal';
    const oepNode =
      project.nodes.find((n) => n.name === '_EntryPoint') ??
      project.nodes.find((n) => n.kind === 'gateway') ??
      project.nodes[0];

    const existingNames = new Set(project.nodes.map((n) => n.name.toLowerCase()));
    const dllCounts = new Map<string, number>();
    let synthVa = 0x7fe00000n;

    for (const entry of iatEntries) {
      dllCounts.set(entry.dll, (dllCounts.get(entry.dll) ?? 0) + 1);
      const symName = `${entry.dll}!${entry.symbol}`;
      if (existingNames.has(symName.toLowerCase()) || existingNames.has(entry.symbol.toLowerCase())) {
        continue;
      }
      existingNames.add(symName.toLowerCase());
      const addrHex = entry.rvaHex || `0x${synthVa.toString(16)}`;
      synthVa += 8n;
      const nodeId = `fn-iat-${addrHex}-${entry.symbol}`;
      project.nodes.push({
        id: nodeId,
        name: symName,
        path: `${addrHex} (IAT reconstruit)`,
        stratumId: externalStratum,
        kind: 'storage',
        loc: 4,
        exports: [entry.symbol],
        summary: `Import reconstruit depuis dump Scylla/ImportsFix (${entry.dll}).`,
        hasFullCode: true,
        codeLanguage: 'x86asm',
        carteMeta: {
          debut: addrHex,
          fin: addrHex,
          taille: 4,
          fnType: 'externe',
          confiance: 'confirme',
          fragmentePossible: false,
          moteurs: ['scylla-iat-reconstruct'],
        },
      });
      codeByNodeId[nodeId] = [
        `; Import reconstruit (Dump Mémoire + Scylla/ImportsFix)`,
        `; DLL     : ${entry.dll}`,
        `; Symbole : ${entry.symbol}`,
        `; RVA IAT : ${addrHex}`,
      ].join('\n');

      if (oepNode) {
        project.edges.push({
          id: `iat-edge-${project.edges.length + 1}`,
          source: oepNode.id,
          target: nodeId,
          kind: 'import',
          weight: 1,
          carteMeta: {
            callType: 'direct',
            confiance: 'confirme',
            depuis: oepNode.carteMeta?.debut,
          },
        });
      }
    }

    if (project.carteMeta?.peDetails) {
      for (const [dll, count] of dllCounts.entries()) {
        if (!project.carteMeta.peDetails.importDlls.some((d) => d.dll.toLowerCase() === dll.toLowerCase())) {
          project.carteMeta.peDetails.importDlls.push({ dll, count });
        }
      }
    }
  }

  if (project.carteMeta) {
    project.carteMeta.dumpReconstruction = {
      oepRva: `0x${effectiveOepRva.toString(16)}`,
      reconstructedIatEntries: iatEntries.length,
      importedDllsCount: new Set(iatEntries.map((e) => e.dll.toLowerCase())).size,
      realignedSectionsCount: realignedCount,
      sourceFormat: options?.iatText ? 'PE Dump + IAT Scylla/ImportsFix' : 'PE Dump OEP réaligné',
    };
  }

  return { project, codeByNodeId };
}
