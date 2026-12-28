/**
 * Deep static PE32/PE32+ inspector (pure TypeScript, zero target execution).
 * Inspired by morluto/rea v7.1.0 pe-imports, pe-load-config, pe-certificates,
 * pe-unwind-ranges, and dotnet-bundles readers.
 */
import crypto from 'node:crypto';

export interface PeSectionEntry {
  name: string;
  virtualAddress: number;
  virtualSize: number;
  rawPointer: number;
  rawSize: number;
  characteristics: number;
}

export interface PeImportDll {
  name: string;
  delayLoad: boolean;
  functions: string[];
}

export interface PeCertificateEntry {
  offset: number;
  length: number;
  revision: number;
  certificateType: number;
  certificateTypeLabel: string;
  payloadSha256: string;
}

export interface PeTlsInfo {
  startAddressOfRawData: string;
  endAddressOfRawData: string;
  addressOfIndex: string;
  addressOfCallbacks: string;
  callbacks: string[];
}

export interface PeLoadConfigInfo {
  declaredSize: number;
  securityCookie?: string;
  guardCfCheckFunctionPointer?: string;
  guardFlags?: string;
}

export interface PeDeepInspection {
  format: 'PE32' | 'PE32+';
  machine: number;
  machineLabel: string;
  sha256: string;
  sizeBytes: number;
  imageBase: string;
  entryPointRva: number;
  sectionCount: number;
  hasClrHeader: boolean;
  clrRva: number;
  clrSize: number;
  hasDotnetBundleMarker: boolean;
  imphash: string | null;
  imports: PeImportDll[];
  tls: PeTlsInfo | null;
  loadConfig: PeLoadConfigInfo | null;
  unwindRangeCount: number;
  certificates: PeCertificateEntry[];
  overlayOffset: number | null;
  overlaySize: number;
  mitigations: {
    aslr: boolean;
    highEntropyVa: boolean;
    nxCompat: boolean;
    noSeh: boolean;
    cfg: boolean;
    forceIntegrity: boolean;
  };
  limitations: string[];
  unknowns: string[];
}

const MAX_IMPORTS = 8_192;
const MAX_CERTIFICATES = 64;
const MAX_TLS_CALLBACKS = 256;

// Classic .NET single-file bundle signature (32 bytes, SHA-256 of ".net core bundle")
const DOTNET_BUNDLE_SIGNATURE = Buffer.from([
  0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
  0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
  0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
  0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
]);

function machineName(machine: number): string {
  switch (machine) {
    case 0x014c: return 'x86';
    case 0x8664: return 'x86-64';
    case 0x01c0: return 'ARM';
    case 0x01c4: return 'ARMv7';
    case 0xaa64: return 'ARM64';
    default: return `0x${machine.toString(16)}`;
  }
}

function certTypeLabel(t: number): string {
  switch (t) {
    case 0x0001: return 'X509';
    case 0x0002: return 'PKCS_SIGNED_DATA';
    case 0x0003: return 'RESERVED_1';
    case 0x0004: return 'TS_STACK_SIGNED';
    default: return `0x${t.toString(16)}`;
  }
}

export function readCStringAt(buf: Uint8Array, offset: number, maxLen = 256): string {
  if (offset < 0 || offset >= buf.length) return '';
  let out = '';
  const end = Math.min(buf.length, offset + maxLen);
  for (let i = offset; i < end; i++) {
    const b = buf[i];
    if (b === 0) break;
    if (b >= 32 && b <= 126) out += String.fromCharCode(b);
  }
  return out;
}

export function rvaToFileOffset(rva: number, sections: PeSectionEntry[]): number | null {
  if (rva === 0) return null;
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      const delta = rva - s.virtualAddress;
      if (delta >= s.rawSize) return null;
      return s.rawPointer + delta;
    }
  }
  return null;
}

function vaToRva(va: bigint, imageBase: bigint, isPe64: boolean): number | null {
  if (va === 0n) return null;
  const maxU32 = isPe64 ? 0xffffffffffffffffn : 0xffffffffn;
  if (va < imageBase || va > maxU32) return null;
  const diff = va - imageBase;
  if (diff > 0x7fffffffn) return null;
  return Number(diff);
}

export function computeImphash(imports: PeImportDll[]): string | null {
  const tokens: string[] = [];
  for (const dll of imports) {
    if (dll.delayLoad) continue;
    const base = dll.name.toLowerCase().replace(/\.(dll|ocx|sys)$/i, '');
    if (!base) continue;
    for (const fn of dll.functions) {
      tokens.push(`${base}.${fn.toLowerCase()}`);
    }
  }
  if (tokens.length === 0) return null;
  return crypto.createHash('md5').update(tokens.join(',')).digest('hex');
}

export function parsePeSections(buf: Uint8Array): {
  isPe64: boolean;
  peOffset: number;
  optOffset: number;
  optSize: number;
  numDirs: number;
  dirOffset: number;
  sections: PeSectionEntry[];
  machine: number;
  imageBase: bigint;
  entryPointRva: number;
  dllCharacteristics: number;
} {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw new Error('Not a valid MZ/PE binary');
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const peOffset = view.getUint32(0x3c, true);
  if (peOffset < 0x40 || peOffset + 24 > buf.length) {
    throw new Error('Invalid e_lfanew PE header offset');
  }
  if (buf[peOffset] !== 0x50 || buf[peOffset + 1] !== 0x45 || buf[peOffset + 2] !== 0 || buf[peOffset + 3] !== 0) {
    throw new Error('Missing PE\\0\\0 signature');
  }
  const machine = view.getUint16(peOffset + 4, true);
  const numSections = view.getUint16(peOffset + 6, true);
  const optSize = view.getUint16(peOffset + 20, true);
  const optOffset = peOffset + 24;
  if (optOffset + optSize > buf.length || optSize < 96) {
    throw new Error('Truncated PE optional header');
  }
  const magic = view.getUint16(optOffset, true);
  const isPe64 = magic === 0x20b;
  if (!isPe64 && magic !== 0x10b) {
    throw new Error(`Unsupported PE optional header magic: 0x${magic.toString(16)}`);
  }
  const entryPointRva = view.getUint32(optOffset + 16, true);
  const imageBase = isPe64 ? view.getBigUint64(optOffset + 24, true) : BigInt(view.getUint32(optOffset + 28, true));
  const dllCharacteristics = view.getUint16(optOffset + 70, true);
  const numDirs = Math.min(16, view.getUint32(optOffset + (isPe64 ? 108 : 92), true));
  const dirOffset = optOffset + (isPe64 ? 112 : 96);

  const sectionTableOffset = optOffset + optSize;
  const maxSections = Math.min(numSections, 128);
  const sections: PeSectionEntry[] = [];
  for (let i = 0; i < maxSections; i++) {
    const off = sectionTableOffset + i * 40;
    if (off + 40 > buf.length) break;
    const name = readCStringAt(buf, off, 8);
    sections.push({
      name,
      virtualSize: view.getUint32(off + 8, true),
      virtualAddress: view.getUint32(off + 12, true),
      rawSize: view.getUint32(off + 16, true),
      rawPointer: view.getUint32(off + 20, true),
      characteristics: view.getUint32(off + 36, true),
    });
  }

  return {
    isPe64,
    peOffset,
    optOffset,
    optSize,
    numDirs,
    dirOffset,
    sections,
    machine,
    imageBase,
    entryPointRva,
    dllCharacteristics,
  };
}

function readDataDir(view: DataView, dirOffset: number, numDirs: number, index: number): { rva: number; size: number } {
  if (index >= numDirs) return { rva: 0, size: 0 };
  const off = dirOffset + index * 8;
  if (off + 8 > view.byteLength) return { rva: 0, size: 0 };
  return { rva: view.getUint32(off, true), size: view.getUint32(off + 4, true) };
}

function parseImportTable(
  buf: Uint8Array,
  view: DataView,
  sections: PeSectionEntry[],
  isPe64: boolean,
  dir: { rva: number; size: number },
  delayLoad: boolean,
  limitations: string[],
): PeImportDll[] {
  if (dir.rva === 0) return [];
  const startOff = rvaToFileOffset(dir.rva, sections);
  if (startOff === null) return [];

  const result: PeImportDll[] = [];
  const stride = delayLoad ? 32 : 20;
  let totalFns = 0;

  for (let i = 0; i < 512; i++) {
    const off = startOff + i * stride;
    if (off + stride > buf.length) break;

    const iltRva = delayLoad ? view.getUint32(off + 16, true) : view.getUint32(off, true);
    const nameRva = delayLoad ? view.getUint32(off + 4, true) : view.getUint32(off + 12, true);
    const iatRva = delayLoad ? view.getUint32(off + 12, true) : view.getUint32(off + 16, true);
    if (iltRva === 0 && nameRva === 0 && iatRva === 0) break;

    const nameOff = rvaToFileOffset(nameRva, sections);
    const dllName = nameOff !== null ? readCStringAt(buf, nameOff, 128) : `<rva:0x${nameRva.toString(16)}>`;
    const thunkRva = iltRva !== 0 ? iltRva : iatRva;
    const thunkOff = rvaToFileOffset(thunkRva, sections);
    const functions: string[] = [];

    if (thunkOff !== null) {
      const entrySize = isPe64 ? 8 : 4;
      for (let j = 0; j < 2048; j++) {
        if (totalFns >= MAX_IMPORTS) {
          limitations.push(`PE import table capped at ${MAX_IMPORTS} functions.`);
          break;
        }
        const tOff = thunkOff + j * entrySize;
        if (tOff + entrySize > buf.length) break;
        const val = isPe64 ? view.getBigUint64(tOff, true) : BigInt(view.getUint32(tOff, true));
        if (val === 0n) break;
        const ordFlag = isPe64 ? 1n << 63n : 1n << 31n;
        if ((val & ordFlag) !== 0n) {
          functions.push(`ord_${(val & 0xffffn).toString()}`);
        } else {
          const hintNameOff = rvaToFileOffset(Number(val & 0x7fffffffn), sections);
          if (hintNameOff !== null && hintNameOff + 2 < buf.length) {
            const fnName = readCStringAt(buf, hintNameOff + 2, 160);
            if (fnName) functions.push(fnName);
          }
        }
        totalFns++;
      }
    }

    result.push({ name: dllName, delayLoad, functions });
    if (totalFns >= MAX_IMPORTS) break;
  }

  return result;
}

export function inspectPeDeep(bytes: Uint8Array): PeDeepInspection {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const hdr = parsePeSections(buf);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const limitations: string[] = [];
  const unknowns: string[] = [];

  const importDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 1);
  const excDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 3);
  const secDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 4);
  const tlsDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 9);
  const loadCfgDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 10);
  const delayDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 13);
  const clrDir = readDataDir(view, hdr.dirOffset, hdr.numDirs, 14);

  const imports = [
    ...parseImportTable(buf, view, hdr.sections, hdr.isPe64, importDir, false, limitations),
    ...parseImportTable(buf, view, hdr.sections, hdr.isPe64, delayDir, true, limitations),
  ];

  // TLS callbacks
  let tls: PeTlsInfo | null = null;
  if (tlsDir.rva !== 0) {
    const tlsOff = rvaToFileOffset(tlsDir.rva, hdr.sections);
    const minTlsSize = hdr.isPe64 ? 40 : 24;
    if (tlsOff !== null && tlsOff + minTlsSize <= buf.length) {
      const startRaw = hdr.isPe64 ? view.getBigUint64(tlsOff, true) : BigInt(view.getUint32(tlsOff, true));
      const endRaw = hdr.isPe64 ? view.getBigUint64(tlsOff + 8, true) : BigInt(view.getUint32(tlsOff + 4, true));
      const idxVa = hdr.isPe64 ? view.getBigUint64(tlsOff + 16, true) : BigInt(view.getUint32(tlsOff + 8, true));
      const cbVa = hdr.isPe64 ? view.getBigUint64(tlsOff + 24, true) : BigInt(view.getUint32(tlsOff + 12, true));
      const callbacks: string[] = [];
      const cbRva = vaToRva(cbVa, hdr.imageBase, hdr.isPe64);
      const cbOff = cbRva !== null ? rvaToFileOffset(cbRva, hdr.sections) : null;
      if (cbOff !== null) {
        const ptrSize = hdr.isPe64 ? 8 : 4;
        for (let i = 0; i < MAX_TLS_CALLBACKS; i++) {
          const pOff = cbOff + i * ptrSize;
          if (pOff + ptrSize > buf.length) break;
          const fnVa = hdr.isPe64 ? view.getBigUint64(pOff, true) : BigInt(view.getUint32(pOff, true));
          if (fnVa === 0n) break;
          callbacks.push(`0x${fnVa.toString(16)}`);
        }
      }
      tls = {
        startAddressOfRawData: `0x${startRaw.toString(16)}`,
        endAddressOfRawData: `0x${endRaw.toString(16)}`,
        addressOfIndex: `0x${idxVa.toString(16)}`,
        addressOfCallbacks: `0x${cbVa.toString(16)}`,
        callbacks,
      };
    }
  }

  // Load config (size-guarded, matching morluto/rea)
  let loadConfig: PeLoadConfigInfo | null = null;
  if (loadCfgDir.rva !== 0) {
    const lcOff = rvaToFileOffset(loadCfgDir.rva, hdr.sections);
    if (lcOff !== null && lcOff + 4 <= buf.length) {
      const declaredSize = view.getUint32(lcOff, true);
      const info: PeLoadConfigInfo = { declaredSize };
      const cookieEnd = hdr.isPe64 ? 96 : 64;
      const guardCfEnd = hdr.isPe64 ? 120 : 76;
      const guardFlagsEnd = hdr.isPe64 ? 148 : 92;
      if (declaredSize >= cookieEnd && lcOff + cookieEnd <= buf.length) {
        const val = hdr.isPe64 ? view.getBigUint64(lcOff + 88, true) : BigInt(view.getUint32(lcOff + 60, true));
        info.securityCookie = `0x${val.toString(16)}`;
      }
      if (declaredSize >= guardCfEnd && lcOff + guardCfEnd <= buf.length) {
        const val = hdr.isPe64 ? view.getBigUint64(lcOff + 112, true) : BigInt(view.getUint32(lcOff + 72, true));
        info.guardCfCheckFunctionPointer = `0x${val.toString(16)}`;
      }
      if (declaredSize >= guardFlagsEnd && lcOff + guardFlagsEnd <= buf.length) {
        info.guardFlags = `0x${view.getUint32(lcOff + (hdr.isPe64 ? 144 : 88), true).toString(16)}`;
      }
      loadConfig = info;
    }
  }

  // Unwind ranges (.pdata on PE32+)
  const unwindRangeCount = hdr.isPe64 && excDir.rva !== 0 ? Math.floor(excDir.size / 12) : 0;

  // Authenticode security directory (file offset, NOT RVA!)
  const certificates: PeCertificateEntry[] = [];
  if (secDir.rva !== 0 && secDir.size !== 0) {
    let cursor = secDir.rva;
    const end = Math.min(buf.length, secDir.rva + secDir.size);
    while (cursor + 8 <= end && certificates.length < MAX_CERTIFICATES) {
      const length = view.getUint32(cursor, true);
      if (length < 8 || cursor + length > end) {
        limitations.push(`Malformed WIN_CERTIFICATE entry at offset 0x${cursor.toString(16)}.`);
        break;
      }
      const revision = view.getUint16(cursor + 4, true);
      const certificateType = view.getUint16(cursor + 6, true);
      const payload = buf.subarray(cursor + 8, cursor + length);
      certificates.push({
        offset: cursor,
        length,
        revision,
        certificateType,
        certificateTypeLabel: certTypeLabel(certificateType),
        payloadSha256: crypto.createHash('sha256').update(payload).digest('hex'),
      });
      // Entries are 8-byte aligned
      cursor += Math.ceil(length / 8) * 8;
    }
    if (certificates.length > 0) {
      unknowns.push('X.509 chain trust and RFC3161 revocation status require offline CA verification (osslsigncode).');
    }
  }

  // Overlay detection
  let maxSectionEnd = 0;
  for (const s of hdr.sections) {
    if (s.rawSize > 0) maxSectionEnd = Math.max(maxSectionEnd, s.rawPointer + s.rawSize);
  }
  const hasOverlay = maxSectionEnd > 0 && maxSectionEnd < buf.length;

  // .NET single-file bundle signature scan (only near tail or whole file up to 32 MiB)
  const searchBuf = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const hasDotnetBundleMarker = buf.length <= 32 * 1024 * 1024
    ? searchBuf.indexOf(DOTNET_BUNDLE_SIGNATURE) !== -1
    : searchBuf.subarray(buf.length - 4 * 1024 * 1024).indexOf(DOTNET_BUNDLE_SIGNATURE) !== -1;

  return {
    format: hdr.isPe64 ? 'PE32+' : 'PE32',
    machine: hdr.machine,
    machineLabel: machineName(hdr.machine),
    sha256,
    sizeBytes: buf.length,
    imageBase: `0x${hdr.imageBase.toString(16)}`,
    entryPointRva: hdr.entryPointRva,
    sectionCount: hdr.sections.length,
    hasClrHeader: clrDir.rva !== 0 && clrDir.size >= 72,
    clrRva: clrDir.rva,
    clrSize: clrDir.size,
    hasDotnetBundleMarker,
    imphash: computeImphash(imports),
    imports,
    tls,
    loadConfig,
    unwindRangeCount,
    certificates,
    overlayOffset: hasOverlay ? maxSectionEnd : null,
    overlaySize: hasOverlay ? buf.length - maxSectionEnd : 0,
    mitigations: {
      aslr: (hdr.dllCharacteristics & 0x0040) !== 0,
      highEntropyVa: (hdr.dllCharacteristics & 0x0020) !== 0,
      nxCompat: (hdr.dllCharacteristics & 0x0100) !== 0,
      noSeh: (hdr.dllCharacteristics & 0x0400) !== 0,
      cfg: (hdr.dllCharacteristics & 0x4000) !== 0,
      forceIntegrity: (hdr.dllCharacteristics & 0x0080) !== 0,
    },
    limitations,
    unknowns,
  };
}
