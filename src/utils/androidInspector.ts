/**
 * Pure TypeScript static Android APK/AAB/ZIP inspector (zero external tool, zero execution).
 * Inspired by morluto/rea v7.1.0 src/android/ and src/apkSignature/.
 *
 * Extracts:
 *  - ZIP inventory & native library list (lib/<abi>/*.so)
 *  - Cross-platform stack detection (Flutter, React Native, Unity IL2CPP, Xamarin/.NET)
 *  - APK Signature Scheme v2 / v3 / v3.1 block detection + v1 META-INF signers
 *  - Binary AXML (AndroidManifest.xml) parser: package, SDKs, permissions, flags,
 *    and exported components (activity/service/receiver/provider)
 */
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export interface AndroidComponentInfo {
  kind: 'activity' | 'activity-alias' | 'service' | 'receiver' | 'provider';
  name: string;
  exported: boolean | null;
  permission: string | null;
}

export interface AndroidRiskFinding {
  id: string;
  severity: 'high' | 'medium' | 'info';
  title: string;
  evidence: string;
}

export interface AndroidManifestSummary {
  parsed: boolean;
  packageName: string | null;
  versionName: string | null;
  versionCode: string | null;
  minSdk: string | null;
  targetSdk: string | null;
  debuggable: boolean | null;
  allowBackup: boolean | null;
  usesCleartextTraffic: boolean | null;
  permissions: string[];
  components: AndroidComponentInfo[];
  exportedComponents: AndroidComponentInfo[];
}

export interface AndroidInspection {
  format: 'APK' | 'AAB' | 'ZIP_OTHER';
  sha256: string;
  sizeBytes: number;
  entryCount: number;
  dexFiles: string[];
  nativeLibraries: Array<{ path: string; abi: string; compressedSize: number; uncompressedSize: number }>;
  detectedStacks: string[];
  signatures: {
    v1SignerFiles: string[];
    hasApkSigBlock: boolean;
    schemesDetected: string[];
  };
  manifest: AndroidManifestSummary;
  riskFindings: AndroidRiskFinding[];
  limitations: string[];
  unknowns: string[];
}

const MAX_ZIP_ENTRIES = 50_000;
const APK_SIG_BLOCK_MAGIC = Buffer.from('APK Sig Block 42', 'ascii');
const SIG_V2_ID = 0x7109871a;
const SIG_V3_ID = 0xf05368c0;
const SIG_V31_ID = 0x1b93ad61;
const SIG_V4_HINT = '.idsig';

interface ZipEntry {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

function findEocdOffset(buf: Uint8Array): number {
  const minOff = Math.max(0, buf.length - 65_557);
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      return i;
    }
  }
  return -1;
}

function readZipCentralDirectory(buf: Uint8Array): { entries: ZipEntry[]; cdOffset: number; truncated: boolean } {
  const eocdOff = findEocdOffset(buf);
  if (eocdOff < 0) return { entries: [], cdOffset: -1, truncated: false };
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const totalEntries = view.getUint16(eocdOff + 10, true);
  const cdOffset = view.getUint32(eocdOff + 16, true);
  if (cdOffset >= buf.length) return { entries: [], cdOffset, truncated: false };

  const entries: ZipEntry[] = [];
  let cursor = cdOffset;
  const maxEntries = Math.min(totalEntries, MAX_ZIP_ENTRIES);
  for (let i = 0; i < maxEntries; i++) {
    if (cursor + 46 > buf.length) break;
    if (view.getUint32(cursor, true) !== 0x02014b50) break;
    const compressionMethod = view.getUint16(cursor + 10, true);
    const compressedSize = view.getUint32(cursor + 20, true);
    const uncompressedSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const localHeaderOffset = view.getUint32(cursor + 42, true);
    const nameEnd = cursor + 46 + nameLen;
    if (nameEnd > buf.length) break;
    const name = Buffer.from(buf.subarray(cursor + 46, nameEnd)).toString('utf8');
    entries.push({ name, compressionMethod, compressedSize, uncompressedSize, localHeaderOffset });
    cursor = nameEnd + extraLen + commentLen;
  }

  return { entries, cdOffset, truncated: totalEntries > MAX_ZIP_ENTRIES };
}

function readZipEntryBytes(buf: Uint8Array, entry: ZipEntry, maxOutputBytes = 4 * 1024 * 1024): Uint8Array | null {
  if (entry.localHeaderOffset + 30 > buf.length) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (view.getUint32(entry.localHeaderOffset, true) !== 0x04034b50) return null;
  const nameLen = view.getUint16(entry.localHeaderOffset + 26, true);
  const extraLen = view.getUint16(entry.localHeaderOffset + 28, true);
  const dataStart = entry.localHeaderOffset + 30 + nameLen + extraLen;
  const dataEnd = Math.min(buf.length, dataStart + entry.compressedSize);
  if (dataStart >= dataEnd && entry.uncompressedSize > 0) return null;
  const slice = buf.subarray(dataStart, dataEnd);
  if (entry.compressionMethod === 0) {
    return slice.subarray(0, maxOutputBytes);
  }
  if (entry.compressionMethod === 8) {
    try {
      return new Uint8Array(zlib.inflateRawSync(slice, { maxOutputLength: maxOutputBytes }));
    } catch {
      return null;
    }
  }
  return null;
}

function detectApkSigningBlock(buf: Uint8Array, cdOffset: number): { hasApkSigBlock: boolean; schemes: string[] } {
  const schemes: string[] = [];
  if (cdOffset < 32 || cdOffset > buf.length) return { hasApkSigBlock: false, schemes };
  const magicStart = cdOffset - 16;
  if (!Buffer.from(buf.subarray(magicStart, cdOffset)).equals(APK_SIG_BLOCK_MAGIC)) {
    return { hasApkSigBlock: false, schemes };
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const blockSizeFooter = Number(view.getBigUint64(cdOffset - 24, true));
  const blockStart = cdOffset - 8 - blockSizeFooter;
  if (blockStart < 0 || blockStart + 8 >= magicStart) {
    return { hasApkSigBlock: true, schemes };
  }
  let pos = blockStart + 8;
  let guard = 0;
  while (pos + 12 <= magicStart && guard++ < 128) {
    const pairLen = Number(view.getBigUint64(pos, true));
    if (pairLen < 4 || pos + 8 + pairLen > magicStart) break;
    const id = view.getUint32(pos + 8, true);
    if (id === SIG_V2_ID) schemes.push('v2');
    else if (id === SIG_V3_ID) schemes.push('v3');
    else if (id === SIG_V31_ID) schemes.push('v3.1');
    pos += 8 + pairLen;
  }
  return { hasApkSigBlock: true, schemes };
}

/**
 * Minimal pure-TS parser for Android binary XML (AXML / ResXML_header).
 */
export function parseBinaryAxmlManifest(raw: Uint8Array): AndroidManifestSummary {
  const empty: AndroidManifestSummary = {
    parsed: false,
    packageName: null,
    versionName: null,
    versionCode: null,
    minSdk: null,
    targetSdk: null,
    debuggable: null,
    allowBackup: null,
    usesCleartextTraffic: null,
    permissions: [],
    components: [],
    exportedComponents: [],
  };
  if (raw.length < 8) return empty;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const docType = view.getUint16(0, true);
  if (docType !== 0x0003) return empty; // RES_XML_TYPE

  const strings: string[] = [];
  const docHeaderSize = view.getUint16(2, true);
  let pos = Math.max(8, docHeaderSize);

  const permissions: string[] = [];
  const components: AndroidComponentInfo[] = [];
  let packageName: string | null = null;
  let versionName: string | null = null;
  let versionCode: string | null = null;
  let minSdk: string | null = null;
  let targetSdk: string | null = null;
  let debuggable: boolean | null = null;
  let allowBackup: boolean | null = null;
  let usesCleartextTraffic: boolean | null = null;

  const getStr = (idx: number): string | null => (idx >= 0 && idx < strings.length ? strings[idx] : null);

  let guard = 0;
  while (pos + 8 <= raw.length && guard++ < 50_000) {
    const chunkType = view.getUint16(pos, true);
    const headerSize = view.getUint16(pos + 2, true);
    const chunkSize = view.getUint32(pos + 4, true);
    if (chunkSize < 8 || pos + chunkSize > raw.length) break;

    if (chunkType === 0x0001 && headerSize >= 28) {
      // RES_STRING_POOL_TYPE
      const stringCount = Math.min(20_000, view.getUint32(pos + 8, true));
      const flags = view.getUint32(pos + 16, true);
      const stringsStart = view.getUint32(pos + 20, true);
      const isUtf8 = (flags & 0x100) !== 0;
      const offsetsStart = pos + headerSize;
      const dataBase = pos + stringsStart;
      for (let i = 0; i < stringCount; i++) {
        if (offsetsStart + i * 4 + 4 > pos + chunkSize) break;
        const sRel = view.getUint32(offsetsStart + i * 4, true);
        let sOff = dataBase + sRel;
        if (sOff >= pos + chunkSize) {
          strings.push('');
          continue;
        }
        if (isUtf8) {
          // Two varint lengths (utf16 len, utf8 byte len)
          const b0 = raw[sOff++];
          if ((b0 & 0x80) !== 0 && sOff < pos + chunkSize) sOff++;
          let byteLen = raw[sOff++];
          if ((byteLen & 0x80) !== 0 && sOff < pos + chunkSize) {
            byteLen = ((byteLen & 0x7f) << 8) | raw[sOff++];
          }
          const end = Math.min(pos + chunkSize, sOff + byteLen);
          strings.push(Buffer.from(raw.subarray(sOff, end)).toString('utf8'));
        } else {
          if (sOff + 2 > pos + chunkSize) {
            strings.push('');
            continue;
          }
          let charLen = view.getUint16(sOff, true);
          sOff += 2;
          if ((charLen & 0x8000) !== 0 && sOff + 2 <= pos + chunkSize) {
            charLen = ((charLen & 0x7fff) << 16) | view.getUint16(sOff, true);
            sOff += 2;
          }
          const end = Math.min(pos + chunkSize, sOff + charLen * 2);
          strings.push(Buffer.from(raw.subarray(sOff, end)).toString('utf16le'));
        }
      }
    } else if (chunkType === 0x0102 && headerSize >= 16 && pos + 36 <= raw.length) {
      // RES_XML_START_ELEMENT_TYPE
      const nameIdx = view.getUint32(pos + 20, true);
      const attrStart = view.getUint16(pos + 24, true);
      const attrSize = Math.max(20, view.getUint16(pos + 26, true));
      const attrCount = Math.min(64, view.getUint16(pos + 28, true));
      const elemName = getStr(nameIdx) ?? '';
      const attrs = new Map<string, { str: string | null; dataType: number; data: number }>();

      const attrsBase = pos + 16 + attrStart;
      for (let i = 0; i < attrCount; i++) {
        const aOff = attrsBase + i * attrSize;
        if (aOff + 20 > pos + chunkSize) break;
        const aName = getStr(view.getUint32(aOff + 4, true));
        if (!aName) continue;
        const rawValueIdx = view.getUint32(aOff + 8, true);
        const dataType = raw[aOff + 15];
        const data = view.getUint32(aOff + 16, true);
        const strVal = rawValueIdx !== 0xffffffff ? getStr(rawValueIdx) : dataType === 0x03 ? getStr(data) : null;
        attrs.set(aName, { str: strVal, dataType, data });
      }

      const attrStr = (k: string): string | null => {
        const a = attrs.get(k);
        if (!a) return null;
        if (a.str !== null) return a.str;
        if (a.dataType === 0x10 || a.dataType === 0x11) return String(a.data);
        return null;
      };
      const attrBool = (k: string): boolean | null => {
        const a = attrs.get(k);
        if (!a) return null;
        if (a.dataType === 0x12) return a.data !== 0;
        if (a.str === 'true') return true;
        if (a.str === 'false') return false;
        return null;
      };

      if (elemName === 'manifest') {
        packageName = attrStr('package') ?? packageName;
        versionName = attrStr('versionName') ?? versionName;
        versionCode = attrStr('versionCode') ?? versionCode;
      } else if (elemName === 'uses-sdk') {
        minSdk = attrStr('minSdkVersion') ?? minSdk;
        targetSdk = attrStr('targetSdkVersion') ?? targetSdk;
      } else if (elemName === 'uses-permission' || elemName === 'uses-permission-sdk-23') {
        const p = attrStr('name');
        if (p && !permissions.includes(p)) permissions.push(p);
      } else if (elemName === 'application') {
        debuggable = attrBool('debuggable');
        allowBackup = attrBool('allowBackup');
        usesCleartextTraffic = attrBool('usesCleartextTraffic');
      } else if (
        elemName === 'activity' ||
        elemName === 'activity-alias' ||
        elemName === 'service' ||
        elemName === 'receiver' ||
        elemName === 'provider'
      ) {
        const name = attrStr('name') ?? '<unnamed>';
        components.push({
          kind: elemName,
          name,
          exported: attrBool('exported'),
          permission: attrStr('permission'),
        });
      }
    }

    pos += chunkSize;
  }

  return {
    parsed: strings.length > 0,
    packageName,
    versionName,
    versionCode,
    minSdk,
    targetSdk,
    debuggable,
    allowBackup,
    usesCleartextTraffic,
    permissions,
    components,
    exportedComponents: components.filter((c) => c.exported === true),
  };
}

export function inspectAndroidPackage(bytes: Uint8Array): AndroidInspection {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const limitations: string[] = [];
  const unknowns: string[] = [];

  const { entries, cdOffset, truncated } = readZipCentralDirectory(buf);
  if (truncated) {
    limitations.push(`ZIP inventory capped at ${MAX_ZIP_ENTRIES} entries.`);
  }

  const names = entries.map((e) => e.name);
  const hasAndroidManifest = names.includes('AndroidManifest.xml');
  const hasBaseManifest = names.includes('base/manifest/AndroidManifest.xml');
  const format: AndroidInspection['format'] = hasAndroidManifest ? 'APK' : hasBaseManifest ? 'AAB' : 'ZIP_OTHER';

  const dexFiles = names.filter((n) => /^classes\d*\.dex$/i.test(n) || /\/dex\/classes\d*\.dex$/i.test(n));
  const v1SignerFiles = names.filter((n) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(n));
  const sigBlock = detectApkSigningBlock(buf, cdOffset);
  const schemesDetected = [
    ...(v1SignerFiles.length > 0 ? ['v1'] : []),
    ...sigBlock.schemes,
    ...(names.some((n) => n.endsWith(SIG_V4_HINT)) ? ['v4-hint'] : []),
  ];

  const nativeLibraries: AndroidInspection['nativeLibraries'] = [];
  for (const e of entries) {
    const m = e.name.match(/(?:^|\/)lib\/([^/]+)\/([^/]+\.so)$/);
    if (m) {
      nativeLibraries.push({
        path: e.name,
        abi: m[1],
        compressedSize: e.compressedSize,
        uncompressedSize: e.uncompressedSize,
      });
    }
  }

  const detectedStacks: string[] = [];
  if (names.some((n) => n.endsWith('libapp.so') || n.endsWith('libflutter.so'))) detectedStacks.push('Flutter/Dart AOT');
  if (names.some((n) => n.endsWith('index.android.bundle'))) detectedStacks.push('React Native');
  if (names.some((n) => n.endsWith('libil2cpp.so') || n.endsWith('global-metadata.dat'))) detectedStacks.push('Unity IL2CPP');
  if (names.some((n) => /assemblies\/.*\.dll$/i.test(n))) detectedStacks.push('Xamarin/MAUI (.NET)');
  if (nativeLibraries.length > 0) detectedStacks.push('Native JNI (.so)');

  const manifestEntry = entries.find((e) => e.name === 'AndroidManifest.xml' || e.name === 'base/manifest/AndroidManifest.xml');
  let manifest: AndroidManifestSummary = {
    parsed: false,
    packageName: null,
    versionName: null,
    versionCode: null,
    minSdk: null,
    targetSdk: null,
    debuggable: null,
    allowBackup: null,
    usesCleartextTraffic: null,
    permissions: [],
    components: [],
    exportedComponents: [],
  };
  if (manifestEntry) {
    const rawManifest = readZipEntryBytes(buf, manifestEntry);
    if (rawManifest) {
      manifest = parseBinaryAxmlManifest(rawManifest);
      if (!manifest.parsed) {
        limitations.push('AndroidManifest.xml could not be decoded as binary AXML (may be protobuf AAB or text XML).');
      }
    } else {
      limitations.push('AndroidManifest.xml entry could not be decompressed.');
    }
  } else {
    limitations.push('No AndroidManifest.xml found in archive.');
  }

  const riskFindings: AndroidRiskFinding[] = [];
  if (manifest.debuggable === true) {
    riskFindings.push({ id: 'AND-DEBUGGABLE', severity: 'high', title: 'Application debuggable', evidence: 'android:debuggable="true"' });
  }
  if (manifest.usesCleartextTraffic === true) {
    riskFindings.push({ id: 'AND-CLEARTEXT', severity: 'medium', title: 'Cleartext HTTP traffic allowed', evidence: 'android:usesCleartextTraffic="true"' });
  }
  if (manifest.allowBackup === true) {
    riskFindings.push({ id: 'AND-BACKUP', severity: 'info', title: 'Application backup allowed', evidence: 'android:allowBackup="true"' });
  }
  for (const c of manifest.exportedComponents) {
    if (!c.permission) {
      riskFindings.push({
        id: 'AND-EXPORTED-NO-PERM',
        severity: 'medium',
        title: `Exported ${c.kind} without permission guard`,
        evidence: `${c.kind}:${c.name} (exported=true, permission=none)`,
      });
    }
  }
  if (schemesDetected.length === 0) {
    riskFindings.push({ id: 'AND-UNSIGNED', severity: 'high', title: 'No APK signature scheme detected', evidence: 'v1/v2/v3 absent' });
  }

  limitations.push('Static APK inspection only: cryptographic signature verification requires apksigner, and Java/Kotlin source decompilation requires JADX worker.');
  if (nativeLibraries.length > 0) {
    unknowns.push(`${nativeLibraries.length} native .so library/libraries detected; extract and analyze via Jedi Linux ELF/Ghidra pipeline for JNI coverage.`);
  }
  if (detectedStacks.includes('Xamarin/MAUI (.NET)')) {
    unknowns.push('Managed .NET assemblies detected inside APK; route extracted DLLs to jedi_inspect_dotnet.');
  }

  return {
    format,
    sha256,
    sizeBytes: buf.length,
    entryCount: entries.length,
    dexFiles,
    nativeLibraries,
    detectedStacks,
    signatures: {
      v1SignerFiles,
      hasApkSigBlock: sigBlock.hasApkSigBlock,
      schemesDetected,
    },
    manifest,
    riskFindings,
    limitations,
    unknowns,
  };
}
