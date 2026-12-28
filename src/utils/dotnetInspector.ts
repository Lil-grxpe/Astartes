/**
 * Pure TypeScript static .NET / CLR / ECMA-335 inspector (zero Windows runtime, zero execution).
 * Inspired by morluto/rea v7.1.0 src/dotnet/.
 */
import crypto from 'node:crypto';
import { parsePeSections, readCStringAt, rvaToFileOffset } from './peDeepInspector.ts';

export interface DotnetRiskIndicator {
  category: 'deserialization' | 'process_exec' | 'dynamic_load' | 'native_interop' | 'weak_crypto' | 'sql_risk';
  indicator: string;
  severity: 'high' | 'medium' | 'info';
  source: 'type_ref' | 'user_string' | 'pinvoke';
}

export interface DotnetPInvoke {
  importName: string;
  moduleName: string;
  mappingFlags: number;
}

export interface DotnetInspection {
  isDotnet: boolean;
  sha256: string;
  sizeBytes: number;
  runtimeVersion: string;
  clrFlags: number;
  entryPointToken: string;
  streams: Array<{ name: string; offset: number; size: number }>;
  assemblyName: string | null;
  assemblyRefs: string[];
  moduleRefs: string[];
  types: Array<{ namespace: string; name: string; fullName: string }>;
  typeRefs: string[];
  methods: Array<{ name: string; rva: number; flags: number }>;
  pInvokes: DotnetPInvoke[];
  manifestResources: string[];
  userStringsSample: string[];
  riskIndicators: DotnetRiskIndicator[];
  limitations: string[];
  unknowns: string[];
}

const MAX_TABLE_ROWS = 20_000;
const MAX_US_STRINGS = 400;

const RISK_PATTERNS: Array<{ re: RegExp; category: DotnetRiskIndicator['category']; severity: DotnetRiskIndicator['severity'] }> = [
  { re: /BinaryFormatter|ObjectStateFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter/i, category: 'deserialization', severity: 'high' },
  { re: /JavaScriptSerializer|TypeNameHandling/i, category: 'deserialization', severity: 'medium' },
  { re: /ProcessStartInfo|System\.Diagnostics\.Process/i, category: 'process_exec', severity: 'high' },
  { re: /Assembly\.Load|Activator\.CreateInstance|AppDomain\.Load|DynamicMethod/i, category: 'dynamic_load', severity: 'medium' },
  { re: /System\.Runtime\.InteropServices\.Marshal|DllImportAttribute/i, category: 'native_interop', severity: 'info' },
  { re: /\b(MD5|SHA1|DESCryptoServiceProvider|TripleDES|RC2CryptoServiceProvider)\b/, category: 'weak_crypto', severity: 'medium' },
  { re: /SqlCommand|OleDbCommand|OdbcCommand/i, category: 'sql_risk', severity: 'info' },
];

function readCompressedUint(buf: Uint8Array, pos: number): { value: number; length: number } {
  if (pos >= buf.length) return { value: 0, length: 0 };
  const b0 = buf[pos];
  if ((b0 & 0x80) === 0) return { value: b0, length: 1 };
  if ((b0 & 0xc0) === 0x80 && pos + 1 < buf.length) {
    return { value: ((b0 & 0x3f) << 8) | buf[pos + 1], length: 2 };
  }
  if ((b0 & 0xe0) === 0xc0 && pos + 3 < buf.length) {
    return {
      value: ((b0 & 0x1f) << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3],
      length: 4,
    };
  }
  return { value: 0, length: 1 };
}

function readIndex(view: DataView, offset: number, wide: boolean): number {
  if (wide) {
    if (offset + 4 > view.byteLength) return 0;
    return view.getUint32(offset, true);
  }
  if (offset + 2 > view.byteLength) return 0;
  return view.getUint16(offset, true);
}

function codedIndexWide(rowCounts: number[], tables: number[], tagBits: number): boolean {
  let maxRows = 0;
  for (const t of tables) {
    const c = rowCounts[t] ?? 0;
    if (c > maxRows) maxRows = c;
  }
  return maxRows >= 1 << (16 - tagBits);
}

function getHeapString(buf: Uint8Array, stringsOff: number, stringsSize: number, idx: number): string {
  if (idx <= 0 || idx >= stringsSize) return '';
  return readCStringAt(buf, stringsOff + idx, Math.min(256, stringsSize - idx));
}

function extractUserStrings(buf: Uint8Array, usOff: number, usSize: number): string[] {
  const out: string[] = [];
  if (usOff <= 0 || usSize <= 1 || usOff + usSize > buf.length) return out;
  let pos = usOff + 1; // index 0 is always empty
  const end = usOff + usSize;
  while (pos < end && out.length < MAX_US_STRINGS) {
    const { value: byteLen, length: lenBytes } = readCompressedUint(buf, pos);
    if (lenBytes === 0) break;
    pos += lenBytes;
    if (byteLen === 0 || pos + byteLen > end) break;
    const strBytes = Math.max(0, byteLen - 1); // trailing flag byte
    if (strBytes >= 2) {
      const text = Buffer.from(buf.subarray(pos, pos + strBytes)).toString('utf16le').replace(/\0/g, '').trim();
      if (text.length >= 2) out.push(text.slice(0, 200));
    }
    pos += byteLen;
  }
  return out;
}

export function inspectDotnetAssembly(bytes: Uint8Array): DotnetInspection {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const limitations: string[] = [];
  const unknowns: string[] = [];

  const empty = (reason: string): DotnetInspection => ({
    isDotnet: false,
    sha256,
    sizeBytes: buf.length,
    runtimeVersion: '',
    clrFlags: 0,
    entryPointToken: '0x0',
    streams: [],
    assemblyName: null,
    assemblyRefs: [],
    moduleRefs: [],
    types: [],
    typeRefs: [],
    methods: [],
    pInvokes: [],
    manifestResources: [],
    userStringsSample: [],
    riskIndicators: [],
    limitations: [reason],
    unknowns: [],
  });

  let hdr;
  try {
    hdr = parsePeSections(buf);
  } catch (err) {
    return empty(`Invalid PE header: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (hdr.numDirs <= 14) {
    return empty('PE image has no CLR COM descriptor directory (not a managed .NET assembly).');
  }
  const clrDirOffset = hdr.dirOffset + 14 * 8;
  const clrRva = view.getUint32(clrDirOffset, true);
  const clrSize = view.getUint32(clrDirOffset + 4, true);
  if (clrRva === 0 || clrSize < 72) {
    return empty('No CLR runtime header present (native PE binary, not managed .NET).');
  }

  const clrOff = rvaToFileOffset(clrRva, hdr.sections);
  if (clrOff === null || clrOff + 72 > buf.length) {
    return empty('CLR header RVA cannot be mapped within PE sections.');
  }

  const metaRva = view.getUint32(clrOff + 8, true);
  const metaSize = view.getUint32(clrOff + 12, true);
  const clrFlags = view.getUint32(clrOff + 16, true);
  const entryPointToken = view.getUint32(clrOff + 20, true);
  const metaOff = rvaToFileOffset(metaRva, hdr.sections);
  if (metaOff === null || metaOff + 16 > buf.length || metaSize < 16) {
    return empty('CLR metadata root RVA is invalid or truncated.');
  }

  // Signature 'BSJB' = 0x424a5342
  if (view.getUint32(metaOff, true) !== 0x424a5342) {
    return empty('Missing BSJB ECMA-335 metadata signature.');
  }

  const verLen = view.getUint32(metaOff + 12, true);
  const runtimeVersion = verLen > 0 && metaOff + 16 + verLen <= buf.length
    ? readCStringAt(buf, metaOff + 16, Math.min(verLen, 64))
    : '';
  const streamCountOff = metaOff + 16 + verLen;
  if (streamCountOff + 4 > buf.length) {
    return empty('Truncated ECMA-335 stream header count.');
  }
  const numStreams = Math.min(32, view.getUint16(streamCountOff + 2, true));
  const streams: Array<{ name: string; offset: number; size: number }> = [];
  let cursor = streamCountOff + 4;
  for (let i = 0; i < numStreams; i++) {
    if (cursor + 8 > buf.length) break;
    const sOffset = view.getUint32(cursor, true);
    const sSize = view.getUint32(cursor + 4, true);
    cursor += 8;
    const sName = readCStringAt(buf, cursor, 32);
    const nameBytes = Math.ceil((sName.length + 1) / 4) * 4;
    cursor += Math.max(4, nameBytes);
    streams.push({ name: sName, offset: metaOff + sOffset, size: sSize });
  }

  const tildaStream = streams.find((s) => s.name === '#~' || s.name === '#-');
  const strStream = streams.find((s) => s.name === '#Strings');
  const usStream = streams.find((s) => s.name === '#US');
  const stringsOff = strStream?.offset ?? 0;
  const stringsSize = strStream?.size ?? 0;

  const userStringsSample = usStream ? extractUserStrings(buf, usStream.offset, usStream.size) : [];

  let assemblyName: string | null = null;
  const assemblyRefs: string[] = [];
  const moduleRefs: string[] = [];
  const types: Array<{ namespace: string; name: string; fullName: string }> = [];
  const typeRefs: string[] = [];
  const methods: Array<{ name: string; rva: number; flags: number }> = [];
  const pInvokes: DotnetPInvoke[] = [];
  const manifestResources: string[] = [];

  if (tildaStream && tildaStream.offset + 24 <= buf.length) {
    const tOff = tildaStream.offset;
    const heapSizes = buf[tOff + 6];
    const strWide = (heapSizes & 0x01) !== 0;
    const guidWide = (heapSizes & 0x02) !== 0;
    const blobWide = (heapSizes & 0x04) !== 0;
    const validMask = view.getBigUint64(tOff + 8, true);

    let tblCursor = tOff + 24;
    const rowCounts = new Array<number>(64).fill(0);
    for (let t = 0; t < 64; t++) {
      if ((validMask & (1n << BigInt(t))) !== 0n) {
        if (tblCursor + 4 > buf.length) break;
        rowCounts[t] = Math.min(MAX_TABLE_ROWS, view.getUint32(tblCursor, true));
        tblCursor += 4;
      }
    }

    const strSz = strWide ? 4 : 2;
    const guidSz = guidWide ? 4 : 2;
    const blobSz = blobWide ? 4 : 2;
    const simpleIdxSz = (t: number) => ((rowCounts[t] ?? 0) >= 65536 ? 4 : 2);

    const resolutionScopeSz = codedIndexWide(rowCounts, [0x00, 0x1a, 0x23, 0x01], 2) ? 4 : 2;
    const typeDefOrRefSz = codedIndexWide(rowCounts, [0x02, 0x01, 0x1b], 2) ? 4 : 2;
    const memberForwardedSz = codedIndexWide(rowCounts, [0x04, 0x06], 1) ? 4 : 2;
    const implementationSz = codedIndexWide(rowCounts, [0x26, 0x23, 0x27], 2) ? 4 : 2;
    const hasConstantSz = codedIndexWide(rowCounts, [0x04, 0x08, 0x17], 2) ? 4 : 2;
    const hasCustomAttrSz = codedIndexWide(rowCounts, [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b], 5) ? 4 : 2;
    const customAttrTypeSz = codedIndexWide(rowCounts, [0x06, 0x0a], 3) ? 4 : 2;
    const hasFieldMarshalSz = codedIndexWide(rowCounts, [0x04, 0x08], 1) ? 4 : 2;
    const hasDeclSecuritySz = codedIndexWide(rowCounts, [0x02, 0x06, 0x20], 2) ? 4 : 2;
    const memberRefParentSz = codedIndexWide(rowCounts, [0x02, 0x01, 0x1a, 0x06, 0x1b], 3) ? 4 : 2;
    const hasSemanticsSz = codedIndexWide(rowCounts, [0x14, 0x17], 1) ? 4 : 2;
    const methodDefOrRefSz = codedIndexWide(rowCounts, [0x06, 0x0a], 1) ? 4 : 2;
    const typeOrMethodDefSz = codedIndexWide(rowCounts, [0x02, 0x06], 1) ? 4 : 2;

    const rowSize = (t: number): number | null => {
      switch (t) {
        case 0x00: return 2 + strSz + guidSz * 3; // Module
        case 0x01: return resolutionScopeSz + strSz * 2; // TypeRef
        case 0x02: return 4 + strSz * 2 + typeDefOrRefSz + simpleIdxSz(0x04) + simpleIdxSz(0x06); // TypeDef
        case 0x04: return 2 + strSz + blobSz; // Field
        case 0x06: return 4 + 2 + 2 + strSz + blobSz + simpleIdxSz(0x08); // MethodDef
        case 0x08: return 2 + 2 + strSz; // Param
        case 0x09: return simpleIdxSz(0x02) + typeDefOrRefSz; // InterfaceImpl
        case 0x0a: return memberRefParentSz + strSz + blobSz; // MemberRef
        case 0x0b: return 2 + hasConstantSz + blobSz; // Constant
        case 0x0c: return hasCustomAttrSz + customAttrTypeSz + blobSz; // CustomAttribute
        case 0x0d: return hasFieldMarshalSz + blobSz; // FieldMarshal
        case 0x0e: return 2 + hasDeclSecuritySz + blobSz; // DeclSecurity
        case 0x0f: return 2 + 4 + simpleIdxSz(0x02); // ClassLayout
        case 0x10: return 4 + simpleIdxSz(0x04); // FieldLayout
        case 0x11: return blobSz; // StandAloneSig
        case 0x12: return simpleIdxSz(0x02) + simpleIdxSz(0x14); // EventMap
        case 0x14: return 2 + strSz + typeDefOrRefSz; // Event
        case 0x15: return simpleIdxSz(0x02) + simpleIdxSz(0x17); // PropertyMap
        case 0x17: return 2 + strSz + blobSz; // Property
        case 0x18: return 2 + simpleIdxSz(0x06) + hasSemanticsSz; // MethodSemantics
        case 0x19: return simpleIdxSz(0x02) + methodDefOrRefSz * 2; // MethodImpl
        case 0x1a: return strSz; // ModuleRef
        case 0x1b: return blobSz; // TypeSpec
        case 0x1c: return 2 + memberForwardedSz + strSz + simpleIdxSz(0x1a); // ImplMap (P/Invoke!)
        case 0x1d: return 4 + simpleIdxSz(0x04); // FieldRVA
        case 0x20: return 4 + 8 + 4 + blobSz + strSz * 2; // Assembly
        case 0x23: return 8 + 4 + blobSz + strSz * 2 + blobSz; // AssemblyRef
        case 0x26: return 4 + strSz + blobSz; // File
        case 0x27: return 4 + 4 + strSz * 2 + implementationSz; // ExportedType
        case 0x28: return 4 + 4 + strSz + implementationSz; // ManifestResource
        case 0x29: return simpleIdxSz(0x02) * 2; // NestedClass
        case 0x2a: return 4 + typeOrMethodDefSz + strSz; // GenericParam
        case 0x2b: return methodDefOrRefSz + blobSz; // MethodSpec
        case 0x2c: return simpleIdxSz(0x2a) + typeDefOrRefSz; // GenericParamConstraint
        default: return null;
      }
    };

    const tableOffsets = new Map<number, number>();
    let walk = tblCursor;
    let stoppedEarly = false;
    for (let t = 0; t < 64; t++) {
      if ((validMask & (1n << BigInt(t))) === 0n) continue;
      const sz = rowSize(t);
      if (sz === null) {
        limitations.push(`ECMA-335 table walk stopped at unknown table 0x${t.toString(16)}.`);
        stoppedEarly = true;
        break;
      }
      tableOffsets.set(t, walk);
      walk += rowCounts[t] * sz;
      if (walk > buf.length) {
        limitations.push(`ECMA-335 table 0x${t.toString(16)} exceeds file bounds.`);
        stoppedEarly = true;
        break;
      }
    }

    // TypeRef (0x01)
    const typeRefOff = tableOffsets.get(0x01);
    if (typeRefOff !== undefined) {
      const sz = rowSize(0x01)!;
      for (let i = 0; i < Math.min(rowCounts[0x01], 2_000); i++) {
        const rOff = typeRefOff + i * sz;
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + resolutionScopeSz, strWide));
        const ns = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + resolutionScopeSz + strSz, strWide));
        if (name) typeRefs.push(ns ? `${ns}.${name}` : name);
      }
    }

    // TypeDef (0x02)
    const typeDefOff = tableOffsets.get(0x02);
    if (typeDefOff !== undefined) {
      const sz = rowSize(0x02)!;
      for (let i = 0; i < Math.min(rowCounts[0x02], 2_000); i++) {
        const rOff = typeDefOff + i * sz;
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + 4, strWide));
        const ns = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + 4 + strSz, strWide));
        if (name) types.push({ namespace: ns, name, fullName: ns ? `${ns}.${name}` : name });
      }
    }

    // MethodDef (0x06)
    const methodDefOff = tableOffsets.get(0x06);
    if (methodDefOff !== undefined) {
      const sz = rowSize(0x06)!;
      for (let i = 0; i < Math.min(rowCounts[0x06], 2_000); i++) {
        const rOff = methodDefOff + i * sz;
        const rva = view.getUint32(rOff, true);
        const flags = view.getUint16(rOff + 6, true);
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + 8, strWide));
        if (name) methods.push({ name, rva, flags });
      }
    }

    // ModuleRef (0x1a)
    const modRefOff = tableOffsets.get(0x1a);
    if (modRefOff !== undefined) {
      const sz = rowSize(0x1a)!;
      for (let i = 0; i < Math.min(rowCounts[0x1a], 512); i++) {
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, modRefOff + i * sz, strWide));
        if (name) moduleRefs.push(name);
      }
    }

    // ImplMap / P/Invoke (0x1c)
    const implOff = tableOffsets.get(0x1c);
    if (implOff !== undefined) {
      const sz = rowSize(0x1c)!;
      for (let i = 0; i < Math.min(rowCounts[0x1c], 1_000); i++) {
        const rOff = implOff + i * sz;
        const mappingFlags = view.getUint16(rOff, true);
        const importName = getHeapString(buf, stringsOff, stringsSize, readIndex(view, rOff + 2 + memberForwardedSz, strWide));
        const modIdx = readIndex(view, rOff + 2 + memberForwardedSz + strSz, (rowCounts[0x1a] ?? 0) >= 65536);
        const moduleName = modIdx >= 1 && modIdx <= moduleRefs.length ? moduleRefs[modIdx - 1] : `modref#${modIdx}`;
        if (importName) pInvokes.push({ importName, moduleName, mappingFlags });
      }
    }

    // Assembly (0x20)
    const asmOff = tableOffsets.get(0x20);
    if (asmOff !== undefined && rowCounts[0x20] >= 1) {
      const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, asmOff + 16 + blobSz, strWide));
      if (name) assemblyName = name;
    }

    // AssemblyRef (0x23)
    const asmRefOff = tableOffsets.get(0x23);
    if (asmRefOff !== undefined) {
      const sz = rowSize(0x23)!;
      for (let i = 0; i < Math.min(rowCounts[0x23], 512); i++) {
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, asmRefOff + i * sz + 12 + blobSz, strWide));
        if (name) assemblyRefs.push(name);
      }
    }

    // ManifestResource (0x28)
    const resOff = tableOffsets.get(0x28);
    if (resOff !== undefined) {
      const sz = rowSize(0x28)!;
      for (let i = 0; i < Math.min(rowCounts[0x28], 512); i++) {
        const name = getHeapString(buf, stringsOff, stringsSize, readIndex(view, resOff + i * sz + 8, strWide));
        if (name) manifestResources.push(name);
      }
    }

    if (!stoppedEarly && methods.length === 0 && rowCounts[0x06] === 0) {
      unknowns.push('No MethodDef rows present (possible resource-only or satellite assembly).');
    }
  } else {
    limitations.push('ECMA-335 #~/#- metadata table stream not found.');
  }

  // Defensive risk scanning across TypeRefs, P/Invokes, and User Strings
  const riskIndicators: DotnetRiskIndicator[] = [];
  const seenRisk = new Set<string>();
  const addRisk = (item: DotnetRiskIndicator) => {
    const k = `${item.category}:${item.indicator}`;
    if (seenRisk.has(k) || riskIndicators.length >= 100) return;
    seenRisk.add(k);
    riskIndicators.push(item);
  };

  for (const tr of typeRefs) {
    for (const pat of RISK_PATTERNS) {
      if (pat.re.test(tr)) addRisk({ category: pat.category, indicator: tr, severity: pat.severity, source: 'type_ref' });
    }
  }
  for (const us of userStringsSample) {
    for (const pat of RISK_PATTERNS) {
      if (pat.re.test(us)) addRisk({ category: pat.category, indicator: us.slice(0, 120), severity: pat.severity, source: 'user_string' });
    }
  }
  for (const pi of pInvokes) {
    addRisk({
      category: 'native_interop',
      indicator: `${pi.moduleName}!${pi.importName}`,
      severity: 'info',
      source: 'pinvoke',
    });
  }

  if (pInvokes.length > 0) {
    unknowns.push('P/Invoke native targets are declared statically; verify exports in companion DLLs via jedi_triage_binary.');
  }
  if (manifestResources.some((r) => /\.g\.resources$/i.test(r))) {
    unknowns.push('Compiled WPF BAML resources detected inside .g.resources; full BAML decompilation requires an external worker tool.');
  }
  limitations.push('Static ECMA-335 parser only: no .NET runtime execution and no full C# decompilation (use ilspycmd worker when installed).');

  return {
    isDotnet: true,
    sha256,
    sizeBytes: buf.length,
    runtimeVersion,
    clrFlags,
    entryPointToken: `0x${entryPointToken.toString(16)}`,
    streams,
    assemblyName,
    assemblyRefs,
    moduleRefs,
    types,
    typeRefs,
    methods,
    pInvokes,
    manifestResources,
    userStringsSample,
    riskIndicators,
    limitations,
    unknowns,
  };
}
