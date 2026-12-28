/**
 * Pure TypeScript static inspector for Android cross-platform runtimes:
 *  - Unity IL2CPP `global-metadata.dat` (header, version, section table, counts)
 *  - Flutter / Dart AOT `libapp.so` snapshot markers
 *
 * Inspired by morluto/rea v7.1.0 src/il2cpp/ and src/flutter/.
 */
import crypto from 'node:crypto';

export interface MobileRuntimeInspection {
  kind: 'unity_il2cpp_metadata' | 'flutter_dart_aot' | 'unknown';
  sha256: string;
  sizeBytes: number;
  summary: string;
  details: Record<string, unknown>;
  limitations: string[];
  unknowns: string[];
}

const IL2CPP_MAGIC = 0xfab11baf;

export function inspectIl2cppMetadata(buf: Uint8Array): MobileRuntimeInspection | null {
  if (buf.length < 256) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (view.getUint32(0, true) !== IL2CPP_MAGIC) return null;

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const version = view.getInt32(4, true);
  const supportedVersions = new Set([24, 27, 29, 31, 39]);

  // Standard header layout: pairs of (offset: u32, size: u32) starting at byte 8
  const sections: Array<{ name: string; offset: number; size: number }> = [];
  const names = [
    'stringLiteral',
    'stringLiteralData',
    'string',
    'events',
    'properties',
    'methods',
    'parameterDefaultValues',
    'fieldDefaultValues',
    'fieldAndParameterDefaultValueData',
    'fieldMarshaledSizes',
    'parameters',
    'fields',
    'genericParameters',
    'genericParameterConstraints',
    'genericContainers',
    'nestedTypes',
    'interfaces',
    'vtableMethods',
    'interfaceOffsets',
    'typeDefinitions',
    'images',
    'assemblies',
  ];
  for (let i = 0; i < names.length; i++) {
    const off = 8 + i * 8;
    if (off + 8 > buf.length) break;
    sections.push({
      name: names[i],
      offset: view.getUint32(off, true),
      size: view.getUint32(off + 4, true),
    });
  }

  const stringLiterals = sections.find((s) => s.name === 'stringLiteral');
  const images = sections.find((s) => s.name === 'images');
  const methods = sections.find((s) => s.name === 'methods');
  const types = sections.find((s) => s.name === 'typeDefinitions');

  return {
    kind: 'unity_il2cpp_metadata',
    sha256,
    sizeBytes: buf.length,
    summary: `Unity IL2CPP global-metadata.dat v${version} (${sections.length} sections d'en-tête lues).`,
    details: {
      version,
      layoutRecognized: supportedVersions.has(version),
      stringLiteralBytes: stringLiterals?.size ?? 0,
      imagesBytes: images?.size ?? 0,
      methodsBytes: methods?.size ?? 0,
      typeDefinitionsBytes: types?.size ?? 0,
      sections,
    },
    limitations: supportedVersions.has(version)
      ? ['Header & section table decoded; full symbol/generic-instance recovery into Ghidra requires companion libil2cpp.so.']
      : [`IL2CPP metadata version ${version} is outside validated set (24, 27, 29, 31, 39); section offsets are best-effort.`],
    unknowns: ['Method virtual addresses require pairing with libil2cpp.so registration tables.'],
  };
}

export function inspectFlutterDartAot(buf: Uint8Array): MobileRuntimeInspection | null {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const vmMarker = b.indexOf(Buffer.from('_kDartVmSnapshotData', 'ascii'));
  const isoMarker = b.indexOf(Buffer.from('_kDartIsolateSnapshotData', 'ascii'));
  if (vmMarker < 0 && isoMarker < 0) return null;

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const engineHashMatch = b.subarray(0, Math.min(b.length, 4 * 1024 * 1024)).toString('latin1').match(/([0-9a-f]{32})\s+dart/i);
  const isElf = buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;

  return {
    kind: 'flutter_dart_aot',
    sha256,
    sizeBytes: buf.length,
    summary: `Snapshot Flutter/Dart AOT détecté (${isElf ? 'ELF' : 'raw'}, VM=${vmMarker >= 0}, Isolate=${isoMarker >= 0}).`,
    details: {
      isElf,
      hasVmSnapshotData: vmMarker >= 0,
      hasIsolateSnapshotData: isoMarker >= 0,
      vmSnapshotMarkerOffset: vmMarker >= 0 ? vmMarker : null,
      isolateSnapshotMarkerOffset: isoMarker >= 0 ? isoMarker : null,
      dartHashHint: engineHashMatch?.[1] ?? null,
    },
    limitations: ['Snapshot marker & ELF identification only; full Dart class/object pool recovery requires a Dart-snapshot-aware decompiler.'],
    unknowns: ['Exact Flutter/Dart SDK commit should be matched against BuildId / snapshot hash before symbol restoration.'],
  };
}

export function inspectMobileRuntimeArtifact(bytes: Uint8Array): MobileRuntimeInspection {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return (
    inspectIl2cppMetadata(buf) ??
    inspectFlutterDartAot(buf) ?? {
      kind: 'unknown',
      sha256: crypto.createHash('sha256').update(buf).digest('hex'),
      sizeBytes: buf.length,
      summary: 'Artefact runtime mobile non reconnu (ni IL2CPP global-metadata.dat ni Flutter/Dart AOT).',
      details: {},
      limitations: ['Supported runtime artifacts: Unity IL2CPP global-metadata.dat and Flutter/Dart AOT libapp.so.'],
      unknowns: [],
    }
  );
}
