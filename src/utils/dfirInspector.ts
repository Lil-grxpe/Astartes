/**
 * Pure TypeScript static DFIR & Linux/Windows package/binary metadata inspector.
 * Zero target execution, zero external runtime dependencies.
 * Inspired by morluto/rea v7.1.0 (evtx, prefetch, lnk, go, rust, deb readers).
 */
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export type DfirArtifactKind =
  | 'windows_evtx'
  | 'windows_prefetch'
  | 'windows_lnk'
  | 'debian_deb'
  | 'go_binary'
  | 'rust_binary'
  | 'unknown';

export interface DfirInspection {
  kind: DfirArtifactKind;
  platform: 'windows' | 'linux' | 'unknown';
  sha256: string;
  sizeBytes: number;
  summary: string;
  details: Record<string, unknown>;
  limitations: string[];
  unknowns: string[];
}

const EVTX_MAGIC = Buffer.from('ElfFile\0', 'ascii');
const EVTX_CHUNK_MAGIC = Buffer.from('ElfChnk\0', 'ascii');
const DEB_MAGIC = Buffer.from('!<arch>\n', 'ascii');
const GO_BUILDINFO_MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');
const LNK_HEADER_SIZE = 0x4c;
const LNK_CLSID = Buffer.from([
  0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
  0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
]);

function filetimeToIso(ft: bigint): string | null {
  if (ft <= 0n) return null;
  // Windows FILETIME: 100ns ticks since 1601-01-01
  const unixMs = Number((ft - 116444736000000000n) / 10000n);
  if (!Number.isFinite(unixMs) || unixMs < -8640000000000000 || unixMs > 8640000000000000) return null;
  try {
    return new Date(unixMs).toISOString();
  } catch {
    return null;
  }
}

function extractEvtxPayloadHints(slice: Buffer): string[] {
  const out: string[] = [];
  // Printable UTF-16LE runs (Windows EventLog provider/channel/data strings are commonly UTF-16LE)
  let run = '';
  for (let i = 0; i + 1 < slice.length && out.length < 16; i += 2) {
    const ch = slice.readUInt16LE(i);
    if (ch >= 0x20 && ch <= 0x7e) {
      run += String.fromCharCode(ch);
    } else {
      if (run.length >= 6 && run.length <= 96 && /[A-Za-z]/.test(run)) out.push(run.trim());
      run = '';
    }
  }
  if (run.length >= 6 && run.length <= 96 && /[A-Za-z]/.test(run) && out.length < 16) out.push(run.trim());

  // Printable ASCII runs (XML tags, EventID/Provider markers, command paths)
  if (out.length < 16) {
    const ascii = slice.toString('latin1').match(/[A-Za-z0-9_\\/:.\-]{6,96}/g) ?? [];
    for (const token of ascii) {
      if (/[A-Za-z]{2}/.test(token)) out.push(token);
      if (out.length >= 20) break;
    }
  }
  return Array.from(new Set(out)).slice(0, 12);
}

export function inspectEvtx(buf: Uint8Array): DfirInspection {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  const firstChunk = buf.length >= 16 ? Number(view.getBigUint64(8, true)) : 0;
  const lastChunk = buf.length >= 24 ? Number(view.getBigUint64(16, true)) : 0;
  const nextRecordId = buf.length >= 32 ? view.getBigUint64(24, true).toString() : '0';
  const minorVersion = buf.length >= 38 ? view.getUint16(36, true) : 0;
  const majorVersion = buf.length >= 40 ? view.getUint16(38, true) : 0;
  const headerSize = buf.length >= 42 ? view.getUint16(40, true) : 4096;
  const chunkCount = buf.length >= 44 ? view.getUint16(42, true) : 0;
  const fileFlags = buf.length >= 124 ? view.getUint32(120, true) : 0;

  const chunks: Array<{
    offset: number;
    firstEventRecordId: string;
    lastEventRecordId: string;
    recordCount: number;
    earliestEventAt: string | null;
    latestEventAt: string | null;
  }> = [];
  const sampleRecords: Array<{
    eventRecordId: string;
    timestamp: string | null;
    sizeBytes: number;
    stringHints: string[];
  }> = [];
  const base = Math.max(4096, headerSize);
  let totalRecords = 0;
  let globalMinFt: bigint | null = null;
  let globalMaxFt: bigint | null = null;
  for (let off = base; off + 512 <= buf.length && chunks.length < 256; off += 65536) {
    if (!b.subarray(off, off + 8).equals(EVTX_CHUNK_MAGIC)) continue;
    const firstId = view.getBigUint64(off + 8, true);
    const lastId = view.getBigUint64(off + 16, true);
    const freeSpaceOff = Math.min(65536, view.getUint32(off + 48, true));

    // Walk BinXML event record headers (magic 0x00002a2a)
    let recOff = off + 512;
    const chunkEnd = off + Math.max(512, freeSpaceOff);
    let recCount = 0;
    let chunkMinFt: bigint | null = null;
    let chunkMaxFt: bigint | null = null;
    while (recOff + 24 <= chunkEnd && recOff + 24 <= buf.length && recCount < 10_000) {
      if (view.getUint32(recOff, true) !== 0x00002a2a) break;
      const recSize = view.getUint32(recOff + 4, true);
      if (recSize < 24 || recOff + recSize > buf.length) break;
      const eventRecordId = view.getBigUint64(recOff + 8, true);
      const filetime = view.getBigUint64(recOff + 16, true);
      const iso = filetimeToIso(filetime);
      if (iso) {
        if (chunkMinFt === null || filetime < chunkMinFt) chunkMinFt = filetime;
        if (chunkMaxFt === null || filetime > chunkMaxFt) chunkMaxFt = filetime;
        if (globalMinFt === null || filetime < globalMinFt) globalMinFt = filetime;
        if (globalMaxFt === null || filetime > globalMaxFt) globalMaxFt = filetime;
      }
      if (sampleRecords.length < 25) {
        const payloadEnd = Math.min(recOff + recSize - 4, recOff + 24 + 4096, buf.length);
        const stringHints = payloadEnd > recOff + 24 ? extractEvtxPayloadHints(b.subarray(recOff + 24, payloadEnd)) : [];
        sampleRecords.push({
          eventRecordId: eventRecordId.toString(),
          timestamp: iso,
          sizeBytes: recSize,
          stringHints,
        });
      }
      recCount++;
      recOff += recSize;
    }
    totalRecords += recCount;
    chunks.push({
      offset: off,
      firstEventRecordId: firstId.toString(),
      lastEventRecordId: lastId.toString(),
      recordCount: recCount,
      earliestEventAt: chunkMinFt !== null ? filetimeToIso(chunkMinFt) : null,
      latestEventAt: chunkMaxFt !== null ? filetimeToIso(chunkMaxFt) : null,
    });
  }

  return {
    kind: 'windows_evtx',
    platform: 'windows',
    sha256,
    sizeBytes: buf.length,
    summary: `EVTX v${majorVersion}.${minorVersion}: ${chunks.length} chunk(s) validés, ${totalRecords} enregistrement(s) parcourus.`,
    details: {
      majorVersion,
      minorVersion,
      declaredChunkCount: chunkCount,
      firstChunk,
      lastChunk,
      nextRecordId,
      dirty: (fileFlags & 1) !== 0,
      full: (fileFlags & 2) !== 0,
      earliestEventAt: globalMinFt !== null ? filetimeToIso(globalMinFt) : null,
      latestEventAt: globalMaxFt !== null ? filetimeToIso(globalMaxFt) : null,
      chunks,
      sampleRecords,
      totalRecordsParsed: totalRecords,
    },
    limitations: ['Static chunk/record header, FILETIME, and heuristic UTF-16LE/ASCII hint extraction; full BinXML template rendering is not yet implemented.'],
    unknowns: chunks.length < chunkCount ? [`Only ${chunks.length}/${chunkCount} declared chunks were inspected (capped or truncated).`] : [],
  };
}

export function inspectWindowsPrefetch(buf: Uint8Array): DfirInspection {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  // Windows 10/11 compressed prefetch starts with 'MAM\x04'
  if (b.subarray(0, 3).toString('ascii') === 'MAM') {
    const uncompressedSize = buf.length >= 8 ? view.getUint32(4, true) : 0;
    return {
      kind: 'windows_prefetch',
      platform: 'windows',
      sha256,
      sizeBytes: buf.length,
      summary: `Prefetch compressé MAM (version byte 0x${(buf[3] ?? 0).toString(16)}, taille décompressée déclarée ${uncompressedSize} o).`,
      details: { compressed: true, formatByte: buf[3] ?? 0, declaredUncompressedSize: uncompressedSize },
      limitations: ['Windows XPRESS Huffman (MAM) decompression requires an external decoder; header metadata only.'],
      unknowns: ['Executable name, run count, and referenced paths inside compressed payload were not decoded.'],
    };
  }

  const version = buf.length >= 4 ? view.getUint32(0, true) : 0;
  const sig = buf.length >= 8 ? b.subarray(4, 8).toString('ascii') : '';
  const exeName = buf.length >= 76 ? b.subarray(16, 76).toString('utf16le').split('\0')[0] : '';
  const pfHash = buf.length >= 80 ? `0x${view.getUint32(76, true).toString(16)}` : null;

  return {
    kind: 'windows_prefetch',
    platform: 'windows',
    sha256,
    sizeBytes: buf.length,
    summary: `Prefetch SCCA v${version}: exécutable "${exeName || 'inconnu'}" (hash ${pfHash ?? 'n/a'}).`,
    details: { compressed: false, version, signature: sig, executableName: exeName, prefetchHash: pfHash },
    limitations: ['Static SCCA header parse only; file metrics & volume trace tables are not expanded yet.'],
    unknowns: [],
  };
}

export function inspectWindowsLnk(buf: Uint8Array): DfirInspection {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  const linkFlags = view.getUint32(20, true);
  const fileAttrs = view.getUint32(24, true);
  const createdAt = filetimeToIso(view.getBigUint64(28, true));
  const accessedAt = filetimeToIso(view.getBigUint64(36, true));
  const modifiedAt = filetimeToIso(view.getBigUint64(44, true));
  const fileSize = view.getUint32(52, true);
  const showCommand = view.getUint32(60, true);

  // Extract printable ASCII/UTF-16 strings as conservative target hints
  const asciiMatches = b.toString('latin1').match(/[A-Za-z0-9_\\/:.\- ]{6,160}/g) ?? [];
  const pathHints = Array.from(
    new Set(asciiMatches.filter((s) => /([A-Za-z]:\\|\.exe\b|\.ps1\b|\.cmd\b|\.bat\b|powershell|cmd\.exe|http)/i.test(s))),
  ).slice(0, 20);

  return {
    kind: 'windows_lnk',
    platform: 'windows',
    sha256,
    sizeBytes: buf.length,
    summary: `Raccourci Windows (.lnk): taille cible=${fileSize}, showCmd=${showCommand}, ${pathHints.length} indice(s) de chemin.`,
    details: {
      linkFlags: `0x${linkFlags.toString(16)}`,
      fileAttributes: `0x${fileAttrs.toString(16)}`,
      hasLinkTargetIdList: (linkFlags & 0x01) !== 0,
      hasLinkInfo: (linkFlags & 0x02) !== 0,
      hasName: (linkFlags & 0x04) !== 0,
      hasRelativePath: (linkFlags & 0x08) !== 0,
      hasWorkingDir: (linkFlags & 0x10) !== 0,
      hasArguments: (linkFlags & 0x20) !== 0,
      isUnicode: (linkFlags & 0x80) !== 0,
      createdAt,
      accessedAt,
      modifiedAt,
      targetFileSize: fileSize,
      showCommand,
      pathHints,
    },
    limitations: ['Static MS-SHLLINK header + heuristic string hints; full ExtraDataBlock parsing not yet implemented.'],
    unknowns: pathHints.length === 0 ? ['No obvious ASCII path hints found (may use UTF-16LE encoded arguments).'] : [],
  };
}

export function inspectDebPackage(buf: Uint8Array): DfirInspection {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  const members: Array<{ name: string; size: number; offset: number }> = [];
  let cursor = 8; // skip "!<arch>\n"
  while (cursor + 60 <= buf.length && members.length < 64) {
    const name = b.subarray(cursor, cursor + 16).toString('ascii').trim().replace(/\/$/, '');
    const sizeText = b.subarray(cursor + 48, cursor + 58).toString('ascii').trim();
    const size = Number(sizeText);
    const fmag = b.subarray(cursor + 58, cursor + 60).toString('ascii');
    if (fmag !== '`\n' || !Number.isFinite(size) || size < 0) break;
    members.push({ name, size, offset: cursor + 60 });
    cursor += 60 + size + (size % 2);
  }

  let debianBinaryVersion: string | null = null;
  const debMember = members.find((m) => m.name === 'debian-binary');
  if (debMember && debMember.offset + debMember.size <= buf.length) {
    debianBinaryVersion = b.subarray(debMember.offset, debMember.offset + Math.min(32, debMember.size)).toString('ascii').trim();
  }

  const controlMember = members.find((m) => m.name.startsWith('control.tar'));
  const dataMember = members.find((m) => m.name.startsWith('data.tar'));

  return {
    kind: 'debian_deb',
    platform: 'linux',
    sha256,
    sizeBytes: buf.length,
    summary: `Paquet Debian .deb (format ${debianBinaryVersion ?? '?'}): ${members.length} membre(s) ar (${members.map((m) => m.name).join(', ')}).`,
    details: {
      debianBinaryVersion,
      members,
      hasControlArchive: Boolean(controlMember),
      hasDataArchive: Boolean(dataMember),
      hasSignatureMember: members.some((m) => m.name.startsWith('_gpg')),
    },
    limitations: ['Static ar container inspection only; control.tar/data.tar contents and maintainer scripts require tar/xz/zstd extraction.'],
    unknowns: ['Maintainer scripts (preinst/postinst/prerm/postrm) inside control.tar were not unpacked.'],
  };
}

function inspectGoBuildInfo(buf: Uint8Array): DfirInspection | null {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const idx = b.indexOf(GO_BUILDINFO_MAGIC);
  if (idx < 0 || idx + 32 > b.length) return null;
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  const ptrSize = b[idx + 14];
  const flags = b[idx + 15];
  const isInline = (flags & 0x02) !== 0;

  let goVersion: string | null = null;
  let modText = '';
  if (isInline && idx + 32 <= b.length) {
    let pos = idx + 32;
    const readUvarint = (): number => {
      let val = 0;
      let shift = 0;
      while (pos < b.length && shift < 28) {
        const byte = b[pos++];
        val |= (byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) break;
        shift += 7;
      }
      return val;
    };
    const verLen = Math.min(256, readUvarint());
    if (verLen > 0 && pos + verLen <= b.length) {
      goVersion = b.subarray(pos, pos + verLen).toString('utf8');
      pos += verLen;
    }
    const modLen = Math.min(262_144, readUvarint());
    if (modLen > 0 && pos + modLen <= b.length) {
      modText = b.subarray(pos, pos + modLen).toString('utf8');
    }
  } else {
    // Fallback conservative string match for Go version
    const m = b.subarray(0, Math.min(b.length, 4 * 1024 * 1024)).toString('latin1').match(/go1\.\d+(?:\.\d+)?/);
    goVersion = m ? m[0] : null;
  }

  const lines = modText.split('\n').map((l) => l.trim()).filter(Boolean);
  const deps = lines.filter((l) => l.startsWith('dep\t')).slice(0, 100);
  const pathLine = lines.find((l) => l.startsWith('path\t'))?.split('\t')[1] ?? null;

  return {
    kind: 'go_binary',
    platform: 'linux',
    sha256,
    sizeBytes: buf.length,
    summary: `Binaire Go (${goVersion ?? 'version inconnue'}, ptr=${ptrSize || '?'}o): ${deps.length} dépendance(s) modulaire(s) extraites.`,
    details: {
      goVersion,
      ptrSize,
      inlineEncoding: isInline,
      modulePath: pathLine,
      dependencyCount: deps.length,
      dependenciesPreview: deps.slice(0, 30),
    },
    limitations: ['Static Go buildinfo extraction only; does not parse pclntab function tables (use Ghidra/objdump for symbols).'],
    unknowns: !isInline ? ['Pointer-referenced Go buildinfo requires virtual-address mapping; inline fallback used.'] : [],
  };
}

function inspectRustBinary(buf: Uint8Array): DfirInspection | null {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const rustcMatch = b.subarray(0, Math.min(b.length, 8 * 1024 * 1024)).toString('latin1').match(/rustc\/([0-9a-f]{7,40})/);
  const depHint = b.indexOf(Buffer.from('.dep-v0', 'ascii'));
  if (!rustcMatch && depHint < 0) return null;

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  // Check for zlib-compressed cargo-auditable JSON near end if present
  let auditablePackages: Array<{ name: string; version: string }> = [];
  if (depHint >= 0) {
    for (let probe = depHint; probe < Math.min(b.length - 8, depHint + 65536); probe++) {
      if (b[probe] === 0x78 && (b[probe + 1] === 0x9c || b[probe + 1] === 0xda || b[probe + 1] === 0x01)) {
        try {
          const out = zlib.inflateSync(b.subarray(probe, Math.min(b.length, probe + 512_000)), { maxOutputLength: 2 * 1024 * 1024 });
          const parsed = JSON.parse(out.toString('utf8')) as { packages?: Array<{ name?: string; version?: string }> };
          if (Array.isArray(parsed.packages)) {
            auditablePackages = parsed.packages
              .filter((p) => typeof p.name === 'string')
              .map((p) => ({ name: String(p.name), version: String(p.version ?? '') }))
              .slice(0, 200);
            break;
          }
        } catch {
          // continue scanning candidate zlib headers
        }
      }
    }
  }

  return {
    kind: 'rust_binary',
    platform: 'linux',
    sha256,
    sizeBytes: buf.length,
    summary: `Binaire Rust (rustc ${rustcMatch?.[1]?.slice(0, 12) ?? 'inconnu'}): ${auditablePackages.length} crate(s) auditables extraites.`,
    details: {
      rustcCommit: rustcMatch?.[1] ?? null,
      hasDepV0Marker: depHint >= 0,
      auditablePackages,
    },
    limitations: ['Static Rust metadata scan only; crates list is available only when compiled with cargo-auditable (.dep-v0).'],
    unknowns: auditablePackages.length === 0 ? ['No decodable cargo-auditable JSON payload found.'] : [],
  };
}

export function inspectDfirArtifact(bytes: Uint8Array): DfirInspection {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);

  if (buf.length >= 8 && b.subarray(0, 8).equals(EVTX_MAGIC)) return inspectEvtx(buf);
  if (buf.length >= 8 && (b.subarray(4, 8).toString('ascii') === 'SCCA' || b.subarray(0, 3).toString('ascii') === 'MAM')) {
    return inspectWindowsPrefetch(buf);
  }
  if (buf.length >= LNK_HEADER_SIZE && buf[0] === 0x4c && buf[1] === 0 && buf[2] === 0 && buf[3] === 0 && b.subarray(4, 20).equals(LNK_CLSID)) {
    return inspectWindowsLnk(buf);
  }
  if (buf.length >= 8 && b.subarray(0, 8).equals(DEB_MAGIC)) return inspectDebPackage(buf);

  const goInfo = inspectGoBuildInfo(buf);
  if (goInfo) return goInfo;

  const rustInfo = inspectRustBinary(buf);
  if (rustInfo) return rustInfo;

  return {
    kind: 'unknown',
    platform: 'unknown',
    sha256: crypto.createHash('sha256').update(buf).digest('hex'),
    sizeBytes: buf.length,
    summary: 'Format DFIR / binaire Go-Rust non reconnu par les lecteurs statiques intégrés.',
    details: {},
    limitations: ['Supported static formats: EVTX, Prefetch (.pf), LNK, Debian (.deb), Go buildinfo, Rust cargo-auditable.'],
    unknowns: ['Target may be another format (use jedi_triage_binary, jedi_inspect_dotnet, or jedi_inspect_android).'],
  };
}
