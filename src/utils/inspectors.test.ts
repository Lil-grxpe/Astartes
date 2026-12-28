import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectAndroidPackage } from './androidInspector.ts';
import { inspectDotnetAssembly } from './dotnetInspector.ts';
import { inspectPeDeep } from './peDeepInspector.ts';

function buildMinimalZip(files: Array<{ name: string; data: Buffer }>, trailingBeforeCd?: Buffer): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.name, 'utf8');
    const local = Buffer.alloc(30 + nameBuf.length + f.data.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version
    local.writeUInt32LE(f.data.length, 18);
    local.writeUInt32LE(f.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    f.data.copy(local, 30 + nameBuf.length);
    localParts.push(local);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt32LE(f.data.length, 20);
    cd.writeUInt32LE(f.data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);
    cdParts.push(cd);

    offset += local.length;
  }

  const extraBlock = trailingBeforeCd ?? Buffer.alloc(0);
  const cdOffset = offset + extraBlock.length;
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  return Buffer.concat([...localParts, extraBlock, cdBuf, eocd]);
}

function buildApkSigBlockV2(): Buffer {
  // pair = uint64 len + uint32 id + 4 bytes dummy
  const pair = Buffer.alloc(16);
  pair.writeBigUInt64LE(8n, 0);
  pair.writeUInt32LE(0x7109871a, 8);
  const blockSize = BigInt(pair.length + 8 + 16); // pair + size footer + magic
  const header = Buffer.alloc(8);
  header.writeBigUInt64LE(blockSize, 0);
  const footer = Buffer.alloc(24);
  footer.writeBigUInt64LE(blockSize, 0);
  Buffer.from('APK Sig Block 42', 'ascii').copy(footer, 8);
  return Buffer.concat([header, pair, footer]);
}

function buildMinimalAxmlManifest(): Buffer {
  const strings = [
    'manifest',
    'package',
    'com.example.audit',
    'application',
    'debuggable',
    'uses-permission',
    'name',
    'android.permission.INTERNET',
    'activity',
    'exported',
    'com.example.audit.MainActivity',
  ];
  // UTF-8 string pool entries
  const strEntries: Buffer[] = [];
  const offsets: number[] = [];
  let cursor = 0;
  for (const s of strings) {
    offsets.push(cursor);
    const sb = Buffer.from(s, 'utf8');
    const entry = Buffer.alloc(2 + sb.length + 1);
    entry[0] = s.length;
    entry[1] = sb.length;
    sb.copy(entry, 2);
    strEntries.push(entry);
    cursor += entry.length;
  }
  const spData = Buffer.concat(strEntries);
  const spHeaderSize = 28;
  const stringsStart = spHeaderSize + strings.length * 4;
  const spSize = stringsStart + spData.length;
  const sp = Buffer.alloc(spSize);
  sp.writeUInt16LE(0x0001, 0);
  sp.writeUInt16LE(spHeaderSize, 2);
  sp.writeUInt32LE(spSize, 4);
  sp.writeUInt32LE(strings.length, 8);
  sp.writeUInt32LE(0x100, 16); // UTF-8
  sp.writeUInt32LE(stringsStart, 20);
  offsets.forEach((off, i) => sp.writeUInt32LE(off, spHeaderSize + i * 4));
  spData.copy(sp, stringsStart);

  const startElem = (nameIdx: number, attrs: Array<{ nameIdx: number; valIdx?: number; boolVal?: boolean }>): Buffer => {
    const chunk = Buffer.alloc(36 + attrs.length * 20);
    chunk.writeUInt16LE(0x0102, 0);
    chunk.writeUInt16LE(16, 2);
    chunk.writeUInt32LE(chunk.length, 4);
    chunk.writeUInt32LE(0xffffffff, 16); // ns
    chunk.writeUInt32LE(nameIdx, 20);
    chunk.writeUInt16LE(20, 24); // attrStart
    chunk.writeUInt16LE(20, 26); // attrSize
    chunk.writeUInt16LE(attrs.length, 28);
    attrs.forEach((a, i) => {
      const o = 36 + i * 20;
      chunk.writeUInt32LE(0xffffffff, o);
      chunk.writeUInt32LE(a.nameIdx, o + 4);
      if (a.boolVal !== undefined) {
        chunk.writeUInt32LE(0xffffffff, o + 8);
        chunk[o + 15] = 0x12; // TYPE_INT_BOOLEAN
        chunk.writeUInt32LE(a.boolVal ? 0xffffffff : 0, o + 16);
      } else {
        chunk.writeUInt32LE(a.valIdx ?? 0, o + 8);
        chunk[o + 15] = 0x03; // TYPE_STRING
        chunk.writeUInt32LE(a.valIdx ?? 0, o + 16);
      }
    });
    return chunk;
  };

  const body = Buffer.concat([
    sp,
    startElem(0, [{ nameIdx: 1, valIdx: 2 }]),
    startElem(5, [{ nameIdx: 6, valIdx: 7 }]),
    startElem(3, [{ nameIdx: 4, boolVal: true }]),
    startElem(8, [{ nameIdx: 6, valIdx: 10 }, { nameIdx: 9, boolVal: true }]),
  ]);
  const doc = Buffer.alloc(8 + body.length);
  doc.writeUInt16LE(0x0003, 0);
  doc.writeUInt16LE(8, 2);
  doc.writeUInt32LE(doc.length, 4);
  body.copy(doc, 8);
  return doc;
}

function buildMinimalPe32PlusWithClrAndCert(): Buffer {
  const buf = Buffer.alloc(0x800);
  buf[0] = 0x4d; buf[1] = 0x5a; // MZ
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew
  buf.writeUInt32LE(0x00004550, 0x80); // PE\0\0
  buf.writeUInt16LE(0x8664, 0x84); // x86-64
  buf.writeUInt16LE(1, 0x86); // 1 section
  buf.writeUInt16LE(240, 0x94); // SizeOfOptionalHeader
  const opt = 0x98;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeBigUInt64LE(0x140000000n, opt + 24);
  buf.writeUInt16LE(0x4160, opt + 70); // ASLR + HighEntropy + NX + CFG
  buf.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes
  // Security dir (index 4) at file offset 0x600, length 24
  buf.writeUInt32LE(0x600, opt + 112 + 4 * 8);
  buf.writeUInt32LE(24, opt + 112 + 4 * 8 + 4);
  buf.writeUInt32LE(24, 0x600); // WIN_CERTIFICATE.dwLength
  buf.writeUInt16LE(0x0200, 0x604); // revision
  buf.writeUInt16LE(0x0002, 0x606); // PKCS_SIGNED_DATA
  // CLR dir (index 14) -> RVA 0x1000, size 72
  buf.writeUInt32LE(0x1000, opt + 112 + 14 * 8);
  buf.writeUInt32LE(72, opt + 112 + 14 * 8 + 4);

  // Section .text: VA 0x1000, RawPtr 0x300, RawSize 0x300
  const sec = opt + 240;
  buf.write('.text', sec, 'ascii');
  buf.writeUInt32LE(0x300, sec + 8);
  buf.writeUInt32LE(0x1000, sec + 12);
  buf.writeUInt32LE(0x300, sec + 16);
  buf.writeUInt32LE(0x300, sec + 20);

  // CLR header at 0x300 (RVA 0x1000) -> metadata at RVA 0x1080 (offset 0x380)
  buf.writeUInt32LE(72, 0x300);
  buf.writeUInt32LE(0x1080, 0x308);
  buf.writeUInt32LE(0x100, 0x30c);

  // Minimal BSJB metadata root at 0x380
  buf.writeUInt32LE(0x424a5342, 0x380); // BSJB
  buf.writeUInt32LE(12, 0x38c); // version length
  buf.write('v4.0.30319\0\0', 0x390, 'ascii');
  buf.writeUInt16LE(0, 0x39c); // flags
  buf.writeUInt16LE(2, 0x39e); // 2 streams: #Strings, #US
  // Stream 1: #Strings at relative offset 0x40, size 0x40
  buf.writeUInt32LE(0x40, 0x3a0);
  buf.writeUInt32LE(0x40, 0x3a4);
  buf.write('#Strings\0\0\0\0', 0x3a8, 'ascii');
  // Stream 2: #US at relative offset 0x80, size 0x40
  buf.writeUInt32LE(0x80, 0x3b4);
  buf.writeUInt32LE(0x40, 0x3b8);
  buf.write('#US\0', 0x3bc, 'ascii');
  // Put a UTF-16LE user string containing BinaryFormatter inside #US (0x400)
  const usStr = Buffer.from('BinaryFormatter', 'utf16le');
  buf[0x401] = usStr.length + 1;
  usStr.copy(buf, 0x402);

  return buf;
}

test('inspectPeDeep parses PE32+, mitigations, CLR presence, and WIN_CERTIFICATE', () => {
  const pe = inspectPeDeep(buildMinimalPe32PlusWithClrAndCert());
  assert.equal(pe.format, 'PE32+');
  assert.equal(pe.machineLabel, 'x86-64');
  assert.equal(pe.hasClrHeader, true);
  assert.equal(pe.mitigations.aslr, true);
  assert.equal(pe.mitigations.cfg, true);
  assert.equal(pe.certificates.length, 1);
  assert.equal(pe.certificates[0].certificateTypeLabel, 'PKCS_SIGNED_DATA');
  assert.equal(pe.overlaySize, 0x800 - 0x600);
});

test('inspectDotnetAssembly parses BSJB header, streams, and risk strings', () => {
  const dn = inspectDotnetAssembly(buildMinimalPe32PlusWithClrAndCert());
  assert.equal(dn.isDotnet, true);
  assert.equal(dn.runtimeVersion, 'v4.0.30319');
  assert.equal(dn.streams.length, 2);
  assert.ok(dn.riskIndicators.some((r) => r.category === 'deserialization'));
});

test('inspectAndroidPackage parses binary AXML, v2 signature block, stack, and .so inventory', () => {
  const apk = buildMinimalZip(
    [
      { name: 'AndroidManifest.xml', data: buildMinimalAxmlManifest() },
      { name: 'classes.dex', data: Buffer.from('dex\n035\0') },
      { name: 'lib/arm64-v8a/libapp.so', data: Buffer.from('\x7fELF') },
      { name: 'lib/arm64-v8a/libnative.so', data: Buffer.from('\x7fELF') },
    ],
    buildApkSigBlockV2(),
  );
  const res = inspectAndroidPackage(apk);
  assert.equal(res.format, 'APK');
  assert.equal(res.manifest.parsed, true);
  assert.equal(res.manifest.packageName, 'com.example.audit');
  assert.equal(res.manifest.debuggable, true);
  assert.deepEqual(res.manifest.permissions, ['android.permission.INTERNET']);
  assert.equal(res.manifest.exportedComponents.length, 1);
  assert.deepEqual(res.signatures.schemesDetected, ['v2']);
  assert.equal(res.nativeLibraries.length, 2);
  assert.ok(res.detectedStacks.includes('Flutter/Dart AOT'));
  assert.ok(res.riskFindings.some((f) => f.id === 'AND-DEBUGGABLE'));
  assert.ok(res.riskFindings.some((f) => f.id === 'AND-EXPORTED-NO-PERM'));
});
