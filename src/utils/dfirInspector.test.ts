import assert from 'node:assert/strict';
import test from 'node:test';
import zlib from 'node:zlib';
import { inspectDfirArtifact } from './dfirInspector.ts';
import { inspectMobileRuntimeArtifact } from './mobileRuntimeInspector.ts';

test('inspectDfirArtifact decodes EVTX, Prefetch, LNK, .deb, Go, and Rust metadata', () => {
  // 1) Minimal EVTX header + 1 chunk with 1 record header + timestamp + UTF-16LE provider hint
  const evtx = Buffer.alloc(4096 + 65536);
  Buffer.from('ElfFile\0', 'ascii').copy(evtx, 0);
  evtx.writeUInt16LE(1, 36); // minor
  evtx.writeUInt16LE(3, 38); // major
  evtx.writeUInt16LE(4096, 40);
  evtx.writeUInt16LE(1, 42); // chunk count
  Buffer.from('ElfChnk\0', 'ascii').copy(evtx, 4096);
  evtx.writeBigUInt64LE(42n, 4096 + 8);
  evtx.writeBigUInt64LE(42n, 4096 + 16);
  const payload = Buffer.from('Microsoft-Windows-Security-Auditing\0', 'utf16le');
  const recSize = 24 + payload.length + 4;
  evtx.writeUInt32LE(512 + recSize, 4096 + 48); // freeSpaceOff
  evtx.writeUInt32LE(0x00002a2a, 4096 + 512);
  evtx.writeUInt32LE(recSize, 4096 + 512 + 4);
  evtx.writeBigUInt64LE(42n, 4096 + 512 + 8); // eventRecordId
  // 2025-01-15T12:00:00.000Z in Windows FILETIME
  const sampleFt = BigInt(Date.parse('2025-01-15T12:00:00.000Z')) * 10000n + 116444736000000000n;
  evtx.writeBigUInt64LE(sampleFt, 4096 + 512 + 16);
  payload.copy(evtx, 4096 + 512 + 24);
  const evtxRes = inspectDfirArtifact(evtx);
  assert.equal(evtxRes.kind, 'windows_evtx');
  assert.equal(evtxRes.details.totalRecordsParsed, 1);
  assert.equal(evtxRes.details.earliestEventAt, '2025-01-15T12:00:00.000Z');
  const sampleRecs = evtxRes.details.sampleRecords as Array<{ eventRecordId: string; timestamp: string | null; stringHints: string[] }>;
  assert.equal(sampleRecs[0]?.eventRecordId, '42');
  assert.equal(sampleRecs[0]?.timestamp, '2025-01-15T12:00:00.000Z');
  assert.ok(sampleRecs[0]?.stringHints.some((h) => h.includes('Security-Auditing')));

  // 2) Minimal uncompressed Windows Prefetch (SCCA v30)
  const pf = Buffer.alloc(128);
  pf.writeUInt32LE(30, 0);
  Buffer.from('SCCA', 'ascii').copy(pf, 4);
  Buffer.from('CMD.EXE\0', 'utf16le').copy(pf, 16);
  pf.writeUInt32LE(0xdeadbeef, 76);
  const pfRes = inspectDfirArtifact(pf);
  assert.equal(pfRes.kind, 'windows_prefetch');
  assert.equal(pfRes.details.executableName, 'CMD.EXE');

  // 3) Minimal Windows LNK
  const lnk = Buffer.alloc(160);
  lnk.writeUInt32LE(0x4c, 0);
  Buffer.from([
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
  ]).copy(lnk, 4);
  lnk.writeUInt32LE(0x21, 20); // hasLinkTargetIdList + hasArguments
  Buffer.from('C:\\Windows\\System32\\cmd.exe', 'ascii').copy(lnk, 80);
  const lnkRes = inspectDfirArtifact(lnk);
  assert.equal(lnkRes.kind, 'windows_lnk');
  assert.equal(lnkRes.details.hasArguments, true);
  assert.ok((lnkRes.details.pathHints as string[]).length >= 1);

  // 4) Minimal Debian .deb archive
  const mkArMember = (name: string, content: string): Buffer => {
    const body = Buffer.from(content, 'ascii');
    const hdr = Buffer.alloc(60, 0x20);
    hdr.write(name, 0, 'ascii');
    hdr.write(String(body.length), 48, 'ascii');
    hdr.write('`\n', 58, 'ascii');
    return Buffer.concat([hdr, body, body.length % 2 === 1 ? Buffer.from('\n') : Buffer.alloc(0)]);
  };
  const deb = Buffer.concat([Buffer.from('!<arch>\n', 'ascii'), mkArMember('debian-binary', '2.0\n')]);
  const debRes = inspectDfirArtifact(deb);
  assert.equal(debRes.kind, 'debian_deb');
  assert.equal(debRes.details.debianBinaryVersion, '2.0');

  // 5) Go inline buildinfo
  const goHdr = Buffer.alloc(32);
  Buffer.from('\xff Go buildinf:', 'latin1').copy(goHdr, 0);
  goHdr[14] = 8; // ptrSize
  goHdr[15] = 0x02; // inline
  const goVer = Buffer.from('go1.23.4', 'utf8');
  const goMod = Buffer.from('path\texample.com/app\ndep\tgolang.org/x/sys\tv0.28.0\n', 'utf8');
  const goBuf = Buffer.concat([goHdr, Buffer.from([goVer.length]), goVer, Buffer.from([goMod.length]), goMod]);
  const goRes = inspectDfirArtifact(goBuf);
  assert.equal(goRes.kind, 'go_binary');
  assert.equal(goRes.details.goVersion, 'go1.23.4');
  assert.equal(goRes.details.dependencyCount, 1);

  // 6) Rust cargo-auditable payload
  const rustPayload = zlib.deflateSync(Buffer.from(JSON.stringify({ packages: [{ name: 'serde', version: '1.0.0' }] })));
  const rustBuf = Buffer.concat([Buffer.from('rustc/abcdef1234567890 .dep-v0 ', 'ascii'), rustPayload]);
  const rustRes = inspectDfirArtifact(rustBuf);
  assert.equal(rustRes.kind, 'rust_binary');
  assert.equal((rustRes.details.auditablePackages as Array<{ name: string }>)[0]?.name, 'serde');
});

test('inspectMobileRuntimeArtifact detects Unity IL2CPP metadata and Flutter Dart AOT', () => {
  const il2cpp = Buffer.alloc(300);
  il2cpp.writeUInt32LE(0xfab11baf, 0);
  il2cpp.writeInt32LE(31, 4);
  il2cpp.writeUInt32LE(256, 8);
  il2cpp.writeUInt32LE(64, 12);
  const ilRes = inspectMobileRuntimeArtifact(il2cpp);
  assert.equal(ilRes.kind, 'unity_il2cpp_metadata');
  assert.equal(ilRes.details.version, 31);
  assert.equal(ilRes.details.layoutRecognized, true);

  const flutter = Buffer.from('\x7fELF____kDartVmSnapshotData___kDartIsolateSnapshotData', 'latin1');
  const flRes = inspectMobileRuntimeArtifact(flutter);
  assert.equal(flRes.kind, 'flutter_dart_aot');
  assert.equal(flRes.details.isElf, true);
  assert.equal(flRes.details.hasVmSnapshotData, true);
  assert.equal(flRes.details.hasIsolateSnapshotData, true);
});
