import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzePeBinaryComplete, isPeBinary } from './peAnalyzer';

function buildCraftedPeWithHugeExportCounts(): Uint8Array {
  const buf = new Uint8Array(0x400);
  const view = new DataView(buf.buffer);

  // DOS header
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  view.setUint32(0x3c, 0x80, true); // e_lfanew = 0x80

  // PE signature
  buf[0x80] = 0x50; // 'P'
  buf[0x81] = 0x45; // 'E'
  // COFF header at 0x84
  view.setUint16(0x84, 0x014c, true); // i386
  view.setUint16(0x86, 1, true); // NumberOfSections = 1
  view.setUint16(0x94, 0xe0, true); // SizeOfOptionalHeader = 224 (PE32)

  // Optional header PE32 at 0x98
  view.setUint16(0x98, 0x010b, true); // Magic PE32
  view.setUint32(0x98 + 16, 0x1000, true); // AddressOfEntryPoint
  view.setUint32(0x98 + 28, 0x00400000, true); // ImageBase
  view.setUint32(0x98 + 32, 0x1000, true); // SectionAlignment
  view.setUint32(0x98 + 36, 0x200, true); // FileAlignment
  view.setUint32(0x98 + 56, 0x2000, true); // SizeOfImage
  view.setUint32(0x98 + 60, 0x200, true); // SizeOfHeaders
  view.setUint32(0x98 + 92, 16, true); // NumberOfRvaAndSizes

  // Export directory entry (DataDirectory[0]) at 0x98 + 96
  view.setUint32(0x98 + 96, 0x1000, true); // RVA = 0x1000
  view.setUint32(0x98 + 100, 0x40, true); // Size = 64

  // Section header ".text" at 0x98 + 0xe0 = 0x178
  const secOff = 0x178;
  buf.set([0x2e, 0x74, 0x65, 0x78, 0x74], secOff);
  view.setUint32(secOff + 8, 0x200, true); // VirtualSize
  view.setUint32(secOff + 12, 0x1000, true); // VirtualAddress
  view.setUint32(secOff + 16, 0x200, true); // SizeOfRawData
  view.setUint32(secOff + 20, 0x200, true); // PointerToRawData
  view.setUint32(secOff + 36, 0x60000020, true); // CODE | EXECUTE | READ

  // Export directory at file offset 0x200 (RVA 0x1000)
  view.setUint32(0x200 + 16, 1, true); // OrdinalBase
  view.setUint32(0x200 + 20, 0xffffffff, true); // Forged NumberOfFunctions
  view.setUint32(0x200 + 24, 0xffffffff, true); // Forged NumberOfNames
  view.setUint32(0x200 + 28, 0x1030, true); // AddressOfFunctions RVA
  view.setUint32(0x200 + 32, 0x1040, true); // AddressOfNames RVA
  view.setUint32(0x200 + 36, 0x1050, true); // AddressOfNameOrdinals RVA

  return buf;
}

test('analyzePeBinaryComplete bounds forged export table counts cleanly', () => {
  const bytes = buildCraftedPeWithHugeExportCounts();
  assert.equal(isPeBinary(bytes), true);

  const started = Date.now();
  const result = analyzePeBinaryComplete(bytes, 'crafted_exports.dll');
  const elapsedMs = Date.now() - started;

  assert.ok(elapsedMs < 2000, `Expected bounded parse < 2000ms, took ${elapsedMs}ms`);
  assert.ok(result.project.nodes.length >= 1);
});
