import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeShannonEntropy,
  extractFunctionDisassemblySlice,
  getOrCompileBuiltinElf,
  inspectAndSliceElfBinary,
  parsePeHeadersAndImports,
} from './binaryAnalyzer.ts';
import { parseArchitectureContext } from '../src/utils/auditLogic.ts';

test('getOrCompileBuiltinElf builds a real ELF shared library for firmware-packet-parser', async () => {
  const { buffer, fileName } = await getOrCompileBuiltinElf('firmware-packet-parser');
  assert.equal(fileName, 'libfirmware_telemetry.so');
  assert.equal(buffer[0], 0x7f);
  assert.equal(buffer[1], 0x45);
  assert.equal(buffer[2], 0x4c);
  assert.equal(buffer[3], 0x46);
});

test('inspectAndSliceElfBinary extracts targeted symbol disassembly only and cross-checks JSON deps', async () => {
  const { buffer, fileName } = await getOrCompileBuiltinElf('firmware-packet-parser');
  const arch = parseArchitectureContext(
    JSON.stringify({
      nodes: [
        { id: 'parse_packet_header', kind: 'function', address: '0x1000' },
        { id: 'validate_crc32_fast', kind: 'function' },
      ],
      edges: [{ from: 'parse_packet_header', to: 'validate_crc32_fast', relation: 'crc' }],
    }),
    'parse_packet_header',
  );

  const summary = await inspectAndSliceElfBinary({
    binaryBuffer: buffer,
    fileName,
    targetSymbols: ['parse_packet_header', 'write_dma_ring'],
    architecture: arch,
  });

  assert.equal(summary.elfType, 'ET_DYN');
  assert.ok(summary.definedSymbols.some((s) => s.name === 'parse_packet_header'));
  assert.ok(summary.targetedSliceSymbols.includes('parse_packet_header'));
  assert.ok(!summary.targetedSliceSymbols.includes('unrelated_boot_banner'));
  assert.ok(!summary.targetedSliceAsm.includes('<unrelated_boot_banner>:'));
  assert.ok(summary.importedSymbols.includes('memcpy'));
  assert.ok(summary.hiddenDependencies.includes('memcpy'));
});

test('extractFunctionDisassemblySlice ignores unrelated symbols', () => {
  const fakeObjdump = `
0000000000001100 <unrelated_fn>:
    1100: ret

0000000000001200 <target_fn>:
    1200: push rbp
    1201: ret
`;
  const sliced = extractFunctionDisassemblySlice(fakeObjdump, ['target_fn']);
  assert.deepEqual(sliced.matchedSymbols, ['target_fn']);
  assert.ok(sliced.asm.includes('<target_fn>:'));
  assert.ok(!sliced.asm.includes('<unrelated_fn>:'));
});

test('computeShannonEntropy and parsePeHeadersAndImports detect x64 Windows PE and high entropy', () => {
  const highEntropy = Buffer.alloc(512);
  for (let i = 0; i < 512; i++) highEntropy[i] = i % 256;
  const ent = computeShannonEntropy(highEntropy);
  assert.ok(ent >= 7.9);

  // Minimal MZ + PE32+ (x86-64 DLL) buffer
  const pe = Buffer.alloc(128, 0);
  pe.write('MZ', 0, 'ascii');
  pe.writeUInt32LE(0x40, 0x3c);
  pe.write('PE\0\0', 0x40, 'ascii');
  pe.writeUInt16LE(0x8664, 0x44); // AMD64
  pe.writeUInt16LE(0x2000, 0x56); // IMAGE_FILE_DLL
  const parsed = parsePeHeadersAndImports(pe, 'DLL Name: KERNEL32.dll\n 0000 12 CreateFileW\n');
  assert.equal(parsed.format, 'PE32+');
  assert.equal(parsed.elfType, 'PE_DLL');
  assert.ok(parsed.importedSymbols.includes('KERNEL32.dll'));
  assert.ok(parsed.importedSymbols.includes('CreateFileW'));
});

