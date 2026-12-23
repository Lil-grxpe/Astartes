import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeUniversalBinaryToProject,
  detectUniversalBinaryKind,
} from './universalBinaryCartographer.ts';

function buildMinimalWasm(): Uint8Array {
  // \0asm version 1 + Type section (1) + Export section (7)
  // Export 1 function named "parse_hdr" (9 bytes)
  const name = new TextEncoder().encode('parse_hdr');
  const exportPayload = [1, name.length, ...name, 0x00, 0x00];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, // magic
    0x01, 0x00, 0x00, 0x00, // version 1
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section: 1 func () -> ()
    0x03, 0x02, 0x01, 0x00, // Function section: 1 func of type 0
    0x07, exportPayload.length, ...exportPayload, // Export section
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // Code section: 1 empty function body (0 locals + end)
  ]);
}

function buildMinimalMachO64(): Uint8Array {
  const buf = new Uint8Array(128);
  const view = new DataView(buf.buffer);
  // MH_MAGIC_64 (0xFEEDFACF LE)
  view.setUint32(0, 0xfeedfacf, true);
  // CPU_TYPE_ARM64 (0x0100000C)
  view.setUint32(4, 0x0100000c, true);
  // filetype MH_EXECUTE (2)
  view.setUint32(12, 2, true);
  // ncmds = 1, sizeofcmds = 72
  view.setUint32(16, 1, true);
  view.setUint32(20, 72, true);
  // LC_SEGMENT_64 (0x19) at offset 32
  view.setUint32(32, 0x19, true);
  view.setUint32(36, 72, true);
  const segName = new TextEncoder().encode('__TEXT');
  buf.set(segName, 40);
  return buf;
}

function buildMinimalZipJar(): Uint8Array {
  // PK\x03\x04 local file header + entry name "META-INF/MANIFEST.MF"
  const fname = new TextEncoder().encode('META-INF/MANIFEST.MF');
  const buf = new Uint8Array(64 + fname.length);
  const view = new DataView(buf.buffer);
  view.setUint32(0, 0x504b0304, false); // PK\x03\x04
  view.setUint16(26, fname.length, true);
  buf.set(fname, 30);
  return buf;
}

test('universalBinaryCartographer detects and maps WASM, Mach-O, APK/JAR, and RAW firmware', () => {
  const wasm = buildMinimalWasm();
  assert.equal(detectUniversalBinaryKind(wasm, 'module.wasm'), 'WASM');
  const wasmCarto = analyzeUniversalBinaryToProject(wasm, 'module.wasm', 'a'.repeat(64));
  assert.equal(wasmCarto.kind, 'WASM');
  assert.ok(wasmCarto.project.nodes.some((n) => n.name.includes('parse_hdr')));
  assert.ok(Object.keys(wasmCarto.codeByNodeId).length >= 1);

  const macho = buildMinimalMachO64();
  assert.equal(detectUniversalBinaryKind(macho, 'daemon.macho'), 'MACHO');
  const machoCarto = analyzeUniversalBinaryToProject(macho, 'daemon.macho', 'b'.repeat(64));
  assert.equal(machoCarto.kind, 'MACHO');
  assert.ok(machoCarto.project.nodes.some((n) => n.name.includes('__TEXT')));

  const jar = buildMinimalZipJar();
  assert.equal(detectUniversalBinaryKind(jar, 'service.jar'), 'APK_JAR_DEX');
  const jarCarto = analyzeUniversalBinaryToProject(jar, 'service.jar', 'c'.repeat(64));
  assert.equal(jarCarto.kind, 'APK_JAR_DEX');
  assert.ok(jarCarto.project.nodes.length >= 1);

  const raw = new TextEncoder().encode('BOOT_VECTOR_V1\x00\x00https://firmware.internal/ota\x00');
  assert.equal(detectUniversalBinaryKind(raw, 'firmware.bin'), 'RAW_BIN');
  const rawCarto = analyzeUniversalBinaryToProject(raw, 'firmware.bin', 'd'.repeat(64));
  assert.equal(rawCarto.kind, 'RAW_BIN');
  assert.ok(rawCarto.project.nodes.length >= 1);
});
