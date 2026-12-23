import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  ArchitectureContext,
  BinaryInspectionSummary,
  BinarySymbolInfo,
} from '../src/types/audit.ts';

const execFileAsync = promisify(execFile);

export interface BuiltinBinaryPreset {
  id: string;
  fileName: string;
  targetSymbol: string;
  cImplementation: string;
  harnessHeaderHint: string;
}

export const BUILTIN_BINARY_PRESETS: Record<string, BuiltinBinaryPreset> = {
  'firmware-packet-parser': {
    id: 'firmware-packet-parser',
    fileName: 'libfirmware_telemetry.so',
    targetSymbol: 'parse_packet_header',
    cImplementation: `#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

typedef struct {
    uint16_t magic;
    uint8_t flags;
    uint16_t payload_len;
    uint32_t checksum;
} PacketHeader;

__attribute__((noinline))
uint32_t validate_crc32_fast(const uint8_t *buf, size_t len) {
    uint32_t acc = 0x811c9dc5u;
    for (size_t i = 0; i < len; i++) {
        acc ^= buf[i];
        acc *= 16777619u;
    }
    return acc;
}

__attribute__((noinline))
int write_dma_ring(const uint8_t *payload, uint16_t len, uint8_t *out_ring, size_t ring_cap) {
    // Bug délibéré 1: pas de vérification out_ring == NULL ou len > ring_cap (débordement tas/pile)
    memcpy(out_ring, payload, len);
    return (int)len;
}

int parse_packet_header(const uint8_t *frame, size_t frame_len, uint8_t *dma_out, size_t dma_cap, PacketHeader *hdr_out) {
    // Bug délibéré 2: accès frame[0..3] avant contrôle complet de frame_len >= 9 et frame != NULL
    if (frame_len < 4) {
        return -1;
    }
    uint16_t magic = (uint16_t)((frame[0] << 8) | frame[1]);
    if (magic != 0xCAFEu) {
        return -2;
    }
    uint8_t flags = frame[2];
    // Bug délibéré 3: entier non borné (payload_len lu sur 2 octets mais dépasse frame_len - 9)
    uint16_t payload_len = (uint16_t)((frame[3] << 8) | frame[4]);
    uint32_t crc = ((uint32_t)frame[5] << 24) | ((uint32_t)frame[6] << 16) | ((uint32_t)frame[7] << 8) | frame[8];

    hdr_out->magic = magic;
    hdr_out->flags = flags;
    hdr_out->payload_len = payload_len;
    hdr_out->checksum = crc;

    if (payload_len > 0) {
        if ((flags & 0x01u) && validate_crc32_fast(frame + 9, payload_len) != crc) {
            return -3;
        }
        return write_dma_ring(frame + 9, payload_len, dma_out, dma_cap);
    }
    return 0;
}

int unrelated_boot_banner(char *buf, size_t n) {
    const char *msg = "JEDI_FW_BOOT_OK_v2";
    if (!buf || n < 20) return -1;
    memcpy(buf, msg, 19);
    return 19;
}
`,
    harnessHeaderHint:
      'int (*parse_packet_header)(const uint8_t *frame, size_t frame_len, uint8_t *dma_out, size_t dma_cap, PacketHeader *hdr_out);',
  },
};

const cachedPresetElfMap = new Map<string, Buffer>();

export async function getOrCompileBuiltinElf(presetId: string): Promise<{ buffer: Buffer; fileName: string }> {
  const preset = BUILTIN_BINARY_PRESETS[presetId];
  if (!preset) {
    throw new Error(`Preset binaire inconnu: ${presetId}`);
  }
  const existing = cachedPresetElfMap.get(presetId);
  if (existing) {
    return { buffer: existing, fileName: preset.fileName };
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-elf-preset-'));
  try {
    const srcPath = path.join(tmpDir, 'firmware.c');
    const outPath = path.join(tmpDir, preset.fileName);
    await fs.writeFile(srcPath, preset.cImplementation, 'utf8');
    await execFileAsync(
      'gcc',
      ['-shared', '-fPIC', '-O1', '-g', '-Wall', srcPath, '-o', outPath],
      { timeout: 10000 },
    );
    const buffer = await fs.readFile(outPath);
    cachedPresetElfMap.set(presetId, buffer);
    return { buffer, fileName: preset.fileName };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

async function runTool(cmd: string, args: string[]): Promise<string> {
  try {
    const { stdout } = await execFileAsync(cmd, args, {
      timeout: 6000,
      maxBuffer: 8 * 1024 * 1024,
    });
    return stdout;
  } catch (err: unknown) {
    const e = err as { stdout?: string };
    return typeof e.stdout === 'string' ? e.stdout : '';
  }
}

export function parseReadelfHeader(headerOut: string): {
  format: string;
  arch: string;
  elfType: BinaryInspectionSummary['elfType'];
} {
  const format = /ELF64/i.test(headerOut) ? 'ELF64' : /ELF32/i.test(headerOut) ? 'ELF32' : 'ELF';
  const machineMatch = headerOut.match(/Machine:\s*(.+)/i);
  const arch = machineMatch ? machineMatch[1].trim() : 'x86-64 / Linux';
  let elfType: BinaryInspectionSummary['elfType'] = 'UNKNOWN';
  if (/\bDYN\b/i.test(headerOut)) elfType = 'ET_DYN';
  else if (/\bEXEC\b/i.test(headerOut)) elfType = 'ET_EXEC';
  else if (/\bREL\b/i.test(headerOut)) elfType = 'ET_REL';
  return { format, arch, elfType };
}

export function parseReadelfSections(sectionsOut: string): Array<{ name: string; address: string; size: number }> {
  const sections: Array<{ name: string; address: string; size: number }> = [];
  for (const line of sectionsOut.split(/\r?\n/)) {
    const m = line.match(/\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)/);
    if (!m) continue;
    const name = m[1];
    if (!name.startsWith('.')) continue;
    sections.push({
      name,
      address: `0x${m[2].replace(/^0+/, '') || '0'}`,
      size: parseInt(m[3], 16) || 0,
    });
  }
  return sections.slice(0, 24);
}

export function parseReadelfSymbols(symsOut: string): {
  defined: BinarySymbolInfo[];
  imported: string[];
} {
  const defined: BinarySymbolInfo[] = [];
  const importedSet = new Set<string>();
  const seenDefined = new Set<string>();

  for (const line of symsOut.split(/\r?\n/)) {
    const m = line.match(
      /^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)/,
    );
    if (!m) continue;
    const [, addrHex, sizeStr, symType, bind, ndx, rawName] = m;
    const cleanName = rawName.split('@')[0].trim();
    if (
      !cleanName ||
      cleanName.startsWith('__') ||
      cleanName.startsWith('_ITM_') ||
      cleanName === '_init' ||
      cleanName === '_fini' ||
      cleanName === 'deregister_tm_clones' ||
      cleanName === 'register_tm_clones' ||
      cleanName === 'frame_dummy'
    ) {
      continue;
    }

    if (ndx === 'UND') {
      if (symType === 'FUNC' || symType === 'NOTYPE') {
        importedSet.add(cleanName);
      }
      continue;
    }

    if (symType === 'FUNC' && !seenDefined.has(cleanName)) {
      seenDefined.add(cleanName);
      defined.push({
        name: cleanName,
        address: `0x${addrHex.replace(/^0+/, '') || '0'}`,
        size: parseInt(sizeStr, 10) || 0,
        type: symType,
        bind,
        section: ndx,
      });
    }
  }

  return {
    defined: defined.slice(0, 120),
    imported: Array.from(importedSet).sort(),
  };
}

export function extractFunctionDisassemblySlice(
  objdumpOut: string,
  targetSymbols: string[],
  maxLines = 110,
): { asm: string; matchedSymbols: string[] } {
  const lines = objdumpOut.split(/\r?\n/);
  const wanted = targetSymbols.map((s) => s.trim().toLowerCase()).filter(Boolean);
  const matchedSymbols: string[] = [];
  const blocks: string[] = [];

  let i = 0;
  while (i < lines.length) {
    const headerMatch = lines[i].match(/^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$/);
    if (!headerMatch) {
      i++;
      continue;
    }

    const rawHeaderName = headerMatch[2];
    const isPltStub = rawHeaderName.includes('@plt');
    const symName = rawHeaderName.split('@')[0];
    const symAddr = `0x${headerMatch[1].replace(/^0+/, '') || '0'}`;
    const isTarget =
      isPltStub || wanted.length === 0
        ? false
        : wanted.some(
            (w) =>
              symName.toLowerCase() === w ||
              symName.toLowerCase().includes(w) ||
              symAddr.toLowerCase() === w,
          );

    const blockLines = [lines[i]];
    i++;
    while (i < lines.length && lines[i].trim() !== '') {
      blockLines.push(lines[i]);
      i++;
    }

    if (isTarget) {
      matchedSymbols.push(symName);
      blocks.push(blockLines.join('\n'));
    }
  }

  if (blocks.length === 0) {
    return {
      asm: lines.slice(0, Math.min(45, lines.length)).join('\n'),
      matchedSymbols: [],
    };
  }

  const joined = blocks.join('\n\n').split('\n');
  const sliced =
    joined.length > maxLines
      ? [...joined.slice(0, maxLines), `... [tronqué à ${maxLines} lignes — découpe ciblée]`].join('\n')
      : joined.join('\n');

  return { asm: sliced, matchedSymbols };
}

export function computeShannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  for (let b = 0; b < 256; b++) {
    if (counts[b] === 0) continue;
    const p = counts[b] / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

export function detectPackerHeuristic(
  sections: Array<{ name: string }>,
  entropy: number,
  rawStrings: string[],
): string | undefined {
  const secNames = sections.map((s) => s.name.toLowerCase());
  if (secNames.some((n) => n.includes('upx')) || rawStrings.some((s) => /UPX!/.test(s))) {
    return 'UPX détecté — exécuter upx -d avant slicing';
  }
  if (secNames.some((n) => n.includes('.vmp'))) {
    return 'VMProtect détecté (.vmp) — dump OEP via Qiling/Unicorn requis';
  }
  if (secNames.some((n) => n.includes('themida'))) {
    return 'Themida détecté — unpacking dynamique requis';
  }
  if (entropy >= 7.2) {
    return `Entropie élevée (${entropy} bits/o) — chiffrement ou packer probable`;
  }
  return undefined;
}

export function parsePeHeadersAndImports(buf: Buffer, objdumpPrivOut: string): {
  format: string;
  arch: string;
  elfType: BinaryInspectionSummary['elfType'];
  sections: Array<{ name: string; address: string; size: number }>;
  importedSymbols: string[];
} {
  const peOffset = buf.length >= 64 ? buf.readUInt32LE(0x3c) : 0;
  let arch = 'x86 / Windows PE';
  let format = 'PE32';
  let isDll = false;

  if (peOffset > 0 && peOffset + 24 <= buf.length && buf.subarray(peOffset, peOffset + 4).toString('ascii') === 'PE\0\0') {
    const machine = buf.readUInt16LE(peOffset + 4);
    const characteristics = buf.readUInt16LE(peOffset + 22);
    isDll = Boolean(characteristics & 0x2000);
    if (machine === 0x8664) {
      arch = 'x86-64 (Microsoft Win64)';
      format = 'PE32+';
    } else if (machine === 0x014c) {
      arch = 'x86 (i386 PE)';
      format = 'PE32';
    } else if (machine === 0xaa64) {
      arch = 'ARM64 (Windows/Mobile PE)';
      format = 'PE32+';
    }
  }

  const sections: Array<{ name: string; address: string; size: number }> = [];
  const importedSymbols = new Set<string>();

  for (const line of objdumpPrivOut.split(/\r?\n/)) {
    const dllMatch = line.match(/DLL Name:\s*(\S+)/i);
    if (dllMatch) importedSymbols.add(dllMatch[1]);
    const apiMatch = line.match(/^\s*[0-9a-fA-F]+\s+\d+\s+([A-Za-z_@?][A-Za-z0-9_@?$]+)/);
    if (apiMatch) importedSymbols.add(apiMatch[1]);
  }

  return {
    format,
    arch,
    elfType: isDll ? 'PE_DLL' : 'PE_EXE',
    sections,
    importedSymbols: Array.from(importedSymbols).slice(0, 80),
  };
}

async function readHeaderSlice(filePath: string, maxBytes = 65536): Promise<Buffer> {
  const fh = await fs.open(filePath, 'r');
  try {
    const stat = await fh.stat();
    const len = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(len);
    await fh.read(buf, 0, len, 0);
    return buf;
  } finally {
    await fh.close();
  }
}

export async function computeFileSha256AndEntropy(filePath: string): Promise<{
  sha256: string;
  sizeBytes: number;
  shannonEntropy: number;
}> {
  const { createReadStream } = await import('node:fs');
  const hash = crypto.createHash('sha256');
  const counts = new Float64Array(256);
  let sizeBytes = 0;

  await new Promise<void>((resolve, reject) => {
    const rs = createReadStream(filePath, { highWaterMark: 64 * 1024 });
    rs.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      sizeBytes += buf.length;
      hash.update(buf);
      for (let i = 0; i < buf.length; i++) {
        counts[buf[i]] += 1;
      }
    });
    rs.on('error', reject);
    rs.on('end', () => resolve());
  });

  let entropy = 0;
  if (sizeBytes > 0) {
    for (let b = 0; b < 256; b++) {
      if (counts[b] === 0) continue;
      const p = counts[b] / sizeBytes;
      entropy -= p * Math.log2(p);
    }
  }

  return {
    sha256: hash.digest('hex'),
    sizeBytes,
    shannonEntropy: Math.round(entropy * 100) / 100,
  };
}

async function extractBoundedStrings(binPath: string, limit = 24): Promise<string[]> {
  const out = await runTool('strings', ['-n', '5', binPath]);
  return out
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 5 && !s.startsWith('GCC:') && !s.startsWith('.'))
    .slice(0, limit);
}

async function disassembleTargetedElfSymbols(
  binPath: string,
  targetSymbols: string[],
  maxLines = 110,
): Promise<{ asm: string; matchedSymbols: string[] }> {
  const safeTargets = targetSymbols
    .map((s) => s.trim())
    .filter((s) => /^[a-zA-Z0-9_.$@:-]{1,120}$/.test(s))
    .slice(0, 6);

  const blocks: string[] = [];
  const matchedSymbols: string[] = [];

  for (const sym of safeTargets) {
    const symOut = await runTool('objdump', [`--disassemble=${sym}`, '--no-show-raw-insn', binPath]);
    const extracted = extractFunctionDisassemblySlice(symOut, [sym], Math.max(30, Math.floor(maxLines / Math.max(1, safeTargets.length))));
    if (extracted.matchedSymbols.length > 0 && extracted.asm.trim()) {
      matchedSymbols.push(...extracted.matchedSymbols);
      blocks.push(extracted.asm);
    }
  }

  if (blocks.length > 0) {
    const joined = blocks.join('\n\n').split('\n');
    const sliced =
      joined.length > maxLines
        ? [...joined.slice(0, maxLines), `... [tronqué à ${maxLines} lignes — découpe ciblée par symbole]`].join('\n')
        : joined.join('\n');
    return { asm: sliced, matchedSymbols: Array.from(new Set(matchedSymbols)) };
  }

  // Fallback for small binaries or stripped address matches
  const fallbackOut = await runTool('objdump', ['-d', '--no-show-raw-insn', binPath]);
  return extractFunctionDisassemblySlice(fallbackOut, targetSymbols, maxLines);
}

export async function inspectAndSliceElfBinary(params: {
  binaryBuffer?: Buffer;
  binaryPath?: string;
  artifactId?: string;
  fileName: string;
  targetSymbols: string[];
  architecture?: ArchitectureContext;
}): Promise<BinaryInspectionSummary> {
  let tmpDir: string | null = null;
  let binPath = params.binaryPath ? path.resolve(params.binaryPath) : '';

  if (!binPath) {
    if (!params.binaryBuffer || params.binaryBuffer.length === 0) {
      throw new Error('Aucun binaire (buffer ou fichier disque) fourni pour inspection.');
    }
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-bin-inspect-'));
    binPath = path.join(tmpDir, path.basename(params.fileName || 'target.bin'));
    await fs.writeFile(binPath, params.binaryBuffer);
    await fs.chmod(binPath, 0o444);
  }

  try {
    const [headerBuf, streamStats, fileSignatureRaw] = await Promise.all([
      readHeaderSlice(binPath, 65536),
      computeFileSha256AndEntropy(binPath),
      runTool('file', ['-b', binPath]),
    ]);

    const fileSignature = fileSignatureRaw.trim() || 'Binary artifact';
    const isElf =
      headerBuf.length >= 4 &&
      headerBuf[0] === 0x7f &&
      headerBuf[1] === 0x45 &&
      headerBuf[2] === 0x4c &&
      headerBuf[3] === 0x46;
    const isPe =
      headerBuf.length >= 2 &&
      headerBuf[0] === 0x4d &&
      headerBuf[1] === 0x5a;
    const isMachO =
      headerBuf.length >= 4 &&
      ((headerBuf[0] === 0xcf && headerBuf[1] === 0xfa && headerBuf[2] === 0xed && headerBuf[3] === 0xfe) ||
        (headerBuf[0] === 0xce && headerBuf[1] === 0xfa && headerBuf[2] === 0xed && headerBuf[3] === 0xfe) ||
        (headerBuf[0] === 0xca && headerBuf[1] === 0xfe && headerBuf[2] === 0xba && headerBuf[3] === 0xbe));
    const isWasm =
      headerBuf.length >= 4 &&
      headerBuf[0] === 0x00 &&
      headerBuf[1] === 0x61 &&
      headerBuf[2] === 0x73 &&
      headerBuf[3] === 0x6d;
    const isZipJarApk =
      headerBuf.length >= 4 &&
      headerBuf[0] === 0x50 &&
      headerBuf[1] === 0x4b &&
      headerBuf[2] === 0x03 &&
      headerBuf[3] === 0x04;

    const { sha256, sizeBytes, shannonEntropy } = streamStats;

    let format = 'RAW';
    let arch = 'Unknown / Generic';
    let platformLabel = 'Artefact binaire générique (inspection outil dynamique)';
    let elfType: BinaryInspectionSummary['elfType'] = 'RAW_BIN';
    let sections: Array<{ name: string; address: string; size: number }> = [];
    let defined: BinarySymbolInfo[] = [];
    let imported: string[] = [];
    let asm = '';
    let matchedSymbols: string[] = [];

    const rodataStrings = await extractBoundedStrings(binPath, 24);

    if (isElf) {
      const [headerOut, sectionsOut, symsOut] = await Promise.all([
        runTool('readelf', ['-h', binPath]),
        runTool('readelf', ['-S', '-W', binPath]),
        runTool('readelf', ['--syms', '-W', binPath]),
      ]);
      const parsedHeader = parseReadelfHeader(headerOut);
      format = parsedHeader.format;
      arch = parsedHeader.arch;
      elfType = parsedHeader.elfType;
      sections = parseReadelfSections(sectionsOut);
      const syms = parseReadelfSymbols(symsOut);
      defined = syms.defined;
      imported = syms.imported;
      platformLabel = /aarch64|arm/i.test(arch)
        ? 'Linux / Mobile ARM ELF (QEMU + harnais ABI)'
        : 'Linux ELF (Sandbox unshare + dlopen/ASan)';

      const sliceTargets =
        params.targetSymbols.length > 0
          ? params.targetSymbols
          : defined.slice(0, 2).map((s) => s.name);

      const sliced = await disassembleTargetedElfSymbols(binPath, sliceTargets, 110);
      asm = sliced.asm;
      matchedSymbols = sliced.matchedSymbols;
    } else if (isPe) {
      const [privOut, hSectionsOut] = await Promise.all([
        runTool('objdump', ['-p', binPath]),
        runTool('objdump', ['-h', binPath]),
      ]);
      const pe = parsePeHeadersAndImports(headerBuf, privOut);
      format = pe.format;
      arch = pe.arch;
      elfType = pe.elfType;
      imported = pe.importedSymbols;
      platformLabel = 'Windows PE (inspection headers/IAT + émulation/harnais)';

      for (const line of hSectionsOut.split(/\r?\n/)) {
        const m = line.match(/^\s*\d+\s+(\.\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)/);
        if (m) {
          sections.push({
            name: m[1],
            address: `0x${m[3].replace(/^0+/, '') || '0'}`,
            size: parseInt(m[2], 16) || 0,
          });
        }
      }

      const sliceTargets = params.targetSymbols.length > 0 ? params.targetSymbols : [];
      if (sizeBytes <= 8 * 1024 * 1024) {
        const peAsmOut = await runTool('objdump', ['-d', '-M', 'intel', '--no-show-raw-insn', binPath]);
        const sliced = extractFunctionDisassemblySlice(peAsmOut, sliceTargets, 110);
        asm = sliced.asm;
        matchedSymbols = sliced.matchedSymbols;
      } else {
        asm = `; Binaire PE volumineux (${(sizeBytes / (1024 * 1024)).toFixed(1)} Mo) — désassemblage complet désactivé pour protéger le contexte LLM.\n; Utilisez la recherche d'outils et les commandes ciblées par RVA/section.`;
      }
    } else if (isMachO) {
      format = 'Mach-O';
      arch = fileSignature;
      elfType = 'MACHO';
      platformLabel = 'macOS / iOS Mach-O';
      asm = `; Artefact Mach-O détecté (${fileSignature}) — ${sizeBytes} octets sur disque (lecture partielle uniquement).`;
    } else if (isWasm) {
      format = 'WebAssembly';
      arch = 'wasm32 / wasm64';
      elfType = 'WASM';
      platformLabel = 'Module WebAssembly (Node Wasm / Wasmtime)';
      asm = `; Module WebAssembly détecté (${sizeBytes} octets) — exécutable nativement en sandbox Node WebAssembly.`;
    } else if (isZipJarApk) {
      format = /\.apk$/i.test(params.fileName) ? 'Android APK' : 'JAR / ZIP Archive';
      arch = 'JVM / DEX / Multi-arch';
      elfType = 'ARCHIVE_JAR_APK';
      platformLabel = 'Archive JVM / Android APK (inspection ciblée)';
      asm = `; Archive ${format} détectée (${sizeBytes} octets) — inspection des entrées ciblées sans chargement complet.`;
    } else {
      format = 'RAW Binary';
      arch = fileSignature;
      elfType = 'RAW_BIN';
      platformLabel = `Binaire brut (${fileSignature})`;
      asm = `; Binaire générique (${fileSignature}, ${sizeBytes} octets) — seule l'empreinte et les chaînes d'en-tête sont exposées au LLM.`;
    }

    const packerSuspected = detectPackerHeuristic(sections, shannonEntropy, rodataStrings);

    // Corrélation croisée JSON <-> Binaire (Section 2.4.4)
    const archTokens = new Set(
      (params.architecture?.nodes ?? []).flatMap((n) => [
        n.id.toLowerCase(),
        n.name.toLowerCase(),
      ]),
    );
    const hiddenDependencies: string[] = [];
    const jsonMatchedDependencies: string[] = [];
    const libcNoise = new Set(['deregister_tm_clones', 'register_tm_clones']);

    for (const imp of imported) {
      if (libcNoise.has(imp)) continue;
      if (archTokens.has(imp.toLowerCase())) {
        jsonMatchedDependencies.push(imp);
      } else {
        hiddenDependencies.push(imp);
      }
    }

    return {
      fileName: params.fileName,
      fileSizeBytes: sizeBytes,
      sha256,
      format,
      arch,
      platformLabel,
      elfType,
      artifactId: params.artifactId,
      streamedFromDisk: Boolean(params.binaryPath),
      fileSignature,
      shannonEntropy,
      packerSuspected,
      sections,
      definedSymbols: defined,
      importedSymbols: imported,
      rodataStrings,
      targetedSliceAsm: asm,
      targetedSliceSymbols: matchedSymbols,
      hiddenDependencies,
      jsonMatchedDependencies,
    };
  } finally {
    if (tmpDir) {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}
