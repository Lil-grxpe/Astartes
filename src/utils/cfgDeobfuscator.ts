import type { CarteNodeLibraryTag } from '../types/architecture';
import type { DecodedInstruction } from './x86Decoder';

export interface SwitchTableRecovery {
  jumpSiteVa: bigint;
  tableVa: bigint;
  byteLength: number;
  targets: bigint[];
}

export interface ReclaimedCodeRange {
  startVa: bigint;
  endVa: bigint;
  kind: 'switch_table' | 'literal_pool';
}

export interface FunctionCfgAnalysis {
  cfgComplexity: number;
  basicBlockCount: number;
  opaquePredicatesFolded: number;
  deadCodeBytes: number;
  cffDetected: boolean;
  cffStateCount: number;
  switchTables: SwitchTableRecovery[];
  referencedStrings: string[];
  libraryTag?: CarteNodeLibraryTag;
  vaComments: Map<bigint, string>;
  reclaimedRanges: ReclaimedCodeRange[];
}

export interface MemoryReaderContext {
  bytes: Uint8Array;
  is64: boolean;
  imageBase: bigint;
  vaToOffset: (va: bigint) => number | null;
  isExecutableVa: (va: bigint) => boolean;
}

const KNOWN_CRYPTO_CONSTANTS: Array<{
  imm: bigint;
  family: string;
  symbolGuess: string;
}> = [
  { imm: 0x6a09e667n, family: 'Crypto (SHA-256)', symbolGuess: 'sha256_compress_init' },
  { imm: 0x428a2f98n, family: 'Crypto (SHA-256)', symbolGuess: 'sha256_round_constants' },
  { imm: 0x6a09e667f3bcc908n, family: 'Crypto (SHA-512)', symbolGuess: 'sha512_iv_init' },
  { imm: 0x67452301n, family: 'Crypto (MD5/SHA-1)', symbolGuess: 'md5_sha1_iv_init' },
  { imm: 0x61707865n, family: 'Crypto (ChaCha20/Salsa20)', symbolGuess: 'chacha20_sigma_constant' },
  { imm: 0x736f6d6570736575n, family: 'Crypto (SipHash-2-4)', symbolGuess: 'siphash_init_v0' },
  { imm: 0x637c777bn, family: 'Crypto (AES S-Box)', symbolGuess: 'aes_sbox_constants' },
  { imm: 0xedb88320n, family: 'Compression / CRC32', symbolGuess: 'crc32_ieee8023_poly' },
  { imm: 0x04c11db7n, family: 'Compression / CRC32', symbolGuess: 'crc32_mpeg2_poly' },
  { imm: 0xfd2fb528n, family: 'Compression (Zstd)', symbolGuess: 'zstd_frame_decoder' },
  { imm: 0x184d2204n, family: 'Compression (LZ4)', symbolGuess: 'lz4_frame_decoder' },
  { imm: 0x789cn, family: 'zlib / Deflate', symbolGuess: 'zlib_deflate_header' },
  { imm: 0xbb40e64en, family: 'MSVC CRT', symbolGuess: '__security_init_cookie' },
  { imm: 0x2b992ddfa232n, family: 'MSVC CRT x64', symbolGuess: '__security_init_cookie_x64' },
  { imm: 0x01000193n, family: 'Hash (FNV-1a)', symbolGuess: 'fnv1a_32_prime' },
];

const FLIRT_NAME_RULES: Array<{ pattern: RegExp; family: string }> = [
  { pattern: /^__(?:security_init_cookie|security_check_cookie|scrt_|isa_available_init|report_gsfailure|CxxFrameHandler)/i, family: 'MSVC CRT' },
  { pattern: /^__(?:mingw_|do_global_|cpu_features_init|chkstk)/i, family: 'MinGW / GCC Runtime' },
  { pattern: /^__libc_|^_dl_|^__cxa_|^__gxx_personality|^_Unwind_/i, family: 'glibc / libstdc++' },
  { pattern: /^(?:core::|alloc::|std::panicking|rust_begin_unwind|__rust_)/i, family: 'Rust stdlib' },
  { pattern: /^(?:runtime\.|internal\/|type\.\.)/i, family: 'Go Runtime' },
  { pattern: /^(?:EVP_|AES_|SHA256_|SHA512_|RSA_|BN_|SSL_|CRYPTO_|RAND_bytes)/i, family: 'OpenSSL / BoringSSL' },
  { pattern: /^(?:mbedtls_|psa_crypto_)/i, family: 'mbedTLS' },
  { pattern: /^(?:deflate|inflate|crc32|adler32|zError|ZSTD_)/i, family: 'zlib / Zstd' },
  { pattern: /^(?:sqlite3_|pcre2_|curl_|nghttp2_)/i, family: 'Bibliothèque embarquée' },
];

function normalizeRegName(reg: string | undefined): string {
  if (!reg) return '';
  const r = reg.toLowerCase();
  const map32To64: Record<string, string> = {
    eax: 'rax',
    ecx: 'rcx',
    edx: 'rdx',
    ebx: 'rbx',
    esp: 'rsp',
    ebp: 'rbp',
    esi: 'rsi',
    edi: 'rdi',
    r8d: 'r8',
    r9d: 'r9',
    r10d: 'r10',
    r11d: 'r11',
    r12d: 'r12',
    r13d: 'r13',
    r14d: 'r14',
    r15d: 'r15',
  };
  return map32To64[r] ?? r;
}

function readAsciiStringAt(bytes: Uint8Array, offset: number, maxLen = 128): string | null {
  if (offset < 0 || offset >= bytes.length) return null;
  let s = '';
  const limit = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < limit; i++) {
    const c = bytes[i];
    if (c === 0) break;
    if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d) {
      s += String.fromCharCode(c);
    } else {
      return null;
    }
  }
  const clean = s.replace(/\s+/g, ' ').trim();
  return clean.length >= 4 ? clean : null;
}

function readUtf16LeStringAt(bytes: Uint8Array, offset: number, maxLen = 128): string | null {
  if (offset < 0 || offset + 8 >= bytes.length) return null;
  let s = '';
  const limit = Math.min(bytes.length - 1, offset + maxLen * 2);
  for (let i = offset; i + 1 < limit; i += 2) {
    const lo = bytes[i];
    const hi = bytes[i + 1];
    if (lo === 0 && hi === 0) break;
    if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
      s += String.fromCharCode(lo);
    } else {
      return null;
    }
  }
  const clean = s.trim();
  return clean.length >= 4 ? clean : null;
}

function extractReadableString(mem: MemoryReaderContext, va: bigint): string | null {
  if (va <= 0x1000n) return null;
  const off = mem.vaToOffset(va);
  if (off === null) return null;
  const ascii = readAsciiStringAt(mem.bytes, off);
  if (ascii) return ascii;
  const wide = readUtf16LeStringAt(mem.bytes, off);
  if (wide) return `L"${wide}"`;
  return null;
}

/**
 * Computes a deterministic FLIRT-style normalized opcode hash masking out
 * volatile offsets, immediate target VAs, and stack displacements.
 */
export function computeNormalizedFlirtHash(instructions: DecodedInstruction[]): string {
  let hash = 0x811c9dc5;
  const limit = Math.min(instructions.length, 48);
  for (let i = 0; i < limit; i++) {
    const insn = instructions[i];
    const token =
      insn.flow.kind === 'call_rel'
        ? 'call_rel'
        : insn.flow.kind === 'jmp_rel'
          ? 'jmp_rel'
          : insn.flow.kind === 'jcc_rel'
            ? insn.mnemonic
            : insn.mnemonic === 'lea' && insn.ripTargetVa !== undefined
              ? 'lea_rip'
              : insn.mnemonic;
    for (let c = 0; c < token.length; c++) {
      hash = Math.imul(hash ^ token.charCodeAt(c), 0x01000193) >>> 0;
    }
    hash = Math.imul(hash ^ 0x3b, 0x01000193) >>> 0;
  }
  return `flirt_${hash.toString(16).padStart(8, '0')}`;
}

function detectLibrarySignature(
  fnName: string,
  instructions: DecodedInstruction[],
  signatureHash: string
): CarteNodeLibraryTag | undefined {
  for (const rule of FLIRT_NAME_RULES) {
    if (rule.pattern.test(fnName)) {
      return {
        family: rule.family,
        symbolGuess: fnName,
        signatureHash,
        confidence: 'haute',
      };
    }
  }

  for (const insn of instructions) {
    if (insn.immValue !== undefined) {
      for (const kc of KNOWN_CRYPTO_CONSTANTS) {
        if (insn.immValue === kc.imm) {
          return {
            family: kc.family,
            symbolGuess: kc.symbolGuess,
            signatureHash,
            confidence: 'haute',
          };
        }
      }
    }
  }

  // Detect classic inline CRT memcpy / memset / strlen patterns
  if (instructions.length >= 6 && instructions.length <= 28) {
    const mnems = instructions.map((i) => i.mnemonic);
    const hasLoop = instructions.some(
      (i) => i.flow.kind === 'jcc_rel' && i.flow.targetVa < i.va
    );
    const callCount = instructions.filter(
      (i) => i.flow.kind === 'call_rel' || i.flow.kind === 'call_mem_abs_or_rip'
    ).length;
    if (hasLoop && callCount === 0) {
      if (mnems.includes('cmp') && (mnems.includes('inc') || mnems.includes('add')) && mnems.includes('ret')) {
        const bytesText = instructions.map((i) => i.operands).join(' ');
        if (bytesText.includes(', 0x0') || bytesText.includes('al')) {
          return {
            family: 'CRT / Chaîne standard',
            symbolGuess: 'strlen_inline_loop',
            signatureHash,
            confidence: 'moyenne',
          };
        }
      }
    }
  }

  return undefined;
}

function readLeUint32(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0
  );
}

function readLeInt32(bytes: Uint8Array, off: number): number {
  return bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24);
}

function readLeUint64(bytes: Uint8Array, off: number): bigint {
  const lo = BigInt(readLeUint32(bytes, off));
  const hi = BigInt(readLeUint32(bytes, off + 4));
  return (hi << 32n) | lo;
}

/**
 * Attempts to recover switch jump tables around indirect `jmp [mem]` instructions
 * by looking backward up to 10 instructions for bounds (`cmp reg, N`) and base pointer (`lea base, [rip+disp]` or absolute disp32).
 */
function recoverJumpTables(
  instructions: DecodedInstruction[],
  mem: MemoryReaderContext
): SwitchTableRecovery[] {
  const recovered: SwitchTableRecovery[] = [];

  for (let i = 0; i < instructions.length; i++) {
    const insn = instructions[i];
    if (!insn.isIndirectMemJump && insn.flow.kind !== 'jmp_indirect') continue;

    // Look back up to 12 instructions for table address & bound count
    let boundCount = 32;
    let candidateTableVa: bigint | null = insn.memAbsOrDisp ?? null;
    let isRvaTable = false;
    let entrySize = insn.memScale && (insn.memScale === 4 || insn.memScale === 8) ? insn.memScale : mem.is64 ? 8 : 4;

    for (let j = Math.max(0, i - 12); j < i; j++) {
      const prev = instructions[j];
      if (prev.mnemonic === 'cmp' && prev.immValue !== undefined) {
        const b = Number(prev.immValue);
        if (b >= 2 && b <= 256) {
          boundCount = b + 1;
        }
      }
      if (prev.mnemonic === 'lea' && prev.ripTargetVa !== undefined) {
        candidateTableVa = prev.ripTargetVa;
        isRvaTable = true; // MSVC x64 commonly uses imageBase + rvaTable[idx*4]
      } else if (prev.mnemonic === 'mov' && prev.memAbsOrDisp !== undefined && prev.memAbsOrDisp > 0x10000n) {
        if (!candidateTableVa) candidateTableVa = prev.memAbsOrDisp;
      }
    }

    if (!candidateTableVa) continue;
    const tableOff = mem.vaToOffset(candidateTableVa);
    if (tableOff === null) continue;

    // Try 4-byte entries (x86 abs32 or x64 RVA/rel32), then 8-byte pointers on x64
    const targets: bigint[] = [];
    const stride = isRvaTable ? 4 : entrySize;
    const maxEntries = Math.min(boundCount, 256);

    for (let k = 0; k < maxEntries; k++) {
      const off = tableOff + k * stride;
      if (off + stride > mem.bytes.length) break;

      let candidateVa: bigint;
      if (stride === 8) {
        candidateVa = readLeUint64(mem.bytes, off);
      } else {
        const valU32 = readLeUint32(mem.bytes, off);
        const valI32 = readLeInt32(mem.bytes, off);
        if (mem.is64) {
          // Try imageBase + RVA (MSVC) or tableBase + rel32 (GCC PIC)
          const rvaCandidate = mem.imageBase + BigInt(valU32);
          const relCandidate = candidateTableVa + BigInt(valI32);
          candidateVa = mem.isExecutableVa(rvaCandidate) ? rvaCandidate : relCandidate;
        } else {
          candidateVa = BigInt(valU32);
        }
      }

      if (!mem.isExecutableVa(candidateVa)) {
        // Stop once consecutive invalid pointer encountered after at least 2 valid entries
        if (targets.length >= 2) break;
        if (k >= 1) break;
        continue;
      }
      targets.push(candidateVa);
    }

    if (targets.length >= 2) {
      recovered.push({
        jumpSiteVa: insn.va,
        tableVa: candidateTableVa,
        byteLength: targets.length * stride,
        targets: [...new Set(targets)],
      });
    }
  }

  return recovered;
}

/**
 * Evaluates a Jcc mnemonic given known constant comparison / zero state in the IR.
 */
function evaluateConstantJcc(
  mnemonic: string,
  zf: boolean | null,
  cf: boolean | null,
  sf: boolean | null = null,
  of: boolean | null = null
): 'always_taken' | 'never_taken' | null {
  if (zf !== null) {
    if (mnemonic === 'je' || mnemonic === 'jz') return zf ? 'always_taken' : 'never_taken';
    if (mnemonic === 'jne' || mnemonic === 'jnz') return zf ? 'never_taken' : 'always_taken';
  }
  if (cf !== null) {
    if (mnemonic === 'jb' || mnemonic === 'jc' || mnemonic === 'jnae') return cf ? 'always_taken' : 'never_taken';
    if (mnemonic === 'jae' || mnemonic === 'jnc' || mnemonic === 'jnb') return cf ? 'never_taken' : 'always_taken';
    if (zf !== null) {
      if (mnemonic === 'jbe' || mnemonic === 'jna') return cf || zf ? 'always_taken' : 'never_taken';
      if (mnemonic === 'ja' || mnemonic === 'jnbe') return !cf && !zf ? 'always_taken' : 'never_taken';
    }
  }
  if (sf !== null && of !== null) {
    if (mnemonic === 'jl' || mnemonic === 'jnge') return sf !== of ? 'always_taken' : 'never_taken';
    if (mnemonic === 'jge' || mnemonic === 'jnl') return sf === of ? 'always_taken' : 'never_taken';
    if (zf !== null) {
      if (mnemonic === 'jle' || mnemonic === 'jng') return zf || sf !== of ? 'always_taken' : 'never_taken';
      if (mnemonic === 'jg' || mnemonic === 'jnle') return !zf && sf === of ? 'always_taken' : 'never_taken';
    }
  }
  return null;
}

/**
 * Performs lightweight IR constant lifting, opaque predicate folding,
 * Control-Flow Flattening (CFF) detection, switch-table recovery, string extraction,
 * and FLIRT library fingerprinting on a single function's decoded instructions.
 */
export function buildFunctionCfgAndDeobfuscate(
  fnName: string,
  fnStartVa: bigint,
  fnEndVa: bigint,
  instructions: DecodedInstruction[],
  mem: MemoryReaderContext
): FunctionCfgAnalysis {
  const vaComments = new Map<bigint, string>();
  const signatureHash = computeNormalizedFlirtHash(instructions);
  const libraryTag = detectLibrarySignature(fnName, instructions, signatureHash);

  if (instructions.length === 0) {
    return {
      cfgComplexity: 1,
      basicBlockCount: 1,
      opaquePredicatesFolded: 0,
      deadCodeBytes: 0,
      cffDetected: false,
      cffStateCount: 0,
      switchTables: [],
      referencedStrings: [],
      libraryTag,
      vaComments,
      reclaimedRanges: [],
    };
  }

  // 1. Recover switch jump tables & extract referenced strings
  const switchTables = recoverJumpTables(instructions, mem);
  const switchTargetsBySite = new Map<bigint, bigint[]>();
  const reclaimedRanges: ReclaimedCodeRange[] = [];

  for (const st of switchTables) {
    switchTargetsBySite.set(st.jumpSiteVa, st.targets);
    vaComments.set(
      st.jumpSiteVa,
      `switch-table @0x${st.tableVa.toString(16)} (${st.targets.length} cas)`
    );
    if (st.tableVa >= fnStartVa && mem.isExecutableVa(st.tableVa)) {
      reclaimedRanges.push({
        startVa: st.tableVa,
        endVa: st.tableVa + BigInt(st.byteLength),
        kind: 'switch_table',
      });
    }
  }

  const stringsSet = new Set<string>();
  for (const insn of instructions) {
    let targetVa: bigint | undefined;
    if (insn.ripTargetVa !== undefined && (insn.mnemonic === 'lea' || insn.mnemonic === 'mov')) {
      targetVa = insn.ripTargetVa;
    } else if (insn.immValue !== undefined && (insn.mnemonic === 'push' || insn.mnemonic === 'mov')) {
      if (insn.immValue > 0x10000n) {
        targetVa = insn.immValue;
      }
    }
    if (targetVa !== undefined) {
      const str = extractReadableString(mem, targetVa);
      if (str) {
        const clipped = str.length > 96 ? `${str.slice(0, 93)}...` : str;
        if (stringsSet.size < 40) {
          stringsSet.add(clipped);
        }
        vaComments.set(insn.va, `str: "${clipped}"`);
      }
    }
  }

  // 2. Partition basic block leaders inside [fnStartVa, fnEndVa)
  const insnByVa = new Map<bigint, number>();
  instructions.forEach((insn, idx) => insnByVa.set(insn.va, idx));

  const leaders = new Set<bigint>([instructions[0].va]);
  for (let i = 0; i < instructions.length; i++) {
    const insn = instructions[i];
    const nextVa = i + 1 < instructions.length ? instructions[i + 1].va : null;
    if (insn.flow.kind === 'jcc_rel' || insn.flow.kind === 'jmp_rel') {
      const tgt = insn.flow.targetVa;
      if (tgt >= fnStartVa && tgt < fnEndVa && insnByVa.has(tgt)) {
        leaders.add(tgt);
      }
      if (nextVa !== null) leaders.add(nextVa);
    } else if (insn.flow.kind === 'ret' || insn.flow.kind === 'pad') {
      if (nextVa !== null) leaders.add(nextVa);
    } else if (switchTargetsBySite.has(insn.va)) {
      for (const t of switchTargetsBySite.get(insn.va)!) {
        if (insnByVa.has(t)) leaders.add(t);
      }
      if (nextVa !== null) leaders.add(nextVa);
    }
  }

  const sortedLeaders = [...leaders].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const blockRanges: Array<{ startVa: bigint; endVa: bigint; insns: DecodedInstruction[] }> = [];
  for (let b = 0; b < sortedLeaders.length; b++) {
    const startVa = sortedLeaders[b];
    const endLimit = b + 1 < sortedLeaders.length ? sortedLeaders[b + 1] : fnEndVa;
    const blockInsns = instructions.filter((ins) => ins.va >= startVa && ins.va < endLimit);
    if (blockInsns.length > 0) {
      blockRanges.push({ startVa, endVa: endLimit, insns: blockInsns });
    }
  }

  // 3. Lightweight IR pass per basic block: fold constant opaque predicates & detect CFF
  const blockAdj = new Map<bigint, bigint[]>();
  const backEdgeCountByTarget = new Map<bigint, number>();
  let opaquePredicatesFolded = 0;
  let cffStateCount = 0;

  for (let b = 0; b < blockRanges.length; b++) {
    const block = blockRanges[b];
    const nextBlockStart = b + 1 < blockRanges.length ? blockRanges[b + 1].startVa : null;
    const constRegs = new Map<string, bigint>();
    let lastZf: boolean | null = null;
    let lastCf: boolean | null = null;
    let lastSf: boolean | null = null;
    let lastOf: boolean | null = null;
    let stateComparisons = 0;
    let lastComparedState: bigint | null = null;

    for (const insn of block.insns) {
      const dst = normalizeRegName(insn.dstReg);
      const src = normalizeRegName(insn.srcReg);

      if (insn.isSelfXor && dst) {
        constRegs.set(dst, 0n);
        lastZf = true;
        lastCf = false;
        lastSf = false;
        lastOf = false;
      } else if (insn.mnemonic === 'sub' && dst && dst === src) {
        constRegs.set(dst, 0n);
        lastZf = true;
        lastCf = false;
        lastSf = false;
        lastOf = false;
      } else if (insn.mnemonic === 'mov' && dst && insn.immValue !== undefined) {
        constRegs.set(dst, insn.immValue);
        if (insn.immValue > 0xffffn && lastComparedState !== null && !vaComments.has(insn.va)) {
          vaComments.set(insn.va, `CFF transition: 0x${lastComparedState.toString(16)} -> 0x${insn.immValue.toString(16)}`);
        }
      } else if (insn.mnemonic === 'mov' && dst && src && constRegs.has(src)) {
        constRegs.set(dst, constRegs.get(src)!);
      } else if (insn.mnemonic === 'add' && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const v = (constRegs.get(dst)! + insn.immValue) & 0xffffffffffffffffn;
        constRegs.set(dst, v);
        lastZf = v === 0n;
      } else if (insn.mnemonic === 'sub' && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const prev = constRegs.get(dst)!;
        const v = (prev - insn.immValue) & 0xffffffffffffffffn;
        constRegs.set(dst, v);
        lastZf = v === 0n;
        lastCf = prev < insn.immValue;
        lastSf = BigInt.asIntN(64, v) < 0n;
        lastOf = false;
      } else if (insn.mnemonic === 'and' && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const v = constRegs.get(dst)! & insn.immValue;
        constRegs.set(dst, v);
        lastZf = v === 0n;
        lastCf = false;
        lastOf = false;
      } else if (insn.mnemonic === 'or' && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const v = constRegs.get(dst)! | insn.immValue;
        constRegs.set(dst, v);
        lastZf = v === 0n;
        lastCf = false;
        lastOf = false;
      } else if ((insn.mnemonic === 'shl' || insn.mnemonic === 'shr') && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const sh = insn.immValue & 0x3fn;
        const v = insn.mnemonic === 'shl'
          ? (constRegs.get(dst)! << sh) & 0xffffffffffffffffn
          : constRegs.get(dst)! >> sh;
        constRegs.set(dst, v);
        lastZf = v === 0n;
      } else if (insn.mnemonic === 'xor' && dst && insn.immValue !== undefined && constRegs.has(dst)) {
        const v = (constRegs.get(dst)! ^ insn.immValue) & 0xffffffffffffffffn;
        constRegs.set(dst, v);
        lastZf = v === 0n;
        lastCf = false;
        lastOf = false;
      } else if (insn.mnemonic === 'test') {
        if (dst && src && dst === src && constRegs.has(dst)) {
          lastZf = constRegs.get(dst)! === 0n;
          lastCf = false;
          lastOf = false;
        } else if (dst && insn.immValue === 0n) {
          lastZf = true;
          lastCf = false;
          lastOf = false;
        } else {
          lastZf = null;
          lastCf = null;
          lastSf = null;
          lastOf = null;
        }
      } else if (insn.mnemonic === 'cmp') {
        if (dst && src && dst === src) {
          lastZf = true;
          lastCf = false;
          lastSf = false;
          lastOf = false;
        } else if (dst && insn.immValue !== undefined) {
          if (insn.immValue > 0xffffn) {
            stateComparisons++;
            lastComparedState = insn.immValue;
          }
          if (constRegs.has(dst)) {
            const regVal = constRegs.get(dst)!;
            lastZf = regVal === insn.immValue;
            lastCf = regVal < insn.immValue;
            lastSf = BigInt.asIntN(64, regVal - insn.immValue) < 0n;
            lastOf = (BigInt.asIntN(64, regVal) < BigInt.asIntN(64, insn.immValue)) !== lastSf;
          } else {
            lastZf = null;
            lastCf = null;
            lastSf = null;
            lastOf = null;
          }
        } else {
          lastZf = null;
          lastCf = null;
          lastSf = null;
          lastOf = null;
        }
      } else if (
        dst &&
        insn.mnemonic !== 'jcc' &&
        insn.flow.kind === 'none' &&
        insn.mnemonic !== 'nop' &&
        insn.mnemonic !== 'push' &&
        insn.mnemonic !== 'pop'
      ) {
        // Clobbered register loses constant state
        constRegs.delete(dst);
        if (insn.mnemonic !== 'lea') {
          lastZf = null;
          lastCf = null;
          lastSf = null;
          lastOf = null;
        }
      }
    }

    if (stateComparisons >= 1) {
      cffStateCount += stateComparisons;
    }

    const lastInsn = block.insns[block.insns.length - 1];
    const succs: bigint[] = [];

    if (lastInsn.flow.kind === 'jcc_rel') {
      const tgt = lastInsn.flow.targetVa;
      const inFnTarget = tgt >= fnStartVa && tgt < fnEndVa && insnByVa.has(tgt);
      const verdict = evaluateConstantJcc(lastInsn.mnemonic, lastZf, lastCf, lastSf, lastOf);

      if (verdict === 'always_taken') {
        opaquePredicatesFolded++;
        vaComments.set(lastInsn.va, 'IR: prédicat opaque toujours pris (plié)');
        if (inFnTarget) succs.push(tgt);
      } else if (verdict === 'never_taken') {
        opaquePredicatesFolded++;
        vaComments.set(lastInsn.va, 'IR: prédicat opaque jamais pris (branche morte)');
        if (nextBlockStart !== null) succs.push(nextBlockStart);
      } else {
        if (inFnTarget) succs.push(tgt);
        if (nextBlockStart !== null) succs.push(nextBlockStart);
      }
    } else if (lastInsn.flow.kind === 'jmp_rel') {
      const tgt = lastInsn.flow.targetVa;
      if (tgt >= fnStartVa && tgt < fnEndVa && insnByVa.has(tgt)) {
        succs.push(tgt);
      }
    } else if (switchTargetsBySite.has(lastInsn.va)) {
      for (const t of switchTargetsBySite.get(lastInsn.va)!) {
        if (insnByVa.has(t)) succs.push(t);
      }
    } else if (
      lastInsn.flow.kind !== 'ret' &&
      lastInsn.flow.kind !== 'pad' &&
      lastInsn.flow.kind !== 'jmp_mem_abs_or_rip' &&
      lastInsn.flow.kind !== 'jmp_indirect'
    ) {
      if (nextBlockStart !== null) succs.push(nextBlockStart);
    }

    const uniqSuccs = [...new Set(succs)];
    blockAdj.set(block.startVa, uniqSuccs);
    for (const s of uniqSuccs) {
      if (s <= block.startVa) {
        backEdgeCountByTarget.set(s, (backEdgeCountByTarget.get(s) ?? 0) + 1);
      }
    }
  }

  // 4. Reachability BFS from entry basic block to isolate dead/unreachable basic blocks
  const reachable = new Set<bigint>();
  if (blockRanges.length > 0) {
    const q: bigint[] = [blockRanges[0].startVa];
    reachable.add(blockRanges[0].startVa);
    let head = 0;
    while (head < q.length) {
      const curr = q[head++];
      for (const s of blockAdj.get(curr) ?? []) {
        if (!reachable.has(s)) {
          reachable.add(s);
          q.push(s);
        }
      }
    }
  }

  let deadCodeBytes = 0;
  let reachableEdges = 0;
  for (const block of blockRanges) {
    if (!reachable.has(block.startVa)) {
      deadCodeBytes += block.insns.reduce((acc, i) => acc + i.length, 0);
    } else {
      reachableEdges += (blockAdj.get(block.startVa) ?? []).filter((s) => reachable.has(s)).length;
    }
  }

  const reachableNodes = Math.max(1, reachable.size);
  const cfgComplexity = Math.max(1, reachableEdges - reachableNodes + 2);

  // Control-Flow Flattening signature: dispatcher loop with >= 3 state comparisons & back-edges
  const maxBackEdges = Math.max(0, ...backEdgeCountByTarget.values());
  const cffDetected = cffStateCount >= 3 && maxBackEdges >= 2;

  return {
    cfgComplexity,
    basicBlockCount: reachableNodes,
    opaquePredicatesFolded,
    deadCodeBytes,
    cffDetected,
    cffStateCount,
    switchTables,
    referencedStrings: [...stringsSet],
    libraryTag,
    vaComments,
    reclaimedRanges,
  };
}

/**
 * Lifteur heuristique léger x86/x64 -> Pseudo-C lisible.
 * Produit une approximation structurée (appels, branchements, comparaisons, retours)
 * sans prétendre remplacer un décompilateur complet multi-architectures type Ghidra/IDA.
 */
export function liftAsmListingToPseudoC(fnName: string, asmListing: string): string {
  const safeName = fnName.replace(/[^a-zA-Z0-9_]/g, '_') || 'sub_target';
  const rawLines = asmListing.split(/\r?\n/);

  interface ParsedInsn {
    addr: string;
    mnemonic: string;
    operands: string;
    comment: string;
  }

  const parsed: ParsedInsn[] = [];
  for (const line of rawLines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(';')) continue;
    const commentIdx = trimmed.indexOf(';');
    const codePart = (commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed).trim();
    const comment = commentIdx >= 0 ? trimmed.slice(commentIdx + 1).trim() : '';

    // Match formats like "0x401000: mov rax, rcx" or "  401000: 48 89 c8  mov eax, ecx" or "mov rax, rcx"
    const addrMatch = codePart.match(/^(?:0x)?([0-9a-fA-F]{4,16}):\s*(?:(?:[0-9a-fA-F]{2}\s+)+)?([a-zA-Z][a-zA-Z0-9]*)\s*(.*)$/);
    if (addrMatch) {
      parsed.push({
        addr: addrMatch[1].toLowerCase(),
        mnemonic: addrMatch[2].toLowerCase(),
        operands: (addrMatch[3] || '').trim(),
        comment,
      });
      continue;
    }

    const plainMatch = codePart.match(/^([a-zA-Z][a-zA-Z0-9]*)\s*(.*)$/);
    if (plainMatch) {
      parsed.push({
        addr: '',
        mnemonic: plainMatch[1].toLowerCase(),
        operands: (plainMatch[2] || '').trim(),
        comment,
      });
    }
  }

  const jumpTargets = new Set<string>();
  for (const ins of parsed) {
    if (ins.mnemonic.startsWith('j')) {
      const tgt = ins.operands.match(/(?:0x)?([0-9a-fA-F]{4,16})/);
      if (tgt) jumpTargets.add(tgt[1].toLowerCase());
    }
  }

  const body: string[] = [];
  let lastCmp = 'flags != 0';

  const splitOps = (ops: string): [string, string] => {
    const idx = ops.indexOf(',');
    if (idx === -1) return [ops.trim(), ''];
    return [ops.slice(0, idx).trim(), ops.slice(idx + 1).trim()];
  };

  for (const ins of parsed) {
    if (ins.addr && jumpTargets.has(ins.addr)) {
      body.push(`loc_${ins.addr}:`);
    }

    const m = ins.mnemonic;
    const [op1, op2] = splitOps(ins.operands);
    const note = ins.comment ? `  /* ${ins.comment} */` : '';

    if (m === 'endbr64' || m === 'endbr32' || m === 'nop' || m === 'int3') {
      continue;
    }
    if ((m === 'push' || m === 'pop') && /^(?:rbp|ebp|rsp|esp)$/i.test(op1)) {
      continue;
    }
    if (m === 'mov' && /^(?:rbp|ebp)$/i.test(op1) && /^(?:rsp|esp)$/i.test(op2)) {
      continue;
    }
    if (m === 'sub' && /^(?:rsp|esp)$/i.test(op1)) {
      body.push(`  /* alloue pile: ${op2} octets */`);
      continue;
    }
    if (m === 'add' && /^(?:rsp|esp)$/i.test(op1)) {
      continue;
    }

    if (m === 'cmp' && op1 && op2) {
      lastCmp = `${op1} - ${op2}`;
      body.push(`  /* cmp(${op1}, ${op2}) */${note}`);
      continue;
    }
    if (m === 'test' && op1 && op2) {
      lastCmp = op1 === op2 ? `${op1}` : `(${op1} & ${op2})`;
      continue;
    }

    if (m === 'jmp') {
      const tgt = ins.operands.match(/(?:0x)?([0-9a-fA-F]{4,16})/);
      body.push(`  goto ${tgt ? `loc_${tgt[1].toLowerCase()}` : ins.operands};${note}`);
      continue;
    }

    if (m.startsWith('j')) {
      const tgt = ins.operands.match(/(?:0x)?([0-9a-fA-F]{4,16})/);
      const label = tgt ? `loc_${tgt[1].toLowerCase()}` : ins.operands;
      const cond =
        m === 'je' || m === 'jz'
          ? `${lastCmp} == 0`
          : m === 'jne' || m === 'jnz'
            ? `${lastCmp} != 0`
            : m === 'jl' || m === 'jb'
              ? `${lastCmp} < 0`
              : m === 'jle' || m === 'jbe'
                ? `${lastCmp} <= 0`
                : m === 'jg' || m === 'ja'
                  ? `${lastCmp} > 0`
                  : m === 'jge' || m === 'jae'
                    ? `${lastCmp} >= 0`
                    : `${m}(${lastCmp})`;
      body.push(`  if (${cond}) goto ${label};${note}`);
      continue;
    }

    if (m === 'call') {
      const cleanTgt = ins.operands.replace(/<([^>]+)>/, '$1').trim() || 'indirect_fn';
      body.push(`  rax = ${cleanTgt}(rdi_or_rcx, rsi_or_rdx);${note}`);
      continue;
    }

    if (m === 'xor' && op1 && op1 === op2) {
      body.push(`  ${op1} = 0;${note}`);
      continue;
    }
    if ((m === 'mov' || m === 'movzx' || m === 'movsx' || m === 'movsxd') && op1 && op2) {
      body.push(`  ${op1} = ${op2};${note}`);
      continue;
    }
    if (m === 'lea' && op1 && op2) {
      body.push(`  ${op1} = &(${op2.replace(/^\[|\]$/g, '')});${note}`);
      continue;
    }
    if (m === 'add' && op1 && op2) {
      body.push(`  ${op1} += ${op2};${note}`);
      continue;
    }
    if (m === 'sub' && op1 && op2) {
      body.push(`  ${op1} -= ${op2};${note}`);
      continue;
    }
    if (m === 'imul' && op1 && op2) {
      body.push(`  ${op1} *= ${op2};${note}`);
      continue;
    }
    if (m === 'ret' || m === 'retn') {
      body.push(`  return rax;${note}`);
      continue;
    }

    body.push(`  __asm("${m} ${ins.operands}");${note}`);
  }

  return [
    `/* Pseudo-C heuristique Jedi (lifting x86/x64 simplifié — non équivalent à un décompilateur complet type Ghidra/IDA) */`,
    `int64_t ${safeName}(int64_t arg1, int64_t arg2, int64_t arg3, int64_t arg4) {`,
    ...(body.length > 0 ? body : ['  /* Aucune instruction décodable dans la tranche */', '  return 0;']),
    `}`,
  ].join('\n');
}
