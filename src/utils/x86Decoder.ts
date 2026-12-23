/**
 * Deterministic x86-32 / x86-64 instruction length decoder and disassembler
 * focused on control-flow extraction (CALL, JMP, Jcc, RET, INT3, indirect CALL/JMP, IAT thunks)
 * and readable instruction listings for Windows PE32 / PE32+ binaries.
 */

export type DecodedControlFlow =
  | { kind: 'call_rel'; targetVa: bigint }
  | { kind: 'jmp_rel'; targetVa: bigint }
  | { kind: 'jcc_rel'; targetVa: bigint }
  | { kind: 'call_mem_abs_or_rip'; slotVa: bigint }
  | { kind: 'jmp_mem_abs_or_rip'; slotVa: bigint }
  | { kind: 'call_indirect' }
  | { kind: 'jmp_indirect' }
  | { kind: 'ret' }
  | { kind: 'pad' }
  | { kind: 'none' };

export interface DecodedInstruction {
  offset: number;
  va: bigint;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
  flow: DecodedControlFlow;
  // Phase 2 semantic hints (used by CFG/IR deobfuscation, switch-table & string extraction)
  ripTargetVa?: bigint;
  memAbsOrDisp?: bigint;
  memBaseReg?: string;
  memIndexReg?: string;
  memScale?: number;
  immValue?: bigint;
  dstReg?: string;
  srcReg?: string;
  isSelfXor?: boolean;
  isIndirectMemJump?: boolean;
}

const REG64 = [
  'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
  'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
];
const REG32 = [
  'eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
  'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
];
const REG16 = [
  'ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di',
  'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w',
];
const REG8 = [
  'al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh',
  'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b',
];
const REG8_REX = [
  'al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
  'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b',
];
const JCC_NAMES = [
  'jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja',
  'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg',
];

function isLegacyPrefix(b: number): boolean {
  return (
    b === 0xf0 ||
    b === 0xf2 ||
    b === 0xf3 ||
    b === 0x2e ||
    b === 0x36 ||
    b === 0x3e ||
    b === 0x26 ||
    b === 0x64 ||
    b === 0x65 ||
    b === 0x66 ||
    b === 0x67
  );
}

function readInt8(bytes: Uint8Array, pos: number): number {
  const v = bytes[pos];
  return v > 127 ? v - 256 : v;
}

function readInt32(bytes: Uint8Array, pos: number): number {
  return (
    (bytes[pos] |
      (bytes[pos + 1] << 8) |
      (bytes[pos + 2] << 16) |
      (bytes[pos + 3] << 24)) |
    0
  );
}

function readUint32(bytes: Uint8Array, pos: number): number {
  return (
    ((bytes[pos] |
      (bytes[pos + 1] << 8) |
      (bytes[pos + 2] << 16) |
      (bytes[pos + 3] << 24)) >>>
      0)
  );
}

function readUint16(bytes: Uint8Array, pos: number): number {
  return bytes[pos] | (bytes[pos + 1] << 8);
}

function readUint64Hex(bytes: Uint8Array, pos: number): string {
  const lo = BigInt(readUint32(bytes, pos));
  const hi = BigInt(readUint32(bytes, pos + 4));
  return `0x${((hi << 32n) | lo).toString(16)}`;
}

function hexBytes(bytes: Uint8Array, start: number, len: number): string {
  const out: string[] = [];
  for (let i = 0; i < len && start + i < bytes.length; i++) {
    out.push(bytes[start + i].toString(16).padStart(2, '0'));
  }
  return out.join(' ');
}

interface ModRmInfo {
  consumed: number;
  mod: number;
  reg: number;
  rm: number;
  isRipRelative: boolean;
  isAbsMem32: boolean;
  disp32: number;
  operandText: string;
  baseRegName?: string;
  indexRegName?: string;
  scale?: number;
}

function decodeModRm(
  bytes: Uint8Array,
  pos: number,
  end: number,
  is64: boolean,
  rexB: boolean,
  rexX: boolean,
  rexR: boolean,
  rexW: boolean,
  rmWidth?: 8 | 16 | 32 | 64,
  hasRex = false,
  segPrefix = ''
): ModRmInfo | null {
  if (pos >= end) return null;
  const modrm = bytes[pos];
  const mod = (modrm >> 6) & 3;
  const reg = ((modrm >> 3) & 7) | (rexR ? 8 : 0);
  const rmRaw = modrm & 7;
  const rm = rmRaw | (rexB ? 8 : 0);
  const regs =
    rmWidth === 8
      ? hasRex
        ? REG8_REX
        : REG8
      : rmWidth === 16
        ? REG16
        : rmWidth === 64 || (is64 && rexW)
          ? REG64
          : rmWidth === 32
            ? REG32
            : is64
              ? REG64
              : REG32;
  const addrRegs = is64 ? REG64 : REG32;

  let cursor = pos + 1;
  let hasSib = false;
  let sibBase = rmRaw;
  let sibText = '';
  let baseRegName: string | undefined;
  let indexRegName: string | undefined;
  let sibScale: number | undefined;

  if (mod !== 3 && rmRaw === 4) {
    if (cursor >= end) return null;
    hasSib = true;
    const sib = bytes[cursor++];
    const scale = 1 << ((sib >> 6) & 3);
    const indexRaw = (sib >> 3) & 7;
    const baseRaw = sib & 7;
    sibBase = baseRaw;
    const indexReg = indexRaw | (rexX ? 8 : 0);
    const baseReg = baseRaw | (rexB ? 8 : 0);
    const parts: string[] = [];
    if (!(mod === 0 && baseRaw === 5)) {
      baseRegName = addrRegs[baseReg] ?? 'r?';
      parts.push(baseRegName);
    }
    if (indexRaw !== 4 || rexX) {
      indexRegName = addrRegs[indexReg] ?? 'r?';
      sibScale = scale;
      parts.push(scale > 1 ? `${indexRegName}*${scale}` : indexRegName);
    }
    sibText = parts.join('+');
  } else if (mod !== 3 && !(mod === 0 && rmRaw === 5)) {
    baseRegName = addrRegs[rm] ?? 'r?';
  }

  let disp32 = 0;
  let isRipRelative = false;
  let isAbsMem32 = false;
  let operandText = '';

  if (mod === 3) {
    operandText = regs[rm] ?? `r${rm}`;
  } else if (mod === 0 && rmRaw === 5) {
    if (cursor + 4 > end) return null;
    disp32 = readInt32(bytes, cursor);
    cursor += 4;
    if (is64) {
      isRipRelative = true;
      operandText = `${segPrefix}[rip${disp32 >= 0 ? `+0x${disp32.toString(16)}` : `-0x${(-disp32).toString(16)}`}]`;
    } else {
      isAbsMem32 = true;
      operandText = `${segPrefix}[0x${(disp32 >>> 0).toString(16)}]`;
    }
  } else if (mod === 0 && hasSib && sibBase === 5) {
    if (cursor + 4 > end) return null;
    disp32 = readInt32(bytes, cursor);
    cursor += 4;
    isAbsMem32 = !baseRegName;
    operandText = sibText
      ? `${segPrefix}[${sibText}+0x${(disp32 >>> 0).toString(16)}]`
      : `${segPrefix}[0x${(disp32 >>> 0).toString(16)}]`;
  } else if (mod === 1) {
    if (cursor + 1 > end) return null;
    const disp8 = readInt8(bytes, cursor++);
    disp32 = disp8;
    const baseTxt = hasSib ? sibText : addrRegs[rm];
    const sign = disp8 >= 0 ? `+0x${disp8.toString(16)}` : `-0x${(-disp8).toString(16)}`;
    operandText = `${segPrefix}[${baseTxt}${disp8 !== 0 ? sign : ''}]`;
  } else if (mod === 2) {
    if (cursor + 4 > end) return null;
    disp32 = readInt32(bytes, cursor);
    cursor += 4;
    const baseTxt = hasSib ? sibText : addrRegs[rm];
    const sign = disp32 >= 0 ? `+0x${disp32.toString(16)}` : `-0x${(-disp32).toString(16)}`;
    operandText = `${segPrefix}[${baseTxt}${disp32 !== 0 ? sign : ''}]`;
  } else {
    operandText = `${segPrefix}[${hasSib ? sibText : addrRegs[rm]}]`;
  }

  return {
    consumed: cursor - pos,
    mod,
    reg,
    rm,
    isRipRelative,
    isAbsMem32,
    disp32,
    operandText,
    baseRegName,
    indexRegName,
    scale: sibScale,
  };
}

// 1-byte opcodes that consume ModR/M (plus optional immediate bytes)
function oneByteModRmImm(op: number, opSize16: boolean): { hasModRm: boolean; immBytes: number; name?: string } {
  // ALU r/m, r & r, r/m: 00..03, 08..0B, 10..13, 18..1B, 20..23, 28..2B, 30..33, 38..3B
  const aluGroup = op & 0xc7;
  if (op < 0x40 && (aluGroup <= 3 || (aluGroup >= 8 && aluGroup <= 11))) {
    const aluNames = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
    return { hasModRm: true, immBytes: 0, name: aluNames[(op >> 3) & 7] };
  }
  if (op === 0x63) return { hasModRm: true, immBytes: 0, name: 'movsxd' };
  if (op === 0x69) return { hasModRm: true, immBytes: opSize16 ? 2 : 4, name: 'imul' };
  if (op === 0x6b) return { hasModRm: true, immBytes: 1, name: 'imul' };
  if (op === 0x80 || op === 0x82 || op === 0x83) return { hasModRm: true, immBytes: 1, name: 'alu' };
  if (op === 0x81) return { hasModRm: true, immBytes: opSize16 ? 2 : 4, name: 'alu' };
  if (op === 0x84 || op === 0x85) return { hasModRm: true, immBytes: 0, name: 'test' };
  if (op === 0x86 || op === 0x87) return { hasModRm: true, immBytes: 0, name: 'xchg' };
  if (op >= 0x88 && op <= 0x8c) return { hasModRm: true, immBytes: 0, name: 'mov' };
  if (op === 0x8d) return { hasModRm: true, immBytes: 0, name: 'lea' };
  if (op === 0x8e || op === 0x8f) return { hasModRm: true, immBytes: 0, name: op === 0x8f ? 'pop' : 'mov' };
  if (op === 0xc0 || op === 0xc1) return { hasModRm: true, immBytes: 1, name: 'shift' };
  if (op === 0xc6) return { hasModRm: true, immBytes: 1, name: 'mov' };
  if (op === 0xc7) return { hasModRm: true, immBytes: opSize16 ? 2 : 4, name: 'mov' };
  if (op >= 0xd0 && op <= 0xd3) return { hasModRm: true, immBytes: 0, name: 'shift' };
  if (op >= 0xd8 && op <= 0xdf) return { hasModRm: true, immBytes: 0, name: 'fpu' };
  if (op === 0xfe || op === 0xff) return { hasModRm: true, immBytes: 0 };
  if (op === 0xf6 || op === 0xf7) return { hasModRm: true, immBytes: 0 }; // imm handled for /0 /1
  return { hasModRm: false, immBytes: 0 };
}

/**
 * Decodes a single x86-32 or x86-64 instruction at `offset` (with virtual address `va`).
 * Always advances by at least 1 byte and never reads past `end`.
 */
export function decodeX86Instruction(
  bytes: Uint8Array,
  offset: number,
  end: number,
  va: bigint,
  is64: boolean
): DecodedInstruction {
  let cursor = offset;
  let opSize16 = false;
  let addrSizeOverride = false;
  let segPrefix = '';
  let has66Prefix = false;
  let hasF2Prefix = false;
  let hasF3Prefix = false;
  let rex = 0;

  while (cursor < end && cursor - offset < 4 && isLegacyPrefix(bytes[cursor])) {
    const p = bytes[cursor];
    if (p === 0x66) {
      opSize16 = true;
      has66Prefix = true;
    } else if (p === 0x67) addrSizeOverride = true;
    else if (p === 0xf2) hasF2Prefix = true;
    else if (p === 0xf3) hasF3Prefix = true;
    else if (p === 0x64) segPrefix = 'fs:';
    else if (p === 0x65) segPrefix = 'gs:';
    else if (p === 0x3e) segPrefix = 'ds:';
    else if (p === 0x26) segPrefix = 'es:';
    else if (p === 0x2e) segPrefix = 'cs:';
    else if (p === 0x36) segPrefix = 'ss:';
    cursor++;
  }

  if (is64 && cursor < end && bytes[cursor] >= 0x40 && bytes[cursor] <= 0x4f) {
    rex = bytes[cursor++];
  }

  const rexW = (rex & 0x08) !== 0;
  const rexR = (rex & 0x04) !== 0;
  const rexX = (rex & 0x02) !== 0;
  const rexB = (rex & 0x01) !== 0;
  const regSet = is64 && rexW ? REG64 : is64 ? REG32 : REG32;
  const stackRegSet = is64 ? REG64 : REG32;

  if (cursor >= end) {
    return {
      offset,
      va,
      length: 1,
      bytesHex: hexBytes(bytes, offset, 1),
      mnemonic: 'db',
      operands: `0x${bytes[offset].toString(16)}`,
      flow: { kind: 'none' },
    };
  }

  const op = bytes[cursor++];

  // VEX 2-byte / 3-byte prefixes (C5 / C4 in 64-bit)
  if (is64 && (op === 0xc5 || op === 0xc4) && cursor + (op === 0xc4 ? 3 : 2) <= end) {
    const p1 = bytes[cursor];
    const p2 = op === 0xc4 ? bytes[cursor + 1] : p1;
    const mapSelect = op === 0xc4 ? p1 & 0x1f : 1;
    const vexR = (p1 & 0x80) === 0;
    const vexX = op === 0xc4 ? (p1 & 0x40) === 0 : false;
    const vexB = op === 0xc4 ? (p1 & 0x20) === 0 : false;
    const vexL = (p2 & 0x04) !== 0;
    const vvvv = ((~p2) >> 3) & 0x0f;
    const vecPrefix = vexL ? 'ymm' : 'xmm';
    cursor += op === 0xc4 ? 2 : 1;
    if (cursor < end) {
      const vOp = bytes[cursor++];
      // VEX.77 = vzeroupper (L=0) / vzeroall (L=1) — NO ModR/M byte
      if (mapSelect === 1 && vOp === 0x77) {
        const length = cursor - offset;
        return {
          offset,
          va,
          length,
          bytesHex: hexBytes(bytes, offset, length),
          mnemonic: vexL ? 'vzeroall' : 'vzeroupper',
          operands: '',
          flow: { kind: 'none' },
        };
      }
      const modrm = decodeModRm(bytes, cursor, end, is64, vexB, vexX, vexR, false);
      if (modrm) {
        cursor += modrm.consumed;
        // Map 3 (0F 3A) always has imm8; Map 1 specific ops have imm8
        if (
          mapSelect === 3 ||
          (mapSelect === 1 &&
            (vOp === 0x70 ||
              vOp === 0x71 ||
              vOp === 0x72 ||
              vOp === 0x73 ||
              vOp === 0xc2 ||
              vOp === 0xc4 ||
              vOp === 0xc5 ||
              vOp === 0xc6))
        ) {
          if (cursor < end) cursor += 1;
        }
        const length = Math.min(15, cursor - offset);
        const vexMap1Names: Record<number, string> = {
          0x10: 'vmovups',
          0x11: 'vmovups',
          0x28: 'vmovaps',
          0x29: 'vmovaps',
          0x54: 'vandps',
          0x55: 'vandnps',
          0x56: 'vorps',
          0x57: 'vxorps',
          0x58: 'vaddps',
          0x59: 'vmulps',
          0x5c: 'vsubps',
          0x5e: 'vdivps',
          0x6e: 'vmovd',
          0x6f: 'vmovdqa',
          0x74: 'vpcmpeqb',
          0x75: 'vpcmpeqw',
          0x76: 'vpcmpeqd',
          0x7e: 'vmovd',
          0x7f: 'vmovdqa',
          0xd4: 'vpaddq',
          0xdb: 'vpand',
          0xdf: 'vpandn',
          0xeb: 'vpor',
          0xef: 'vpxor',
          0xfe: 'vpaddd',
        };
        const vexMap2Names: Record<number, string> = {
          0x18: 'vbroadcastss',
          0x19: 'vbroadcastsd',
          0x58: 'vpbroadcastd',
          0x78: 'vpbroadcastb',
          0xdc: 'vaesenc',
          0xdd: 'vaesenclast',
          0xde: 'vaesdec',
          0xdf: 'vaesdeclast',
        };
        const mnem =
          mapSelect === 1
            ? vexMap1Names[vOp] ?? `vex_0f_${vOp.toString(16)}`
            : mapSelect === 2
              ? vexMap2Names[vOp] ?? `vex_38_${vOp.toString(16)}`
              : `vex_3a_${vOp.toString(16)}`;
        const dstVec = `${vecPrefix}${modrm.reg}`;
        const srcVec = modrm.mod === 3 ? `${vecPrefix}${modrm.rm}` : modrm.operandText;
        const vvvvStr = vvvv !== 0 ? `${vecPrefix}${vvvv}, ` : '';
        return {
          offset,
          va,
          length,
          bytesHex: hexBytes(bytes, offset, length),
          mnemonic: mnem,
          operands: `${dstVec}, ${vvvvStr}${srcVec}`,
          flow: { kind: 'none' },
        };
      }
    }
  }

  // AVX-512 EVEX 4-byte prefix (0x62 in 64-bit mode)
  if (is64 && op === 0x62 && cursor + 4 <= end) {
    const p0 = bytes[cursor];
    const p1 = bytes[cursor + 1];
    // Valid EVEX: P0[3:2]==0 and P1[2]==1
    if ((p0 & 0x0c) === 0 && (p1 & 0x04) !== 0) {
      const mm = p0 & 0x03;
      cursor += 3; // P0, P1, P2
      const eOp = bytes[cursor++];
      const modrm = decodeModRm(bytes, cursor, end, is64, false, false, false, false);
      if (modrm) {
        cursor += modrm.consumed;
        if (
          mm === 3 ||
          (mm === 1 &&
            (eOp === 0x70 ||
              eOp === 0x71 ||
              eOp === 0x72 ||
              eOp === 0x73 ||
              eOp === 0xc2 ||
              eOp === 0xc4 ||
              eOp === 0xc5 ||
              eOp === 0xc6))
        ) {
          if (cursor < end) cursor += 1;
        }
        const length = Math.min(15, cursor - offset);
        return {
          offset,
          va,
          length,
          bytesHex: hexBytes(bytes, offset, length),
          mnemonic: 'evex_op',
          operands: modrm.operandText,
          flow: { kind: 'none' },
        };
      }
    }
  }

  // Two-byte opcode 0x0F
  if (op === 0x0f && cursor < end) {
    const op2 = bytes[cursor++];

    // Intel CET endbr64 (F3 0F 1E FA) / endbr32 (F3 0F 1E FB)
    if (op2 === 0x1e && hasF3Prefix && cursor < end && (bytes[cursor] === 0xfa || bytes[cursor] === 0xfb)) {
      const cetByte = bytes[cursor++];
      const len = cursor - offset;
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: cetByte === 0xfa ? 'endbr64' : 'endbr32',
        operands: '',
        flow: { kind: 'none' },
      };
    }

    // Jcc rel32: 0F 80..8F
    if (op2 >= 0x80 && op2 <= 0x8f && cursor + 4 <= end) {
      const rel = readInt32(bytes, cursor);
      cursor += 4;
      const len = cursor - offset;
      const targetVa = va + BigInt(len) + BigInt(rel);
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: JCC_NAMES[op2 - 0x80],
        operands: `0x${targetVa.toString(16)}`,
        flow: { kind: 'jcc_rel', targetVa },
      };
    }

    // 0F 01: xgetbv / rdtscp / sgdt / sidt
    if (op2 === 0x01 && cursor < end) {
      const sub = bytes[cursor];
      if (sub === 0xd0 || sub === 0xf9) {
        cursor++;
        const len = cursor - offset;
        return {
          offset,
          va,
          length: len,
          bytesHex: hexBytes(bytes, offset, len),
          mnemonic: sub === 0xd0 ? 'xgetbv' : 'rdtscp',
          operands: '',
          flow: { kind: 'none' },
        };
      }
    }

    // 0F 05 syscall, 0F 0B ud2, 0F 31 rdtsc, 0F A2 cpuid, 0F 77 emms
    if (op2 === 0x05 || op2 === 0x0b || op2 === 0x31 || op2 === 0xa2 || op2 === 0x77) {
      const names: Record<number, string> = {
        0x05: 'syscall',
        0x0b: 'ud2',
        0x31: 'rdtsc',
        0xa2: 'cpuid',
        0x77: 'emms',
      };
      const len = cursor - offset;
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: names[op2],
        operands: '',
        flow: { kind: 'none' },
      };
    }

    // 0F AE: lfence / mfence / sfence / fxsave / ldmxcsr
    if (op2 === 0xae && cursor < end) {
      const b = bytes[cursor];
      if (b === 0xe8 || b === 0xf0 || b === 0xf8) {
        cursor++;
        const len = cursor - offset;
        const fence = b === 0xe8 ? 'lfence' : b === 0xf0 ? 'mfence' : 'sfence';
        return {
          offset,
          va,
          length: len,
          bytesHex: hexBytes(bytes, offset, len),
          mnemonic: fence,
          operands: '',
          flow: { kind: 'none' },
        };
      }
    }

    // BSWAP (0F C8..CF)
    if (op2 >= 0xc8 && op2 <= 0xcf) {
      const len = cursor - offset;
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: 'bswap',
        operands: regSet[(op2 - 0xc8) | (rexB ? 8 : 0)],
        flow: { kind: 'none' },
      };
    }

    // 3-byte 0F 38 / 0F 3A (SSSE3 / SSE4.1 / SSE4.2 / AES-NI / SHA / CRC32 / MOVBE)
    if ((op2 === 0x38 || op2 === 0x3a) && cursor < end) {
      const op3 = bytes[cursor++];
      const modrm = decodeModRm(bytes, cursor, end, is64, rexB, rexX, rexR, rexW);
      if (modrm) {
        cursor += modrm.consumed;
        let immTxt = '';
        if (op2 === 0x3a && cursor < end) {
          immTxt = `, 0x${bytes[cursor++].toString(16)}`;
        }
        const len = Math.max(2, cursor - offset);
        const map38: Record<number, string> = {
          0x00: 'pshufb',
          0x17: 'ptest',
          0x28: 'pmuldq',
          0x29: 'pcmpeqq',
          0x38: 'pminsb',
          0x3c: 'pmaxsb',
          0xc8: 'sha1nexte',
          0xc9: 'sha1msg1',
          0xca: 'sha1msg2',
          0xcb: 'sha256rnds2',
          0xcc: 'sha256msg1',
          0xcd: 'sha256msg2',
          0xdb: 'aesimc',
          0xdc: 'aesenc',
          0xdd: 'aesenclast',
          0xde: 'aesdec',
          0xdf: 'aesdeclast',
          0xf0: hasF2Prefix ? 'crc32' : 'movbe',
          0xf1: hasF2Prefix ? 'crc32' : 'movbe',
        };
        const map3A: Record<number, string> = {
          0x0f: 'palignr',
          0x14: 'pextrb',
          0x16: 'pextrd',
          0x20: 'pinsrb',
          0x22: 'pinsrd',
          0x44: 'pclmulqdq',
          0x63: 'pcmpistri',
          0xdf: 'aeskeygenassist',
        };
        const mnem =
          op2 === 0x38
            ? map38[op3] ?? `op_0f38_${op3.toString(16)}`
            : map3A[op3] ?? `op_0f3a_${op3.toString(16)}`;
        const dstStr = op3 === 0xf0 || op3 === 0xf1 ? regSet[modrm.reg] ?? 'r?' : `xmm${modrm.reg}`;
        const srcStr = modrm.mod === 3 && op3 !== 0xf0 && op3 !== 0xf1 ? `xmm${modrm.rm}` : modrm.operandText;
        return {
          offset,
          va,
          length: len,
          bytesHex: hexBytes(bytes, offset, len),
          mnemonic: mnem,
          operands: `${dstStr}, ${srcStr}${immTxt}`,
          flow: { kind: 'none' },
        };
      }
    }

    // Most other 0F opcodes have ModR/M
    const rmWidth0F: 8 | 16 | 32 | 64 | undefined =
      op2 === 0xb6 || op2 === 0xbe || (op2 >= 0x90 && op2 <= 0x9f)
        ? 8
        : op2 === 0xb7 || op2 === 0xbf
          ? 16
          : is64 && rexW
            ? 64
            : opSize16
              ? 16
              : 32;
    const modrm = decodeModRm(
      bytes,
      cursor,
      end,
      is64,
      rexB,
      rexX,
      rexR,
      rexW,
      rmWidth0F,
      rex !== 0,
      segPrefix
    );
    if (modrm) {
      cursor += modrm.consumed;
      let imm8Suffix = '';
      if (
        op2 === 0x70 ||
        op2 === 0x71 ||
        op2 === 0x72 ||
        op2 === 0x73 ||
        op2 === 0xa4 ||
        op2 === 0xac ||
        op2 === 0xba ||
        op2 === 0xc2 ||
        op2 === 0xc4 ||
        op2 === 0xc5 ||
        op2 === 0xc6
      ) {
        if (cursor < end) imm8Suffix = `, 0x${bytes[cursor++].toString(16)}`;
      }
      const len = cursor - offset;
      let mnem = `op_0f_${op2.toString(16)}`;
      if (op2 === 0x1f) mnem = 'nop';
      else if (op2 >= 0x40 && op2 <= 0x4f) mnem = `cmov${JCC_NAMES[op2 - 0x40].slice(1)}`;
      else if (op2 >= 0x90 && op2 <= 0x9f) mnem = `set${JCC_NAMES[op2 - 0x90].slice(1)}`;
      else if (op2 === 0xb6 || op2 === 0xb7) mnem = 'movzx';
      else if (op2 === 0xbe || op2 === 0xbf) mnem = 'movsx';
      else if (op2 === 0xaf) mnem = 'imul';
      else if (op2 === 0xb8 && hasF3Prefix) mnem = 'popcnt';
      else if (op2 === 0xbc) mnem = hasF3Prefix ? 'tzcnt' : 'bsf';
      else if (op2 === 0xbd) mnem = hasF3Prefix ? 'lzcnt' : 'bsr';
      else if (op2 === 0xa3) mnem = 'bt';
      else if (op2 === 0xab) mnem = 'bts';
      else if (op2 === 0xb3) mnem = 'btr';
      else if (op2 === 0xbb) mnem = 'btc';
      else if (op2 === 0xba) {
        const btNames = ['bt', 'bt', 'bt', 'bt', 'bt', 'bts', 'btr', 'btc'];
        mnem = btNames[modrm.reg & 7];
      } else {
        const sseMap: Record<number, string> = {
          0x10: hasF3Prefix ? 'movss' : hasF2Prefix ? 'movsd' : has66Prefix ? 'movupd' : 'movups',
          0x11: hasF3Prefix ? 'movss' : hasF2Prefix ? 'movsd' : has66Prefix ? 'movupd' : 'movups',
          0x28: has66Prefix ? 'movapd' : 'movaps',
          0x29: has66Prefix ? 'movapd' : 'movaps',
          0x2a: hasF3Prefix ? 'cvtsi2ss' : hasF2Prefix ? 'cvtsi2sd' : 'cvtpi2ps',
          0x2c: hasF3Prefix ? 'cvttss2si' : hasF2Prefix ? 'cvttsd2si' : 'cvttps2pi',
          0x2e: has66Prefix ? 'ucomisd' : 'ucomiss',
          0x2f: has66Prefix ? 'comisd' : 'comiss',
          0x54: has66Prefix ? 'andpd' : 'andps',
          0x56: has66Prefix ? 'orpd' : 'orps',
          0x57: has66Prefix ? 'xorpd' : 'xorps',
          0x58: hasF3Prefix ? 'addss' : hasF2Prefix ? 'addsd' : has66Prefix ? 'addpd' : 'addps',
          0x59: hasF3Prefix ? 'mulss' : hasF2Prefix ? 'mulsd' : has66Prefix ? 'mulpd' : 'mulps',
          0x5c: hasF3Prefix ? 'subss' : hasF2Prefix ? 'subsd' : has66Prefix ? 'subpd' : 'subps',
          0x5e: hasF3Prefix ? 'divss' : hasF2Prefix ? 'divsd' : has66Prefix ? 'divpd' : 'divps',
          0x60: 'punpcklbw',
          0x61: 'punpcklwd',
          0x62: 'punpckldq',
          0x6e: rexW ? 'movq' : 'movd',
          0x6f: hasF3Prefix ? 'movdqu' : 'movdqa',
          0x70: hasF3Prefix ? 'pshufhw' : hasF2Prefix ? 'pshuflw' : 'pshufd',
          0x74: 'pcmpeqb',
          0x75: 'pcmpeqw',
          0x76: 'pcmpeqd',
          0x7e: hasF3Prefix ? 'movq' : rexW ? 'movq' : 'movd',
          0x7f: hasF3Prefix ? 'movdqu' : 'movdqa',
          0xd4: 'paddq',
          0xd6: 'movq',
          0xd7: 'pmovmskb',
          0xdb: 'pand',
          0xdf: 'pandn',
          0xeb: 'por',
          0xef: 'pxor',
          0xfe: 'paddd',
        };
        if (sseMap[op2]) mnem = sseMap[op2];
      }

      const ripTargetVa = modrm.isRipRelative ? va + BigInt(len) + BigInt(modrm.disp32) : undefined;
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: mnem,
        operands:
          mnem === 'nop' || (op2 >= 0x90 && op2 <= 0x9f)
            ? modrm.operandText
            : op2 === 0xba
              ? `${modrm.operandText}${imm8Suffix}`
              : op2 === 0xa3 || op2 === 0xab || op2 === 0xb3 || op2 === 0xbb
                ? `${modrm.operandText}, ${regSet[modrm.reg] ?? 'r?'}`
                : `${regSet[modrm.reg] ?? 'r?'}, ${modrm.operandText}${imm8Suffix}`,
        flow: { kind: 'none' },
        ...(ripTargetVa !== undefined ? { ripTargetVa } : {}),
        ...(modrm.disp32 !== 0 && !modrm.isRipRelative ? { memAbsOrDisp: BigInt(modrm.disp32 >>> 0) } : {}),
      };
    }
  }

  // Direct CALL rel32 (E8)
  if (op === 0xe8 && cursor + 4 <= end) {
    const rel = readInt32(bytes, cursor);
    cursor += 4;
    const len = cursor - offset;
    const targetVa = va + BigInt(len) + BigInt(rel);
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'call',
      operands: `0x${targetVa.toString(16)}`,
      flow: { kind: 'call_rel', targetVa },
    };
  }

  // Direct JMP rel32 (E9)
  if (op === 0xe9 && cursor + 4 <= end) {
    const rel = readInt32(bytes, cursor);
    cursor += 4;
    const len = cursor - offset;
    const targetVa = va + BigInt(len) + BigInt(rel);
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'jmp',
      operands: `0x${targetVa.toString(16)}`,
      flow: { kind: 'jmp_rel', targetVa },
    };
  }

  // Short JMP rel8 (EB)
  if (op === 0xeb && cursor + 1 <= end) {
    const rel = readInt8(bytes, cursor++);
    const len = cursor - offset;
    const targetVa = va + BigInt(len) + BigInt(rel);
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'jmp',
      operands: `short 0x${targetVa.toString(16)}`,
      flow: { kind: 'jmp_rel', targetVa },
    };
  }

  // Short Jcc rel8 (70..7F)
  if (op >= 0x70 && op <= 0x7f && cursor + 1 <= end) {
    const rel = readInt8(bytes, cursor++);
    const len = cursor - offset;
    const targetVa = va + BigInt(len) + BigInt(rel);
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: JCC_NAMES[op - 0x70],
      operands: `short 0x${targetVa.toString(16)}`,
      flow: { kind: 'jcc_rel', targetVa },
    };
  }

  // RET / RETF / INT3 / NOP / LEAVE / PUSH / POP
  if (op === 0xc3) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'ret',
      operands: '',
      flow: { kind: 'ret' },
    };
  }
  if (op === 0xc2 && cursor + 2 <= end) {
    const imm16 = readUint16(bytes, cursor);
    cursor += 2;
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'ret',
      operands: `0x${imm16.toString(16)}`,
      flow: { kind: 'ret' },
    };
  }
  if (op === 0xcc) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'int3',
      operands: '',
      flow: { kind: 'pad' },
    };
  }
  if (op === 0x90) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'nop',
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0xc9) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'leave',
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0xc8 && cursor + 3 <= end) {
    const alloc = readUint16(bytes, cursor);
    const level = bytes[cursor + 2];
    cursor += 3;
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'enter',
      operands: `0x${alloc.toString(16)}, 0x${level.toString(16)}`,
      flow: { kind: 'none' },
      immValue: BigInt(alloc),
    };
  }
  if (!is64 && (op === 0x60 || op === 0x61)) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: op === 0x60 ? 'pushad' : 'popad',
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (!is64 && op >= 0x40 && op <= 0x4f) {
    const len = cursor - offset;
    const isDec = op >= 0x48;
    const regIdx = op & 7;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: isDec ? 'dec' : 'inc',
      operands: (opSize16 ? REG16 : REG32)[regIdx],
      flow: { kind: 'none' },
      dstReg: (opSize16 ? REG16 : REG32)[regIdx],
    };
  }
  if (op >= 0x50 && op <= 0x57) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'push',
      operands: stackRegSet[(op - 0x50) | (rexB ? 8 : 0)],
      flow: { kind: 'none' },
    };
  }
  if (op >= 0x58 && op <= 0x5f) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'pop',
      operands: stackRegSet[(op - 0x58) | (rexB ? 8 : 0)],
      flow: { kind: 'none' },
    };
  }

  // PUSH imm8 / imm32
  if (op === 0x6a && cursor + 1 <= end) {
    const imm = readInt8(bytes, cursor++);
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'push',
      operands: `0x${(imm & 0xff).toString(16)}`,
      flow: { kind: 'none' },
    };
  }
  if (op === 0x68 && cursor + (opSize16 ? 2 : 4) <= end) {
    const imm = opSize16 ? readUint16(bytes, cursor) : readUint32(bytes, cursor);
    cursor += opSize16 ? 2 : 4;
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'push',
      operands: `0x${imm.toString(16)}`,
      flow: { kind: 'none' },
      immValue: BigInt(imm >>> 0),
    };
  }

  // MOV reg, imm (B0..BF)
  if (op >= 0xb0 && op <= 0xb7 && cursor + 1 <= end) {
    const imm = bytes[cursor++];
    const len = cursor - offset;
    const regIdx = (op - 0xb0) | (rexB ? 8 : 0);
    const dstReg = (rex !== 0 ? REG8_REX[regIdx] : REG8[regIdx]) ?? `r${regIdx}b`;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'mov',
      operands: `${dstReg}, 0x${imm.toString(16)}`,
      flow: { kind: 'none' },
      dstReg,
      immValue: BigInt(imm),
    };
  }
  if (op >= 0xb8 && op <= 0xbf) {
    const immLen = is64 && rexW ? 8 : opSize16 ? 2 : 4;
    if (cursor + immLen <= end) {
      let immValBig = 0n;
      let immStr = '0x0';
      if (immLen === 8) {
        const lo = BigInt(readUint32(bytes, cursor));
        const hi = BigInt(readUint32(bytes, cursor + 4));
        immValBig = (hi << 32n) | lo;
        immStr = `0x${immValBig.toString(16)}`;
      } else if (immLen === 2) {
        const v = readUint16(bytes, cursor);
        immValBig = BigInt(v);
        immStr = `0x${v.toString(16)}`;
      } else {
        const v = readUint32(bytes, cursor);
        immValBig = BigInt(v >>> 0);
        immStr = `0x${(v >>> 0).toString(16)}`;
      }
      cursor += immLen;
      const len = cursor - offset;
      const dstReg = regSet[(op - 0xb8) | (rexB ? 8 : 0)];
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: 'mov',
        operands: `${dstReg}, ${immStr}`,
        flow: { kind: 'none' },
        dstReg,
        immValue: immValBig,
      };
    }
  }

  // ALU al/eax, imm (04, 05, 0C, 0D, 14, 15, 1C, 1D, 24, 25, 2C, 2D, 34, 35, 3C, 3D, A8, A9)
  if (
    (op < 0x40 && ((op & 7) === 4 || (op & 7) === 5)) ||
    op === 0xa8 ||
    op === 0xa9
  ) {
    const isByte = (op & 1) === 0;
    const immLen = isByte ? 1 : opSize16 ? 2 : 4;
    if (cursor + immLen <= end) {
      const imm = isByte
        ? bytes[cursor]
        : opSize16
          ? readUint16(bytes, cursor)
          : readUint32(bytes, cursor);
      cursor += immLen;
      const len = cursor - offset;
      const aluNames = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
      const mnem = op >= 0xa8 ? 'test' : aluNames[(op >> 3) & 7];
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: mnem,
        operands: `${isByte ? 'al' : is64 && rexW ? 'rax' : 'eax'}, 0x${imm.toString(16)}`,
        flow: { kind: 'none' },
      };
    }
  }

  // Group 5 (0xFF): INC/DEC/CALL/JMP/PUSH
  if (op === 0xff) {
    const modrm = decodeModRm(bytes, cursor, end, is64, rexB, rexX, rexR, rexW);
    if (modrm) {
      cursor += modrm.consumed;
      const len = cursor - offset;
      const subOp = modrm.reg & 7;
      if (subOp === 2 || subOp === 4) {
        const isCall = subOp === 2;
        let flow: DecodedControlFlow = isCall
          ? { kind: 'call_indirect' }
          : { kind: 'jmp_indirect' };

        if (modrm.isRipRelative) {
          const slotVa = va + BigInt(len) + BigInt(modrm.disp32);
          flow = isCall
            ? { kind: 'call_mem_abs_or_rip', slotVa }
            : { kind: 'jmp_mem_abs_or_rip', slotVa };
        } else if (modrm.isAbsMem32) {
          const slotVa = BigInt(modrm.disp32 >>> 0);
          flow = isCall
            ? { kind: 'call_mem_abs_or_rip', slotVa }
            : { kind: 'jmp_mem_abs_or_rip', slotVa };
        }

        return {
          offset,
          va,
          length: len,
          bytesHex: hexBytes(bytes, offset, len),
          mnemonic: isCall ? 'call' : 'jmp',
          operands: modrm.operandText,
          flow,
          isIndirectMemJump: !isCall && modrm.mod !== 3,
          memBaseReg: modrm.baseRegName,
          memIndexReg: modrm.indexRegName,
          memScale: modrm.scale,
          memAbsOrDisp:
            modrm.disp32 !== 0
              ? modrm.isRipRelative
                ? va + BigInt(len) + BigInt(modrm.disp32)
                : BigInt(modrm.disp32 >>> 0)
              : undefined,
        };
      }

      const grpNames = ['inc', 'dec', 'call', 'callf', 'jmp', 'jmpf', 'push', 'db'];
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: grpNames[subOp],
        operands: modrm.operandText,
        flow: { kind: 'none' },
      };
    }
  }

  // Standard 1-byte ModR/M opcodes
  const info = oneByteModRmImm(op, opSize16);
  if (info.hasModRm) {
    const isByteOp =
      op === 0x84 ||
      op === 0x86 ||
      op === 0x88 ||
      op === 0x8a ||
      op === 0xc0 ||
      op === 0xc6 ||
      op === 0xd0 ||
      op === 0xd2 ||
      op === 0xf6 ||
      op === 0xfe ||
      op === 0x80 ||
      op === 0x82 ||
      (op < 0x40 && (op & 1) === 0);
    const activeWidth: 8 | 16 | 32 | 64 = isByteOp
      ? 8
      : opSize16
        ? 16
        : is64 && rexW
          ? 64
          : 32;
    const modrm = decodeModRm(
      bytes,
      cursor,
      end,
      is64,
      rexB,
      rexX,
      rexR,
      rexW,
      activeWidth,
      rex !== 0,
      segPrefix
    );
    if (modrm) {
      cursor += modrm.consumed;
      let immBytes = info.immBytes;
      let mnem = info.name ?? `op_${op.toString(16)}`;
      if (op === 0xf6 || op === 0xf7) {
        const sub = modrm.reg & 7;
        const g3 = ['test', 'test', 'not', 'neg', 'mul', 'imul', 'div', 'idiv'];
        mnem = g3[sub];
        if (sub === 0 || sub === 1) {
          immBytes = op === 0xf6 ? 1 : opSize16 ? 2 : 4;
        }
      } else if (op === 0xfe) {
        mnem = (modrm.reg & 7) === 0 ? 'inc' : (modrm.reg & 7) === 1 ? 'dec' : 'db';
      } else if (op === 0x80 || op === 0x81 || op === 0x82 || op === 0x83) {
        const aluNames = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
        mnem = aluNames[modrm.reg & 7];
      } else if (op === 0xc0 || op === 0xc1 || (op >= 0xd0 && op <= 0xd3)) {
        const shiftNames = ['rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sal', 'sar'];
        mnem = shiftNames[modrm.reg & 7];
      } else if (op >= 0xd8 && op <= 0xdf) {
        const fpuNames = ['fadd', 'fmul', 'fcom', 'fcomp', 'fsub', 'fsubr', 'fdiv', 'fdivr'];
        mnem = op === 0xd9 ? ['fld', 'fxch', 'fst', 'fstp', 'fldenv', 'fldcw', 'fnstenv', 'fnstcw'][modrm.reg & 7]
          : op === 0xdb || op === 0xdf ? ['fild', 'fisttp', 'fist', 'fistp', 'fpu_op', 'fld', 'fpu_op', 'fstp'][modrm.reg & 7]
            : fpuNames[modrm.reg & 7];
      }

      let immText = '';
      let parsedImm: bigint | undefined;
      if (immBytes > 0 && cursor + immBytes <= end) {
        const immVal =
          immBytes === 1
            ? readInt8(bytes, cursor)
            : immBytes === 2
              ? readUint16(bytes, cursor)
              : readUint32(bytes, cursor);
        cursor += immBytes;
        parsedImm = BigInt(immVal >>> 0);
        immText =
          immVal < 0 ? `-0x${(-immVal).toString(16)}` : `0x${(immVal >>> 0).toString(16)}`;
      }

      const len = cursor - offset;
      const activeRegTable = isByteOp
        ? rex !== 0
          ? REG8_REX
          : REG8
        : opSize16
          ? REG16
          : regSet;
      const regName = activeRegTable[modrm.reg] ?? `r${modrm.reg}`;
      const dstFirst = op === 0x8d || op === 0x8b || op === 0x8a || op === 0x63 || (op < 0x40 && (op & 2) !== 0);
      const operands = immText
        ? `${modrm.operandText}, ${immText}`
        : dstFirst
          ? `${regName}, ${modrm.operandText}`
          : `${modrm.operandText}, ${regName}`;

      const ripTargetVa = modrm.isRipRelative ? va + BigInt(len) + BigInt(modrm.disp32) : undefined;
      const isSelfXor =
        mnem === 'xor' &&
        modrm.mod === 3 &&
        modrm.reg === modrm.rm &&
        !immText;

      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: mnem,
        operands,
        flow: { kind: 'none' },
        ...(ripTargetVa !== undefined ? { ripTargetVa } : {}),
        ...(modrm.isAbsMem32 ? { memAbsOrDisp: BigInt(modrm.disp32 >>> 0) } : {}),
        ...(modrm.disp32 !== 0 && !modrm.isRipRelative && !modrm.isAbsMem32
          ? { memAbsOrDisp: BigInt(modrm.disp32 >>> 0) }
          : {}),
        ...(modrm.baseRegName ? { memBaseReg: modrm.baseRegName } : {}),
        ...(modrm.indexRegName ? { memIndexReg: modrm.indexRegName } : {}),
        ...(modrm.scale ? { memScale: modrm.scale } : {}),
        ...(parsedImm !== undefined ? { immValue: parsedImm } : {}),
        ...(immText && modrm.mod === 3 ? { dstReg: modrm.operandText } : {}),
        ...(!immText && dstFirst ? { dstReg: regName, srcReg: modrm.mod === 3 ? modrm.operandText : undefined } : {}),
        ...(!immText && !dstFirst && modrm.mod === 3 ? { dstReg: modrm.operandText, srcReg: regName } : {}),
        ...(isSelfXor ? { isSelfXor: true } : {}),
      };
    }
  }

  // MOV al/ax/eax/rax, [moffs] (A0, A1) and MOV [moffs], al/ax/eax/rax (A2, A3)
  if (op >= 0xa0 && op <= 0xa3) {
    const moffsBytes = is64 ? (addrSizeOverride ? 4 : 8) : addrSizeOverride ? 2 : 4;
    if (cursor + moffsBytes <= end) {
      let addrHex = '0x0';
      if (moffsBytes === 2) {
        addrHex = `0x${readUint16(bytes, cursor).toString(16)}`;
      } else if (moffsBytes === 4) {
        addrHex = `0x${readUint32(bytes, cursor).toString(16)}`;
      } else {
        const lo = BigInt(readUint32(bytes, cursor));
        const hi = BigInt(readUint32(bytes, cursor + 4));
        addrHex = `0x${((hi << 32n) | lo).toString(16)}`;
      }
      cursor += moffsBytes;
      const len = cursor - offset;
      const acc =
        op === 0xa0 || op === 0xa2
          ? 'al'
          : is64 && rexW
            ? 'rax'
            : opSize16
              ? 'ax'
              : 'eax';
      const memOp = `${segPrefix}[${addrHex}]`;
      return {
        offset,
        va,
        length: len,
        bytesHex: hexBytes(bytes, offset, len),
        mnemonic: 'mov',
        operands: op === 0xa0 || op === 0xa1 ? `${acc}, ${memOp}` : `${memOp}, ${acc}`,
        flow: { kind: 'none' },
      };
    }
  }

  // Misc 1-byte instructions: xchg ax/eax/rax, reg (91..97), cbw/cwde/cdqe (98), cdq/cqo (99),
  // pushf/popf (9C/9D), sahf/lahf (9E/9F), string ops (A4..AF), xlatb (D7), flags (F8..FD), int/loop
  if (op >= 0x91 && op <= 0x97) {
    const len = cursor - offset;
    const targetReg = regSet[(op - 0x90) | (rexB ? 8 : 0)];
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'xchg',
      operands: `${regSet[0]}, ${targetReg}`,
      flow: { kind: 'none' },
    };
  }
  if (op === 0x98) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: is64 && rexW ? 'cdqe' : opSize16 ? 'cbw' : 'cwde',
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0x99) {
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: is64 && rexW ? 'cqo' : 'cdq',
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0x9c || op === 0x9d || op === 0x9e || op === 0x9f || op === 0xd7) {
    const map1: Record<number, string> = {
      0x9c: is64 ? 'pushfq' : 'pushfd',
      0x9d: is64 ? 'popfq' : 'popfd',
      0x9e: 'sahf',
      0x9f: 'lahf',
      0xd7: 'xlatb',
    };
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: map1[op],
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0xa4 || op === 0xa5 || op === 0xa6 || op === 0xa7 || op === 0xaa || op === 0xab || op === 0xac || op === 0xad || op === 0xae || op === 0xaf) {
    const sz = (op & 1) === 0 ? 'b' : is64 && rexW ? 'q' : opSize16 ? 'w' : 'd';
    const base =
      op <= 0xa5 ? 'movs' : op <= 0xa7 ? 'cmps' : op <= 0xab ? 'stos' : op <= 0xad ? 'lods' : 'scas';
    const rep = hasF3Prefix ? 'rep ' : hasF2Prefix ? 'repne ' : '';
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: `${rep}${base}${sz}`,
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op >= 0xf8 && op <= 0xfd) {
    const flagOps = ['clc', 'stc', 'cli', 'sti', 'cld', 'std'];
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: flagOps[op - 0xf8],
      operands: '',
      flow: { kind: 'none' },
    };
  }
  if (op === 0xcd && cursor + 1 <= end) {
    const imm = bytes[cursor++];
    const len = cursor - offset;
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: 'int',
      operands: `0x${imm.toString(16)}`,
      flow: { kind: 'none' },
      immValue: BigInt(imm),
    };
  }
  if (op >= 0xe0 && op <= 0xe3 && cursor + 1 <= end) {
    const rel = readInt8(bytes, cursor++);
    const len = cursor - offset;
    const targetVa = va + BigInt(len) + BigInt(rel);
    const loopNames = ['loopne', 'loope', 'loop', is64 ? 'jrcxz' : 'jecxz'];
    return {
      offset,
      va,
      length: len,
      bytesHex: hexBytes(bytes, offset, len),
      mnemonic: loopNames[op - 0xe0],
      operands: `0x${targetVa.toString(16)}`,
      flow: { kind: 'jcc_rel', targetVa },
    };
  }

  // Single-byte fallback (never gets stuck)
  const len = Math.max(1, cursor - offset);
  return {
    offset,
    va,
    length: len,
    bytesHex: hexBytes(bytes, offset, len),
    mnemonic: 'db',
    operands: `0x${op.toString(16)}`,
    flow: { kind: 'none' },
  };
}

/**
 * Decodes a contiguous sequence of x86/x64 instructions inside `[startOff, endOff)`.
 */
export function disassembleRange(
  bytes: Uint8Array,
  startOff: number,
  endOff: number,
  startVa: bigint,
  is64: boolean,
  maxInstructions = 12000
): DecodedInstruction[] {
  const instructions: DecodedInstruction[] = [];
  let pos = startOff;
  const limit = Math.min(bytes.length, endOff);

  while (pos < limit && instructions.length < maxInstructions) {
    const va = startVa + BigInt(pos - startOff);
    const insn = decodeX86Instruction(bytes, pos, limit, va, is64);
    instructions.push(insn);
    pos += Math.max(1, insn.length);
  }

  return instructions;
}

/**
 * Formats decoded instructions into a clean, untruncated assembly listing
 * enriched with resolved symbol names for targets and IAT slots.
 */
export function formatDisassemblyListing(
  funcName: string,
  startVa: bigint,
  instructions: DecodedInstruction[],
  symbolLookup: Map<bigint, string>,
  iatSlotLookup: Map<bigint, string>,
  vaComments?: Map<bigint, string>
): string {
  const lines: string[] = [
    `; ${funcName} @ 0x${startVa.toString(16)} (${instructions.length} instructions)`,
  ];

  for (const insn of instructions) {
    const addr = `0x${insn.va.toString(16).padStart(8, '0')}`;
    const bytesCol = insn.bytesHex.padEnd(23, ' ');
    let comment = '';

    if (insn.flow.kind === 'call_rel' || insn.flow.kind === 'jmp_rel' || insn.flow.kind === 'jcc_rel') {
      const sym = symbolLookup.get(insn.flow.targetVa);
      if (sym) comment = `  ; -> ${sym}`;
    } else if (insn.flow.kind === 'call_mem_abs_or_rip' || insn.flow.kind === 'jmp_mem_abs_or_rip') {
      const sym = iatSlotLookup.get(insn.flow.slotVa);
      if (sym) comment = `  ; IAT -> ${sym}`;
    }

    const extraComment = vaComments?.get(insn.va);
    if (extraComment) {
      comment = comment ? `${comment} | ${extraComment}` : `  ; ${extraComment}`;
    }

    const opText = insn.operands ? `${insn.mnemonic.padEnd(7, ' ')} ${insn.operands}` : insn.mnemonic;
    lines.push(`${addr}  ${bytesCol} ${opText}${comment}`);
  }

  return lines.join('\n');
}
