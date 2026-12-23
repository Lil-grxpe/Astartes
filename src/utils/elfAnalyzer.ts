import type { ElfDetailedMeta, ElfSectionInfo, SoftwareProject } from '../types/architecture';
import { type CarteJsonDocument, type CarteRawFunction, parseCarteJson } from './carteAdapter';
import { buildFunctionCfgAndDeobfuscate, type FunctionCfgAnalysis, type ReclaimedCodeRange } from './cfgDeobfuscator';
import { computeShannonEntropy } from './peAnalyzer';
import { disassembleRange, formatDisassemblyListing } from './x86Decoder';

export interface ElfAnalysisOutput {
  project: SoftwareProject;
  /** Full, untruncated x86/x64 disassembly keyed by ArchNode.id */
  codeByNodeId: Record<string, string>;
}

interface RawElfSection {
  index: number;
  name: string;
  type: number;
  flags: bigint;
  addr: bigint;
  offset: number;
  size: number;
  link: number;
  info: number;
  entsize: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  alloc: boolean;
}

interface RawElfProgramHeader {
  type: number;
  flags: number;
  offset: number;
  vaddr: bigint;
  filesz: number;
  memsz: number;
}

const SHT_NAMES: Record<number, string> = {
  0: 'NULL',
  1: 'PROGBITS',
  2: 'SYMTAB',
  3: 'STRTAB',
  4: 'RELA',
  5: 'HASH',
  6: 'DYNAMIC',
  7: 'NOTE',
  8: 'NOBITS',
  9: 'REL',
  11: 'DYNSYM',
  14: 'INIT_ARRAY',
  15: 'FINI_ARRAY',
  0x6ffffff6: 'GNU_HASH',
  0x6ffffffd: 'VERDEF',
  0x6ffffffe: 'VERNEED',
  0x6fffffff: 'VERSYM',
};

const PACKER_SECTION_PATTERNS: Array<{ pattern: RegExp; packer: string }> = [
  { pattern: /^upx[0-9!]/i, packer: 'UPX' },
  { pattern: /^\.?mpress/i, packer: 'MPRESS' },
  { pattern: /^\.?vmp/i, packer: 'VMProtect' },
];

function readCString(bytes: Uint8Array, offset: number, maxLen = 256): string {
  if (offset < 0 || offset >= bytes.length) return '';
  let out = '';
  const limit = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < limit; i++) {
    const c = bytes[i];
    if (c === 0) break;
    if (c >= 32 && c <= 126) out += String.fromCharCode(c);
  }
  return out;
}

function fallbackDigestHex(bytes: Uint8Array): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const step = Math.max(1, Math.floor(bytes.length / 8192));
  for (let i = 0; i < bytes.length; i += step) {
    h1 = Math.imul(h1 ^ bytes[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ bytes[bytes.length - 1 - i], 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

function readUleb128(bytes: Uint8Array, pos: number, end: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let p = pos;
  while (p < end && shift < 35) {
    const b = bytes[p++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, next: p };
}

function readSleb128(bytes: Uint8Array, pos: number, end: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let p = pos;
  let b = 0;
  while (p < end && shift < 35) {
    b = bytes[p++];
    result |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) break;
  }
  if (shift < 32 && (b & 0x40) !== 0) {
    result |= ~0 << shift;
  }
  return { value: result, next: p };
}

function encodedPtrByteSize(enc: number, isElf64: boolean): number {
  const fmt = enc & 0x0f;
  switch (fmt) {
    case 0x00:
      return isElf64 ? 8 : 4; // DW_EH_PE_absptr
    case 0x02:
    case 0x0a:
      return 2; // udata2 / sdata2
    case 0x03:
    case 0x0b:
      return 4; // udata4 / sdata4
    case 0x04:
    case 0x0c:
      return 8; // udata8 / sdata8
    default:
      return 0;
  }
}

function readEncodedPtr(
  bytes: Uint8Array,
  view: DataView,
  pos: number,
  end: number,
  enc: number,
  fieldVa: bigint,
  isElf64: boolean,
  isRange = false
): { value: bigint; next: number } | null {
  if (enc === 0xff) return null; // DW_EH_PE_omit
  const fmt = enc & 0x0f;
  const app = enc & 0x70;
  let raw = 0n;
  let next = pos;

  if (fmt === 0x00) {
    const sz = isElf64 ? 8 : 4;
    if (pos + sz > end) return null;
    raw = isElf64 ? view.getBigUint64(pos, true) : BigInt(view.getUint32(pos, true));
    next = pos + sz;
  } else if (fmt === 0x01) {
    const u = readUleb128(bytes, pos, end);
    raw = BigInt(u.value);
    next = u.next;
  } else if (fmt === 0x02) {
    if (pos + 2 > end) return null;
    raw = BigInt(view.getUint16(pos, true));
    next = pos + 2;
  } else if (fmt === 0x03) {
    if (pos + 4 > end) return null;
    raw = BigInt(view.getUint32(pos, true));
    next = pos + 4;
  } else if (fmt === 0x04) {
    if (pos + 8 > end) return null;
    raw = view.getBigUint64(pos, true);
    next = pos + 8;
  } else if (fmt === 0x09) {
    const s = readSleb128(bytes, pos, end);
    raw = BigInt(s.value);
    next = s.next;
  } else if (fmt === 0x0a) {
    if (pos + 2 > end) return null;
    raw = BigInt(view.getInt16(pos, true));
    next = pos + 2;
  } else if (fmt === 0x0b) {
    if (pos + 4 > end) return null;
    raw = BigInt(view.getInt32(pos, true));
    next = pos + 4;
  } else if (fmt === 0x0c) {
    if (pos + 8 > end) return null;
    raw = view.getBigInt64(pos, true);
    next = pos + 8;
  } else {
    return null;
  }

  if (isRange) {
    return { value: raw < 0n ? 0n : raw, next };
  }

  let addr = raw;
  if (app === 0x10) {
    // DW_EH_PE_pcrel
    addr = fieldVa + raw;
  }
  return { value: addr, next };
}

/**
 * Parses DWARF .eh_frame CIE/FDE records to recover exact function starts and sizes
 * even on completely stripped Linux x86/x64 ELF binaries (without .symtab).
 */
function parseEhFrameFdes(
  bytes: Uint8Array,
  view: DataView,
  sec: RawElfSection,
  isElf64: boolean
): Array<{ startVa: bigint; size: number }> {
  const results: Array<{ startVa: bigint; size: number }> = [];
  const secStart = sec.offset;
  const secEnd = Math.min(bytes.length, sec.offset + sec.size);
  const cieFdeEncByOffset = new Map<number, number>();

  let pos = secStart;
  while (pos + 4 <= secEnd) {
    const recordStart = pos;
    let length = view.getUint32(pos, true);
    pos += 4;
    if (length === 0) break;

    let bodyEnd = pos + length;
    if (length === 0xffffffff) {
      if (pos + 8 > secEnd) break;
      length = Number(view.getBigUint64(pos, true));
      pos += 8;
      bodyEnd = pos + length;
    }
    if (bodyEnd > secEnd || pos + 4 > bodyEnd) break;

    const idFieldPos = pos;
    const cieId = view.getUint32(pos, true);
    pos += 4;

    if (cieId === 0) {
      // CIE record
      let fdeEncoding = 0x00; // default absptr
      if (pos < bodyEnd) {
        const version = bytes[pos++];
        let augStr = '';
        while (pos < bodyEnd && bytes[pos] !== 0) {
          augStr += String.fromCharCode(bytes[pos++]);
        }
        pos++; // null terminator
        if (version >= 4 && pos + 2 <= bodyEnd) {
          pos += 2; // address_size, segment_size
        }
        // code_alignment_factor (uleb128) & data_alignment_factor (sleb128)
        pos = readUleb128(bytes, pos, bodyEnd).next;
        pos = readSleb128(bytes, pos, bodyEnd).next;
        // return_address_register
        if (version === 1) {
          pos += 1;
        } else {
          pos = readUleb128(bytes, pos, bodyEnd).next;
        }
        // Augmentation data (if augStr starts with 'z')
        if (augStr.startsWith('z') && pos < bodyEnd) {
          const augLen = readUleb128(bytes, pos, bodyEnd);
          let ap = augLen.next;
          const augEnd = Math.min(bodyEnd, ap + augLen.value);
          for (let i = 1; i < augStr.length && ap < augEnd; i++) {
            const ch = augStr[i];
            if (ch === 'R') {
              fdeEncoding = bytes[ap++];
            } else if (ch === 'L') {
              ap += 1; // LSDA encoding byte
            } else if (ch === 'P') {
              const pEnc = bytes[ap++];
              const pSz = encodedPtrByteSize(pEnc, isElf64);
              if (pSz > 0) ap += pSz;
              else break;
            } else if (ch === 'S' || ch === 'B') {
              // signal frame / b-key flag (no extra payload bytes)
            }
          }
        }
      }
      cieFdeEncByOffset.set(recordStart, fdeEncoding);
    } else {
      // FDE record: ciePointer is relative to idFieldPos
      const cieOff = idFieldPos - cieId;
      const enc = cieFdeEncByOffset.get(cieOff) ?? 0x1b; // common default: pcrel | sdata4
      const pcBeginFieldVa = sec.addr + BigInt(pos - secStart);
      const startRes = readEncodedPtr(bytes, view, pos, bodyEnd, enc, pcBeginFieldVa, isElf64, false);
      if (startRes && startRes.value > 0n) {
        const rangeRes = readEncodedPtr(
          bytes,
          view,
          startRes.next,
          bodyEnd,
          enc,
          0n,
          isElf64,
          true
        );
        if (rangeRes && rangeRes.value > 0n && rangeRes.value < 0x10000000n) {
          results.push({ startVa: startRes.value, size: Number(rangeRes.value) });
        }
      }
    }

    pos = bodyEnd;
  }

  return results;
}

/**
 * Extracts DW_TAG_subprogram (0x2e) function names and PC ranges from DWARF 2-5
 * `.debug_info` + `.debug_abbrev` + `.debug_str` sections when present.
 */
function parseDwarfSubprograms(
  bytes: Uint8Array,
  view: DataView,
  debugInfo: RawElfSection | undefined,
  debugAbbrev: RawElfSection | undefined,
  debugStr: RawElfSection | undefined
): Array<{ startVa: bigint; size: number; name: string }> {
  if (!debugInfo || !debugAbbrev || debugInfo.size < 12 || debugAbbrev.size < 4) return [];
  const results: Array<{ startVa: bigint; size: number; name: string }> = [];
  const infoEnd = Math.min(bytes.length, debugInfo.offset + debugInfo.size);
  const abbrevEnd = Math.min(bytes.length, debugAbbrev.offset + debugAbbrev.size);

  const parseAbbrevTable = (abbrevRelOff: number) => {
    const map = new Map<
      number,
      { tag: number; hasChildren: boolean; attrs: Array<{ name: number; form: number }> }
    >();
    let ap = debugAbbrev.offset + abbrevRelOff;
    while (ap < abbrevEnd) {
      const code = readUleb128(bytes, ap, abbrevEnd);
      ap = code.next;
      if (code.value === 0) break;
      const tag = readUleb128(bytes, ap, abbrevEnd);
      ap = tag.next;
      if (ap >= abbrevEnd) break;
      const hasChildren = bytes[ap++] !== 0;
      const attrs: Array<{ name: number; form: number }> = [];
      while (ap < abbrevEnd) {
        const attrName = readUleb128(bytes, ap, abbrevEnd);
        ap = attrName.next;
        const attrForm = readUleb128(bytes, ap, abbrevEnd);
        ap = attrForm.next;
        if (attrName.value === 0 && attrForm.value === 0) break;
        if (attrForm.value === 0x21) {
          // DW_FORM_implicit_const has an inline SLEB128 constant in abbrev
          ap = readSleb128(bytes, ap, abbrevEnd).next;
        }
        attrs.push({ name: attrName.value, form: attrForm.value });
      }
      map.set(code.value, { tag: tag.value, hasChildren, attrs });
    }
    return map;
  };

  let pos = debugInfo.offset;
  while (pos + 11 <= infoEnd) {
    const unitLen = view.getUint32(pos, true);
    pos += 4;
    if (unitLen === 0 || unitLen === 0xffffffff) break;
    const cuEnd = Math.min(infoEnd, pos + unitLen);
    if (pos + 7 > cuEnd) break;

    const version = view.getUint16(pos, true);
    pos += 2;
    let abbrevOffset = 0;
    let addrSize = 8;

    if (version >= 5) {
      if (pos + 6 > cuEnd) break;
      pos += 1; // unit_type
      addrSize = bytes[pos++];
      abbrevOffset = view.getUint32(pos, true);
      pos += 4;
    } else {
      if (pos + 5 > cuEnd) break;
      abbrevOffset = view.getUint32(pos, true);
      pos += 4;
      addrSize = bytes[pos++];
    }
    if (addrSize !== 4 && addrSize !== 8) {
      pos = cuEnd;
      continue;
    }

    const abbrevMap = parseAbbrevTable(abbrevOffset);

    while (pos < cuEnd) {
      const code = readUleb128(bytes, pos, cuEnd);
      pos = code.next;
      if (code.value === 0) continue;
      const abbrev = abbrevMap.get(code.value);
      if (!abbrev) break;

      let subName = '';
      let lowPc = 0n;
      let highPcRaw = 0n;
      let highPcIsLength = false;

      for (const attr of abbrev.attrs) {
        let strVal = '';
        let numVal: bigint | null = null;
        let isAddrForm = false;

        switch (attr.form) {
          case 0x01: // DW_FORM_addr
            if (pos + addrSize > cuEnd) { pos = cuEnd; break; }
            numVal = addrSize === 8 ? view.getBigUint64(pos, true) : BigInt(view.getUint32(pos, true));
            pos += addrSize;
            isAddrForm = true;
            break;
          case 0x03: // DW_FORM_block2
            if (pos + 2 > cuEnd) { pos = cuEnd; break; }
            pos = Math.min(cuEnd, pos + 2 + view.getUint16(pos, true));
            break;
          case 0x04: // DW_FORM_block4
            if (pos + 4 > cuEnd) { pos = cuEnd; break; }
            pos = Math.min(cuEnd, pos + 4 + view.getUint32(pos, true));
            break;
          case 0x05: // DW_FORM_data2
          case 0x12: // DW_FORM_ref2
            if (pos + 2 > cuEnd) { pos = cuEnd; break; }
            numVal = BigInt(view.getUint16(pos, true));
            pos += 2;
            break;
          case 0x06: // DW_FORM_data4
          case 0x13: // DW_FORM_ref4
          case 0x17: // DW_FORM_sec_offset
            if (pos + 4 > cuEnd) { pos = cuEnd; break; }
            numVal = BigInt(view.getUint32(pos, true));
            pos += 4;
            break;
          case 0x07: // DW_FORM_data8
          case 0x14: // DW_FORM_ref8
          case 0x20: // DW_FORM_ref_sig8
            if (pos + 8 > cuEnd) { pos = cuEnd; break; }
            numVal = view.getBigUint64(pos, true);
            pos += 8;
            break;
          case 0x08: { // DW_FORM_string
            strVal = readCString(bytes, pos, Math.min(256, cuEnd - pos));
            while (pos < cuEnd && bytes[pos] !== 0) pos++;
            if (pos < cuEnd) pos++;
            break;
          }
          case 0x09: // DW_FORM_block
          case 0x18: { // DW_FORM_exprloc
            const l = readUleb128(bytes, pos, cuEnd);
            pos = Math.min(cuEnd, l.next + l.value);
            break;
          }
          case 0x0a: // DW_FORM_block1
            if (pos >= cuEnd) { pos = cuEnd; break; }
            pos = Math.min(cuEnd, pos + 1 + bytes[pos]);
            break;
          case 0x0b: // DW_FORM_data1
          case 0x0c: // DW_FORM_flag
          case 0x11: // DW_FORM_ref1
            if (pos >= cuEnd) { pos = cuEnd; break; }
            numVal = BigInt(bytes[pos++]);
            break;
          case 0x0d: { // DW_FORM_sdata
            const s = readSleb128(bytes, pos, cuEnd);
            numVal = BigInt(s.value);
            pos = s.next;
            break;
          }
          case 0x0e: // DW_FORM_strp
          case 0x1f: { // DW_FORM_line_strp
            if (pos + 4 > cuEnd) { pos = cuEnd; break; }
            const strOff = view.getUint32(pos, true);
            pos += 4;
            if (attr.form === 0x0e && debugStr && strOff < debugStr.size) {
              strVal = readCString(bytes, debugStr.offset + strOff, 256);
            }
            break;
          }
          case 0x0f: // DW_FORM_udata
          case 0x15: { // DW_FORM_ref_udata
            const u = readUleb128(bytes, pos, cuEnd);
            numVal = BigInt(u.value);
            pos = u.next;
            break;
          }
          case 0x10: // DW_FORM_ref_addr
            pos = Math.min(cuEnd, pos + (version === 2 ? addrSize : 4));
            break;
          case 0x19: // DW_FORM_flag_present
          case 0x21: // DW_FORM_implicit_const
            break;
          case 0x1a: // DW_FORM_strx
          case 0x1b: // DW_FORM_addrx
          case 0x22: // DW_FORM_loclistx
          case 0x23: // DW_FORM_rnglistx
            pos = readUleb128(bytes, pos, cuEnd).next;
            break;
          default:
            pos = cuEnd;
            break;
        }

        if (abbrev.tag === 0x2e) {
          if (attr.name === 0x03 && strVal) subName = strVal;
          else if (attr.name === 0x11 && numVal !== null) lowPc = numVal;
          else if (attr.name === 0x12 && numVal !== null) {
            highPcRaw = numVal;
            highPcIsLength = !isAddrForm;
          }
        }
        if (pos >= cuEnd) break;
      }

      if (abbrev.tag === 0x2e && subName && lowPc > 0n) {
        const size =
          highPcRaw > 0n
            ? highPcIsLength
              ? Number(highPcRaw)
              : highPcRaw > lowPc
                ? Number(highPcRaw - lowPc)
                : 0
            : 0;
        results.push({ startVa: lowPc, size: Math.min(size, 0x1000000), name: subName });
      }
    }

    pos = cuEnd;
  }

  return results;
}

/**
 * Checks whether a raw byte buffer starts with the ELF magic header (7F 45 4C 46).
 */
export function isElfBinary(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  );
}

const ELF_MACHINE_NAMES: Record<number, string> = {
  2: 'SPARC',
  3: 'x86-32',
  8: 'MIPS',
  20: 'PowerPC',
  21: 'PowerPC64',
  22: 's390x',
  40: 'ARM',
  43: 'SPARC64',
  62: 'x86-64',
  183: 'AArch64',
  243: 'RISC-V',
};

/**
 * Portable static parser for non-x86 or big-endian Linux ELF binaries (ARM, AArch64, MIPS, RISC-V, PowerPC, s390x).
 * Extracts headers, program headers, sections, hardening flags (PIE/NX/RELRO/Canary/Fortify), DT_NEEDED, and symbols
 * without x86-only disassembly, allowing seamless delegation to objdump/QEMU/Ghidra.
 */
function analyzeElfStaticMultiArch(
  bytes: Uint8Array,
  view: DataView,
  fileName: string,
  isElf64: boolean,
  isLittleEndian: boolean,
  eTypeNum: number,
  eMachine: number,
  sha256Hex?: string,
  customProjectName?: string,
): ElfAnalysisOutput {
  const machineName = ELF_MACHINE_NAMES[eMachine] ?? `EM_0x${eMachine.toString(16)}`;
  const elfType: ElfDetailedMeta['elfType'] =
    eTypeNum === 2 ? 'ET_EXEC' : eTypeNum === 3 ? 'ET_DYN' : eTypeNum === 1 ? 'ET_REL' : 'AUTRE';

  const eEntry = isElf64 ? view.getBigUint64(24, isLittleEndian) : BigInt(view.getUint32(24, isLittleEndian));
  const ePhoff = isElf64 ? Number(view.getBigUint64(32, isLittleEndian)) : view.getUint32(28, isLittleEndian);
  const eShoff = isElf64 ? Number(view.getBigUint64(40, isLittleEndian)) : view.getUint32(32, isLittleEndian);
  const ePhentsize = view.getUint16(isElf64 ? 54 : 42, isLittleEndian);
  const ePhnum = view.getUint16(isElf64 ? 56 : 44, isLittleEndian);
  const eShentsize = view.getUint16(isElf64 ? 58 : 46, isLittleEndian);
  const eShnum = view.getUint16(isElf64 ? 60 : 48, isLittleEndian);
  const eShstrndx = view.getUint16(isElf64 ? 62 : 50, isLittleEndian);

  let interpreter: string | undefined;
  let hasNxStack = true;
  let hasRelroSegment = false;
  let buildId: string | undefined;

  if (ePhoff > 0 && ePhentsize >= (isElf64 ? 56 : 32) && ePhnum > 0) {
    for (let i = 0; i < ePhnum; i++) {
      const o = ePhoff + i * ePhentsize;
      if (o + ePhentsize > bytes.length) break;
      const pType = view.getUint32(o, isLittleEndian);
      const pFlags = isElf64 ? view.getUint32(o + 4, isLittleEndian) : view.getUint32(o + 24, isLittleEndian);
      const pOffset = isElf64 ? Number(view.getBigUint64(o + 8, isLittleEndian)) : view.getUint32(o + 4, isLittleEndian);
      const pFilesz = isElf64 ? Number(view.getBigUint64(o + 32, isLittleEndian)) : view.getUint32(o + 16, isLittleEndian);
      if (pType === 3 && pOffset < bytes.length) {
        interpreter = readCString(bytes, pOffset, Math.min(256, pFilesz));
      } else if (pType === 0x6474e551) {
        hasNxStack = (pFlags & 1) === 0;
      } else if (pType === 0x6474e552) {
        hasRelroSegment = true;
      } else if (pType === 4 && !buildId && pOffset > 0 && pOffset + 12 <= bytes.length) {
        const namesz = view.getUint32(pOffset, isLittleEndian);
        const descsz = view.getUint32(pOffset + 4, isLittleEndian);
        const ntype = view.getUint32(pOffset + 8, isLittleEndian);
        const nameStart = pOffset + 12;
        const descStart = nameStart + ((namesz + 3) & ~3);
        if (ntype === 3 && descStart + descsz <= bytes.length && readCString(bytes, nameStart, namesz) === 'GNU' && descsz <= 64) {
          buildId = Array.from(bytes.subarray(descStart, descStart + descsz))
            .map((b) => b.toString(16).padStart(2, '0'))
            .join('');
        }
      }
    }
  }

  const sections: RawElfSection[] = [];
  let shstrOffset = 0;
  if (eShoff > 0 && eShentsize >= (isElf64 ? 64 : 40) && eShnum > 0) {
    if (eShstrndx < eShnum && eShoff + eShstrndx * eShentsize + eShentsize <= bytes.length) {
      const shOff = eShoff + eShstrndx * eShentsize;
      shstrOffset = isElf64 ? Number(view.getBigUint64(shOff + 24, isLittleEndian)) : view.getUint32(shOff + 16, isLittleEndian);
    }
    for (let i = 0; i < eShnum; i++) {
      const o = eShoff + i * eShentsize;
      if (o + eShentsize > bytes.length) break;
      const shName = view.getUint32(o, isLittleEndian);
      const shType = view.getUint32(o + 4, isLittleEndian);
      const shFlags = isElf64 ? view.getBigUint64(o + 8, isLittleEndian) : BigInt(view.getUint32(o + 8, isLittleEndian));
      const shAddr = isElf64 ? view.getBigUint64(o + 16, isLittleEndian) : BigInt(view.getUint32(o + 12, isLittleEndian));
      const shOffset = isElf64 ? Number(view.getBigUint64(o + 24, isLittleEndian)) : view.getUint32(o + 16, isLittleEndian);
      const shSize = isElf64 ? Number(view.getBigUint64(o + 32, isLittleEndian)) : view.getUint32(o + 20, isLittleEndian);
      const shLink = view.getUint32(isElf64 ? o + 40 : o + 24, isLittleEndian);
      const shInfo = view.getUint32(isElf64 ? o + 44 : o + 28, isLittleEndian);
      const shEntsize = isElf64 ? Number(view.getBigUint64(o + 56, isLittleEndian)) : view.getUint32(o + 36, isLittleEndian);
      const sliceEnd = shType === 8 ? shOffset : Math.min(bytes.length, shOffset + Math.max(0, shSize));
      const entropy = shType !== 8 && shOffset < sliceEnd ? computeShannonEntropy(bytes.subarray(shOffset, sliceEnd)) : 0;
      sections.push({
        index: i,
        name: shstrOffset > 0 ? readCString(bytes, shstrOffset + shName, 128) : `sec_${i}`,
        type: shType,
        flags: shFlags,
        addr: shAddr,
        offset: shOffset,
        size: shSize,
        link: shLink,
        info: shInfo,
        entsize: shEntsize,
        entropy,
        executable: (shFlags & 4n) !== 0n,
        writable: (shFlags & 1n) !== 0n,
        alloc: (shFlags & 2n) !== 0n,
      });
    }
  }

  let hasBindNow = false;
  let hasPieFlag = false;
  const neededLibs: string[] = [];
  const dynSec = sections.find((s) => s.type === 6);
  const dynStrSec = dynSec && dynSec.link < sections.length ? sections[dynSec.link] : undefined;
  if (dynSec && dynSec.entsize >= (isElf64 ? 16 : 8)) {
    const end = Math.min(bytes.length, dynSec.offset + dynSec.size);
    for (let o = dynSec.offset; o + dynSec.entsize <= end; o += dynSec.entsize) {
      const tag = isElf64 ? Number(view.getBigInt64(o, isLittleEndian)) : view.getInt32(o, isLittleEndian);
      const val = isElf64 ? Number(view.getBigUint64(o + 8, isLittleEndian)) : view.getUint32(o + 4, isLittleEndian);
      if (tag === 0) break;
      if (tag === 1 && dynStrSec) {
        const lib = readCString(bytes, dynStrSec.offset + val, 128);
        if (lib && !neededLibs.includes(lib)) neededLibs.push(lib);
      } else if (tag === 24) {
        hasBindNow = true;
      } else if (tag === 30 && (val & 0x08) !== 0) {
        hasBindNow = true;
      } else if (tag === 0x6ffffffb) {
        if ((val & 0x01) !== 0) hasBindNow = true;
        if ((val & 0x08000000) !== 0) hasPieFlag = true;
      }
    }
  }

  const isPie = elfType === 'ET_DYN' && (hasPieFlag || Boolean(interpreter));
  const relro: ElfDetailedMeta['relro'] = hasRelroSegment ? (hasBindNow ? 'full' : 'partial') : 'none';
  let symbolCount = 0;
  let dynamicSymbolCount = 0;
  let exportedSymbolCount = 0;
  let hasCanary = false;
  let hasFortify = false;
  const importedNames: string[] = [];

  for (const s of sections) {
    if ((s.type === 2 || s.type === 11) && s.entsize >= (isElf64 ? 24 : 16)) {
      const strSec = s.link < sections.length ? sections[s.link] : undefined;
      const end = Math.min(bytes.length, s.offset + s.size);
      const count = Math.floor((end - s.offset) / s.entsize);
      if (s.type === 2) symbolCount += count;
      if (s.type === 11) dynamicSymbolCount += count;
      for (let idx = 1; idx < count; idx++) {
        const o = s.offset + idx * s.entsize;
        const stName = view.getUint32(o, isLittleEndian);
        const stInfo = bytes[isElf64 ? o + 4 : o + 12];
        const stShndx = view.getUint16(isElf64 ? o + 6 : o + 14, isLittleEndian);
        const name = strSec ? readCString(bytes, strSec.offset + stName, 128) : '';
        if (!name) continue;
        if (name.includes('__stack_chk_fail') || name.includes('__stack_chk_guard')) hasCanary = true;
        if (/_chk(@|$)/.test(name)) hasFortify = true;
        if (s.type === 11) {
          if (stShndx === 0 && importedNames.length < 80 && !importedNames.includes(name)) importedNames.push(name);
          else if (stShndx !== 0 && (stInfo >> 4) >= 1) exportedSymbolCount++;
        }
      }
    }
  }

  const isStripped = symbolCount === 0;
  const hasDebugInfo = sections.some((s) => s.name.startsWith('.debug_'));
  const elfSectionInfos: ElfSectionInfo[] = sections
    .filter((s) => s.index > 0)
    .map((s) => ({
      name: s.name || `sec_${s.index}`,
      type: SHT_NAMES[s.type] ?? `0x${s.type.toString(16)}`,
      virtualAddress: Number(s.addr),
      offset: s.offset,
      size: s.size,
      entropy: s.entropy,
      executable: s.executable,
      writable: s.writable,
      alloc: s.alloc,
    }));

  const elfDetails: ElfDetailedMeta = {
    isElf64,
    elfType,
    machine: machineName,
    endianness: isLittleEndian ? 'little' : 'big',
    isPie,
    interpreter,
    buildId,
    entryPointVa: `0x${eEntry.toString(16)}`,
    neededLibs,
    sections: elfSectionInfos,
    symbolCount,
    dynamicSymbolCount,
    exportedSymbolCount,
    pltEntryCount: 0,
    relocationCount: 0,
    ehFrameFunctionCount: 0,
    hasNxStack,
    relro,
    hasCanary,
    hasFortify,
    isStripped,
    hasDebugInfo,
  };

  const rawFunctions: CarteRawFunction[] = [
    {
      debut: `0x${eEntry.toString(16)}`,
      fin: `0x${eEntry.toString(16)}`,
      taille: 0,
      nom: '_start',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['jedi-elf-multiarch-static'],
    },
    ...importedNames.slice(0, 40).map((name, i) => ({
      debut: `0x${(i + 1).toString(16)}`,
      fin: `0x${(i + 1).toString(16)}`,
      taille: 0,
      nom: name,
      type: 'externe',
      confiance: 'confirme' as const,
      fragmente_possible: false,
      moteurs: ['elf-dynsym'],
    })),
  ];

  const doc: CarteJsonDocument = {
    schema: 1,
    binaire: {
      nom: fileName,
      sha256: sha256Hex || fallbackDigestHex(bytes),
      taille: bytes.length,
      format: isElf64 ? 'ELF64' : 'ELF32',
      machine: machineName,
      image_base: `0x${eEntry.toString(16)}`,
    },
    moteurs: {
      primaire: 'jedi-elf-multiarch-static',
      secondaire: null,
      versions: { 'jedi-elf-multiarch-static': 'multiarch-static-v1' },
    },
    couverture: {
      instructions_dans_fonctions: 0,
      instructions_total: 0,
      pct: 0,
    },
    compteurs: {
      fonctions: rawFunctions.length,
      appels_directs: 0,
      appels_queue: 0,
      sites_indirects: 0,
      desaccords: 0,
      fragmente_possible: 0,
      zones_non_cartographiees: 0,
      pointeurs_donnees: 0,
      fonctions_symboles_ajoutees: symbolCount + dynamicSymbolCount,
    },
    fonctions: rawFunctions,
    appels: [],
    appels_indirects: [],
  };

  const project = parseCarteJson(doc, customProjectName || fileName.replace(/\.[^.]+$/, ''));
  if (project.carteMeta) {
    project.carteMeta.elfDetails = elfDetails;
  }
  const archLabel = `${isElf64 ? 'ELF64' : 'ELF32'} ${machineName} (${isLittleEndian ? 'LE' : 'BE'})`;
  project.language = `Linux ${archLabel}`;
  project.description = `${archLabel} (${elfType}${isPie ? ' PIE' : ''}) — analyse statique multi-architecture (déléguer le désassemblage/décompilation à objdump, QEMU-user ou Ghidra). ${neededLibs.length} bibliothèques DT_NEEDED, ${isStripped ? 'strippé' : `${symbolCount} symboles .symtab`}.`;

  const codeByNodeId: Record<string, string> = {};
  const entryNode = project.nodes.find((n) => n.name === '_start');
  if (entryNode) {
    codeByNodeId[entryNode.id] = [
      `; ${archLabel} — Point d'entrée 0x${eEntry.toString(16)}`,
      `; Type: ${elfType} · PIE: ${isPie ? 'oui' : 'non'} · NX: ${hasNxStack ? 'oui' : 'NON'} · RELRO: ${relro} · Canary: ${hasCanary ? 'oui' : 'non'}`,
      `; Interpréteur: ${interpreter || '(statique / aucun)'}`,
      `; DT_NEEDED: ${neededLibs.join(', ') || 'aucune'}`,
      `; Note: désassemblage détaillé non intégré pour ${machineName} — utilisez Ghidra Headless ou objdump/QEMU Système 2.`,
    ].join('\n');
  }

  return { project, codeByNodeId };
}

/**
 * Complete native Linux ELF32 / ELF64 static analysis & disassembly engine.
 * Deep x86/x64 disassembly + CFG for EM_386 / EM_X86_64; portable static header/section/hardening/symbol
 * parsing for ARM, AArch64, MIPS, RISC-V, PowerPC, s390x, and big-endian ELF targets.
 */
export function analyzeElfBinaryComplete(
  bytes: Uint8Array,
  fileName: string,
  sha256Hex?: string,
  customProjectName?: string
): ElfAnalysisOutput {
  if (!isElfBinary(bytes) || bytes.length < 52) {
    throw new Error('Signature ELF (0x7F ELF) invalide ou fichier trop court.');
  }

  const eiClass = bytes[4];
  const eiData = bytes[5];
  if (eiClass !== 1 && eiClass !== 2) {
    throw new Error(`Classe ELF non reconnue (EI_CLASS=${eiClass}).`);
  }
  if (eiData !== 1 && eiData !== 2) {
    throw new Error(`Encodage ELF non reconnu (EI_DATA=${eiData}).`);
  }

  const isElf64 = eiClass === 2;
  const isLittleEndian = eiData === 1;
  if (isElf64 && bytes.length < 64) {
    throw new Error('En-tête ELF64 tronqué.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eTypeNum = view.getUint16(16, isLittleEndian);
  const eMachine = view.getUint16(18, isLittleEndian);

  if (!isLittleEndian || (eMachine !== 62 && eMachine !== 3)) {
    return analyzeElfStaticMultiArch(
      bytes,
      view,
      fileName,
      isElf64,
      isLittleEndian,
      eTypeNum,
      eMachine,
      sha256Hex,
      customProjectName,
    );
  }
  if (isElf64 && eMachine !== 62) {
    throw new Error('Incohérence d’en-tête ELF64 : architecture x86-64 (EM_X86_64) attendue.');
  }
  if (!isElf64 && eMachine !== 3) {
    throw new Error('Incohérence d’en-tête ELF32 : architecture x86-32 (EM_386) attendue.');
  }

  const elfType: ElfDetailedMeta['elfType'] =
    eTypeNum === 2 ? 'ET_EXEC' : eTypeNum === 3 ? 'ET_DYN' : eTypeNum === 1 ? 'ET_REL' : 'AUTRE';

  const eEntry = isElf64 ? view.getBigUint64(24, true) : BigInt(view.getUint32(24, true));
  const ePhoff = isElf64 ? Number(view.getBigUint64(32, true)) : view.getUint32(28, true);
  const eShoff = isElf64 ? Number(view.getBigUint64(40, true)) : view.getUint32(32, true);
  const ePhentsize = view.getUint16(isElf64 ? 54 : 42, true);
  const ePhnum = view.getUint16(isElf64 ? 56 : 44, true);
  const eShentsize = view.getUint16(isElf64 ? 58 : 46, true);
  const eShnum = view.getUint16(isElf64 ? 60 : 48, true);
  const eShstrndx = view.getUint16(isElf64 ? 62 : 50, true);

  // 1. Parse Program Headers
  const programHeaders: RawElfProgramHeader[] = [];
  let imageBase: bigint | null = null;
  let interpreter: string | undefined;
  let hasNxStack = true; // default true unless PT_GNU_STACK has PF_X
  let hasRelroSegment = false;
  let buildId: string | undefined;

  if (ePhoff > 0 && ePhentsize >= (isElf64 ? 56 : 32) && ePhnum > 0) {
    for (let i = 0; i < ePhnum; i++) {
      const o = ePhoff + i * ePhentsize;
      if (o + ePhentsize > bytes.length) break;
      const pType = view.getUint32(o, true);
      const pFlags = isElf64 ? view.getUint32(o + 4, true) : view.getUint32(o + 24, true);
      const pOffset = isElf64 ? Number(view.getBigUint64(o + 8, true)) : view.getUint32(o + 4, true);
      const pVaddr = isElf64 ? view.getBigUint64(o + 16, true) : BigInt(view.getUint32(o + 8, true));
      const pFilesz = isElf64 ? Number(view.getBigUint64(o + 32, true)) : view.getUint32(o + 16, true);
      const pMemsz = isElf64 ? Number(view.getBigUint64(o + 40, true)) : view.getUint32(o + 20, true);

      programHeaders.push({
        type: pType,
        flags: pFlags,
        offset: pOffset,
        vaddr: pVaddr,
        filesz: pFilesz,
        memsz: pMemsz,
      });

      if (pType === 1) {
        // PT_LOAD
        if (imageBase === null || pVaddr < imageBase) {
          imageBase = pVaddr;
        }
      } else if (pType === 3 && pOffset < bytes.length) {
        // PT_INTERP
        interpreter = readCString(bytes, pOffset, Math.min(256, pFilesz));
      } else if (pType === 0x6474e551) {
        // PT_GNU_STACK
        hasNxStack = (pFlags & 1) === 0;
      } else if (pType === 0x6474e552) {
        // PT_GNU_RELRO
        hasRelroSegment = true;
      } else if (pType === 4 && !buildId && pOffset > 0 && pOffset + 12 <= bytes.length) {
        // PT_NOTE -> scan for NT_GNU_BUILD_ID (type 3, name "GNU\0")
        let np = pOffset;
        const nEnd = Math.min(bytes.length, pOffset + pFilesz);
        while (np + 12 <= nEnd) {
          const namesz = view.getUint32(np, true);
          const descsz = view.getUint32(np + 4, true);
          const ntype = view.getUint32(np + 8, true);
          const nameStart = np + 12;
          const descStart = nameStart + ((namesz + 3) & ~3);
          const nextNote = descStart + ((descsz + 3) & ~3);
          if (descStart + descsz > nEnd) break;
          if (ntype === 3 && readCString(bytes, nameStart, namesz) === 'GNU' && descsz > 0 && descsz <= 64) {
            buildId = Array.from(bytes.subarray(descStart, descStart + descsz))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
            break;
          }
          if (nextNote <= np) break;
          np = nextNote;
        }
      }
    }
  }

  const resolvedImageBase = imageBase ?? 0n;

  // 2. Parse Section Headers
  const sections: RawElfSection[] = [];
  let shstrOffset = 0;
  let shstrSize = 0;

  if (eShoff > 0 && eShentsize >= (isElf64 ? 64 : 40) && eShnum > 0) {
    if (eShstrndx < eShnum) {
      const strHdrOff = eShoff + eShstrndx * eShentsize;
      if (strHdrOff + eShentsize <= bytes.length) {
        shstrOffset = isElf64
          ? Number(view.getBigUint64(strHdrOff + 24, true))
          : view.getUint32(strHdrOff + 16, true);
        shstrSize = isElf64
          ? Number(view.getBigUint64(strHdrOff + 32, true))
          : view.getUint32(strHdrOff + 20, true);
      }
    }

    for (let i = 0; i < eShnum; i++) {
      const o = eShoff + i * eShentsize;
      if (o + eShentsize > bytes.length) break;
      const shNameOff = view.getUint32(o, true);
      const shType = view.getUint32(o + 4, true);
      const shFlags = isElf64 ? view.getBigUint64(o + 8, true) : BigInt(view.getUint32(o + 8, true));
      const shAddr = isElf64 ? view.getBigUint64(o + 16, true) : BigInt(view.getUint32(o + 12, true));
      const shOffset = isElf64 ? Number(view.getBigUint64(o + 24, true)) : view.getUint32(o + 16, true);
      const shSize = isElf64 ? Number(view.getBigUint64(o + 32, true)) : view.getUint32(o + 20, true);
      const shLink = view.getUint32(isElf64 ? o + 40 : o + 24, true);
      const shInfo = view.getUint32(isElf64 ? o + 44 : o + 28, true);
      const shEntsize = isElf64 ? Number(view.getBigUint64(o + 56, true)) : view.getUint32(o + 36, true);

      const name =
        shstrOffset > 0 && shNameOff < shstrSize
          ? readCString(bytes, shstrOffset + shNameOff, 128)
          : i === 0
            ? ''
            : `sec_${i}`;

      const isNoBits = shType === 8;
      const endSlice = isNoBits ? shOffset : Math.min(bytes.length, shOffset + shSize);
      const slice =
        !isNoBits && shOffset < endSlice ? bytes.subarray(shOffset, endSlice) : new Uint8Array(0);
      const entropy = computeShannonEntropy(slice);

      sections.push({
        index: i,
        name,
        type: shType,
        flags: shFlags,
        addr: shAddr,
        offset: shOffset,
        size: shSize,
        link: shLink,
        info: shInfo,
        entsize: shEntsize,
        entropy,
        writable: (shFlags & 1n) !== 0n,
        alloc: (shFlags & 2n) !== 0n,
        executable: (shFlags & 4n) !== 0n,
      });
    }
  }

  // Also check .note.gnu.build-id section if PT_NOTE didn't yield buildId
  if (!buildId) {
    const buildIdSec = sections.find((s) => s.name === '.note.gnu.build-id' && s.size >= 16);
    if (buildIdSec && buildIdSec.offset + 16 <= bytes.length) {
      const namesz = view.getUint32(buildIdSec.offset, true);
      const descsz = view.getUint32(buildIdSec.offset + 4, true);
      const descStart = buildIdSec.offset + 12 + ((namesz + 3) & ~3);
      if (descsz > 0 && descsz <= 64 && descStart + descsz <= bytes.length) {
        buildId = Array.from(bytes.subarray(descStart, descStart + descsz))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
    }
  }

  const hasDebugInfo = sections.some((s) => s.name.startsWith('.debug_'));
  const execSections = sections.filter(
    (s) => s.executable && s.size > 0 && s.type !== 8 && s.offset < bytes.length
  );
  const pltSections = execSections.filter(
    (s) => s.name === '.plt' || s.name === '.plt.sec' || s.name === '.plt.got'
  );
  const codeSections = execSections.filter(
    (s) => s.name !== '.plt' && s.name !== '.plt.sec' && s.name !== '.plt.got'
  );

  const findExecSectionForVa = (va: bigint, list = codeSections): RawElfSection | null => {
    for (const s of list) {
      if (va >= s.addr && va < s.addr + BigInt(s.size)) return s;
    }
    return null;
  };

  const vaToFileOffset = (va: bigint): number | null => {
    for (const s of sections) {
      if (s.alloc && s.type !== 8 && s.size > 0 && va >= s.addr && va < s.addr + BigInt(s.size)) {
        const off = s.offset + Number(va - s.addr);
        if (off >= 0 && off < bytes.length) return off;
      }
    }
    for (const ph of programHeaders) {
      if (ph.type === 1 && va >= ph.vaddr && va < ph.vaddr + BigInt(ph.filesz)) {
        const off = ph.offset + Number(va - ph.vaddr);
        if (off >= 0 && off < bytes.length) return off;
      }
    }
    return null;
  };

  // 3. Parse Dynamic Section (DT_NEEDED, DT_SONAME, DT_RPATH/RUNPATH, BIND_NOW, PIE)
  const neededLibs: string[] = [];
  let soname: string | undefined;
  let rpath: string | undefined;
  let hasBindNow = false;
  let hasDf1Pie = false;

  const dynSec = sections.find((s) => s.type === 6); // SHT_DYNAMIC
  if (dynSec && dynSec.size > 0) {
    const dynStrSec = sections[dynSec.link];
    const dynStrOff = dynStrSec?.offset ?? 0;
    const dynStrSize = dynStrSec?.size ?? 0;
    const entrySize = isElf64 ? 16 : 8;
    const count = Math.floor(dynSec.size / entrySize);

    for (let i = 0; i < count; i++) {
      const o = dynSec.offset + i * entrySize;
      if (o + entrySize > bytes.length) break;
      const dTag = isElf64 ? Number(view.getBigInt64(o, true)) : view.getInt32(o, true);
      const dVal = isElf64 ? Number(view.getBigUint64(o + 8, true)) : view.getUint32(o + 4, true);
      if (dTag === 0) break; // DT_NULL

      if (dTag === 1 && dynStrOff > 0 && dVal < dynStrSize) {
        // DT_NEEDED
        const lib = readCString(bytes, dynStrOff + dVal, 256);
        if (lib) neededLibs.push(lib);
      } else if (dTag === 14 && dynStrOff > 0 && dVal < dynStrSize) {
        // DT_SONAME
        soname = readCString(bytes, dynStrOff + dVal, 256) || undefined;
      } else if ((dTag === 15 || dTag === 29) && dynStrOff > 0 && dVal < dynStrSize) {
        // DT_RPATH / DT_RUNPATH
        rpath = readCString(bytes, dynStrOff + dVal, 512) || undefined;
      } else if (dTag === 24) {
        // DT_BIND_NOW
        hasBindNow = true;
      } else if (dTag === 30) {
        // DT_FLAGS -> DF_BIND_NOW = 0x8
        if ((dVal & 0x8) !== 0) hasBindNow = true;
      } else if (dTag === 0x6ffffffb) {
        // DT_FLAGS_1 -> DF_1_NOW = 0x1, DF_1_PIE = 0x08000000
        if ((dVal & 0x1) !== 0) hasBindNow = true;
        if ((dVal & 0x08000000) !== 0) hasDf1Pie = true;
      }
    }
  }

  const relro: ElfDetailedMeta['relro'] = hasRelroSegment
    ? hasBindNow
      ? 'full'
      : 'partial'
    : 'none';
  const isPie = elfType === 'ET_DYN' && (Boolean(interpreter) || hasDf1Pie);

  // Security & structural signals
  const obfuscationSignals: NonNullable<SoftwareProject['carteMeta']>['obfuscationSignals'] = [];
  for (const sec of sections) {
    for (const sig of PACKER_SECTION_PATTERNS) {
      if (sig.pattern.test(sec.name)) {
        obfuscationSignals.push({
          category: `Section packer (${sec.name})`,
          detail: `Signature ${sig.packer} détectée sur ${sec.name} (entropie ${sec.entropy}/8).`,
          severity: 'critique',
          remediation:
            'Décompresser hors-ligne (ex. upx -d sur copie isolée) avant analyse statique complète.',
        });
      }
    }
    if (sec.entropy >= 7.1 && sec.size >= 512 && sec.alloc) {
      obfuscationSignals.push({
        category: `Haute entropie (${sec.name})`,
        detail: `Entropie de Shannon ${sec.entropy}/8 dans ${sec.name} (${sec.size.toLocaleString('fr-FR')} octets).`,
        severity: sec.executable ? 'critique' : 'attention',
        remediation:
          'Vérifier s’il s’agit de données compressées, d’actifs intégrés ou d’une charge chiffrée.',
      });
    }
    if (sec.executable && sec.writable) {
      obfuscationSignals.push({
        category: `Section W+X (${sec.name})`,
        detail: `La section ${sec.name} est simultanément inscriptible et exécutable (SHF_WRITE | SHF_EXECINSTR).`,
        severity: 'attention',
        remediation:
          'Contrôler l’existence d’un stub auto-modifiant ou d’un décompresseur en mémoire.',
      });
    }
  }
  if (!hasNxStack) {
    obfuscationSignals.push({
      category: 'Pile exécutable (NX désactivé)',
      detail: 'PT_GNU_STACK possède le drapeau PF_X : la pile mémoire est exécutable.',
      severity: 'attention',
      remediation: 'Recompiler avec -Wl,-z,noexecstack sauf besoin JIT explicite.',
    });
  }

  // Track discovered functions by VA
  interface ElfDiscoveredFunc {
    va: bigint;
    endVa: bigint;
    hasExactEnd: boolean;
    nom: string;
    type: 'interne' | 'externe';
    confiance: 'confirme' | 'analyse';
    moteurs: string[];
  }

  const funcMap = new Map<bigint, ElfDiscoveredFunc>();
  const registerFunc = (
    va: bigint,
    size: number,
    hasExactEnd: boolean,
    nom: string,
    type: 'interne' | 'externe',
    confiance: 'confirme' | 'analyse',
    engine: string
  ) => {
    const existing = funcMap.get(va);
    if (existing) {
      if (
        nom &&
        !nom.startsWith('sub_') &&
        (existing.nom.startsWith('sub_') ||
          existing.nom === '_EntryPoint' ||
          (existing.nom === '_start' && existing.moteurs.every((m) => m === 'elf-header')))
      ) {
        existing.nom = nom;
      }
      if (confiance === 'confirme') existing.confiance = 'confirme';
      if (hasExactEnd && size > 0 && (!existing.hasExactEnd || size > Number(existing.endVa - existing.va))) {
        existing.endVa = va + BigInt(size);
        existing.hasExactEnd = true;
      }
      if (!existing.moteurs.includes(engine)) existing.moteurs.push(engine);
      return;
    }
    funcMap.set(va, {
      va,
      endVa: va + BigInt(Math.max(1, size)),
      hasExactEnd: hasExactEnd && size > 0,
      nom,
      type,
      confiance,
      moteurs: [engine],
    });
  };

  if (eEntry > 0n && findExecSectionForVa(eEntry)) {
    registerFunc(eEntry, 0, false, '_start', 'interne', 'confirme', 'elf-header');
  }

  // 4. Parse Symbol Tables (.dynsym & .symtab)
  let symbolCount = 0;
  let dynamicSymbolCount = 0;
  let exportedSymbolCount = 0;
  let hasCanary = false;
  let hasFortify = false;

  const dynsymByIndex = new Map<number, { name: string; value: bigint; size: number; type: number; shndx: number }>();

  const parseSymbolSection = (sec: RawElfSection, isDynamic: boolean) => {
    const strSec = sections[sec.link];
    if (!strSec || strSec.offset >= bytes.length) return;
    const entSize = sec.entsize || (isElf64 ? 24 : 16);
    const count = Math.floor(sec.size / entSize);

    for (let i = 0; i < count; i++) {
      const o = sec.offset + i * entSize;
      if (o + entSize > bytes.length) break;

      const stName = view.getUint32(o, true);
      const stInfo = isElf64 ? bytes[o + 4] : bytes[o + 12];
      const stShndx = isElf64 ? view.getUint16(o + 6, true) : view.getUint16(o + 14, true);
      const stValue = isElf64 ? view.getBigUint64(o + 8, true) : BigInt(view.getUint32(o + 4, true));
      const stSize = isElf64 ? Number(view.getBigUint64(o + 16, true)) : view.getUint32(o + 8, true);
      const stType = stInfo & 0x0f;
      const stBind = (stInfo >> 4) & 0x0f;

      const symName =
        stName > 0 && stName < strSec.size ? readCString(bytes, strSec.offset + stName, 256) : '';

      if (isDynamic) {
        dynamicSymbolCount++;
        dynsymByIndex.set(i, { name: symName, value: stValue, size: stSize, type: stType, shndx: stShndx });
      } else {
        symbolCount++;
      }

      if (symName === '__stack_chk_fail' || symName === '__stack_chk_fail_local') {
        hasCanary = true;
      }
      if (symName.endsWith('_chk') && symName.startsWith('__')) {
        hasFortify = true;
      }

      // Defined functions (STT_FUNC=2 or STT_GNU_IFUNC=10)
      if ((stType === 2 || stType === 10) && stShndx !== 0 && stValue > 0n && symName) {
        if (findExecSectionForVa(stValue)) {
          if (isDynamic && (stBind === 1 || stBind === 2)) {
            exportedSymbolCount++;
          }
          registerFunc(
            stValue,
            stSize,
            stSize > 0,
            symName,
            'interne',
            'confirme',
            isDynamic ? 'elf-dynsym' : 'elf-symtab'
          );
        }
      }
    }
  };

  const dynsymSec = sections.find((s) => s.type === 11); // SHT_DYNSYM
  const symtabSec = sections.find((s) => s.type === 2); // SHT_SYMTAB
  if (dynsymSec) parseSymbolSection(dynsymSec, true);
  if (symtabSec) parseSymbolSection(symtabSec, false);
  const isStripped = !symtabSec || symbolCount === 0;

  // 5. Parse Relocations (.rela.plt / .rel.plt / .rela.dyn / .rel.dyn) -> GOT slots & data pointers
  let relocationCount = 0;
  const gotSlotVaToExtVa = new Map<bigint, bigint>();
  const extNameToVa = new Map<string, bigint>();
  const dataPointersByTargetVa = new Map<bigint, string[]>();
  let syntheticExtVa = 0x7f000000n;

  const getOrCreateExternalFunc = (symName: string): bigint => {
    const clean = symName || 'external_sym';
    const existing = extNameToVa.get(clean);
    if (existing) return existing;
    const va = syntheticExtVa;
    syntheticExtVa += 0x10n;
    extNameToVa.set(clean, va);
    registerFunc(va, 1, true, `${clean}@plt`, 'externe', 'confirme', 'elf-dynsym');
    return va;
  };

  for (const sec of sections) {
    if (sec.type !== 4 && sec.type !== 9) continue; // SHT_RELA (4) or SHT_REL (9)
    const isRela = sec.type === 4;
    const entSize = sec.entsize || (isElf64 ? (isRela ? 24 : 16) : isRela ? 12 : 8);
    const count = Math.floor(sec.size / entSize);
    relocationCount += count;

    for (let i = 0; i < count; i++) {
      const o = sec.offset + i * entSize;
      if (o + entSize > bytes.length) break;

      const rOffset = isElf64 ? view.getBigUint64(o, true) : BigInt(view.getUint32(o, true));
      let rSym = 0;
      let rType = 0;
      let rAddend = 0n;

      if (isElf64) {
        const rInfo = view.getBigUint64(o + 8, true);
        rSym = Number(rInfo >> 32n);
        rType = Number(rInfo & 0xffffffffn);
        if (isRela) rAddend = view.getBigInt64(o + 16, true);
      } else {
        const rInfo = view.getUint32(o + 4, true);
        rSym = rInfo >>> 8;
        rType = rInfo & 0xff;
        if (isRela) rAddend = BigInt(view.getInt32(o + 8, true));
      }

      // JUMP_SLOT (7), GLOB_DAT (6), direct symbol (1)
      const isJumpOrGot =
        (isElf64 && (rType === 7 || rType === 6 || rType === 1)) ||
        (!isElf64 && (rType === 7 || rType === 6 || rType === 1));

      if (isJumpOrGot && rSym > 0) {
        const sym = dynsymByIndex.get(rSym);
        if (sym && sym.name) {
          const extVa = getOrCreateExternalFunc(sym.name);
          gotSlotVaToExtVa.set(rOffset, extVa);
        }
      } else if ((isElf64 && rType === 8) || (!isElf64 && rType === 8)) {
        // R_X86_64_RELATIVE / R_386_RELATIVE -> record data pointers targeting executable code
        const tgtVa = isRela ? rAddend : 0n;
        if (tgtVa > 0n && findExecSectionForVa(tgtVa)) {
          const list = dataPointersByTargetVa.get(tgtVa) ?? [];
          if (list.length < 16) list.push(`0x${rOffset.toString(16)}`);
          dataPointersByTargetVa.set(tgtVa, list);
        }
      }
    }
  }

  // 6. Resolve PLT stubs (.plt, .plt.sec, .plt.got) -> GOT slot -> external function VA
  const pltStubVaToExtVa = new Map<bigint, bigint>();
  const gotBaseSec = sections.find((s) => s.name === '.got.plt') ?? sections.find((s) => s.name === '.got');
  const gotBaseVa = gotBaseSec?.addr ?? 0n;

  for (const pltSec of pltSections) {
    const endOff = Math.min(bytes.length, pltSec.offset + pltSec.size);
    const insns = disassembleRange(bytes, pltSec.offset, endOff, pltSec.addr, isElf64, 50000);
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i];
      let extVa: bigint | undefined;

      if (insn.flow.kind === 'jmp_mem_abs_or_rip') {
        extVa = gotSlotVaToExtVa.get(insn.flow.slotVa);
      } else if (!isElf64 && insn.mnemonic === 'jmp' && gotBaseVa > 0n) {
        // x86-32 PIC PLT stub: jmp dword ptr [ebx + disp32] (FF A3 disp32)
        const off = insn.offset;
        if (off + 6 <= endOff && bytes[off] === 0xff && bytes[off + 1] === 0xa3) {
          const disp = view.getInt32(off + 2, true);
          extVa = gotSlotVaToExtVa.get(gotBaseVa + BigInt(disp));
        }
      }

      if (extVa) {
        pltStubVaToExtVa.set(insn.va, extVa);
        // On CET/IBT x86-64 binaries, PLT stubs start with a 4-byte `endbr64` (f3 0f 1e fa) right before the JMP
        if (i > 0) {
          const prev = insns[i - 1];
          if (
            prev.bytesHex.startsWith('f3 0f 1e fa') ||
            prev.bytesHex.startsWith('f3 0f 1e fb')
          ) {
            pltStubVaToExtVa.set(prev.va, extVa);
          }
        }
      }
    }
  }

  // 7. Parse DWARF .eh_frame FDEs & .debug_info DW_TAG_subprogram names
  let ehFrameFunctionCount = 0;
  const ehFrameSec = sections.find((s) => s.name === '.eh_frame' && s.size > 0);
  if (ehFrameSec) {
    const fdes = parseEhFrameFdes(bytes, view, ehFrameSec, isElf64);
    ehFrameFunctionCount = fdes.length;
    for (const fde of fdes) {
      if (findExecSectionForVa(fde.startVa)) {
        registerFunc(
          fde.startVa,
          fde.size,
          true,
          `sub_${fde.startVa.toString(16)}`,
          'interne',
          'analyse',
          'elf-eh_frame'
        );
      }
    }
  }

  const debugInfoSec = sections.find((s) => s.name === '.debug_info' && s.size > 0);
  const debugAbbrevSec = sections.find((s) => s.name === '.debug_abbrev' && s.size > 0);
  const debugStrSec = sections.find((s) => s.name === '.debug_str' && s.size > 0);
  if (debugInfoSec && debugAbbrevSec) {
    const dwarfFns = parseDwarfSubprograms(bytes, view, debugInfoSec, debugAbbrevSec, debugStrSec);
    for (const dfn of dwarfFns) {
      if (findExecSectionForVa(dfn.startVa)) {
        registerFunc(
          dfn.startVa,
          dfn.size,
          dfn.size > 0,
          dfn.name,
          'interne',
          'confirme',
          'elf-dwarf'
        );
      }
    }
  }

  // Fallback prologue scan ONLY if binary has neither .symtab nor .eh_frame
  if (isStripped && ehFrameFunctionCount === 0) {
    for (const sec of codeSections) {
      const startOff = sec.offset;
      const endOff = Math.min(bytes.length, sec.offset + sec.size);
      for (let p = startOff; p + 5 <= endOff; p++) {
        const atBoundary =
          p === startOff ||
          ((p - startOff) & 0xf) === 0 ||
          bytes[p - 1] === 0xcc ||
          bytes[p - 1] === 0x90 ||
          bytes[p - 1] === 0xc3;
        if (!atBoundary) continue;
        const b0 = bytes[p];
        const b1 = bytes[p + 1];
        const b2 = bytes[p + 2];
        const b3 = bytes[p + 3];
        const isPrologue =
          (b0 === 0xf3 && b1 === 0x0f && b2 === 0x1e && (b3 === 0xfa || b3 === 0xfb)) || // endbr64/32
          (b0 === 0x55 && b1 === 0x48 && b2 === 0x89 && b3 === 0xe5) || // push rbp; mov rbp, rsp
          (!isElf64 && b0 === 0x55 && b1 === 0x89 && b2 === 0xe5); // push ebp; mov ebp, esp
        if (isPrologue) {
          const va = sec.addr + BigInt(p - sec.offset);
          if (!funcMap.has(va)) {
            registerFunc(va, 0, false, `sub_${va.toString(16)}`, 'interne', 'analyse', 'x86-prologue');
          }
        }
      }
    }
  }

  // 8. Recursive x86/x64 Control-Flow Discovery
  const worklist: bigint[] = [...funcMap.values()]
    .filter((f) => f.type === 'interne')
    .map((f) => f.va);
  const visitedSeeds = new Set<bigint>();

  while (worklist.length > 0) {
    const fnVa = worklist.pop()!;
    if (visitedSeeds.has(fnVa)) continue;
    visitedSeeds.add(fnVa);

    const fn = funcMap.get(fnVa);
    if (!fn || fn.type !== 'interne') continue;
    const sec = findExecSectionForVa(fnVa);
    if (!sec) continue;

    const fnOff = vaToFileOffset(fnVa);
    if (fnOff === null) continue;
    const secRawEnd = Math.min(bytes.length, sec.offset + sec.size);
    const maxScanEnd = fn.hasExactEnd
      ? Math.min(secRawEnd, fnOff + Number(fn.endVa - fn.va))
      : secRawEnd;

    let pos = fnOff;
    let lastCodeEnd = fnOff;
    let maxBranchTarget = fnVa;
    let insnCount = 0;
    const maxInsnsForFn = fn.hasExactEnd ? 250000 : 50000;

    while (pos < maxScanEnd && insnCount < maxInsnsForFn) {
      const va = sec.addr + BigInt(pos - sec.offset);
      const insn = disassembleRange(bytes, pos, maxScanEnd, va, isElf64, 1)[0];
      if (!insn) break;
      pos += insn.length;
      lastCodeEnd = pos;
      insnCount++;

      if (insn.flow.kind === 'call_rel') {
        const tgt = insn.flow.targetVa;
        if (!pltStubVaToExtVa.has(tgt) && findExecSectionForVa(tgt) && !funcMap.has(tgt)) {
          registerFunc(tgt, 0, false, `sub_${tgt.toString(16)}`, 'interne', 'analyse', 'x86-callgraph');
          worklist.push(tgt);
        }
      } else if (insn.flow.kind === 'jcc_rel') {
        if (insn.flow.targetVa > maxBranchTarget && insn.flow.targetVa < sec.addr + BigInt(sec.size)) {
          maxBranchTarget = insn.flow.targetVa;
        }
      } else if (insn.flow.kind === 'jmp_rel') {
        const tgt = insn.flow.targetVa;
        if (!fn.hasExactEnd) {
          if (tgt < fnVa || tgt > maxBranchTarget + 0x400n) {
            if (!pltStubVaToExtVa.has(tgt) && findExecSectionForVa(tgt) && !funcMap.has(tgt)) {
              registerFunc(tgt, 0, false, `sub_${tgt.toString(16)}`, 'interne', 'analyse', 'x86-callgraph');
              worklist.push(tgt);
            }
            if (va >= maxBranchTarget) break;
          } else if (tgt > maxBranchTarget) {
            maxBranchTarget = tgt;
          }
        }
      } else if (insn.flow.kind === 'ret' || insn.flow.kind === 'jmp_mem_abs_or_rip') {
        if (!fn.hasExactEnd && va >= maxBranchTarget) break;
      } else if (insn.flow.kind === 'pad' && !fn.hasExactEnd && va >= maxBranchTarget) {
        lastCodeEnd = pos - insn.length;
        break;
      }
    }

    if (!fn.hasExactEnd) {
      fn.endVa = fn.va + BigInt(Math.max(1, lastCodeEnd - fnOff));
    }
  }

  // Clamp non-exact function ends against next function start
  const sortedInternal = [...funcMap.values()]
    .filter((f) => f.type === 'interne')
    .sort((a, b) => (a.va < b.va ? -1 : 1));
  for (let i = 0; i < sortedInternal.length - 1; i++) {
    const curr = sortedInternal[i];
    const next = sortedInternal[i + 1];
    if (!curr.hasExactEnd && curr.endVa > next.va) {
      curr.endVa = next.va;
    }
  }

  // Build symbol & PLT/GOT name lookups for disassembly
  const symbolLookup = new Map<bigint, string>();
  for (const f of funcMap.values()) {
    symbolLookup.set(f.va, f.nom);
  }
  for (const [stubVa, extVa] of pltStubVaToExtVa.entries()) {
    const extFn = funcMap.get(extVa);
    if (extFn) symbolLookup.set(stubVa, extFn.nom);
  }
  const gotSlotNameLookup = new Map<bigint, string>();
  for (const [slotVa, extVa] of gotSlotVaToExtVa.entries()) {
    const extFn = funcMap.get(extVa);
    if (extFn) gotSlotNameLookup.set(slotVa, extFn.nom);
  }

  // 9. Full per-function x86/x64 disassembly + accurate CALL/JMP/PLT/GOT/Indirect edges
  const directCalls: CarteJsonDocument['appels'] = [];
  const indirectCalls: CarteJsonDocument['appels_indirects'] = [];
  const seenEdges = new Set<string>();
  const rawDisasmByVa = new Map<bigint, string>();
  const insnCountByVa = new Map<bigint, number>();
  const sectionNameByVa = new Map<bigint, string>();
  const cfgByVa = new Map<bigint, FunctionCfgAnalysis>();
  const reclaimedRanges: ReclaimedCodeRange[] = [];
  let totalDecodedInsns = 0;

  const memCtx = {
    bytes,
    is64: isElf64,
    imageBase: resolvedImageBase,
    vaToOffset: vaToFileOffset,
    isExecutableVa: (va: bigint) => Boolean(findExecSectionForVa(va)),
  };

  for (const fn of sortedInternal) {
    const sec = findExecSectionForVa(fn.va);
    if (!sec) continue;
    sectionNameByVa.set(fn.va, sec.name);
    const fnOff = vaToFileOffset(fn.va);
    if (fnOff === null) continue;
    const secRawEnd = Math.min(bytes.length, sec.offset + sec.size);
    const fnEndOff = Math.min(secRawEnd, fnOff + Math.max(1, Number(fn.endVa - fn.va)));

    const decoded = disassembleRange(bytes, fnOff, fnEndOff, fn.va, isElf64, 100000);
    totalDecodedInsns += decoded.length;
    insnCountByVa.set(fn.va, decoded.length);

    const cfgRes = buildFunctionCfgAndDeobfuscate(fn.nom, fn.va, fn.endVa, decoded, memCtx);
    cfgByVa.set(fn.va, cfgRes);
    reclaimedRanges.push(...cfgRes.reclaimedRanges);
    const switchByJumpVa = new Map(cfgRes.switchTables.map((st) => [st.jumpSiteVa, st]));

    rawDisasmByVa.set(
      fn.va,
      formatDisassemblyListing(fn.nom, fn.va, decoded, symbolLookup, gotSlotNameLookup, cfgRes.vaComments)
    );

    for (const insn of decoded) {
      if (insn.flow.kind === 'call_rel' || insn.flow.kind === 'jmp_rel') {
        const isTail = insn.flow.kind === 'jmp_rel';
        // Check PLT stub first, then internal function
        const pltExtVa = pltStubVaToExtVa.get(insn.flow.targetVa);
        const resolvedTgt = pltExtVa ? funcMap.get(pltExtVa) : funcMap.get(insn.flow.targetVa);
        if (resolvedTgt && resolvedTgt.va !== fn.va) {
          const key = `${fn.va.toString(16)}->${resolvedTgt.va.toString(16)}|${isTail ? 'queue' : 'direct'}`;
          if (!seenEdges.has(key)) {
            seenEdges.add(key);
            directCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: isTail ? 'queue' : 'direct',
              cible: `0x${resolvedTgt.va.toString(16)}`,
              confiance: 'confirme',
            });
          }
        }
      } else if (insn.flow.kind === 'call_mem_abs_or_rip' || insn.flow.kind === 'jmp_mem_abs_or_rip') {
        const isTail = insn.flow.kind === 'jmp_mem_abs_or_rip';
        const extVa = gotSlotVaToExtVa.get(insn.flow.slotVa);
        if (extVa) {
          const key = `${fn.va.toString(16)}->${extVa.toString(16)}|got`;
          if (!seenEdges.has(key)) {
            seenEdges.add(key);
            directCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: isTail ? 'queue' : 'direct',
              cible: `0x${extVa.toString(16)}`,
              confiance: 'confirme',
            });
          }
        } else {
          const st = isTail ? switchByJumpVa.get(insn.va) : undefined;
          if (st && st.targets.length > 0) {
            indirectCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: 'indirect',
              genre: 'saut',
              resolution: 'switch_table',
              confiance: 'confirme',
              cibles: st.targets.map((t) => `0x${t.toString(16)}`),
            });
          } else {
            indirectCalls?.push({
              depuis: `0x${insn.va.toString(16)}`,
              depuis_fonction: `0x${fn.va.toString(16)}`,
              type: 'indirect',
              genre: isTail ? 'saut' : 'appel',
              resolution: 'non_resolu',
              confiance: 'nulle',
              cibles: [],
            });
          }
        }
      } else if (insn.flow.kind === 'call_indirect' || insn.flow.kind === 'jmp_indirect') {
        const st = insn.flow.kind === 'jmp_indirect' ? switchByJumpVa.get(insn.va) : undefined;
        if (st && st.targets.length > 0) {
          indirectCalls?.push({
            depuis: `0x${insn.va.toString(16)}`,
            depuis_fonction: `0x${fn.va.toString(16)}`,
            type: 'indirect',
            genre: 'saut',
            resolution: 'switch_table',
            confiance: 'confirme',
            cibles: st.targets.map((t) => `0x${t.toString(16)}`),
          });
        } else {
          indirectCalls?.push({
            depuis: `0x${insn.va.toString(16)}`,
            depuis_fonction: `0x${fn.va.toString(16)}`,
            type: 'indirect',
            genre: insn.flow.kind === 'jmp_indirect' ? 'saut' : 'appel',
            resolution: 'non_resolu',
            confiance: 'nulle',
            cibles: [],
          });
        }
      }
    }
  }

  let reclaimedTextBytes = 0;
  for (const r of reclaimedRanges) {
    reclaimedTextBytes += Math.max(0, Number(r.endVa - r.startVa));
  }

  // Coverage metrics across code sections (.text, .init, .fini)
  const totalExecBytes = codeSections.reduce((sum, s) => sum + s.size, 0);
  const coveredExecBytes =
    sortedInternal.reduce((sum, f) => sum + Math.max(0, Number(f.endVa - f.va)), 0) + reclaimedTextBytes;
  const covPct =
    totalExecBytes > 0
      ? Number(Math.min(100, (coveredExecBytes / totalExecBytes) * 100).toFixed(4))
      : 0;

  // Keep only referenced external functions (or first 256 if unreferenced)
  const referencedExtVas = new Set<string>();
  for (const c of directCalls ?? []) {
    referencedExtVas.add(c.cible);
  }
  const sortedAllFuncs = [...funcMap.values()]
    .filter((f) => f.type === 'interne' || referencedExtVas.has(`0x${f.va.toString(16)}`))
    .sort((a, b) => (a.va < b.va ? -1 : 1));

  const doc: CarteJsonDocument = {
    schema: 1,
    binaire: {
      nom: fileName,
      sha256: sha256Hex || fallbackDigestHex(bytes),
      taille: bytes.length,
      format: isElf64 ? 'ELF64' : 'ELF32',
      machine: isElf64 ? 'x86-64' : 'x86-32',
      image_base: `0x${resolvedImageBase.toString(16)}`,
    },
    moteurs: {
      primaire: 'jedi-elf-x86-engine',
      secondaire: null,
      versions: {
        'jedi-elf-x86-engine': isElf64 ? 'elf64-x64-v1' : 'elf32-x86-v1',
      },
    },
    couverture: {
      instructions_dans_fonctions: totalDecodedInsns || coveredExecBytes,
      instructions_total: totalExecBytes,
      pct: covPct,
    },
    compteurs: {
      fonctions: sortedAllFuncs.length,
      appels_directs: directCalls?.filter((c) => c.type !== 'queue').length ?? 0,
      appels_queue: directCalls?.filter((c) => c.type === 'queue').length ?? 0,
      sites_indirects: indirectCalls?.length ?? 0,
      desaccords: 0,
      fragmente_possible: 0,
      zones_non_cartographiees: 0,
      pointeurs_donnees: dataPointersByTargetVa.size,
      fonctions_symboles_ajoutees: symbolCount + dynamicSymbolCount,
    },
    fonctions: sortedAllFuncs.map((f) => {
      const ptrs = dataPointersByTargetVa.get(f.va);
      return {
        debut: `0x${f.va.toString(16)}`,
        fin: `0x${f.endVa.toString(16)}`,
        taille: Math.max(1, Number(f.endVa - f.va)),
        nom: f.nom,
        type: f.type,
        confiance: f.confiance,
        fragmente_possible: false,
        moteurs: f.moteurs,
        ...(ptrs ? { references_donnees: ptrs } : {}),
      };
    }),
    appels: directCalls,
    appels_indirects: indirectCalls,
    zones_non_cartographiees: [],
    desaccords_moteurs: [],
  };

  const project = parseCarteJson(doc, customProjectName || fileName);
  const codeByNodeId: Record<string, string> = {};

  let sumOpaque = 0;
  let sumCff = 0;
  let sumDeadBytes = 0;
  let sumLib = 0;
  let sumSwitch = 0;
  let sumStrings = 0;

  for (const node of project.nodes) {
    if (!node.carteMeta) continue;
    try {
      const va = BigInt(node.carteMeta.debut);
      const disasm = rawDisasmByVa.get(va);
      if (disasm) {
        codeByNodeId[node.id] = disasm;
        node.hasFullCode = true;
        node.codeLanguage = 'x86asm';
        node.carteMeta.instructionCount = insnCountByVa.get(va);
        node.carteMeta.sectionName = sectionNameByVa.get(va);
        const cfg = cfgByVa.get(va);
        if (cfg) {
          node.carteMeta.cfgComplexity = cfg.cfgComplexity;
          node.carteMeta.basicBlockCount = cfg.basicBlockCount;
          node.carteMeta.opaquePredicatesFolded = cfg.opaquePredicatesFolded;
          node.carteMeta.deadCodeBytes = cfg.deadCodeBytes;
          node.carteMeta.cffDetected = cfg.cffDetected;
          node.carteMeta.cffStateCount = cfg.cffStateCount;
          node.carteMeta.switchTablesCount = cfg.switchTables.length;
          if (cfg.referencedStrings.length > 0) {
            node.carteMeta.referencedStrings = cfg.referencedStrings;
          }
          if (cfg.libraryTag) {
            node.carteMeta.libraryTag = cfg.libraryTag;
          }
          sumOpaque += cfg.opaquePredicatesFolded;
          if (cfg.cffDetected) sumCff++;
          sumDeadBytes += cfg.deadCodeBytes;
          if (cfg.libraryTag) sumLib++;
          sumSwitch += cfg.switchTables.length;
          sumStrings += cfg.referencedStrings.length;
        }
      } else if (node.carteMeta.fnType === 'externe') {
        codeByNodeId[node.id] = [
          `; Symbole dynamique ELF importé (PLT/GOT)`,
          `; Nom     : ${node.name}`,
          `; Bibliothèques DT_NEEDED : ${neededLibs.join(', ') || 'aucune'}`,
        ].join('\n');
        node.hasFullCode = true;
        node.codeLanguage = 'x86asm';
      }
    } catch {
      // ignore non-hex address
    }
  }

  const elfSectionInfos: ElfSectionInfo[] = sections
    .filter((s) => s.index > 0)
    .map((s) => ({
      name: s.name || `sec_${s.index}`,
      type: SHT_NAMES[s.type] ?? `0x${s.type.toString(16)}`,
      virtualAddress: Number(s.addr),
      offset: s.offset,
      size: s.size,
      entropy: s.entropy,
      executable: s.executable,
      writable: s.writable,
      alloc: s.alloc,
    }));

  const elfDetails: ElfDetailedMeta = {
    isElf64,
    elfType,
    machine: isElf64 ? 'x86-64' : 'x86-32',
    endianness: 'little',
    isPie,
    interpreter,
    soname,
    buildId,
    rpath,
    entryPointVa: `0x${eEntry.toString(16)}`,
    neededLibs,
    sections: elfSectionInfos,
    symbolCount,
    dynamicSymbolCount,
    exportedSymbolCount,
    pltEntryCount: new Set(pltStubVaToExtVa.values()).size,
    relocationCount,
    ehFrameFunctionCount,
    hasNxStack,
    relro,
    hasCanary,
    hasFortify,
    isStripped,
    hasDebugInfo,
  };

  if (project.carteMeta) {
    project.carteMeta.obfuscationSignals = obfuscationSignals;
    project.carteMeta.elfDetails = elfDetails;
    project.carteMeta.deobfuscationSummary = {
      opaquePredicatesFolded: sumOpaque,
      cffFunctionsDetected: sumCff,
      deadCodeBytes: sumDeadBytes,
      libraryFunctionsTagged: sumLib,
      switchTablesRecovered: sumSwitch,
      stringsExtracted: sumStrings,
      reclaimedTextBytes,
    };
  }

  project.language = isElf64 ? 'Linux ELF64 (x86-64)' : 'Linux ELF32 (x86-32)';
  project.description = `${isElf64 ? 'ELF64 x86-64' : 'ELF32 x86-32'} (${elfType}${isPie ? ' PIE' : ''}) — ${sortedAllFuncs.length} fonctions, ${neededLibs.length} bibliothèques DT_NEEDED, ${pltStubVaToExtVa.size} stubs PLT, ${ehFrameFunctionCount} FDE .eh_frame, ${isStripped ? 'strippé' : `${symbolCount} symboles .symtab`}.`;

  return { project, codeByNodeId };
}

export function parseElfBinaryToProject(
  bytes: Uint8Array,
  fileName: string,
  customProjectName?: string
): SoftwareProject {
  return analyzeElfBinaryComplete(bytes, fileName, undefined, customProjectName).project;
}
