/**
 * Pure TypeScript deterministic binary decompression codecs & x86 branch unfilters
 * for offline PE/ELF unpacking (zero external CLI dependency):
 * - LZMA1 (Range coder + props + UPX 2-byte LZMA method 14 + `.lzma` 13-byte header)
 * - aPLib (Joergen Ibsen depack algorithm — FSG, PECompact, MEW)
 * - LZMAT (Vitaly Evseenko nibble-tagged decoder — MPRESS)
 * - UPX x86 E8/E9 branch filter reversal (filters 0x11, 0x16, 0x26, 0x46, 0x49)
 */

// ---------------------------------------------------------------------------
// UPX x86 CALL/JMP (E8 / E9) Unfilter (filters 0x49 / 0x46 / 0x26 / 0x16)
// ---------------------------------------------------------------------------

export function unfilterX86Calls(
  buf: Uint8Array,
  filterId: number,
  cto = 0
): Uint8Array {
  if (buf.length < 5 || filterId === 0) return buf;
  const out = new Uint8Array(buf);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const hasCtoFilter = filterId === 0x49 || filterId === 0x46 || filterId === 0x26;
  const bigEndianTarget = filterId === 0x49 || filterId === 0x26;

  let i = 0;
  while (i + 5 <= out.length) {
    const op = out[i];
    if (op !== 0xe8 && op !== 0xe9) {
      i++;
      continue;
    }
    // Check UPX cto tag byte (`buffer[i+1] === cto` when cto filtering was applied)
    if (hasCtoFilter && out[i + 1] !== (cto & 0xff)) {
      i++;
      continue;
    }
    let val = bigEndianTarget
      ? view.getInt32(i + 1, false)
      : view.getInt32(i + 1, true);
    if (hasCtoFilter) {
      // Clear cto tag in top byte before subtracting IP
      const u = bigEndianTarget
        ? ((out[i + 2] << 16) | (out[i + 3] << 8) | out[i + 4]) | 0
        : (out[i + 1] | (out[i + 2] << 8) | (out[i + 3] << 16)) | 0;
      val = (u - (i + 1)) | 0;
    } else {
      val = (val - (i + 1)) | 0;
    }
    view.setInt32(i + 1, val, true);
    i += 5;
  }
  return out;
}

// ---------------------------------------------------------------------------
// aPLib Pure-TS Decompressor (Joergen Ibsen `depack.c` reference algorithm)
// ---------------------------------------------------------------------------

export function decompressAplib(
  src: Uint8Array,
  expectedOutLen?: number
): Uint8Array | null {
  if (src.length < 2) return null;
  const maxOut = Math.min(64 * 1024 * 1024, Math.max(expectedOutLen ?? src.length * 12, 4096));
  const dst = new Uint8Array(maxOut);
  let inPos = 0;
  let outPos = 0;

  let tag = 0;
  let bitCount = 0;

  const getBit = (): number => {
    if (bitCount === 0) {
      if (inPos >= src.length) throw new Error('aPLib EOF');
      tag = src[inPos++];
      bitCount = 8;
    }
    bitCount--;
    return (tag >>> bitCount) & 1;
  };

  const getGamma = (): number => {
    let result = 1;
    do {
      result = (result << 1) + getBit();
      if (result > 0x01ffffff) throw new Error('aPLib overflow');
    } while (getBit() === 1);
    return result;
  };

  try {
    // First byte is always copied uncompressed
    dst[outPos++] = src[inPos++];
    let lastOffset = 0;
    let lwm = 0;

    while (inPos <= src.length && outPos < maxOut) {
      if (getBit() === 0) {
        if (inPos >= src.length) break;
        dst[outPos++] = src[inPos++];
        lwm = 0;
      } else if (getBit() === 0) {
        // 10 -> gamma offset + gamma length (or R0 reuse if lwm === 0 && offs === 2)
        let offs = getGamma();
        let len: number;
        if (lwm === 0 && offs === 2) {
          offs = lastOffset;
          len = getGamma();
        } else {
          offs -= lwm === 0 ? 3 : 2;
          if (inPos >= src.length) break;
          offs = ((offs << 8) | src[inPos++]) >>> 0;
          len = getGamma();
          if (offs >= 32000) len++;
          if (offs >= 1280) len++;
          if (offs < 128) len += 2;
        }
        if (offs === 0 || offs > outPos) return null;
        for (let k = 0; k < len && outPos < maxOut; k++) {
          dst[outPos] = dst[outPos - offs];
          outPos++;
        }
        lastOffset = offs;
        lwm = 1;
      } else if (getBit() === 0) {
        // 110 -> 7-bit short offset + 1-bit length modifier (0 -> EOF)
        if (inPos >= src.length) break;
        const b = src[inPos++];
        const offs = b >>> 1;
        const len = 2 + (b & 1);
        if (offs === 0) break; // End of stream
        if (offs > outPos) return null;
        for (let k = 0; k < len && outPos < maxOut; k++) {
          dst[outPos] = dst[outPos - offs];
          outPos++;
        }
        lastOffset = offs;
        lwm = 1;
      } else {
        // 111 -> 4-bit immediate small offset (0 -> emit 0x00, else 1 byte from dst[outPos - offs])
        const offs = (getBit() << 3) | (getBit() << 2) | (getBit() << 1) | getBit();
        if (offs === 0) {
          dst[outPos++] = 0;
        } else {
          if (offs > outPos) return null;
          dst[outPos] = dst[outPos - offs];
          outPos++;
        }
        lwm = 0;
      }

      if (expectedOutLen !== undefined && outPos >= expectedOutLen) break;
    }

    return outPos > 0 ? dst.subarray(0, expectedOutLen ? Math.min(expectedOutLen, outPos) : outPos) : null;
  } catch {
    // Flux invalide ou tronqué (EOF, dépassement gamma `aPLib overflow`) :
    // ne pas retourner de sortie partielle trompeuse, laisser l'appelant retomber sur l'émulation/r reconstruction.
    return null;
  }
}

// ---------------------------------------------------------------------------
// LZMAT Pure-TS Decompressor (Vitaly Evseenko reference algorithm — MPRESS)
// ---------------------------------------------------------------------------

export function decompressLzmat(
  src: Uint8Array,
  expectedOutLen: number
): Uint8Array | null {
  if (src.length < 3 || expectedOutLen <= 0 || expectedOutLen > 64 * 1024 * 1024) {
    return null;
  }
  const dst = new Uint8Array(expectedOutLen);
  let inPos = 0;
  let outPos = 0;

  let curNib = 0;
  let nibFlag = false;

  const getU4 = (): number => {
    if (!nibFlag) {
      if (inPos >= src.length) throw new Error('LZMAT EOF');
      curNib = src[inPos++];
      nibFlag = true;
      return curNib & 0x0f;
    }
    nibFlag = false;
    return (curNib >>> 4) & 0x0f;
  };

  const getU8 = (): number => {
    if (inPos >= src.length) throw new Error('LZMAT EOF');
    if (!nibFlag) return src[inPos++];
    const hi = (curNib >>> 4) & 0x0f;
    curNib = src[inPos++];
    return ((curNib & 0x0f) << 4) | hi;
  };

  const getU16 = (): number => {
    if (!nibFlag) {
      if (inPos + 2 > src.length) throw new Error('LZMAT EOF');
      const v = src[inPos] | (src[inPos + 1] << 8);
      inPos += 2;
      return v;
    }
    if (inPos + 2 > src.length) throw new Error('LZMAT EOF');
    const hi = (curNib >>> 4) & 0x0f;
    const b0 = src[inPos++];
    const b1 = src[inPos++];
    curNib = b1;
    return hi | (b0 << 4) | ((b1 & 0x0f) << 12);
  };

  const MAX_DIST_0 = 0x80;
  const MAX_DIST_1 = 0x880;
  const MSK_0 = 0x3f;
  const MSK_1 = 0x3ff;

  try {
    // First byte literal
    dst[outPos++] = getU8();

    while (inPos < src.length && outPos < expectedOutLen) {
      let tag = getU8();
      for (let bc = 0; bc < 8 && inPos <= src.length && outPos < expectedOutLen; bc++) {
        if ((tag & 0x80) === 0) {
          dst[outPos++] = getU8();
        } else {
          // Compressed match
          let rCnt = 0;
          let rDist = 0;
          let zipLen = 0;

          if (outPos > MAX_DIST_1) {
            zipLen = getU4();
            switch (zipLen & 3) {
              case 0:
                rDist = (zipLen >>> 2) + 1;
                break;
              case 1:
                rDist = (zipLen >>> 2) + (getU4() << 2) + 1;
                break;
              case 2:
                rDist = (zipLen >>> 2) + (getU8() << 2) + 1;
                break;
              case 3:
                rDist = (zipLen >>> 2) + (getU16() << 2) + 1;
                break;
            }
            if (rDist > outPos) return null;
            zipLen = getU4();
            if (zipLen < 0x0f) {
              rCnt = zipLen + 3;
            } else {
              zipLen = getU8();
              if (zipLen < 0xff) {
                rCnt = zipLen + 0x12;
              } else {
                rCnt = getU16() + 0x111;
              }
            }
          } else {
            zipLen = getU8();
            if ((zipLen & 0x80) !== 0) {
              if ((zipLen & 0x40) !== 0) {
                rCnt = (zipLen & MSK_0) + 3;
                rDist = (zipLen >>> 6) + (getU8() << 1) + 1;
                if (rDist > MAX_DIST_0) {
                  rDist = ((rDist - 1) & MSK_1) + 1;
                }
              } else {
                rDist = (zipLen & MSK_0) + 1;
                rCnt = (zipLen >>> 6) + 3;
              }
            } else {
              rDist = (zipLen & MSK_0) + 1;
              const ext = getU4();
              rCnt = ext < 0x0f ? ext + 3 : getU8() + 0x12;
            }
            if (rDist === 0 || rDist > outPos) return null;
          }

          for (let k = 0; k < rCnt && outPos < expectedOutLen; k++) {
            dst[outPos] = dst[outPos - rDist];
            outPos++;
          }
        }
        tag = (tag << 1) & 0xff;
      }
    }

    return dst.subarray(0, outPos);
  } catch {
    return outPos > 0 ? dst.subarray(0, outPos) : null;
  }
}

// ---------------------------------------------------------------------------
// LZMA1 Pure-TS Range Decoder (LZMA SDK Reference + UPX Method 14 support)
// ---------------------------------------------------------------------------

const K_NUM_BIT_MODEL_TOTAL_BITS = 11;
const K_BIT_MODEL_TOTAL = 1 << K_NUM_BIT_MODEL_TOTAL_BITS; // 2048
const K_NUM_MOVE_BITS = 5;
const K_TOP_VALUE = 1 << 24;

export interface LzmaProps {
  lc: number;
  lp: number;
  pb: number;
}

export function decodeLzmaPropsByte(propByte: number): LzmaProps | null {
  if (propByte >= 225) return null;
  let d = propByte;
  const lc = d % 9;
  d = Math.floor(d / 9);
  const lp = d % 5;
  const pb = Math.floor(d / 5);
  return { lc, lp, pb };
}

class BitRangeDecoder {
  private src: Uint8Array;
  private pos: number;
  private range = 0xffffffff >>> 0;
  private code = 0;

  constructor(src: Uint8Array, startOffset: number) {
    this.src = src;
    this.pos = startOffset;
    // Standard 5-byte big-endian initialization (byte 0 skipped if valid stream)
    for (let i = 0; i < 5; i++) {
      this.code = ((this.code << 8) | (this.pos < this.src.length ? this.src[this.pos++] : 0)) >>> 0;
    }
  }

  public isEof(): boolean {
    return this.pos > this.src.length;
  }

  private normalize() {
    if (this.range < K_TOP_VALUE) {
      this.range = (this.range << 8) >>> 0;
      const b = this.pos < this.src.length ? this.src[this.pos++] : 0;
      this.code = ((this.code << 8) | b) >>> 0;
    }
  }

  public decodeBit(probs: Uint16Array, idx: number): number {
    const prob = probs[idx];
    const bound = ((this.range >>> K_NUM_BIT_MODEL_TOTAL_BITS) * prob) >>> 0;
    if ((this.code >>> 0) < (bound >>> 0)) {
      this.range = bound;
      probs[idx] = prob + ((K_BIT_MODEL_TOTAL - prob) >>> K_NUM_MOVE_BITS);
      this.normalize();
      return 0;
    } else {
      this.range = (this.range - bound) >>> 0;
      this.code = (this.code - bound) >>> 0;
      probs[idx] = prob - (prob >>> K_NUM_MOVE_BITS);
      this.normalize();
      return 1;
    }
  }

  public decodeDirectBits(numBits: number): number {
    let res = 0;
    for (let i = numBits; i > 0; i--) {
      this.range >>>= 1;
      const t = ((this.code - this.range) >>> 31) ^ 1;
      if (t) {
        this.code = (this.code - this.range) >>> 0;
      }
      this.normalize();
      res = (res << 1) | t;
    }
    return res >>> 0;
  }

  public bitTreeDecode(probs: Uint16Array, offset: number, numBits: number): number {
    let m = 1;
    for (let i = 0; i < numBits; i++) {
      m = (m << 1) | this.decodeBit(probs, offset + m);
    }
    return m - (1 << numBits);
  }

  public reverseBitTreeDecode(probs: Uint16Array, offset: number, numBits: number): number {
    let m = 1;
    let sym = 0;
    for (let i = 0; i < numBits; i++) {
      const bit = this.decodeBit(probs, offset + m);
      m = (m << 1) | bit;
      sym |= bit << i;
    }
    return sym;
  }
}

class LzmaLenDecoder {
  public choice = new Uint16Array(2).fill(1024);
  public low = new Uint16Array(16 * 8).fill(1024);
  public mid = new Uint16Array(16 * 8).fill(1024);
  public high = new Uint16Array(256).fill(1024);

  public decode(rc: BitRangeDecoder, posState: number): number {
    if (rc.decodeBit(this.choice, 0) === 0) {
      return rc.bitTreeDecode(this.low, posState << 3, 3);
    }
    if (rc.decodeBit(this.choice, 1) === 0) {
      return 8 + rc.bitTreeDecode(this.mid, posState << 3, 3);
    }
    return 16 + rc.bitTreeDecode(this.high, 0, 8);
  }
}

export function decompressLzmaRaw(
  src: Uint8Array,
  streamOffset: number,
  expectedOutLen: number,
  props: LzmaProps = { lc: 3, lp: 0, pb: 2 }
): Uint8Array | null {
  if (
    props.lc < 0 ||
    props.lc > 8 ||
    props.lp < 0 ||
    props.lp > 4 ||
    props.pb < 0 ||
    props.pb > 4 ||
    expectedOutLen <= 0 ||
    expectedOutLen > 64 * 1024 * 1024 ||
    streamOffset + 5 > src.length
  ) {
    return null;
  }

  const out = new Uint8Array(expectedOutLen);
  const rc = new BitRangeDecoder(src, streamOffset);

  const posStateMask = (1 << props.pb) - 1;
  const litPosMask = (1 << props.lp) - 1;
  const litProbs = new Uint16Array(0x300 * (1 << (props.lc + props.lp))).fill(1024);

  const isMatch = new Uint16Array(12 * 16).fill(1024);
  const isRep = new Uint16Array(12).fill(1024);
  const isRepG0 = new Uint16Array(12).fill(1024);
  const isRepG1 = new Uint16Array(12).fill(1024);
  const isRepG2 = new Uint16Array(12).fill(1024);
  const isRep0Long = new Uint16Array(12 * 16).fill(1024);
  const posSlot = new Uint16Array(4 * 64).fill(1024);
  const posDecoders = new Uint16Array(115).fill(1024);
  const posAlign = new Uint16Array(16).fill(1024);
  const lenDec = new LzmaLenDecoder();
  const repLenDec = new LzmaLenDecoder();

  let state = 0;
  let rep0 = 0;
  let rep1 = 0;
  let rep2 = 0;
  let rep3 = 0;
  let outPos = 0;

  try {
    while (outPos < expectedOutLen) {
      const posState = outPos & posStateMask;
      const idx = (state << 4) + posState;

      if (rc.decodeBit(isMatch, idx) === 0) {
        const prevByte = outPos > 0 ? out[outPos - 1] : 0;
        const litState = ((outPos & litPosMask) << props.lc) + (prevByte >>> (8 - props.lc));
        const base = litState * 0x300;
        let sym = 1;

        if (state >= 7) {
          let matchByte = outPos > rep0 ? out[outPos - rep0 - 1] : 0;
          while (sym < 0x100) {
            const matchBit = (matchByte >>> 7) & 1;
            matchByte = (matchByte << 1) & 0xff;
            const bit = rc.decodeBit(litProbs, base + ((1 + matchBit) << 8) + sym);
            sym = (sym << 1) | bit;
            if (matchBit !== bit) {
              while (sym < 0x100) {
                sym = (sym << 1) | rc.decodeBit(litProbs, base + sym);
              }
              break;
            }
          }
        } else {
          while (sym < 0x100) {
            sym = (sym << 1) | rc.decodeBit(litProbs, base + sym);
          }
        }

        out[outPos++] = sym & 0xff;
        state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
      } else {
        let len: number;
        if (rc.decodeBit(isRep, state) === 1) {
          if (rc.decodeBit(isRepG0, state) === 0) {
            if (rc.decodeBit(isRep0Long, idx) === 0) {
              state = state < 7 ? 9 : 11;
              if (outPos <= rep0) return null;
              out[outPos] = out[outPos - rep0 - 1];
              outPos++;
              continue;
            }
          } else {
            let dist: number;
            if (rc.decodeBit(isRepG1, state) === 0) {
              dist = rep1;
            } else {
              if (rc.decodeBit(isRepG2, state) === 0) {
                dist = rep2;
              } else {
                dist = rep3;
                rep3 = rep2;
              }
              rep2 = rep1;
            }
            rep1 = rep0;
            rep0 = dist;
          }
          len = repLenDec.decode(rc, posState) + 2;
          state = state < 7 ? 8 : 11;
        } else {
          rep3 = rep2;
          rep2 = rep1;
          rep1 = rep0;
          len = lenDec.decode(rc, posState) + 2;
          state = state < 7 ? 7 : 10;

          const lenToPos = Math.min(len - 2, 3);
          const slot = rc.bitTreeDecode(posSlot, lenToPos << 6, 6);
          if (slot >= 4) {
            const numDirect = (slot >>> 1) - 1;
            rep0 = (2 | (slot & 1)) << numDirect;
            if (slot < 14) {
              rep0 += rc.reverseBitTreeDecode(posDecoders, rep0 - slot, numDirect);
            } else {
              rep0 += rc.decodeDirectBits(numDirect - 4) << 4;
              rep0 += rc.reverseBitTreeDecode(posAlign, 0, 4);
              if (rep0 === 0xffffffff) break; // End-of-stream marker
            }
          } else {
            rep0 = slot;
          }
        }

        const dist = rep0 + 1;
        if (dist === 0 || dist > outPos) return null;
        for (let k = 0; k < len && outPos < expectedOutLen; k++) {
          out[outPos] = out[outPos - dist];
          outPos++;
        }
      }
    }

    return outPos > 0 ? out.subarray(0, outPos) : null;
  } catch {
    return outPos > 0 ? out.subarray(0, outPos) : null;
  }
}

/**
 * Decodes a standard 13-byte `.lzma` Alone stream (`props[1] + dictSize[4] + rawSize[8] + data`).
 */
export function decompressLzmaAlone(src: Uint8Array, maxFallbackLen = 32 * 1024 * 1024): Uint8Array | null {
  if (src.length < 18) return null;
  const props = decodeLzmaPropsByte(src[0]);
  if (!props) return null;
  const view = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const lo = view.getUint32(5, true);
  const hi = view.getUint32(9, true);
  const declaredLen =
    lo === 0xffffffff && hi === 0xffffffff
      ? Math.min(maxFallbackLen, src.length * 16)
      : Number(BigInt(lo) | (BigInt(hi) << 32n));
  if (!Number.isFinite(declaredLen) || declaredLen <= 0 || declaredLen > maxFallbackLen) {
    return null;
  }
  return decompressLzmaRaw(src, 13, declaredLen, props);
}

/**
 * Decodes UPX Method 14 LZMA stream (2-byte packed LZMA header + raw range stream)
 * plus UPX standard E8/E9 x86 filter reversal when `filterId !== 0`.
 */
export function decompressUpxLzma(
  src: Uint8Array,
  expectedOutLen: number,
  filterId = 0,
  cto = 0
): Uint8Array | null {
  if (src.length < 7) return null;
  // UPX stores 2 header bytes before the 5-byte RC init (first byte = props or custom lc/lp/pb)
  const candidates: Array<{ off: number; props: LzmaProps }> = [];
  const p0 = decodeLzmaPropsByte(src[0]);
  if (p0) candidates.push({ off: 2, props: p0 });
  const p1 = decodeLzmaPropsByte(src[1]);
  if (p1) candidates.push({ off: 2, props: p1 });
  // UPX compact header variant: byte0 = ((lit_ctx & 7) + ((lit_pos & 7) << 3)), byte1 = pb
  candidates.push({
    off: 2,
    props: { lc: src[0] & 7, lp: (src[0] >>> 3) & 7, pb: src[1] & 7 },
  });
  candidates.push({ off: 2, props: { lc: 3, lp: 0, pb: 2 } });

  for (const cand of candidates) {
    const dec = decompressLzmaRaw(src, cand.off, expectedOutLen, cand.props);
    if (dec && dec.length === expectedOutLen) {
      return filterId ? unfilterX86Calls(dec, filterId, cto) : dec;
    }
  }
  return null;
}
