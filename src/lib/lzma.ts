/*
 * Minimal LZMA codec for UEFI "LZMA compressed" sections.
 *
 * Stream layout (as used by the EDK2 LzmaCompress tool): 1 byte properties
 * (lc/lp/pb), 4 bytes dictionary size (LE), 8 bytes uncompressed size (LE),
 * then the raw LZMA stream. The encoder is a simple greedy/lazy hash-chain
 * encoder: valid for every conforming decoder, though not as small as 7-Zip's.
 */

const kNumBitModelTotalBits = 11;
const kBitModelTotal = 1 << kNumBitModelTotalBits;
const kNumMoveBits = 5;
const PROB_INIT = kBitModelTotal >>> 1;
const kTopValue = 1 << 24;

const kNumStates = 12;
const kNumPosBitsMax = 4;
const kNumLenToPosStates = 4;
const kNumAlignBits = 4;
const kStartPosModelIndex = 4;
const kEndPosModelIndex = 14;
const kNumFullDistances = 1 << (kEndPosModelIndex >>> 1);
const kMatchMinLen = 2;
const kMatchMaxLen = 273;

// Offsets inside the length coder probability array.
const LEN_CHOICE = 0;
const LEN_CHOICE2 = 1;
const LEN_LOW = 2;
const LEN_MID = LEN_LOW + (16 << 3);
const LEN_HIGH = LEN_MID + (16 << 3);
const LEN_PROBS = LEN_HIGH + 256;

function newProbs(n: number): Uint16Array {
  return new Uint16Array(n).fill(PROB_INIT);
}

interface Props {
  lc: number;
  lp: number;
  pb: number;
}

function splitProps(byte: number): Props {
  if (byte >= 9 * 5 * 5) {
    throw new Error("Invalid LZMA properties");
  }
  const lc = byte % 9;
  const rest = Math.floor(byte / 9);
  return { lc, lp: rest % 5, pb: Math.floor(rest / 5) };
}

class Models {
  isMatch: Uint16Array;
  isRep: Uint16Array;
  isRepG0: Uint16Array;
  isRepG1: Uint16Array;
  isRepG2: Uint16Array;
  isRep0Long: Uint16Array;
  posSlot: Uint16Array;
  posSpecial: Uint16Array;
  align: Uint16Array;
  len: Uint16Array;
  repLen: Uint16Array;
  literal: Uint16Array;

  constructor(lc: number, lp: number) {
    this.isMatch = newProbs(kNumStates << kNumPosBitsMax);
    this.isRep = newProbs(kNumStates);
    this.isRepG0 = newProbs(kNumStates);
    this.isRepG1 = newProbs(kNumStates);
    this.isRepG2 = newProbs(kNumStates);
    this.isRep0Long = newProbs(kNumStates << kNumPosBitsMax);
    this.posSlot = newProbs(kNumLenToPosStates << 6);
    this.posSpecial = newProbs(1 + kNumFullDistances - kEndPosModelIndex);
    this.align = newProbs(1 << kNumAlignBits);
    this.len = newProbs(LEN_PROBS);
    this.repLen = newProbs(LEN_PROBS);
    this.literal = newProbs(0x300 << (lc + lp));
  }
}

/* ------------------------------------------------------------------ */
/* Decoder                                                             */
/* ------------------------------------------------------------------ */

export function lzmaDecode(src: Uint8Array): Uint8Array {
  if (src.length < 13) {
    throw new Error("LZMA stream too short");
  }

  const { lc, lp, pb } = splitProps(src[0]);
  const view = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const outSizeBig = view.getBigUint64(5, true);

  if (outSizeBig > 0x7fffffffn) {
    throw new Error("LZMA output too large");
  }

  const outSize = Number(outSizeBig);
  const out = new Uint8Array(outSize);
  const m = new Models(lc, lp);

  let pos = 13;

  if (src[pos] !== 0) {
    throw new Error("Corrupt LZMA stream");
  }

  let code =
    ((src[pos + 1] << 24) |
      (src[pos + 2] << 16) |
      (src[pos + 3] << 8) |
      src[pos + 4]) >>>
    0;
  let range = 0xffffffff;
  pos += 5;

  const decodeBit = (probs: Uint16Array, idx: number): number => {
    const p = probs[idx];
    const bound = (range >>> kNumBitModelTotalBits) * p;
    let bit: number;

    if (code < bound) {
      range = bound;
      probs[idx] = p + ((kBitModelTotal - p) >>> kNumMoveBits);
      bit = 0;
    } else {
      range -= bound;
      code -= bound;
      probs[idx] = p - (p >>> kNumMoveBits);
      bit = 1;
    }

    if (range < kTopValue) {
      range = (range << 8) >>> 0;
      code = ((code << 8) | (pos < src.length ? src[pos] : 0)) >>> 0;
      pos++;
    }

    return bit;
  };

  const decodeDirect = (numBits: number): number => {
    let result = 0;

    for (let i = 0; i < numBits; i++) {
      range >>>= 1;
      let bit = 0;

      if (code >= range) {
        code -= range;
        bit = 1;
      }

      result = ((result << 1) | bit) >>> 0;

      if (range < kTopValue) {
        range = (range << 8) >>> 0;
        code = ((code << 8) | (pos < src.length ? src[pos] : 0)) >>> 0;
        pos++;
      }
    }

    return result;
  };

  const bitTree = (probs: Uint16Array, base: number, numBits: number) => {
    let idx = 1;

    for (let i = 0; i < numBits; i++) {
      idx = (idx << 1) | decodeBit(probs, base + idx);
    }

    return idx - (1 << numBits);
  };

  const reverseBitTree = (
    probs: Uint16Array,
    base: number,
    numBits: number,
  ) => {
    let idx = 1;
    let sym = 0;

    for (let i = 0; i < numBits; i++) {
      const bit = decodeBit(probs, base + idx);
      idx = (idx << 1) | bit;
      sym |= bit << i;
    }

    return sym;
  };

  const decodeLen = (probs: Uint16Array, posState: number) => {
    if (decodeBit(probs, LEN_CHOICE) === 0) {
      return bitTree(probs, LEN_LOW + (posState << 3), 3);
    }

    if (decodeBit(probs, LEN_CHOICE2) === 0) {
      return 8 + bitTree(probs, LEN_MID + (posState << 3), 3);
    }

    return 16 + bitTree(probs, LEN_HIGH, 8);
  };

  const pbMask = (1 << pb) - 1;
  const lpMask = (1 << lp) - 1;
  let state = 0;
  let rep0 = 0;
  let rep1 = 0;
  let rep2 = 0;
  let rep3 = 0;
  let outPos = 0;

  while (outPos < outSize) {
    const posState = outPos & pbMask;

    if (decodeBit(m.isMatch, (state << kNumPosBitsMax) + posState) === 0) {
      const prev = outPos > 0 ? out[outPos - 1] : 0;
      const base =
        0x300 * (((outPos & lpMask) << lc) + (prev >>> (8 - lc)));
      let symbol = 1;

      if (state >= 7) {
        let matchByte = out[outPos - rep0 - 1];

        while (symbol < 0x100) {
          const matchBit = (matchByte >>> 7) & 1;
          matchByte <<= 1;
          const bit = decodeBit(
            m.literal,
            base + ((1 + matchBit) << 8) + symbol,
          );
          symbol = (symbol << 1) | bit;

          if (matchBit !== bit) {
            break;
          }
        }
      }

      while (symbol < 0x100) {
        symbol = (symbol << 1) | decodeBit(m.literal, base + symbol);
      }

      out[outPos++] = symbol & 0xff;
      state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
      continue;
    }

    let len: number;

    if (decodeBit(m.isRep, state) !== 0) {
      if (outPos === 0) {
        throw new Error("Corrupt LZMA stream");
      }

      if (decodeBit(m.isRepG0, state) === 0) {
        if (
          decodeBit(m.isRep0Long, (state << kNumPosBitsMax) + posState) === 0
        ) {
          state = state < 7 ? 9 : 11;
          out[outPos] = out[outPos - rep0 - 1];
          outPos++;
          continue;
        }
      } else {
        let dist: number;

        if (decodeBit(m.isRepG1, state) === 0) {
          dist = rep1;
        } else {
          if (decodeBit(m.isRepG2, state) === 0) {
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

      len = decodeLen(m.repLen, posState);
      state = state < 7 ? 8 : 11;
    } else {
      rep3 = rep2;
      rep2 = rep1;
      rep1 = rep0;
      len = decodeLen(m.len, posState);
      state = state < 7 ? 7 : 10;

      const lenState = len < kNumLenToPosStates ? len : kNumLenToPosStates - 1;
      const posSlot = bitTree(m.posSlot, lenState << 6, 6);

      if (posSlot < kStartPosModelIndex) {
        rep0 = posSlot;
      } else {
        const numDirectBits = (posSlot >>> 1) - 1;
        let dist = ((2 | (posSlot & 1)) << numDirectBits) >>> 0;

        if (posSlot < kEndPosModelIndex) {
          dist +=
            reverseBitTree(
              m.posSpecial,
              dist - posSlot,
              numDirectBits,
            );
        } else {
          dist += decodeDirect(numDirectBits - kNumAlignBits) << kNumAlignBits;
          dist += reverseBitTree(m.align, 0, kNumAlignBits);
        }

        rep0 = dist >>> 0;

        if (rep0 === 0xffffffff) {
          break; // end marker
        }
      }
    }

    len += kMatchMinLen;

    if (rep0 >= outPos) {
      throw new Error("Corrupt LZMA stream (bad distance)");
    }

    if (len > outSize - outPos) {
      throw new Error("Corrupt LZMA stream (overrun)");
    }

    let from = outPos - rep0 - 1;

    for (let i = 0; i < len; i++) {
      out[outPos++] = out[from++];
    }
  }

  if (outPos !== outSize) {
    throw new Error("LZMA stream ended early");
  }

  return out;
}

/* ------------------------------------------------------------------ */
/* Encoder                                                             */
/* ------------------------------------------------------------------ */

class RangeEncoder {
  private buf: Uint8Array;
  private n = 0;
  private low = 0; // up to 2^33, kept as a double
  private range = 0xffffffff;
  private cache = 0;
  private cacheSize = 1;

  constructor(initial: number) {
    this.buf = new Uint8Array(Math.max(initial, 1024));
  }

  private put(b: number) {
    if (this.n === this.buf.length) {
      const next = new Uint8Array(this.buf.length * 2);
      next.set(this.buf);
      this.buf = next;
    }

    this.buf[this.n++] = b;
  }

  private shiftLow() {
    if (this.low < 0xff000000 || this.low >= 0x100000000) {
      const carry = this.low >= 0x100000000 ? 1 : 0;
      let temp = this.cache;

      do {
        this.put((temp + carry) & 0xff);
        temp = 0xff;
      } while (--this.cacheSize !== 0);

      this.cache = Math.floor(this.low / 0x1000000) & 0xff;
    }

    this.cacheSize++;
    this.low = (this.low % 0x1000000) * 256;
  }

  encodeBit(probs: Uint16Array, idx: number, bit: number) {
    const p = probs[idx];
    const bound = (this.range >>> kNumBitModelTotalBits) * p;

    if (bit === 0) {
      this.range = bound;
      probs[idx] = p + ((kBitModelTotal - p) >>> kNumMoveBits);
    } else {
      this.low += bound;
      this.range -= bound;
      probs[idx] = p - (p >>> kNumMoveBits);
    }

    while (this.range < kTopValue) {
      this.range = (this.range << 8) >>> 0;
      this.shiftLow();
    }
  }

  encodeDirect(value: number, numBits: number) {
    for (let i = numBits - 1; i >= 0; i--) {
      this.range >>>= 1;

      if ((value >>> i) & 1) {
        this.low += this.range;
      }

      while (this.range < kTopValue) {
        this.range = (this.range << 8) >>> 0;
        this.shiftLow();
      }
    }
  }

  finish(): Uint8Array {
    for (let i = 0; i < 5; i++) {
      this.shiftLow();
    }

    return this.buf.subarray(0, this.n);
  }
}

function encBitTree(
  rc: RangeEncoder,
  probs: Uint16Array,
  base: number,
  numBits: number,
  symbol: number,
) {
  let idx = 1;

  for (let i = numBits - 1; i >= 0; i--) {
    const bit = (symbol >>> i) & 1;
    rc.encodeBit(probs, base + idx, bit);
    idx = (idx << 1) | bit;
  }
}

function encReverseBitTree(
  rc: RangeEncoder,
  probs: Uint16Array,
  base: number,
  numBits: number,
  symbol: number,
) {
  let idx = 1;

  for (let i = 0; i < numBits; i++) {
    const bit = symbol & 1;
    symbol >>>= 1;
    rc.encodeBit(probs, base + idx, bit);
    idx = (idx << 1) | bit;
  }
}

function encLen(
  rc: RangeEncoder,
  probs: Uint16Array,
  len: number, // already minus kMatchMinLen
  posState: number,
) {
  if (len < 8) {
    rc.encodeBit(probs, LEN_CHOICE, 0);
    encBitTree(rc, probs, LEN_LOW + (posState << 3), 3, len);
  } else if (len < 16) {
    rc.encodeBit(probs, LEN_CHOICE, 1);
    rc.encodeBit(probs, LEN_CHOICE2, 0);
    encBitTree(rc, probs, LEN_MID + (posState << 3), 3, len - 8);
  } else {
    rc.encodeBit(probs, LEN_CHOICE, 1);
    rc.encodeBit(probs, LEN_CHOICE2, 1);
    encBitTree(rc, probs, LEN_HIGH, 8, len - 16);
  }
}

function getPosSlot(dist: number): number {
  if (dist < 4) {
    return dist;
  }

  const bits = 31 - Math.clz32(dist);
  return (bits << 1) | ((dist >>> (bits - 1)) & 1);
}

export interface LzmaEncodeOptions {
  /** Dictionary / maximum match distance as power of two (default 24 = 16 MiB) */
  dictBits?: number;
  /** Hash chain search depth (default 32) */
  depth?: number;
}

export function lzmaEncode(
  data: Uint8Array,
  options: LzmaEncodeOptions = {},
): Uint8Array {
  const lc = 3;
  const lp = 0;
  const pb = 2;
  const dictBits = options.dictBits ?? 24;
  const depth = options.depth ?? 32;
  const dictSize = 1 << dictBits;
  const windowMask = dictSize - 1;
  const n = data.length;

  const m = new Models(lc, lp);
  const rc = new RangeEncoder(Math.max(1024, n >>> 2));

  const hashBits = 20;
  const head = new Int32Array(1 << hashBits).fill(-1);
  const prev = new Int32Array(Math.min(dictSize, Math.max(n, 1)));
  const prevMask = prev.length - 1;
  const usePrevMask = (prev.length & prevMask) === 0;
  const prevIndex = (p: number) => (usePrevMask ? p & prevMask : p % prev.length);

  const hash3 = (p: number) =>
    (((data[p] << 16) | (data[p + 1] << 8) | data[p + 2]) * 2654435761) >>>
    (32 - hashBits);

  let hashed = 0; // positions < hashed are inserted

  const insertUpTo = (limit: number) => {
    const end = Math.min(limit, n - 2);

    for (; hashed < end; hashed++) {
      const h = hash3(hashed);
      prev[prevIndex(hashed)] = head[h];
      head[h] = hashed;
    }
  };

  const matchLen = (a: number, b: number, max: number) => {
    let l = 0;

    while (l < max && data[a + l] === data[b + l]) {
      l++;
    }

    return l;
  };

  let bestDist = 0;

  const findMatch = (p: number): number => {
    if (p + kMatchMinLen > n) {
      return 0;
    }

    const maxLen = Math.min(kMatchMaxLen, n - p);
    let best = 0;
    bestDist = 0;

    if (p + 3 <= n) {
      let cand = head[hash3(p)];
      let steps = depth;
      const minPos = Math.max(0, p - windowMask);

      while (cand >= minPos && steps-- > 0) {
        if (cand < p && data[cand + best] === data[p + best]) {
          const l = matchLen(cand, p, maxLen);

          if (l > best) {
            best = l;
            bestDist = p - cand - 1;

            if (l >= maxLen) {
              break;
            }
          }
        }

        const next = prev[prevIndex(cand)];

        if (next >= cand) {
          break;
        }

        cand = next;
      }
    }

    // two byte matches are only worthwhile when very close
    if (best === 2 && bestDist >= 128) {
      return 0;
    }

    if (best < 2) {
      return 0;
    }

    return best;
  };

  let state = 0;
  let rep0 = 0;
  const pbMask = (1 << pb) - 1;

  const encodeLiteral = (p: number) => {
    const posState = p & pbMask;
    rc.encodeBit(m.isMatch, (state << kNumPosBitsMax) + posState, 0);
    const prevByte = p > 0 ? data[p - 1] : 0;
    const base = 0x300 * (prevByte >>> (8 - lc));
    if (state >= 7) {
      let matchByte = data[p - rep0 - 1];
      let offs = 0x100;
      let symbol = data[p] | 0x100;

      do {
        matchByte <<= 1;
        rc.encodeBit(
          m.literal,
          base + offs + (matchByte & offs) + (symbol >>> 8),
          (symbol >>> 7) & 1,
        );
        symbol <<= 1;
        offs &= ~(matchByte ^ symbol);
      } while (symbol < 0x10000);
    } else {
      let symbol = 1;

      for (let i = 7; i >= 0; i--) {
        const bit = (data[p] >>> i) & 1;
        rc.encodeBit(m.literal, base + symbol, bit);
        symbol = (symbol << 1) | bit;
      }
    }

    state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
  };

  const encodeMatch = (p: number, dist: number, len: number) => {
    const posState = p & pbMask;
    rc.encodeBit(m.isMatch, (state << kNumPosBitsMax) + posState, 1);
    rc.encodeBit(m.isRep, state, 0);
    encLen(rc, m.len, len - kMatchMinLen, posState);
    state = state < 7 ? 7 : 10;

    const lenState =
      len - kMatchMinLen < kNumLenToPosStates
        ? len - kMatchMinLen
        : kNumLenToPosStates - 1;
    const posSlot = getPosSlot(dist);
    encBitTree(rc, m.posSlot, lenState << 6, 6, posSlot);

    if (posSlot >= kStartPosModelIndex) {
      const footerBits = (posSlot >>> 1) - 1;
      const base = ((2 | (posSlot & 1)) << footerBits) >>> 0;
      const reduced = (dist - base) >>> 0;

      if (posSlot < kEndPosModelIndex) {
        encReverseBitTree(
          rc,
          m.posSpecial,
          base - posSlot,
          footerBits,
          reduced,
        );
      } else {
        rc.encodeDirect(reduced >>> kNumAlignBits, footerBits - kNumAlignBits);
        encReverseBitTree(
          rc,
          m.align,
          0,
          kNumAlignBits,
          reduced & ((1 << kNumAlignBits) - 1),
        );
      }
    }

    rep0 = dist;
  };

  const encodeRep0 = (p: number, len: number) => {
    const posState = p & pbMask;
    rc.encodeBit(m.isMatch, (state << kNumPosBitsMax) + posState, 1);
    rc.encodeBit(m.isRep, state, 1);
    rc.encodeBit(m.isRepG0, state, 0);
    rc.encodeBit(m.isRep0Long, (state << kNumPosBitsMax) + posState, 1);
    encLen(rc, m.repLen, len - kMatchMinLen, posState);
    state = state < 7 ? 8 : 11;
  };

  let p = 0;

  while (p < n) {
    insertUpTo(p);

    // rep0 candidate
    let repLen = 0;

    if (p > rep0 && p > 0) {
      repLen = matchLen(
        p - rep0 - 1,
        p,
        Math.min(kMatchMaxLen, n - p),
      );
    }

    let len = findMatch(p);
    const dist = bestDist;

    // prefer rep0 if nearly as good as the best match
    if (repLen >= 2 && repLen + 1 >= len) {
      encodeRep0(p, repLen);
      p += repLen;
      continue;
    }

    if (len >= 2) {
      // one step lazy evaluation
      if (len < 32 && p + 1 < n) {
        insertUpTo(p + 1);
        const savedDist = bestDist;
        const next = findMatch(p + 1);

        if (next > len + 1) {
          encodeLiteral(p);
          p++;
          continue;
        }

        bestDist = savedDist;
      }

      encodeMatch(p, dist, len);
      p += len;
      len = 0;
      continue;
    }

    encodeLiteral(p);
    p++;
  }

  const body = rc.finish();
  const out = new Uint8Array(13 + body.length);
  out[0] = (pb * 5 + lp) * 9 + lc;
  const view = new DataView(out.buffer);
  view.setUint32(1, dictSize, true);
  view.setBigUint64(5, BigInt(n), true);
  out.set(body, 13);
  return out;
}
