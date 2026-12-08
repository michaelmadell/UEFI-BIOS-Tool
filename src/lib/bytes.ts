export function concat(parts: Uint8Array[]): Uint8Array {
  let total = 0;

  for (const part of parts) {
    total += part.length;
  }

  const out = new Uint8Array(total);
  let offset = 0;

  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }

  return out;
}

export function hex(bytes: Uint8Array, separator = ""): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
    separator,
  );
}

export function fromHex(text: string): Uint8Array {
  const clean = text.replace(/[^0-9a-fA-F]/g, "");

  if (clean.length % 2 !== 0) {
    throw new Error("Odd number of hex digits");
  }

  const out = new Uint8Array(clean.length / 2);

  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }

  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }

  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }

  return true;
}

export function indexOfBytes(
  haystack: Uint8Array,
  needle: Uint8Array,
  from = 0,
): number {
  if (needle.length === 0) {
    return from;
  }

  const first = needle[0];
  const last = haystack.length - needle.length;

  outer: for (let i = from; i <= last; i++) {
    if (haystack[i] !== first) {
      continue;
    }

    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        continue outer;
      }
    }

    return i;
  }

  return -1;
}

export function guidToString(bytes: Uint8Array, offset = 0): string {
  const b = bytes.subarray(offset, offset + 16);
  const h = (from: number, to: number, reverse: boolean) => {
    const slice = Array.from(b.subarray(from, to));

    if (reverse) {
      slice.reverse();
    }

    return slice.map((x) => x.toString(16).padStart(2, "0")).join("");
  };

  return `${h(0, 4, true)}-${h(4, 6, true)}-${h(6, 8, true)}-${h(8, 10, false)}-${h(10, 16, false)}`;
}

export function guidToBytes(guid: string): Uint8Array {
  const parts = guid.split("-");

  if (parts.length !== 5) {
    throw new Error(`Invalid GUID ${guid}`);
  }

  const rev = (s: string) => fromHex(s).reverse();

  return concat([
    rev(parts[0]),
    rev(parts[1]),
    rev(parts[2]),
    fromHex(parts[3]),
    fromHex(parts[4]),
  ]);
}

const crcTable = (() => {
  const table = new Uint32Array(256);

  for (let i = 0; i < 256; i++) {
    let c = i;

    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }

    table[i] = c >>> 0;
  }

  return table;
})();

export function crc32(data: Uint8Array, seed = 0): number {
  let c = ~seed >>> 0;

  for (let i = 0; i < data.length; i++) {
    c = crcTable[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  }

  return ~c >>> 0;
}

export function sum8(data: Uint8Array): number {
  let s = 0;

  for (let i = 0; i < data.length; i++) {
    s = (s + data[i]) & 0xff;
  }

  return s;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
}

export function readU16(b: Uint8Array, o: number): number {
  return b[o] | (b[o + 1] << 8);
}

export function readU24(b: Uint8Array, o: number): number {
  return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);
}

export function readU32(b: Uint8Array, o: number): number {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

export function writeU16(b: Uint8Array, o: number, v: number) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
}

export function writeU24(b: Uint8Array, o: number, v: number) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
  b[o + 2] = (v >>> 16) & 0xff;
}

export function writeU32(b: Uint8Array, o: number, v: number) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
  b[o + 2] = (v >>> 16) & 0xff;
  b[o + 3] = (v >>> 24) & 0xff;
}

export function readU64(b: Uint8Array, o: number): number {
  return readU32(b, o) + readU32(b, o + 4) * 0x100000000;
}

export function writeU64(b: Uint8Array, o: number, v: number) {
  writeU32(b, o, v % 0x100000000);
  writeU32(b, o + 4, Math.floor(v / 0x100000000));
}

export function ucs2ToString(b: Uint8Array): string {
  let s = "";

  for (let i = 0; i + 1 < b.length; i += 2) {
    const c = b[i] | (b[i + 1] << 8);

    if (c === 0) {
      break;
    }

    s += String.fromCharCode(c);
  }

  return s;
}

export function stringToUcs2(text: string, terminate = true): Uint8Array {
  const out = new Uint8Array((text.length + (terminate ? 1 : 0)) * 2);

  for (let i = 0; i < text.length; i++) {
    writeU16(out, i * 2, text.charCodeAt(i));
  }

  return out;
}
