import { readU16 } from "./bytes.ts";

/* AMI NVAR variable list (as used for the "StdDefaults" default store). */

export interface NvarEntry {
  /** offset of the entry inside the list buffer */
  offset: number;
  size: number;
  attributes: number;
  guid: string;
  name: string;
  dataOffset: number;
  dataLength: number;
}

const NVAR_SIGNATURE = [0x4e, 0x56, 0x41, 0x52];

export function isNvar(buf: Uint8Array, offset = 0): boolean {
  return (
    buf.length >= offset + 10 &&
    NVAR_SIGNATURE.every((b, i) => buf[offset + i] === b)
  );
}

export function parseNvarList(buf: Uint8Array): NvarEntry[] {
  const out: NvarEntry[] = [];
  let o = 0;

  while (isNvar(buf, o)) {
    const size = readU16(buf, o + 4);
    const attributes = buf[o + 9];

    if (size < 10 || o + size > buf.length) {
      break;
    }

    let p = o + 10;
    let guid = "";
    let name = "";

    if (!(attributes & 0x08)) {
      if (attributes & 0x04) {
        guid = Array.from(buf.subarray(p, p + 16), (b) =>
          b.toString(16).padStart(2, "0"),
        ).join("");
        p += 16;
      } else {
        guid = `index:${buf[p]}`;
        p += 1;
      }

      if (attributes & 0x02) {
        let e = p;

        while (e < o + size && buf[e] !== 0) {
          e++;
        }

        name = String.fromCharCode(...buf.subarray(p, e));
        p = e + 1;
      } else {
        let e = p;

        while (e + 1 < o + size && (buf[e] | (buf[e + 1] << 8)) !== 0) {
          e += 2;
        }

        for (let i = p; i < e; i += 2) {
          name += String.fromCharCode(buf[i] | (buf[i + 1] << 8));
        }

        p = e + 2;
      }
    }

    out.push({
      offset: o,
      size,
      attributes,
      guid,
      name,
      dataOffset: p,
      dataLength: o + size - p,
    });

    o += size;
  }

  return out;
}

export interface DefaultsStore {
  /** offset of the StdDefaults NVAR in the buffer */
  offset: number;
  /** total NVAR size */
  size: number;
  /** nested variable entries, offsets relative to `innerOffset` */
  variables: NvarEntry[];
  /** absolute offset in the buffer of the nested list */
  innerOffset: number;
  innerLength: number;
}

/** Find the "StdDefaults" NVAR at the start of a buffer and parse its content. */
export function findStdDefaults(buf: Uint8Array): DefaultsStore | null {
  const top = parseNvarList(buf);
  const std = top.find((e) => e.name === "StdDefaults");

  if (!std) {
    return null;
  }

  const inner = buf.subarray(std.dataOffset, std.dataOffset + std.dataLength);
  return {
    offset: std.offset,
    size: std.size,
    variables: parseNvarList(inner),
    innerOffset: std.dataOffset,
    innerLength: std.dataLength,
  };
}

export function variableData(
  buf: Uint8Array,
  store: DefaultsStore,
  name: string,
): Uint8Array | null {
  const v = store.variables.find((e) => e.name === name);

  if (!v) {
    return null;
  }

  const start = store.innerOffset + v.dataOffset;
  return buf.subarray(start, start + v.dataLength);
}
