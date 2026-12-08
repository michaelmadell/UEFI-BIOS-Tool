import {
  concat,
  guidToBytes,
  guidToString,
  readU16,
  readU24,
  readU32,
  readU64,
  sum8,
  ucs2ToString,
  writeU16,
  writeU24,
  writeU32,
} from "./bytes.ts";
import { lzmaDecode, lzmaEncode } from "./lzma.ts";

export const GUID_LZMA = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";

export const FfsType = {
  Raw: 0x01,
  FreeForm: 0x02,
  Pad: 0xf0,
} as const;

export const SectionType = {
  Compression: 0x01,
  GuidDefined: 0x02,
  Pe32: 0x10,
  UserInterface: 0x15,
  FirmwareVolumeImage: 0x17,
  FreeformSubtypeGuid: 0x18,
  Raw: 0x19,
} as const;

const FFS_ATTRIB_LARGE_FILE = 0x01;
const FFS_ATTRIB_CHECKSUM = 0x40;
const ALIGN_POWERS = [0, 4, 7, 9, 10, 12, 15, 16];
const ALIGN2_POWERS = [17, 18, 19, 20, 21, 22, 23, 24];

type Parent = Volume | FfsFile | Section | null;

function markDirty(node: Parent) {
  let current = node;

  while (current) {
    current.dirty = true;
    current = current.parent;
  }
}

function alignUp(value: number, alignment: number) {
  return Math.ceil(value / alignment) * alignment;
}

/* ------------------------------------------------------------------ */
/* Sections                                                            */
/* ------------------------------------------------------------------ */

export class Section {
  type: number;
  /** leaf payload (everything after the common 4/8 byte header) */
  payload: Uint8Array;
  parent: Parent;
  dirty = false;

  /** parsed container content */
  children: Section[] | null = null;
  volume: Volume | null = null;
  gd: { guid: string; attrs: number; extra: Uint8Array } | null = null;
  lzmaCompressedLength = 0;
  lzmaDictBits = 24;

  constructor(type: number, payload: Uint8Array, parent: Parent) {
    this.type = type;
    this.payload = payload;
    this.parent = parent;
  }

  get typeName() {
    return (
      Object.entries(SectionType).find(([, v]) => v === this.type)?.[0] ??
      `0x${this.type.toString(16)}`
    );
  }

  /** Replace the payload of a leaf section. */
  setPayload(payload: Uint8Array) {
    this.payload = payload;
    markDirty(this);
  }

  markDirty() {
    markDirty(this);
  }
}

function sectionHeader(type: number, totalSize: number): Uint8Array {
  if (totalSize >= 0xffffff) {
    const h = new Uint8Array(8);
    writeU24(h, 0, 0xffffff);
    h[3] = type;
    writeU32(h, 4, totalSize + 4);
    return h;
  }

  const h = new Uint8Array(4);
  writeU24(h, 0, totalSize);
  h[3] = type;
  return h;
}

export function parseSections(
  buf: Uint8Array,
  start: number,
  end: number,
  parent: Parent,
): Section[] {
  const sections: Section[] = [];
  let offset = start;

  while (offset + 4 <= end) {
    let size = readU24(buf, offset);
    const type = buf[offset + 3];
    let hdr = 4;

    if (size === 0xffffff) {
      size = readU32(buf, offset + 4);
      hdr = 8;
    }

    if (size < hdr || offset + size > end) {
      break;
    }

    const section = new Section(
      type,
      buf.subarray(offset + hdr, offset + size),
      parent,
    );

    if (type === SectionType.GuidDefined && section.payload.length >= 20) {
      const guid = guidToString(section.payload, 0);
      const dataOffset = readU16(section.payload, 16);
      const attrs = readU16(section.payload, 18);

      if (guid === GUID_LZMA && dataOffset >= hdr + 20 && dataOffset <= size) {
        const compressed = buf.subarray(offset + dataOffset, offset + size);

        try {
          const inner = lzmaDecode(compressed);
          section.gd = {
            guid,
            attrs,
            extra: buf.slice(offset + hdr + 20, offset + dataOffset),
          };
          section.lzmaCompressedLength = compressed.length;
          section.lzmaDictBits = Math.max(
            12,
            Math.min(26, Math.ceil(Math.log2(readU32(compressed, 1) || 1))),
          );
          section.children = parseSections(inner, 0, inner.length, section);
        } catch {
          section.gd = null;
          section.children = null;
        }
      }
    } else if (type === SectionType.FirmwareVolumeImage) {
      if (
        section.payload.length > 0x30 &&
        String.fromCharCode(...section.payload.subarray(0x28, 0x2c)) === "_FVH"
      ) {
        section.volume = parseVolume(section.payload, 0, section);
      }
    } else if (
      type === SectionType.Compression &&
      section.payload.length >= 5 &&
      section.payload[4] === 0
    ) {
      section.children = parseSections(
        section.payload,
        5,
        section.payload.length,
        section,
      );
    }

    sections.push(section);
    offset = alignUp(offset + size, 4);
  }

  return sections;
}

export function serializeSection(section: Section): Uint8Array {
  if (!section.dirty) {
    const raw = section.payload;
    const header = sectionHeader(section.type, raw.length + 4);
    return concat([header, raw]);
  }

  if (section.volume) {
    const data = serializeVolume(section.volume);
    return concat([sectionHeader(section.type, data.length + 4), data]);
  }

  if (section.gd && section.children) {
    const inner = serializeSections(section.children);
    let compressed = lzmaEncode(inner, { dictBits: section.lzmaDictBits });

    if (compressed.length < section.lzmaCompressedLength) {
      const padded = new Uint8Array(section.lzmaCompressedLength);
      padded.set(compressed);
      compressed = padded;
    }

    const extra = section.gd.extra;
    const tryHeader = (hdr: number) => hdr + 20 + extra.length;
    let hdrLen = 4;
    let total = tryHeader(hdrLen) + compressed.length;

    if (total >= 0xffffff) {
      hdrLen = 8;
      total = tryHeader(hdrLen) + compressed.length;
    }

    const head = sectionHeader(section.type, total - (hdrLen - 4));
    const gdHead = new Uint8Array(20);
    gdHead.set(guidToBytes(section.gd.guid), 0);
    writeU16(gdHead, 16, tryHeader(hdrLen));
    writeU16(gdHead, 18, section.gd.attrs);
    return concat([head, gdHead, extra, compressed]);
  }

  if (section.children) {
    // plain (uncompressed) compression section
    const inner = serializeSections(section.children);
    const prefix = new Uint8Array(5);
    writeU32(prefix, 0, inner.length);
    const data = concat([prefix, inner]);
    return concat([sectionHeader(section.type, data.length + 4), data]);
  }

  return concat([
    sectionHeader(section.type, section.payload.length + 4),
    section.payload,
  ]);
}

export function serializeSections(sections: Section[]): Uint8Array {
  const parts: Uint8Array[] = [];
  let length = 0;

  for (const section of sections) {
    const pad = alignUp(length, 4) - length;

    if (pad) {
      parts.push(new Uint8Array(pad));
      length += pad;
    }

    const bytes = serializeSection(section);
    parts.push(bytes);
    length += bytes.length;
  }

  return concat(parts);
}

/* ------------------------------------------------------------------ */
/* FFS files                                                           */
/* ------------------------------------------------------------------ */

export class FfsFile {
  guid: string;
  type: number;
  attrs: number;
  state: number;
  /** body for files without sections (raw / pad / unparsable) */
  body: Uint8Array;
  sections: Section[] | null = null;
  parent: Volume | null;
  dirty = false;
  origOffset: number;
  origSize: number;

  constructor(
    guid: string,
    type: number,
    attrs: number,
    state: number,
    body: Uint8Array,
    parent: Volume | null,
    origOffset: number,
    origSize: number,
  ) {
    this.guid = guid;
    this.type = type;
    this.attrs = attrs;
    this.state = state;
    this.body = body;
    this.parent = parent;
    this.origOffset = origOffset;
    this.origSize = origSize;
  }

  /** UI name from a USER_INTERFACE section, if any. */
  get name(): string | undefined {
    const ui = this.sections?.find((s) => s.type === SectionType.UserInterface);
    return ui ? ucs2ToString(ui.payload) : undefined;
  }

  get alignment(): number {
    const index = (this.attrs >> 3) & 7;
    const power = (this.attrs & 0x02 ? ALIGN2_POWERS : ALIGN_POWERS)[index];
    return 2 ** power;
  }

  setBody(body: Uint8Array) {
    this.body = body;
    markDirty(this);
  }

  markDirty() {
    markDirty(this);
  }
}

function fileHeader(file: FfsFile, bodyLength: number): Uint8Array {
  const large = bodyLength + 24 > 0xffffff;
  const hdrLen = large ? 32 : 24;
  const h = new Uint8Array(hdrLen);
  h.set(guidToBytes(file.guid), 0);
  h[18] = file.type;
  h[19] = large
    ? file.attrs | FFS_ATTRIB_LARGE_FILE
    : file.attrs & ~FFS_ATTRIB_LARGE_FILE;
  const size = bodyLength + hdrLen;

  if (large) {
    writeU24(h, 20, 0);
    writeU32(h, 24, size);
    writeU32(h, 28, 0);
  } else {
    writeU24(h, 20, size);
  }

  h[23] = 0; // state excluded from checksum
  h[16] = 0;
  h[17] = 0;
  h[16] = (0x100 - sum8(h)) & 0xff;
  h[23] = file.state;
  return h;
}

export function serializeFile(file: FfsFile): Uint8Array {
  const body = file.sections ? serializeSections(file.sections) : file.body;
  const head = fileHeader(file, body.length);

  if (file.attrs & FFS_ATTRIB_CHECKSUM) {
    head[17] = (0x100 - sum8(body)) & 0xff;
  } else {
    head[17] = 0xaa;
  }

  return concat([head, body]);
}

/* ------------------------------------------------------------------ */
/* Volumes                                                             */
/* ------------------------------------------------------------------ */

export class Volume {
  guid: string;
  length: number;
  /** FV header bytes (including extension header) up to the first file */
  header: Uint8Array;
  files: FfsFile[] = [];
  parent: Section | null;
  dirty = false;
  raw: Uint8Array;

  constructor(
    guid: string,
    length: number,
    header: Uint8Array,
    raw: Uint8Array,
    parent: Section | null,
  ) {
    this.guid = guid;
    this.length = length;
    this.header = header;
    this.raw = raw;
    this.parent = parent;
  }
}

export function isVolumeAt(buf: Uint8Array, off: number): boolean {
  if (off < 0 || off + 0x38 > buf.length) {
    return false;
  }

  if (
    buf[off + 0x28] !== 0x5f ||
    buf[off + 0x29] !== 0x46 ||
    buf[off + 0x2a] !== 0x56 ||
    buf[off + 0x2b] !== 0x48
  ) {
    return false;
  }

  const length = readU64(buf, off + 0x20);
  const hdrLen = readU16(buf, off + 0x30);

  if (length < hdrLen || off + length > buf.length || hdrLen < 0x38) {
    return false;
  }

  let sum = 0;

  for (let i = 0; i + 1 < hdrLen; i += 2) {
    sum = (sum + readU16(buf, off + i)) & 0xffff;
  }

  return sum === 0;
}

export function parseVolume(
  buf: Uint8Array,
  off: number,
  parent: Section | null,
): Volume {
  const length = readU64(buf, off + 0x20);
  const hdrLen = readU16(buf, off + 0x30);
  const extOffset = readU16(buf, off + 0x34);
  const raw = buf.subarray(off, off + length);

  let filesStart = hdrLen;

  if (extOffset) {
    filesStart = extOffset + readU32(buf, off + extOffset + 16);
  }

  filesStart = alignUp(filesStart, 8);

  const volume = new Volume(
    guidToString(buf, off + 0x10),
    length,
    raw.subarray(0, filesStart),
    raw,
    parent,
  );

  let pos = filesStart;

  while (pos + 24 <= length) {
    let allFf = true;

    for (let i = 0; i < 24; i++) {
      if (raw[pos + i] !== 0xff) {
        allFf = false;
        break;
      }
    }

    if (allFf) {
      break;
    }

    const attrs = raw[pos + 19];
    let size = readU24(raw, pos + 20);
    let hdr = 24;

    if (attrs & FFS_ATTRIB_LARGE_FILE) {
      size = readU32(raw, pos + 24);
      hdr = 32;
    }

    if (size < hdr || pos + size > length) {
      break;
    }

    const file = new FfsFile(
      guidToString(raw, pos),
      raw[pos + 18],
      attrs,
      raw[pos + 23],
      raw.subarray(pos + hdr, pos + size),
      volume,
      pos,
      size,
    );

    if (file.type !== FfsType.Pad && file.type !== FfsType.Raw) {
      file.sections = parseSections(raw, pos + hdr, pos + size, file);
    }

    volume.files.push(file);
    pos = alignUp(pos + size, 8);
  }

  return volume;
}

function makePadFile(size: number): Uint8Array {
  const file = new FfsFile(
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    FfsType.Pad,
    0,
    0xf8,
    new Uint8Array(0),
    null,
    0,
    0,
  );
  const body = new Uint8Array(size - 24).fill(0xff);
  file.body = body;
  const head = fileHeader(file, body.length);
  head[17] = 0xaa;
  return concat([head, body]);
}

export function serializeVolume(volume: Volume): Uint8Array {
  if (!volume.dirty) {
    return volume.raw;
  }

  const out = new Uint8Array(volume.length).fill(0xff);
  out.set(volume.header, 0);
  let cursor = alignUp(volume.header.length, 8);

  for (const file of volume.files) {
    if (file.type === FfsType.Pad) {
      continue;
    }

    const bytes = file.dirty
      ? serializeFile(file)
      : volume.raw.subarray(file.origOffset, file.origOffset + file.origSize);
    const hdrLen = bytes.length > 0xffffff ? 32 : 24;
    const alignment = Math.max(file.alignment, 8);
    let start = cursor;

    // keep the original position where possible so nothing else moves
    if (file.origOffset > cursor) {
      const wanted = alignUp(file.origOffset + hdrLen, alignment) - hdrLen;

      if (wanted - cursor >= 24 || wanted === cursor) {
        start = wanted;
      }
    }

    start = alignUp(start + hdrLen, alignment) - hdrLen;
    start = alignUp(start, 8);

    if (start > cursor) {
      const gap = start - cursor;

      if (gap >= 24) {
        out.set(makePadFile(gap), cursor);
      } else {
        start = cursor;
      }
    }

    if (start + bytes.length > volume.length) {
      throw new Error(
        `Volume ${volume.guid} is full: ${file.guid} does not fit (needs ${
          start + bytes.length - volume.length
        } more bytes)`,
      );
    }

    out.set(bytes, start);
    cursor = alignUp(start + bytes.length, 8);
  }

  return out;
}

/* ------------------------------------------------------------------ */
/* Tree helpers                                                        */
/* ------------------------------------------------------------------ */

export interface FileRef {
  file: FfsFile;
  volume: Volume;
  path: string;
}

export function* walkFiles(volume: Volume, path = ""): Generator<FileRef> {
  for (const file of volume.files) {
    const here = `${path}/${file.guid}`;
    yield { file, volume, path: here };

    if (file.sections) {
      yield* walkSections(file.sections, here);
    }
  }
}

function* walkSections(sections: Section[], path: string): Generator<FileRef> {
  for (const section of sections) {
    if (section.volume) {
      yield* walkFiles(section.volume, path);
    }

    if (section.children) {
      yield* walkSections(section.children, path);
    }
  }
}

export function* walkSectionList(
  sections: Section[],
): Generator<Section> {
  for (const section of sections) {
    yield section;

    if (section.children) {
      yield* walkSectionList(section.children);
    }

    if (section.volume) {
      for (const file of section.volume.files) {
        if (file.sections) {
          yield* walkSectionList(file.sections);
        }
      }
    }
  }
}
