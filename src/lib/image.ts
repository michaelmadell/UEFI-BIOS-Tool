import { readU32 } from "./bytes.ts";
import {
  type FileRef,
  type Volume,
  isVolumeAt,
  parseVolume,
  serializeVolume,
  walkFiles,
} from "./uefi.ts";

export interface Region {
  start: number;
  end: number; // exclusive
}

export interface TopVolume {
  offset: number;
  volume: Volume;
}

/** A full SPI image (or bare BIOS region) with its parsed firmware volumes. */
export class BiosImage {
  readonly original: Uint8Array;
  readonly region: Region;
  readonly hasDescriptor: boolean;
  readonly volumes: TopVolume[] = [];

  constructor(data: Uint8Array) {
    this.original = data;
    const desc = BiosImage.parseDescriptor(data);
    this.hasDescriptor = desc !== null;
    this.region = desc ?? { start: 0, end: data.length };

    let offset = this.region.start;
    const end = this.region.end;

    while (offset < end) {
      // volumes sit on 4 KiB boundaries in every Aptio image seen so far, but
      // scanning the signature keeps odd layouts working.
      const sig = BiosImage.findSignature(data, offset, end);

      if (sig < 0) {
        break;
      }

      const start = sig - 0x28;

      if (start >= offset && isVolumeAt(data, start)) {
        const volume = parseVolume(data, start, null);
        this.volumes.push({ offset: start, volume });
        offset = start + volume.length;
      } else {
        offset = sig + 4;
      }
    }

    if (this.volumes.length === 0) {
      throw new Error("No UEFI firmware volumes found in this file");
    }
  }

  private static findSignature(data: Uint8Array, from: number, end: number) {
    for (let i = from + 0x28; i + 4 <= end; i++) {
      if (
        data[i] === 0x5f &&
        data[i + 1] === 0x46 &&
        data[i + 2] === 0x56 &&
        data[i + 3] === 0x48
      ) {
        return i;
      }
    }

    return -1;
  }

  /** Locate the BIOS region from the Intel flash descriptor, if there is one. */
  static parseDescriptor(data: Uint8Array): Region | null {
    if (data.length < 0x1000 || readU32(data, 0x10) !== 0x0ff0a55a) {
      return null;
    }

    const flmap0 = readU32(data, 0x14);
    const frba = ((flmap0 >>> 16) & 0xff) << 4;
    const reg = readU32(data, frba + 4); // FLREG1 = BIOS
    const base = (reg & 0x7fff) << 12;
    const limit = (((reg >>> 16) & 0x7fff) << 12) | 0xfff;

    if (base > limit || limit >= data.length) {
      return null;
    }

    return { start: base, end: limit + 1 };
  }

  *files(): Generator<FileRef & { topOffset: number }> {
    for (const top of this.volumes) {
      for (const ref of walkFiles(top.volume)) {
        yield { ...ref, topOffset: top.offset };
      }
    }
  }

  findFile(guid: string): FileRef | undefined {
    for (const ref of this.files()) {
      if (ref.file.guid === guid) {
        return ref;
      }
    }

    return undefined;
  }

  /** Serialise all (possibly modified) volumes back into a full image. */
  build(): Uint8Array {
    const out = new Uint8Array(this.original);

    for (const top of this.volumes) {
      if (top.volume.dirty) {
        const bytes = serializeVolume(top.volume);
        out.set(bytes, top.offset);
      }
    }

    return out;
  }

  /** The BIOS region only (what AFUWIN flashes as a .rom). */
  static regionOf(image: Uint8Array, region: Region): Uint8Array {
    return image.slice(region.start, region.end);
  }
}
