import { type BiosImage } from "./image.ts";
import {
  type DefaultsStore,
  findStdDefaults,
  type NvarEntry,
} from "./nvar.ts";
import { type FfsFile, SectionType, walkSectionList } from "./uefi.ts";

export interface DefaultsCopy {
  file: FfsFile;
  /** current bytes of the buffer holding the StdDefaults NVAR */
  read: () => Uint8Array;
  write: (data: Uint8Array) => void;
  store: DefaultsStore;
}

/** All places in the image that carry a StdDefaults NVAR (normally two). */
export function findDefaultsCopies(image: BiosImage): DefaultsCopy[] {
  const out: DefaultsCopy[] = [];
  // walkSectionList of an outer file also visits nested files' sections, so
  // remember the innermost owner of every section to avoid duplicates.
  const owners = new Map<unknown, { file: FfsFile; read: () => Uint8Array; write: (d: Uint8Array) => void }>();

  for (const ref of image.files()) {
    const file = ref.file;

    if (file.sections) {
      for (const s of walkSectionList(file.sections)) {
        if (s.type === SectionType.Raw) {
          owners.set(s, { file, read: () => s.payload, write: (d) => s.setPayload(d) });
        }
      }
    } else if (file.type === 0x01) {
      owners.set(file, { file, read: () => file.body, write: (d) => file.setBody(d) });
    }
  }

  {
    for (const h of owners.values()) {
      const file = h.file;
      const buf = h.read();

      if (buf.length < 64 || buf[0] !== 0x4e) {
        continue;
      }

      const store = findStdDefaults(buf);

      if (store && store.variables.length > 0) {
        out.push({ file, read: h.read, write: h.write, store });
      }
    }
  }

  return out;
}

export function variableEntry(
  copy: DefaultsCopy,
  name: string,
): NvarEntry | undefined {
  return copy.store.variables.find((v) => v.name === name);
}

export function readVariable(copy: DefaultsCopy, name: string): Uint8Array | null {
  const v = variableEntry(copy, name);

  if (!v) {
    return null;
  }

  const start = copy.store.innerOffset + v.dataOffset;
  return copy.read().subarray(start, start + v.dataLength);
}

export interface DefaultPatch {
  variable: string;
  offset: number;
  size: number;
  value: number | bigint;
}

/** Patch little-endian values into the default variables of every copy. */
export function patchDefaults(copies: DefaultsCopy[], patches: DefaultPatch[]) {
  for (const copy of copies) {
    const buf = copy.read().slice();

    for (const p of patches) {
      const v = variableEntry(copy, p.variable);

      if (!v) {
        continue; // this copy does not carry that variable
      }

      if (p.offset + p.size > v.dataLength) {
        throw new Error(
          `${p.variable}+0x${p.offset.toString(16)} is outside the default data`,
        );
      }

      let value = BigInt(p.value);
      const base = copy.store.innerOffset + v.dataOffset + p.offset;

      for (let i = 0; i < p.size; i++) {
        buf[base + i] = Number(value & 0xffn);
        value >>= 8n;
      }
    }

    copy.write(buf);
  }
}
