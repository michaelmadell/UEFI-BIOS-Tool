import { type BiosImage } from "./image.ts";
import { type Section, SectionType, walkSectionList } from "./uefi.ts";
import { indexOfBytes } from "./bytes.ts";

export const GUID_SMBIOS_STATIC = "daf4bf89-ce71-4917-b522-c89d32fbc59f";

export interface SmbiosBios {
  section: Section;
  /** byte offset of the version string inside the payload */
  versionOffset: number;
  version: string;
  dateOffset: number;
  date: string;
}

function latin1(b: Uint8Array): string {
  let s = "";

  for (let i = 0; i < b.length; i++) {
    s += String.fromCharCode(b[i]);
  }

  return s;
}

/** Locate the SMBIOS type 0 BIOS version and release date strings. */
export function findSmbiosBios(image: BiosImage): SmbiosBios | null {
  const ref = image.findFile(GUID_SMBIOS_STATIC);

  if (!ref?.file.sections) {
    return null;
  }

  for (const s of walkSectionList(ref.file.sections)) {
    if (s.type !== SectionType.FreeformSubtypeGuid) {
      continue;
    }

    const text = latin1(s.payload.subarray(0, Math.min(s.payload.length, 4096)));
    const m = /([\x20-\x7e]{1,64})\0([\x20-\x7e]{1,32})\0(\d\d\/\d\d\/\d{4})\0/.exec(
      text,
    );

    if (m) {
      const versionOffset = m.index + m[1].length + 1;
      return {
        section: s,
        versionOffset,
        version: m[2],
        dateOffset: versionOffset + m[2].length + 1,
        date: m[3],
      };
    }
  }

  return null;
}

function fitAscii(text: string, capacity: number, what: string): Uint8Array {
  if (text.length > capacity) {
    throw new Error(
      `${what} "${text}" is ${text.length} characters, the space in the firmware only allows ${capacity}`,
    );
  }

  if (!/^[\x20-\x7e]*$/.test(text)) {
    throw new Error(`${what} may only contain printable ASCII`);
  }

  return new TextEncoder().encode(text.padEnd(capacity, " "));
}

export function setSmbiosBios(
  bios: SmbiosBios,
  version: string | undefined,
  date: string | undefined,
) {
  const data = bios.section.payload.slice();

  if (version !== undefined) {
    data.set(
      fitAscii(version, bios.version.length, "SMBIOS BIOS version"),
      bios.versionOffset,
    );
  }

  if (date !== undefined) {
    data.set(
      fitAscii(date, bios.date.length, "SMBIOS BIOS date"),
      bios.dateOffset,
    );
  }

  bios.section.setPayload(data);
}

export interface SetupVersionString {
  /** offset of the first character in the PE payload */
  offset: number;
  text: string;
  capacity: number;
}

function ucs2At(pe: Uint8Array, offset: number) {
  let s = "";

  for (let i = offset; i + 1 < pe.length; i += 2) {
    const c = pe[i] | (pe[i + 1] << 8);

    if (c === 0) {
      return s;
    }

    s += String.fromCharCode(c);
  }

  return s;
}

/**
 * Find the HII string on the main setup page that shows the BIOS version.
 * It is the UCS-2 string that contains the SMBIOS version in brackets.
 */
export function findSetupVersionString(
  pe: Uint8Array,
  smbiosVersion: string,
): SetupVersionString | null {
  const needle = new Uint8Array(smbiosVersion.length * 2);

  for (let i = 0; i < smbiosVersion.length; i++) {
    needle[i * 2] = smbiosVersion.charCodeAt(i);
  }

  let from = 0;

  for (;;) {
    const hit = indexOfBytes(pe, needle, from);

    if (hit < 0) {
      return null;
    }

    from = hit + 2;

    // walk back to the start of the string (SIBT_STRING_UCS2 = 0x14)
    for (let k = 0; k < 200 && hit - 2 * k >= 1; k++) {
      const start = hit - 2 * k;

      if (pe[start - 1] === 0x14) {
        const text = ucs2At(pe, start);

        if (text.includes("(") && text.includes(smbiosVersion)) {
          return { offset: start, text, capacity: text.length };
        }

        break;
      }
    }
  }
}

export function setSetupVersionString(
  pe: Uint8Array,
  loc: SetupVersionString,
  text: string,
): Uint8Array {
  if (text.length > loc.capacity) {
    throw new Error(
      `The setup page version text is ${text.length} characters, the string in the firmware only has room for ${loc.capacity}`,
    );
  }

  const out = pe.slice();
  const padded = text.padEnd(loc.capacity, " ");

  for (let i = 0; i < padded.length; i++) {
    const c = padded.charCodeAt(i);
    out[loc.offset + i * 2] = c & 0xff;
    out[loc.offset + i * 2 + 1] = c >> 8;
  }

  return out;
}
