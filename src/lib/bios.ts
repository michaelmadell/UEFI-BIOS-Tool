import { concat, hex, sha256, ucs2ToString, readU16 } from "./bytes.ts";
import { BiosImage } from "./image.ts";
import { ifrToText } from "./ifr.ts";
import {
  type FfsFile,
  type FileRef,
  type Section,
  SectionType,
  serializeSection,
  walkSectionList,
} from "./uefi.ts";

/** One module of the firmware that the editor works on. */
export interface Module {
  ref: FileRef;
  section: Section;
  /** section header + payload, i.e. UEFITool's "extract as is" */
  sct: Uint8Array;
  headerLength: number;
}

export interface SetupModules {
  image: BiosImage;
  setup: Module;
  amitse: Module;
  /** FREEFORM_SUBTYPE_GUID section of AMITSESetupData */
  setupdata: Module;
  /** the 16 byte subtype GUID in front of the setupdata body */
  setupdataBody: Uint8Array;
  ifrText: string;
  ifrLanguage: string | null;
  setupSha256: string;
}

function moduleOf(ref: FileRef, section: Section): Module {
  const sct = serializeSection(section);
  return {
    ref,
    section,
    sct,
    headerLength: sct.length - section.payload.length,
  };
}

function findSection(file: FfsFile, type: number): Section | undefined {
  if (!file.sections) {
    return undefined;
  }

  for (const s of walkSectionList(file.sections)) {
    if (s.type === type) {
      return s;
    }
  }

  return undefined;
}

export async function locateSetupModules(
  image: BiosImage,
): Promise<SetupModules> {
  const byName = (name: string) =>
    [...image.files()].filter((ref) => ref.file.name === name);

  let setup: Module | null = null;
  let ifrText = "";
  let ifrLanguage: string | null = null;
  let setupSha256 = "";

  for (const ref of byName("Setup")) {
    const section = findSection(ref.file, SectionType.Pe32);

    if (!section) {
      continue;
    }

    const mod = moduleOf(ref, section);
    const digest = hex(await sha256(mod.sct));
    const result = ifrToText(mod.sct, mod.headerLength, digest);

    if (result.formSetGuid) {
      setup = mod;
      ifrText = result.text;
      ifrLanguage = result.language;
      setupSha256 = digest;
      break;
    }
  }

  if (!setup) {
    throw new Error("Could not find the Setup module (no IFR FormSet found)");
  }

  const amitseRef = byName("AMITSE")[0];
  const amitseSection = amitseRef && findSection(amitseRef.file, SectionType.Pe32);

  if (!amitseRef || !amitseSection) {
    throw new Error("Could not find the AMITSE module");
  }

  const dataRef = byName("AMITSESetupData")[0];
  const dataSection =
    dataRef && findSection(dataRef.file, SectionType.FreeformSubtypeGuid);

  if (!dataRef || !dataSection) {
    throw new Error("Could not find the AMITSE setupdata");
  }

  const setupdata = moduleOf(dataRef, dataSection);

  return {
    image,
    setup,
    amitse: moduleOf(amitseRef, amitseSection),
    setupdata,
    setupdataBody: dataSection.payload.subarray(16),
    ifrText,
    ifrLanguage,
    setupSha256,
  };
}

/* ------------------------------------------------------------------ */
/* HII string editing                                                  */
/* ------------------------------------------------------------------ */

export interface StringLocation {
  /** HII string id */
  id: number;
  text: string;
  /** offset of the first UCS-2 character inside the PE image (no section header) */
  offset: number;
  /** capacity in characters (without terminator) */
  capacity: number;
}

/** Find a UCS-2 string block that currently has exactly this text. */
export function locateUcs2String(
  pe: Uint8Array,
  text: string,
): StringLocation[] {
  const needle = new Uint8Array((text.length + 1) * 2 + 1);
  needle[0] = 0x14;

  for (let i = 0; i < text.length; i++) {
    needle[1 + i * 2] = text.charCodeAt(i) & 0xff;
    needle[2 + i * 2] = text.charCodeAt(i) >> 8;
  }

  const found: StringLocation[] = [];

  outer: for (let i = 0; i + needle.length <= pe.length; i++) {
    if (pe[i] !== 0x14) {
      continue;
    }

    for (let j = 1; j < needle.length; j++) {
      if (pe[i + j] !== needle[j]) {
        continue outer;
      }
    }

    found.push({ id: 0, text, offset: i + 1, capacity: text.length });
  }

  return found;
}

export function readUcs2At(pe: Uint8Array, offset: number): string {
  return ucs2ToString(pe.subarray(offset));
}

export { concat, readU16 };
