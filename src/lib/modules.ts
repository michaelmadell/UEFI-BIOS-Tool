/* Lists the firmware files (modules) of a BIOS image and exports them. */
import type { BiosImage } from "./image.ts";
import {
  type FfsFile,
  type Section,
  SectionType,
  serializeFile,
  serializeVolume,
  walkSectionList,
} from "./uefi.ts";

export interface ModuleEntry {
  /** position in the walk order; stable for one image */
  index: number;
  /** nesting level: 0 = top level volume, 1 = inside a compressed or nested volume */
  depth: number;
  guid: string;
  /** name from the user interface section, empty if there is none */
  name: string;
  type: string;
  size: number;
  /** section types of the file, e.g. "Pe32,UserInterface" */
  sections: string;
  /** what "export" saves: extension of the main data, empty if nothing */
  dataKind: string;
  /** offset of the top level volume in the image */
  volumeOffset: number;
}

const FFS_TYPES: Record<number, string> = {
  1: "RAW",
  2: "FREEFORM",
  3: "SECURITY_CORE",
  4: "PEI_CORE",
  5: "DXE_CORE",
  6: "PEIM",
  7: "DRIVER",
  8: "COMBINED_PEIM_DRIVER",
  9: "APPLICATION",
  10: "SMM",
  11: "FIRMWARE_VOLUME_IMAGE",
  12: "COMBINED_SMM_DXE",
  13: "SMM_CORE",
  0xf0: "PAD",
};

/** Section types that carry the module's actual data, best first. */
const DATA_SECTIONS = [0x10, 0x12, 0x11, 0x19, 0x18, 0x17];
const EXTENSIONS: Record<number, string> = {
  0x10: "efi",
  0x11: "efi",
  0x12: "te",
  0x17: "fv",
};

function userInterfaceName(file: FfsFile): string {
  if (!file.sections) {
    return "";
  }

  for (const s of walkSectionList(file.sections)) {
    if (s.type === SectionType.UserInterface) {
      return new TextDecoder("utf-16le").decode(s.payload).replace(/\0/g, "").trim();
    }
  }

  return "";
}

function leafSections(file: FfsFile): Section[] {
  if (!file.sections) {
    return [];
  }

  return [...walkSectionList(file.sections)].filter(
    (s) => !s.children || s.volume,
  );
}

function mainSection(file: FfsFile): Section | null {
  const leaves = leafSections(file);

  for (const type of DATA_SECTIONS) {
    const found = leaves.find((s) => s.type === type);

    if (found) {
      return found;
    }
  }

  return null;
}

function sectionBytes(section: Section): Uint8Array {
  return section.volume ? serializeVolume(section.volume) : section.payload;
}

export function listModules(image: BiosImage): ModuleEntry[] {
  const out: ModuleEntry[] = [];
  let index = 0;

  for (const ref of image.files()) {
    const file = ref.file;
    const main = file.sections ? mainSection(file) : null;
    const kinds = file.sections
      ? [...new Set([...walkSectionList(file.sections)].map((s) => s.typeName))]
      : [];

    out.push({
      index,
      depth: ref.path.split("/").length - 2,
      guid: file.guid,
      name: userInterfaceName(file),
      type: FFS_TYPES[file.type] ?? `0x${file.type.toString(16)}`,
      size: file.origSize,
      sections: kinds.join(","),
      dataKind: main
        ? (EXTENSIONS[main.type] ?? "bin")
        : file.sections
          ? ""
          : "bin",
      volumeOffset: ref.topOffset,
    });
    index++;
  }

  return out;
}

function safeName(text: string): string {
  return text.replace(/[^\p{L}\p{N} ._-]/gu, "_").trim() || "module";
}

export interface ExportedModule {
  fileName: string;
  data: Uint8Array;
}

/** "data" = the main section payload (e.g. the .efi), "ffs" = the whole FFS file. */
export function exportModule(
  image: BiosImage,
  index: number,
  what: "data" | "ffs",
): ExportedModule {
  let i = 0;

  for (const ref of image.files()) {
    if (i++ !== index) {
      continue;
    }

    const file = ref.file;
    const base = `${safeName(userInterfaceName(file) || "module")}_${file.guid.slice(0, 8)}`;

    if (what === "ffs") {
      return { fileName: `${base}.ffs`, data: serializeFile(file) };
    }

    if (!file.sections) {
      return { fileName: `${base}.bin`, data: file.body.slice() };
    }

    const main = mainSection(file);

    if (!main) {
      throw new Error("This module has no data section to export; use the FFS export");
    }

    return {
      fileName: `${base}.${EXTENSIONS[main.type] ?? "bin"}`,
      data: sectionBytes(main).slice(),
    };
  }

  throw new Error(`Module ${String(index)} not found`);
}

export function modulesCsv(modules: ModuleEntry[]): string {
  const quote = (v: string) => `"${v.replace(/"/g, '""')}"`;
  const rows = ["index,depth,guid,name,type,size,sections,volume_offset"];

  for (const m of modules) {
    rows.push(
      [
        String(m.index),
        String(m.depth),
        m.guid,
        quote(m.name),
        m.type,
        String(m.size),
        quote(m.sections),
        `0x${m.volumeOffset.toString(16)}`,
      ].join(","),
    );
  }

  return rows.join("\r\n") + "\r\n";
}
