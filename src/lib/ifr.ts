import {
  guidToString,
  hex,
  readU16,
  readU24,
  readU32,
  ucs2ToString,
} from "./bytes.ts";

/* HII package list discovery + IFR text rendering.
 *
 * The text output intentionally mirrors IFRExtractor-RS 1.6.1 (verbose mode)
 * for the opcodes the editor reads, so the existing parser keeps working and
 * the offsets still index into the "section as is" image.
 */

export const IFR_EXTRACTOR_VERSION = "1.6.1";

export interface HiiPackage {
  type: number;
  offset: number;
  length: number;
}

export interface HiiPackageList {
  offset: number;
  length: number;
  packages: HiiPackage[];
}

const HII_FORMS = 0x02;
const HII_STRINGS = 0x04;
const HII_END = 0xdf;

function isKnownPackageType(type: number) {
  return (type >= 1 && type <= 0x0a) || type === HII_END || type >= 0xe0;
}

export function findPackageLists(data: Uint8Array): HiiPackageList[] {
  const lists: HiiPackageList[] = [];
  const size = data.length;

  for (let i = 0; i + 24 <= size; i++) {
    const length = readU32(data, i + 16);

    if (length < 24 || i + length > size) {
      continue;
    }

    const firstType = data[i + 23];

    if (!isKnownPackageType(firstType) || readU24(data, i + 20) < 4) {
      continue;
    }

    const packages: HiiPackage[] = [];
    let p = i + 20;
    let ok = false;

    while (p + 4 <= i + length) {
      const plen = readU24(data, p);
      const ptype = data[p + 3];

      if (plen < 4 || !isKnownPackageType(ptype) || p + plen > i + length) {
        break;
      }

      packages.push({ type: ptype, offset: p, length: plen });
      p += plen;

      if (ptype === HII_END) {
        ok = p === i + length;
        break;
      }
    }

    if (ok) {
      lists.push({ offset: i, length, packages });
      i += length - 1;
    }
  }

  return lists;
}

export interface StringPackage {
  language: string;
  strings: Map<number, string>;
}

export function parseStringPackage(
  data: Uint8Array,
  pkg: HiiPackage,
): StringPackage {
  const base = pkg.offset;
  const end = base + pkg.length;
  const hdrSize = readU32(data, base + 4);
  const infoOffset = readU32(data, base + 8);
  let langEnd = base + 4 + 4 + 4 + 32 + 2;

  const langStart = langEnd;

  while (langEnd < end && data[langEnd] !== 0) {
    langEnd++;
  }

  const language = String.fromCharCode(...data.subarray(langStart, langEnd));
  const strings = new Map<number, string>();
  let p = base + infoOffset;
  let id = 1;
  void hdrSize;

  const readUcs2 = (from: number) => {
    let q = from;

    while (q + 1 < end && (data[q] | (data[q + 1] << 8)) !== 0) {
      q += 2;
    }

    return { text: ucs2ToString(data.subarray(from, q)), next: q + 2 };
  };

  const readAscii = (from: number) => {
    let q = from;

    while (q < end && data[q] !== 0) {
      q++;
    }

    return {
      text: String.fromCharCode(...data.subarray(from, q)),
      next: q + 1,
    };
  };

  while (p < end) {
    const block = data[p];

    if (block === 0x00) {
      break;
    }

    p++;

    switch (block) {
      case 0x10: {
        const r = readAscii(p);
        strings.set(id++, r.text);
        p = r.next;
        break;
      }
      case 0x11: {
        const r = readAscii(p + 1);
        strings.set(id++, r.text);
        p = r.next;
        break;
      }
      case 0x12:
      case 0x13: {
        const count = readU16(data, p + (block === 0x13 ? 1 : 0));
        p += block === 0x13 ? 3 : 2;

        for (let k = 0; k < count; k++) {
          const r = readAscii(p);
          strings.set(id++, r.text);
          p = r.next;
        }

        break;
      }
      case 0x14: {
        const r = readUcs2(p);
        strings.set(id++, r.text);
        p = r.next;
        break;
      }
      case 0x15: {
        const r = readUcs2(p + 1);
        strings.set(id++, r.text);
        p = r.next;
        break;
      }
      case 0x16:
      case 0x17: {
        const count = readU16(data, p + (block === 0x17 ? 1 : 0));
        p += block === 0x17 ? 3 : 2;

        for (let k = 0; k < count; k++) {
          const r = readUcs2(p);
          strings.set(id++, r.text);
          p = r.next;
        }

        break;
      }
      case 0x20: {
        const from = readU16(data, p);
        strings.set(id++, strings.get(from) ?? "");
        p += 2;
        break;
      }
      case 0x21:
        id += readU16(data, p);
        p += 2;
        break;
      case 0x22:
        id += data[p];
        p += 1;
        break;
      case 0x30:
        p = p - 1 + data[p + 1];
        break;
      case 0x31:
        p = p - 1 + readU16(data, p + 1);
        break;
      case 0x32:
        p = p - 1 + readU32(data, p + 1);
        break;
      default:
        // unknown block: cannot continue safely
        p = end;
    }
  }

  return { language, strings };
}

const OPCODE_NAMES: Record<number, string> = {
  0x01: "Form",
  0x02: "Subtitle",
  0x03: "Text",
  0x04: "Image",
  0x05: "OneOf",
  0x06: "CheckBox",
  0x07: "Numeric",
  0x08: "Password",
  0x09: "OneOfOption",
  0x0a: "SuppressIf",
  0x0b: "Locked",
  0x0c: "Action",
  0x0d: "ResetButton",
  0x0e: "FormSet",
  0x0f: "Ref",
  0x10: "NoSubmitIf",
  0x11: "InconsistentIf",
  0x12: "EqIdVal",
  0x13: "EqIdId",
  0x14: "EqIdValList",
  0x15: "And",
  0x16: "Or",
  0x17: "Not",
  0x18: "Rule",
  0x19: "GrayOutIf",
  0x1a: "Date",
  0x1b: "Time",
  0x1c: "String",
  0x1d: "Refresh",
  0x1e: "DisableIf",
  0x1f: "Animation",
  0x20: "ToLower",
  0x21: "ToUpper",
  0x22: "Map",
  0x23: "OrderedList",
  0x24: "VarStore",
  0x25: "VarStoreNameValue",
  0x26: "VarStoreEfi",
  0x27: "VarStoreDevice",
  0x28: "Version",
  0x29: "End",
  0x2a: "Match",
  0x2b: "Get",
  0x2c: "Set",
  0x2d: "Read",
  0x2e: "Write",
  0x2f: "Equal",
  0x30: "NotEqual",
  0x31: "GreaterThan",
  0x32: "GreaterEqual",
  0x33: "LessThan",
  0x34: "LessEqual",
  0x35: "BitwiseAnd",
  0x36: "BitwiseOr",
  0x37: "BitwiseNot",
  0x38: "ShiftLeft",
  0x39: "ShiftRight",
  0x3a: "Add",
  0x3b: "Subtract",
  0x3c: "Multiply",
  0x3d: "Divide",
  0x3e: "Modulo",
  0x3f: "RuleRef",
  0x40: "QuestionRef1",
  0x41: "QuestionRef2",
  0x42: "Uint8",
  0x43: "Uint16",
  0x44: "Uint32",
  0x45: "Uint64",
  0x46: "True",
  0x47: "False",
  0x48: "ToUint",
  0x49: "ToString",
  0x4a: "ToBoolean",
  0x4b: "Mid",
  0x4c: "Find",
  0x4d: "Token",
  0x4e: "StringRef1",
  0x4f: "StringRef2",
  0x50: "Conditional",
  0x51: "QuestionRef3",
  0x52: "Zero",
  0x53: "One",
  0x54: "Ones",
  0x55: "Undefined",
  0x56: "Length",
  0x57: "Dup",
  0x58: "This",
  0x59: "Span",
  0x5a: "Value",
  0x5b: "Default",
  0x5c: "DefaultStore",
  0x5d: "FormMap",
  0x5e: "Catenate",
  0x5f: "Guid",
  0x60: "Security",
  0x61: "ModalTag",
  0x62: "RefreshId",
  0x63: "WarningIf",
  0x64: "Match2",
};

function upperHex(value: number | bigint) {
  return `0x${value.toString(16).toUpperCase()}`;
}

function readUint(data: Uint8Array, offset: number, bytes: number): bigint {
  let v = 0n;

  for (let i = bytes - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(data[offset + i] ?? 0);
  }

  return v;
}

function guidUpper(data: Uint8Array, offset: number) {
  return guidToString(data, offset).toUpperCase();
}

export interface IfrTextResult {
  text: string;
  formSetGuid: string | null;
  language: string | null;
}

/**
 * Render the first Forms package (that carries a FormSet) as IFRExtractor-RS
 * style text. `sct` is the "section as is" image: offsets in the output
 * index into it. `headerLen` is the section header size (4 or 8).
 */
export function ifrToText(
  sct: Uint8Array,
  headerLen: number,
  sha256Hex: string,
  preferredLanguage = "en-US",
): IfrTextResult {
  const pe = sct.subarray(headerLen);
  const lists = findPackageLists(pe);
  let chosen: { list: HiiPackageList; forms: HiiPackage } | null = null;

  for (const list of lists) {
    const forms = list.packages.find(
      (pkg) => pkg.type === HII_FORMS && pe[pkg.offset + 4] === 0x0e,
    );

    if (forms) {
      chosen = { list, forms };
      break;
    }
  }

  const lines: string[] = [
    `Program version: ${IFR_EXTRACTOR_VERSION}, Extraction mode: UEFI, SHA256: ${sha256Hex}`,
  ];

  if (!chosen) {
    return { text: lines.join("\n") + "\n", formSetGuid: null, language: null };
  }

  const stringPackages = chosen.list.packages
    .filter((pkg) => pkg.type === HII_STRINGS)
    .map((pkg) => parseStringPackage(pe, pkg));
  const strings =
    stringPackages.find((p) => p.language === preferredLanguage) ??
    stringPackages[0];
  const str = (id: number) => strings?.strings.get(id) ?? "";

  const { forms } = chosen;
  const end = forms.offset + forms.length;
  let p = forms.offset + 4;
  let depth = 0;
  let formSetGuid: string | null = null;

  while (p + 2 <= end) {
    const opcode = pe[p] & 0x7f;
    const length = pe[p + 1] & 0x7f;
    const scope = (pe[p + 1] & 0x80) !== 0;

    if (length < 2 || p + length > end) {
      break;
    }

    const bytes = pe.subarray(p, p + length);
    const raw = hex(bytes, " ").toUpperCase();
    const name = OPCODE_NAMES[opcode] ?? `Unknown${upperHex(opcode)}`;
    const offset = p + headerLen;

    if (opcode === 0x29) {
      depth = Math.max(0, depth - 1);
    }

    let body: string;

    switch (opcode) {
      case 0x0e: {
        formSetGuid = guidUpper(bytes, 2);
        body = `FormSet Guid: ${formSetGuid}, Title: "${str(readU16(bytes, 18))}", Help: "${str(readU16(bytes, 20))}"`;
        break;
      }
      case 0x24: {
        let e = 22;

        while (e < bytes.length && bytes[e] !== 0) {
          e++;
        }

        const varName = String.fromCharCode(...bytes.subarray(22, e));
        body = `VarStore Guid: ${guidUpper(bytes, 2)}, VarStoreId: ${upperHex(readU16(bytes, 18))}, Size: ${upperHex(readU16(bytes, 20))}, Name: "${varName}"`;
        break;
      }
      case 0x01:
        body = `Form FormId: ${upperHex(readU16(bytes, 2))}, Title: "${str(readU16(bytes, 4))}"`;
        break;
      case 0x0f:
        body = `Ref Prompt: "${str(readU16(bytes, 2))}", Help: "${str(readU16(bytes, 4))}", QuestionFlags: ${upperHex(bytes[12])}, QuestionId: ${upperHex(readU16(bytes, 6))}, VarStoreId: ${upperHex(readU16(bytes, 8))}, VarStoreInfo: ${upperHex(readU16(bytes, 10))}, FormId: ${upperHex(readU16(bytes, 13))}${
          length >= 17 ? `, RefQuestionId: ${upperHex(readU16(bytes, 15))}` : ""
        }${length >= 33 ? `, FormSetGuid: ${guidUpper(bytes, 17)}` : ""}`;
        break;
      case 0x1c:
        body = `String Prompt: "${str(readU16(bytes, 2))}", Help: "${str(readU16(bytes, 4))}", QuestionFlags: ${upperHex(bytes[12])}, QuestionId: ${upperHex(readU16(bytes, 6))}, VarStoreId: ${upperHex(readU16(bytes, 8))}, VarStoreInfo: ${upperHex(readU16(bytes, 10))}, MinSize: ${upperHex(bytes[13])}, MaxSize: ${upperHex(bytes[14])}, Flags: ${upperHex(bytes[15])}`;
        break;
      case 0x07:
      case 0x05: {
        const flags = bytes[13];
        const sizeBytes = 1 << (flags & 3);
        const min = readUint(bytes, 14, sizeBytes);
        const max = readUint(bytes, 14 + sizeBytes, sizeBytes);
        const step = readUint(bytes, 14 + 2 * sizeBytes, sizeBytes);
        body = `${name} Prompt: "${str(readU16(bytes, 2))}", Help: "${str(readU16(bytes, 4))}", QuestionFlags: ${upperHex(bytes[12])}, QuestionId: ${upperHex(readU16(bytes, 6))}, VarStoreId: ${upperHex(readU16(bytes, 8))}, VarOffset: ${upperHex(readU16(bytes, 10))}, Flags: ${upperHex(flags)}, Size: ${sizeBytes * 8}, Min: ${upperHex(min)}, Max: ${upperHex(max)}, Step: ${upperHex(step)}`;
        break;
      }
      case 0x06: {
        const flags = bytes[13];
        const def = flags & 1 ? "Enabled" : "Disabled";
        const mfg = flags & 2 ? "Enabled" : "Disabled";
        body = `CheckBox Prompt: "${str(readU16(bytes, 2))}", Help: "${str(readU16(bytes, 4))}", QuestionFlags: ${upperHex(bytes[12])}, QuestionId: ${upperHex(readU16(bytes, 6))}, VarStoreId: ${upperHex(readU16(bytes, 8))}, VarOffset: ${upperHex(readU16(bytes, 10))}, Flags: ${upperHex(flags)}, Default: ${def}, MfgDefault: ${mfg}`;
        break;
      }
      case 0x09: {
        const flags = bytes[4];
        const type = bytes[5];
        const size = [1, 2, 4, 8][type] ?? 0;
        const value = size ? readUint(bytes, 6, size).toString(10) : "";
        let extra = "";

        if (flags & 0x10) {
          extra += ", Default";
        }

        if (flags & 0x20) {
          extra += ", MfgDefault";
        }

        body = `OneOfOption Option: "${str(readU16(bytes, 2))}" Value: ${value}${extra}`;
        break;
      }
      case 0x5b: {
        const type = bytes[4];
        const size = [1, 2, 4, 8][type] ?? 0;
        let value = "";

        if (size && bytes.length >= 5 + size) {
          value = readUint(bytes, 5, size).toString(10);
        } else if (type === 8) {
          value = "Other";
        } else if (type === 4) {
          value = bytes[5] ? "true" : "false";
        } else if (type === 5 && bytes.length >= 8) {
          const pad = (n: number) => n.toString().padStart(2, "0");
          value = `${pad(bytes[5])}:${pad(bytes[6])}:${pad(bytes[7])}`;
        } else if (type === 6 && bytes.length >= 9) {
          const pad = (n: number) => n.toString().padStart(2, "0");
          value = `${readU16(bytes, 5)}-${pad(bytes[7])}-${pad(bytes[8])}`;
        }

        body = `Default DefaultId: ${upperHex(readU16(bytes, 2))} Value: ${value}`;
        break;
      }
      default:
        body = `${name} `;
    }

    lines.push(`${upperHex(offset)}: ${"\t".repeat(depth)}${body} { ${raw} }`);

    if (scope) {
      depth++;
    }

    p += length;
  }

  return {
    text: lines.join("\n") + "\n",
    formSetGuid,
    language: strings?.language ?? null,
  };
}
