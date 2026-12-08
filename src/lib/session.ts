import { BiosImage } from "./image.ts";
import { locateSetupModules, type SetupModules } from "./bios.ts";
import {
  type DefaultPatch,
  findDefaultsCopies,
  patchDefaults,
  variableEntry,
} from "./defaults.ts";
import {
  describeEntries,
  findKeyFiles,
  type FoundKeyFile,
  GUID_SHA256,
  GUID_X509,
  type KeyKind,
  serializeAuth2,
  serializeEsl,
  type SigList,
} from "./secureboot.ts";
import {
  findSetupVersionString,
  findSmbiosBios,
  setSetupVersionString,
  setSmbiosBios,
} from "./version.ts";
import { concat, equalBytes, guidToBytes, hex, readU32, sha256, writeU32 } from "./bytes.ts";
import { SectionType, walkSectionList } from "./uefi.ts";
import { buildDetachedSignedData } from "./cms.ts";

export const GUID_CAPSULE_HEADER_FILE = "414d94ad-998d-47d2-bfcd-4e882241de32";
const CAPSULE_HEADER_SIZE = 0x1000;
const CAP_FLAGS = 0x14;
const CAP_BLOCK1 = 0x38; // GUID of signature block 1, relative to the capsule header
const CAP_BLOCK_SIZE = 16 + 256 + 256;
const CAP_FLAGS_UNSIGNED = 0x10008;
const CAP_FLAGS_SIGNED = 0x10000;
/** the capsule flag bits defined by the UEFI specification (CapsuleUpdate) */
export const CAPSULE_FLAGS_MASK = 0x70000;
const ROM_LAYOUT_OFFSET_FIELD = 0x1e;
const ROM_AREA_SIZE = 24;
const GUID_GLOBAL_VARIABLE = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const GUID_IMAGE_SECURITY_DATABASE = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/* ------------------------------------------------------------------ */
/* Opening                                                             */
/* ------------------------------------------------------------------ */

export interface KeyStoreInfo {
  index: number;
  kind: KeyKind;
  lists: SigList[];
  /** PKCS#7 currently attached (hex length only is interesting) */
  pkcs7Length: number;
}

export interface BiosInfo {
  fileName: string;
  size: number;
  hasDescriptor: boolean;
  regionStart: number;
  regionSize: number;
  setupVersionText: string | null;
  setupVersionCapacity: number;
  smbiosVersion: string | null;
  smbiosDate: string | null;
  signed: boolean;
  keys: KeyStoreInfo[];
  /** number of StdDefaults copies found */
  defaultsCopies: number;
}

function classifyKeys(files: FoundKeyFile[]): KeyKind[] {
  const kinds: KeyKind[] = [];
  let havePk = false;

  for (const f of files) {
    const lists = f.auth.lists;
    const x509 = lists
      .filter((l) => l.type === GUID_X509)
      .reduce((n, l) => n + l.entries.length, 0);
    const hashes = lists.some((l) => l.type === GUID_SHA256);

    if (hashes && x509 === 0) {
      kinds.push("dbx");
    } else if (x509 > 1) {
      kinds.push("db");
    } else {
      const text = describeEntries(lists)
        .map((v) => v.cert?.subject ?? "")
        .join(" ");

      if (/KEK/i.test(text) || havePk) {
        kinds.push("KEK");
      } else {
        kinds.push("PK");
        havePk = true;
      }
    }
  }

  // an emptied list can not be recognised by content; fall back to the usual
  // PK, KEK, db, dbx order when the content based guess is not a permutation
  const order: KeyKind[] = ["PK", "KEK", "db", "dbx"];

  if (
    files.length === 4 &&
    !order.every((k) => kinds.includes(k))
  ) {
    return order;
  }

  return kinds;
}

export interface OpenResult {
  info: BiosInfo;
  modules: SetupModules;
}

export async function openBios(
  data: Uint8Array,
  fileName: string,
): Promise<OpenResult> {
  const image = new BiosImage(data);
  const modules = await locateSetupModules(image);
  const smbios = findSmbiosBios(image);
  const setupVer = smbios
    ? findSetupVersionString(modules.setup.section.payload, smbios.version)
    : null;
  const keyFiles = findKeyFiles(image);
  const kinds = classifyKeys(keyFiles);
  const header = findCapsuleHeader(image);

  return {
    modules,
    info: {
      fileName,
      size: data.length,
      hasDescriptor: image.hasDescriptor,
      regionStart: image.region.start,
      regionSize: image.region.end - image.region.start,
      setupVersionText: setupVer?.text ?? null,
      setupVersionCapacity: setupVer?.capacity ?? 0,
      smbiosVersion: smbios?.version ?? null,
      smbiosDate: smbios?.date ?? null,
      signed: header ? isSigned(header.payload) : false,
      keys: keyFiles.map((k, i) => ({
        index: i,
        kind: kinds[i],
        lists: k.auth.lists,
        pkcs7Length: k.auth.pkcs7.length,
      })),
      defaultsCopies: findDefaultsCopies(image).length,
    },
  };
}

/* ------------------------------------------------------------------ */
/* Capsule header                                                      */
/* ------------------------------------------------------------------ */

interface CapsuleHeaderRef {
  setPayload: (d: Uint8Array) => void;
  /** payload including the 16 byte subtype GUID */
  payload: Uint8Array;
}

function findCapsuleHeader(image: BiosImage): CapsuleHeaderRef | null {
  const ref = image.findFile(GUID_CAPSULE_HEADER_FILE);

  if (!ref?.file.sections) {
    return null;
  }

  for (const s of walkSectionList(ref.file.sections)) {
    if (
      s.type === SectionType.FreeformSubtypeGuid &&
      s.payload.length === 16 + CAPSULE_HEADER_SIZE
    ) {
      return { payload: s.payload, setPayload: (d) => s.setPayload(d) };
    }
  }

  return null;
}

function isSigned(payload: Uint8Array) {
  return !!(
    payload.subarray(16 + CAP_BLOCK1 + 16, 16 + CAP_BLOCK1 + 16 + 256).some((b) => b) ||
    false
  );
}

/**
 * Blank signature block 1 (the one that covers the image) and mark the header
 * unsigned. Block 2 is a signature that AMI/AAEON carry over unchanged, it is
 * kept as it is.
 */
function blankSignature(hdr: Uint8Array) {
  const start = 16 + CAP_BLOCK1 + 16;
  hdr.fill(0, start, start + 512);
  writeU32(hdr, 16 + CAP_FLAGS, CAP_FLAGS_UNSIGNED);
}

const ROM_AREA_SIGNED = 0x200;

/**
 * The data AAEON/AMI sign ("serial.bin"): every ROM layout area flagged 0x200,
 * in table order (the capsule header itself is not flagged), followed by the
 * layout table. Verified against V06JDM11 and its signature.
 */
export function buildSerial(rom: Uint8Array, headerOffset: number): Uint8Array {
  const view = new DataView(rom.buffer, rom.byteOffset, rom.length);
  const tableStart = headerOffset + view.getUint16(headerOffset + ROM_LAYOUT_OFFSET_FIELD, true);
  const parts: Uint8Array[] = [];
  let p = tableStart;

  for (;;) {
    const off = view.getUint32(p + 8, true);
    const size = view.getUint32(p + 12, true);
    const attr = view.getUint32(p + 20, true);

    if (off === 0 && size === 0) {
      break;
    }

    if (attr & ROM_AREA_SIGNED) {
      parts.push(rom.subarray(off, off + size));
    }

    p += ROM_AREA_SIZE;
  }

  // the table including its all-zero terminating entry
  parts.push(rom.subarray(tableStart, p + ROM_AREA_SIZE));
  return concat(parts);
}

/**
 * Update the AMI ROM layout table that is part of the capsule header so that
 * it matches the new position of the header file inside its volume.
 */
function updateRomLayout(
  hdr: Uint8Array,
  oldHeaderOffset: number,
  newHeaderOffset: number,
  romSize: number,
) {
  if (oldHeaderOffset === newHeaderOffset) {
    return;
  }

  const view = new DataView(hdr.buffer, hdr.byteOffset, hdr.length);
  const tableStart =
    16 + view.getUint16(16 + ROM_LAYOUT_OFFSET_FIELD, true);
  const base = 0x100000000 - romSize;
  const areas: { pos: number; off: number; size: number }[] = [];

  for (let p = tableStart; p + ROM_AREA_SIZE <= hdr.length; p += ROM_AREA_SIZE) {
    const off = view.getUint32(p + 8, true);
    const size = view.getUint32(p + 12, true);

    if (off === 0 && size === 0) {
      break;
    }

    areas.push({ pos: p, off, size });
  }

  const set = (a: { pos: number }, off: number, size: number) => {
    view.setUint32(a.pos, base + off, true);
    view.setUint32(a.pos + 8, off, true);
    view.setUint32(a.pos + 12, size, true);
  };

  const self = areas.find(
    (a) => a.off === oldHeaderOffset && a.size === CAPSULE_HEADER_SIZE,
  );
  const before = areas.find((a) => a.off + a.size === oldHeaderOffset);
  const after = areas.find((a) => a.off === oldHeaderOffset + CAPSULE_HEADER_SIZE);

  if (!self || !before || !after) {
    throw new Error(
      "The ROM layout table in the capsule header has an unexpected shape",
    );
  }

  const afterEnd = after.off + after.size;
  set(before, before.off, newHeaderOffset - before.off);
  set(self, newHeaderOffset, CAPSULE_HEADER_SIZE);
  set(
    after,
    newHeaderOffset + CAPSULE_HEADER_SIZE,
    afterEnd - (newHeaderOffset + CAPSULE_HEADER_SIZE),
  );
}

/* ------------------------------------------------------------------ */
/* Build                                                               */
/* ------------------------------------------------------------------ */

export interface ModChangeLike {
  module: string;
  name: string;
  field: string;
  oldValue: string;
  newValue: string;
  note?: string;
  newLabel?: string;
  defaultTarget?: { varStoreName: string; varOffset: number };
}

export interface KeyEdit {
  index: number;
  lists: SigList[];
  /** replace the PKCS#7 with this one (e.g. taken from an uploaded .auth) */
  pkcs7?: Uint8Array;
}

export interface BuildRequest {
  sourceName: string;
  /** base name of the output files (no extension) */
  outputName: string;
  setupSct?: Uint8Array | null;
  amitseSct?: Uint8Array | null;
  /** AMITSESetupData body (without the 16 byte subtype GUID) */
  setupdataBin?: Uint8Array | null;
  changes: ModChangeLike[];
  setupVersionText?: string;
  smbiosVersion?: string;
  smbiosDate?: string;
  keyEdits?: KeyEdit[];
  /** sign edited key lists with this certificate/key */
  keySigning?: { certDer: Uint8Array; keyPkcs8: Uint8Array } | null;
  /** free text written to the Remark section of History.txt */
  remark?: string;
  /** UEFI capsule flag bits (0x10000 persist, 0x20000 populate system table,
   * 0x40000 initiate reset) written to the .cap header only */
  capsuleFlags?: number;
}

export interface Prepared {
  request: BuildRequest;
  /** full flash image, unsigned state */
  bin: Uint8Array;
  regionStart: number;
  regionEnd: number;
  /** offset of the capsule header copy inside the ROM */
  capHeaderRomOffset: number;
  /** RSA moduli found in the signature blocks of the loaded BIOS */
  knownModuli: Uint8Array[];
  /** the data to be signed (serial.bin) */
  serial: Uint8Array;
  /** SHA-256 of `serial` (hash.bin) */
  hash: Uint8Array;
  historyLines: string[];
  /** the setup page sign-on message after the edits */
  signOn: string;
  /** SMBIOS Type 0 edits as [field, new value] */
  smbiosChanges: [string, string][];
  warnings: string[];
  sourceSha256: string;
}

function ensureLength(what: string, a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) {
    throw new Error(
      `${what} changed size (${b.length} -> ${a.length} bytes); this is not supported`,
    );
  }
}

function formatEntry(
  list: SigList,
  entry: { owner: string; data: Uint8Array },
) {
  if (list.type === GUID_SHA256) {
    return `SHA-256 ${hex(entry.data)}`;
  }

  const [view] = describeEntries([{ type: list.type, entries: [entry] }]);
  return view.cert
    ? `${view.cert.subject} (expires ${view.cert.notAfter})`
    : `${list.type} entry (${entry.data.length} bytes)`;
}

function entryKey(list: SigList, e: { data: Uint8Array }) {
  return `${list.type}:${hex(e.data)}`;
}

async function signAuthVariable(
  kind: KeyKind,
  time: Uint8Array,
  esl: Uint8Array,
  signing: { certDer: Uint8Array; keyPkcs8: Uint8Array },
): Promise<Uint8Array> {
  const name = new Uint8Array(kind.length * 2);

  for (let i = 0; i < kind.length; i++) {
    name[i * 2] = kind.charCodeAt(i);
  }

  const guid = guidToBytes(
    kind === "PK" || kind === "KEK"
      ? GUID_GLOBAL_VARIABLE
      : GUID_IMAGE_SECURITY_DATABASE,
  );
  const attrs = new Uint8Array(4);
  writeU32(attrs, 0, 0x27);
  const message = concat([name, guid, attrs, time.subarray(0, 16), esl]);
  return buildDetachedSignedData(message, signing.certDer, signing.keyPkcs8);
}

export async function prepareBuild(
  original: Uint8Array,
  request: BuildRequest,
  onProgress?: (text: string) => void,
): Promise<Prepared> {
  const say = (t: string) => onProgress?.(t);
  const warnings: string[] = [];
  const history: string[] = [];
  const smbiosChanges: [string, string][] = [];

  say("Parsing firmware");
  const image = new BiosImage(original);
  const modules = await locateSetupModules(image);
  const smbios = findSmbiosBios(image);
  const setupVer = smbios
    ? findSetupVersionString(modules.setup.section.payload, smbios.version)
    : null;
  const keyFiles = findKeyFiles(image);
  const kinds = classifyKeys(keyFiles);

  /* ---- UI modules ---- */
  const applySct = (
    label: string,
    mod: { section: { payload: Uint8Array; setPayload(d: Uint8Array): void }; sct: Uint8Array; headerLength: number },
    sct: Uint8Array | null | undefined,
  ) => {
    if (!sct) {
      return;
    }

    ensureLength(label, sct, mod.sct);
    mod.section.setPayload(sct.slice(mod.headerLength));
  };

  applySct("Setup module", modules.setup, request.setupSct);
  applySct("AMITSE module", modules.amitse, request.amitseSct);

  if (request.setupdataBin) {
    ensureLength("AMITSE setup data", request.setupdataBin, modules.setupdataBody);
    modules.setupdata.section.setPayload(
      concat([
        modules.setupdata.section.payload.subarray(0, 16),
        request.setupdataBin,
      ]),
    );
  }

  /* ---- version strings ---- */
  if (request.setupVersionText !== undefined) {
    if (!setupVer) {
      throw new Error("The setup page version string was not found");
    }

    if (request.setupVersionText !== setupVer.text) {
      const pe = setSetupVersionString(
        modules.setup.section.payload,
        setupVer,
        request.setupVersionText,
      );
      modules.setup.section.setPayload(pe);
      history.push(
        `Setup page BIOS version: "${setupVer.text.trim()}" -> "${request.setupVersionText.trim()}"`,
      );
    }
  }

  if (
    smbios &&
    ((request.smbiosVersion !== undefined && request.smbiosVersion !== smbios.version) ||
      (request.smbiosDate !== undefined && request.smbiosDate !== smbios.date))
  ) {
    setSmbiosBios(smbios, request.smbiosVersion, request.smbiosDate);

    if (request.smbiosVersion !== undefined && request.smbiosVersion !== smbios.version) {
      history.push(`SMBIOS BIOS version: "${smbios.version}" -> "${request.smbiosVersion}"`);
      smbiosChanges.push(["BIOS Version", request.smbiosVersion]);
    }

    if (request.smbiosDate !== undefined && request.smbiosDate !== smbios.date) {
      history.push(`SMBIOS BIOS release date: "${smbios.date}" -> "${request.smbiosDate}"`);
      smbiosChanges.push(["BIOS Release Date", request.smbiosDate]);
    }
  }

  /* ---- default values ---- */
  say("Updating default values");
  const patches: DefaultPatch[] = [];
  const copies = findDefaultsCopies(image);

  for (const change of request.changes) {
    if (change.field === "Default (optimal)" && change.defaultTarget) {
      if (copies.some((c) => variableEntry(c, change.defaultTarget!.varStoreName))) {
        patches.push({
          variable: change.defaultTarget.varStoreName,
          offset: change.defaultTarget.varOffset,
          size: 1,
          value: parseInt(change.newValue, 16),
        });
      } else {
        warnings.push(
          `"${change.name}": variable ${change.defaultTarget.varStoreName} has no entry in the NVRAM defaults store, only the setup data default was changed`,
        );
      }
    }
  }

  if (patches.length > 0) {
    if (copies.length === 0) {
      warnings.push("No StdDefaults store found; NVRAM defaults were not updated");
    } else {
      patchDefaults(copies, patches);
    }
  }

  /* ---- Secure Boot keys ---- */
  for (const edit of request.keyEdits ?? []) {
    const file = keyFiles[edit.index];

    if (!file) {
      throw new Error(`Unknown Secure Boot key store ${edit.index}`);
    }

    const kind = kinds[edit.index];
    const before = new Map<string, string>();

    for (const l of file.auth.lists) {
      for (const e of l.entries) {
        before.set(entryKey(l, e), formatEntry(l, e));
      }
    }

    const after = new Map<string, string>();

    for (const l of edit.lists) {
      for (const e of l.entries) {
        after.set(entryKey(l, e), formatEntry(l, e));
      }
    }

    const removed = [...before].filter(([k]) => !after.has(k));
    const added = [...after].filter(([k]) => !before.has(k));

    if (removed.length === 0 && added.length === 0 && !edit.pkcs7) {
      continue;
    }

    const esl = serializeEsl(edit.lists);
    let pkcs7 = edit.pkcs7 ?? file.auth.pkcs7;

    if (request.keySigning && !edit.pkcs7) {
      say(`Signing ${kind}`);
      pkcs7 = await signAuthVariable(kind, file.auth.time, esl, request.keySigning);
    } else if (!edit.pkcs7) {
      warnings.push(
        `Secure Boot ${kind} was modified but not re-signed; the original PKCS#7 no longer matches. Firmware that verifies default keys will reject it.`,
      );
    }

    file.setPayload(serializeAuth2(file.auth.time, pkcs7, esl));
    history.push(`Secure Boot ${kind} (${edit.lists.reduce((n, l) => n + l.entries.length, 0)} entries):`);

    for (const [, text] of removed) {
      history.push(`  - removed ${text}`);
    }

    for (const [, text] of added) {
      history.push(`  + added ${text}`);
    }
  }

  /* ---- rebuild ---- */
  say("Compressing and rebuilding volumes (this takes a while)");
  const firstBuild = image.build();
  const region = image.region;

  // locate the capsule header and fix the ROM layout table
  const header1 = new BiosImage(firstBuild);
  const hdrRef1 = header1.findFile(GUID_CAPSULE_HEADER_FILE);
  const origImage = new BiosImage(original);
  const hdrRefOrig = origImage.findFile(GUID_CAPSULE_HEADER_FILE);

  let bin: Uint8Array = firstBuild;
  let capHeaderRomOffset = -1;

  if (hdrRef1 && hdrRefOrig) {
    const oldOffset = locateHeaderOffset(origImage);
    const newOffset = locateHeaderOffset(header1);
    capHeaderRomOffset = newOffset;

    const holder = findCapsuleHeader(image);

    if (holder) {
      const hdr = holder.payload.slice();
      const rom = region.end - region.start;
      updateRomLayout(hdr, oldOffset, newOffset, rom);
      blankSignature(hdr);
      holder.setPayload(hdr);
      bin = image.build();
      const verify = locateHeaderOffset(new BiosImage(bin));

      if (verify !== newOffset) {
        throw new Error("The capsule header moved during the second build");
      }
    }
  } else {
    warnings.push("No capsule signature header found in this BIOS; .cap and signing are not available");
  }

  const rom = bin.subarray(region.start, region.end);
  let serial: Uint8Array = new Uint8Array(0);
  let hash: Uint8Array = new Uint8Array(32);

  if (capHeaderRomOffset >= 0) {
    serial = buildSerial(rom, capHeaderRomOffset);
    hash = await sha256(serial);
  }

  const sourceSha256 = hex(await sha256(original));
  const knownModuli: Uint8Array[] = [];
  const origHeader = findCapsuleHeader(origImage);

  if (origHeader) {
    for (let b = 0; b < 2; b++) {
      const start = 16 + CAP_BLOCK1 + b * CAP_BLOCK_SIZE + 16;
      const modulus = origHeader.payload.slice(start, start + 256);

      if (modulus.some((x) => x !== 0)) {
        knownModuli.push(modulus);
      }
    }
  }

  return {
    request,
    bin,
    regionStart: region.start,
    regionEnd: region.end,
    capHeaderRomOffset,
    knownModuli,
    serial,
    hash,
    historyLines: history,
    signOn: (request.setupVersionText ?? setupVer?.text ?? "").trim(),
    smbiosChanges,
    warnings,
    sourceSha256,
  };
}

/** ROM offset (relative to the BIOS region) of the 0x1000 byte capsule header copy. */
function locateHeaderOffset(img: BiosImage): number {
  for (const top of img.volumes) {
    for (const f of top.volume.files) {
      if (f.guid === GUID_CAPSULE_HEADER_FILE) {
        // file header (0x18) + section header (4) + subtype GUID (16)
        return top.offset - img.region.start + f.origOffset + 0x18 + 4 + 16;
      }
    }
  }

  throw new Error("capsule header file not found");
}

/* ------------------------------------------------------------------ */
/* Signing                                                             */
/* ------------------------------------------------------------------ */

export interface SignatureBlock {
  modulus: Uint8Array;
  signature: Uint8Array;
}

/** Embed signatures into a copy of the image. */
export function embedSignature(
  prepared: Prepared,
  blocks: SignatureBlock[],
): Uint8Array {
  if (prepared.capHeaderRomOffset < 0) {
    throw new Error("This BIOS has no capsule signature header");
  }

  const bin: Uint8Array = prepared.bin.slice();
  const hdr = prepared.regionStart + prepared.capHeaderRomOffset;

  blocks.slice(0, 2).forEach((b, i) => {
    if (b.modulus.length !== 256 || b.signature.length !== 256) {
      throw new Error("Only RSA-2048 keys and signatures are supported");
    }

    const start = hdr + CAP_BLOCK1 + i * CAP_BLOCK_SIZE + 16;
    bin.set(b.modulus, start);
    bin.set(b.signature, start + 256);
  });

  writeU32(bin, hdr + CAP_FLAGS, CAP_FLAGS_SIGNED);
  return bin;
}

export interface OutputFiles {
  bin: Uint8Array;
  rom: Uint8Array;
  cap: Uint8Array | null;
}

export function deriveOutputs(prepared: Prepared, bin: Uint8Array): OutputFiles {
  const rom = bin.slice(prepared.regionStart, prepared.regionEnd);
  let cap: Uint8Array | null = null;

  if (prepared.capHeaderRomOffset >= 0) {
    const header = rom.slice(
      prepared.capHeaderRomOffset,
      prepared.capHeaderRomOffset + CAPSULE_HEADER_SIZE,
    );

    if (prepared.request.capsuleFlags !== undefined) {
      writeU32(
        header,
        CAP_FLAGS,
        ((readU32(header, CAP_FLAGS) & ~CAPSULE_FLAGS_MASK) |
          (prepared.request.capsuleFlags & CAPSULE_FLAGS_MASK)) >>> 0,
      );
    }
    const total = readU32(header, 0x18);

    if (total !== CAPSULE_HEADER_SIZE + rom.length) {
      throw new Error(
        `Capsule image size field (0x${total.toString(16)}) does not match header + ROM`,
      );
    }

    cap = concat([header, rom]);
  }

  return { bin, rom, cap };
}

export { equalBytes };
