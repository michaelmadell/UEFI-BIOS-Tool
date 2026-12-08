import {
  concat,
  equalBytes,
  guidToBytes,
  guidToString,
  hex,
  readU16,
  readU32,
  writeU16,
  writeU32,
} from "./bytes.ts";
import { type CertInfo, parseCertificate } from "./asn1.ts";
import type { BiosImage } from "./image.ts";
import { type FfsFile, SectionType, walkSectionList } from "./uefi.ts";

export const GUID_X509 = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072";
export const GUID_SHA256 = "c1c41626-504c-4092-aca9-41f936934328";
export const GUID_RSA2048 = "3c5766e8-269c-4e34-aa14-ed776e85b3b6";
export const GUID_CERT_TYPE_PKCS7 = "4aafd29d-68df-49ee-8aa9-347d375665a7";

export interface SigEntry {
  owner: string;
  data: Uint8Array;
}

export interface SigList {
  type: string;
  entries: SigEntry[];
}

export type KeyKind = "PK" | "KEK" | "db" | "dbx";

export interface ParsedAuth {
  time: Uint8Array;
  /** raw PKCS#7 signature (may be empty) */
  pkcs7: Uint8Array;
  lists: SigList[];
}

/** Parse EFI_SIGNATURE_LIST data. */
export function parseEsl(buf: Uint8Array): SigList[] {
  const lists: SigList[] = [];
  let o = 0;

  while (o + 28 <= buf.length) {
    const type = guidToString(buf, o);
    const listSize = readU32(buf, o + 16);
    const headerSize = readU32(buf, o + 20);
    const sigSize = readU32(buf, o + 24);

    if (listSize < 28 || o + listSize > buf.length || sigSize <= 16) {
      break;
    }

    const entries: SigEntry[] = [];
    let p = o + 28 + headerSize;

    while (p + sigSize <= o + listSize) {
      entries.push({
        owner: guidToString(buf, p),
        data: buf.slice(p + 16, p + sigSize),
      });
      p += sigSize;
    }

    lists.push({ type, entries });
    o += listSize;
  }

  return lists;
}

export function serializeEsl(lists: SigList[]): Uint8Array {
  const parts: Uint8Array[] = [];

  for (const list of lists) {
    if (list.entries.length === 0) {
      continue;
    }

    // fixed-size types (hashes) share one list, variable-size (X.509) get one each
    const fixed = list.type !== GUID_X509;

    const groups = fixed ? [list.entries] : list.entries.map((e) => [e]);

    for (const group of groups) {
      const sigSize = 16 + group[0].data.length;
      const header = new Uint8Array(28);
      header.set(guidToBytes(list.type), 0);
      writeU32(header, 16, 28 + sigSize * group.length);
      writeU32(header, 20, 0);
      writeU32(header, 24, sigSize);
      parts.push(header);

      for (const e of group) {
        parts.push(guidToBytes(e.owner), e.data);
      }
    }
  }

  return concat(parts);
}

/** EFI_VARIABLE_AUTHENTICATION_2 + ESL payload. */
export function parseAuth2(buf: Uint8Array): ParsedAuth | null {
  if (buf.length < 16 + 24) {
    return null;
  }

  const certLen = readU32(buf, 16);
  const revision = readU16(buf, 20);
  const certType = readU16(buf, 22);

  if (
    revision !== 0x0200 ||
    certType !== 0x0ef1 ||
    certLen < 24 ||
    16 + certLen > buf.length ||
    guidToString(buf, 24) !== GUID_CERT_TYPE_PKCS7
  ) {
    return null;
  }

  return {
    time: buf.slice(0, 16),
    pkcs7: buf.slice(40, 16 + certLen),
    lists: parseEsl(buf.subarray(16 + certLen)),
  };
}

export function serializeAuth2(
  time: Uint8Array,
  pkcs7: Uint8Array,
  esl: Uint8Array,
): Uint8Array {
  const certLen = 24 + pkcs7.length;
  const head = new Uint8Array(40);
  head.set(time.subarray(0, 16), 0);
  writeU32(head, 16, certLen);
  writeU16(head, 20, 0x0200);
  writeU16(head, 22, 0x0ef1);
  head.set(guidToBytes(GUID_CERT_TYPE_PKCS7), 24);
  return concat([head, pkcs7, esl]);
}

/** A default key file embedded in the firmware. */
export interface KeyFile {
  kind: KeyKind;
  file: FfsFile;
  /** the section whose payload holds the AUTH2 blob */
  sectionIndex: number;
  auth: ParsedAuth;
  /** edited lists; the PKCS#7 is stale if these differ from `auth.lists` */
  lists: SigList[];
}

function classify(lists: SigList[]): KeyKind | null {
  const hasX509 = lists.some((l) => l.type === GUID_X509);
  const hasHash = lists.some((l) => l.type === GUID_SHA256);

  if (hasHash && !hasX509) {
    return "dbx";
  }

  return hasX509 ? null : null;
}

export interface FoundKeyFile {
  file: FfsFile;
  payloadOf: () => Uint8Array;
  setPayload: (data: Uint8Array) => void;
  auth: ParsedAuth;
  guessed: KeyKind | null;
}

/** Find every AUTH2-formatted key blob in the firmware. */
export function findKeyFiles(image: BiosImage): FoundKeyFile[] {
  const out: FoundKeyFile[] = [];
  // innermost owner wins: outer files also walk nested sections
  const owners = new Map<
    unknown,
    { file: FfsFile; get: () => Uint8Array; set: (d: Uint8Array) => void }
  >();

  for (const ref of image.files()) {
    const file = ref.file;

    if (file.sections) {
      for (const s of walkSectionList(file.sections)) {
        if (
          s.type === SectionType.Raw ||
          s.type === SectionType.FreeformSubtypeGuid
        ) {
          owners.set(s, {
            file,
            get: () => s.payload,
            set: (d) => s.setPayload(d),
          });
        }
      }
    } else if (file.type === 0x01 || file.type === 0x0e) {
      owners.set(file, {
        file,
        get: () => file.body,
        set: (d) => file.setBody(d),
      });
    }
  }

  {
    for (const c of owners.values()) {
      const file = c.file;
      const data = c.get();

      // quick reject: AUTH2 header has the PKCS7 GUID at +24
      if (data.length < 64 || data.length > 0x40000) {
        continue;
      }

      const auth = parseAuth2(data);

      if (
        auth &&
        (auth.lists.length > 0 || 16 + readU32(data, 16) === data.length)
      ) {
        out.push({
          file,
          payloadOf: c.get,
          setPayload: c.set,
          auth,
          guessed: classify(auth.lists),
        });
      }
    }
  }

  return out;
}

export interface KeyEntryView {
  list: number;
  index: number;
  type: "x509" | "sha256" | "other";
  owner: string;
  cert?: CertInfo;
  hash?: string;
}

export function describeEntries(lists: SigList[]): KeyEntryView[] {
  const views: KeyEntryView[] = [];

  lists.forEach((list, li) => {
    list.entries.forEach((e, ei) => {
      if (list.type === GUID_X509) {
        let cert: CertInfo | undefined;

        try {
          cert = parseCertificate(e.data);
        } catch {
          // leave undefined
        }

        views.push({ list: li, index: ei, type: "x509", owner: e.owner, cert });
      } else if (list.type === GUID_SHA256) {
        views.push({
          list: li,
          index: ei,
          type: "sha256",
          owner: e.owner,
          hash: hex(e.data),
        });
      } else {
        views.push({ list: li, index: ei, type: "other", owner: e.owner });
      }
    });
  });

  return views;
}

const PEM_RE = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;

/** Turn an uploaded file (DER cert, PEM cert(s), .esl, .auth) into signature lists. */
export function importSignatureData(
  data: Uint8Array,
  owner = "77fa9abd-0359-4d32-bd60-28f4e78f784b",
): SigList[] {
  const auth = parseAuth2(data);

  if (auth) {
    return auth.lists;
  }

  const esl = parseEsl(data);

  if (esl.length > 0 && serializeEsl(esl).length === data.length) {
    return esl;
  }

  const text = new TextDecoder("latin1").decode(data);
  const pems = [...text.matchAll(PEM_RE)];

  if (pems.length > 0) {
    return pems.map((m) => ({
      type: GUID_X509,
      entries: [
        {
          owner,
          data: Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) =>
            c.charCodeAt(0),
          ),
        },
      ],
    }));
  }

  if (data[0] === 0x30) {
    parseCertificate(data); // throws if not a certificate
    return [{ type: GUID_X509, entries: [{ owner, data }] }];
  }

  if (data.length === 32) {
    return [{ type: GUID_SHA256, entries: [{ owner, data }] }];
  }

  throw new Error("Unrecognised key file (expected DER/PEM certificate, .esl or .auth)");
}

export function sameEntry(a: SigEntry, b: SigEntry) {
  return equalBytes(a.data, b.data);
}

export function cloneLists(lists: SigList[]): SigList[] {
  return lists.map((l) => ({
    type: l.type,
    entries: l.entries.map((e) => ({ owner: e.owner, data: e.data.slice() })),
  }));
}

export function listsEqual(a: SigList[], b: SigList[]): boolean {
  const flat = (lists: SigList[]) =>
    lists
      .flatMap((l) => l.entries.map((e) => `${l.type}:${hex(e.data)}`))
      .join("|");

  return flat(a) === flat(b);
}
