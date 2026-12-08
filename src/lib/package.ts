import { hex } from "./bytes.ts";
import {
  deriveOutputs,
  embedSignature,
  type Prepared,
  type SignatureBlock,
} from "./session.ts";
import { createZip, type ZipEntry } from "./zip.ts";
import { SIGN_SCRIPT_PY, SIGN_SCRIPT_PS1, SIGN_SCRIPT_SH, signingReadme } from "./signing-scripts.ts";

export const TOOL_NAME = "UEFI-Editor";

export interface SignedInfo {
  blocks: SignatureBlock[];
  /** subject of the signer certificate, for the history file */
  signerSubject?: string;
  mode: "digest";
}

function byteSum16(data: Uint8Array): number {
  let sum = 0;

  for (let i = 0; i < data.length; i++) {
    sum += data[i];
  }

  return sum & 0xffff;
}

function checksumText(data: Uint8Array): string {
  const mb = (data.length / 1048576).toFixed(1);
  const sum = byteSum16(data).toString(16).toUpperCase().padStart(4, "0");

  return `[${mb}]MB:[${sum}]h`;
}

export function buildHistory(
  prepared: Prepared,
  signed: SignedInfo | null,
  files: { bin: Uint8Array; rom: Uint8Array; cap: Uint8Array | null },
  now = new Date(),
): string {
  const r = prepared.request;
  const rule = "=".repeat(75);
  const lines: string[] = [];
  lines.push(rule);
  lines.push(`BIOS Name:\t[${r.outputName}.bin]\t\t(based on [${r.sourceName}])`);
  lines.push(`Checksum:\t${checksumText(files.bin)}`);
  lines.push(`         \t${checksumText(files.rom)} for recovery`);
  lines.push("Sign-on Message:");
  lines.push(`\t\t${prepared.signOn}`);
  lines.push("");
  lines.push("Changes:");

  let n = 0;
  const add = (text: string) => {
    n++;
    lines.push(`\t${String(n)}. ${text}`);
  };

  const settings = r.changes.filter((c) => c.module === "AMITSESetupData");
  const other = r.changes.filter((c) => c.module !== "AMITSESetupData");

  for (const c of settings) {
    if (c.field === "Default (optimal)") {
      add(`Set "${c.name}" to "${c.newLabel ?? c.newValue}"`);
    } else {
      add(`Set "${c.name}" ${c.field.toLowerCase()} to "${c.newValue}"`);
    }
  }

  for (const c of other) {
    add(`${c.module}: ${c.name} | ${c.field}: ${c.oldValue} -> ${c.newValue}`);
  }

  for (const [field, value] of prepared.smbiosChanges) {
    add(`(Type 0) BIOS Information - set "${field}" to "${value}"`);
  }

  for (const l of prepared.historyLines.filter((x) => /^Setup page/.test(x))) {
    add(l);
  }

  const sb = prepared.historyLines.filter((l) => /^(Secure Boot|  [-+] )/.test(l));

  for (const l of sb) {
    if (l.startsWith("Secure Boot")) {
      add(l.replace(/:$/, ""));
    } else {
      lines.push(`\t   ${l.trim()}`);
    }
  }

  if (n === 0) {
    lines.push("\t(none)");
  }

  lines.push("");
  lines.push("Remark:");
  lines.push(`\t${r.remark?.trim() ?? ""}`);
  lines.push("");
  if (files.cap) {
    const flags = new DataView(files.cap.buffer, files.cap.byteOffset).getUint32(0x14, true);
    lines.push(`Capsule flags:\t0x${flags.toString(16).toUpperCase()}`);
  }

  lines.push(`Source SHA-256:\t${prepared.sourceSha256}`);
  lines.push(
    `Signature:\t${
      signed
        ? `embedded${signed.signerSubject ? ` (signer: ${signed.signerSubject})` : ""}`
        : "not signed"
    }`,
  );
  lines.push(`Signed data:\t${r.outputName}_serial.bin, SHA-256 ${hex(prepared.hash)}`);
  lines.push(`Created:\t${now.toISOString()} by ${TOOL_NAME}`);

  if (prepared.warnings.length) {
    lines.push("");
    lines.push("Warnings:");

    for (const w of prepared.warnings) {
      lines.push(`\t! ${w}`);
    }
  }

  lines.push(rule);
  lines.push("");
  return lines.join("\r\n");
}

export interface PackageResult {
  zip: Uint8Array;
  fileName: string;
  entries: string[];
}

/** Build the zip: signed (all files) or unsigned (adds hash and signing helpers). */
export function assemblePackage(
  prepared: Prepared,
  signed: SignedInfo | null,
  now = new Date(),
): PackageResult {
  const name = prepared.request.outputName;
  const bin = signed
    ? embedSignature(prepared, signed.blocks)
    : prepared.bin;
  const out = deriveOutputs(prepared, bin);
  const enc = new TextEncoder();
  const entries: ZipEntry[] = [
    { name: `${name}.bin`, data: out.bin },
    { name: `${name}.rom`, data: out.rom },
  ];

  if (out.cap) {
    entries.push({ name: `${name}.cap`, data: out.cap });
  }

  entries.push({
    name: "History.txt",
    data: enc.encode(buildHistory(prepared, signed, out, now)),
  });

  if (!signed) {
    entries.push(
      { name: `${name}_serial.bin`, data: prepared.serial },
      { name: "hash.bin", data: prepared.hash },
      { name: "sign_bios.py", data: enc.encode(SIGN_SCRIPT_PY) },
      { name: "sign.ps1", data: enc.encode(SIGN_SCRIPT_PS1) },
      { name: "sign.sh", data: enc.encode(SIGN_SCRIPT_SH) },
      { name: "SIGNING.txt", data: enc.encode(signingReadme(name, hex(prepared.hash))) },
    );
  }

  return {
    zip: createZip(entries, now),
    fileName: `${name}${signed ? "" : "_unsigned"}.zip`,
    entries: entries.map((e) => e.name),
  };
}
