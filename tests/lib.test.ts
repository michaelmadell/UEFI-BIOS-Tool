/* Run with: pnpm test  (needs Node 22+; BIOS-based tests are skipped when the
 * sample images in Extractions/ are missing, openssl/python based ones when
 * those tools are missing). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lzmaDecode, lzmaEncode } from "../src/lib/lzma.ts";
import { BiosImage } from "../src/lib/image.ts";
import { locateSetupModules } from "../src/lib/bios.ts";
import { ifrToText } from "../src/lib/ifr.ts";
import { findDefaultsCopies, patchDefaults, readVariable } from "../src/lib/defaults.ts";
import { describeEntries, findKeyFiles, parseAuth2, serializeEsl } from "../src/lib/secureboot.ts";
import { concat, guidToBytes, hex } from "../src/lib/bytes.ts";
import { buildSerial, deriveOutputs, embedSignature, openBios, prepareBuild } from "../src/lib/session.ts";
import { assemblePackage, buildHistory } from "../src/lib/package.ts";
import { parseSignatureFiles } from "../src/lib/signature-input.ts";
import { parseCertificate } from "../src/lib/asn1.ts";
import { exportModule, listModules, modulesCsv } from "../src/lib/modules.ts";
import { createZip } from "../src/lib/zip.ts";

const A_PATH = "Extractions/V06D1M25.bin";
const B_PATH = "Extractions/V06JDM11.bin";
const haveBios = existsSync(A_PATH) && existsSync(B_PATH);
const have = (cmd: string) => spawnSync(cmd, ["version"]).error === undefined || spawnSync(cmd, ["--version"]).error === undefined;
const haveOpenssl = have("openssl");
const PYTHON = process.platform === "win32" ? "python" : "python3";
const havePython = have(PYTHON);

test("lzma encoder output decodes to the input", () => {
  const input = new Uint8Array(200_000);
  let seed = 1;
  for (let i = 0; i < input.length; i++) {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    input[i] = i % 97 < 60 ? i & 0xff : seed >> 16;
  }
  const packed = lzmaEncode(input);
  assert.ok(packed.length < input.length);
  assert.deepEqual(lzmaDecode(packed), input);
});

test("zip writer produces a valid archive", { skip: !havePython }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zip-"));
  writeFileSync(join(dir, "a.zip"), createZip([{ name: "a.txt", data: new TextEncoder().encode("hello") }, { name: "dir/b.bin", data: new Uint8Array(1000).fill(7) }]));
  const out = execFileSync("python3", ["-c", "import zipfile,sys;z=zipfile.ZipFile(sys.argv[1]);print(z.testzip(), z.read('a.txt').decode(), len(z.read('dir/b.bin')))", join(dir, "a.zip")]).toString().trim();
  assert.equal(out, "None hello 1000");
});

test("IFR text matches IFRExtractor-RS output", { skip: !existsSync("Extractions/BIOX02VC/Section_PE32_image_Setup_Setup.sct") }, () => {
  const dir = "Extractions/BIOX02VC/";
  const sct = new Uint8Array(readFileSync(dir + "Section_PE32_image_Setup_Setup.sct"));
  const golden = readFileSync(dir + "Section_PE32_image_Setup_Setup.sct.0.0.en-US.uefi.ifr.txt", "utf8");
  const sha = createHash("sha256").update(sct).digest("hex");
  const mine = ifrToText(sct, 4, sha).text;
  // the editor consumes these opcodes; other opcodes are emitted in a generic form
  const consumed = /^0x[0-9A-F]+: \t*(FormSet|VarStore|Form|Ref|String|Numeric|CheckBox|OneOf|OneOfOption|Default|SuppressIf|End)\b/;
  const lines = (t: string) => t.replace(/\r\n/g, "\n").split("\n").filter((l) => consumed.test(l));
  assert.ok(lines(golden).length > 20000);
  assert.deepEqual(lines(mine), lines(golden));
});

test("opening a BIOS finds the setup modules, versions and keys", { skip: !haveBios }, async () => {
  const { info, modules } = await openBios(new Uint8Array(readFileSync(A_PATH)), "A.bin");
  assert.equal(info.smbiosVersion, "V06D1M25");
  assert.match(info.setupVersionText ?? "", /V06D1M25/);
  assert.deepEqual(info.keys.map((k) => k.kind), ["PK", "KEK", "db", "dbx"]);
  assert.ok(modules.ifrText.length > 100000);
  assert.ok(info.defaultsCopies >= 2);
  // every default key file survives parse -> serialise
  const image = new BiosImage(new Uint8Array(readFileSync(A_PATH)));
  for (const k of findKeyFiles(image)) {
    const payload = k.payloadOf();
    const auth = parseAuth2(payload);
    assert.ok(auth);
    assert.deepEqual(serializeEsl(auth.lists), payload.subarray(payload.length - serializeEsl(auth.lists).length));
  }
});

test("patching StdDefaults reproduces the customised defaults of JDM11", { skip: !haveBios }, async () => {
  const a = new BiosImage(new Uint8Array(readFileSync(A_PATH)));
  const b = new BiosImage(new Uint8Array(readFileSync(B_PATH)));
  const ca = findDefaultsCopies(a);
  const cb = findDefaultsCopies(b);
  const patches = [];
  for (const v of ca[0].store.variables) {
    const x = readVariable(ca[0], v.name);
    const y = readVariable(cb[0], v.name);
    assert.ok(x && y && x.length === y.length);
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) patches.push({ variable: v.name, offset: i, size: 1, value: y[i] });
  }
  assert.equal(patches.length, 27);
  patchDefaults(ca, patches);
  for (const k of [0, 1]) {
    for (const v of ca[k].store.variables) assert.deepEqual(readVariable(ca[k], v.name), readVariable(cb[k], v.name), v.name);
  }
  // the rebuilt image parses again
  assert.equal(findDefaultsCopies(new BiosImage(a.build())).length, ca.length);
  void (await locateSetupModules(a));
});

test("build, sign and re-open", { skip: !(haveBios && haveOpenssl), timeout: 300_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "keys-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"), "-days", "30", "-subj", "/CN=Test Signer"], { stdio: "ignore" });
  execFileSync("openssl", ["pkcs8", "-topk8", "-nocrypt", "-in", join(dir, "key.pem"), "-outform", "DER", "-out", join(dir, "key.pk8")]);
  execFileSync("openssl", ["x509", "-in", join(dir, "cert.pem"), "-outform", "DER", "-out", join(dir, "cert.der")]);
  const certDer = new Uint8Array(readFileSync(join(dir, "cert.der")));

  const original = new Uint8Array(readFileSync(A_PATH));
  const { info } = await openBios(original, "A.bin");
  const db = info.keys.find((k) => k.kind === "db");
  assert.ok(db);
  const prepared = await prepareBuild(original, {
    sourceName: "A.bin",
    outputName: "T",
    changes: [{ module: "AMITSESetupData", name: "x", field: "Default (optimal)", oldValue: "02", newValue: "01", defaultTarget: { varStoreName: "Setup", varOffset: 0x26 } }],
    setupVersionText: "HPC-ARSC (20260901)(09/09/2026)",
    smbiosVersion: "20260901",
    smbiosDate: "09/09/2026",
    capsuleFlags: 0x50000,
    keyEdits: [{ index: db.index, lists: db.lists.slice(1) }],
    keySigning: { certDer, keyPkcs8: new Uint8Array(readFileSync(join(dir, "key.pk8"))) },
  });
  assert.equal(prepared.bin.length, original.length);

  const reopened = await openBios(prepared.bin, "T.bin");
  assert.equal(reopened.info.smbiosVersion, "20260901");
  assert.equal(reopened.info.smbiosDate, "09/09/2026");
  assert.match(reopened.info.setupVersionText ?? "", /^HPC-ARSC \(20260901\)\(09\/09\/2026\)\s*$/);
  assert.equal(reopened.info.keys.find((k) => k.kind === "db")?.lists.reduce((n, l) => n + l.entries.length, 0), 5);
  for (const c of findDefaultsCopies(new BiosImage(prepared.bin))) assert.equal(readVariable(c, "Setup")?.[0x26], 1);
  assert.equal(reopened.info.signed, false);

  // ROM layout table follows the capsule header
  const rom = prepared.bin.subarray(prepared.regionStart, prepared.regionEnd);
  const view = new DataView(rom.buffer, rom.byteOffset + prepared.capHeaderRomOffset);
  const areas: { off: number; size: number }[] = [];
  for (let o = 0xd78; o + 24 <= 0x1000; o += 24) {
    const off = view.getUint32(o + 8, true), size = view.getUint32(o + 12, true);
    if (!off && !size) break;
    assert.equal(view.getUint32(o, true), 0x100000000 - rom.length + off);
    areas.push({ off, size });
  }
  const self = areas.find((x) => x.off === prepared.capHeaderRomOffset);
  assert.ok(self);
  assert.equal(self.size, 0x1000);
  assert.ok(areas.some((x) => x.off + x.size === self.off));
  assert.ok(areas.some((x) => x.off === self.off + 0x1000 && x.off + x.size === 0x700000));

  // re-signed db verifies with openssl
  const dbFile = findKeyFiles(new BiosImage(prepared.bin))[db.index];
  writeFileSync(join(dir, "db.p7"), dbFile.auth.pkcs7);
  writeFileSync(join(dir, "db.msg"), concat([new Uint8Array([0x64, 0, 0x62, 0]), guidToBytes("d719b2cb-3d3a-4596-a3bc-dad00e67656f"), new Uint8Array([0x27, 0, 0, 0]), dbFile.auth.time, serializeEsl(dbFile.auth.lists)]));
  execFileSync("openssl", ["cms", "-verify", "-inform", "DER", "-in", join(dir, "db.p7"), "-content", join(dir, "db.msg"), "-binary", "-noverify", "-out", join(dir, "null")], { stdio: "ignore" });

  // sign serial.bin as a file and embed
  writeFileSync(join(dir, "serial.bin"), prepared.serial);
  execFileSync("openssl", ["dgst", "-sha256", "-sign", join(dir, "key.pem"), "-out", join(dir, "hash.sig"), join(dir, "serial.bin")]);
  const parsed = await parseSignatureFiles([{ name: "hash.sig", data: new Uint8Array(readFileSync(join(dir, "hash.sig"))) }, { name: "cert.der", data: certDer }], prepared.hash);
  assert.equal(parsed.mode, "digest");
  const wrong = await parseSignatureFiles([{ name: "hash.sig", data: new Uint8Array(readFileSync(join(dir, "hash.sig"))) }, { name: "cert.der", data: certDer }], new Uint8Array(32));
  assert.equal(wrong.mode, null);

  const signedBin = embedSignature(prepared, [parsed.block]);
  const out = deriveOutputs(prepared, signedBin);
  assert.ok(out.cap);
  assert.equal(out.cap.length, 0x1000 + out.rom.length);
  assert.equal(new DataView(out.cap.buffer, out.cap.byteOffset).getUint32(0x14, true), 0x50000);
  assert.equal(new DataView(out.rom.buffer, out.rom.byteOffset).getUint32(prepared.capHeaderRomOffset + 0x14, true), 0x10000);
  assert.equal((await openBios(signedBin, "S.bin")).info.signed, true);
  const cert = parseCertificate(certDer);
  assert.deepEqual(out.rom.subarray(prepared.capHeaderRomOffset + 0x48, prepared.capHeaderRomOffset + 0x148), cert.modulus);

  // History.txt in the AMI style
  const history = buildHistory(prepared, null, out);
  assert.match(history, /^={75}\r\nBIOS Name:\t\[T\.bin\]\t\t\(based on \[/);
  assert.match(history, /Sign-on Message:\r\n\t\tHPC-ARSC \(20260901\)\(09\/09\/2026\)\r\n/);
  assert.match(history, /\t\d+\. \(Type 0\) BIOS Information - set "BIOS Version" to "20260901"/);
  assert.match(history, /Remark:\r\n\t\r\n/);
  let sum = 0;
  for (const x of out.bin) sum += x;
  assert.ok(history.includes(`[32.0]MB:[${(sum & 0xffff).toString(16).toUpperCase().padStart(4, "0")}]h`));

  // unsigned package + shipped python script produce identical images
  if (havePython) {
    const pkg = assemblePackage(prepared, null);
    assert.ok(pkg.entries.includes("hash.bin") && pkg.entries.includes("T_serial.bin") && pkg.entries.includes("sign_bios.py"));
    const folder = join(dir, "pkg");
    mkdirSync(folder);
    writeFileSync(join(dir, "pkg.zip"), pkg.zip);
    execFileSync(PYTHON, ["-m", "zipfile", "-e", join(dir, "pkg.zip"), folder]);
    const run = spawnSync(PYTHON, [join(folder, "sign_bios.py"), "--key", join(dir, "key.pem"), "--cert", join(dir, "cert.pem")], { encoding: "utf8" });
    assert.equal(run.status, 0, `sign_bios.py failed (${PYTHON}, status ${run.status}): ${run.stderr}${run.stdout}${run.error ?? ""}`);
    assert.deepEqual(new Uint8Array(readFileSync(join(folder, "signed", "T_signed.bin"))), signedBin);
    assert.deepEqual(new Uint8Array(readFileSync(join(folder, "signed", "T_signed.cap"))), out.cap);
    assert.deepEqual(new Uint8Array(readFileSync(join(folder, "hash.bin"))), prepared.hash);
    assert.deepEqual(new Uint8Array(readFileSync(join(folder, "T_serial.bin"))), prepared.serial);
  }

  assert.ok(describeEntries([]).length === 0);
  assert.equal(hex(prepared.hash).length, 64);
});

const SERIAL_PATH = "Extractions/V06JDM11_serial.bin";

test("serial.bin of V06JDM11 is reproduced and its signature verifies", { skip: !(haveBios && existsSync(SERIAL_PATH)) }, () => {
  const bin = new Uint8Array(readFileSync(B_PATH));
  const rom = bin.subarray(0x1200000, 0x2000000);
  const guid = Buffer.from("8ba63c4a2377fb48803d578cc1fec44d", "hex");
  const at = Buffer.from(rom).indexOf(guid);
  assert.ok(at > 0);
  const serial = buildSerial(rom, at);
  const expected = new Uint8Array(readFileSync(SERIAL_PATH));
  assert.equal(serial.length, expected.length);
  assert.ok(Buffer.from(serial).equals(Buffer.from(expected)));
  const modulus = rom.subarray(at + 0x48, at + 0x148);
  const signature = rom.subarray(at + 0x148, at + 0x248);
  const key = createPublicKey({ key: { kty: "RSA", n: Buffer.from(modulus).toString("base64url"), e: "AQAB" }, format: "jwk" });
  assert.ok(verify("sha256", serial, key, signature));
});

test("module list and export", { skip: !haveBios }, () => {
  const image = new BiosImage(new Uint8Array(readFileSync(A_PATH)));
  const modules = listModules(image);
  assert.equal(modules.length, 559);
  const tse = modules.find((m) => m.name === "AMITSE");
  assert.ok(tse);
  assert.equal(tse.type, "DRIVER");
  assert.equal(tse.dataKind, "efi");
  const data = exportModule(image, tse.index, "data");
  assert.match(data.fileName, /^AMITSE_[0-9a-f]{8}\.efi$/);
  assert.equal(data.data[0], 0x4d);
  assert.equal(data.data[1], 0x5a);
  const ffs = exportModule(image, tse.index, "ffs");
  assert.equal(ffs.data.length, tse.size);
  assert.ok(modules.some((m) => m.guid === "a0327fe0-1fda-4e5b-905d-b510c45a61d0"));
  assert.match(modulesCsv(modules), /^index,depth,guid,name,type,size,sections,volume_offset\r\n0,/);
  assert.throws(() => exportModule(image, 99999, "ffs"));
});
