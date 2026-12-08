import {
  type Asn1,
  bigIntOf,
  children,
  content,
  der,
  oidToString,
  parseCertificate,
  raw,
  readAsn1,
  stripLeadingZero,
  type CertInfo,
} from "./asn1.ts";
import { concat, equalBytes, sha256 } from "./bytes.ts";

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";

/** DER prefix of DigestInfo for SHA-256. */
export const SHA256_DIGEST_INFO = new Uint8Array([
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
  0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
]);

export interface ParsedPkcs7 {
  signature: Uint8Array;
  hasSignedAttrs: boolean;
  certs: CertInfo[];
  signerCert?: CertInfo;
}

function pemToDer(data: Uint8Array): Uint8Array {
  const text = new TextDecoder("latin1").decode(data);
  const m = text.match(/-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/);

  if (!m) {
    return data;
  }

  return Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) =>
    c.charCodeAt(0),
  );
}

export function parsePkcs7(input: Uint8Array): ParsedPkcs7 {
  const data = pemToDer(input);
  const root = readAsn1(data);
  const [oid, ctx] = children(root);

  if (oidToString(oid) !== OID_SIGNED_DATA) {
    throw new Error("Not a PKCS#7 SignedData structure");
  }

  const signedData = children(children(ctx)[0]);
  // version, digestAlgorithms, contentInfo, [0] certs?, [1] crls?, signerInfos
  const certs: CertInfo[] = [];
  let signerInfos: Asn1 | undefined;

  for (const node of signedData.slice(3)) {
    if (node.tag === 0xa0) {
      for (const c of children(node)) {
        try {
          certs.push(parseCertificate(raw(c)));
        } catch {
          // skip unparsable
        }
      }
    } else if (node.tag === 0x31) {
      signerInfos = node;
    }
  }

  if (!signerInfos) {
    throw new Error("PKCS#7 has no SignerInfo");
  }

  const si = children(children(signerInfos)[0]);
  // version, issuerAndSerial, digestAlg, [0] signedAttrs?, sigAlg, signature
  const hasSignedAttrs = si[3].tag === 0xa0;
  const signature = content(si[hasSignedAttrs ? 5 : 4]);

  const result: ParsedPkcs7 = {
    signature: signature.slice(),
    hasSignedAttrs,
    certs,
  };

  // match signer by issuer+serial where possible, else first cert with a key
  const serial = Array.from(content(children(si[1])[1]), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  result.signerCert =
    certs.find((c) => c.serialHex === serial && c.modulus) ??
    certs.find((c) => c.modulus);
  return result;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;

  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % mod;
    }

    b = (b * b) % mod;
    e >>= 1n;
  }

  return result;
}

/** RSA public operation; returns the recovered EM padded to the modulus length. */
export function rsaRecover(
  signature: Uint8Array,
  modulus: Uint8Array,
  exponent: bigint,
): Uint8Array {
  const n = bigIntOf(modulus);
  const m = modPow(bigIntOf(signature), exponent, n);
  const out = new Uint8Array(modulus.length);
  let v = m;

  for (let i = out.length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }

  return out;
}

/** Returns the SHA-256 digest a PKCS#1 v1.5 signature commits to, or null. */
export function recoverSha256Digest(
  signature: Uint8Array,
  modulus: Uint8Array,
  exponent: bigint,
): Uint8Array | null {
  const em = rsaRecover(signature, stripLeadingZero(modulus), exponent);
  // 00 01 FF..FF 00 DigestInfo
  if (em[0] !== 0 || em[1] !== 1) {
    return null;
  }

  let i = 2;

  while (i < em.length && em[i] === 0xff) {
    i++;
  }

  if (i < 10 || em[i] !== 0) {
    return null;
  }

  i++;
  const info = em.subarray(i);

  if (
    info.length !== SHA256_DIGEST_INFO.length + 32 ||
    !equalBytes(info.subarray(0, SHA256_DIGEST_INFO.length), SHA256_DIGEST_INFO)
  ) {
    return null;
  }

  return info.slice(SHA256_DIGEST_INFO.length);
}

export async function signsDigest(
  signature: Uint8Array,
  modulus: Uint8Array,
  exponent: bigint,
  digest: Uint8Array,
): Promise<"digest" | "content" | null> {
  const recovered = recoverSha256Digest(signature, modulus, exponent);

  if (!recovered) {
    return null;
  }

  if (equalBytes(recovered, digest)) {
    return "digest"; // signature is directly over the image hash
  }

  if (equalBytes(recovered, await sha256(digest))) {
    return "content"; // signature is over sha256(hash.bin)
  }

  return null;
}

/* ---------------- building PKCS#7 for UEFI authenticated variables ------- */

const OID_SHA256 = der(0x06, new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]));
const OID_RSA = der(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]));
const OID_DATA = der(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]));
const OID_SIGNED = der(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]));
const NULL = new Uint8Array([0x05, 0x00]);

export function pemBlocks(text: string, label: string): Uint8Array[] {
  const re = new RegExp(
    `-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`,
    "g",
  );
  return [...text.matchAll(re)].map((m) =>
    Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) => c.charCodeAt(0)),
  );
}

/** Sign `message` with an RSA PKCS#8 private key and wrap as detached SignedData. */
export async function buildDetachedSignedData(
  message: Uint8Array,
  signerCertDer: Uint8Array,
  privateKeyPkcs8: Uint8Array,
  extraCerts: Uint8Array[] = [],
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    privateKeyPkcs8 as BufferSource,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, message as BufferSource),
  );

  const cert = readAsn1(signerCertDer);
  const tbs = children(children(cert)[0]);
  const idx = tbs[0].tag === 0xa0 ? 1 : 0;
  const issuerAndSerial = der(0x30, raw(tbs[idx + 2]), raw(tbs[idx]));

  const signerInfo = der(
    0x30,
    new Uint8Array([0x02, 0x01, 0x01]),
    issuerAndSerial,
    der(0x30, OID_SHA256, NULL),
    der(0x30, OID_RSA, NULL),
    der(0x04, signature),
  );

  const signedData = der(
    0x30,
    new Uint8Array([0x02, 0x01, 0x01]),
    der(0x31, der(0x30, OID_SHA256, NULL)),
    der(0x30, OID_DATA),
    der(0xa0, signerCertDer, ...extraCerts),
    der(0x31, signerInfo),
  );

  return der(0x30, OID_SIGNED, der(0xa0, signedData));
}

export { concat };
