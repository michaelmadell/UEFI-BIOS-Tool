import {
  bigIntOf,
  children,
  content,
  parseCertificate,
  readAsn1,
  stripLeadingZero,
} from "./asn1.ts";
import { parsePkcs7, signsDigest } from "./cms.ts";
import type { SignatureBlock } from "./session.ts";

export interface InputFile {
  name: string;
  data: Uint8Array;
}

export interface ParsedSignature {
  block: SignatureBlock;
  signerSubject: string;
  /**
   * digest  - the signature covers the image hash (SHA-256 of serial.bin)
   * null    - it does not belong to this build
   */
  mode: "digest" | null;
  problem?: string;
}

interface PublicKey {
  modulus: Uint8Array;
  exponent: bigint;
  subject: string;
}

function toDer(data: Uint8Array): Uint8Array {
  const text = new TextDecoder("latin1").decode(data);
  const m = /-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/.exec(text);

  return m
    ? Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) => c.charCodeAt(0))
    : data;
}

function isPem(data: Uint8Array) {
  return new TextDecoder("latin1").decode(data.subarray(0, 12)).startsWith("-----BEGIN");
}

function pad256(b: Uint8Array): Uint8Array {
  const v = stripLeadingZero(b);

  if (v.length > 256) {
    throw new Error("Only RSA-2048 keys are supported");
  }

  const out = new Uint8Array(256);
  out.set(v, 256 - v.length);
  return out;
}

/** SubjectPublicKeyInfo or PKCS#1 RSAPublicKey. */
function parsePublicKey(der: Uint8Array): PublicKey | null {
  try {
    const top = children(readAsn1(der));

    if (top.length === 2 && top[0].tag === 0x30 && top[1].tag === 0x03) {
      const rsa = children(readAsn1(content(top[1]).subarray(1)));
      return {
        modulus: stripLeadingZero(content(rsa[0])),
        exponent: bigIntOf(content(rsa[1])),
        subject: "public key",
      };
    }

    if (top.length === 2 && top[0].tag === 0x02 && top[1].tag === 0x02) {
      return {
        modulus: stripLeadingZero(content(top[0])),
        exponent: bigIntOf(content(top[1])),
        subject: "public key",
      };
    }
  } catch {
    // not a public key
  }

  return null;
}

/**
 * Accepts a raw 256 byte RSA signature (what the signing step usually returns,
 * often named .p7) or a PKCS#7 file without signed attributes. The signer's
 * public key comes from a certificate, a PEM public key, the PKCS#7 itself or,
 * failing that, from a signature block already present in the loaded BIOS.
 */
export async function parseSignatureFiles(
  files: InputFile[],
  hash: Uint8Array,
  knownModuli: Uint8Array[] = [],
): Promise<ParsedSignature> {
  let signature: Uint8Array | null = null;
  let hasSignedAttrs = false;
  const keys: PublicKey[] = [];

  for (const f of files) {
    const der = toDer(f.data);

    if (!isPem(f.data) && der.length === 256) {
      signature = der;
      continue;
    }

    try {
      const p7 = parsePkcs7(f.data);
      signature = p7.signature;
      hasSignedAttrs = p7.hasSignedAttrs;

      for (const c of p7.certs) {
        if (c.modulus && c.exponent !== undefined) {
          keys.push({ modulus: c.modulus, exponent: c.exponent, subject: c.subject });
        }
      }

      continue;
    } catch {
      // not a PKCS#7
    }

    const pub = parsePublicKey(der);

    if (pub) {
      keys.push(pub);
      continue;
    }

    try {
      const c = parseCertificate(der);

      if (c.modulus && c.exponent !== undefined) {
        keys.push({ modulus: c.modulus, exponent: c.exponent, subject: c.subject });
        continue;
      }
    } catch {
      // fall through
    }

    throw new Error(
      `${f.name}: not a raw RSA-2048 signature, PKCS#7 file, certificate or public key`,
    );
  }

  if (!signature) {
    throw new Error("No signature found.");
  }

  const sig = pad256(signature);

  if (hasSignedAttrs) {
    throw new Error(
      "The PKCS#7 contains signed attributes, so its signature does not cover the data directly. Use a raw RSA PKCS#1 v1.5 / SHA-256 signature of serial.bin (for example openssl dgst -sha256 -sign key.pem serial.bin).",
    );
  }

  for (const k of keys) {
    const modulus = pad256(k.modulus);
    const mode = await signsDigest(sig, modulus, k.exponent, hash);

    if (mode === "digest") {
      return { block: { modulus, signature: sig }, signerSubject: k.subject, mode };
    }
  }

  for (const known of knownModuli) {
    const mode = await signsDigest(sig, known, 65537n, hash);

    if (mode === "digest") {
      return {
        block: { modulus: known, signature: sig },
        signerSubject: "key already present in the loaded BIOS",
        mode,
      };
    }
  }

  // nothing verified: report against the supplied key if there is one
  const first = keys[0];

  if (!first) {
    throw new Error(
      "The signature does not match this build, and no certificate or public key was supplied to identify the signer.",
    );
  }

  return {
    block: { modulus: pad256(first.modulus), signature: sig },
    signerSubject: first.subject,
    mode: null,
    problem:
      "The signature does not match this build. Sign the serial.bin that belongs to it (any change to the BIOS changes serial.bin).",
  };
}
