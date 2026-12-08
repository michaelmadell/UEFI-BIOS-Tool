import { der, oidToString, readAsn1, children } from "./asn1.ts";

/** Strip PEM armour if present. Returns DER bytes. */
export function pemOrDer(data: Uint8Array): Uint8Array {
  const text = new TextDecoder("latin1").decode(data);
  const m = /-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/.exec(text);

  return m
    ? Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (c) => c.charCodeAt(0))
    : data;
}

const RSA_ALGORITHM = der(
  0x30,
  der(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])),
  new Uint8Array([0x05, 0x00]),
);

/** Accepts PKCS#8 or traditional PKCS#1 RSA private keys (PEM or DER). */
export function privateKeyToPkcs8(data: Uint8Array): Uint8Array {
  const text = new TextDecoder("latin1").decode(data);

  if (text.includes("ENCRYPTED")) {
    throw new Error(
      "The private key is encrypted. Remove the passphrase first (openssl pkcs8 -topk8 -nocrypt).",
    );
  }

  const key = pemOrDer(data);
  const top = readAsn1(key);
  const parts = children(top);

  // PKCS#8: SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING key }
  if (parts.length >= 3 && parts[1].tag === 0x30) {
    const oid = oidToString(children(parts[1])[0]);

    if (oid !== "1.2.840.113549.1.1.1") {
      throw new Error("Only RSA private keys are supported");
    }

    return key;
  }

  // PKCS#1: SEQUENCE { INTEGER version, INTEGER n, INTEGER e, ... }
  if (parts.length >= 9 && parts[1].tag === 0x02) {
    return der(
      0x30,
      new Uint8Array([0x02, 0x01, 0x00]),
      RSA_ALGORITHM,
      der(0x04, key),
    );
  }

  throw new Error("Unrecognised private key format");
}
