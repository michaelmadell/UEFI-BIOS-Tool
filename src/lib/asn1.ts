/* Just enough DER to read X.509 certificates and PKCS#7 SignedData. */

export interface Asn1 {
  tag: number;
  /** offset of the tag byte */
  start: number;
  /** offset of the content */
  contentStart: number;
  /** offset after the element */
  end: number;
  /** the buffer this element lives in */
  buf: Uint8Array;
}

export function readAsn1(buf: Uint8Array, offset = 0): Asn1 {
  if (offset + 2 > buf.length) {
    throw new Error("ASN.1: truncated");
  }

  const tag = buf[offset];
  let p = offset + 1;
  let len = buf[p++];

  if (len & 0x80) {
    const n = len & 0x7f;

    if (n === 0 || n > 4) {
      throw new Error("ASN.1: unsupported length");
    }

    len = 0;

    for (let i = 0; i < n; i++) {
      len = len * 256 + buf[p++];
    }
  }

  if (p + len > buf.length) {
    throw new Error("ASN.1: length exceeds buffer");
  }

  return { tag, start: offset, contentStart: p, end: p + len, buf };
}

export function children(node: Asn1): Asn1[] {
  const out: Asn1[] = [];
  let p = node.contentStart;

  while (p < node.end) {
    const child = readAsn1(node.buf, p);
    out.push(child);
    p = child.end;
  }

  return out;
}

export function content(node: Asn1): Uint8Array {
  return node.buf.subarray(node.contentStart, node.end);
}

export function raw(node: Asn1): Uint8Array {
  return node.buf.subarray(node.start, node.end);
}

export function oidToString(node: Asn1): string {
  const b = content(node);
  const parts: number[] = [];
  let v = 0;

  for (let i = 0; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);

    if (!(b[i] & 0x80)) {
      if (parts.length === 0) {
        parts.push(Math.min(Math.floor(v / 40), 2));
        parts.push(v - parts[0] * 40);
      } else {
        parts.push(v);
      }

      v = 0;
    }
  }

  return parts.join(".");
}

export function bigIntOf(bytes: Uint8Array): bigint {
  let v = 0n;

  for (const b of bytes) {
    v = (v << 8n) | BigInt(b);
  }

  return v;
}

export function encodeLength(len: number): number[] {
  if (len < 0x80) {
    return [len];
  }

  const bytes: number[] = [];
  let v = len;

  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }

  return [0x80 | bytes.length, ...bytes];
}

export function der(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const body = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;

  for (const p of parts) {
    body.set(p, o);
    o += p.length;
  }

  return new Uint8Array([tag, ...encodeLength(body.length), ...body]);
}

export function derName(cert: Uint8Array, field: "subject" | "issuer") {
  const c = children(readAsn1(cert));
  const tbs = children(c[0]);
  const idx = tbs[0].tag === 0xa0 ? 1 : 0;
  const node = tbs[idx + (field === "issuer" ? 2 : 4)];
  return node;
}

const OID_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
};

export function nameToString(name: Asn1): string {
  const parts: string[] = [];

  for (const rdn of children(name)) {
    for (const atv of children(rdn)) {
      const [oid, value] = children(atv);
      const key = OID_NAMES[oidToString(oid)] ?? oidToString(oid);
      parts.push(`${key}=${new TextDecoder().decode(content(value))}`);
    }
  }

  return parts.join(", ");
}

export interface CertInfo {
  der: Uint8Array;
  subject: string;
  issuer: string;
  serialHex: string;
  notAfter: string;
  modulus?: Uint8Array;
  exponent?: bigint;
}

function parseTime(node: Asn1): string {
  const text = new TextDecoder().decode(content(node));

  if (node.tag === 0x17) {
    const yy = parseInt(text.slice(0, 2), 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${year}-${text.slice(2, 4)}-${text.slice(4, 6)}`;
  }

  return `${text.slice(0, 4)}-${text.slice(4, 6)}-${text.slice(6, 8)}`;
}

export function parseCertificate(certDer: Uint8Array): CertInfo {
  const cert = readAsn1(certDer);
  const tbs = children(children(cert)[0]);
  const idx = tbs[0].tag === 0xa0 ? 1 : 0;
  const serial = content(tbs[idx]);
  const issuer = tbs[idx + 2];
  const validity = children(tbs[idx + 3]);
  const subject = tbs[idx + 4];
  const spki = children(tbs[idx + 5]);
  const info: CertInfo = {
    der: certDer.subarray(cert.start, cert.end),
    subject: nameToString(subject),
    issuer: nameToString(issuer),
    serialHex: Array.from(serial, (b) => b.toString(16).padStart(2, "0")).join(
      "",
    ),
    notAfter: parseTime(validity[1]),
  };

  try {
    const bits = content(spki[1]).subarray(1);
    const rsa = children(readAsn1(bits));
    info.modulus = stripLeadingZero(content(rsa[0]));
    info.exponent = bigIntOf(content(rsa[1]));
  } catch {
    // not an RSA key
  }

  return info;
}

export function stripLeadingZero(b: Uint8Array): Uint8Array {
  let i = 0;

  while (i < b.length - 1 && b[i] === 0) {
    i++;
  }

  return b.subarray(i);
}
