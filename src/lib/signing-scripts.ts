/* Helper scripts that are shipped inside an unsigned package. They sign the
 * BIOS images that sit next to them with a key the user holds, so the private
 * key never has to be given to the web tool. Plain strings on purpose: no
 * backticks or template placeholders may appear in them. */

export const SIGN_SCRIPT_PY = String.raw`#!/usr/bin/env python3
"""Sign UEFI-Editor BIOS images (.bin / .rom / .cap) in this folder.

Needs Python 3.8+ and the openssl command line tool.

  python3 sign_bios.py --key signer.key.pem --cert signer.crt.pem
  python3 sign_bios.py --sig serial.sig --cert signer.crt.pem     (signature made elsewhere)

The signature is an RSA-2048 PKCS#1 v1.5 / SHA-256 signature over the
serial.bin data (the signed ROM areas followed by the ROM layout table), like
openssl dgst -sha256 -sign. Signed copies are written to the "signed" folder.
"""
import argparse
import glob
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

CAP_GUID = bytes.fromhex("8ba63c4a2377fb48803d578cc1fec44d")
BLOCK_GUID = bytes.fromhex("de59aa51f2fda34ebc63875fb7842ee9")
HEADER_SIZE = 0x1000
FLAGS = 0x14
IMAGE_SIZE = 0x18
BLOCK1 = 0x38
BLOCK_STRIDE = 16 + 256 + 256
FLAGS_UNSIGNED = 0x10008
FLAGS_SIGNED = 0x10000
CAPSULE_FLAGS = 0x60000  # extra UEFI capsule flag bits that are kept as they are
LAYOUT_FIELD = 0x1E
AREA_SIZE = 24
AREA_SIGNED = 0x200


def find_headers(data):
    found = []
    pos = data.find(CAP_GUID)
    while pos >= 0:
        if (
            pos + HEADER_SIZE <= len(data)
            and struct.unpack_from("<I", data, pos + 0x10)[0] == HEADER_SIZE
            and (struct.unpack_from("<I", data, pos + FLAGS)[0] & ~CAPSULE_FLAGS) in (FLAGS_UNSIGNED, FLAGS_SIGNED)
            and data[pos + BLOCK1:pos + BLOCK1 + 16] == BLOCK_GUID
        ):
            found.append(pos)
        pos = data.find(CAP_GUID, pos + 1)
    return found


def bios_region(path, data):
    """Return (start, end) of the ROM inside the file."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".cap":
        return HEADER_SIZE, len(data)
    if len(data) > 0x1000 and struct.unpack_from("<I", data, 0x10)[0] == 0x0FF0A55A:
        flmap0 = struct.unpack_from("<I", data, 0x14)[0]
        frba = ((flmap0 >> 16) & 0xFF) << 4
        reg = struct.unpack_from("<I", data, frba + 4)[0]
        base = (reg & 0x7FFF) << 12
        limit = (((reg >> 16) & 0x7FFF) << 12) | 0xFFF
        return base, limit + 1
    return 0, len(data)


def build_serial(rom, h):
    """serial.bin: every signed ROM area in table order, then the layout table."""
    table = h + struct.unpack_from("<H", rom, h + LAYOUT_FIELD)[0]
    parts = []
    p = table
    while True:
        off, size, _type, attr = struct.unpack_from("<IIII", rom, p + 8)
        if off == 0 and size == 0:
            break
        if attr & AREA_SIGNED:
            parts.append(bytes(rom[off:off + size]))
        p += AREA_SIZE
    parts.append(bytes(rom[table:p + AREA_SIZE]))
    return b"".join(parts)


def image_serial(path, data):
    start, end = bios_region(path, data)
    rom = bytearray(data[start:end])
    headers = find_headers(bytes(rom))
    if not headers:
        raise ValueError("no capsule signature header found")
    for h in headers:
        # only the first signature block is signed over and replaced
        o = h + BLOCK1 + 16
        rom[o:o + 512] = bytes(512)
        struct.pack_into("<I", rom, h + FLAGS, FLAGS_UNSIGNED)
    return build_serial(bytes(rom), headers[0])


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw)


def modulus_of(cert):
    for form in ("PEM", "DER"):
        try:
            out = run(["openssl", "x509", "-inform", form, "-in", cert, "-noout", "-modulus"]).stdout.decode()
            return bytes.fromhex(out.strip().split("=", 1)[1])
        except subprocess.CalledProcessError:
            continue
    raise ValueError("cannot read certificate " + cert)


def sign_data(key, data):
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "serial.bin")
        dst = os.path.join(tmp, "serial.sig")
        with open(src, "wb") as f:
            f.write(data)
        run(["openssl", "dgst", "-sha256", "-sign", key, "-out", dst, src])
        with open(dst, "rb") as f:
            return f.read()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", help="private key (PEM) of the first signer")
    ap.add_argument("--cert", required=True, help="certificate (PEM or DER) of the first signer")
    ap.add_argument("--sig", help="existing raw signature over serial.bin (instead of --key)")
    ap.add_argument("--key2", help="private key of an optional second signer")
    ap.add_argument("--cert2", help="certificate of the optional second signer")
    ap.add_argument("--dir", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--force", action="store_true", help="re-sign images that are already signed")
    args = ap.parse_args()

    if not args.key and not args.sig:
        ap.error("give --key or --sig")

    signers = [(args.key, args.cert, args.sig)]
    if args.cert2:
        if not args.key2:
            ap.error("--cert2 needs --key2")
        signers.append((args.key2, args.cert2, None))

    files = []
    for pattern in ("*.bin", "*.rom", "*.cap"):
        files += glob.glob(os.path.join(args.dir, pattern))
    files = [f for f in sorted(set(files)) if not os.path.basename(f).lower().endswith(("hash.bin", "serial.bin"))]
    out_dir = os.path.join(args.dir, "signed")
    os.makedirs(out_dir, exist_ok=True)
    done = 0

    for path in files:
        with open(path, "rb") as f:
            data = bytearray(f.read())
        headers = find_headers(bytes(data))
        if not headers:
            print("skip   %s (no signature header)" % os.path.basename(path))
            continue
        if not struct.unpack_from("<I", data, headers[0] + FLAGS)[0] & 8 and not args.force:
            print("skip   %s (already signed, use --force)" % os.path.basename(path))
            continue
        serial = image_serial(path, bytes(data))
        digest = hashlib.sha256(serial).digest()
        for index, (key, cert, sig) in enumerate(signers):
            signature = open(sig, "rb").read() if sig else sign_data(key, serial)
            modulus = modulus_of(cert)
            if len(signature) != 256 or len(modulus) != 256:
                raise SystemExit("only RSA-2048 is supported")
            for h in headers:
                o = h + BLOCK1 + index * BLOCK_STRIDE + 16
                data[o:o + 256] = modulus
                data[o + 256:o + 512] = signature
        for h in headers:
            flags = struct.unpack_from("<I", data, h + FLAGS)[0]
            struct.pack_into("<I", data, h + FLAGS, flags & ~8)
        name, ext = os.path.splitext(os.path.basename(path))
        target = os.path.join(out_dir, name + "_signed" + ext)
        with open(target, "wb") as f:
            f.write(bytes(data))
        print("signed %s -> %s  (hash %s)" % (os.path.basename(path), os.path.relpath(target, args.dir), digest.hex()))
        done += 1

    print("%d image(s) signed" % done)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", b"")
        sys.exit("error: %s %s" % (e, detail.decode(errors="replace") if detail else ""))
`;

export const SIGN_SCRIPT_PS1 = String.raw`# Signs the BIOS images in this folder. Usage:
#   .\sign.ps1 -Key signer.key.pem -Cert signer.crt.pem
#   .\sign.ps1 -Sig serial.sig -Cert signer.crt.pem
param(
  [string]$Key,
  [Parameter(Mandatory = $true)][string]$Cert,
  [string]$Sig,
  [string]$Key2,
  [string]$Cert2,
  [switch]$Force
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = $null
foreach ($name in @("python", "python3", "py")) {
  if (Get-Command $name -ErrorAction SilentlyContinue) { $python = $name; break }
}
if (-not $python) { throw "Python 3 was not found in PATH" }
if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) { throw "openssl was not found in PATH" }

$arguments = @((Join-Path $here "sign_bios.py"), "--cert", $Cert, "--dir", $here)
if ($Key) { $arguments += @("--key", $Key) }
if ($Sig) { $arguments += @("--sig", $Sig) }
if ($Key2) { $arguments += @("--key2", $Key2) }
if ($Cert2) { $arguments += @("--cert2", $Cert2) }
if ($Force) { $arguments += "--force" }
& $python @arguments
exit $LASTEXITCODE
`;

export const SIGN_SCRIPT_SH = String.raw`#!/bin/sh
# Signs the BIOS images in this folder.
#   ./sign.sh --key signer.key.pem --cert signer.crt.pem
#   ./sign.sh --sig serial.sig --cert signer.crt.pem
here="$(cd "$(dirname "$0")" && pwd)"
if command -v python3 >/dev/null 2>&1; then py=python3; else py=python; fi
command -v openssl >/dev/null 2>&1 || { echo "openssl not found" >&2; exit 1; }
exec "$py" "$here/sign_bios.py" --dir "$here" "$@"
`;

export function signingReadme(name: string, hashHex: string): string {
  return [
    "Signing " + name,
    "=".repeat(8 + name.length),
    "",
    "This package is not signed. " + name + "_serial.bin is the data the BIOS",
    "signature covers (the signed ROM areas plus the ROM layout table). Its",
    "SHA-256 is " + hashHex + " (also in hash.bin).",
    "",
    "Option A - sign here with a key you hold",
    "  Windows : .\\sign.ps1 -Key signer.key.pem -Cert signer.crt.pem",
    "  Linux   : ./sign.sh --key signer.key.pem --cert signer.crt.pem",
    "  Needs Python 3 and openssl. Signed copies of every .bin/.rom/.cap in this",
    "  folder are written to the signed folder.",
    "",
    "Option B - sign externally (HSM, signing server)",
    "  Sign " + name + "_serial.bin as a file with RSA-2048, SHA-256, PKCS#1 v1.5",
    "  (for example: openssl dgst -sha256 -sign key.pem -out serial.sig",
    "  " + name + "_serial.bin) and either",
    "  - run  sign_bios.py --sig serial.sig --cert signer.crt.pem  or",
    "  - give the raw signature plus the certificate or public key to UEFI-Editor",
    "    again to finish the package.",
    "  The second signature block already in the BIOS is kept as it is.",
    "",
    "If you change the BIOS afterwards, serial.bin is no longer valid.",
    "",
  ].join("\r\n");
}
