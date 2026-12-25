#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 mtkflash contributors.
"""
decode_infinity.py - decode the scrambled images in an Infinity-Box MT6261
firmware package into plain, flashable binaries.

An Infinity-Box package ships each flash image (ROM, language pack, customer
pack, jump table, and the "VIVA" resource blob) as a file TA-1034_<name> made
of a 0x44-byte wrapper header, the image payload, and a 0x100-byte signature
trailer. The payload is XOR-scrambled with a fixed keystream whose period is
4096 bytes and which restarts at the beginning of every image.

The keystream is not stored anywhere in the package. We recover it from a full
dump of a phone that already runs the *same base firmware*: the decoded ROM
image is almost byte-for-byte identical to what sits at 0x28000 in the dump, so

    keystream[i mod 4096] = majority over the ROM of (ROM_cipher ^ phone_flash)[i]

Positions where the package differs from the phone (a different language, say)
are simply out-voted. The reported vote margin is how decisive that majority
was; a large margin means a clean recovery.

Requires a full flash dump from `mtkflash.py dump` of a phone in the same
family / base firmware as the package. Writes one <name>.bin per image.

Usage:
    python decode_infinity.py <package_dir> <phone_dump.bin> <out_dir>
"""
import sys, os, glob, re, struct

IMAGES   = ("_ROM_eMP", "LANG_PACK", "CUSTPACK", "JUMP", "VIVA")
HEADER   = 0x44        # wrapper header stripped from the front of each file
TRAILER  = 0x100       # signature trailer stripped from the end
PERIOD   = 4096        # keystream period (restarts at each image's byte 0)
ROM_SLOT = 0x28000     # where the ROM image's plaintext lives in the dump


def find_images(pkg):
    """Map image key -> file path for the TA-1034_* images in the package."""
    out = {}
    for f in glob.glob(os.path.join(pkg, "TA-1034_*")):
        if f.endswith(".vpl"):
            continue
        name = re.split(r"[\\/]", f)[-1]
        key = next((k for k in IMAGES if k in name), None)
        if key and key not in out:
            out[key] = f
    return out


def payload(path):
    """The scrambled image body, header and signature trailer removed."""
    return open(path, "rb").read()[HEADER:-TRAILER]


def recover_keystream(rom_cipher, phone):
    """Recover the 4096-byte keystream by majority vote. Returns (ks, margin)."""
    end = ROM_SLOT + len(rom_cipher)
    if end > len(phone):
        sys.exit("dump is too small to cover the ROM image")
    x = bytes(a ^ b for a, b in zip(rom_cipher, phone[ROM_SLOT:end]))
    counts = [[0] * 256 for _ in range(PERIOD)]
    for i, v in enumerate(x):
        counts[i % PERIOD][v] += 1
    ks = bytearray(PERIOD)
    margin = None
    for i, c in enumerate(counts):
        ks[i] = max(range(256), key=c.__getitem__)
        s = sorted(c)
        m = s[-1] - s[-2]
        margin = m if margin is None else min(margin, m)
    return bytes(ks), margin


def decode(cipher, ks):
    """XOR a payload with the repeating keystream."""
    n = len(cipher)
    key = (ks * (n // PERIOD + 1))[:n]
    return (int.from_bytes(cipher, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__.strip().splitlines()[-1].strip())
    pkg, dump, out = argv
    os.makedirs(out, exist_ok=True)
    phone = open(dump, "rb").read()
    imgs = find_images(pkg)
    if "_ROM_eMP" not in imgs:
        sys.exit("no ROM image (TA-1034_*_ROM_eMP*) found in " + pkg)

    ks, margin = recover_keystream(payload(imgs["_ROM_eMP"]), phone)
    print(f"recovered {PERIOD}-byte keystream from ROM (vote margin {margin}; "
          f"higher is cleaner, < 8 is weak)")
    for key, path in imgs.items():
        data = decode(payload(path), ks)
        name = key.strip("_") + ".bin"
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(data)
        h = struct.unpack_from("<IHBBIIIIIIII", data, 20)
        print(f"  {name:14} {len(data):#9x}  type {h[1]:04x} "
              f"load {h[4]:08x} len {h[5]:#x}")
    print("done ->", out)


if __name__ == "__main__":
    main(sys.argv[1:])
