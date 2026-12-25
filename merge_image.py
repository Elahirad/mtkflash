#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 mtkflash contributors.
"""
merge_image.py - build a full 4 MiB flash image from decoded firmware images.

Starts from a full dump of the target phone, so everything outside the firmware
is preserved byte-for-byte: the bootloader below 0x28000 and the NVRAM /
calibration / IMEI area at or above 0x370000. It then clears the old firmware
regions and drops each decoded image at the flash offset the package assigns
it. The offsets below are the layout of the TA-1034 Farsi package (read from
its .vpl); adjust LAYOUT for a different package.

Every write is checked to stay inside the firmware window [0x28000, 0x370000)
and to land only in cleared (0xFF) space, so an image can never overwrite the
bootloader, the IMEI/calibration area, or another image.

The output is ready for `mtkflash.py flash out.bin`. It contains the phone's
IMEI (copied from the dump) - keep it private.

Usage:
    python merge_image.py <phone_dump.bin> <decoded_dir> <out.bin>
"""
import sys, os

FLASH_SIZE   = 0x400000
FW_LO, FW_HI = 0x28000, 0x370000

# decoded file -> target flash offset (TA-1034 Farsi package, from its .vpl)
LAYOUT = {
    "ROM_eMP.bin":   0x28000,
    "LANG_PACK.bin": 0x98524,
    "CUSTPACK.bin":  0xdde38,
    "JUMP.bin":      0x1c1fb4,
    "VIVA.bin":      0x1c23b4,
}

# old firmware regions cleared to 0xFF before writing: (offset, length)
OLD_REGIONS = [
    (0x28000, 0x70524),
    (0x98524, 0x58e10),
    (0xf1334, 0xb00c),
    (0x1c1fb4, 0x354),
    (0x1c23b4, 0x1ad2bc),
]


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__.strip().splitlines()[-1].strip())
    dump, decoded, out = argv

    orig = open(dump, "rb").read()
    if len(orig) != FLASH_SIZE:
        sys.exit(f"dump must be {FLASH_SIZE:#x} bytes, got {len(orig):#x}")
    img = bytearray(orig)

    for off, length in OLD_REGIONS:
        img[off:off + length] = b"\xff" * length

    for name, off in LAYOUT.items():
        data = open(os.path.join(decoded, name), "rb").read()
        end = off + len(data)
        if off < FW_LO or end > FW_HI:
            sys.exit(f"{name}: [{off:#x},{end:#x}) is outside the firmware window")
        if set(img[off:end]) != {0xff}:
            sys.exit(f"{name}: target [{off:#x},{end:#x}) is not clear "
                     f"- would overlap another image or non-firmware data")
        img[off:end] = data
        print(f"  {name:14} -> {off:#08x}..{end:#08x} ({len(data):#x})")

    with open(out, "wb") as fh:
        fh.write(img)

    changed = sum(img[a:a + 0x1000] != orig[a:a + 0x1000]
                  for a in range(0, FLASH_SIZE, 0x1000))
    assert all(FW_LO <= a < FW_HI for a in range(0, FLASH_SIZE, 0x1000)
               if img[a:a + 0x1000] != orig[a:a + 0x1000]), \
        "changes outside firmware window"
    print(f"{changed} of {FLASH_SIZE // 0x1000} 4K sectors changed; wrote {out}")


if __name__ == "__main__":
    main(sys.argv[1:])
