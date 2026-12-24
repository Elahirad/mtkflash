#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 mtkflash contributors.
# This program is free software under the GNU GPL v3 or later; see the LICENSE file.
"""
mtkflash - dump and flash the SPI-NOR of a locked MediaTek MT6261 phone from the PC.

Target: feature phones built on MT6261 whose boot ROM has all security fused on
(sbc + sla + daa), e.g. the Nokia 105 (2017) TA-1034. On such a chip the normal
Download-Agent route is unusable: SEND_DA (0xD7) returns 0x1D0D (SLA) and the SLA
command returns 0x7017 (DAA), so an unsigned agent can never run.

How it works instead (no DA, no signature, no exploit):
  * The boot ROM's raw memory read/write commands (READ32 0xD1 / WRITE32 0xD4) are
    NOT gated by sla/daa on this chip (target config bit "mem read/write auth" = 0).
  * The SPI-NOR flash controller ("SFI") is memory-mapped at 0xA0140000. We drive it
    directly from the PC by poking its registers over 0xD1/0xD4: load a SPI command
    into the data buffer (+0x800), set lengths (+0x10/+0x14), trigger (ctrl |= 0x1C,
    clear 0x10), poll done (ctrl & 0x2), read the reply back out of the buffer.
  * That lets us issue any raw SPI-NOR command - JEDEC id (0x9F), read (0x03),
    write-enable (0x06), sector erase (0x20), page program (0x02) - with no agent
    on the chip at all. Slow (every byte is a USB round trip) but fully unlocked.

Entering flash mode: power the phone OFF and plug in USB (no key). It enumerates as
USB 0421:069C for ~2.5 s. Install Microsoft WinUSB on that id (e.g. with Zadig) so
libusb can open it. This tool polls for the device and wins the window automatically;
once it handshakes and disables the watchdog the phone stays in the boot ROM.

Safety: writes are confined by default to the firmware window [0x28000, 0x370000).
The bootloader (< 0x28000) and the NVRAM/calibration/user area (>= 0x370000, which
holds the IMEI and RF calibration) are never touched. Always `dump` a full backup
before `flash`, and keep it private - it contains your IMEI.

Requires: Python 3, pyusb, libusb (e.g. `pip install pyusb libusb-package`).
"""
import sys, time, struct, argparse, hashlib

VID, PID   = 0x0421, 0x069C          # MT6261 boot ROM download mode
FLASH_SIZE = 0x400000                # 4 MiB
FW_LO, FW_HI = 0x28000, 0x370000     # default writable window (firmware only)
SFI, MAP   = 0xA0140000, 0xA0510000  # flash controller base, memory-map control
WDT        = 0xA0030000              # watchdog
be = lambda v, n=4: v.to_bytes(n, "big")


class Stale(Exception):
    """Device is present but already handshaked - needs a fresh power cycle."""


class Mtk:
    """BROM + SFI protocol over a transport providing tx(bytes) / rx(n)->bytes."""

    # ---- boot ROM primitives (big-endian on the wire) ----
    def _echo(self, b):
        self.tx(b); r = self.rx(len(b))
        if r != b: raise IOError(f"echo mismatch {r.hex()} != {b.hex()}")

    def _status(self):
        v = int.from_bytes(self.rx(2), "big")
        if v >= 0xFF: raise IOError(f"status {v:04x}")

    def write32(self, addr, values):
        if isinstance(values, int): values = [values]
        self._echo(b"\xD4"); self._echo(be(addr)); self._echo(be(len(values))); self._status()
        for v in values: self._echo(be(v))
        self._status()

    def read32(self, addr, n=1):
        self._echo(b"\xD1"); self._echo(be(addr)); self._echo(be(n)); self._status()
        r = self.rx(4 * n); self._status()
        return [int.from_bytes(r[i:i + 4], "big") for i in range(0, 4 * n, 4)]

    def cpu_id(self):
        self._echo(b"\xA2"); self._echo(be(0x80000008)); self._echo(be(1))
        return int.from_bytes(self.rx(2), "big")

    def target_config(self):
        self._echo(b"\xD8"); tc, st = struct.unpack(">IH", self.rx(6)); return tc

    def membytes(self, addr, n):
        a0 = addr & ~3
        words = self.read32(a0, (((addr + n + 3) & ~3) - a0) // 4)
        raw = b"".join(int(w).to_bytes(4, "little") for w in words)
        return raw[addr - a0: addr - a0 + n]

    # ---- raw SPI-NOR command via the SFI controller ----
    def sfi(self, msg, rlen=0):
        ml = len(msg)
        words = [int.from_bytes((msg + b"\0\0\0")[i:i + 4], "little") for i in range(0, ml, 4)]
        if words: self.write32(SFI + 0x800, words)
        self.write32(SFI + 0x10, [ml, rlen])
        ctrl = (self.read32(SFI)[0] | 0x1C) & ~0x10
        for _ in range(300):
            if self.read32(SFI + 8)[0] & 0x100: break
        else: raise IOError("SFI not ready")
        self.write32(SFI, ctrl)
        for _ in range(300):
            if self.read32(SFI)[0] & 2: break
        else: raise IOError("SFI transfer did not complete")
        for _ in range(300):
            if not self.read32(SFI)[0] & 1: break
        else: raise IOError("SFI stayed busy")
        self.write32(SFI, self.read32(SFI)[0] & ~0x1C)
        return self.membytes(SFI + 0x800 + ml, rlen) if rlen else b""

    def flash_id(self):  return self.sfi(b"\x9F", 3)
    def flash_sr(self):  return self.sfi(b"\x05", 1)[0]

    def _wren(self):
        self.sfi(b"\x06")
        if not self.flash_sr() & 2: raise IOError("write enable refused")

    def _wait_ready(self, timeout=3):
        end = time.time() + timeout
        while self.flash_sr() & 1:
            if time.time() > end: raise IOError("flash busy timeout")

    def flash_read(self, addr, n, step=128):
        return b"".join(self.sfi(b"\x03" + be(a, 3), min(step, addr + n - a))
                        for a in range(addr, addr + n, step))

    def _erase4k(self, addr):
        assert addr % 0x1000 == 0
        self._wren(); self.sfi(b"\x20" + be(addr, 3)); self._wait_ready()

    def _program(self, addr, data):
        assert len(data) <= 128 and addr % 256 + len(data) <= 256
        self._wren(); self.sfi(b"\x02" + be(addr, 3) + data); self._wait_ready()

    def write_sector(self, addr, buf):
        """Erase one 4K sector then program its non-blank 128-byte chunks; verify."""
        self._erase4k(addr)
        for i in range(0, 0x1000, 128):
            chunk = buf[i:i + 128]
            if chunk != b"\xFF" * len(chunk): self._program(addr + i, chunk)
        return self.flash_read(addr, 0x1000) == buf

    def unprotect(self):
        sr = self.flash_sr()
        if sr & 0x80: raise IOError("status register locked (SRWD set)")
        if sr & 0x3C:                                   # BP0..BP3 block protection set
            self._wren(); self.sfi(b"\x01\x00"); self._wait_ready()
            if self.flash_sr() & 0x3C: raise IOError("could not clear block protection")

    # ---- fast memory-mapped read of the whole flash ----
    def map_read(self, addr, n):
        v = self.read32(MAP)[0]
        if not v & 2: self.write32(MAP, v | 2)
        out = bytearray()
        for off in range(addr, addr + n, 1024):
            m = min(1024, addr + n - off)
            words = self.read32(off, (m + 3) // 4)
            out += b"".join(int(w).to_bytes(4, "little") for w in words)[:m]
        return bytes(out)

    def map_off(self):
        v = self.read32(MAP)[0]
        if v & 2: self.write32(MAP, v & ~2)

    def begin(self):
        """Confirm chip, disable watchdog. Returns target-config word."""
        cid = self.cpu_id()
        if cid != 0x6261: raise IOError(f"unexpected CPU id {cid:04x} (not MT6261)")
        self.write32(WDT, [0x2200])
        return self.target_config()


class UsbLink(Mtk):
    def __init__(self, dev, usb):
        self.d = dev; self.usb = usb; self.buf = b""
        dev.get_active_configuration(); usb.util.claim_interface(dev, 0)

    def tx(self, b): self.d.write(1, b, 3000)

    def rx(self, n, t=3000):
        while len(self.buf) < n:
            self.buf += bytes(self.d.read(0x81, (n - len(self.buf) + 63) // 64 * 64, t))
        r, self.buf = self.buf[:n], self.buf[n:]; return r

    def handshake(self, deadline):
        while time.time() < deadline:
            self.tx(b"\xA0")
            try: r = self.rx(1, 150)[0]
            except self.usb.core.USBError: continue
            if r == 0x5F: break
            if r == 0xA0: raise Stale()
        else:
            raise IOError("missed boot-ROM window")
        for b in (0x0A, 0x50, 0x05):
            self.tx(bytes([b])); r = self.rx(1, 300)[0]
            if r != b ^ 0xFF: raise IOError("handshake failed")


def connect(wait=900, on_wait=None):
    """Poll for the phone, win the window, hand back a locked Mtk link + target config."""
    import usb.core, usb.util
    import libusb_package
    backend = libusb_package.get_libusb1_backend()
    end = time.time() + wait; warned = False
    if on_wait: on_wait()
    while time.time() < end:
        dev = usb.core.find(backend=backend, idVendor=VID, idProduct=PID)
        if dev is None:
            warned = False; time.sleep(0.001); continue
        try:
            link = UsbLink(dev, usb); t = time.time()
            link.handshake(t + 2.0)
            tc = link.begin()
            return link, tc
        except Stale:
            if not warned:
                print("  a stale/handshaked phone is connected - unplug, pull the battery "
                      "~10 s, and replug it switched off", flush=True)
                warned = True
            try: usb.util.dispose_resources(dev)
            except Exception: pass
            time.sleep(0.5)
        except (usb.core.USBError, NotImplementedError, OSError):
            try: usb.util.dispose_resources(dev)
            except Exception: pass
            time.sleep(0.03)
    raise SystemExit("timed out waiting for the phone (0421:069C)")


# --------------------------- high-level commands ---------------------------
def describe(tc):
    bits = {"sbc": 1, "sla": 2, "daa": 4, "mem-read-auth": 0x40, "mem-write-auth": 0x80}
    return " ".join(k for k, m in bits.items() if tc & m) or "none"


def cmd_info(args):
    link, tc = connect(args.wait, lambda: print("waiting for phone (off + USB)..."))
    print(f"CPU            : MT6261")
    print(f"target config  : 0x{tc:04x}  ({describe(tc)})")
    print(f"flash JEDEC id : {link.flash_id().hex()}")
    print(f"flash status   : 0x{link.flash_sr():02x}")


def cmd_dump(args):
    link, tc = connect(args.wait, lambda: print("waiting for phone (off + USB)..."))
    print(f"MT6261, flash {link.flash_id().hex()}, reading {FLASH_SIZE//1024} KB twice...")
    a = link.map_read(0, FLASH_SIZE)
    b = link.map_read(0, FLASH_SIZE); link.map_off()
    if a != b:
        raise SystemExit("two reads differ - connection unstable, try again")
    open(args.file, "wb").write(a)
    print(f"wrote {args.file}  sha256 {hashlib.sha256(a).hexdigest()}")


def _window(args):
    lo = int(args.start, 0) if args.start else FW_LO
    hi = int(args.end, 0) if args.end else FW_HI
    if not args.allow_full and (lo < FW_LO or hi > FW_HI):
        raise SystemExit(f"refusing to write outside the firmware window "
                         f"[{FW_LO:#x},{FW_HI:#x}); pass --allow-full to override "
                         f"(this risks the bootloader / IMEI / calibration)")
    if lo % 0x1000 or hi % 0x1000: raise SystemExit("start/end must be 4K aligned")
    return lo, hi


def cmd_flash(args):
    image = open(args.image, "rb").read()
    if len(image) != FLASH_SIZE:
        raise SystemExit(f"image must be exactly {FLASH_SIZE} bytes (a full-flash image)")
    lo, hi = _window(args)
    link, tc = connect(args.wait, lambda: print("waiting for phone (off + USB)..."))
    print(f"MT6261, flash {link.flash_id().hex()} status 0x{link.flash_sr():02x}")
    link.unprotect()
    cur = link.map_read(0, FLASH_SIZE); link.map_off()
    todo = [a for a in range(lo, hi, 0x1000) if cur[a:a+0x1000] != image[a:a+0x1000]]
    print(f"{len(todo)} sector(s) differ and will be rewritten in [{lo:#x},{hi:#x})")
    t = time.time()
    for i, a in enumerate(todo):
        if not any(link.write_sector(a, image[a:a+0x1000]) for _ in range(3)):
            raise SystemExit(f"sector {a:#08x} failed 3x - DO NOT UNPLUG, rerun to resume")
        if i % 40 == 0: print(f"  {i}/{len(todo)} ({time.time()-t:.0f}s)", flush=True)
    chk = link.map_read(0, FLASH_SIZE); link.map_off()
    if any(chk[a:a+0x1000] != image[a:a+0x1000] for a in range(lo, hi, 0x1000)):
        raise SystemExit("verify FAILED inside window - DO NOT UNPLUG, rerun to resume")
    if chk[:lo] != cur[:lo] or chk[hi:] != cur[hi:]:
        raise SystemExit("data outside the window changed - unexpected, investigate")
    print(f"flashed and verified {len(todo)} sector(s); area outside window untouched")


def cmd_verify(args):
    image = open(args.image, "rb").read()
    lo, hi = (int(args.start, 0) if args.start else FW_LO,
              int(args.end, 0) if args.end else FW_HI)
    link, tc = connect(args.wait, lambda: print("waiting for phone (off + USB)..."))
    cur = link.map_read(0, FLASH_SIZE); link.map_off()
    bad = [a for a in range(lo, hi, 0x1000) if cur[a:a+0x1000] != image[a:a+0x1000]]
    print(f"{'MATCH' if not bad else len(bad)} sector(s) differ in [{lo:#x},{hi:#x})"
          + ("" if not bad else ": " + ", ".join(hex(a) for a in bad[:8])))


def main():
    p = argparse.ArgumentParser(description="Dump/flash a locked MT6261 phone (e.g. Nokia 105 TA-1034).")
    p.add_argument("--wait", type=int, default=900, help="seconds to wait for the phone")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="print chip / flash / security info").set_defaults(fn=cmd_info)
    d = sub.add_parser("dump", help="read the whole flash to a file"); d.add_argument("file"); d.set_defaults(fn=cmd_dump)
    for name, fn, h in (("flash", cmd_flash, "write a full-flash image (firmware window only)"),
                        ("verify", cmd_verify, "compare flash against an image")):
        s = sub.add_parser(name, help=h); s.add_argument("image")
        s.add_argument("--start"); s.add_argument("--end")
        if name == "flash": s.add_argument("--allow-full", action="store_true",
                                           help="permit writing outside the firmware window (DANGEROUS)")
        s.set_defaults(fn=fn)
    args = p.parse_args(); args.fn(args)


if __name__ == "__main__":
    main()
