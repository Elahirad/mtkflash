# mtkflash

Dump and flash the SPI-NOR of a **locked MediaTek MT6261 phone** directly from a PC,
with no Download Agent and no signature. Developed on a **Nokia 105 (2017), TA-1034**.

On these phones the boot ROM has all security bits fused on (`sbc`+`sla`+`daa`), so the
usual flashing route — upload a Download Agent with `SEND_DA` and run it — is blocked:
`SEND_DA` returns `0x1D0D` (SLA) and the SLA command returns `0x7017` (DAA). An unsigned
agent can never execute, which is why generic tools (SP Flash Tool without the right
signed DA, `pymtkflasher`, etc.) can't touch it.

This tool takes a different route that needs no agent at all.

## How it works

1. **Entry.** With the phone switched **off**, plugging in USB makes the boot ROM
   enumerate as `0421:069C` for ~2.5 seconds. The tool polls for it, wins that window,
   completes the `A0 0A 50 05` handshake and disables the watchdog — after which the
   phone stays in the boot ROM indefinitely.

2. **Ungated memory access.** On this chip the boot ROM's raw memory commands
   `READ32` (`0xD1`) and `WRITE32` (`0xD4`) are **not** gated by `sla`/`daa`
   (target-config "mem read/write auth" bits are 0). Everything below is built on just
   those two commands.

3. **Driving the flash controller from the host.** The SPI-NOR controller ("SFI") is
   memory-mapped at `0xA0140000`. The tool issues raw SPI-NOR commands by poking its
   registers over `WRITE32`/`READ32`:
   - write the command bytes into the data buffer at `+0x800`;
   - set message/reply lengths at `+0x10` / `+0x14`;
   - trigger (`ctrl |= 0x1C`, clear bit `0x10`), poll done (`ctrl & 0x2`);
   - read the reply back out of the buffer.

   That yields every SPI-NOR primitive — JEDEC id `9F`, read `03`, write-enable `06`,
   4K erase `20`, page program `02` — with nothing running on the chip. It's slow (each
   byte is a USB round trip) but completely unlocked. Bulk reads use the controller's
   memory-mapped mode (`0xA0510000`) for speed.

## Safety

- Writes are confined by default to the **firmware window `[0x28000, 0x370000)`**.
- The **bootloader** (`< 0x28000`) and the **NVRAM / calibration / user area**
  (`>= 0x370000`, which holds the **IMEI and RF calibration**) are never touched.
- Overriding the window needs an explicit `--allow-full` and is dangerous.
- Flashing verifies every sector as it writes, then does a full read-back verify and
  confirms nothing outside the window changed.
- **Always `dump` a full backup before flashing, and keep it private — it contains your
  IMEI.**

## Requirements

- Python 3 with `pyusb` and a libusb backend:
  ```
  pip install pyusb libusb-package
  ```
- Windows: bind **WinUSB** to USB id `0421:069C` so libusb can open it. Use
  [Zadig](https://zadig.akeo.ie/): *Options → List All Devices*, or *Device → Create
  New Device*, set id `0421`/`069C`, target driver **WinUSB**, Install. (Linux: libusb
  can claim it directly; you may need a udev rule for `0421:069c`.)

## Usage

Power the phone **off** before each operation; the tool waits and grabs the window
automatically. If it says a *stale/handshaked* phone is connected, unplug it, pull the
battery ~10 s, and replug it switched off.

```
python mtkflash.py info                 # chip, flash JEDEC id, security bits, status
python mtkflash.py dump backup.bin      # read the whole 4 MB flash to a file (x2, compared)
python mtkflash.py flash image.bin      # write a full-flash image, firmware window only
python mtkflash.py verify image.bin     # compare flash against an image
```

`flash`/`verify` take a **full-flash image** (exactly 4 MiB). Only the bytes inside the
firmware window are written; the rest of the image is ignored on disk and left intact on
the phone. A typical image is your `dump` with new firmware merged into the window.

Options: `--wait N` (seconds to wait for the phone), `--start`/`--end` (4K-aligned window
override), `--allow-full` (permit writing outside the firmware window — dangerous).

If a flash is interrupted, just run it again — it only rewrites sectors that differ, so
it resumes where it left off.

## Preparing a firmware image (Infinity-Box packages)

`mtkflash.py flash` wants a full 4 MiB image. Two helpers build one from an
Infinity-Box package plus a dump of your own phone:

```
python decode_infinity.py <package_dir> backup.bin decoded/   # unscramble the images
python merge_image.py     backup.bin decoded/ image.bin       # assemble the 4 MB image
python mtkflash.py flash  image.bin                           # write it
```

- **`decode_infinity.py`** unscrambles the package's images. The XOR keystream
  isn't in the package; it's recovered from your `dump` of a phone running the
  same base firmware (the decoded ROM is nearly identical to the phone's, so the
  keystream is recovered by majority vote and any language differences are
  out-voted). It reports a *vote margin* — higher is a cleaner recovery.
- **`merge_image.py`** starts from your dump (keeping the bootloader and the
  IMEI/calibration area intact), clears the old firmware, and places each
  decoded image at its flash offset. Every write is bounds-checked to the
  firmware window, so it can't touch the bootloader or IMEI area.

Both are pure Python 3 (no extra packages). The flash offsets in `merge_image.py`
are the TA-1034 Farsi layout, taken from the package's `.vpl`; edit `LAYOUT` for
a different package. The resulting image contains your IMEI — keep it private.

## A clean factory reset

Don't wipe the user area from the boot ROM — user data and the IMEI/calibration NVRAM are
intermixed there with no safe boundary. To reset a flashed phone, use its **own** factory
reset (e.g. Nokia 105: dial `*#7370#` → Restore factory settings), which clears user data
while the firmware preserves the IMEI and calibration.

## Scope

Tested on the Nokia 105 (2017) TA-1034 (MT6261, Macronix MX25L3206 4 MB). The flash-
controller register sequence targets MT6261; other SoCs or flash parts may differ. Use at
your own risk.

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
