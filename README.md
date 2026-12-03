# `patch_esp32_sd_bin.py` — ESP32 SPI SD Card `.bin` Bug Detector & Patcher

A zero-dependency Python 3 tool that detects and patches the **Arduino-ESP32 `sd_diskio.cpp` SPI `ACMD41` bug** (`espressif/arduino-esp32` [#12764](https://github.com/espressif/arduino-esp32/issues/12764)) directly inside compiled ESP32 / ESP32-S2 / ESP32-S3 `.bin` firmware files—no source code or recompilation required.

---

## What Bug Does This Fix?

Older `arduino-esp32` builds (`2.0.x` and pre-fix `3.x`) pass `0x40100000` instead of `0x40000000` to `ACMD41` (`APP_OP_COND`) during SPI SDHC/SDXC initialization in `libraries/SD/src/sd_diskio.cpp`.

In SPI mode, bits `0–29` of `ACMD41` are reserved and must be `0` (only bit 30 / `HCS` is valid). Strictly spec-compliant microSD cards (such as certain **SanDisk Ultra A1** batches) reject `0x40100000` and stay stuck in Idle (`R1 = 0x01`), failing with:

```text
[W][sd_diskio.cpp:547] ff_sd_initialize(): APP_OP_COND failed: 1
[E][sd_diskio.cpp:806] sdcard_mount(): f_mount failed: (3) The physical drive cannot work
```

Patching that single 32-bit literal from `0x40100000` → `0x40000000` fixes SD mounting immediately without upgrading the ESP32 core or touching any other driver.

---

## Requirements & Compatibility

* **Python:** Python 3.8+ (standard library only, zero pip dependencies)
* **Supported Chips:** Xtensa ESP32 targets (**ESP32**, **ESP32-S2**, **ESP32-S3**). *(RISC-V targets like ESP32-C3/C6/H2 are skipped safely.)*
* **Supported `.bin` Formats:**
  * Standalone app images (`firmware.bin`)
  * Merged / factory images (`merged.bin`, `*.factory.bin`) — parses the ESP32 partition table (`0x8000` / `0x9000`) and inspects/patches every app partition inside.

---

## Usage

### Single-File Mode
```bash
# Check only (no files modified)
python patch_esp32_sd_bin.py firmware.bin --check

# Write a patched copy (<name>.sd_patched.bin)
python patch_esp32_sd_bin.py firmware.bin

# Write to a custom output filename
python patch_esp32_sd_bin.py firmware.bin -o firmware_fixed.bin

# Patch in place (saves firmware.bin.bak by default)
python patch_esp32_sd_bin.py firmware.bin --in-place

# Patch in place without creating a .bak file
python patch_esp32_sd_bin.py firmware.bin --in-place --no-backup
```

### Bulk Mode (Directory Scan / Patch)
```bash
# Check every .bin in the current directory
python patch_esp32_sd_bin.py --bulk --check

# Patch every buggy .bin in the current directory to <name>.sd_patched.bin
python patch_esp32_sd_bin.py --bulk

# Patch every buggy .bin in the current directory in place (creates .bak files)
python patch_esp32_sd_bin.py --bulk --in-place

# Scan a specific folder and all subdirectories
python patch_esp32_sd_bin.py --bulk path/to/firmwares --recursive --check
```

Bulk mode automatically skips `*.sd_patched.bin` outputs and non-app images (`bootloader.bin`, `partitions.bin`, data partitions).

---

## CLI Reference

| Flag | Description |
| :--- | :--- |
| `target` | Optional path to a `.bin` file, or a directory when combined with `--bulk` (defaults to current working directory in `--bulk` mode). |
| `--bulk` | Process every `.bin` file in the current directory (or `target` directory). |
| `-r`, `--recursive` | With `--bulk`, recurse into subdirectories. |
| `--check` | Read-only inspection; makes no modifications. |
| `--in-place` | Overwrite the original `.bin` file(s) instead of writing `*.sd_patched.bin`. |
| `--no-backup` | Skip creating `.bak` files when using `--in-place`. |
| `-o`, `--output PATH` | Custom output file path (single-file mode only). |

### Status Labels & Exit Codes

* **`BUGGY`** — Found `0x40100000` inside `ff_sd_initialize()` (`--check` exits with code **`1`**).
* **`PATCHED`** — Patched `0x40100000` → `0x40000000`, recomputed XOR checksum + SHA-256, and verified integrity.
* **`CLEAN`** — Already uses `0x40000000`.
* **`IDF_SDSPI`** — Uses native ESP-IDF `sdspi_host` / `sdmmc` (not affected by the Arduino `sd_diskio.cpp` bug).
* **`NO_SD_LIB`** — Binary does not appear to link Arduino-ESP32's `sd_diskio.cpp`.
* **`NOT_APP`** — Not an ESP32 application image (e.g., `bootloader.bin`, `partitions.bin`).
* **`WARN_SKIPPED`** — Found a matching literal, but refused to patch because more than one `L32R` instruction references that slot.
* **`UNKNOWN`** — Found `"APP_OP_COND failed"` string, but could not confidently match an Xtensa `L32R` literal.

Exit codes: `0` = clean / patched / no bug found, `1` = `--check` detected a buggy binary, `2` = invalid arguments / unreadable file.

---

## How It Works Safely (No Blind Find-and-Replace)

1. **Image & Segment Parsing:** Reads the ESP32 image header (`0xE9`), verifies existing XOR checksum and optional 32-byte SHA-256 digest, and walks only `IROM` code segments (`0x42000000+` on ESP32-S3, `0x400D0000+` on ESP32/S2).
2. **Dual Xtensa Pattern Detection:**
   * **GCC 8 / Arduino-ESP32 2.x (`L32R` literal pool):** Finds 4-byte aligned `0x40100000` literals and scans forward up to 256 KB for `L32R` instructions whose exact PC-relative target (`((pc + 3) & ~3) + ((imm16 - 0x10000) << 2)`) resolves to that literal. Patches the 4-byte literal to `0x40000000` (only when `ref_count == 1`).
   * **GCC 12+ / Arduino-ESP32 3.x (inline constant synthesis):** Detects `movi a<t>, 0x401` (`(t<<4)|2, 0xA4, 0x01`) followed by `slli a<r>, a<t>, 20` (`0xC0, (r<<4)|t, 0x01`) and flips the single immediate byte `0x01` → `0x00` (`movi a<t>, 0x400`, producing `0x40000000` after the shift).
3. **Instruction Context Scoring:** Checks the surrounding instructions for `ff_sd_initialize()`'s exact fingerprint (`movi/movi.n` loading `CMD41`, `call8` to `sdTransaction`, preceding `CMD58` `READ_OCR`, `bbci bit 20` OCR check, and `1000/3000 ms` timeout constant).
4. **Integrity Recomputation:** Recomputes the ESP32 XOR checksum (`0xEF ^ XOR(segment bytes)`) and trailing SHA-256 digest (when `hash_appended == 1`), then re-parses the patched image to verify both pass. You can double-check any patched file with `esptool.py --chip esp32s3 image_info <file.bin>`.

---

## Affected Build Systems (Summary)

* **PlatformIO (`platform = espressif32`):** Always affected (frozen on `arduino-esp32 2.0.17`).
* **PlatformIO (`pioarduino` 3.x) & Arduino IDE (`esp32`):** Affected on `2.0.x` and any `3.x` release prior to the upstream `#12764` fix.
* **Pure ESP-IDF (`sdspi_host`) / `SdFat` / `SD_MMC`:** Not affected.
* **Precompiled `.bin`s / Web-Flasher Releases:** Often affected — run `patch_esp32_sd_bin.py --check` to verify any `.bin` before flashing.
