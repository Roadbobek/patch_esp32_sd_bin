#!/usr/bin/env python3
"""
patch_esp32_sd_bin.py — Detect & patch the Arduino-ESP32 sd_diskio.cpp ACMD41
bug (0x40100000 -> 0x40000000, espressif/arduino-esp32 #12764) in compiled
ESP32 / ESP32-S2 / ESP32-S3 firmware .bin files (standalone app OR merged/factory).

Supports BOTH Xtensa compiler codegen patterns:
  1. Literal-pool L32R (GCC 8 / Arduino-ESP32 2.x):
       l32r aX, [0x40100000]   -> patches literal 0x40100000 -> 0x40000000
  2. Inline constant synthesis (GCC 12+ / Arduino-ESP32 3.x):
       movi aX, 0x401; slli aY, aX, 20  -> patches movi imm 0x401 -> 0x400

Usage:
  Single file:
      python patch_esp32_sd_bin.py firmware.bin --check
      python patch_esp32_sd_bin.py firmware.bin
      python patch_esp32_sd_bin.py firmware.bin -o patched.bin
      python patch_esp32_sd_bin.py firmware.bin --in-place

  Bulk mode (every .bin in current directory, or pass a directory path):
      python patch_esp32_sd_bin.py --bulk --check
      python patch_esp32_sd_bin.py --bulk
      python patch_esp32_sd_bin.py --bulk --in-place
      python patch_esp32_sd_bin.py --bulk --recursive
      python patch_esp32_sd_bin.py --bulk path/to/bins --check
"""

import argparse
import hashlib
import os
import shutil
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

ESP_IMAGE_MAGIC = 0xE9
PART_TABLE_MAGIC = b"\xAA\x50"

CHIP_NAMES = {
    0x0000: "ESP32",
    0x0002: "ESP32-S2",
    0x0005: "ESP32-C3",
    0x0009: "ESP32-S3",
    0x000C: "ESP32-C2",
    0x000D: "ESP32-C6",
    0x0010: "ESP32-H2",
}

XTENSA_CHIPS = {0x0000, 0x0002, 0x0009}

BUGGY_VAL = 0x40100000
FIXED_VAL = 0x40000000


@dataclass
class Segment:
    load_addr: int
    data_len: int
    data_off: int  # offset relative to start of the app image


@dataclass
class EspImage:
    base_off: int  # offset inside outer .bin (0 for app .bin, partition offset for merged .bin)
    label: str
    chip_id: int
    entry_addr: int
    hash_appended: bool
    segments: List[Segment]
    checksum_off: int  # relative to base_off
    total_len: int     # total bytes of this image (including optional 32B SHA-256)
    checksum_ok: bool
    sha256_ok: Optional[bool]


def parse_esp_image(buf: bytes, base_off: int, label: str = "app") -> Optional[EspImage]:
    if base_off + 24 > len(buf):
        return None
    if buf[base_off] != ESP_IMAGE_MAGIC:
        return None

    seg_count = buf[base_off + 1]
    if seg_count == 0 or seg_count > 32:
        return None

    entry_addr = struct.unpack_from("<I", buf, base_off + 4)[0]
    chip_id = struct.unpack_from("<H", buf, base_off + 12)[0]
    hash_appended = buf[base_off + 23] == 1

    off = 24
    segments: List[Segment] = []
    xor_sum = 0xEF

    for _ in range(seg_count):
        if base_off + off + 8 > len(buf):
            return None
        load_addr, data_len = struct.unpack_from("<II", buf, base_off + off)
        off += 8
        if data_len == 0 or base_off + off + data_len > len(buf):
            return None
        seg_data = buf[base_off + off : base_off + off + data_len]
        for b in seg_data:
            xor_sum ^= b
        segments.append(Segment(load_addr=load_addr, data_len=data_len, data_off=off))
        off += data_len

    checksum_off = ((off + 16) & ~15) - 1
    if base_off + checksum_off + 1 > len(buf):
        return None

    stored_csum = buf[base_off + checksum_off]
    checksum_ok = (stored_csum == (xor_sum & 0xFF))

    total_len = checksum_off + 1
    sha256_ok: Optional[bool] = None
    if hash_appended:
        if base_off + total_len + 32 > len(buf):
            return None
        stored_sha = buf[base_off + total_len : base_off + total_len + 32]
        calc_sha = hashlib.sha256(buf[base_off : base_off + total_len]).digest()
        sha256_ok = (stored_sha == calc_sha)
        total_len += 32

    return EspImage(
        base_off=base_off,
        label=label,
        chip_id=chip_id,
        entry_addr=entry_addr,
        hash_appended=hash_appended,
        segments=segments,
        checksum_off=checksum_off,
        total_len=total_len,
        checksum_ok=checksum_ok,
        sha256_ok=sha256_ok,
    )


def find_app_images(buf: bytes) -> List[EspImage]:
    images: List[EspImage] = []

    # Case 1: Standalone app .bin starting at offset 0
    if len(buf) >= 24 and buf[0] == ESP_IMAGE_MAGIC:
        img = parse_esp_image(buf, 0, label="standalone-app")
        if img and img.checksum_ok and img.total_len > 65536:
            images.append(img)
            return images

    # Case 2: Merged / factory .bin — look for ESP32 partition table at 0x8000 or 0x9000
    for pt_off in (0x8000, 0x9000):
        if pt_off + 32 <= len(buf) and buf[pt_off : pt_off + 2] == PART_TABLE_MAGIC:
            off = pt_off
            while off + 32 <= min(len(buf), pt_off + 0x1000):
                if buf[off : off + 2] != PART_TABLE_MAGIC:
                    break
                ptype = buf[off + 2]
                subtype = buf[off + 3]
                part_offset, _ = struct.unpack_from("<II", buf, off + 4)
                raw_name = buf[off + 12 : off + 28].split(b"\x00", 1)[0]
                name = raw_name.decode("ascii", errors="replace") or f"app_{subtype:#x}"
                if ptype == 0x00 and part_offset < len(buf) and buf[part_offset] == ESP_IMAGE_MAGIC:
                    img = parse_esp_image(buf, part_offset, label=f"partition:{name}@0x{part_offset:X}")
                    if img and img.checksum_ok:
                        images.append(img)
                off += 32
            if images:
                return images

    # Fallback: scan common app offsets
    for guess in (0x10000, 0x20000):
        if guess + 24 < len(buf) and buf[guess] == ESP_IMAGE_MAGIC:
            img = parse_esp_image(buf, guess, label=f"app@0x{guess:X}")
            if img and img.checksum_ok and img.total_len > 65536:
                images.append(img)

    return images


def is_irom_addr(addr: int) -> bool:
    return (0x42000000 <= addr < 0x44000000) or (0x400D0000 <= addr < 0x41000000)


def find_l32r_refs(seg_data: bytes, load_addr: int, target_vaddr: int) -> List[Tuple[int, int]]:
    refs: List[Tuple[int, int]] = []
    n = len(seg_data)
    start_off = max(0, target_vaddr - load_addr)
    end_off = min(n - 3, start_off + 262144)

    for off in range(start_off, end_off):
        b0 = seg_data[off]
        if (b0 & 0x0F) != 0x01:
            continue
        imm16 = seg_data[off + 1] | (seg_data[off + 2] << 8)
        pc = load_addr + off
        lit_addr = ((pc + 3) & ~3) + ((imm16 - 0x10000) << 2)
        if lit_addr == target_vaddr:
            reg = (b0 >> 4) & 0x0F
            refs.append((off, reg))
    return refs


def check_sd_init_context(seg_data: bytes, insn_off: int, reg: int, kind: str = "l32r") -> Tuple[int, List[str]]:
    reasons: List[str] = []
    score = 0

    after = seg_data[insn_off : min(len(seg_data), insn_off + 36)]
    before = seg_data[max(0, insn_off - 64) : insn_off]
    wide_after = seg_data[insn_off : min(len(seg_data), insn_off + 144)]

    if reg == 12:
        score += 2
        reasons.append(f"{kind}->a12 (call8 arg2)")
    elif reg in (4, 5, 6, 7, 8, 9, 10):
        score += 1
        reasons.append(f"{kind}->a{reg}")

    # movi.n as, 41 (0x29): LE bytes b0=0x2C, b1=0x90|s
    # movi   at, 41 (0x29): LE bytes b0=0x?2, b1=0xA0, b2=0x29
    found_cmd41 = False
    for i in range(len(after) - 1):
        if after[i] == 0x2C and (after[i + 1] & 0xF0) == 0x90:
            found_cmd41 = True
            break
        if i + 2 < len(after) and (after[i] & 0x0F) == 0x02 and after[i + 1] == 0xA0 and after[i + 2] == 0x29:
            found_cmd41 = True
            break
    if found_cmd41:
        score += 4
        reasons.append("movi CMD41 (APP_OP_COND)")

    # call8 (b0 & 0x3F == 0x25) within 32 bytes after
    if any((after[i] & 0x3F) == 0x25 for i in range(3, min(len(after), 32))):
        score += 2
        reasons.append("call8 nearby")

    # movi.n as, 58 (0x3A): LE bytes b0=0x3C, b1=0xA0|s
    # movi   at, 58 (0x3A): LE bytes b0=0x?2, b1=0xA0, b2=0x3A
    found_cmd58 = False
    for i in range(len(before) - 1):
        if before[i] == 0x3C and (before[i + 1] & 0xF0) == 0xA0:
            found_cmd58 = True
            break
        if i + 2 < len(before) and (before[i] & 0x0F) == 0x02 and before[i + 1] == 0xA0 and before[i + 2] == 0x3A:
            found_cmd58 = True
            break
    if found_cmd58:
        score += 3
        reasons.append("pre-CMD58 (READ_OCR)")

    # bbci as, 20: LE bytes b0=(s<<4)|7, b1=0x74
    if any((before[i] & 0x0F) == 0x07 and before[i + 1] == 0x74 for i in range(len(before) - 1)):
        score += 3
        reasons.append("bbci bit20 (OCR check)")

    # movi timeout 0x3E7 (999 ms) or 0xBB7 (2999 ms)
    for i in range(len(wide_after) - 2):
        if (wide_after[i] & 0x0F) == 0x02 and wide_after[i + 1] in (0xA3, 0xAB) and wide_after[i + 2] in (0xE7, 0xB7):
            score += 2
            reasons.append("timeout loop (1000/3000ms)")
            break

    return score, reasons


def scan_image_l32r(buf: bytes, img: EspImage, target_val: int) -> List[Dict]:
    """Pattern 1 (GCC 8 / Arduino-ESP32 2.x): 32-bit literal in IROM loaded via L32R."""
    needle = struct.pack("<I", target_val)
    matches: List[Dict] = []

    for seg in img.segments:
        if not is_irom_addr(seg.load_addr):
            continue
        seg_data = buf[img.base_off + seg.data_off : img.base_off + seg.data_off + seg.data_len]
        pos = 0
        while True:
            idx = seg_data.find(needle, pos)
            if idx == -1:
                break
            pos = idx + 1
            if idx % 4 != 0:
                continue

            lit_vaddr = seg.load_addr + idx
            refs = find_l32r_refs(seg_data, seg.load_addr, lit_vaddr)
            if not refs:
                continue

            best_score = 0
            best_reasons: List[str] = []
            best_pc = 0
            for insn_off, reg in refs:
                sc, rsn = check_sd_init_context(seg_data, insn_off, reg, kind="l32r")
                if sc > best_score:
                    best_score = sc
                    best_reasons = rsn
                    best_pc = seg.load_addr + insn_off

            if best_score >= 8:
                matches.append({
                    "mode": "l32r",
                    "file_off": img.base_off + seg.data_off + idx,
                    "vaddr": lit_vaddr,
                    "ref_pc": best_pc,
                    "ref_count": len(refs),
                    "score": best_score,
                    "reasons": best_reasons,
                })

    return matches


def scan_image_movi_slli(buf: bytes, img: EspImage, buggy: bool) -> List[Dict]:
    """
    Pattern 2 (GCC 12+ / Arduino-ESP32 3.x): inline Xtensa constant synthesis.
      Buggy (0x40100000): movi a<t>, 0x401 (b0=(t<<4)|2, b1=0xA4, b2=0x01)
                          followed within 12 bytes by:
                          slli a<r>, a<t>, 20 (b0=0xC0, b1=(r<<4)|t, b2=0x01)
      Fixed (0x40000000): either movi a<t>, 0x400 + slli a<r>, a<t>, 20
                          or movi.n/movi a<t>, 1 + slli a<r>, a<t>, 30 (b0=0x20, b1=(r<<4)|t, b2=0x01)
    """
    matches: List[Dict] = []

    for seg in img.segments:
        if not is_irom_addr(seg.load_addr):
            continue
        seg_data = buf[img.base_off + seg.data_off : img.base_off + seg.data_off + seg.data_len]
        n = len(seg_data)

        # Case A: movi a<t>, 0x401 (buggy) or 0x400 (patched) + slli a<r>, a<t>, 20
        target_b2 = 0x01 if buggy else 0x00
        for i in range(n - 6):
            if (seg_data[i] & 0x0F) != 0x02 or seg_data[i + 1] != 0xA4 or seg_data[i + 2] != target_b2:
                continue
            t_reg = (seg_data[i] >> 4) & 0x0F

            # Look for slli a<r>, a<t_reg>, 20 within next 12 bytes:
            # LE bytes: b0=0xC0 (sa[3:0]=12, op0=0), b1=(r<<4)|t_reg, b2=0x01 (op2=0, op1=1)
            slli_off = -1
            dst_reg = t_reg
            for j in range(i + 3, min(n - 3, i + 15)):
                if seg_data[j] == 0xC0 and (seg_data[j + 1] & 0x0F) == t_reg and seg_data[j + 2] == 0x01:
                    slli_off = j
                    dst_reg = (seg_data[j + 1] >> 4) & 0x0F
                    break
            if slli_off == -1:
                continue

            sc, rsn = check_sd_init_context(seg_data, i, dst_reg, kind=f"movi+slli20(a{t_reg}->a{dst_reg})")
            if sc >= 8:
                matches.append({
                    "mode": "movi_slli",
                    "file_off": img.base_off + seg.data_off + i,  # points to 3-byte movi instruction
                    "vaddr": seg.load_addr + i,
                    "ref_pc": seg.load_addr + i,
                    "ref_count": 1,
                    "score": sc,
                    "reasons": rsn,
                })

        # Case B (clean detection only): GCC 12+ compiling literal 0x40000000 as movi(.n) 1 + slli 30
        if not buggy:
            for i in range(n - 5):
                # slli a<r>, a<s>, 30 => sa = 32 - 30 = 2 => b0=0x20, b1=(r<<4)|s, b2=0x01
                if seg_data[i] == 0x20 and seg_data[i + 2] == 0x01:
                    s_reg = seg_data[i + 1] & 0x0F
                    r_reg = (seg_data[i + 1] >> 4) & 0x0F
                    # Check 2-12 bytes before for movi.n a<s_reg>, 1 (0x0C, 0x10|s_reg) or movi a<s_reg>, 1 ((s<<4)|2, 0xA0, 0x01)
                    win_start = max(0, i - 12)
                    found_mov1 = False
                    for k in range(win_start, i - 1):
                        if seg_data[k] == 0x0C and seg_data[k + 1] == (0x10 | s_reg):
                            found_mov1 = True
                            break
                        if k + 2 <= i and seg_data[k] == ((s_reg << 4) | 0x02) and seg_data[k + 1] == 0xA0 and seg_data[k + 2] == 0x01:
                            found_mov1 = True
                            break
                    if not found_mov1:
                        continue
                    sc, rsn = check_sd_init_context(seg_data, i, r_reg, kind=f"movi1+slli30(a{s_reg}->a{r_reg})")
                    if sc >= 8:
                        matches.append({
                            "mode": "movi1_slli30",
                            "file_off": img.base_off + seg.data_off + i,
                            "vaddr": seg.load_addr + i,
                            "ref_pc": seg.load_addr + i,
                            "ref_count": 1,
                            "score": sc,
                            "reasons": rsn,
                        })

    return matches


def recompute_image_integrity(buf: bytearray, img: EspImage) -> None:
    xor_sum = 0xEF
    for seg in img.segments:
        seg_start = img.base_off + seg.data_off
        for b in buf[seg_start : seg_start + seg.data_len]:
            xor_sum ^= b

    buf[img.base_off + img.checksum_off] = xor_sum & 0xFF

    if img.hash_appended:
        hash_start = img.base_off + img.checksum_off + 1
        digest = hashlib.sha256(buf[img.base_off : hash_start]).digest()
        buf[hash_start : hash_start + 32] = digest


def process_file(
    bin_path: str,
    check_only: bool,
    in_place: bool,
    no_backup: bool,
    output_path: Optional[str] = None,
) -> str:
    """
    Process a single .bin file.
    Returns one of: 'PATCHED', 'BUGGY', 'CLEAN', 'IDF_SDSPI', 'NO_SD_LIB', 'UNKNOWN', 'NOT_APP', 'WARN_SKIPPED'.
    """
    raw = open(bin_path, "rb").read()
    images = find_app_images(raw)
    if not images:
        print(f"File: {bin_path} ({len(raw):,} bytes) -> [SKIP] No ESP32 app image found.")
        return "NOT_APP"

    print(f"File: {bin_path} ({len(raw):,} bytes) | {len(images)} app image(s)")

    buf = bytearray(raw)
    total_patched = 0
    found_any_bug = False
    found_already_clean = False
    found_idf_sdspi = False
    found_unknown = False
    skipped_shared = False

    for img in images:
        chip = CHIP_NAMES.get(img.chip_id, f"0x{img.chip_id:04X}")
        print(f"  [{img.label}] Chip={chip} | Size={img.total_len:,} B | "
              f"Checksum={'OK' if img.checksum_ok else 'BAD'} | "
              f"SHA256={'OK' if img.sha256_ok else ('NONE' if img.sha256_ok is None else 'BAD')}")

        if img.chip_id not in XTENSA_CHIPS:
            print("    -> Skipping: non-Xtensa chip (script decodes Xtensa instructions).")
            continue

        img_slice = raw[img.base_off : img.base_off + img.total_len]
        has_arduino_sd = (b"APP_OP_COND failed" in img_slice) or (b"sd_diskio" in img_slice)
        has_idf_sdspi = (b"sdspi_host" in img_slice) and (b"sdmmc_cmd" in img_slice)

        buggy = scan_image_l32r(raw, img, BUGGY_VAL) + scan_image_movi_slli(raw, img, buggy=True)
        fixed = scan_image_l32r(raw, img, FIXED_VAL) + scan_image_movi_slli(raw, img, buggy=False)

        img_patched = 0
        if buggy:
            found_any_bug = True
            for m in buggy:
                kind_desc = (
                    "L32R literal 0x40100000" if m["mode"] == "l32r"
                    else "inline movi 0x401 + slli 20 (0x40100000)"
                )
                print(f"    [BUG FOUND] {kind_desc} at file offset 0x{m['file_off']:X} "
                      f"(vaddr 0x{m['vaddr']:08X}, ref PC 0x{m['ref_pc']:08X}, "
                      f"refs={m['ref_count']}, score={m['score']})")
                print(f"                Evidence: {', '.join(m['reasons'])}")
                if m["ref_count"] > 1:
                    skipped_shared = True
                    print("    [WARN] Literal slot has multiple L32R references! Refusing to patch blindly.")
                elif not check_only:
                    if m["mode"] == "l32r":
                        struct.pack_into("<I", buf, m["file_off"], FIXED_VAL)
                        print(f"    [PATCHED]   L32R literal 0x40100000 -> 0x40000000 at 0x{m['file_off']:X}")
                    else:
                        # movi a<t>, 0x401 -> movi a<t>, 0x400 (change byte +2 from 0x01 to 0x00)
                        assert buf[m["file_off"] + 2] == 0x01
                        buf[m["file_off"] + 2] = 0x00
                        print(f"    [PATCHED]   movi 0x401 -> 0x400 (0x40000000 after slli 20) at 0x{m['file_off']:X}")
                    img_patched += 1
                    total_patched += 1

            if img_patched and not check_only:
                recompute_image_integrity(buf, img)
                recheck = parse_esp_image(bytes(buf), img.base_off, img.label)
                assert recheck and recheck.checksum_ok and (recheck.sha256_ok in (True, None))
                print(f"    [VERIFIED]  Recomputed XOR checksum (0x{buf[img.base_off + img.checksum_off]:02X})"
                      + (" & SHA-256 digest: OK" if img.hash_appended else ": OK"))
        elif fixed:
            found_already_clean = True
            for m in fixed:
                print(f"    [CLEAN]     Already uses 0x40000000 ({m['mode']}) at 0x{m['file_off']:X} "
                      f"(ref PC 0x{m['ref_pc']:08X}, score={m['score']})")
        elif has_idf_sdspi and not has_arduino_sd:
            found_idf_sdspi = True
            print("    [IDF SDSPI] Uses native ESP-IDF sdspi_host/sdmmc (not affected by Arduino bug).")
        else:
            if has_arduino_sd:
                found_unknown = True
                print("    [UNKNOWN]   Found Arduino sd_diskio markers, but could not match APP_OP_COND pattern.")
            else:
                print("    [NO SD LIB] Does not appear to include Arduino-ESP32 sd_diskio.cpp.")

    if check_only:
        if found_any_bug:
            return "BUGGY"
        if found_already_clean:
            return "CLEAN"
        if found_idf_sdspi:
            return "IDF_SDSPI"
        return "UNKNOWN" if found_unknown else "NO_SD_LIB"

    if total_patched > 0:
        if in_place:
            if not no_backup:
                bak = bin_path + ".bak"
                shutil.copy2(bin_path, bak)
                print(f"  Backup saved: {bak}")
            out_path = bin_path
        elif output_path:
            out_path = output_path
        else:
            stem, ext = os.path.splitext(bin_path)
            out_path = f"{stem}.sd_patched{ext}"

        with open(out_path, "wb") as f:
            f.write(buf)
        print(f"  Wrote patched firmware: {out_path}")
        return "PATCHED"

    if skipped_shared:
        return "WARN_SKIPPED"
    if found_already_clean:
        return "CLEAN"
    if found_idf_sdspi:
        return "IDF_SDSPI"
    return "UNKNOWN" if found_unknown else "NO_SD_LIB"


def collect_bulk_bins(target_dir: str, recursive: bool) -> List[str]:
    bins: List[str] = []
    if recursive:
        for root, _, files in os.walk(target_dir):
            for name in sorted(files):
                low = name.lower()
                if low.endswith(".bin") and not low.endswith(".sd_patched.bin"):
                    bins.append(os.path.join(root, name))
    else:
        for name in sorted(os.listdir(target_dir)):
            full = os.path.join(target_dir, name)
            low = name.lower()
            if os.path.isfile(full) and low.endswith(".bin") and not low.endswith(".sd_patched.bin"):
                bins.append(full)
    return bins


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Detect and patch the Arduino-ESP32 sd_diskio.cpp 0x40100000 bug in compiled ESP32 .bin files."
    )
    ap.add_argument(
        "target",
        nargs="?",
        help="Path to a .bin file (or target directory when used with --bulk; defaults to current directory in --bulk mode)",
    )
    ap.add_argument(
        "--bulk",
        action="store_true",
        help="Scan/patch every .bin file in the current directory (or in the directory passed as target)",
    )
    ap.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="With --bulk, also scan subdirectories recursively",
    )
    ap.add_argument("--check", action="store_true", help="Inspect only; do not write any files")
    ap.add_argument("--in-place", action="store_true", help="Patch file(s) in place")
    ap.add_argument("--no-backup", action="store_true", help="Skip creating .bak when using --in-place")
    ap.add_argument("-o", "--output", help="Output path for patched .bin (single-file mode only)")
    args = ap.parse_args()

    if args.bulk:
        if args.output:
            print("ERROR: -o/--output cannot be combined with --bulk.", file=sys.stderr)
            return 2
        scan_dir = args.target if args.target else os.getcwd()
        if not os.path.isdir(scan_dir):
            print(f"ERROR: Directory not found: {scan_dir}", file=sys.stderr)
            return 2

        bins = collect_bulk_bins(scan_dir, args.recursive)
        if not bins:
            print(f"No .bin files found in {scan_dir}")
            return 0

        print(f"Bulk {'check' if args.check else 'patch'} in {scan_dir} "
              f"({'recursive, ' if args.recursive else ''}{len(bins)} .bin file(s)):\n")

        counts: Dict[str, int] = {}
        results: List[Tuple[str, str]] = []
        for path in bins:
            status = process_file(path, args.check, args.in_place, args.no_backup)
            counts[status] = counts.get(status, 0) + 1
            results.append((os.path.relpath(path, scan_dir), status))
            print()

        print("=" * 64)
        print("Bulk Summary:")
        for rel, st in results:
            print(f"  [{st:<12}] {rel}")
        print("-" * 64)
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        print(f"Total: {len(bins)} file(s) | {summary}")
        print("=" * 64)

        return 1 if (args.check and counts.get("BUGGY", 0) > 0) else 0

    if not args.target:
        ap.error("Provide a .bin file path, or pass --bulk to process all .bin files in the current directory.")
    if not os.path.isfile(args.target):
        print(f"ERROR: File not found: {args.target}", file=sys.stderr)
        return 2

    status = process_file(args.target, args.check, args.in_place, args.no_backup, args.output)
    print()
    if status == "NOT_APP":
        return 2
    if args.check:
        if status == "BUGGY":
            print("Result: BUGGY (uses 0x40100000). Re-run without --check to patch.")
            return 1
        if status in ("CLEAN", "IDF_SDSPI"):
            print(f"Result: {status} (not affected).")
            return 0
        print("Result: Arduino sd_diskio.cpp APP_OP_COND pattern not found.")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
