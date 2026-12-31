#!/usr/bin/env python3
"""
Build a 1 MB alloc8 untethered NOR image for New Bootrom iPhone 3GS (iBoot-359.3.2)
running iOS 7.1.2 single-boot on disk0s1s1.

Requires LukeZGD/ipwndfu (Python 3) in the current working directory.
"""
import argparse
import os
import struct
import sys


def pad64(img: bytes) -> bytes:
    """Pad IMG3 to 64-byte NOR block_size boundary and update fullSize."""
    rem = len(img) % 64
    if rem:
        img = img + b"\x00" * (64 - rem)
    magic, full_size, no_pack, sig_check, img_type = struct.unpack("<4s3I4s", img[:20])
    assert magic == b"3gmI", f"Not an IMG3: {magic!r}"
    return struct.pack("<4s3I4s", magic, len(img), no_pack, sig_check, img_type) + img[20:]


def main():
    ap = argparse.ArgumentParser(description="Build 64-byte aligned alloc8 NOR dump")
    ap.add_argument("--ipwndfu-dir", required=True, help="Path to LukeZGD/ipwndfu directory")
    ap.add_argument("--nor-backup", required=True, help="Original 1 MB NOR dump")
    ap.add_argument("--llb", required=True, help="Re-encrypted patched LLB.img3")
    ap.add_argument("--iboot", required=True, help="Re-encrypted patched iBoot.img3")
    ap.add_argument("--devicetree", required=True, help="Patched DeviceTree.n88ap.img3")
    ap.add_argument("--version", default="359.3.2", help="SecureROM version (359.3 or 359.3.2)")
    ap.add_argument("--output", required=True, help="Output 1 MB NOR dump path")
    args = ap.parse_args()

    os.chdir(args.ipwndfu_dir)
    sys.path.insert(0, args.ipwndfu_dir)
    import nor
    import alloc8

    n = nor.NorData(open(args.nor_backup, "rb").read())
    n.images[0] = pad64(open(args.llb, "rb").read())
    n.images[2] = pad64(open(args.iboot, "rb").read())
    n.images[3] = pad64(open(args.devicetree, "rb").read())

    n_exp = alloc8.exploit(n, args.version)
    dump = n_exp.dump()
    with open(args.output, "wb") as f:
        f.write(dump)
    print(f"Wrote {args.output} ({len(dump)} bytes)")


if __name__ == "__main__":
    main()
