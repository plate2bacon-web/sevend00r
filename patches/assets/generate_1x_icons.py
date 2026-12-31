#!/usr/bin/env python3
"""
Generate @1x PNG icons from Apple CgBI-encoded @2x PNGs for non-Retina iPhone 3GS (320x480).
Usage: python3 generate_1x_icons.py <input_dir> <output_dir>
"""
import io
import os
import sys
import glob
import zlib
import struct
from PIL import Image


def decgbi(data: bytes) -> bytes:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return data
    pos, chunks, is_cgbi, idat, w, h = 8, [], False, bytearray(), 0, 0
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"CgBI":
            is_cgbi = True
            continue
        if ctype == b"IHDR":
            w, h = struct.unpack(">II", cdata[:8])
        if ctype == b"IDAT" and is_cgbi:
            idat.extend(cdata)
            continue
        if ctype == b"IEND" and is_cgbi:
            raw = zlib.decompress(bytes(idat), -15)
            out = bytearray()
            stride = 1 + w * 4
            for y in range(h):
                row = bytearray(raw[y * stride : (y + 1) * stride])
                for x in range(1, stride, 4):
                    row[x], row[x + 2] = row[x + 2], row[x]
                out.extend(row)
            chunks.append((b"IDAT", zlib.compress(bytes(out))))
        chunks.append((ctype, cdata))
    if not is_cgbi:
        return data
    res = bytearray(b"\x89PNG\r\n\x1a\n")
    for ctype, cdata in chunks:
        res.extend(struct.pack(">I", len(cdata)))
        res.extend(ctype)
        res.extend(cdata)
        res.extend(struct.pack(">I", zlib.crc32(ctype + cdata) & 0xFFFFFFFF))
    return bytes(res)


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <input_dir> <output_dir>")
        sys.exit(1)
    in_dir, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)
    count = 0
    for p in sorted(glob.glob(os.path.join(in_dir, "*@2x*.png"))):
        bn = os.path.basename(p)
        names = {bn.replace("@2x", "")}
        if "~iphone" in bn:
            names.add(bn.replace("@2x~iphone", ""))
        try:
            im = Image.open(io.BytesIO(decgbi(open(p, "rb").read())))
            im1 = im.resize((max(1, im.width // 2), max(1, im.height // 2)), Image.LANCZOS)
            for name in names:
                im1.save(os.path.join(out_dir, name), "PNG")
                count += 1
        except Exception as e:
            print(f"Skip {bn}: {e}", file=sys.stderr)
    print(f"Generated {count} @1x PNGs in {out_dir}")


if __name__ == "__main__":
    main()
