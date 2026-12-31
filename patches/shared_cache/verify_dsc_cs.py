#!/usr/bin/env python3
"""Verify (and optionally re-sign) all CodeDirectory page SHA-1 hashes in a dyld_shared_cache."""
import hashlib
import struct
import sys


def main():
    args = sys.argv[1:]
    fix = False
    if "--fix" in args:
        fix = True
        args.remove("--fix")
    if len(args) != 1:
        print(f"Usage: {sys.argv[0]} [--fix] <dyld_shared_cache>", file=sys.stderr)
        sys.exit(2)

    path = args[0]
    with open(path, "r+b" if fix else "rb") as f:
        hdr = f.read(0x60)
        cs_off = struct.unpack_from("<Q", hdr, 0x28)[0]
        f.seek(cs_off)
        cs = f.read()
        boff = struct.unpack_from(">I", cs, 16)[0]
        (
            cmagic, clen, cver, cflags, hash_off, ident_off,
            nspecial, ncode, code_limit, hash_size, hash_type, spare1, page_size_log2,
        ) = struct.unpack_from(">IIIIIIIIIBBBB", cs, boff)
        assert cmagic == 0xFADE0C02, f"Bad CD magic {hex(cmagic)}"
        assert hash_size == 20 and hash_type == 1 and page_size_log2 == 12

        bad = []
        f.seek(0)
        for pg in range(ncode):
            pdata = f.read(4096)
            actual = hashlib.sha1(pdata).digest()
            slot = boff + hash_off + pg * 20
            if actual != cs[slot : slot + 20]:
                bad.append((pg, actual, cs_off + slot))

        if fix and bad:
            for pg, actual, file_off in bad:
                f.seek(file_off)
                f.write(actual)
                print(f"Fixed page {hex(pg)} @ {hex(file_off)}")
            # Re-verify
            f.seek(cs_off)
            cs = f.read()
            still_bad = []
            f.seek(0)
            for pg in range(ncode):
                pdata = f.read(4096)
                slot = boff + hash_off + pg * 20
                if hashlib.sha1(pdata).digest() != cs[slot : slot + 20]:
                    still_bad.append(pg)
            bad = still_bad

    print(f"{path}: {ncode} pages checked, mismatched={len(bad)}")
    if bad:
        for item in bad[:20]:
            pg = item[0] if isinstance(item, tuple) else item
            print(f"  MISMATCH page {hex(pg)} (off {hex(pg * 4096)})")
        sys.exit(1)


if __name__ == "__main__":
    main()
