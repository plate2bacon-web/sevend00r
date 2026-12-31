#!/usr/bin/env python3
"""Make os_lock waiters use SWITCH_OPTION_WAIT (2). Run on a COPY of the cache."""
import sys

# file offset, expected bytes, new bytes
SITES = [
    (0xc23c8b6, "4ff00408", "4ff00208"),  # mov.w   r8, #4 -> #2
    (0xc23c8d0, "4ff00508", "4ff00208"),  # moveq.w r8, #5 -> #2
]

with open(sys.argv[1], "r+b") as f:
    for off, old, _ in SITES:              # check every site before writing
        f.seek(off)
        got = f.read(len(old) // 2).hex()
        if got != old:
            sys.exit(f"{off:#x}: expected {old}, got {got}; nothing written")
    for off, _, new in SITES:
        f.seek(off)
        f.write(bytes.fromhex(new))
        print(f"patched {off:#x} (re-sign page {off // 4096:#x})")
