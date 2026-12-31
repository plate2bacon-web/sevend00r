#!/usr/bin/env python3
"""Build the button hook and patch a COPY of the 7.1.2 shared cache.
Usage: patch_hid.py <cache copy>   (needs clang, arm-none-eabi ld/objcopy/nm,
with hidconv.c and hidhook.c in the current directory). Re-sign pages after."""
import struct, subprocess as sp, sys, tempfile, os

BASE = 0x2c000000                      # mapping 0: file offset = vm - BASE
FUNC, CAVE, CAVE_END = 0x2e16437c, 0x2d3900d8, 0x2d391000
ORIG = bytes.fromhex("f0b503af")       # push {r4-r7,lr}; add r7,sp,#12

def bw(src, dst):                      # Thumb-2 b.w from src to dst
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24) and not off & 1
    s = off >> 24 & 1
    j1 = (off >> 23 & 1) ^ s ^ 1
    j2 = (off >> 22 & 1) ^ s ^ 1
    return struct.pack("<HH", 0xf000 | s << 10 | off >> 12 & 0x3ff,
                       0x9000 | j1 << 13 | j2 << 11 | off >> 1 & 0x7ff)

def build():
    d = tempfile.mkdtemp()
    w = bw(CAVE + 4, FUNC + 4)
    with open(f"{d}/t.s", "w") as f:
        f.write(".syntax unified\n.thumb\n.text\n.global orig_create\n"
                ".hidden orig_create\n.thumb_func\norig_create:\n"
                " push {r4,r5,r6,r7,lr}\n add r7, sp, #12\n"
                " .byte %s\n" % ",".join(map(str, w)))
    cc = ["clang", "--target=armv7-none-eabi", "-mthumb", "-Os", "-ffreestanding",
          "-fno-builtin", "-fno-stack-protector", "-fpie", "-fno-jump-tables",
          "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-I."]
    sp.check_call(cc + ["-c", f"{d}/t.s", "-o", f"{d}/t.o"])
    sp.check_call(cc + ["-c", "hidhook.c", "-o", f"{d}/h.o"])
    with open(f"{d}/l.ld", "w") as f:
        f.write("SECTIONS { . = %#x; .text : { *t.o(.text*) *(.text*) *(.rodata*) }\n"
                " /DISCARD/ : { *(.ARM.*) *(.comment) *(.note*) }\n"
                " .data : { *(.data*) *(.bss*) *(.got*) } }\n" % CAVE)
    sp.check_call(["arm-none-eabi-ld", "-T", f"{d}/l.ld", "-e", "hook_create",
                   f"{d}/t.o", f"{d}/h.o", "-o", f"{d}/a.elf"])
    sp.check_call(["arm-none-eabi-objcopy", "-O", "binary", f"{d}/a.elf", f"{d}/a.bin"])
    syms = sp.check_output(["arm-none-eabi-nm", f"{d}/a.elf"], text=True)
    hook = next(int(l.split()[0], 16) & ~1 for l in syms.splitlines()
                if l.endswith(" hook_create"))
    blob = open(f"{d}/a.bin", "rb").read()
    assert len(blob) <= CAVE_END - CAVE
    return blob, hook

def main(path):
    blob, hook = build()
    with open(path, "r+b") as f:
        f.seek(FUNC - BASE)
        if f.read(4) != ORIG:
            sys.exit("function bytes differ; nothing written")
        f.seek(CAVE - BASE)
        if f.read(len(blob)) != bytes(len(blob)):
            sys.exit("cave is not empty; nothing written")
        f.seek(CAVE - BASE); f.write(blob)
        f.seek(FUNC - BASE); f.write(bw(FUNC, hook))
    for a, n in ((CAVE, len(blob)), (FUNC, 4)):
        print("re-hash pages covering file offset %#x, %d bytes" % (a - BASE, n))

if __name__ == "__main__":
    main(sys.argv[1])
