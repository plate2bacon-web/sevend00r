#!/usr/bin/env bash
set -e
cd ~/ios-port/work

cp -p kernel_616.patched.bak kernel_616.patched

python3 - << 'PY'
import struct

def arm_b(src_foff, dst_foff):
    disp = (dst_foff - (src_foff + 8)) >> 2
    assert -0x800000 <= disp <= 0x7fffff, f"ARM B out of range: {disp}"
    return struct.pack('<I', 0xea000000 | (disp & 0x00ffffff))

def arm_b_cond(cond, src_foff, dst_foff):
    disp = (dst_foff - (src_foff + 8)) >> 2
    assert -0x800000 <= disp <= 0x7fffff, f"ARM Bcc out of range: {disp}"
    return struct.pack('<I', (cond << 28) | 0x0a000000 | (disp & 0x00ffffff))

def arm_bl(src_foff, dst_foff):
    disp = (dst_foff - (src_foff + 8)) >> 2
    assert -0x800000 <= disp <= 0x7fffff, f"ARM BL out of range: {disp}"
    return struct.pack('<I', 0xeb000000 | (disp & 0x00ffffff))

def arm_blx_thumb(src_foff, dst_foff):
    assert (dst_foff & 1) == 0
    delta = dst_foff - (src_foff + 8)
    return struct.pack('<I', 0xfa000000 | (((delta >> 1) & 1) << 24) | ((delta >> 2) & 0xffffff))

def arm_adr_back(rd, src_foff, dst_foff):
    delta = (src_foff + 8) - dst_foff
    assert 0 <= delta <= 1020 and (delta & 3) == 0, f"ADR delta out of range: {delta}"
    if delta <= 255:
        return 0xe24f0000 | (rd << 12) | delta
    return 0xe24f0f00 | (rd << 12) | (delta >> 2)

def arm_adr_back2(rd, src_foff, dst_foff):
    delta = (src_foff + 8) - dst_foff
    assert 0 <= delta <= 0xffff and (delta & 3) == 0, f"ADR2 delta out of range: {delta}"
    hi = (delta >> 8) & 0xff
    lo = delta & 0xff
    return [
        0xe24f0c00 | (rd << 12) | hi,
        0xe2400000 | (rd << 16) | (rd << 12) | lo,
    ]

def thumb_bl(src_foff, dst_foff):
    assert (dst_foff & 1) == 0
    delta = dst_foff - (src_foff + 4)
    assert -0x1000000 <= delta <= 0xfffffe
    S  = (delta >> 24) & 1
    I1 = (delta >> 23) & 1
    I2 = (delta >> 22) & 1
    J1 = (~(I1 ^ S)) & 1
    J2 = (~(I2 ^ S)) & 1
    hw1 = 0xf000 | (S << 10) | ((delta >> 12) & 0x3ff)
    hw2 = 0xd000 | (J1 << 13) | (J2 << 11) | ((delta >> 1) & 0x7ff)
    return struct.pack('<HH', hw1, hw2)

def emit_thumb(base_foff, ops):
    buf = bytearray()
    labels = {}
    fixups = []
    for op in ops:
        if isinstance(op, str):
            labels[op] = base_foff + len(buf)
        elif isinstance(op, int):
            buf += struct.pack('<H', op)
        elif op[0] == 'bl':
            buf += thumb_bl(base_foff + len(buf), op[1])
        elif op[0] in ('beq', 'bne'):
            cond = 0xd000 if op[0] == 'beq' else 0xd100
            fixups.append((len(buf), base_foff + len(buf), cond, op[1]))
            buf += b'\x00\x00'
    for pos, pc, cond, lbl in fixups:
        imm8 = (labels[lbl] - (pc + 4)) >> 1
        assert -128 <= imm8 <= 127
        struct.pack_into('<H', buf, pos, cond | (imm8 & 0xff))
    return bytes(buf)

with open('kernel_616.patched', 'r+b') as f:
    # 1. Shared-region base/size (0x2c000000, 320 MB)
    for off, new in [(0x6b462, 0x5ba0), (0x6b466, 0x5630), (0x6b46c, 0x51a0)]:
        f.seek(off + 2); f.write(struct.pack('<H', new))

    # 2. Commpage 0xffff1000 -> 0xffff4000
    for off in [
        0x7aab6, 0x8ca56, 0x8ca66, 0x8cafc, 0x8cb3c, 0x8cb46, 0x8cb64,
        0x8cc2a, 0x8cc3e, 0x8cc4a, 0x8cc56, 0x8cc66, 0x8cc98, 0x8cca6,
        0x8ccb0, 0x8ccbe, 0x8ccc8, 0x8cd94, 0x8cda2, 0x8cdac, 0x8cdb8,
        0x8cdc4, 0x8cdd0, 0x8cdd4, 0x8cdea, 0x8ce16, 0x8ce3c, 0x8ce5c,
    ]:
        f.seek(off); f.write(struct.pack('<H', 0xf244))

    # 3. Grant user read-only (AP_RWRO) to 0xffff4000 in pmap_enter_options
    f.seek(0x78764)
    assert f.read(4) == b'\x0a\xf5\x70\x40'
    f.seek(0x78764)
    f.write(b'\x0a\xf5\x40\x40')

    # 4. Redirect Sandbox.kext enforcement hooks + policy_syscall to ret0 (0x8000d451)
    keep = {11, 13, 19, 115, 116}
    base, ret0 = 0x65734c, 0x8000d451
    for idx in range(335):
        if idx in keep:
            continue
        off = base + idx * 4
        f.seek(off)
        ptr = struct.unpack('<I', f.read(4))[0]
        if 0x80600000 <= ptr <= 0x80700000:
            f.seek(off)
            f.write(struct.pack('<I', ret0))

    # 5. Bypass F_ADDFILESIGS 1.25 MB (0x140000) CS blob cap
    f.seek(0x1cc450)
    assert f.read(6) == b'\xb6\xf5\xa0\x1f\x04\xd9'
    f.seek(0x1cc454)
    f.write(b'\x04\xe0')

    # 6. Stub missing iOS 7 Mach traps (-11, -15) -> 0x10000003 (MACH_SEND_INVALID_DEST)
    f.seek(0x2d0d40)
    f.write(b'\x03\x20\xc1\xf2\x00\x00\x70\x47')
    mach_trap_table = 0x2ee4a0
    kern_invalid = 0x80028495
    for trap_num in (11, 15):
        func_off = mach_trap_table + trap_num * 8 + 4
        f.seek(func_off)
        assert struct.unpack('<I', f.read(4))[0] == kern_invalid
        f.seek(func_off)
        f.write(struct.pack('<I', 0x802d1d41))

    # 7. KASLR-safe PC-relative sleh_undef [TRAP] logger at foff=0x2d0d50
    hook_foff = 0x8b444
    f.seek(hook_foff)
    assert f.read(4) == b'\xca\x30\xfe\xfa'

    fmt_foff = 0x2d0d50
    fmt = b"\n[TRAP] pc=%08x lr=%08x r0=%08x r1=%08x sp=%08x\n\x00"
    fmt_padded = fmt + b'\x00' * ((4 - (len(fmt) % 4)) % 4)
    code_foff = fmt_foff + len(fmt_padded)
    insns = [
        0xe92d407f,
        0xe594103c,
        0xe5942038,
        0xe5943000,
        0xe5945004,
        0xe5946034,
        0xe92d0060,
        arm_adr_back(0, code_foff + 7 * 4, fmt_foff),
        struct.unpack('<I', arm_blx_thumb(code_foff + 8 * 4, 0x1fa60))[0],
        0xe28dd008,
        0xe8bd007f,
        0xe24dd004,
        struct.unpack('<I', arm_blx_thumb(code_foff + 12 * 4, 0x17774))[0],
        0xe28dd004,
        0xe49df004,
    ]
    f.seek(fmt_foff)
    f.write(fmt_padded + struct.pack(f'<{len(insns)}I', *insns))
    f.seek(hook_foff)
    f.write(arm_bl(hook_foff, code_foff))

    # 8. Shims for iOS 7 Mach traps -24 (construct), -25 (destruct), -41/-42 (guard/unguard)
    construct_foff = 0x2d0de0
    construct_code = emit_thumb(construct_foff, [
        0xb570, 0xb084, 0x4604,
        0x6821, 0x2201, 0x6923,
        0x9100, 0x9201, 0x9302,
        0x4668, ('bl', 0x1370c),
        0x2800, ('bne', 'done'),
        0x6861, 0x2310, 0x4219, ('beq', 'done'),
        0x6821, 0x6922, 0x6812, 0x2314,
        0x9100, 0x9201, 0x9202, 0x9303,
        0x4668, ('bl', 0x13858),
        'done', 0xb004, 0xbd70,
    ])

    destruct_foff = (construct_foff + len(construct_code) + 3) & ~3
    destruct_code = emit_thumb(destruct_foff, [
        0xb570, 0xb084, 0x4604,
        0x68a3, 0x2b00, ('beq', 'drop_recv'),
        0x6821, 0x6862, 0x2000,
        0x9100, 0x9201, 0x9002, 0x9303,
        0x4668, ('bl', 0x137d4),
        'drop_recv',
        0x6821, 0x6862, 0x2001, 0x2300, 0x1e5b,
        0x9100, 0x9201, 0x9002, 0x9303,
        0x4668, ('bl', 0x137d4),
        0xb004, 0xbd70,
    ])
    f.seek(construct_foff); f.write(construct_code)
    f.seek(destruct_foff);  f.write(destruct_code)

    for trap_num, argc, target_vm in [
        (24, 5, 0x80001000 + construct_foff + 1),
        (25, 5, 0x80001000 + destruct_foff + 1),
        (41, 5, ret0),
        (42, 4, ret0),
    ]:
        entry_off = mach_trap_table + trap_num * 8
        f.seek(entry_off + 4)
        assert struct.unpack('<I', f.read(4))[0] == kern_invalid
        f.seek(entry_off)
        f.write(struct.pack('<2I', argc, target_vm))

    # 9. Loggers: execve (#59), bsdthread_register (#366), mach_msg_trap (-31),
    #    [BADM] missing Mach trap (@0x8338c), [BADS] Darwin 14 BSD syscall >= 440 (@0x833bc)
    def pad4(b):
        return b + b'\x00' * ((4 - (len(b) % 4)) % 4)

    str_base = 0x2d0e60
    s_exec = pad4(b"\n[EXEC] p=%08x\n\x00")
    s_bthr = pad4(b"\n[BTHR]\n\x00")
    s_m1   = pad4(b"\n[M] o=%x r=%x rm=%x id=%d\x00")
    s_m2   = pad4(b" -> %x\n\x00")
    s_badm = pad4(b"\n[BADM] -%d pc=%08x lr=%08x\n\x00")
    s_bads = pad4(b"\n[S] %d pc=%08x r0=%08x\n\x00")

    fmt_exec_foff = str_base
    fmt_bthr_foff = fmt_exec_foff + len(s_exec)
    fmt_m1_foff   = fmt_bthr_foff + len(s_bthr)
    fmt_m2_foff   = fmt_m1_foff   + len(s_m1)
    fmt_badm_foff = fmt_m2_foff   + len(s_m2)
    fmt_bads_foff = fmt_badm_foff + len(s_badm)
    exec_foff     = fmt_bads_foff + len(s_bads)

    exec_insns = [
        0xe92d401f,
        0xe5911000,
        arm_adr_back(0, exec_foff + 2 * 4, fmt_exec_foff),
        struct.unpack('<I', arm_blx_thumb(exec_foff + 3 * 4, 0x1fa60))[0],
        0xe89d0007,
        struct.unpack('<I', arm_blx_thumb(exec_foff + 5 * 4, 0x1d4574))[0],
        0xe28dd010,
        0xe8bd8010,
    ]

    bthr_foff = exec_foff + len(exec_insns) * 4
    bthr_insns = [
        0xe92d4007,
        arm_adr_back(0, bthr_foff + 1 * 4, fmt_bthr_foff),
        struct.unpack('<I', arm_blx_thumb(bthr_foff + 2 * 4, 0x1fa60))[0],
        0xe89d0007,
        struct.unpack('<I', arm_blx_thumb(bthr_foff + 4 * 4, 0x21704c))[0],
        0xe28dd00c,
        0xe49df004,
    ]

    mmsg_foff = bthr_foff + len(bthr_insns) * 4
    mmsg_insns = [
        0xe92d41f0,
        0xe1a04000,
        0xe24dd018,
        0xe3a05000,
        0xe58d5008,
        0xe58d5014,
        0xe5940000,
        0xe1a0100d,
        0xe3a02018,
    ]
    mmsg_insns.append(struct.unpack('<I', arm_bl(mmsg_foff + len(mmsg_insns) * 4, 0x88020))[0])
    mmsg_insns += [
        0xe59d5014,
        0xe59d3008,
        0xe5941004,
        0xe5942010,
        0xe92d0060,
    ]
    mmsg_insns.append(arm_adr_back(0, mmsg_foff + len(mmsg_insns) * 4, fmt_m1_foff))
    mmsg_insns.append(struct.unpack('<I', arm_blx_thumb(mmsg_foff + len(mmsg_insns) * 4, 0x1fa60))[0])
    mmsg_insns += [
        0xe28dd008,
        0xe1a00004,
    ]
    mmsg_insns.append(struct.unpack('<I', arm_blx_thumb(mmsg_foff + len(mmsg_insns) * 4, 0x13f90))[0])
    mmsg_insns += [0xe1a05000]
    mmsg_insns.append(arm_adr_back(0, mmsg_foff + len(mmsg_insns) * 4, fmt_m2_foff))
    mmsg_insns += [0xe1a01005]
    mmsg_insns.append(struct.unpack('<I', arm_blx_thumb(mmsg_foff + len(mmsg_insns) * 4, 0x1fa60))[0])
    mmsg_insns += [
        0xe1a00005,
        0xe28dd018,
        0xe8bd81f0,
    ]

    # [BADM]: Hook 0x8338c (kern_invalid -> exception_triage), preserving [orig_sp - 4]
    badm_foff = mmsg_foff + len(mmsg_insns) * 4
    badm_insns = [
        0xe24dd008,  # sub  sp, sp, #8 (protect [orig_sp - 4] used by r1)
        0xe92d500f,  # push {r0, r1, r2, r3, r12, lr}
        0xe1a01005,  # mov  r1, r5 (positive Mach trap #)
        0xe598203c,  # ldr  r2, [r8, #0x3c] (pc)
        0xe5983038,  # ldr  r3, [r8, #0x38] (lr)
    ]
    badm_insns.append(arm_adr_back(0, badm_foff + len(badm_insns) * 4, fmt_badm_foff))
    badm_insns.append(struct.unpack('<I', arm_blx_thumb(badm_foff + len(badm_insns) * 4, 0x1fa60))[0])
    badm_insns += [
        0xe8bd500f,  # pop  {r0, r1, r2, r3, r12, lr}
        0xe28dd008,  # add  sp, sp, #8
    ]
    badm_insns.append(struct.unpack('<I', arm_blx_thumb(badm_foff + len(badm_insns) * 4, 0x17774))[0])
    badm_insns.append(0xe12fff1e)  # bx lr

    # Bypass sysent[381] (__mac_syscall / __sandbox_ms) -> log [381] call/arg and return 0
    # Put [DABT] (0x8bef0) + [381] (sysent[381]) + [MT] (0x83360) + [C24] (trap -24) in 0x2b5100..0x2b6000
    cave2 = 0x2b5100
    s_dabt = pad4(b"\n[DABT] pc=%08x lr=%08x far=%08x\n\x00")
    s_381  = pad4(b"\n[EXEC] %s\n\x00")
    s_mt   = pad4(b"\n[FIPS] armed pid=%d\n\x00")
    s_c24  = pad4(b"\n[FIPS] exit(%d) -> 0\n\x00")
    s_bads2 = pad4(b"\n[SPAWN] %s -> %d\n\x00")
    s_mt2   = pad4(b"\n[EXIT] pid=%d st=%d\n\x00")
    s_pkill = pad4(b"\n[KILL] pid=%d sig=%d\n\x00")
    s_fork  = pad4(b"\n[FORK] p=%d -> e=%d\n\x00")
    s_wr    = pad4(b"\n[W%d:%d] %s\n\x00")
    s_conn  = pad4(b"\n[REBOOT] p=%d h=%x\n\x00")
    s_smsg  = pad4(b"\n[512] rc=%x s=%08x\n\x00")
    s_mem   = pad4(b"\n[MKDIR1] %s -> e=%d\n\x00")
    fmt_dabt_foff  = cave2
    fmt_381_foff   = fmt_dabt_foff + len(s_dabt)
    fmt_mt_foff    = fmt_381_foff + len(s_381)
    fmt_c24_foff   = fmt_mt_foff + len(s_mt)
    fmt_bads2_foff = fmt_c24_foff + len(s_c24)
    fmt_mt2_foff   = fmt_bads2_foff + len(s_bads2)
    fmt_pkill_foff = fmt_mt2_foff + len(s_mt2)
    fmt_fork_foff  = fmt_pkill_foff + len(s_pkill)
    fmt_wr_foff    = fmt_fork_foff + len(s_fork)
    fmt_conn_foff  = fmt_wr_foff + len(s_wr)
    fmt_smsg_foff  = fmt_conn_foff + len(s_conn)
    fmt_mem_foff   = fmt_smsg_foff + len(s_smsg)
    dabt_foff      = fmt_mem_foff + len(s_mem)
    fmt_sb_foff    = 0x2b5f78  # placed near end of cave2 to preserve arm_adr_back offsets and leave 0x2b5f9c..0x2b6000 for imsgx_rt0
    s_sb           = pad4(b"\n[SB_LAST] s=%d p=%08x l=%08x\n\x00")
    dabt_insns = [
        0xe92d500f,  # push {r0, r1, r2, r3, r12, lr}
        0xe5913008,  # ldr  r3, [r1, #8]    (far)
        0xee1d2f90,  # mrc  p15, 0, r2, c13, c0, 4 (current_thread())
        0xe2822d09,  # add  r2, r2, #0x240  (&thread->machine.PcbData)
        0xe592103c,  # ldr  r1, [r2, #0x3c] (user pc)
        0xe5922038,  # ldr  r2, [r2, #0x38] (user lr)
    ]
    dabt_insns.append(arm_adr_back(0, dabt_foff + len(dabt_insns) * 4, fmt_dabt_foff))
    dabt_insns.append(struct.unpack('<I', arm_blx_thumb(dabt_foff + len(dabt_insns) * 4, 0x1fa60))[0])
    dabt_insns += [
        0xe8bd500f,  # pop  {r0, r1, r2, r3, r12, lr}
        0xe92d5000,  # push {r12, lr}
    ]
    dabt_insns.append(struct.unpack('<I', arm_blx_thumb(dabt_foff + len(dabt_insns) * 4, 0x17774))[0])
    dabt_insns.append(0xe8bd9000)  # pop {r12, pc}

    # Silent fast-path ret381 (no per-call printf spam)
    # Clean ARM sysent[381] (__mac_syscall) shim for iOS 7.1.2 libsystem_sandbox:
    # For call == 2 (SYSCALL_CHECK), copyin result_ptr from uap->arg[0] and copyout 8 zero bytes (ALLOWED)!
    ret381_foff = dabt_foff + len(dabt_insns) * 4
    ret381_insns = [
        0xe92d4070,  # 0:  push {r4, r5, r6, lr}
        0xe1a04000,  # 1:  mov  r4, r0 (p)
        0xe1a05001,  # 2:  mov  r5, r1 (uap: [0]=policy, [4]=call, [8]=arg)
        0xe1a06002,  # 3:  mov  r6, r2 (retval)
        0xe5950004,  # 4:  ldr  r0, [r5, #4] (call)
        0xe3500002,  # 5:  cmp  r0, #2       (SYSCALL_CHECK)
        0x1a000000,  # 6:  bne  r381_done    (patched below)
        0xe24dd010,  # 7:  sub  sp, sp, #0x10
        0xe3a00000,  # 8:  mov  r0, #0
        0xe58d0000,  # 9:  str  r0, [sp, #0] (result_ptr = 0)
        0xe58d0008,  # 10: str  r0, [sp, #8] (zero lo)
        0xe58d000c,  # 11: str  r0, [sp, #12] (zero hi)
        0xe5950008,  # 12: ldr  r0, [r5, #8] (uap->arg)
        0xe1a0100d,  # 13: mov  r1, sp
        0xe3a02004,  # 14: mov  r2, #4
    ]
    ret381_insns.append(struct.unpack('<I', arm_bl(ret381_foff + len(ret381_insns) * 4, 0x88020))[0])       # 15: copyin
    ret381_insns += [
        0xe3500000,  # 16: cmp  r0, #0
        0x1a000000,  # 17: bne  r381_pop (patched below)
        0xe59d1000,  # 18: ldr  r1, [sp, #0] (result_ptr)
        0xe3510000,  # 19: cmp  r1, #0
        0x0a000000,  # 20: beq  r381_pop (patched below)
        0xe28d0008,  # 21: add  r0, sp, #8   (&zero64)
        0xe3a02008,  # 22: mov  r2, #8
    ]
    ret381_insns.append(struct.unpack('<I', arm_bl(ret381_foff + len(ret381_insns) * 4, 0x88110))[0])       # 23: copyout(0, result_ptr, 8)
    r381_pop_idx = len(ret381_insns)  # 24
    ret381_insns += [
        0xe28dd010,  # 24: add  sp, sp, #0x10
    ]
    r381_done_idx = len(ret381_insns) # 25
    ret381_insns += [
        0xe3a00000,  # 25: mov  r0, #0
        0xe5860000,  # 26: str  r0, [r6, #0]
        0xe5860004,  # 27: str  r0, [r6, #4]
        0xe8bd8070,  # 28: pop  {r4, r5, r6, pc}
    ]
    ret381_insns[6]  = struct.unpack('<I', arm_b_cond(1, ret381_foff + 6 * 4,  ret381_foff + r381_done_idx * 4))[0]
    ret381_insns[17] = struct.unpack('<I', arm_b_cond(1, ret381_foff + 17 * 4, ret381_foff + r381_pop_idx * 4))[0]
    ret381_insns[20] = struct.unpack('<I', arm_b_cond(0, ret381_foff + 20 * 4, ret381_foff + r381_pop_idx * 4))[0]

    # Fast-path ARM _kernelrpc_mach_port_construct_trap (-24) using copyin(0x88020) (silent, no printf spam)
    c24_foff = ret381_foff + len(ret381_insns) * 4
    c24_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe24dd020,  # 1:  sub  sp, sp, #0x20
        0xe1a04000,  # 2:  mov  r4, r0 (state)
        0xe3a06000,  # 3:  mov  r6, #0 (flags=0)
        0xe5941000,  # 4:  ldr  r1, [r4, #0] (target)
        0xe3a02001,  # 5:  mov  r2, #1 (MACH_PORT_RIGHT_RECEIVE)
        0xe5943010,  # 6:  ldr  r3, [r4, #0x10] (name_ptr)
        0xe58d1000,  # 7:  str  r1, [sp, #0]
        0xe58d2004,  # 8:  str  r2, [sp, #4]
        0xe58d3008,  # 9:  str  r3, [sp, #8]
        0xe1a0000d,  # 10: mov  r0, sp
    ]
    c24_insns.append(struct.unpack('<I', arm_blx_thumb(c24_foff + len(c24_insns) * 4, 0x1370c))[0])  # 11: allocate
    c24_insns += [
        0xe1a05000,  # 12: mov  r5, r0 (kr)
        0xe3550000,  # 13: cmp  r5, #0
        0x1a000000,  # 14: bne  done (patched below)
        # Copyin allocated port_name from *name_ptr into [sp, #0x14]
        0xe5940010,  # 15: ldr  r0, [r4, #0x10] (name_ptr)
        0xe28d1014,  # 16: add  r1, sp, #0x14
        0xe3a02004,  # 17: mov  r2, #4
    ]
    c24_insns.append(struct.unpack('<I', arm_bl(c24_foff + len(c24_insns) * 4, 0x88020))[0])          # 18: copyin(name)
    c24_insns += [
        0xe3500000,  # 19: cmp  r0, #0
        0x1a000000,  # 20: bne  done (patched below)
        # Set port->ip_context = context (r2=[r4,#8], r3=[r4,#0xc]) via mach_port_set_context(current_space(), port_name, context)
        0xee1d0f90,  # 21: mrc  p15, 0, r0, c13, c0, 4 (current_thread())
        0xe59004f0,  # 22: ldr  r0, [r0, #0x4f0]      (current_task())
        0xe5900198,  # 23: ldr  r0, [r0, #0x198]      (current_space())
        0xe59d1014,  # 24: ldr  r1, [sp, #0x14]       (port_name)
        0xe5942008,  # 25: ldr  r2, [r4, #8]          (context_lo)
        0xe594300c,  # 26: ldr  r3, [r4, #0xc]        (context_hi)
    ]
    c24_insns.append(struct.unpack('<I', arm_blx_thumb(c24_foff + len(c24_insns) * 4, 0x146a8))[0])  # 27: mach_port_set_context
    c24_insns += [
        # Check options_ptr for MPO_INSERT_SEND_RIGHT (0x10)
        0xe5940004,  # 28: ldr  r0, [r4, #4] (options_ptr)
        0xe3500000,  # 29: cmp  r0, #0
        0x0a000000,  # 30: beq  done (patched below)
        0xe28d1010,  # 31: add  r1, sp, #0x10
        0xe3a02004,  # 32: mov  r2, #4
    ]
    c24_insns.append(struct.unpack('<I', arm_bl(c24_foff + len(c24_insns) * 4, 0x88020))[0])          # 33: copyin(options)
    c24_insns += [
        0xe3500000,  # 34: cmp  r0, #0
        0x1a000000,  # 35: bne  done (patched below)
        0xe59d6010,  # 36: ldr  r6, [sp, #0x10] (flags)
        0xe3160010,  # 37: tst  r6, #0x10 (MPO_INSERT_SEND_RIGHT)
        0x0a000000,  # 38: beq  done (patched below)
        0xe5941000,  # 39: ldr  r1, [r4, #0] (target)
        0xe59d2014,  # 40: ldr  r2, [sp, #0x14] (port_name)
        0xe3a03014,  # 41: mov  r3, #20 (MAKE_SEND)
        0xe58d1000,  # 42: str  r1, [sp, #0]
        0xe58d2004,  # 43: str  r2, [sp, #4]
        0xe58d2008,  # 44: str  r2, [sp, #8]
        0xe58d300c,  # 45: str  r3, [sp, #0xc]
        0xe1a0000d,  # 46: mov  r0, sp
    ]
    c24_insns.append(struct.unpack('<I', arm_blx_thumb(c24_foff + len(c24_insns) * 4, 0x13858))[0])  # 47: insert_right
    c24_insns += [
        0xe1a05000,  # 48: mov  r5, r0 (kr)
        # 49: done:
        0xe1a00005,  # 49: mov  r0, r5
        0xe28dd020,  # 50: add  sp, sp, #0x20
        0xe8bd81f0,  # 51: pop  {r4, r5, r6, r7, r8, pc}
    ]
    for bidx, cond in [(14, 1), (20, 1), (30, 0), (35, 1), (38, 0)]:
        c24_insns[bidx] = struct.unpack('<I', arm_b_cond(cond, c24_foff + bidx * 4, c24_foff + 49 * 4))[0]

    # Mach trap -41 (mach_port_guard_trap): sets port->ip_context = guard via mach_port_set_context!
    guard41_foff = c24_foff + len(c24_insns) * 4
    guard41_insns = [
        0xe92d4010,  # 0: push {r4, lr}
        0xe1a04000,  # 1: mov  r4, r0 (args)
        0xee1d0f90,  # 2: mrc  p15, 0, r0, c13, c0, 4 (current_thread())
        0xe59004f0,  # 3: ldr  r0, [r0, #0x4f0]      (current_task())
        0xe5900198,  # 4: ldr  r0, [r0, #0x198]      (current_space())
        0xe5941004,  # 5: ldr  r1, [r4, #4]          (port name)
        0xe5942008,  # 6: ldr  r2, [r4, #8]          (guard_lo)
        0xe594300c,  # 7: ldr  r3, [r4, #0xc]        (guard_hi)
    ]
    guard41_insns.append(struct.unpack('<I', arm_blx_thumb(guard41_foff + len(guard41_insns) * 4, 0x146a8))[0])  # 8: mach_port_set_context
    guard41_insns.append(0xe8bd8010)  # 9: pop {r4, pc}

    def arm_pc_rel3(rd, src_foff, dst_foff):
        delta = dst_foff - (src_foff + 8)
        assert 0 <= delta < 0x100000
        return [
            0xe28f0a00 | (rd << 12) | ((delta >> 12) & 0xff),
            0xe2800c00 | (rd << 16) | (rd << 12) | ((delta >> 8) & 0xf),
            0xe2800000 | (rd << 16) | (rd << 12) | (delta & 0xff),
        ]

    fips_pid_foff = 0x2fdff0  # clean zero word in __DATA
    sb_pid_foff   = 0x2fdff4  # SpringBoard PID tracked at posix_spawn
    sb_sys_foff   = 0x2fdff8  # SpringBoard last BSD syscall #
    sb_pc_foff    = 0x2fdffc  # SpringBoard last BSD syscall pc
    sb_lr_foff    = 0x2fdfec  # SpringBoard last BSD syscall lr

    # Clean ARM execve wrapper: prints [EXEC] <path>; if cc_fips_test, arms fips_pid and runs real execve
    exec2_foff = guard41_foff + len(guard41_insns) * 4
    exec2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe24dd020,  # 1:  sub  sp, sp, #0x20
        0xe1a04000,  # 2:  mov  r4, r0 (proc_t p)
        0xe1a05001,  # 3:  mov  r5, r1 (uap)
        0xe1a06002,  # 4:  mov  r6, r2 (retval)
        0xe3a00000,  # 5:  mov  r0, #0
        0xe58d0000,  # 6:  str  r0, [sp, #0]
        0xe58d0010,  # 7:  str  r0, [sp, #16]
        0xe58d0014,  # 8:  str  r0, [sp, #20]
        0xe5950000,  # 9:  ldr  r0, [r5, #0] (uap->fname)
        0xe1a0100d,  # 10: mov  r1, sp
        0xe3a0201c,  # 11: mov  r2, #28
    ]
    exec2_insns.append(struct.unpack('<I', arm_bl(exec2_foff + len(exec2_insns) * 4, 0x88020))[0])         # 12: copyin
    exec2_insns += [
        0xe3a00000,  # 13: mov  r0, #0
        0xe5cd001b,  # 14: strb r0, [sp, #27] (NUL terminate)
        0xe1a0100d,  # 15: mov  r1, sp
    ]
    exec2_insns.append(arm_adr_back(0, exec2_foff + len(exec2_insns) * 4, fmt_381_foff))                   # 16: "[EXEC] %s"
    exec2_insns.append(struct.unpack('<I', arm_blx_thumb(exec2_foff + len(exec2_insns) * 4, 0x1fa60))[0])  # 17: printf
    exec2_insns += [
        0xe5dd000d,  # 18: ldrb r0, [sp, #13]
        0xe3500063,  # 19: cmp  r0, #'c'
        0x1a000000,  # 20: bne  do_exec (patched below)
        0xe5dd0010,  # 21: ldrb r0, [sp, #16]
        0xe3500066,  # 22: cmp  r0, #'f'
        0x1a000000,  # 23: bne  do_exec
        0xe5dd0011,  # 24: ldrb r0, [sp, #17]
        0xe3500069,  # 25: cmp  r0, #'i'
        0x1a000000,  # 26: bne  do_exec
        0xe5dd0012,  # 27: ldrb r0, [sp, #18]
        0xe3500070,  # 28: cmp  r0, #'p'
        0x1a000000,  # 29: bne  do_exec
        0xe5dd0013,  # 30: ldrb r0, [sp, #19]
        0xe3500073,  # 31: cmp  r0, #'s'
        0x1a000000,  # 32: bne  do_exec
        0xe5941008,  # 33: ldr  r1, [r4, #8] (p->p_pid)
    ]
    exec2_insns += arm_pc_rel3(2, exec2_foff + len(exec2_insns) * 4, fips_pid_foff)                         # 34..36: r2 = &fips_pid
    exec2_insns += [
        0xe5821000,  # 37: str  r1, [r2, #0] (fips_pid = p->p_pid)
    ]
    exec2_insns.append(arm_adr_back(0, exec2_foff + len(exec2_insns) * 4, fmt_mt_foff))                     # 38: "[FIPS] armed"
    exec2_insns.append(struct.unpack('<I', arm_blx_thumb(exec2_foff + len(exec2_insns) * 4, 0x1fa60))[0])   # 39: printf
    do_exec_idx = len(exec2_insns)                                                                          # 40: do_exec
    exec2_insns += [
        0xe1a00004,  # mov  r0, r4 (p)
        0xe1a01005,  # mov  r1, r5 (uap)
        0xe1a02006,  # mov  r2, r6 (retval)
    ]
    exec2_insns.append(struct.unpack('<I', arm_blx_thumb(exec2_foff + len(exec2_insns) * 4, 0x1d4574))[0])  # real execve
    exec2_insns += [
        0xe28dd020,  # add  sp, sp, #0x20
        0xe8bd81f0,  # pop  {r4, r5, r6, r7, r8, pc}
    ]
    for bidx in (20, 23, 26, 29, 32):
        exec2_insns[bidx] = struct.unpack('<I', arm_b_cond(1, exec2_foff + bidx * 4, exec2_foff + do_exec_idx * 4))[0]

    # Clean ARM sysent[1] (exit) wrapper: if p->p_pid == fips_pid, force exit status = 0; else if post_fips, log [EXIT]
    exit2_foff = exec2_foff + len(exec2_insns) * 4
    exit2_insns = [
        0xe92d40f0,  # 0:  push {r4, r5, r6, r7, lr}
        0xe24dd00c,  # 1:  sub  sp, sp, #12 (16B aligned)
        0xe1a04000,  # 2:  mov  r4, r0 (p)
        0xe1a05001,  # 3:  mov  r5, r1 (uap)
        0xe1a06002,  # 4:  mov  r6, r2 (retval)
    ]
    exit2_insns += arm_pc_rel3(7, exit2_foff + len(exit2_insns) * 4, fips_pid_foff)                         # 5..7: r7 = &fips_pid
    exit2_insns += [
        0xe5972000,  # 8:  ldr  r2, [r7, #0] (fips_pid)
        0xe3520000,  # 9:  cmp  r2, #0
        0x0a000000,  # 10: beq  chk_post (patched below)
        0xe5941008,  # 11: ldr  r1, [r4, #8] (p->p_pid)
        0xe1510002,  # 12: cmp  r1, r2
        0x1a000000,  # 13: bne  chk_post (patched below)
        0xe3a00000,  # 14: mov  r0, #0
        0xe5870000,  # 15: str  r0, [r7, #0] (clear fips_pid)
        0xe3a02001,  # 16: mov  r2, #1
        0xe5872004,  # 17: str  r2, [r7, #4] (set post_fips = 1 at 0x2fdff4)
        0xe58d0000,  # 18: str  r0, [sp, #0] (new uap->rval = 0)
        0xe5951000,  # 19: ldr  r1, [r5, #0] (orig status for log)
        0xe1a0500d,  # 20: mov  r5, sp       (point uap to &0)
    ]
    exit2_insns.append(arm_adr_back(0, exit2_foff + len(exit2_insns) * 4, fmt_c24_foff))                    # 21: "[FIPS] exit(%d)->0"
    exit2_insns.append(struct.unpack('<I', arm_blx_thumb(exit2_foff + len(exit2_insns) * 4, 0x1fa60))[0])   # 22: printf
    exit2_b_done_idx = len(exit2_insns)
    exit2_insns.append(0xea000000)                                                                          # 23: b do_exit
    chk_post_idx = len(exit2_insns)
    exit2_insns += [
        0xe5972004,  # ldr  r2, [r7, #4] (post_fips)
        0xe3520000,  # cmp  r2, #0
        0x0a000000,  # beq  do_exit (patched below)
        0xe5941008,  # ldr  r1, [r4, #8] (p->p_pid)
        0xe5952000,  # ldr  r2, [r5, #0] (uap->rval)
    ]
    exit2_beq_post_idx = chk_post_idx + 2
    exit2_insns.append(arm_adr_back(0, exit2_foff + len(exit2_insns) * 4, fmt_mt2_foff))                    # "[EXIT] pid=%d st=%d"
    exit2_insns.append(struct.unpack('<I', arm_blx_thumb(exit2_foff + len(exit2_insns) * 4, 0x1fa60))[0])   # printf
    do_exit_idx = len(exit2_insns)
    exit2_insns += [
        0xe1a00004,  # mov  r0, r4 (p)
        0xe1a01005,  # mov  r1, r5 (uap or &0)
        0xe1a02006,  # mov  r2, r6 (retval)
    ]
    exit2_insns.append(struct.unpack('<I', arm_blx_thumb(exit2_foff + len(exit2_insns) * 4, 0x1d4ba0))[0])  # real exit
    exit2_insns += [
        0xe28dd00c,  # add  sp, sp, #12
        0xe8bd80f0,  # pop  {r4, r5, r6, r7, pc}
    ]
    exit2_insns[10] = struct.unpack('<I', arm_b_cond(0, exit2_foff + 10 * 4, exit2_foff + chk_post_idx * 4))[0]
    exit2_insns[13] = struct.unpack('<I', arm_b_cond(1, exit2_foff + 13 * 4, exit2_foff + chk_post_idx * 4))[0]
    exit2_insns[exit2_b_done_idx] = struct.unpack('<I', arm_b(exit2_foff + exit2_b_done_idx * 4, exit2_foff + do_exit_idx * 4))[0]
    exit2_insns[exit2_beq_post_idx] = struct.unpack('<I', arm_b_cond(0, exit2_foff + exit2_beq_post_idx * 4, exit2_foff + do_exit_idx * 4))[0]

    # Clean ARM sysent[244] (posix_spawn) wrapper: log [SPAWN] %s -> %d
    spawn2_foff = exit2_foff + len(exit2_insns) * 4
    spawn2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe24dd030,  # 1:  sub  sp, sp, #0x30 (48B path buf)
        0xe1a04000,  # 2:  mov  r4, r0 (p)
        0xe1a05001,  # 3:  mov  r5, r1 (uap)
        0xe1a06002,  # 4:  mov  r6, r2 (retval)
        0xe3a07000,  # 5:  mov  r7, #0
        0xe58d7000,  # 6:  str  r7, [sp, #0]
        0xe5cd702f,  # 7:  strb r7, [sp, #0x2f] (NUL)
        0xe5950004,  # 8:  ldr  r0, [r5, #4] (uap->path)
        0xe1a0100d,  # 9:  mov  r1, sp
        0xe3a0202f,  # 10: mov  r2, #0x2f (47 bytes)
    ]
    spawn2_insns.append(struct.unpack('<I', arm_bl(spawn2_foff + len(spawn2_insns) * 4, 0x88020))[0])       # 11: copyin
    spawn2_insns += [
        0xe1a00004,  # 12: mov  r0, r4
        0xe1a01005,  # 13: mov  r1, r5
        0xe1a02006,  # 14: mov  r2, r6
    ]
    spawn2_insns.append(struct.unpack('<I', arm_blx_thumb(spawn2_foff + len(spawn2_insns) * 4, 0x1d3648))[0]) # real posix_spawn
    spawn2_insns += [
        0xe1a08000,  # mov  r8, r0 (save err)
        0xe1a0100d,  # mov  r1, sp (path)
        0xe1a02008,  # mov  r2, r8 (err)
    ]
    spawn2_insns.append(arm_adr_back(0, spawn2_foff + len(spawn2_insns) * 4, fmt_bads2_foff))               # "[SPAWN] %s -> %d"
    spawn2_insns.append(struct.unpack('<I', arm_blx_thumb(spawn2_foff + len(spawn2_insns) * 4, 0x1fa60))[0]) # printf
    # When any spawn fails (r8 != 0, e.g. spinforeward/atrecorder at 0:13), print [SB_LAST] pid=%d sys=%d pc=%08x
    sb_err_skip = len(spawn2_insns) + 1
    spawn2_insns += [
        0xe3580000,  # cmp  r8, #0
        0x0a000000,  # beq  sb_err_done
    ]
    spawn2_insns += arm_pc_rel3(1, spawn2_foff + len(spawn2_insns) * 4, sb_sys_foff)
    spawn2_insns += [0xe5911000]  # ldr r1, [r1, #0] (sys)
    spawn2_insns += arm_pc_rel3(2, spawn2_foff + len(spawn2_insns) * 4, sb_pc_foff)
    spawn2_insns += [0xe5922000]  # ldr r2, [r2, #0] (pc)
    spawn2_insns += arm_pc_rel3(3, spawn2_foff + len(spawn2_insns) * 4, sb_lr_foff)
    spawn2_insns += [0xe5933000]  # ldr r3, [r3, #0] (lr)
    spawn2_insns += arm_pc_rel3(0, spawn2_foff + len(spawn2_insns) * 4, fmt_sb_foff)
    spawn2_insns.append(struct.unpack('<I', arm_blx_thumb(spawn2_foff + len(spawn2_insns) * 4, 0x1fa60))[0]) # printf
    sb_err_done_idx = len(spawn2_insns)
    spawn2_insns[sb_err_skip] = struct.unpack('<I', arm_b_cond(0, spawn2_foff + sb_err_skip * 4, spawn2_foff + sb_err_done_idx * 4))[0]
    # If r8 == 0 and sp[1] == 'S' and sp[29..32] == "Spri" (SpringBoard), copyin(uap->pid, &sb_pid, 4)
    sb_b1 = len(spawn2_insns) + 1
    sb_b2 = len(spawn2_insns) + 4
    sb_b3 = len(spawn2_insns) + 7
    sb_b4 = len(spawn2_insns) + 10
    sb_b5 = len(spawn2_insns) + 13
    sb_b6 = len(spawn2_insns) + 16
    sb_b7 = len(spawn2_insns) + 19
    spawn2_insns += [
        0xe3580000,  # cmp  r8, #0
        0x1a000000,  # bne  sb_skip
        0xe5dd0001,  # ldrb r0, [sp, #1]
        0xe3500053,  # cmp  r0, #'S'
        0x1a000000,  # bne  sb_skip
        0xe5dd001d,  # ldrb r0, [sp, #29]
        0xe3500053,  # cmp  r0, #'S'
        0x1a000000,  # bne  sb_skip
        0xe5dd001e,  # ldrb r0, [sp, #30]
        0xe3500070,  # cmp  r0, #'p'
        0x1a000000,  # bne  sb_skip
        0xe5dd001f,  # ldrb r0, [sp, #31]
        0xe3500072,  # cmp  r0, #'r'
        0x1a000000,  # bne  sb_skip
        0xe5dd0020,  # ldrb r0, [sp, #32]
        0xe3500069,  # cmp  r0, #'i'
        0x1a000000,  # bne  sb_skip
        0xe5950000,  # ldr  r0, [r5, #0] (uap->pid)
        0xe3500000,  # cmp  r0, #0
        0x0a000000,  # beq  sb_skip
    ]
    spawn2_insns += arm_pc_rel3(1, spawn2_foff + len(spawn2_insns) * 4, sb_pid_foff)
    spawn2_insns += [
        0xe3a02004,  # mov  r2, #4
    ]
    spawn2_insns.append(struct.unpack('<I', arm_bl(spawn2_foff + len(spawn2_insns) * 4, 0x88020))[0])       # copyin
    sb_skip_idx = len(spawn2_insns)
    for bidx, cond in ((sb_b1, 1), (sb_b2, 1), (sb_b3, 1), (sb_b4, 1), (sb_b5, 1), (sb_b6, 1), (sb_b7, 0)):
        spawn2_insns[bidx] = struct.unpack('<I', arm_b_cond(cond, spawn2_foff + bidx * 4, spawn2_foff + sb_skip_idx * 4))[0]
    spawn2_insns += [
        0xe1a00008,  # mov  r0, r8 (return err)
        0xe28dd030,  # add  sp, sp, #0x30
        0xe8bd81f0,  # pop  {r4, r5, r6, r7, r8, pc}
    ]

    # Clean ARM sysent[328] (__pthread_kill) wrapper: log [KILL] pid=%d sig=%d when sig != 0
    pkill2_foff = spawn2_foff + len(spawn2_insns) * 4
    pkill2_insns = [
        0xe92d4070,  # push {r4, r5, r6, lr}
        0xe1a04000,  # mov  r4, r0 (p)
        0xe1a05001,  # mov  r5, r1 (uap)
        0xe1a06002,  # mov  r6, r2 (retval)
        0xe5952004,  # ldr  r2, [r5, #4] (uap->sig)
        0xe3520000,  # cmp  r2, #0
        0x0a000000,  # beq  do_pkill (patched below)
        0xe5941008,  # ldr  r1, [r4, #8] (p->p_pid)
    ]
    pkill2_beq_idx = 6
    pkill2_insns += arm_adr_back2(0, pkill2_foff + len(pkill2_insns) * 4, fmt_pkill_foff)                     # "[KILL] pid=%d sig=%d"
    pkill2_insns.append(struct.unpack('<I', arm_blx_thumb(pkill2_foff + len(pkill2_insns) * 4, 0x1fa60))[0]) # printf
    do_pkill_idx = len(pkill2_insns)
    pkill2_insns += [
        0xe1a00004,  # mov  r0, r4
        0xe1a01005,  # mov  r1, r5
        0xe1a02006,  # mov  r2, r6
    ]
    pkill2_insns.append(struct.unpack('<I', arm_blx_thumb(pkill2_foff + len(pkill2_insns) * 4, 0x1dfb70))[0]) # real __pthread_kill
    pkill2_insns += [
        0xe8bd8070,  # pop  {r4, r5, r6, pc}
    ]
    pkill2_insns[pkill2_beq_idx] = struct.unpack('<I', arm_b_cond(0, pkill2_foff + pkill2_beq_idx * 4, pkill2_foff + do_pkill_idx * 4))[0]

    # Clean ARM sysent[2] (fork) wrapper: when post_fips != 0, log [FORK] p=%d -> e=%d
    fork2_foff = pkill2_foff + len(pkill2_insns) * 4
    fork2_insns = [
        0xe92d41f0,  # push {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # mov  r4, r0 (p)
        0xe1a05001,  # mov  r5, r1 (uap)
        0xe1a06002,  # mov  r6, r2 (retval)
    ]
    fork2_insns.append(struct.unpack('<I', arm_blx_thumb(fork2_foff + len(fork2_insns) * 4, 0x1d7aac))[0]) # real fork
    fork2_insns += [0xe1a08000]  # mov r8, r0 (err)
    fork2_insns += arm_pc_rel3(7, fork2_foff + len(fork2_insns) * 4, fips_pid_foff + 4)                    # r7 = &post_fips
    fork2_insns += [
        0xe5977000,  # ldr  r7, [r7]
        0xe3570000,  # cmp  r7, #0
        0x0a000000,  # beq  fork2_ret (patched below)
        0xe5941008,  # ldr  r1, [r4, #8] (p->p_pid)
        0xe1a02008,  # mov  r2, r8       (err)
    ]
    fork2_beq_idx = len(fork2_insns) - 3
    fork2_insns += arm_adr_back2(0, fork2_foff + len(fork2_insns) * 4, fmt_fork_foff)                      # "[FORK] p=%d -> e=%d"
    fork2_insns.append(struct.unpack('<I', arm_blx_thumb(fork2_foff + len(fork2_insns) * 4, 0x1fa60))[0])  # printf
    fork2_ret_idx = len(fork2_insns)
    fork2_insns += [
        0xe1a00008,  # mov  r0, r8
        0xe8bd81f0,  # pop  {r4, r5, r6, r7, r8, pc}
    ]
    fork2_insns[fork2_beq_idx] = struct.unpack('<I', arm_b_cond(0, fork2_foff + fork2_beq_idx * 4, fork2_foff + fork2_ret_idx * 4))[0]

    # Clean ARM sysent[4]/sysent[397] (write/write_nocancel) wrapper:
    # when post_fips != 0 and (fd in (1, 2) OR pid == 1 with printable ASCII), log [W%d:%d] %s
    write2_foff = fork2_foff + len(fork2_insns) * 4
    write2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # 1:  mov  r4, r0 (p)
        0xe1a05001,  # 2:  mov  r5, r1 (uap)
        0xe1a06002,  # 3:  mov  r6, r2 (retval)
    ]
    write2_insns += arm_pc_rel3(7, write2_foff + len(write2_insns) * 4, fips_pid_foff + 4)                 # 4..6: r7 = &post_fips
    write2_insns += [
        0xe5977000,  # 7:  ldr  r7, [r7]
        0xe3570000,  # 8:  cmp  r7, #0
        0x0a000000,  # 9:  beq  do_write (patched below)
        0xe5957000,  # 10: ldr  r7, [r5, #0] (uap->fd)
        0xe3570001,  # 11: cmp  r7, #1
        0x13570002,  # 12: cmpne r7, #2
        0x0a000002,  # 13: beq  wr_len (skip pid check -> idx 17)
        0xe5948008,  # 14: ldr  r8, [r4, #8] (p->p_pid)
        0xe3580002,  # 15: cmp  r8, #2
        0x8a000000,  # 16: bhi  do_write (patched below)
        0xe5958008,  # 17: wr_len: ldr r8, [r5, #8] (uap->nbyte)
        0xe3580000,  # 18: cmp  r8, #0
        0x0a000000,  # 19: beq  do_write (patched below)
        0xe358002f,  # 20: cmp  r8, #0x2f
        0x83a0802f,  # 21: movhi r8, #0x2f (cap at 47)
        0xe24dd030,  # 22: sub  sp, sp, #0x30 (48B buf)
        0xe3a00000,  # 23: mov  r0, #0
        0xe5cd0000,  # 24: strb r0, [sp, #0]
        0xe7cd0008,  # 25: strb r0, [sp, r8] (NUL terminate)
        0xe5950004,  # 26: ldr  r0, [r5, #4] (uap->cbuf)
        0xe1a0100d,  # 27: mov  r1, sp
        0xe1a02008,  # 28: mov  r2, r8
    ]
    wr_beq1 = 9
    wr_bne2 = 16
    wr_beq3 = 19
    write2_insns.append(struct.unpack('<I', arm_bl(write2_foff + len(write2_insns) * 4, 0x88020))[0])      # 29: copyin
    write2_insns += [
        0xe5dd0000,  # 30: ldrb r0, [sp, #0]
        0xe3500020,  # 31: cmp  r0, #0x20
        0x3a000000,  # 32: blo  wr_skip (patched below)
        0xe350007f,  # 33: cmp  r0, #0x7f
        0x2a000000,  # 34: bhs  wr_skip (patched below)
        0xe5941008,  # 35: ldr  r1, [r4, #8] (p->p_pid)
        0xe1a02007,  # 36: mov  r2, r7       (fd)
        0xe1a0300d,  # 37: mov  r3, sp       (buf)
    ]
    wr_blo = 32
    wr_bhs = 34
    write2_insns += arm_adr_back2(0, write2_foff + len(write2_insns) * 4, fmt_wr_foff)                      # "[W%d:%d] %s"
    write2_insns.append(struct.unpack('<I', arm_blx_thumb(write2_foff + len(write2_insns) * 4, 0x1fa60))[0]) # 39: printf
    wr_skip_idx = len(write2_insns)
    write2_insns += [
        0xe28dd030,  # add  sp, sp, #0x30
    ]
    do_write_idx = len(write2_insns)
    write2_insns += [
        0xe1a00004,  # mov  r0, r4
        0xe1a01005,  # mov  r1, r5
        0xe1a02006,  # mov  r2, r6
    ]
    write2_insns.append(struct.unpack('<I', arm_blx_thumb(write2_foff + len(write2_insns) * 4, 0x1ebc30))[0]) # real write_nocancel
    write2_insns += [
        0xe8bd81f0,  # pop  {r4, r5, r6, r7, r8, pc}
    ]
    write2_insns[wr_beq1] = struct.unpack('<I', arm_b_cond(0, write2_foff + wr_beq1 * 4, write2_foff + do_write_idx * 4))[0]
    write2_insns[wr_bne2] = struct.unpack('<I', arm_b_cond(8, write2_foff + wr_bne2 * 4, write2_foff + do_write_idx * 4))[0]
    write2_insns[wr_beq3] = struct.unpack('<I', arm_b_cond(0, write2_foff + wr_beq3 * 4, write2_foff + do_write_idx * 4))[0]
    write2_insns[wr_blo]  = struct.unpack('<I', arm_b_cond(3, write2_foff + wr_blo * 4,  write2_foff + wr_skip_idx * 4))[0]
    write2_insns[wr_bhs]  = struct.unpack('<I', arm_b_cond(2, write2_foff + wr_bhs * 4,  write2_foff + wr_skip_idx * 4))[0]

    def make_post_fips_log(foff, real_thumb_foff, fmt_foff, with_arg0=False):
        insns = [
            0xe92d41f0,  # push {r4, r5, r6, r7, r8, lr}
            0xe1a04000,  # mov  r4, r0 (p)
            0xe1a05001,  # mov  r5, r1 (uap)
            0xe1a06002,  # mov  r6, r2 (retval)
        ]
        insns.append(struct.unpack('<I', arm_blx_thumb(foff + len(insns) * 4, real_thumb_foff))[0])
        insns += [0xe1a08000]  # mov r8, r0 (err)
        insns += arm_pc_rel3(7, foff + len(insns) * 4, fips_pid_foff + 4)
        insns += [
            0xe5977000,  # ldr r7, [r7]
            0xe3570000,  # cmp r7, #0
            0x0a000000,  # beq ret (patched below)
        ]
        beq_idx = len(insns) - 1
        if with_arg0:
            insns += [
                0xe5941008,  # ldr r1, [r4, #8] (pid)
                0xe5952000,  # ldr r2, [r5, #0] (uap[0])
                0xe1a03008,  # mov r3, r8       (err)
            ]
        else:
            insns += [
                0xe5941008,  # ldr r1, [r4, #8] (pid)
                0xe1a02008,  # mov r2, r8       (err)
            ]
        insns += arm_adr_back2(0, foff + len(insns) * 4, fmt_foff)
        insns.append(struct.unpack('<I', arm_blx_thumb(foff + len(insns) * 4, 0x1fa60))[0])
        ret_idx = len(insns)
        insns += [
            0xe1a00008,  # mov r0, r8
            0xe8bd81f0,  # pop {r4, r5, r6, r7, r8, pc}
        ]
        insns[beq_idx] = struct.unpack('<I', arm_b_cond(0, foff + beq_idx * 4, foff + ret_idx * 4))[0]
        return insns

    conn2_foff = write2_foff + len(write2_insns) * 4
    conn2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # 1:  mov  r4, r0 (p)
        0xe1a05001,  # 2:  mov  r5, r1 (uap)
        0xe1a06002,  # 3:  mov  r6, r2 (retval)
    ]
    conn2_insns.append(struct.unpack('<I', arm_blx_thumb(conn2_foff + len(conn2_insns) * 4, 0x20a0ec))[0]) # 4: real connect_nocancel
    conn2_insns += [0xe1a08000]  # 5: mov r8, r0 (err)
    conn2_insns += arm_pc_rel3(7, conn2_foff + len(conn2_insns) * 4, fips_pid_foff + 4)                     # 6..8
    conn2_insns += [
        0xe5977000,  # 9:  ldr r7, [r7]
        0xe3570000,  # 10: cmp r7, #0
        0x0a000000,  # 11: beq conn2_ret (patched below)
        0xe24dd010,  # 12: sub sp, sp, #0x10 (16B buf)
        0xe3a00000,  # 13: mov r0, #0
        0xe58d0000,  # 14: str r0, [sp, #0]
        0xe58d0004,  # 15: str r0, [sp, #4]
        0xe5950004,  # 16: ldr r0, [r5, #4] (uap->name)
        0xe1a0100d,  # 17: mov r1, sp
        0xe3a02008,  # 18: mov r2, #8
    ]
    conn2_beq_idx = 11
    conn2_insns.append(struct.unpack('<I', arm_bl(conn2_foff + len(conn2_insns) * 4, 0x88020))[0])          # 19: copyin
    conn2_insns += [
        0xe5941008,  # ldr r1, [r4, #8] (pid)
        0xe59d2000,  # ldr r2, [sp, #0] (sa[0..3])
        0xe59d3004,  # ldr r3, [sp, #4] (sa[4..7])
        0xe92d0300,  # push {r8, r9}    (5th arg = err)
    ]
    conn2_insns += arm_adr_back2(0, conn2_foff + len(conn2_insns) * 4, fmt_conn_foff)
    conn2_insns.append(struct.unpack('<I', arm_blx_thumb(conn2_foff + len(conn2_insns) * 4, 0x1fa60))[0])
    conn2_insns += [
        0xe28dd018,  # add sp, sp, #0x18 (0x10 + 8)
    ]
    conn2_ret_idx = len(conn2_insns)
    conn2_insns += [
        0xe1a00008,  # mov r0, r8
        0xe8bd81f0,  # pop {r4, r5, r6, r7, r8, pc}
    ]
    conn2_insns[conn2_beq_idx] = struct.unpack('<I', arm_b_cond(0, conn2_foff + conn2_beq_idx * 4, conn2_foff + conn2_ret_idx * 4))[0]
    smsg2_foff = conn2_foff + len(conn2_insns) * 4
    smsg2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # 1:  mov  r4, r0 (state)
    ]
    smsg2_insns += arm_pc_rel3(7, smsg2_foff + len(smsg2_insns) * 4, fips_pid_foff + 4)                    # 2..4: r7 = &post_fips
    smsg2_insns += [
        0xe5977000,  # 5:  ldr  r7, [r7]
        0xe3570000,  # 6:  cmp  r7, #0
        0x0a000000,  # 7:  beq  do_m512 (patched below)
        0xe5947004,  # 8:  ldr  r7, [r4, #4] (option)
        0xe3170001,  # 9:  tst  r7, #1       (MACH_SEND_MSG)
        0x0a000000,  # 10: beq  do_m512 (patched below)
        0xe24dd030,  # 11: sub  sp, sp, #0x30
        0xe3a00000,  # 12: mov  r0, #0
        0xe58d0014,  # 13: str  r0, [sp, #0x14]
        0xe58d0020,  # 14: str  r0, [sp, #0x20]
        0xe58d0024,  # 15: str  r0, [sp, #0x24]
        0xe5940000,  # 16: ldr  r0, [r4, #0] (msg)
        0xe1a0100d,  # 17: mov  r1, sp
        0xe3a02028,  # 18: mov  r2, #0x28
    ]
    m512_beq1 = 7
    m512_beq2 = 10
    smsg2_insns.append(struct.unpack('<I', arm_bl(smsg2_foff + len(smsg2_insns) * 4, 0x88020))[0])         # 19: copyin
    smsg2_insns += [
        0xe59d0014,  # 20: ldr  r0, [sp, #0x14] (msgh_id)
        0xe3500f80,  # 21: cmp  r0, #512 (0x200 = 0x80 << 2)
        0x1a000000,  # 22: bne  m512_pop (patched below)
        0xe59d1020,  # 23: ldr  r1, [sp, #0x20] (RetCode)
        0xe59d2024,  # 24: ldr  r2, [sp, #0x24] (sockpath[0..3])
    ]
    m512_bne = 22
    smsg2_insns += arm_adr_back2(0, smsg2_foff + len(smsg2_insns) * 4, fmt_smsg_foff)
    smsg2_insns.append(struct.unpack('<I', arm_blx_thumb(smsg2_foff + len(smsg2_insns) * 4, 0x1fa60))[0])
    m512_pop_idx = len(smsg2_insns)
    smsg2_insns += [
        0xe28dd030,  # add  sp, sp, #0x30
    ]
    do_m512_idx = len(smsg2_insns)
    smsg2_insns += [
        0xe1a00004,  # mov  r0, r4
    ]
    smsg2_insns.append(struct.unpack('<I', arm_blx_thumb(smsg2_foff + len(smsg2_insns) * 4, 0x13f90))[0])  # real mach_msg_trap
    smsg2_insns += [
        0xe8bd81f0,  # pop  {r4, r5, r6, r7, r8, pc}
    ]
    smsg2_insns[m512_beq1] = struct.unpack('<I', arm_b_cond(0, smsg2_foff + m512_beq1 * 4, smsg2_foff + do_m512_idx * 4))[0]
    smsg2_insns[m512_beq2] = struct.unpack('<I', arm_b_cond(0, smsg2_foff + m512_beq2 * 4, smsg2_foff + do_m512_idx * 4))[0]
    smsg2_insns[m512_bne]  = struct.unpack('<I', arm_b_cond(1, smsg2_foff + m512_bne * 4,  smsg2_foff + m512_pop_idx * 4))[0]
    # Clean ARM sysent[136] (mkdir) wrapper: for pid=1 log [MKDIR1] %s -> e=%d;
    # if "/var/tmp/..." fails with ENOENT (2), auto-create "/var/tmp" then retry!
    mem2_foff = smsg2_foff + len(smsg2_insns) * 4
    mem2_insns = [
        0xe92d41f0,  # 0:  push {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # 1:  mov  r4, r0 (p)
        0xe1a05001,  # 2:  mov  r5, r1 (uap)
        0xe1a06002,  # 3:  mov  r6, r2 (retval)
    ]
    mem2_insns.append(struct.unpack('<I', arm_blx_thumb(mem2_foff + len(mem2_insns) * 4, 0xb3d00))[0])       # 4: real mkdir
    mem2_insns += [
        0xe1a08000,  # 5:  mov  r8, r0 (err)
        0xe5940008,  # 6:  ldr  r0, [r4, #8] (p->p_pid)
        0xe3500001,  # 7:  cmp  r0, #1
        0x1a000000,  # 8:  bne  mk_ret (patched below)
        0xe24dd020,  # 9:  sub  sp, sp, #0x20 (32B: [0..23]=path, [24]=scratch)
        0xe3a00000,  # 10: mov  r0, #0
        0xe58d0000,  # 11: str  r0, [sp, #0]
        0xe58d0004,  # 12: str  r0, [sp, #4]
        0xe5cd0017,  # 13: strb r0, [sp, #0x17]
        0xe5950000,  # 14: ldr  r0, [r5, #0] (uap->path)
        0xe1a0100d,  # 15: mov  r1, sp
        0xe3a02017,  # 16: mov  r2, #0x17
    ]
    mk_bne_pid = 8
    mem2_insns.append(struct.unpack('<I', arm_bl(mem2_foff + len(mem2_insns) * 4, 0x88020))[0])              # 17: copyin
    mem2_insns += [
        0xe3580002,  # 18: cmp  r8, #2 (ENOENT)
        0x1a000000,  # 19: bne  mk_log (patched below)
        0xe59d0000,  # 20: ldr  r0, [sp, #0] ("/var" = 0x7261762f)
        0xe307162f,  # 21: movw r1, #0x762f
        0xe3471261,  # 22: movt r1, #0x7261
        0xe1500001,  # 23: cmp  r0, r1
        0x1a000000,  # 24: bne  mk_log (patched below)
        0xe59d0004,  # 25: ldr  r0, [sp, #4] ("/tmp" = 0x706d742f)
        0xe307142f,  # 26: movw r1, #0x742f
        0xe347106d,  # 27: movt r1, #0x706d
        0xe1500001,  # 28: cmp  r0, r1
        0x1a000000,  # 29: bne  mk_log (patched below)
        0xe5dd0008,  # 30: ldrb r0, [sp, #8] ('/' = 0x2f)
        0xe350002f,  # 31: cmp  r0, #0x2f
        0x1a000000,  # 32: bne  mk_log (patched below)
        # Create "/var/tmp" by temporarily NUL-terminating uap->path[8]
        0xe3a00000,  # 33: mov  r0, #0
        0xe5cd0018,  # 34: strb r0, [sp, #0x18]
        0xe28d0018,  # 35: add  r0, sp, #0x18 (kaddr = &0)
        0xe5951000,  # 36: ldr  r1, [r5, #0]  (uap->path)
        0xe2811008,  # 37: add  r1, r1, #8    (uaddr = path+8)
        0xe3a02001,  # 38: mov  r2, #1
    ]
    mk_bne_l1, mk_bne_l2, mk_bne_l3, mk_bne_l4 = 19, 24, 29, 32
    mem2_insns.append(struct.unpack('<I', arm_bl(mem2_foff + len(mem2_insns) * 4, 0x88110))[0])              # 39: copyout('\0')
    mem2_insns += [
        0xe1a00004,  # mov r0, r4
        0xe1a01005,  # mov r1, r5
        0xe1a02006,  # mov r2, r6
    ]
    mem2_insns.append(struct.unpack('<I', arm_blx_thumb(mem2_foff + len(mem2_insns) * 4, 0xb3d00))[0])       # mkdir("/var/tmp")
    mem2_insns += [
        0xe3a0002f,  # mov  r0, #'/'
        0xe5cd0018,  # strb r0, [sp, #0x18]
        0xe28d0018,  # add  r0, sp, #0x18 (kaddr = &'/')
        0xe5951000,  # ldr  r1, [r5, #0]
        0xe2811008,  # add  r1, r1, #8
        0xe3a02001,  # mov  r2, #1
    ]
    mem2_insns.append(struct.unpack('<I', arm_bl(mem2_foff + len(mem2_insns) * 4, 0x88110))[0])              # copyout('/')
    mem2_insns += [
        0xe1a00004,  # mov r0, r4
        0xe1a01005,  # mov r1, r5
        0xe1a02006,  # mov r2, r6
    ]
    mem2_insns.append(struct.unpack('<I', arm_blx_thumb(mem2_foff + len(mem2_insns) * 4, 0xb3d00))[0])       # retry mkdir("/var/tmp/launchd")
    mem2_insns += [0xe1a08000]  # mov r8, r0 (new err)
    mk_log_idx = len(mem2_insns)
    mem2_insns += [
        0xe1a0100d,  # mov r1, sp (path)
        0xe1a02008,  # mov r2, r8 (err)
    ]
    mem2_insns += arm_adr_back2(0, mem2_foff + len(mem2_insns) * 4, fmt_mem_foff)
    mem2_insns.append(struct.unpack('<I', arm_blx_thumb(mem2_foff + len(mem2_insns) * 4, 0x1fa60))[0])
    mem2_insns += [
        0xe28dd020,  # add sp, sp, #0x20
    ]
    mk_ret_idx = len(mem2_insns)
    mem2_insns += [
        0xe1a00008,  # mov r0, r8
        0xe8bd81f0,  # pop {r4, r5, r6, r7, r8, pc}
    ]
    mem2_insns[mk_bne_pid] = struct.unpack('<I', arm_b_cond(1, mem2_foff + mk_bne_pid * 4, mem2_foff + mk_ret_idx * 4))[0]
    for bidx in (mk_bne_l1, mk_bne_l2, mk_bne_l3, mk_bne_l4):
        mem2_insns[bidx] = struct.unpack('<I', arm_b_cond(1, mem2_foff + bidx * 4, mem2_foff + mk_log_idx * 4))[0]

    # Clean ARM sysent[188] (stat) + sysent[338] (stat64) wrappers: fake /AppleInternal AND /.launchd_log_debug exist for pid=1!
    def make_stat_hook(foff, real_thumb_foff):
        insns = [
            0xe92d4070,  # 0:  push {r4, r5, r6, lr}
            0xe1a04000,  # 1:  mov  r4, r0 (p)
            0xe1a05001,  # 2:  mov  r5, r1 (uap)
            0xe1a06002,  # 3:  mov  r6, r2 (retval)
            0xe5940008,  # 4:  ldr  r0, [r4, #8] (p->p_pid)
            0xe3500001,  # 5:  cmp  r0, #1
            0x1a000000,  # 6:  bne  do_stat (patched below)
            0xe24dd010,  # 7:  sub  sp, sp, #0x10
            0xe3a00000,  # 8:  mov  r0, #0
            0xe58d0000,  # 9:  str  r0, [sp, #0]
            0xe58d0004,  # 10: str  r0, [sp, #4]
            0xe58d000c,  # 11: str  r0, [sp, #12]
            0xe5950000,  # 12: ldr  r0, [r5, #0] (uap->path)
            0xe1a0100d,  # 13: mov  r1, sp
            0xe3a02010,  # 14: mov  r2, #16
        ]
        insns.append(struct.unpack('<I', arm_bl(foff + len(insns) * 4, 0x88020))[0])                          # 15: copyin
        insns += [
            0xe59d0000,  # 16: ldr  r0, [sp, #0]  ("/App" = 0x7070412f)
            0xe304112f,  # 17: movw r1, #0x412f
            0xe3471070,  # 18: movt r1, #0x7070
            0xe1500001,  # 19: cmp  r0, r1
            0x1a000005,  # 20: bne  chk_dbg (idx 27)
            0xe59d0004,  # 21: ldr  r0, [sp, #4]  ("leIn" = 0x6e49656c)
            0xe306156c,  # 22: movw r1, #0x656c
            0xe3461e49,  # 23: movt r1, #0x6e49
            0xe1500001,  # 24: cmp  r0, r1
            0x0a00000a,  # 25: beq  stat_ok (idx 37)
            0xea00000c,  # 26: b    stat_pop (idx 40)
            0xe3021e2f,  # 27: movw r1, #0x2e2f  ("/.la" = 0x616c2e2f)
            0xe346116c,  # 28: movt r1, #0x616c
            0xe1500001,  # 29: cmp  r0, r1
            0x1a000008,  # 30: bne  stat_pop (idx 40)
            0xe59d000c,  # 31: ldr  r0, [sp, #12] ("g_de" = 0x65645f67)
            0xe3051f67,  # 32: movw r1, #0x5f67
            0xe3461564,  # 33: movt r1, #0x6564
            0xe1500001,  # 34: cmp  r0, r1
            0x1a000003,  # 35: bne  stat_pop (idx 40)
            0xe1a00000,  # 36: nop
            0xe28dd010,  # 37: add  sp, sp, #0x10
            0xe3a00000,  # 38: mov  r0, #0 (return 0!)
            0xe8bd8070,  # 39: pop  {r4, r5, r6, pc}
            0xe28dd010,  # 40: stat_pop: add sp, sp, #0x10
            0xe1a00004,  # 41: do_stat: mov r0, r4
            0xe1a01005,  # 42: mov  r1, r5
            0xe1a02006,  # 43: mov  r2, r6
        ]
        insns.append(struct.unpack('<I', arm_blx_thumb(foff + len(insns) * 4, real_thumb_foff))[0])
        insns += [0xe8bd8070]
        insns[6] = struct.unpack('<I', arm_b_cond(1, foff + 6 * 4, foff + 41 * 4))[0]
        return insns

    stat2_foff = mem2_foff + len(mem2_insns) * 4
    stat2_insns = make_stat_hook(stat2_foff, 0xb256c)
    stat64_foff = stat2_foff + len(stat2_insns) * 4
    stat64_insns = make_stat_hook(stat64_foff, 0xb25b8)

    # [BADS + SHIM #443/#446]: Hook 0x833bc (BL unix_syscall) in cave2:
    # - Rewrite syscall #443 (guarded_kqueue_np) -> #362 (kqueue)
    # - Rewrite syscall #446 (proc_rlimit_control) -> #437 (ret0_bsd)
    # - Log any other missing Darwin 14 BSD syscall >= 444
    bads2_foff = stat64_foff + len(stat64_insns) * 4
    bads2_insns = [
        0xe92d500f,  # 0:  push  {r0, r1, r2, r3, r12, lr}
        0xe5901030,  # 1:  ldr   r1, [r0, #0x30] (state->r[12])
        0xe3510000,  # 2:  cmp   r1, #0
        0x05901000,  # 3:  ldreq r1, [r0, #0]    (indirect syscall #)
        0xe30021bb,  # 4:  movw  r2, #443        (guarded_kqueue_np)
        0xe1510002,  # 5:  cmp   r1, r2
        0x1a000002,  # 6:  bne   chk446          (idx 10)
        0xe300216a,  # 7:  movw  r2, #362        (kqueue)
        0xe5802030,  # 8:  str   r2, [r0, #0x30] (rewrite r12 = 362)
        0xea000000,  # 9:  b     bads2_skip      (patched below)
        # chk446 / chk444 (idx 10):
        0xe30021be,  # 10: movw  r2, #446        (proc_rlimit_control)
        0xe1510002,  # 11: cmp   r1, r2
        0x13510f6f,  # 12: cmpne r1, #444        (change_fdguard_np -> also ret0_bsd!)
        0x1a000002,  # 13: bne   chk_ge444       (idx 17)
        0xe30021b5,  # 14: movw  r2, #437        (ret0_bsd)
        0xe5802030,  # 15: str   r2, [r0, #0x30] (rewrite r12 = 437)
        0xea000000,  # 16: b     bads2_skip      (patched below)
        # chk_ge444 (idx 17):
        0xe3510f6f,  # 17: cmp   r1, #444        (0x1bc = 0x6f << 2)
        0x3a000000,  # 18: blo   bads2_sb        (patched below)
        0xe590203c,  # 19: ldr   r2, [r0, #0x3c] (pc)
        0xe5903000,  # 20: ldr   r3, [r0, #0x00] (r0)
    ]
    bads2_insns += arm_pc_rel3(0, bads2_foff + len(bads2_insns) * 4, fmt_bads_foff)
    bads2_insns.append(struct.unpack('<I', arm_blx_thumb(bads2_foff + len(bads2_insns) * 4, 0x1fa60))[0])
    bads2_post_log_idx = len(bads2_insns)
    bads2_insns.append(0xea000000)  # b bads2_skip (kprintf clobbers r0-r3; do NOT fall through into bads2_sb!)
    bads2_sb_idx = len(bads2_insns)
    bads2_insns += arm_pc_rel3(2, bads2_foff + len(bads2_insns) * 4, sb_pid_foff)
    bads2_insns += [
        0xe5922000,  # ldr  r2, [r2, #0] (sb_pid)
        0xe3520000,  # cmp  r2, #0
        0x0a000000,  # beq  bads2_skip (patched below)
        0xe593c008,  # ldr  r12, [r3, #8] (p->p_pid)
        0xe15c0002,  # cmp  r12, r2
        0x1a000000,  # bne  bads2_skip (patched below)
    ]
    bads2_insns += arm_pc_rel3(2, bads2_foff + len(bads2_insns) * 4, sb_sys_foff)
    bads2_insns += [0xe5821000]  # str r1, [r2, #0] (sb_sys = syscall #)
    bads2_insns += arm_pc_rel3(2, bads2_foff + len(bads2_insns) * 4, sb_pc_foff)
    bads2_insns += [
        0xe590c03c,  # ldr r12, [r0, #0x3c] (pc)
        0xe582c000,  # str r12, [r2, #0]    (sb_pc = pc)
    ]
    bads2_insns += arm_pc_rel3(2, bads2_foff + len(bads2_insns) * 4, sb_lr_foff)
    bads2_insns += [
        0xe590c038,  # ldr r12, [r0, #0x38] (lr)
        0xe582c000,  # str r12, [r2, #0]    (sb_lr = lr)
    ]
    bads2_skip_idx = len(bads2_insns)
    bads2_insns += [
        0xe8bd500f,  # pop   {r0, r1, r2, r3, r12, lr}
    ]
    bads2_insns.append(struct.unpack('<I', arm_b(bads2_foff + len(bads2_insns) * 4, 0x21e3e4))[0])         # b unix_syscall
    bads2_insns[9]  = struct.unpack('<I', arm_b(bads2_foff + 9 * 4,  bads2_foff + bads2_skip_idx * 4))[0]
    bads2_insns[16] = struct.unpack('<I', arm_b(bads2_foff + 16 * 4, bads2_foff + bads2_skip_idx * 4))[0]
    bads2_insns[18] = struct.unpack('<I', arm_b_cond(3, bads2_foff + 18 * 4, bads2_foff + bads2_sb_idx * 4))[0]
    bads2_insns[bads2_post_log_idx] = struct.unpack('<I', arm_b(bads2_foff + bads2_post_log_idx * 4, bads2_foff + bads2_skip_idx * 4))[0]
    bads2_insns[bads2_sb_idx + 5] = struct.unpack('<I', arm_b_cond(0, bads2_foff + (bads2_sb_idx + 5) * 4, bads2_foff + bads2_skip_idx * 4))[0]
    bads2_insns[bads2_sb_idx + 8] = struct.unpack('<I', arm_b_cond(1, bads2_foff + (bads2_sb_idx + 8) * 4, bads2_foff + bads2_skip_idx * 4))[0]

    # Hook sysent[55] (reboot) -> log [REBOOT] p=%d h=%x and return EPERM (1) instead of rebooting!
    reboot2_foff = bads2_foff + len(bads2_insns) * 4
    reboot2_insns = [
        0xe92d4070,  # push {r4, r5, r6, lr}
        0xe5912000,  # ldr  r2, [r1, #0] (uap->opt)
        0xe5901008,  # ldr  r1, [r0, #8] (p->p_pid)
    ]
    reboot2_insns += arm_adr_back2(0, reboot2_foff + len(reboot2_insns) * 4, fmt_conn_foff)
    reboot2_insns.append(struct.unpack('<I', arm_blx_thumb(reboot2_foff + len(reboot2_insns) * 4, 0x1fa60))[0])
    reboot2_insns += [
        0xe3a00001,  # mov  r0, #1 (EPERM — block reboot!)
        0xe8bd8070,  # pop  {r4, r5, r6, pc}
    ]

    # ret0_bsd on unused sysent[437] (used by #446 proc_rlimit_control shim!)
    ret0bsd_foff = reboot2_foff + len(reboot2_insns) * 4
    ret0bsd_insns = [
        0xe3a00000,  # mov  r0, #0
        0xe5820000,  # str  r0, [r2, #0]
        0xe5820004,  # str  r0, [r2, #4]
        0xe12fff1e,  # bx   lr
    ]

    # IOMobileFramebufferUserClient sel 5 (SwapEnd) translator:
    # iOS 7.1.2 sends 0x138-byte (312B, 4-layer) IOMFBSwap; iOS 6.1.6 expects 0xd8-byte (216B, 3-layer) IOMFBSwap!
    # NOTE: orig sel 5 unslid VM is 0x806d0600 -> offset from 0x80001000 is 0x6cf600 (KASLR-safe PC-relative BLX!)
    swap5_foff = ret0bsd_foff + len(ret0bsd_insns) * 4
    swap5_insns = [
        0xe3520f4e,  # 0:  cmp  r2, #0x138 (0x4e << 2)
        0x0a000002,  # 1:  beq  do_xlate (idx 5)
        0xe92d4010,  # 2:  push {r4, lr}
    ]
    swap5_insns.append(struct.unpack('<I', arm_blx_thumb(swap5_foff + len(swap5_insns) * 4, 0x6cf600))[0])  # 3: blx orig sel 5
    swap5_insns += [
        0xe8bd8010,  # 4:  pop  {r4, pc}
        # do_xlate (idx 5):
        0xe92d4070,  # 5:  push {r4, r5, r6, lr}
        0xe24ddf38,  # 6:  sub  sp, sp, #0xe0 (224B, 8-byte aligned)
        0xe1a04000,  # 7:  mov  r4, r0 (userClient)
        0xe1a05001,  # 8:  mov  r5, r1 (tx7)
        # Zero sp[0..0xd7]
        0xe3a01000,  # 9:  mov  r1, #0
        0xe3a02f36,  # 10: mov  r2, #0xd8
        # zero_loop (idx 11):
        0xe2522004,  # 11: subs r2, r2, #4
        0xe78d1002,  # 12: str  r1, [sp, r2]
        0x1afffffc,  # 13: bne  zero_loop
        # Copy tx7[0x18..0x27] (16B: swapID + surfaceID[0..2]) -> sp[0x00..0x0f]
        0xe2850018,  # 14: add  r0, r5, #0x18
        0xe1a0100d,  # 15: mov  r1, sp
        0xe3a02010,  # 16: mov  r2, #16
        # cp1 (idx 17):
        0xe2522004,  # 17: subs r2, r2, #4
        0xe7903002,  # 18: ldr  r3, [r0, r2]
        0xe7813002,  # 19: str  r3, [r1, r2]
        0x1afffffb,  # 20: bne  cp1
        # Copy tx7[0x2c..0x5b] (48B: srcRect[0..2]) -> sp[0x10..0x3f]
        0xe285002c,  # 21: add  r0, r5, #0x2c
        0xe28d1010,  # 22: add  r1, sp, #0x10
        0xe3a02030,  # 23: mov  r2, #48
        # cp2 (idx 24):
        0xe2522004,  # 24: subs r2, r2, #4
        0xe7903002,  # 25: ldr  r3, [r0, r2]
        0xe7813002,  # 26: str  r3, [r1, r2]
        0x1afffffb,  # 27: bne  cp2
        # Copy tx7[0xcc..0xfb] (48B: dstRect[0..2]) -> sp[0x88..0xb7]
        0xe28500cc,  # 28: add  r0, r5, #0xcc
        0xe28d1088,  # 29: add  r1, sp, #0x88
        0xe3a02030,  # 30: mov  r2, #48
        # cp3 (idx 31):
        0xe2522004,  # 31: subs r2, r2, #4
        0xe7903002,  # 32: ldr  r3, [r0, r2]
        0xe7813002,  # 33: str  r3, [r1, r2]
        0x1afffffb,  # 34: bne  cp3
        # Copy layerMask (masked to 3 layers), flags, 8B, layerFlags[0..2]
        0xe595010c,  # 35: ldr  r0, [r5, #0x10c]
        0xe2000007,  # 36: and  r0, r0, #7
        0xe58d00b8,  # 37: str  r0, [sp, #0xb8]
        0xe5950110,  # 38: ldr  r0, [r5, #0x110]
        0xe58d00bc,  # 39: str  r0, [sp, #0xbc]
        0xe5950114,  # 40: ldr  r0, [r5, #0x114]
        0xe58d00c0,  # 41: str  r0, [sp, #0xc0]
        0xe5950118,  # 42: ldr  r0, [r5, #0x118]
        0xe58d00c4,  # 43: str  r0, [sp, #0xc4]
        0xe595011c,  # 44: ldr  r0, [r5, #0x11c]
        0xe58d00c8,  # 45: str  r0, [sp, #0xc8]
        0xe5950120,  # 46: ldr  r0, [r5, #0x120]
        0xe58d00cc,  # 47: str  r0, [sp, #0xcc]
        0xe5950124,  # 48: ldr  r0, [r5, #0x124]
        0xe58d00d0,  # 49: str  r0, [sp, #0xd0]
        # Call orig sel 5 (PC-relative BLX -> 0x806d0600 + slide)(r4, sp, 0xd8)
        0xe1a00004,  # 50: mov  r0, r4
        0xe1a0100d,  # 51: mov  r1, sp
        0xe3a02f36,  # 52: mov  r2, #0xd8
    ]
    swap5_insns.append(struct.unpack('<I', arm_blx_thumb(swap5_foff + len(swap5_insns) * 4, 0x6cf600))[0])  # 53: blx orig sel 5
    swap5_insns += [
        0xe28ddf38,  # 54: add  sp, sp, #0xe0
        0xe8bd8070,  # 55: pop  {r4, r5, r6, pc}
    ]

    # Hook sysent[105] (setsockopt): if optname (uap->name = [r1, #8]) == 0x1102 or 0x10000 (SO_NOWAKEFROMSLEEP), return 0!
    sockopt105_foff = swap5_foff + len(swap5_insns) * 4
    sockopt105_insns = [
        0xe5913008,  # 0: ldr   r3, [r1, #8]  (uap->name)
        0xe301c102,  # 1: movw  r12, #0x1102
        0xe153000c,  # 2: cmp   r3, r12
        0x13530801,  # 3: cmpne r3, #0x10000  (SO_NOWAKEFROMSLEEP)
        0x03a00000,  # 4: moveq r0, #0        (EOK)
        0x012fff1e,  # 5: bxeq  lr
        0xe92d4010,  # 6: push  {r4, lr}
    ]
    sockopt105_insns.append(struct.unpack('<I', arm_blx_thumb(sockopt105_foff + len(sockopt105_insns) * 4, 0x20ace8))[0])  # 7: orig setsockopt
    sockopt105_insns.append(0xe8bd8010)  # 8: pop {r4, pc}

    # Hook ipc_kobject_server MIG_BAD_ID path (0x19524) -> peek_fix_foff:
    # Return KERN_FAILURE (5) instead of MIG_BAD_ID (-303) for msgh_id == 3209 (mach_port_peek).
    peek_fix_foff = sockopt105_foff + len(sockopt105_insns) * 4
    peek_fix_insns = [
        0xe59a0014,  # 0:  ldr   r0, [r10, #20]  (InHeadP)
        0xe5902014,  # 1:  ldr   r2, [r0, #20]   (InHeadP->msgh_id)
        0xe3003c89,  # 2:  movw  r3, #3209       (mach_port_peek)
        0xe1520003,  # 3:  cmp   r2, r3
        0x1a000001,  # 4:  bne   not_peek (idx 7)
        0xe3a01005,  # 5:  mov   r1, #5          (KERN_FAILURE)
        0xea000001,  # 6:  b     store_ret (idx 9)
        0xe30f1ed1,  # 7:  movw  r1, #0xfed1     (-303 = MIG_BAD_ID)
        0xe34f1fff,  # 8:  movt  r1, #0xffff
        0xe5950014,  # 9:  ldr   r0, [r5, #20]   (OutHeadP)
        0xe5801020,  # 10: str   r1, [r0, #32]   (OutHeadP->RetCode)
        0xe12fff1e,  # 11: bx    lr
    ]

    # =========================================================================
    # IOAcceleratorFamily (SGX535) iOS 6.1.6 -> iOS 7.1.2 ABI shims
    # =========================================================================
    def arm_b_cond(cond_nibble, src_idx, dst_idx):
        off = (dst_idx - src_idx - 2) & 0xffffff
        return (cond_nibble << 28) | 0x0a000000 | off

    # 1. IOAccelDevice sel 0 (get_config): iOS 6 returned 5 u32 scalars; iOS 7 expects 32B struct
    ioaccel_dev0_foff = peek_fix_foff + len(peek_fix_insns) * 4
    ioaccel_dev0_insns = [
        0xe5902084,  # 0:  ldr   r2, [r0, #0x84]       (this->accelerator)
        0xe3a03000,  # 1:  mov   r3, #0
        0xe592c21c,  # 2:  ldr   r12, [r2, #0x21c]
        0xe6ffc07c,  # 3:  uxth  r12, r12
        0xe581c000,  # 4:  str   r12, [r1, #0x00]      (config0)
        0xe592c224,  # 5:  ldr   r12, [r2, #0x224]
        0xe581c004,  # 6:  str   r12, [r1, #0x04]      (config1)
        0xe592c22c,  # 7:  ldr   r12, [r2, #0x22c]
        0xe581c008,  # 8:  str   r12, [r1, #0x08]      (config2 lo)
        0xe581300c,  # 9:  str   r3, [r1, #0x0c]       (config2 hi = 0)
        0xe581c010,  # 10: str   r12, [r1, #0x10]      (config3 lo)
        0xe5813014,  # 11: str   r3, [r1, #0x14]       (config3 hi = 0)
        0xe592c0a0,  # 12: ldr   r12, [r2, #0xa0]
        0xe581c018,  # 13: str   r12, [r1, #0x18]      (config4)
        0xe581301c,  # 14: str   r3, [r1, #0x1c]       (pad = 0)
        0xe3a00000,  # 15: mov   r0, #0                (kIOReturnSuccess)
        0xe12fff1e,  # 16: bx    lr
    ]

    # 2. IOAccelSharedUserClient sel 4 (create_allocation_identifier_set): unsupported stub
    ioaccel_unsup_foff = ioaccel_dev0_foff + len(ioaccel_dev0_insns) * 4
    ioaccel_unsup_insns = [
        0xe30002c7,  # 0: movw r0, #0x2c7
        0xe34e0000,  # 1: movt r0, #0xe000  (kIOReturnUnsupported)
        0xe12fff1e,  # 2: bx   lr
    ]

    # 3. IOAccelSharedUserClient iOS 7 sel 0 (new_resource) -> orig iOS 6 sel 1 (0x807098dd, rel 0x7088dc)
    # Expands 24B+priv return struct to 32B+priv by shifting right by 8B and zeroing [0..7] (gpu_va=0).
    ioaccel_newres_foff = ioaccel_unsup_foff + len(ioaccel_unsup_insns) * 4
    ioaccel_newres_insns = [
        0xe92d4070,  # 0:  push  {r4, r5, r6, lr}
        0xe1a04000,  # 1:  mov   r4, r0                (this)
        0xe1a05002,  # 2:  mov   r5, r2                (structOut)
        0xe59d6010,  # 3:  ldr   r6, [sp, #16]         (structOutSizePtr)
        0xe24dd008,  # 4:  sub   sp, sp, #8
        0xe58d6000,  # 5:  str   r6, [sp, #0]
    ]
    ioaccel_newres_insns.append(struct.unpack('<I', arm_blx_thumb(ioaccel_newres_foff + len(ioaccel_newres_insns) * 4, 0x7088dc))[0])  # 6: blx orig new_resource
    ioaccel_newres_insns += [
        0xe28dd008,  # 7:  add   sp, sp, #8
        0xe3500000,  # 8:  cmp   r0, #0
        0,           # 9:  bne   done (patched below)
        0xe5941084,  # 10: ldr   r1, [r4, #0x84]       (this->dev)
        0xe5911260,  # 11: ldr   r1, [r1, #0x260]      (priv_size)
        0xe2811018,  # 12: add   r1, r1, #24           (24 + priv_size)
        # loop (idx 13):
        0xe2511001,  # 13: subs  r1, r1, #1
        0xe7d52001,  # 14: ldrb  r2, [r5, r1]
        0xe2813008,  # 15: add   r3, r1, #8
        0xe7c52003,  # 16: strb  r2, [r5, r3]
        0,           # 17: bgt   loop (patched below)
        0xe3a02000,  # 18: mov   r2, #0
        0xe5852000,  # 19: str   r2, [r5, #0]          (gpu_va lo = 0)
        0xe5852004,  # 20: str   r2, [r5, #4]          (gpu_va hi = 0)
        # done (idx 21):
        0xe8bd8070,  # 21: pop   {r4, r5, r6, pc}
    ]
    ioaccel_newres_insns[9]  = arm_b_cond(0x1, 9, 21)   # bne done
    ioaccel_newres_insns[17] = arm_b_cond(0xc, 17, 13)  # bgt loop

    # 4. IOAccelContext sel 2 (submit_data_buffers) -> orig 0x8070b765 (rel 0x70a764)
    # Accepts 0x88B input struct; expands count x 40B entries to count x 48B (inserting gpu_va=0 at +0x10)
    # and shifts count x priv_size private data backward by 8*count bytes; updates *outSizePtr.
    ioaccel_submit_foff = ioaccel_newres_foff + len(ioaccel_newres_insns) * 4
    ioaccel_submit_insns = [
        0xe92d41f0,  # 0:  push  {r4, r5, r6, r7, r8, lr}
        0xe1a04000,  # 1:  mov   r4, r0                (this)
        0xe1a05002,  # 2:  mov   r5, r2                (structOut)
        0xe59d6018,  # 3:  ldr   r6, [sp, #24]         (structOutSizePtr)
        0xe24dd008,  # 4:  sub   sp, sp, #8
        0xe58d6000,  # 5:  str   r6, [sp, #0]
    ]
    ioaccel_submit_insns.append(struct.unpack('<I', arm_blx_thumb(ioaccel_submit_foff + len(ioaccel_submit_insns) * 4, 0x70a764))[0])  # 6: blx orig submit
    ioaccel_submit_insns += [
        0xe28dd008,  # 7:  add   sp, sp, #8
        0xe3500000,  # 8:  cmp   r0, #0
        0,           # 9:  bne   done (patched)
        0xe5957000,  # 10: ldr   r7, [r5, #0]          (count)
        0xe3570000,  # 11: cmp   r7, #0
        0,           # 12: beq   done (patched)
        0xe5948088,  # 13: ldr   r8, [r4, #0x88]       (this->dev)
        0xe5988260,  # 14: ldr   r8, [r8, #0x260]      (priv_size)
        0xe0010897,  # 15: mul   r1, r7, r8            (nbytes = count * priv_size)
        0xe3510000,  # 16: cmp   r1, #0
        0,           # 17: beq   skip_priv (patched)
        0xe3a02028,  # 18: mov   r2, #40
        0xe0225297,  # 19: mla   r2, r7, r2, r5        (out + count*40)
        0xe2822010,  # 20: add   r2, r2, #16           (src_priv)
        0xe3a03030,  # 21: mov   r3, #48
        0xe0235397,  # 22: mla   r3, r7, r3, r5        (out + count*48)
        0xe2833010,  # 23: add   r3, r3, #16           (dst_priv)
        # priv_loop (idx 24):
        0xe2511001,  # 24: subs  r1, r1, #1
        0xe7d2c001,  # 25: ldrb  r12, [r2, r1]
        0xe7c3c001,  # 26: strb  r12, [r3, r1]
        0,           # 27: bgt   priv_loop (patched)
        # skip_priv (idx 28):
        0xe1a01007,  # 28: mov   r1, r7                (i = count)
        0xe3a02028,  # 29: mov   r2, #40
        0xe0225297,  # 30: mla   r2, r7, r2, r5
        0xe2822010,  # 31: add   r2, r2, #16           (src = out + 16 + count*40)
        0xe3a03030,  # 32: mov   r3, #48
        0xe0235397,  # 33: mla   r3, r7, r3, r5
        0xe2833010,  # 34: add   r3, r3, #16           (dst = out + 16 + count*48)
        # ent_loop (idx 35):
        0xe2422028,  # 35: sub   r2, r2, #40
        0xe2433030,  # 36: sub   r3, r3, #48
        0xe592c024,  # 37: ldr   r12, [r2, #0x24]
        0xe583c02c,  # 38: str   r12, [r3, #0x2c]
        0xe592c020,  # 39: ldr   r12, [r2, #0x20]
        0xe583c028,  # 40: str   r12, [r3, #0x28]
        0xe592c01c,  # 41: ldr   r12, [r2, #0x1c]
        0xe583c024,  # 42: str   r12, [r3, #0x24]
        0xe592c018,  # 43: ldr   r12, [r2, #0x18]
        0xe583c020,  # 44: str   r12, [r3, #0x20]
        0xe592c014,  # 45: ldr   r12, [r2, #0x14]
        0xe583c01c,  # 46: str   r12, [r3, #0x1c]
        0xe592c010,  # 47: ldr   r12, [r2, #0x10]
        0xe583c018,  # 48: str   r12, [r3, #0x18]
        0xe3a0c000,  # 49: mov   r12, #0
        0xe583c014,  # 50: str   r12, [r3, #0x14]      (gpu_va hi = 0)
        0xe583c010,  # 51: str   r12, [r3, #0x10]      (gpu_va lo = 0)
        0xe592c00c,  # 52: ldr   r12, [r2, #0x0c]
        0xe583c00c,  # 53: str   r12, [r3, #0x0c]
        0xe592c008,  # 54: ldr   r12, [r2, #0x08]
        0xe583c008,  # 55: str   r12, [r3, #0x08]
        0xe592c004,  # 56: ldr   r12, [r2, #0x04]
        0xe583c004,  # 57: str   r12, [r3, #0x04]
        0xe592c000,  # 58: ldr   r12, [r2, #0x00]
        0xe583c000,  # 59: str   r12, [r3, #0x00]
        0xe2511001,  # 60: subs  r1, r1, #1
        0,           # 61: bgt   ent_loop (patched)
        # Update *outSizePtr = 16 + count * (48 + priv_size)
        0xe2881030,  # 62: add   r1, r8, #48
        0xe0010197,  # 63: mul   r1, r7, r1
        0xe2811010,  # 64: add   r1, r1, #16
        0xe5861000,  # 65: str   r1, [r6, #0]
        # done (idx 66):
        0xe8bd81f0,  # 66: pop   {r4, r5, r6, r7, r8, pc}
    ]
    ioaccel_submit_insns[9]  = arm_b_cond(0x1, 9, 66)   # bne done
    ioaccel_submit_insns[12] = arm_b_cond(0x0, 12, 66)  # beq done
    ioaccel_submit_insns[17] = arm_b_cond(0x0, 17, 28)  # beq skip_priv
    ioaccel_submit_insns[27] = arm_b_cond(0xc, 27, 24)  # bgt priv_loop
    ioaccel_submit_insns[61] = arm_b_cond(0xc, 61, 35)  # bgt ent_loop

    # 5. IOAccelContext sel 3 (get_data_buffer) -> orig 0x8070ba81 (rel 0x70aa80)
    # Expands 40B+priv to 48B+priv (inserts gpu_va=0 at +0x10) and updates *outSizePtr = 48 + priv_size.
    ioaccel_getdb_foff = ioaccel_submit_foff + len(ioaccel_submit_insns) * 4
    ioaccel_getdb_insns = [
        0xe92d4070,  # 0:  push  {r4, r5, r6, lr}
        0xe1a04000,  # 1:  mov   r4, r0                (this)
        0xe1a05002,  # 2:  mov   r5, r2                (structOut)
        0xe59d6010,  # 3:  ldr   r6, [sp, #16]         (structOutSizePtr)
        0xe24dd008,  # 4:  sub   sp, sp, #8
        0xe58d6000,  # 5:  str   r6, [sp, #0]
    ]
    ioaccel_getdb_insns.append(struct.unpack('<I', arm_blx_thumb(ioaccel_getdb_foff + len(ioaccel_getdb_insns) * 4, 0x70aa80))[0])  # 6: blx orig get_data_buffer
    ioaccel_getdb_insns += [
        0xe28dd008,  # 7:  add   sp, sp, #8
        0xe3500000,  # 8:  cmp   r0, #0
        0,           # 9:  bne   done (patched)
        0xe5941088,  # 10: ldr   r1, [r4, #0x88]       (this->dev)
        0xe5911260,  # 11: ldr   r1, [r1, #0x260]      (priv_size)
        0xe2812030,  # 12: add   r2, r1, #48
        0xe5862000,  # 13: str   r2, [r6, #0]          (*outSizePtr = 48 + priv_size)
        0xe3510000,  # 14: cmp   r1, #0
        0,           # 15: beq   skip_priv (patched)
        0xe2852028,  # 16: add   r2, r5, #40           (src_priv)
        0xe2853030,  # 17: add   r3, r5, #48           (dst_priv)
        # priv_loop (idx 18):
        0xe2511001,  # 18: subs  r1, r1, #1
        0xe7d2c001,  # 19: ldrb  r12, [r2, r1]
        0xe7c3c001,  # 20: strb  r12, [r3, r1]
        0,           # 21: bgt   priv_loop (patched)
        # skip_priv (idx 22):
        0xe595c024,  # 22: ldr   r12, [r5, #0x24]
        0xe585c02c,  # 23: str   r12, [r5, #0x2c]
        0xe595c020,  # 24: ldr   r12, [r5, #0x20]
        0xe585c028,  # 25: str   r12, [r5, #0x28]
        0xe595c01c,  # 26: ldr   r12, [r5, #0x1c]
        0xe585c024,  # 27: str   r12, [r5, #0x24]
        0xe595c018,  # 28: ldr   r12, [r5, #0x18]
        0xe585c020,  # 29: str   r12, [r5, #0x20]
        0xe595c014,  # 30: ldr   r12, [r5, #0x14]
        0xe585c01c,  # 31: str   r12, [r5, #0x1c]
        0xe595c010,  # 32: ldr   r12, [r5, #0x10]
        0xe585c018,  # 33: str   r12, [r5, #0x18]
        0xe3a0c000,  # 34: mov   r12, #0
        0xe585c014,  # 35: str   r12, [r5, #0x14]      (gpu_va hi = 0)
        0xe585c010,  # 36: str   r12, [r5, #0x10]      (gpu_va lo = 0)
        # done (idx 37):
        0xe8bd8070,  # 37: pop   {r4, r5, r6, pc}
    ]
    ioaccel_getdb_insns[9]  = arm_b_cond(0x1, 9, 37)   # bne done
    ioaccel_getdb_insns[15] = arm_b_cond(0x0, 15, 22)  # beq skip_priv
    ioaccel_getdb_insns[21] = arm_b_cond(0xc, 21, 18)  # bgt priv_loop

    # 6. IMGSGXSharedUserClient::getTargetAndMethodForIndex (vtable 0x99c97c):
    # iOS 6 uses selectors 5..9 for SGX535 custom methods; iOS 7 IMGSGX535GLDriver uses 0x100..0x104!
    imsgx_getm_foff = ioaccel_getdb_foff + len(ioaccel_getdb_insns) * 4
    imsgx_getm_insns = [
        0xe5810000,  # 0:  str   r0, [r1, #0]          (*target = this)
        0xe2423c01,  # 1:  sub   r3, r2, #0x100        (r3 = index - 256)
        0xe3530004,  # 2:  cmp   r3, #4
        0x8a000003,  # 3:  bhi   fallthrough (idx 8)
        0xe5900094,  # 4:  ldr   r0, [r0, #148]        (this->sgx_methods)
        0xe0833083,  # 5:  add   r3, r3, r3, lsl #1    (idx * 3)
        0xe0800183,  # 6:  add   r0, r0, r3, lsl #3    (&sgx_methods[idx])
        0xe12fff1e,  # 7:  bx    lr
        # fallthrough (idx 8): call IOAccelSharedUserClient::getTargetAndMethodForIndex (0x80709ed9, rel 0x708ed8)
        0xe92d4010,  # 8:  push  {r4, lr}
    ]
    imsgx_getm_insns.append(struct.unpack('<I', arm_blx_thumb(imsgx_getm_foff + len(imsgx_getm_insns) * 4, 0x708ed8))[0])  # 9
    imsgx_getm_insns.append(0xe8bd8010)  # 10: pop {r4, pc}

    cave2_end = imsgx_getm_foff + len(imsgx_getm_insns) * 4
    assert cave2_end <= fmt_sb_foff, f"cave2 overflow into fmt_sb_foff: {hex(cave2_end)} > {hex(fmt_sb_foff)}"

    # 7. IMGSGXSharedUserClient sel 0x100 (createRenderTarget): iOS 7 sends 0x90B; iOS 6 expects 0x9cB!
    # Placed at 0x2b5f9c..0x2b6000 (25 insns = 100B, right after s_sb at 0x2b5f80..0x2b5f99, in __TEXT!).
    imsgx_rt0_foff = 0x2b5f9c
    imsgx_rt0_insns = [
        0xe92d4070,  # 0:  push  {r4, r5, r6, lr}
        0xe59d6010,  # 1:  ldr   r6, [sp, #16]         (outSizePtr)
        0xe24dd0a8,  # 2:  sub   sp, sp, #0xa8         (168B: [sp]=outSizePtr, sp+8=buf6[0..0x9b])
        0xe58d6000,  # 3:  str   r6, [sp, #0]
        0xe28d6008,  # 4:  add   r6, sp, #8            (buf6)
        0xe3a04010,  # 5:  mov   r4, #16
        # cp1 (idx 6): copy in7[0..0x0f] -> buf6[0..0x0f]; exits with r4 == 0!
        0xe2544004,  # 6:  subs  r4, r4, #4
        0xe7915004,  # 7:  ldr   r5, [r1, r4]
        0xe7865004,  # 8:  str   r5, [r6, r4]
        0x1afffffb,  # 9:  bne   cp1
        # zero buf6[0x10..0x1b] (12B) using r4 == 0
        0xe5864010,  # 10: str   r4, [r6, #0x10]
        0xe5864014,  # 11: str   r4, [r6, #0x14]
        0xe5864018,  # 12: str   r4, [r6, #0x18]
        # cp2 (idx 16): copy in7[0x10..0x8f] (128B) -> buf6[0x1c..0x9b]
        0xe3a04080,  # 13: mov   r4, #128
        0xe2811010,  # 14: add   r1, r1, #16
        0xe286601c,  # 15: add   r6, r6, #28
        0xe2544004,  # 16: subs  r4, r4, #4
        0xe7915004,  # 17: ldr   r5, [r1, r4]
        0xe7865004,  # 18: str   r5, [r6, r4]
        0x1afffffb,  # 19: bne   cp2
        # Call orig IMGSGXSharedUserClient [0] (0x809bbd91, rel 0x9bad90)
        0xe28d1008,  # 20: add   r1, sp, #8
        0xe3a0309c,  # 21: mov   r3, #0x9c
    ]
    imsgx_rt0_insns.append(struct.unpack('<I', arm_blx_thumb(imsgx_rt0_foff + len(imsgx_rt0_insns) * 4, 0x9bad90))[0])  # 22
    imsgx_rt0_insns += [
        0xe28dd0a8,  # 23: add   sp, sp, #0xa8
        0xe8bd8070,  # 24: pop   {r4, r5, r6, pc}
    ]
    assert fmt_sb_foff + len(s_sb) <= imsgx_rt0_foff, "s_sb overlaps imsgx_rt0!"
    assert imsgx_rt0_foff + len(imsgx_rt0_insns) * 4 <= 0x2b6000, "imsgx_rt0 overflows cave2!"
    f.seek(cave2)
    f.write(s_dabt + s_381 + s_mt + s_c24 + s_bads2 + s_mt2 + s_pkill + s_fork + s_wr + s_conn + s_smsg + s_mem
            + struct.pack(f'<{len(dabt_insns)}I', *dabt_insns)
            + struct.pack(f'<{len(ret381_insns)}I', *ret381_insns)
            + struct.pack(f'<{len(c24_insns)}I', *c24_insns)
            + struct.pack(f'<{len(guard41_insns)}I', *guard41_insns)
            + struct.pack(f'<{len(exec2_insns)}I', *exec2_insns)
            + struct.pack(f'<{len(exit2_insns)}I', *exit2_insns)
            + struct.pack(f'<{len(spawn2_insns)}I', *spawn2_insns)
            + struct.pack(f'<{len(pkill2_insns)}I', *pkill2_insns)
            + struct.pack(f'<{len(fork2_insns)}I', *fork2_insns)
            + struct.pack(f'<{len(write2_insns)}I', *write2_insns)
            + struct.pack(f'<{len(conn2_insns)}I', *conn2_insns)
            + struct.pack(f'<{len(smsg2_insns)}I', *smsg2_insns)
            + struct.pack(f'<{len(mem2_insns)}I', *mem2_insns)
            + struct.pack(f'<{len(stat2_insns)}I', *stat2_insns)
            + struct.pack(f'<{len(stat64_insns)}I', *stat64_insns)
            + struct.pack(f'<{len(bads2_insns)}I', *bads2_insns)
            + struct.pack(f'<{len(reboot2_insns)}I', *reboot2_insns)
            + struct.pack(f'<{len(ret0bsd_insns)}I', *ret0bsd_insns)
            + struct.pack(f'<{len(swap5_insns)}I', *swap5_insns)
            + struct.pack(f'<{len(sockopt105_insns)}I', *sockopt105_insns)
            + struct.pack(f'<{len(peek_fix_insns)}I', *peek_fix_insns)
            + struct.pack(f'<{len(ioaccel_dev0_insns)}I', *ioaccel_dev0_insns)
            + struct.pack(f'<{len(ioaccel_unsup_insns)}I', *ioaccel_unsup_insns)
            + struct.pack(f'<{len(ioaccel_newres_insns)}I', *ioaccel_newres_insns)
            + struct.pack(f'<{len(ioaccel_submit_insns)}I', *ioaccel_submit_insns)
            + struct.pack(f'<{len(ioaccel_getdb_insns)}I', *ioaccel_getdb_insns)
            + struct.pack(f'<{len(imsgx_getm_insns)}I', *imsgx_getm_insns))
    f.seek(fmt_sb_foff)
    f.write(s_sb)
    f.seek(imsgx_rt0_foff)
    f.write(struct.pack(f'<{len(imsgx_rt0_insns)}I', *imsgx_rt0_insns))

    # (D) IMGSGXSharedUserClient vtable +0x374 (0x99c97c) -> imsgx_getm_foff (0x100..0x104)
    #     sgx_methods[0] (0x99c9e0) -> imsgx_rt0_foff (inSize 0x9c -> 0x90)
    #     and IMGSGXGLContext sel 2 override (0x99c490) -> ioaccel_submit_foff (inSize 0x68 -> 0x88, flags=19)!
    f.seek(0x99c97c)
    assert struct.unpack('<I', f.read(4))[0] == 0x809bc0d5, "Unexpected IMGSGXSharedUserClient::getTargetAndMethodForIndex"
    f.seek(0x99c97c)
    f.write(struct.pack('<I', 0x80001000 + imsgx_getm_foff))
    f.seek(0x99c9e0)
    assert struct.unpack('<6I', f.read(24)) == (0, 0x809bbd91, 0, 3, 0x9c, 0x4), "Unexpected IMGSGXSharedUserClient [0]"
    f.seek(0x99c9e0)
    f.write(struct.pack('<6I', 0, 0x80001000 + imsgx_rt0_foff, 0, 3, 0x90, 0x4))
    f.seek(0x99c490)
    assert struct.unpack('<6I', f.read(24)) == (0, 0x8070b765, 0, 19, 0x68, 0xffffffff), "Unexpected IMGSGXGLContext sel 2 override"
    f.seek(0x99c490)
    f.write(struct.pack('<6I', 0, 0x80001000 + ioaccel_submit_foff, 0, 19, 0x88, 0xffffffff))

    # Patch IOAcceleratorFamily UserClient method tables for iOS 7.1.2 ABI:
    # (A) IOAccelDevice Table 2 (0x6d1450) sel 0: ScalarO(5) -> StructO(0x20) via ioaccel_dev0_foff
    f.seek(0x6d1450)
    assert struct.unpack('<6I', f.read(24)) == (0, 0x8070aced, 0, 0, 0, 5), "Unexpected IOAccelDevice sel 0"
    f.seek(0x6d1450)
    f.write(struct.pack('<6I', 0, 0x80001000 + ioaccel_dev0_foff, 0, 2, 0, 0x20))

    # (B) IOAccelSharedUserClient Table 1 (0x6d07b0): shift iOS 6 [1..4] -> iOS 7 [0..3], wrap sel 0 (new_resource)
    f.seek(0x6d07b0)
    orig_shared_tbl = f.read(120)
    assert struct.unpack_from('<I', orig_shared_tbl, 4)[0] == 0x80709815, "Unexpected IOAccelShared sel 0"
    assert struct.unpack_from('<I', orig_shared_tbl, 28)[0] == 0x807098dd, "Unexpected IOAccelShared sel 1"
    new_shared_tbl = (
        struct.pack('<6I', 0, 0x80001000 + ioaccel_newres_foff, 0, 3, 0xffffffff, 0xffffffff)
        + orig_shared_tbl[48:120]  # iOS 6 [2, 3, 4] -> iOS 7 [1, 2, 3]
        + struct.pack('<6I', 0, 0x80001000 + ioaccel_unsup_foff, 0, 2, 1, 0xffffffff)  # sel 4 stub
    )
    f.seek(0x6d07b0)
    f.write(new_shared_tbl)

    # (C) IOAccelContext Table 3 (0x6d1920):
    #     sel 2 (submit_data_buffers): inSize 0x68 -> 0x88, func -> ioaccel_submit_foff
    #     sel 3 (get_data_buffer): func -> ioaccel_getdb_foff
    f.seek(0x6d1950)
    assert struct.unpack('<6I', f.read(24)) == (0, 0x8070b765, 0, 3, 0x68, 0xffffffff), "Unexpected IOAccelContext sel 2"
    f.seek(0x6d1950)
    f.write(struct.pack('<6I', 0, 0x80001000 + ioaccel_submit_foff, 0, 3, 0x88, 0xffffffff))
    f.seek(0x6d1968)
    assert struct.unpack('<6I', f.read(24)) == (0, 0x8070ba81, 0, 3, 0x8, 0xffffffff), "Unexpected IOAccelContext sel 3"
    f.seek(0x6d1968)
    f.write(struct.pack('<6I', 0, 0x80001000 + ioaccel_getdb_foff, 0, 3, 0x8, 0xffffffff))

    # Hook ipc_kobject_server MIG_BAD_ID at 0x19524 -> blx peek_fix_foff; nop; nop
    def thumb_blx_arm(src_foff, dst_foff):
        assert (dst_foff & 3) == 0
        pc_aligned = (src_foff + 4) & ~3
        delta = dst_foff - pc_aligned
        assert -0x1000000 <= delta <= 0xffffff, f"Thumb BLX out of range: {delta}"
        S = (delta >> 24) & 1
        I1 = (delta >> 23) & 1
        I2 = (delta >> 22) & 1
        J1 = (~(I1 ^ S)) & 1
        J2 = (~(I2 ^ S)) & 1
        imm10H = (delta >> 12) & 0x3ff
        imm10L = (delta >> 2) & 0x3ff
        hw1 = 0xf000 | (S << 10) | imm10H
        hw2 = 0xc000 | (J1 << 13) | (J2 << 11) | (imm10L << 1)
        return struct.pack('<2H', hw1, hw2)

    f.seek(0x19524)
    assert f.read(8) == b'\x68\x69\x6f\xf4\x97\x71\x01\x62', "Unexpected bytes at 0x19524"
    f.seek(0x19524)
    f.write(thumb_blx_arm(0x19524, peek_fix_foff) + b'\x00\xbf\x00\xbf')

    # Hook IOMobileFramebufferUserClient sMethods[5] (SwapEnd) -> swap5_v2_foff (at 0xb00, copies ALL fields including +0x40..+0x87 & +0xd4!)
    swap5_v2_foff = 0xb00
    swap5_v2_insns = [
        0xe3520f4e,  # 0:  cmp  r2, #0x138 (0x4e << 2)
        0x0a000002,  # 1:  beq  do_xlate (idx 5)
        0xe92d4010,  # 2:  push {r4, lr}
    ]
    swap5_v2_insns.append(struct.unpack('<I', arm_blx_thumb(swap5_v2_foff + len(swap5_v2_insns) * 4, 0x6cf600))[0])  # 3: blx orig sel 5
    swap5_v2_insns += [
        0xe8bd8010,  # 4:  pop  {r4, pc}
        # do_xlate (idx 5):
        0xe92d4070,  # 5:  push {r4, r5, r6, lr}
        0xe24ddf38,  # 6:  sub  sp, sp, #0xe0 (224B, 8-byte aligned)
        0xe1a04000,  # 7:  mov  r4, r0 (userClient)
        0xe1a05001,  # 8:  mov  r5, r1 (tx7)
        # Zero sp[0..0xd7]
        0xe3a01000,  # 9:  mov  r1, #0
        0xe3a02f36,  # 10: mov  r2, #0xd8
        0xe2522004,  # 11: subs r2, r2, #4
        0xe78d1002,  # 12: str  r1, [sp, r2]
        0x1afffffc,  # 13: bne  zero_loop
        # Copy tx7[0x18..0x27] (16B: swapID + surfaceID[0..2]) -> sp[0x00..0x0f]
        0xe2850018,  # 14: add  r0, r5, #0x18
        0xe1a0100d,  # 15: mov  r1, sp
        0xe3a02010,  # 16: mov  r2, #16
        0xe2522004,  # 17: subs r2, r2, #4
        0xe7903002,  # 18: ldr  r3, [r0, r2]
        0xe7813002,  # 19: str  r3, [r1, r2]
        0x1afffffb,  # 20: bne  cp1
        # Copy tx7[0x2c..0x5b] (48B: srcRect[0..2]) -> sp[0x10..0x3f]
        0xe285002c,  # 21: add  r0, r5, #0x2c
        0xe28d1010,  # 22: add  r1, sp, #0x10
        0xe3a02030,  # 23: mov  r2, #48
        0xe2522004,  # 24: subs r2, r2, #4
        0xe7903002,  # 25: ldr  r3, [r0, r2]
        0xe7813002,  # 26: str  r3, [r1, r2]
        0x1afffffb,  # 27: bne  cp2
        # Copy tx7[0x6c..0x9b] (48B: dstRect[0..2]) -> sp[0x40..0x6f]
        0xe285006c,  # 28: add  r0, r5, #0x6c
        0xe28d1040,  # 29: add  r1, sp, #0x40
        0xe3a02030,  # 30: mov  r2, #48
        0xe2522004,  # 31: subs r2, r2, #4
        0xe7903002,  # 32: ldr  r3, [r0, r2]
        0xe7813002,  # 33: str  r3, [r1, r2]
        0x1afffffb,  # 34: bne  cp3
        # Copy tx7[0xac..0xb7] (12B: mode[0..2]=1) -> sp[0x70..0x7b]
        0xe59500ac,  # 35: ldr  r0, [r5, #0xac]
        0xe58d0070,  # 36: str  r0, [sp, #0x70]
        0xe59500b0,  # 37: ldr  r0, [r5, #0xb0]
        0xe58d0074,  # 38: str  r0, [sp, #0x74]
        0xe59500b4,  # 39: ldr  r0, [r5, #0xb4]
        0xe58d0078,  # 40: str  r0, [sp, #0x78]
        # Copy tx7[0xbc..0xc7] (12B: float[0..2]) -> sp[0x7c..0x87]
        0xe59500bc,  # 41: ldr  r0, [r5, #0xbc]
        0xe58d007c,  # 42: str  r0, [sp, #0x7c]
        0xe59500c0,  # 43: ldr  r0, [r5, #0xc0]
        0xe58d0080,  # 44: str  r0, [sp, #0x80]
        0xe59500c4,  # 45: ldr  r0, [r5, #0xc4]
        0xe58d0084,  # 46: str  r0, [sp, #0x84]
        # Copy tx7[0xcc..0xfb] (48B: fixedRect[0..2]) -> sp[0x88..0xb7]
        0xe28500cc,  # 47: add  r0, r5, #0xcc
        0xe28d1088,  # 48: add  r1, sp, #0x88
        0xe3a02030,  # 49: mov  r2, #48
        0xe2522004,  # 50: subs r2, r2, #4
        0xe7903002,  # 51: ldr  r3, [r0, r2]
        0xe7813002,  # 52: str  r3, [r1, r2]
        0x1afffffb,  # 53: bne  cp4
        # Copy layerMask (& 7), flags, timestamp (8B), layerFlags[0..2] (12B), bgColor (4B)
        0xe595010c,  # 54: ldr  r0, [r5, #0x10c]
        0xe2000007,  # 55: and  r0, r0, #7
        0xe58d00b8,  # 56: str  r0, [sp, #0xb8]
        0xe5950110,  # 57: ldr  r0, [r5, #0x110]
        0xe58d00bc,  # 58: str  r0, [sp, #0xbc]
        0xe5950114,  # 59: ldr  r0, [r5, #0x114]
        0xe58d00c0,  # 60: str  r0, [sp, #0xc0]
        0xe5950118,  # 61: ldr  r0, [r5, #0x118]
        0xe58d00c4,  # 62: str  r0, [sp, #0xc4]
        0xe595011c,  # 63: ldr  r0, [r5, #0x11c]
        0xe58d00c8,  # 64: str  r0, [sp, #0xc8]
        0xe5950120,  # 65: ldr  r0, [r5, #0x120]
        0xe58d00cc,  # 66: str  r0, [sp, #0xcc]
        0xe5950124,  # 67: ldr  r0, [r5, #0x124]
        0xe58d00d0,  # 68: str  r0, [sp, #0xd0]
        0xe595012c,  # 69: ldr  r0, [r5, #0x12c]
        0xe58d00d4,  # 70: str  r0, [sp, #0xd4]
        # Call orig sel 5 (PC-relative BLX -> 0x806d0600 + slide)(r4, sp, 0xd8)
        0xe1a00004,  # 71: mov  r0, r4
        0xe1a0100d,  # 72: mov  r1, sp
        0xe3a02f36,  # 73: mov  r2, #0xd8
    ]
    swap5_v2_insns.append(struct.unpack('<I', arm_blx_thumb(swap5_v2_foff + len(swap5_v2_insns) * 4, 0x6cf600))[0])  # 74: blx orig sel 5
    swap5_v2_insns += [
        0xe28ddf38,  # 75: add  sp, sp, #0xe0
        0xe8bd8070,  # 76: pop  {r4, r5, r6, pc}
    ]
    assert swap5_v2_foff + len(swap5_v2_insns) * 4 <= 0x1000, "swap5_v2 overflows __TEXT header!"
    f.seek(swap5_v2_foff)
    assert f.read(len(swap5_v2_insns) * 4) == b'\x00' * (len(swap5_v2_insns) * 4), "swap5_v2 cave not zero!"
    f.seek(swap5_v2_foff)
    f.write(struct.pack(f'<{len(swap5_v2_insns)}I', *swap5_v2_insns))

    f.seek(0x6975ac)
    assert struct.unpack('<I', f.read(4))[0] == 0x806d0601, "Unexpected IOMFB sMethods[5]"
    f.seek(0x6975ac)
    f.write(struct.pack('<I', 0x80001000 + swap5_v2_foff))

    # Hook sysent[1] (exit), [55] (reboot), [136] (mkdir), [244] (posix_spawn), [328] (__pthread_kill), [437] (ret0_bsd)
    for num, orig_vm, new_foff in [
        (1,   0x801d5ba1, exit2_foff),
        (55,  0x801e9349, reboot2_foff),
        (105, 0x8020bce9, sockopt105_foff),
        (136, 0x800b4d01, mem2_foff),
        (244, 0x801d4649, spawn2_foff),
        (328, 0x801e0b71, pkill2_foff),
        (437, 0x801ec81d, ret0bsd_foff),
    ]:
        fn_off = 0x2f10b8 + num * 24 + 4
        f.seek(fn_off)
        assert struct.unpack('<I', f.read(4))[0] == orig_vm, f"Unexpected sysent[{num}]"
        f.seek(fn_off)
        f.write(struct.pack('<I', 0x80001000 + new_foff))

    # (mach_trap_table[-31] left untouched now that id=512 is fixed!)

    # Point mach_trap_table[-24] to our fast ARM c24_foff, and [-41] to guard41_foff
    f.seek(mach_trap_table + 24 * 8 + 4)
    f.write(struct.pack('<I', 0x80001000 + c24_foff))
    f.seek(mach_trap_table + 41 * 8 + 4)
    f.write(struct.pack('<I', 0x80001000 + guard41_foff))

    # Hook EXC_BAD_ACCESS exception_triage at 0x8bef0
    f.seek(0x8bef0)
    assert f.read(4) == b'\x1f\x2e\xfe\xfa', "Unexpected instruction at 0x8bef0"
    f.seek(0x8bef0)
    f.write(arm_bl(0x8bef0, dabt_foff))

    # Hook sysent[381] (__mac_syscall) -> ret381_foff (properly zeros iOS 7.1.2 SYSCALL_CHECK 64-bit result_ptr!)
    sysent_381_fn = 0x2f10b8 + 381 * 24 + 4
    f.seek(sysent_381_fn)
    f.write(struct.pack('<I', 0x80001000 + ret381_foff))

    # [BADS]: Hook 0x833bc (BL unix_syscall), log ONLY missing iOS 7 BSD syscalls (>= 440)
    bads_foff = badm_foff + len(badm_insns) * 4
    bads_insns = [
        0xe92d500f,  # 0:  push  {r0, r1, r2, r3, r12, lr}
        0xe5901030,  # 1:  ldr   r1, [r0, #0x30] (state->r[12])
        0xe3510000,  # 2:  cmp   r1, #0
        0x05901000,  # 3:  ldreq r1, [r0, #0]    (indirect syscall #)
        0xe3510f6e,  # 4:  cmp   r1, #440 (0x1b8 = 0x6e << 2)
        0x3a000004,  # 5:  blo   skip (idx 11)
        0xe590203c,  # 6:  ldr   r2, [r0, #0x3c] (pc)
        0xe5903000,  # 7:  ldr   r3, [r0, #0x00] (r0 arg)
    ]
    bads_insns.append(arm_adr_back(0, bads_foff + len(bads_insns) * 4, fmt_bads_foff))                  # 8
    bads_insns.append(struct.unpack('<I', arm_blx_thumb(bads_foff + len(bads_insns) * 4, 0x1fa60))[0])  # 9
    bads_insns.append(0xe1a00000)                                                                        # 10: nop
    bads_insns.append(0xe8bd500f)                                                                        # 11: skip: pop {r0-r3, r12, lr}
    bads_insns.append(struct.unpack('<I', arm_b(bads_foff + len(bads_insns) * 4, 0x21e3e4))[0])          # 12: b unix_syscall

    end_foff = bads_foff + len(bads_insns) * 4
    assert end_foff <= 0x2d1000, f"Cave overflow: {hex(end_foff)}"

    f.seek(str_base)
    f.write(
        s_exec + s_bthr + s_m1 + s_m2 + s_badm + s_bads +
        struct.pack(f'<{len(exec_insns)}I', *exec_insns) +
        struct.pack(f'<{len(bthr_insns)}I', *bthr_insns) +
        struct.pack(f'<{len(mmsg_insns)}I', *mmsg_insns) +
        struct.pack(f'<{len(badm_insns)}I', *badm_insns) +
        struct.pack(f'<{len(bads_insns)}I', *bads_insns)
    )

    sysent = 0x2f10b8
    for num, orig_vm, new_foff in [
        (59,  0x801d5575, exec2_foff),
    ]:
        fn_off = sysent + num * 24 + 4
        f.seek(fn_off)
        assert struct.unpack('<I', f.read(4))[0] == orig_vm, f"Unexpected sysent[{num}]"
        f.seek(fn_off)
        f.write(struct.pack('<I', 0x80001000 + new_foff))

    # Disable per-call [M] mach_msg_trap spam (leave mach_trap_table[31] untouched!)
    # (keep [EXEC], [BTHR], [BADM], [BADS >= 440], [TRAP], [DABT])

    # Hook kern_invalid -> exception_triage at 0x8338c
    f.seek(0x8338c)
    assert f.read(4) == b'\xf8\x50\xfe\xfa', "Unexpected instruction at 0x8338c"
    f.seek(0x8338c)
    f.write(arm_bl(0x8338c, badm_foff))

    # Hook unix_syscall at 0x833bc -> bads2_foff (rewrites #443->#362 kqueue, logs >=444 only)
    f.seek(0x833bc)
    assert f.read(4) == b'\x08\x6c\x06\xeb', "Unexpected instruction at 0x833bc"
    f.seek(0x833bc)
    f.write(arm_bl(0x833bc, bads2_foff))

    # Rename AppleM2CLCD -> AppleCLCD (OSMetaClass + __PRELINK_INFO) so iOS 7.1.2 QuartzCore
    # CAWindowServer::_detectDisplays (IOServiceMatching("AppleCLCD")) finds the 3GS display!
    f.seek(0x95997c)
    assert f.read(12) == b'AppleM2CLCD\x00', "Unexpected AppleM2CLCD OSMetaClass string"
    f.seek(0x95997c)
    f.write(b'AppleCLCD\x00\x00\x00')

    old_xml = b'<key>AppleM2CLCD</key><dict><key>IOClass</key><string>AppleM2CLCD</string>'
    new_xml = b'<key>AppleCLCD</key><dict><key>IOClass</key><string>AppleCLCD</string>    '
    assert len(old_xml) == len(new_xml)
    f.seek(0xb2992f)
    assert f.read(len(old_xml)) == old_xml, "Unexpected AppleM2CLCD PRELINK_INFO XML"
    f.seek(0xb2992f)
    f.write(new_xml)

    # Patch proc_dirtycontrol (0x8021a5a4): return 0 instead of EINVAL (0x16) / EALREADY (0x25)
    # (iOS 7.1.2 liblaunch.dylib!_vproc_release asserts _proc_set_dirty == 0; returning error crashes imagent/accountsd)
    for dc_off, expected in ((0x21976a, b'\x16\x25'), (0x219788, b'\x25\x25'), (0x21979e, b'\x25\x25')):
        f.seek(dc_off)
        assert f.read(2) == expected, f"Unexpected proc_dirtycontrol bytes at {hex(dc_off)}"
        f.seek(dc_off)
        f.write(b'\x00\x25')  # movs r5, #0

    # Patch AppleKeyStoreUserClient::waitForKeybag (0x80afcc3c, foff=0xabbc3c):
    # Return immediately instead of sleeping forever when keybagd has no keybag (unblocks installd -> lsd -> backboardd -> SpringBoard!)
    f.seek(0xabbc3c)
    assert f.read(2) == b'\x90\xb5', "Unexpected AppleKeyStoreUserClient::waitForKeybag bytes"
    f.seek(0xabbc3c)
    f.write(b'\x70\x47')  # bx lr

    # Patch AppleKeyStore::get_device_state (0x80afb570, foff=0xaba570):
    # Return kIOReturnSuccess (0) with *out_state = 3 (kMobileKeyBagDisabled / unlocked, no passcode)
    f.seek(0xaba570)
    assert f.read(8) == b'\xb0\xb5\x02\xaf\x84\xb0\x14\x46', "Unexpected AppleKeyStore::get_device_state bytes"
    f.seek(0xaba570)
    f.write(b'\x03\x20\x10\x60\x00\x20\x70\x47')  # movs r0,#3; str r0,[r2,#0]; movs r0,#0; bx lr

    # Hook sysent[336] (proc_info) -> pi336_foff in executable __TEXT Mach-O header padding 0xa00..0x1000 (1536B free):
    # Note: 0x7b4c0 was _ResetHandlerData (zeroed at boot -> ARM andeq NOP sled into orig proc_info!).
    # Shim iOS 7 proc_pidinfo flavors 17 (PROC_PIDUNIQIDENTIFIERINFO, 64B) and
    # 18 (PROC_PIDT_BSDINFOWITHUNIQID, 192B) so launchd.real XPC domain setup succeeds!
    pi336_foff = 0xa00
    pi336_insns = [
        0xe5913000,  # 0:  ldr   r3, [r1, #0]       (uap->callnum)
        0xe3530002,  # 1:  cmp   r3, #2             (PROC_INFO_CALL_PIDINFO)
        0x1a000000,  # 2:  bne   orig               (patched below)
        0xe5913008,  # 3:  ldr   r3, [r1, #8]       (uap->flavor)
        0xe3530011,  # 4:  cmp   r3, #17            (PROC_PIDUNIQIDENTIFIERINFO)
        0x13530012,  # 5:  cmpne r3, #18            (PROC_PIDT_BSDINFOWITHUNIQID)
        0x1a000000,  # 6:  bne   orig               (patched below)
        0xe92d41f0,  # 7:  push  {r4, r5, r6, r7, r8, lr}
        0xe24dd0c0,  # 8:  sub   sp, sp, #192
        0xe1a04001,  # 9:  mov   r4, r1             (uap)
        0xe1a05002,  # 10: mov   r5, r2             (retval)
        0xe1a06003,  # 11: mov   r6, r3             (flavor)
        0xe1a0000d,  # 12: mov   r0, sp
        0xe3a01000,  # 13: mov   r1, #0
        0xe3a020c0,  # 14: mov   r2, #192
        # zloop (idx 15):
        0xe2522004,  # 15: subs  r2, r2, #4
        0xe7801002,  # 16: str   r1, [r0, r2]
        0x1afffffc,  # 17: bne   zloop (idx 15)
        0xe5947004,  # 18: ldr   r7, [r4, #4]       (uap->pid)
        0xe3048944,  # 19: movw  r8, #0x4944
        0xe3458052,  # 20: movt  r8, #0x5052        (0x50524944)
        0xe3560011,  # 21: cmp   r6, #17
        0x0a000004,  # 22: beq   fill17 (idx 28)
        # flavor 18 (192B: uuid@+0x30, uniqueid@+0x98):
        0xe58d7030,  # 23: str   r7, [sp, #0x30]
        0xe58d8034,  # 24: str   r8, [sp, #0x34]
        0xe58d7098,  # 25: str   r7, [sp, #0x98]
        0xe3a020c0,  # 26: mov   r2, #192
        0xea000003,  # 27: b     do_copyout (idx 32)
        # fill17 (idx 28, 64B: uuid@+0x00, uniqueid@+0x10):
        0xe58d7000,  # 28: str   r7, [sp, #0x00]
        0xe58d8004,  # 29: str   r8, [sp, #0x04]
        0xe58d7010,  # 30: str   r7, [sp, #0x10]
        0xe3a02040,  # 31: mov   r2, #64
        # do_copyout (idx 32):
        0xe5943018,  # 32: ldr   r3, [r4, #24]      (uap->buffersize)
        0xe1530002,  # 33: cmp   r3, r2
        0x33a0000c,  # 34: movlo r0, #12            (ENOMEM)
        0x3a000005,  # 35: blo   done (idx 42)
        0xe1a06002,  # 36: mov   r6, r2             (save size)
        0xe1a0000d,  # 37: mov   r0, sp             (kaddr)
        0xe5941014,  # 38: ldr   r1, [r4, #20]      (uaddr = uap->buffer)
    ]
    pi336_insns.append(struct.unpack('<I', arm_bl(pi336_foff + len(pi336_insns) * 4, 0x88110))[0])  # 39: bl copyout (ARM)
    pi336_insns += [
        0xe3500000,  # 40: cmp   r0, #0
        0x05856000,  # 41: streq r6, [r5, #0]       (*retval = size)
        # done (idx 42):
        0xe28dd0c0,  # 42: add   sp, sp, #192
        0xe8bd81f0,  # 43: pop   {r4, r5, r6, r7, r8, pc}
        # orig (idx 44):
        0xe92d4010,  # 44: push  {r4, lr}
    ]
    pi336_insns.append(struct.unpack('<I', arm_blx_thumb(pi336_foff + len(pi336_insns) * 4, 0x2188d0))[0])  # 45: blx orig proc_info
    pi336_insns.append(0xe8bd8010)  # 46: pop {r4, pc}
    # Patch bne orig branches (idx 2 and idx 6 -> idx 44)
    pi336_insns[2] = arm_b_cond(1, 2, 44)
    pi336_insns[6] = arm_b_cond(1, 6, 44)
    f.seek(pi336_foff)
    assert f.read(len(pi336_insns) * 4) == b'\x00' * (len(pi336_insns) * 4), "pi336 cave not zero!"
    f.seek(pi336_foff)
    f.write(struct.pack(f'<{len(pi336_insns)}I', *pi336_insns))
    sysent_336_fn = 0x2f10b8 + 336 * 24 + 4
    f.seek(sysent_336_fn)
    assert struct.unpack('<I', f.read(4))[0] == 0x802198d1, "Unexpected sysent[336]"
    f.seek(sysent_336_fn)
    f.write(struct.pack('<I', 0x80001000 + pi336_foff))

    # SGXGLContext::validate_data_buffer (0x809ba452, foff=0x979452):
    # Allow iOS 7.1.2 IMGSGX535GLDriver USSE shader opcodes to be copied instead of rejecting with context_error=-1!
    f.seek(0x979452)
    assert f.read(2) == b'\xe7\xd1', "Unexpected SGXGLContext::validate_data_buffer bne.n"
    f.seek(0x979452)
    f.write(b'\xe7\xe7')  # b.n 0x809ba424

    # IMGSGXGLContext::processHardwareCommand (0x809b9d3a, foff=0x978d3a) + validateRenderCommand (0x809b953e, foff=0x97853e):
    # iOS 7.1.2 IMGSGX535GLDriver sends 228B (0xe4 = 8B hdr + 220B cmdta) render commands; iOS 6.1.6 expects 232B (0xe8 = 8B + 224B)!
    # Layout diff: iOS 7.1.2 CMDTA omits a 4B kernel-written word at +0x7c, so iOS 7 [0x00..0x7b] -> iOS 6 [0x00..0x7b],
    # iOS 6 [0x7c] = 0, and iOS 7 [0x7c..0xdb] (96B) -> iOS 6 [0x80..0xdf] (96B)!
    f.seek(0x978d3a)
    assert f.read(2) == b'\xe8\x2a', "Unexpected processHardwareCommand cmp r2, #232"
    f.seek(0x978d3a)
    f.write(b'\xe4\x2a')  # cmp r2, #228

    f.seek(0x97853e)
    assert f.read(2) == b'\xe0\x22', "Unexpected validateRenderCommand movs r2, #224"
    f.seek(0x97853e)
    f.write(b'\xdc\x22')  # movs r2, #220

    # Place cmdta_fix (ARM) right after pi336 in executable __TEXT Mach-O header padding at 0xac0 (va 0x80001ac0)
    cmdta_fix_foff = 0xac0
    cmdta_fix_insns = [
        0xe3a0207c,  # 0:  mov   r2, #124           (0x7c bytes: src[0x00..0x7b] -> dst[0x00..0x7b])
        # loop1 (idx 1):
        0xe2522004,  # 1:  subs  r2, r2, #4
        0xe7913002,  # 2:  ldr   r3, [r1, r2]
        0xe7803002,  # 3:  str   r3, [r0, r2]
        0x1afffffb,  # 4:  bne   loop1
        0xe580207c,  # 5:  str   r2, [r0, #0x7c]    (dst[0x7c] = 0)
        0xe281107c,  # 6:  add   r1, r1, #0x7c      (src + 0x7c)
        0xe2800080,  # 7:  add   r0, r0, #0x80      (dst + 0x80)
        0xe3a02060,  # 8:  mov   r2, #96            (0x60 bytes: src[0x7c..0xdb] -> dst[0x80..0xdf])
        # loop2 (idx 9):
        0xe2522004,  # 9:  subs  r2, r2, #4
        0xe7913002,  # 10: ldr   r3, [r1, r2]
        0xe7803002,  # 11: str   r3, [r0, r2]
        0x1afffffb,  # 12: bne   loop2
        0xe12fff1e,  # 13: bx    lr
    ]
    assert pi336_foff + len(pi336_insns) * 4 <= cmdta_fix_foff, "pi336 overlaps cmdta_fix!"
    f.seek(cmdta_fix_foff)
    assert f.read(len(cmdta_fix_insns) * 4) == b'\x00' * (len(cmdta_fix_insns) * 4), "cmdta_fix cave not zero!"
    f.seek(cmdta_fix_foff)
    f.write(struct.pack(f'<{len(cmdta_fix_insns)}I', *cmdta_fix_insns))

    # Replace validateRenderCommand memcpy call at 0x809b954e (foff 0x97854e) with blx 0x80001ac0 (cross-segment VA!)
    f.seek(0x97854e)
    assert f.read(4) == b'\x08\xf0\xb5\xf8', "Unexpected validateRenderCommand bl memcpy bytes"
    f.seek(0x97854e)
    f.write(thumb_blx_arm(0x809b954e, 0x80001000 + cmdta_fix_foff))

    # IMGSGXGLContext::processHardwareCommand (0x809b9d98, foff=0x978d98):
    # iOS 7.1.2 IMGSGX535GLDriver (0x2c216728 -> 0x2c216f86 -> 0x2c217278) submits an aborted 0x8000 token with
    # payload[0] == 0 when flushing a full command buffer mid-draw; treat type == 0 as a clean NO-OP (cmd_type=0, return 1)!
    f.seek(0x978d98)
    assert f.read(10) == b'\x0d\x48\x1a\x46\x0d\x49\x78\x44\x79\x44', "Unexpected processHardwareCommand unknown-type block"
    f.seek(0x978d98)
    f.write(b'\x2b\xb9\x00\x20\x68\x62\x01\x20\xb0\xbd')  # cbnz r3, 0x809b9da6; movs r0,#0; str r0,[r5,#36]; movs r0,#1; pop {r4,r5,r7,pc}

    # Diagnostic tags on the other two context_error=-1 sites (processHardwareCommand -> -2, sideband 0x81xx -> -3)
    # so if gpusKillClient still fires, its crash offset (+0x18a6/-1, +0x18b6/-2, +0x18c6/-3) identifies the exact site:
    f.seek(0x978e2e)
    assert f.read(4) == b'\x4f\xf0\xff\x30', "Unexpected processHardwareCommand -1"
    f.seek(0x978e2e)
    f.write(b'\x6f\xf0\x01\x00')  # mvn.w r0, #1 (-2)

    f.seek(0x978f80)
    assert f.read(4) == b'\x4f\xf0\xff\x30', "Unexpected sideband 0x81xx -1"
    f.seek(0x978f80)
    f.write(b'\x6f\xf0\x02\x00')  # mvn.w r0, #2 (-3)

    # Allow iOS 7 VM_FLAGS_RETURN_DATA_ADDR (0x00100000) in mach_vm_map/vm_map_64/mach_vm_remap/vm_remap!
    # CoreAnimation passes flags=0x33100001 -> iOS 6.1.6 rejected bit 0x00100000 with KERN_INVALID_ARGUMENT (4),
    # dropping every SpringBoard/Setup layer ("CoreAnimation: failed to map N bytes (4)")!
    for foff, orig_b, patch_b, name in [
        (0x6d062, b'\xc0\xf2\xf8\x03', b'\xc0\xf2\xe8\x03', 'mach_vm_map'),    # movt r3, #0x00f8 -> #0x00e8
        (0x6d0ce, b'\xc0\xf2\xf8\x06', b'\xc0\xf2\xe8\x06', 'vm_map_64'),      # movt r6, #0x00f8 -> #0x00e8
        (0x6d1b4, b'\xcf\xf6\xff\x73', b'\xc0\xf2\xef\x03', 'mach_vm_remap'),  # movt r3, #0xffff -> #0x00ef
        (0x6d22c, b'\xcf\xf6\xff\x76', b'\xc0\xf2\xef\x06', 'vm_remap'),       # movt r6, #0xffff -> #0x00ef
    ]:
        f.seek(foff)
        assert f.read(4) == orig_b, f"Unexpected {name} movt bytes"
        f.seek(foff)
        f.write(patch_b)

    # Actually honor VM_FLAGS_RETURN_DATA_ADDR (0x00100000) in vm_map_enter_mem_object (0x8004f112, foff 0x4e112):
    # When kr (r10) == 0 and (flags [r7, #8] & 0x00100000) != 0, add (total_offset [sp, #8] & 0xfff) to *addr!
    vm_retdata_foff = 0xc40
    vm_retdata_insns = [
        0xe59d1040,  # 0:  ldr  r1, [sp, #64]        (&addr)
        0xe59d0060,  # 1:  ldr  r0, [sp, #96]        (mapped page-aligned addr)
        0xe35a0000,  # 2:  cmp  r10, #0              (kr == KERN_SUCCESS?)
        0x1a000005,  # 3:  bne  store (idx 10)
        0xe5972008,  # 4:  ldr  r2, [r7, #8]         (flags)
        0xe3120601,  # 5:  tst  r2, #0x00100000      (VM_FLAGS_RETURN_DATA_ADDR?)
        0x0a000002,  # 6:  beq  store (idx 10)
        0xe59d2008,  # 7:  ldr  r2, [sp, #8]         (total_offset_lo)
        0xe1a02a02,  # 8:  lsl  r2, r2, #20          ((offset & 0xfff) << 20)
        0xe0800a22,  # 9:  add  r0, r0, r2, lsr #20  (addr += offset & 0xfff)
        # store (idx 10):
        0xe5810000,  # 10: str  r0, [r1, #0]
        0xe12fff1e,  # 11: bx   lr
    ]
    assert swap5_v2_foff + len(swap5_v2_insns) * 4 <= vm_retdata_foff, "swap5_v2 overlaps vm_retdata!"
    f.seek(vm_retdata_foff)
    assert f.read(len(vm_retdata_insns) * 4) == b'\x00' * (len(vm_retdata_insns) * 4), "vm_retdata cave not zero!"
    f.seek(vm_retdata_foff)
    f.write(struct.pack(f'<{len(vm_retdata_insns)}I', *vm_retdata_insns))

    f.seek(0x4e112)
    assert f.read(6) == b'\x10\x99\x18\x98\x08\x60', "Unexpected vm_map_enter_mem_object store bytes at 0x4e112"
    f.seek(0x4e112)
    f.write(thumb_blx_arm(0x4e112, vm_retdata_foff) + b'\x00\xbf')  # blx vm_retdata_fix; nop

    # IOAccelClientSharedRO iOS 6.1.6 (0x48B, client_id@+0x40) -> iOS 7.1.2 (0xa8B, client_id@+0xa0)!
    # iOS 7.1.2 IOAccelerator.framework reads client_id (resource_id) at clientSharedRO+0xa0 (IOAccelContextAddResource,
    # IOAccelResourceFinishEvent). With 0x48B slots, +0xa0 read two slots over into another resource's memory!
    # Fix: widen RO slot size 0x48 -> 0xa8 and mirror client_id (+0x40 -> +0xa0) & resource_type (+0x44 -> +0xa4).
    for foff, orig_b, patch_b, name in [
        (0x6c7ff4, b'\x48\x23', b'\xa8\x23', 'IOAccelClientSharedMachine::init movs r3, #72'),
        (0x6c6b68, b'\x48\x30', b'\xa8\x30', 'IOAccelDevice::allocateClientSharedRO adds r0, #72'),
        (0x6c6b80, b'\x00\xf1\x48\x02', b'\x00\xf1\xa8\x02', 'IOAccelDevice::freeClientSharedRO add.w r2, r0, #72'),
        (0x6c461c, b'\x48\x30', b'\xa8\x30', 'IOAccelResource::getClientSharedROPrivate addne r0, #72'),
    ]:
        f.seek(foff)
        assert f.read(len(orig_b)) == orig_b, f"Unexpected bytes at {name} ({hex(foff)})"
        f.seek(foff)
        f.write(patch_b)

    csro_fix_foff = 0xc70
    csro_fix_insns = [
        0xe594003c,  # 0: ldr  r0, [r4, #0x3c]     (resource->clientSharedRO)
        0xe59d1000,  # 1: ldr  r1, [sp, #0]        (client_id)
        0xe5801040,  # 2: str  r1, [r0, #0x40]     (for iOS 6 kernel)
        0xe58010a0,  # 3: str  r1, [r0, #0xa0]     (for iOS 7 userspace)
        0xe5901044,  # 4: ldr  r1, [r0, #0x44]     (resource_type)
        0xe58010a4,  # 5: str  r1, [r0, #0xa4]     (for iOS 7 userspace)
        0xe12fff1e,  # 6: bx   lr
    ]
    assert vm_retdata_foff + len(vm_retdata_insns) * 4 <= csro_fix_foff, "vm_retdata overlaps csro_fix!"
    f.seek(csro_fix_foff)
    assert f.read(len(csro_fix_insns) * 4) == b'\x00' * (len(csro_fix_insns) * 4), "csro_fix cave not zero!"
    f.seek(csro_fix_foff)
    f.write(struct.pack(f'<{len(csro_fix_insns)}I', *csro_fix_insns))

    # Hook IOAccelResource::initClientSharedRO store at 0x80704d14 (foff 0x6c3d14)
    f.seek(0x6c3d14)
    assert f.read(6) == b'\xe0\x6b\x00\x99\x01\x64', "Unexpected IOAccelResource client_id store bytes at 0x6c3d14"
    f.seek(0x6c3d14)
    f.write(thumb_blx_arm(0x80704d14, 0x80001000 + csro_fix_foff) + b'\x00\xbf')  # blx csro_fix; nop

    # Honor VM_FLAGS_RETURN_DATA_ADDR (0x00100000) in vm_map_remap (0x80057d1a, foff 0x56d1a)
    remap_retdata_foff = 0xc90
    remap_retdata_insns = [
        0xe1a00006,  # 0:  mov  r0, r6                (kr)
        0xe3560000,  # 1:  cmp  r6, #0                (KERN_SUCCESS?)
        0x1a000008,  # 2:  bne  done (idx 12)
        0xe5972008,  # 3:  ldr  r2, [r7, #8]          (flags)
        0xe3120601,  # 4:  tst  r2, #0x00100000       (VM_FLAGS_RETURN_DATA_ADDR?)
        0x0a000005,  # 5:  beq  done (idx 12)
        0xe59d101c,  # 6:  ldr  r1, [sp, #28]         (&target_address)
        0xe5913000,  # 7:  ldr  r3, [r1, #0]          (*target_address)
        0xe5972010,  # 8:  ldr  r2, [r7, #16]         (memory_address)
        0xe1a02a02,  # 9:  lsl  r2, r2, #20
        0xe0833a22,  # 10: add  r3, r3, r2, lsr #20   (*target_address += memory_address & 0xfff)
        0xe5813000,  # 11: str  r3, [r1, #0]
        # done (idx 12):
        0xe28dd0a8,  # 12: add  sp, sp, #168
        0xe12fff1e,  # 13: bx   lr
    ]
    assert csro_fix_foff + len(csro_fix_insns) * 4 <= remap_retdata_foff, "csro_fix overlaps remap_retdata!"
    f.seek(remap_retdata_foff)
    assert f.read(len(remap_retdata_insns) * 4) == b'\x00' * (len(remap_retdata_insns) * 4), "remap_retdata cave not zero!"
    f.seek(remap_retdata_foff)
    f.write(struct.pack(f'<{len(remap_retdata_insns)}I', *remap_retdata_insns))

    f.seek(0x56d1a)
    assert f.read(4) == b'\x30\x46\x2a\xb0', "Unexpected vm_map_remap return bytes at 0x56d1a"
    f.seek(0x56d1a)
    f.write(thumb_blx_arm(0x56d1a, remap_retdata_foff))

    # Force linear IOSurfaces on 3GS (AppleM2CLCD only supports linear scanout; iOS 7 QuartzCore still requests
    # IOSurfaceBufferTileMode which triggers SGX535 64x16 BIF tiling in IMGSGXResource::prepare -> 5x64px strips!):
    # 1) IOSurface::initWithProperties (0x809f312a, foff 0x9b212a): NOP strb.w r0, [r5, #0x16c]
    f.seek(0x9b212a)
    assert f.read(4) == b'\x85\xf8\x6c\x01', "Unexpected IOSurface::initWithProperties strb [r5, #0x16c]"
    f.seek(0x9b212a)
    f.write(b'\x00\xbf\x00\xbf')  # nop; nop
    # 2) IOSurface::setTiled (0x809f4d50, foff 0x9b3d50): skip setting [r0, #0x16c]=1, return kIOReturnUnsupported
    f.seek(0x9b3d50)
    assert f.read(2) == b'\x1e\xbf', "Unexpected IOSurface::setTiled ittt ne"
    f.seek(0x9b3d50)
    f.write(b'\x03\xe0')  # b.n 0x809f4d5a

    # Diagnostic IOLog hooks on IOAccelEventMachineSingle::finishEvent timeout paths:
    # - vtable[0x8c] timeout (0x80704506: bl 0x806ff870) -> cave_8c @ 0x806fd500 (foff 0x6bc500)
    # - vtable[0x94] timeout (0x80704744: bl 0x806ff8a8) -> cave_94 @ 0x806fd53c (foff 0x6bc53c)
    fe_cave = bytes.fromhex(
        "2de90f50eff3008c2de9011082b0d7f804c0cdf800c0aff2180ccdf804c016a0"
        "3146e26ca36c42f7dff602b0bde801108cf30088bde80f5002f09ab92de90f50"
        "eff3008c2de9011082b0d7f804c0cdf800c0aff2180ccdf804c011a02146ea6c"
        "ab6c42f7c1f602b0bde801108cf30088bde80f5002f098b94645384320746774"
        "3d257520656d3d2575206375723d2575206c723d2570207265663d25700a0000"
        "46453934207467743d257520656d3d2575206375723d2575206c723d25702072"
        "65663d25700a0000"
    )
    fe_cave_foff = 0x6bc500  # VA 0x806fd500 inside IOAcceleratorFamily __TEXT zero padding
    f.seek(fe_cave_foff)
    assert f.read(len(fe_cave)) == b'\x00' * len(fe_cave), "fe_cave not zero!"
    f.seek(fe_cave_foff)
    f.write(fe_cave)

    f.seek(0x6c3506)  # VA 0x80704506: bl 0x806ff870
    assert f.read(4) == b'\xfb\xf7\xb3\xf9', "Unexpected bl scheduleRestart at 0x80704506"
    f.seek(0x6c3506)
    f.write(b'\xf8\xf7\xfb\xff')  # bl 0x806fd500 (cave_8c)

    f.seek(0x6c3744)  # VA 0x80704744: bl 0x806ff8a8
    assert f.read(4) == b'\xfb\xf7\xb0\xf8', "Unexpected bl restart_channel at 0x80704744"
    f.seek(0x6c3744)
    f.write(b'\xf8\xf7\xfa\xfe')  # bl 0x806fd53c (cave_94)

    # Fix GART eviction self-deadlock in 0x80707ba8: when wait==1 and victim_event (stamp_idx==0) has
    # (int32_t)(victim_stamp - accel->fLastSubmittedStamps[0]) > 0, log EVSKIP and redirect to the existing
    # wait==0 (testEvent) path at 0x80707c0a instead of sleeping forever in finishEventSync (vtable[0x94]).
    evskip_cave = bytes.fromhex(
        "d5f8e401b9f1010f11d1d968002910d19968d5f8c022a1eb020cbcf1000f08dd"
        "2de90f5004a042f777f6bde80f500af004bb0af0ebba00bf4556534b49502076"
        "69633d2575207375623d25750a0000bf"
    )
    evskip_cave_foff = 0x6bc5d0  # VA 0x806fd5d0 inside IOAcceleratorFamily __TEXT zero padding
    f.seek(evskip_cave_foff)
    assert f.read(len(evskip_cave)) == b'\x00' * len(evskip_cave), "evskip_cave not zero!"
    f.seek(evskip_cave_foff)
    f.write(evskip_cave)

    f.seek(0x6c6bd2)  # VA 0x80707bd2: ldr.w r0, [r5, #0x1e4]
    assert f.read(4) == b'\xd5\xf8\xe4\x01', "Unexpected ldr.w r0, [r5, #0x1e4] at 0x80707bd2"
    f.seek(0x6c6bd2)
    f.write(b'\xf5\xf7\xfd\xbc')  # b.w 0x806fd5d0 (evskip_cave)

    # Diagnostic MAPFAIL (allocVA @ 0x80707d04, extended prepare @ 0x80707d9a) + EVICT (@ 0x80707c52)
    # + eviction stop on kIOReturnCannotWire (0xe00002de) at 0x8070836c (evstop_cave @ 0x806fd6e8)
    # Placed at 0x806fd620..0x806fd794 (foff 0x6bc620, 372B inside IOAcceleratorFamily __TEXT zero padding)
    mfev_cave = bytes.fromhex(
        "012901d10af070bb2de90f5084b00a462146a369d4f82cc0cdf800c094f848c0"
        "cdf804c0d6f8d8c1cdf808c02ba042f74bf604b0bde80f504ff0000c0af0bbbb"
        "2fb586b0024601912146a369656e0095e56b029500200390049005903db1286b"
        "039028690490686a08b10068059028a042f72af606b0bde82f4040f2de2ccef2"
        "000c60450cbf40f2de0c4ff0000c002011f0020f0af074bb2de90f5082b02146"
        "a269636ed4f854c0cdf800c0d6f8d8c1cdf804c025a042f707f602b0bde80f50"
        "06f503700af0b7ba28b9bcf1de0f02d020460af03dbe0af042be00bf4d415046"
        "41494c20613d257020773d56412072633d25782076613d257820737a3d257820"
        "663d257820746f743d25780a000000bf4d41504641494c20613d25702072633d"
        "25782076613d257820737a3d257820663d2578206d643d257020743d25702066"
        "6c3d25782072303d25780a00455649435420613d25702076613d257820737a3d"
        "25782073743d257520746f743d25780a000000bf"
    )
    mfev_cave_foff = 0x6bc620  # VA 0x806fd620..0x806fd794
    f.seek(mfev_cave_foff)
    assert f.read(len(mfev_cave)) == b'\x00' * len(mfev_cave), "mfev_cave not zero!"
    f.seek(mfev_cave_foff)
    f.write(mfev_cave)

    f.seek(0x6c6d04)  # VA 0x80707d04: cmp r1, #1; bne.n 0x80707dd6
    assert f.read(4) == b'\x01\x29\x66\xd1', "Unexpected map_new allocVA cmp/bne at 0x80707d04"
    f.seek(0x6c6d04)
    f.write(b'\xf5\xf7\x8c\xbc')  # b.w 0x806fd620 (mapfail_va_cave)

    f.seek(0x6c6d9a)  # VA 0x80707d9a: movs r0, #0; tst.w r1, #2
    assert f.read(6) == b'\x00\x20\x11\xf0\x02\x0f', "Unexpected map_new prepare fail at 0x80707d9a"
    f.seek(0x6c6d9a)
    f.write(b'\xf5\xf7\x61\xbc\x00\xbf')  # b.w 0x806fd660 (mapfail_prep_cave); nop

    # Disabled noisy EVICT IOLog hook at 0x80707c52 for smoother GPU performance:
    # f.seek(0x6c6c52)  # VA 0x80707c52: add.w r0, r6, #524
    # assert f.read(4) == b'\x06\xf5\x03\x70', "Unexpected evict_one add.w at 0x80707c52"
    # f.seek(0x6c6c52)
    # f.write(b'\xf5\xf7\x31\xbd')  # b.w 0x806fd6b8 (evict_cave)

    f.seek(0x6c736c)  # VA 0x8070836c: cbnz r0, 0x8070837e; mov r0, r4
    assert f.read(4) == b'\x38\xb9\x20\x46', "Unexpected mapAllocation cbnz/mov at 0x8070836c"
    f.seek(0x6c736c)
    f.write(b'\xf5\xf7\xbc\xb9')  # b.w 0x806fd6e8 (evstop_cave)

    # Diagnostic SWAPERR log on IOMobileFramebuffer::swap_queue error (0x806d3bee -> 0x806fd440):
    # logs all 3 layer IOSurface pointers and their fMemoryDescriptor ([surf+0x24]) on every swap_queue error
    swaperr_cave = bytes.fromhex(
        "70b542f751f70d9c9cb184b02168002201b14a6a6368002503b15d6a0095a568"
        "0195002605b16e6a029602a042f73cf704b070bd535741504552522073303d25"
        "70282570292073313d2570282570292073323d2570282570290a0000"
    )
    swaperr_cave_foff = 0x6bc440  # VA 0x806fd440..0x806fd49c
    f.seek(swaperr_cave_foff)
    assert f.read(len(swaperr_cave)) == b'\x00' * len(swaperr_cave), "swaperr_cave not zero!"
    f.seek(swaperr_cave_foff)
    f.write(swaperr_cave)

    f.seek(0x692bee)  # VA 0x806d3bee: bl 0x806d64e0 (IOLog)
    assert f.read(4) == b'\x02\xf0\x77\xfc', "Unexpected bl IOLog at 0x806d3bee"
    f.seek(0x692bee)
    f.write(b'\x29\xf0\x27\xfc')  # bl 0x806fd440 (swaperr_cave)

    # Fix IOAccelResource2::vtable[0x70] (0x80705fac): return 0 instead of 1 when accel->vtable[0x380] fails
    mfret0_cave = bytes.fromhex("b04708b908f038bc08f0c2bb")
    f.seek(0x6bc794)  # VA 0x806fd794..0x806fd7a0
    assert f.read(len(mfret0_cave)) == b'\x00' * len(mfret0_cave), "mfret0_cave not zero!"
    f.seek(0x6bc794)
    f.write(mfret0_cave)

    f.seek(0x6c4fac)  # VA 0x80705fac: blx r6; b.n 0x80705f24
    assert f.read(4) == b'\xb0\x47\xb9\xe7', "Unexpected blx r6; b.n at 0x80705fac"
    f.seek(0x6c4fac)
    f.write(b'\xf7\xf7\xf2\xbb')  # b.w 0x806fd794 (mfret0_cave)

    # Diagnostic DART active-list dump on "DART could not allocate" (0x808b1eea -> 0x806fd4a0):
    # logs first 3 active IODARTMappedMemoryDescriptor nodes ("DL <node> <dartAddr> <size> <mapCount>") + total count ("DC <cnt>")
    dartdump_cave = bytes.fromhex(
        "f0b583b042f720f704f184052e68002776b1ae420cd00137042f07da07a03146"
        "726bb36c346c009442f70ef7766aefe706a0394642f708f703b0f0bd444c2025"
        "702025782025782025750a0044432025750a0000"
    )
    f.seek(0x6bc4a0)  # VA 0x806fd4a0..0x806fd4f4
    assert f.read(len(dartdump_cave)) == b'\x00' * len(dartdump_cave), "dartdump_cave not zero!"
    f.seek(0x6bc4a0)
    f.write(dartdump_cave)

    f.seek(0x870eea)  # VA 0x808b1eea: bl 0x808b2eb8 (IOLog fragment count)
    assert f.read(4) == b'\x00\xf0\xe5\xff', "Unexpected bl IOLog at 0x808b1eea"
    f.seek(0x870eea)
    f.write(b'\x4b\xf6\xd9\xfa')  # bl 0x806fd4a0 (dartdump_cave)

    # Fix DART 64MB aperture exhaustion (swap_end returned error e00002bc):
    # IODARTMappedMemoryDescriptor::complete() (0x808b2ad8) decrements mMapCount to 0 without unmapping from DART,
    # leaving 109+ cached iOS 7 IOSurfaces permanently mapped in the 64MB DART aperture until free().
    # Hook 0x808b2b04 -> dartunmap_cave (0x806fd7a0): when mMapCount hits 0, call unmapFromDART (0x808b2a14)
    # and mIOMDRef->complete(0) to balance mapToDART's extra prepare().
    dartunmap_cave = bytes.fromhex("90470646216c41b92046b5f133f9e06a0168d1f8902000219047b5f1b6b9")
    f.seek(0x6bc7a0)  # VA 0x806fd7a0..0x806fd7be
    assert f.read(len(dartunmap_cave)) == b'\x00' * len(dartunmap_cave), "dartunmap_cave not zero!"
    f.seek(0x6bc7a0)
    f.write(dartunmap_cave)

    f.seek(0x871b04)  # VA 0x808b2b04: blx r2; mov r6, r0
    assert f.read(4) == b'\x90\x47\x06\x46', "Unexpected blx r2; mov r6, r0 at 0x808b2b04"
    f.seek(0x871b04)
    f.write(b'\x4a\xf6\x4c\xbe')  # b.w 0x806fd7a0 (dartunmap_cave)

    print(f"[OK] Rebuilt fast-forward kernel: badm@{hex(badm_foff)}, bads@{hex(bads_foff)}, end={hex(end_foff)}.")
PY

XPWN=$(command -v xpwntool || find ~/Downloads/Legacy-iOS-Kit* ~/ios-port/refs/Legacy-iOS-Kit -name xpwntool -type f 2>/dev/null | head -n 1)
"$XPWN" kernel_616.patched kernelcache.n88.patched.img3 -t kernelcache.n88.img3
ls -lh kernelcache.n88.patched.img3
