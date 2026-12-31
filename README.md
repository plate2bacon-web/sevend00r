# iOS 7.1.2 (`11D257`) on iPhone 3GS (`iPhone2,1` / `N88AP`)

**🎉Happy New Year 2027🎉** (even though as of time editing this is still 31/12)

I'm really trying to improve this mod cause this is my first large-scale projects and really looking forward to improve this legacy IOS

A working port of **iOS 7.1.2 (`11D257`, `iPhone3,1` userspace)** running on the **iPhone 3GS (`iPhone2,1` / `N88AP`, 256 MB RAM)** using a patched **iOS 6.1.6 XNU kernel**.

## What Works
- **Full single-boot 7.4 GiB NAND** (`2.1 GiB System` + `5.3 GiB Data`) (Mine is 8GB model)
- **System-wide `UIScrollView` scrolling** (Home Screen + Settings + apps)
- **Zero GPU / DART / display hangs:**
  - Fixed GART eviction self-deadlock (`hang_type:1` — `evskip_cave`)
  - Fixed `kIOReturnCannotWire` (`0xe00002de`) eviction storm & map-failure return (`evstop_cave`, `mfret0_cave`)
  - Fixed `IOMobileFramebuffer` `swap_end returned error e00002bc` DART 64 MB aperture leak (`dartunmap_cave`)
- **256 MB `macx_swapon` swapfile** (`256 MB RAM + 256 MB swap = 512 MB`)
- **Faster boot time** via 1-shot `com.port.syslogunblock.plist` (zero background polling)
- **USB charging & hardware buttons** (Home, Power, Volume)
- **Really really really basic Sleep-wake patch** for `backboardd` (`0xa8fa: movs r2, #0`)

## 256 MB RAM Tuning
1. Move heavy non-essential daemons to `/System/Library/LaunchDaemons.disabled/`:
   `com.apple.locationd.plist`, `com.apple.assetsd.plist`, `com.apple.accountsd.plist`, `com.apple.timed.plist`, `com.apple.fseventsd.plist`, `com.apple.tzlinkd.plist`, `com.apple.mobileactivation.recert.plist`.
   *(Keep `com.apple.voicemail.vmd.plist` enabled — `SpringBoard`'s `VisualVoicemail` crashes without it!)*
2. In `/var/mobile/Library/Preferences/com.apple.Accessibility.plist`, set:
   - `EnhancedBackgroundContrastEnabled = 1` (disables live Gaussian blur, matching iPhone 4)
   - `ReduceMotionEnabled = 1` (fast cross-fades instead of 3D zoom)
3. **Basic Sleep-wake (`backboardd`):** Patch file offset `0x98fa` (`VA 0xa8fa`) from `2a 46` (`mov r2, r5`) to `00 22` (`movs r2, #0`) and re-sign with original entitlements (`ldid -e` / `ldid -S`).

## Installation (from SSH Ramdisk)

### Prerequisites
- **Device:** iPhone 3GS (`iPhone2,1`, 8 GB or larger; Old or New Bootrom).
- **IPSWs (obtain legally from Apple):**
  - iOS 6.1.6 (`10B500`) for `iPhone2,1` (provides the XNU kernel, `DeviceTree`, `LLB`, `iBoot`, and `iBEC`).
  - iOS 7.1.2 (`11D257`) for `iPhone3,1` (provides the userspace rootfs and `dyld_shared_cache_armv7`).
- **Linux tools:** `xpwntool`, `iBoot32Patcher`, `irecovery`, `ipwndfu` (Python 3 fork), `iproxy` (`libusbmuxd`), `sshpass`, `ldid`, `python3` + `Pillow`, and an SSH ramdisk for `iPhone2,1`.

---

### Step 1 — Patch the iOS 6.1.6 Kernel
1. Extract and decrypt the iOS 6.1.6 `kernelcache.release.n88` from the `iPhone2,1` IPSW.
2. Run [patches/kernel/rebuild.sh](file:///home/binh/ios-port/sevend00r/patches/kernel/rebuild.sh) to apply the 4 GPU/DART fixes (`evskip_cave`, `evstop_cave`, `mfret0_cave`, `dartunmap_cave`) and pack `kernelcache.n88.patched.img3`.

---

### Step 2 — Patch `dyld_shared_cache_armv7`
Extract `/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7` from the decrypted iOS 7.1.2 `iPhone3,1` rootfs, then apply:
1. **HID / button conversion & lock-wait:** Run [patch_hid.py](file:///home/binh/ios-port/sevend00r/patches/shared_cache/patch_hid.py) and [patch_lockwait.py](file:///home/binh/ios-port/sevend00r/patches/shared_cache/patch_lockwait.py).
2. **`UIScrollView` scroll fix (`UIKit` `0x2fc89e50`):** Patch `_UIApplicationIsSystemGestureActive` to `00 20 70 47` (`movs r0, #0; bx lr`).
3. **`QuartzCore` shmem teardown fix (`0x44d34`):** Patch `60 68` → `0a e0` (`b.n 0x44d4c`) in `~CA::Render::Shmem()`.
4. **Re-sign the cache:**
   ```bash
   python3 patches/shared_cache/verify_dsc_cs.py --fix dyld_shared_cache_armv7
   ```
   Confirm `76762 pages checked, mismatched=0`.

---

### Step 3 — Prepare Single-Boot NAND & Rootfs (via SSH Ramdisk)
1. Boot the 3GS into your SSH ramdisk and forward SSH:
   ```bash
   iproxy 2222 22 &
   ssh -o HostKeyAlgorithms=+ssh-rsa -p 2222 root@127.0.0.1
   ```
2. Repartition `/dev/rdisk0s1` into two `AF00` (HFS+) partitions:
   - `disk0s1s1` (`System`): **2.1 GiB**
   - `disk0s1s2` (`Data`): **remaining ~5.3 GiB**
3. Format both partitions (`newfs_hfs -s -J`) and mount them at `/mnt1` (`System`) and `/mnt2` (`Data`).
4. Restore the iOS 7.1.2 rootfs to `/mnt1` and `/private/var` data to `/mnt2`.
5. Update `/mnt1/etc/fstab` to mount `/dev/disk0s1s1` (`/`) and `/dev/disk0s1s2` (`/private/var`).
6. Copy your patched `kernelcache.n88.patched.img3` to `/mnt1/System/Library/Caches/com.apple.kernelcaches/kernelcache` and your patched `dyld_shared_cache_armv7` to `/mnt1/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7`.

---

### Step 4 — 256 MB RAM Tuning, Swapfile, Sleep-Wake & `@1x` Icons
1. **256 MB Swapfile:** Compile [swapon_boot.c](file:///home/binh/ios-port/sevend00r/patches/daemons/swapon_boot.c) for `armv7`, sign with `ldid -S`, install to `/mnt1/usr/local/bin/swapon_boot`, and copy [com.port.swapon.plist](file:///home/binh/ios-port/sevend00r/patches/daemons/com.port.swapon.plist) to `/mnt1/System/Library/LaunchDaemons/`.
2. **Fast boot (`syslogd` unblock):** Install [syslog_unblock.sh](file:///home/binh/ios-port/sevend00r/patches/daemons/syslog_unblock.sh) to `/mnt1/usr/libexec/` and [com.port.syslogunblock.plist](file:///home/binh/ios-port/sevend00r/patches/daemons/com.port.syslogunblock.plist) to `/mnt1/System/Library/LaunchDaemons/`.
3. **Disable heavy daemons:** Move `locationd`, `assetsd`, `accountsd`, `timed`, `fseventsd`, `tzlinkd`, and `mobileactivation.recert` to `/mnt1/System/Library/LaunchDaemons.disabled/` (keep `voicemail.vmd`, `ReportCrash`, and USB daemons enabled).
4. **Accessibility tweaks:** In `/mnt2/mobile/Library/Preferences/com.apple.Accessibility.plist`, set `EnhancedBackgroundContrastEnabled = 1` and `ReduceMotionEnabled = 1`.
5. **Sleep-wake (`backboardd`):** Patch `/mnt1/usr/libexec/backboardd` at file offset `0x98fa` (`2a 46` → `00 22`) and re-sign with its original entitlements (`ldid -e` / `ldid -S`).
6. **`@1x` icons:** Run [generate_1x_icons.py](file:///home/binh/ios-port/sevend00r/patches/assets/generate_1x_icons.py) on the `@2x` icon assets and clear `/mnt2/mobile/Library/Caches/com.apple.IconsCache/*`.

---

### Step 5 — First Boot (Tethered Verification)
1. Put the 3GS in DFU mode and boot tethered with:
   ```bash
   sudo -E ./scripts/pwnboot.sh
   ```
2. Verify it reaches the Home Screen, scrolling works, and **Settings → General → About** shows ~5.3 GB capacity.

---

### OPTIONAL Step 6 — Make It Untethered (`alloc8`, New Bootrom `359.3.2`)
1. Enter DFU mode and dump a full 1 MB NOR backup (`nor_backup.dump`) using `ipwndfu`.
2. Decrypt the `LLB` and `iBoot` KBAGs on-device, patch both with `iBoot32Patcher` (`LLB`: `--rsa`; `iBoot`: `-b "rd=disk0s1s1 -v amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1 debug=0x14e wdt=-1" --rsa`), and re-encrypt both with their original `IV`/`Key` via `xpwntool -t`.
3. Build the 64-byte aligned `alloc8` NOR image using [scripts/build_alloc8_nor.py](file:///home/binh/ios-port/sevend00r/scripts/build_alloc8_nor.py):
   ```bash
   python3 scripts/build_alloc8_nor.py \
     --ipwndfu-dir /path/to/ipwndfu \
     --nor-backup nor_backup.dump \
     --llb LLB.reenc.img3 \
     --iboot iBoot.reenc.img3 \
     --devicetree DeviceTree.n88ap.img3 \
     --output nor_ios712_alloc8.dump
   ```
4. Flash `nor_ios712_alloc8.dump` with `ipwndfu --flash-nor=nor_ios712_alloc8.dump`. The 3GS will reboot straight into iOS 7.1.2 untethered.

---

### (CRITICAL!!!) Maintenance & Troubleshooting Tips
- **Always run `fsck_hfs -fy /dev/disk0s1s1` and `/dev/disk0s1s2`** in SSH ramdisk after any hard reboot.
- **Truncate `/mnt2/logs/syslog.txt` in place** (`echo -n "" > /mnt2/logs/syslog.txt && chmod 644 ... && chown 0:80 ...`) — never `rm -f` it.
- **Keep `nor_backup.dump` safe** — you can restore stock NOR anytime with `ipwndfu --flash-nor=nor_backup.dump`.

## Untethered Boot

- **Only tested on new bootrom model**
- **Make sure that all of the patches are working before doing this**
1. Dump original 1 MB NOR backup with `ipwndfu -p && ipwndfu --dump-nor=nor_backup.dump`.
2. Decrypt `LLB` and `iBoot` KBAGs on-device via `dfuexec.PwnedDFUDevice().decrypt_keybag()`.
3. Patch `LLB` (`iBoot32Patcher --rsa`) and `iBoot` (`iBoot32Patcher -b "rd=disk0s1s1 -v amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1 debug=0x14e wdt=-1" --rsa`).
4. Re-encrypt patched `LLB` and `iBoot` with their original `IV`/`Key` via `xpwntool -t`.
5. **Crucial:** Pad `LLB`, `iBoot`, and `DeviceTree` IMG3 files to a **64-byte boundary** (`NOR block_size = 64`) and update `fullSize` in the IMG3 header before calling `alloc8.exploit(nor, '359.3.2')`. Without 64-byte padding, SecureROM stops walking `gNorImg3List` after image 0 and never reaches the `alloc8` overflow at image 714.
6. Flash the resulting 1 MB NOR dump with `ipwndfu -p && ipwndfu --flash-nor=nor_ios712_alloc8.dump`.
