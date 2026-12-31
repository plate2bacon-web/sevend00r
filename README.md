# iOS 7.1.2 (`11D257`) on iPhone 3GS (`iPhone2,1` / `N88AP`)

A working port of **iOS 7.1.2 (`11D257`, `iPhone3,1` userspace)** running on the **iPhone 3GS (`iPhone2,1` / `N88AP`, 256 MB RAM)** using a patched **iOS 6.1.6 XNU kernel**.

> **Note:** Apple's copyrighted IPSW/rootfs/dyld_shared_cache binaries are not included. This repository contains all kernel, shared-cache, daemon, and userspace patches required to reproduce the port from stock iOS 6.1.6 (`iPhone2,1`) and iOS 7.1.2 (`iPhone3,1`) IPSWs.

## What Works
- **Full single-boot 7.4 GiB NAND** (`2.1 GiB System` + `5.3 GiB Data`)
- **System-wide `UIScrollView` scrolling** (Home Screen + Settings + apps)
- **Zero GPU / DART / display hangs:**
  - Fixed GART eviction self-deadlock (`hang_type:1` — `evskip_cave`)
  - Fixed `kIOReturnCannotWire` (`0xe00002de`) eviction storm & map-failure return (`evstop_cave`, `mfret0_cave`)
  - Fixed `IOMobileFramebuffer` `swap_end returned error e00002bc` DART 64 MB aperture leak (`dartunmap_cave`)
- **256 MB `macx_swapon` swapfile** (`256 MB RAM + 256 MB swap = 512 MB`)
- **Fast ~15s boot** via 1-shot `com.port.syslogunblock.plist` (zero background polling)
- **USB charging & hardware buttons** (Home, Power, Volume)
- **Sleep-wake patch** for `backboardd` (`0xa8fa: movs r2, #0`)

## Repository Layout
- `patches/kernel/rebuild.sh` — Patches iOS 6.1.6 `kernelcache` with all 4 GPU/DART fixes (`evskip_cave`, `evstop_cave`, `mfret0_cave`, `dartunmap_cave`) and packs `kernelcache.n88.patched.img3`.
- `patches/shared_cache/` — `dyld_shared_cache_armv7` patches:
  - `hidconv.c`, `hidhook.c`, `patch_hid.py`: Converts iOS 6 kernel button HID events to iOS 7 format.
  - `patch_lockwait.py`: Lock-wait compatibility patch.
  - **Scroll fix (`UIKit` `0x2fc89e50`):** Patch `0x2fc89e50` (`_UIApplicationIsSystemGestureActive`) to `00 20 70 47` (`movs r0, #0; bx lr`) so `-[UIScrollView _updatePanGesture]` calls `setContentOffset:`.
  - `verify_dsc_cs.py`: Re-signs and verifies all `76,762` pages of `dyld_shared_cache_armv7` (`mismatched=0`).
- `patches/daemons/`:
  - `swapon_boot.c` + `com.port.swapon.plist`: Creates `/private/var/vm/swapfile0` (256 MB) and calls `macx_swapon()` at boot.
  - `syslog_unblock.sh` + `com.port.syslogunblock.plist`: 1-shot boot script that restarts `syslogd` once after 15s and exits.
- `scripts/pwnboot.sh` & `scripts/boot.sh` — Tethered DFU boot via `limera1n` + `irecovery`.

## 256 MB RAM Tuning
1. Move heavy non-essential daemons to `/System/Library/LaunchDaemons.disabled/`:
   `com.apple.locationd.plist`, `com.apple.assetsd.plist`, `com.apple.accountsd.plist`, `com.apple.timed.plist`, `com.apple.fseventsd.plist`, `com.apple.tzlinkd.plist`, `com.apple.mobileactivation.recert.plist`.
   *(Keep `com.apple.voicemail.vmd.plist` enabled — `SpringBoard`'s `VisualVoicemail` crashes without it!)*
2. In `/var/mobile/Library/Preferences/com.apple.Accessibility.plist`, set:
   - `EnhancedBackgroundContrastEnabled = 1` (disables live Gaussian blur, matching iPhone 4)
   - `ReduceMotionEnabled = 1` (fast cross-fades instead of 3D zoom)
3. **Sleep-wake (`backboardd`):** Patch file offset `0x98fa` (`VA 0xa8fa`) from `2a 46` (`mov r2, r5`) to `00 22` (`movs r2, #0`) and re-sign with original entitlements (`ldid -e` / `ldid -S`).

## Quick Install (from SSH Ramdisk)
1. Repartition `/dev/rdisk0s1` into 2 HFS+ (`AF00`) partitions: `System` (`2.1 GiB`) and `Data` (`5.3 GiB`).
2. Format both with `newfs_hfs -s -J`, restore patched iOS 7.1.2 rootfs/data, and set `/etc/fstab` to `disk0s1s1` & `disk0s1s2`.
3. Copy `kernelcache.n88.patched.img3` to `/System/Library/Caches/com.apple.kernelcaches/kernelcache`.
4. Boot tethered with `sudo -E ./scripts/pwnboot.sh`, or flash **alloc8** (new bootrom) / **24kpwn** (old bootrom) + patched `iBoot` (`rd=disk0s1s1`) + `DeviceTree.n88ap.img3` to NOR for untethered boot.

## Untethered Boot (`alloc8` on New Bootrom `359.3.2`)

Verified working on `iPhone2,1` (New Bootrom `iBoot-359.3.2`):

1. Dump original 1 MB NOR backup with `ipwndfu -p && ipwndfu --dump-nor=nor_backup.dump`.
2. Decrypt `LLB` and `iBoot` KBAGs on-device via `dfuexec.PwnedDFUDevice().decrypt_keybag()`.
3. Patch `LLB` (`iBoot32Patcher --rsa`) and `iBoot` (`iBoot32Patcher -b "rd=disk0s1s1 -v amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1 debug=0x14e wdt=-1" --rsa`).
4. Re-encrypt patched `LLB` and `iBoot` with their original `IV`/`Key` via `xpwntool -t`.
5. **Crucial:** Pad `LLB`, `iBoot`, and `DeviceTree` IMG3 files to a **64-byte boundary** (`NOR block_size = 64`) and update `fullSize` in the IMG3 header before calling `alloc8.exploit(nor, '359.3.2')`. Without 64-byte padding, SecureROM stops walking `gNorImg3List` after image 0 and never reaches the `alloc8` overflow at image 714.
6. Flash the resulting 1 MB NOR dump with `ipwndfu -p && ipwndfu --flash-nor=nor_ios712_alloc8.dump`.
