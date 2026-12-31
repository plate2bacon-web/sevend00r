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

- **Please download 2 firmware**
- **IOS 7.1.2 (11D257) iPhone3,1**
- **IOS 6.1.6 (10B500) iPhone 2,1**
Then continue with these steps
1. Download the repo
2. Repartition `/dev/rdisk0s1` into 2 HFS+ (`AF00`) partitions: `System` (`2.1 GiB`) and `Data` (`5.3 GiB`). **Depends on your storage size 16 or 32 can allocate larger**
3. Format both with `newfs_hfs -s -J`, restore patched iOS 7.1.2 rootfs/data, and set `/etc/fstab` to `disk0s1s1` & `disk0s1s2`.
4. Copy `kernelcache.n88.patched.img3` to `/System/Library/Caches/com.apple.kernelcaches/kernelcache`.
5. Boot tethered with `sudo -E ./scripts/pwnboot.sh`

## Untethered Boot

- **Only tested on new bootrom model**
- **Make sure that all of the patches are working before doing this**
1. Dump original 1 MB NOR backup with `ipwndfu -p && ipwndfu --dump-nor=nor_backup.dump`.
2. Decrypt `LLB` and `iBoot` KBAGs on-device via `dfuexec.PwnedDFUDevice().decrypt_keybag()`.
3. Patch `LLB` (`iBoot32Patcher --rsa`) and `iBoot` (`iBoot32Patcher -b "rd=disk0s1s1 -v amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1 debug=0x14e wdt=-1" --rsa`).
4. Re-encrypt patched `LLB` and `iBoot` with their original `IV`/`Key` via `xpwntool -t`.
5. **Crucial:** Pad `LLB`, `iBoot`, and `DeviceTree` IMG3 files to a **64-byte boundary** (`NOR block_size = 64`) and update `fullSize` in the IMG3 header before calling `alloc8.exploit(nor, '359.3.2')`. Without 64-byte padding, SecureROM stops walking `gNorImg3List` after image 0 and never reaches the `alloc8` overflow at image 714.
6. Flash the resulting 1 MB NOR dump with `ipwndfu -p && ipwndfu --flash-nor=nor_ios712_alloc8.dump`.
