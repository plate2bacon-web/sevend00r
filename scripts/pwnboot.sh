#!/usr/bin/env bash
set -e
cd /home/binh/ios-port/work

echo "[0/4] Entering pwned DFU (limera1n)..."
/home/binh/ios-port/refs/Legacy-iOS-Kit/bin/linux/x86_64/pwnedDFU -p || true
sleep 2

exec /home/binh/ios-port/work/boot.sh
