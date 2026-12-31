#!/usr/bin/env bash
set -e
cd ~/ios-port/work

echo "[1/4] Sending iBSS..."
irecovery -f iBSS.n88ap.img3
sleep 3

echo "[2/4] Sending iBEC..."
irecovery -f iBEC.n88ap.img3
sleep 6

echo "[3/4] Loading DeviceTree..."
irecovery -f DeviceTree.n88ap.img3
irecovery -c devicetree
sleep 1

echo "[4/4] Booting kernelcache.n88.patched.img3..."
irecovery -f kernelcache.n88.patched.img3
irecovery -c bootx

echo "Done! Watch the 3GS screen."
