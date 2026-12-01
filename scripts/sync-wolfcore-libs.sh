#!/usr/bin/env bash
set -euo pipefail
# Syncs WolfCore (libwolfcore.so) and hev-socks5-tunnel (libhev-socks5-tunnel.so)
# from /root/direwolf into WhiteVPN's jniLibs and removes legacy Mihomo/FlClash libcore.so.

SRC_DIR="${1:-/root/direwolf/android/app/src/main/jniLibs}"
DST_DIR="$(cd "$(dirname "$0")/.." && pwd)/app/src/main/jniLibs"

for ABI in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "$DST_DIR/$ABI"
  rm -f "$DST_DIR/$ABI/libcore.so"
  if [ -f "$SRC_DIR/$ABI/libwolfcore.so" ]; then
    cp -f "$SRC_DIR/$ABI/libwolfcore.so" "$DST_DIR/$ABI/libwolfcore.so"
    echo "[OK] Synced $ABI/libwolfcore.so"
  else
    echo "[WARN] Missing $SRC_DIR/$ABI/libwolfcore.so"
  fi
  if [ -f "$SRC_DIR/$ABI/libhev-socks5-tunnel.so" ]; then
    cp -f "$SRC_DIR/$ABI/libhev-socks5-tunnel.so" "$DST_DIR/$ABI/libhev-socks5-tunnel.so"
    echo "[OK] Synced $ABI/libhev-socks5-tunnel.so"
  fi
done
echo "Done. Legacy libcore.so removed; WolfCore + WolfShift native libs ready."
