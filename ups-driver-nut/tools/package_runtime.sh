#!/usr/bin/env bash
set -euo pipefail

NUT_VERSION="${NUT_VERSION:?NUT_VERSION is required}"
NUT_URL="${NUT_URL:?NUT_URL is required}"
NUT_SHA256="${NUT_SHA256:?NUT_SHA256 is required}"
TARGET_ARCH="${TARGET_ARCH:?TARGET_ARCH is required}"
NUT_PREFIX="/opt/nut"
SRC_DIR="/tmp/nut-${NUT_VERSION}"
STAGE_DIR="/opt/nut-runtime"
OUT_DIR="/out"

REQUIRED_BINS=(upsd upsmon upsc upscmd nut-scanner)
OPTIONAL_BINS=(upsdrvctl)
REQUIRED_DRIVERS=(usbhid-ups apcsmart nutdrv_qx blazer_usb blazer_ser snmp-ups huawei-ups2000 dummy-ups)

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/libexec" "$STAGE_DIR/lib" "$OUT_DIR"

echo "[package] Collecting required binaries..."
for bin_name in "${REQUIRED_BINS[@]}"; do
  if [ -x "$NUT_PREFIX/bin/$bin_name" ]; then
    cp -fL "$NUT_PREFIX/bin/$bin_name" "$STAGE_DIR/bin/$bin_name"
  elif [ -x "$NUT_PREFIX/sbin/$bin_name" ]; then
    cp -fL "$NUT_PREFIX/sbin/$bin_name" "$STAGE_DIR/bin/$bin_name"
  else
    echo "ERROR: Required binary '$bin_name' was not built!" >&2
    ls -la "$NUT_PREFIX/bin" "$NUT_PREFIX/sbin" >&2 || true
    exit 1
  fi
done

for bin_name in "${OPTIONAL_BINS[@]}"; do
  if [ -x "$NUT_PREFIX/bin/$bin_name" ]; then
    cp -fL "$NUT_PREFIX/bin/$bin_name" "$STAGE_DIR/bin/$bin_name"
  elif [ -x "$NUT_PREFIX/sbin/$bin_name" ]; then
    cp -fL "$NUT_PREFIX/sbin/$bin_name" "$STAGE_DIR/bin/$bin_name"
  fi
done

echo "[package] Collecting required drivers..."
for drv_name in "${REQUIRED_DRIVERS[@]}"; do
  if [ -x "$NUT_PREFIX/libexec/$drv_name" ]; then
    cp -fL "$NUT_PREFIX/libexec/$drv_name" "$STAGE_DIR/libexec/$drv_name"
  else
    echo "ERROR: Required driver '$drv_name' was not built!" >&2
    ls -la "$NUT_PREFIX/libexec" >&2 || true
    exit 1
  fi
done

is_system_libc() {
  case "$1" in
    libc.so.*|libm.so.*|libpthread.so.*|libdl.so.*|librt.so.*|libresolv.so.*|libnss_*.so*|libanl.so.*|libutil.so.*|ld-linux*.so*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

collect_deps_for_file() {
  local target="$1"
  local added=0
  local ldd_out
  ldd_out="$(LD_LIBRARY_PATH="$NUT_PREFIX/lib" ldd "$target" 2>&1)" || {
    echo "ERROR: ldd failed on $target: $ldd_out" >&2
    exit 1
  }
  while IFS= read -r line; do
    if echo "$line" | grep -q "not found"; then
      echo "ERROR: Unresolved dependency in $target: $line" >&2
      exit 1
    fi
    # Match lines like: libfoo.so.1 => /path/to/libfoo.so.1 (0x...)
    if echo "$line" | grep -q " => /"; then
      local soname resolved
      soname="$(echo "$line" | awk '{print $1}')"
      resolved="$(echo "$line" | awk '{print $3}')"
      if is_system_libc "$soname"; then
        continue
      fi
      if [ ! -e "$STAGE_DIR/lib/$soname" ]; then
        cp -fL "$resolved" "$STAGE_DIR/lib/$soname"
        chmod 0755 "$STAGE_DIR/lib/$soname"
        added=1
      fi
      local real_path real_base
      real_path="$(readlink -f "$resolved" || true)"
      if [ -n "$real_path" ]; then
        real_base="$(basename "$real_path")"
        if [ "$real_base" != "$soname" ] && [ ! -e "$STAGE_DIR/lib/$real_base" ]; then
          ln -sf "$soname" "$STAGE_DIR/lib/$real_base"
        fi
      fi
    fi
  done <<< "$ldd_out"
  return 0
}

echo "[package] Collecting shared libraries via ldd..."
for f in "$STAGE_DIR/bin/"* "$STAGE_DIR/libexec/"*; do
  collect_deps_for_file "$f"
done

# Ensure NUT's own libraries & dlopen'd libraries (used by nut-scanner via libltdl)
# are included even if not directly DT_NEEDED by the 5+8 binaries.
for extra_glob in \
  "$NUT_PREFIX"/lib/libupsclient.so* \
  "$NUT_PREFIX"/lib/libnutscan.so* \
  "$NUT_PREFIX"/lib/libnutclient*.so* \
  /usr/lib/*/libusb-1.0.so* \
  /usr/lib/*/libnetsnmp.so* \
  /usr/lib/*/libmodbus.so* \
  /usr/lib/*/libneon*.so* \
  /usr/lib/*/libltdl.so*
do
  [ -e "$extra_glob" ] || continue
  base="$(basename "$extra_glob")"
  # Skip static libs / libtool .la / linker scripts
  case "$base" in
    *.a|*.la) continue ;;
  esac
  if file -L "$extra_glob" | grep -q "ELF"; then
    # Copy SONAME-form files (e.g. libfoo.so.1) and link full patch version (e.g. libfoo.so.1.2.3)
    if echo "$base" | grep -qE '\.so\.[0-9]+$'; then
      if [ ! -e "$STAGE_DIR/lib/$base" ]; then
        cp -fL "$extra_glob" "$STAGE_DIR/lib/$base"
        chmod 0755 "$STAGE_DIR/lib/$base"
      fi
      real_extra="$(readlink -f "$extra_glob" || true)"
      if [ -n "$real_extra" ]; then
        real_extra_base="$(basename "$real_extra")"
        if [ "$real_extra_base" != "$base" ] && [ ! -e "$STAGE_DIR/lib/$real_extra_base" ]; then
          ln -sf "$base" "$STAGE_DIR/lib/$real_extra_base"
        fi
      fi
    fi
  fi
done

# Transitive closure over lib/
prev_count=-1
while true; do
  cur_count=$(find "$STAGE_DIR/lib" -maxdepth 1 -type f | wc -l)
  if [ "$cur_count" -eq "$prev_count" ]; then
    break
  fi
  prev_count="$cur_count"
  for so in "$STAGE_DIR/lib/"*; do
    [ -f "$so" ] || continue
    collect_deps_for_file "$so"
  done
done

# Create unversioned .so symlinks for libltdl dlopenext (used by nut-scanner)
for prefix in libusb-1.0 libnetsnmp libmodbus libneon libneon-gnutls libupsclient libnutscan libltdl libssl libcrypto; do
  if [ ! -e "$STAGE_DIR/lib/${prefix}.so" ]; then
    candidate="$(find "$STAGE_DIR/lib" -maxdepth 1 -type f -name "${prefix}.so.*" | sort | head -n 1 || true)"
    if [ -n "$candidate" ]; then
      ln -sf "$(basename "$candidate")" "$STAGE_DIR/lib/${prefix}.so"
    fi
  fi
done

echo "[package] Patching RPATH/RUNPATH with patchelf..."
for f in "$STAGE_DIR/bin/"* "$STAGE_DIR/libexec/"*; do
  [ -f "$f" ] || continue
  patchelf --set-rpath '$ORIGIN/../lib' "$f"
done

for so in "$STAGE_DIR/lib/"*; do
  [ -f "$so" ] || continue
  [ -L "$so" ] && continue
  patchelf --set-rpath '$ORIGIN' "$so"
done

echo "[package] Verifying readelf DT_RUNPATH/DT_RPATH..."
for f in "$STAGE_DIR/bin/"* "$STAGE_DIR/libexec/"*; do
  [ -f "$f" ] || continue
  rpath_line="$(readelf -d "$f" | grep -E 'RPATH|RUNPATH' || true)"
  if ! echo "$rpath_line" | grep -q '\$ORIGIN/../lib'; then
    echo "ERROR: Unexpected RPATH/RUNPATH on $f: $rpath_line" >&2
    exit 1
  fi
done

for so in "$STAGE_DIR/lib/"*; do
  [ -f "$so" ] || continue
  [ -L "$so" ] && continue
  rpath_line="$(readelf -d "$so" | grep -E 'RPATH|RUNPATH' || true)"
  if ! echo "$rpath_line" | grep -q '\$ORIGIN'; then
    echo "ERROR: Unexpected RPATH/RUNPATH on $so: $rpath_line" >&2
    exit 1
  fi
done

install -m 0755 /tmp/ups_guard.py "$STAGE_DIR/bin/ups-guard"

echo "[package] Writing COPYING, LICENSE-NUT, SOURCE.txt..."
cp -f "$SRC_DIR/COPYING" "$STAGE_DIR/COPYING"
cp -f "$SRC_DIR/COPYING" "$STAGE_DIR/LICENSE-NUT"
cat > "$STAGE_DIR/SOURCE.txt" <<EOF
Network UPS Tools (NUT) Portable Runtime Bundle
Version: ${NUT_VERSION}
Architecture: ${TARGET_ARCH}
Official Source URL: ${NUT_URL}
Source SHA256: ${NUT_SHA256}
License: GPL-2.0-or-later (see COPYING / LICENSE-NUT)
Build Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)

To obtain the corresponding source code for this binary distribution,
download the official archive from the URL above and verify its SHA-256
checksum matches ${NUT_SHA256}.

Bundled binaries (bin/):
$(ls -1 "$STAGE_DIR/bin" | sed 's/^/  - /')

Bundled drivers (libexec/):
$(ls -1 "$STAGE_DIR/libexec" | sed 's/^/  - /')

Bundled shared libraries (lib/):
$(ls -1 "$STAGE_DIR/lib" | sed 's/^/  - /')
EOF

ARCHIVE_NAME="nut-runtime-${NUT_VERSION}-${TARGET_ARCH}.tar.gz"
echo "[package] Creating ${OUT_DIR}/${ARCHIVE_NAME}..."
tar --dereference --sort=name --owner=0 --group=0 --numeric-owner -czf "${OUT_DIR}/${ARCHIVE_NAME}" -C "$STAGE_DIR" .
ls -lh "${OUT_DIR}/${ARCHIVE_NAME}"
sha256sum "${OUT_DIR}/${ARCHIVE_NAME}"
