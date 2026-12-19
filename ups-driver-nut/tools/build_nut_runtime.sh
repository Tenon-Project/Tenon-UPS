#!/usr/bin/env bash
set -euo pipefail

# 多架构 NUT 2.8.5 运行时打包构建脚本（x86_64 / aarch64 / loongarch64）
# 用法:
#   ./build_nut_runtime.sh [--arch x86_64|aarch64|loongarch64|all] [--out-dir <path>]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

NUT_VERSION="${NUT_VERSION:-2.8.5}"
NUT_URL="${NUT_URL:-https://networkupstools.org/source/2.8/${NUT_VERSION:0:0}nut-${NUT_VERSION}.tar.gz}"
# 使用官方 2.8.5 源码归档与固定 SHA-256
NUT_URL="https://networkupstools.org/source/2.8/nut-${NUT_VERSION}.tar.gz"
NUT_FALLBACK_URL="https://mirrors.tuna.tsinghua.edu.cn/debian/pool/main/n/nut/nut_${NUT_VERSION}.orig.tar.gz"
NUT_SHA256="${NUT_SHA256:-18bf32e59eb764b13da3c4fa70384926d7fa584cb31d2fe7f137a570633eeec1}"

OUT_DIR="${PLUGIN_DIR}/dist"
TARGET_ARCH_FILTER="all"
DEBIAN_MIRROR="${DEBIAN_MIRROR:-mirrors.tuna.tsinghua.edu.cn}"

# 基础镜像配置：loong64 优先使用 ghcr.io/loong64/debian:trixie
BASE_IMAGE_X86_64="${BASE_IMAGE_X86_64:-debian:bookworm-slim}"
BASE_IMAGE_AARCH64="${BASE_IMAGE_AARCH64:-debian:bookworm-slim}"
BASE_IMAGE_LOONGARCH64="${BASE_IMAGE_LOONGARCH64:-ghcr.io/loong64/debian:trixie}"

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)
      TARGET_ARCH_FILTER="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--arch x86_64|aarch64|loongarch64|all] [--out-dir <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$OUT_DIR"
BUILD_CTX="${OUT_DIR}/.build-ctx"
mkdir -p "$BUILD_CTX"

TARBALL_PATH="${BUILD_CTX}/nut-${NUT_VERSION}.tar.gz"

verify_tarball_sha256() {
  local path="$1"
  local actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$path" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$path" | awk '{print $1}')"
  fi
  [ "$actual" = "$NUT_SHA256" ]
}

if [ -f "$TARBALL_PATH" ] && verify_tarball_sha256 "$TARBALL_PATH"; then
  echo "[build] Reusing verified tarball: $TARBALL_PATH"
elif [ -f "/tmp/nut-${NUT_VERSION}.tar.gz" ] && verify_tarball_sha256 "/tmp/nut-${NUT_VERSION}.tar.gz"; then
  echo "[build] Copying verified cached tarball from /tmp/nut-${NUT_VERSION}.tar.gz"
  cp -f "/tmp/nut-${NUT_VERSION}.tar.gz" "$TARBALL_PATH"
else
  echo "[build] Downloading NUT ${NUT_VERSION} from ${NUT_URL}..."
  if ! curl -fSL --retry 3 --max-time 120 -o "$TARBALL_PATH" "$NUT_URL"; then
    echo "[build] Primary download failed, trying mirror ${NUT_FALLBACK_URL}..."
    curl -fSL --retry 3 --max-time 120 -o "$TARBALL_PATH" "$NUT_FALLBACK_URL"
  fi
  if ! verify_tarball_sha256 "$TARBALL_PATH"; then
    echo "ERROR: SHA-256 mismatch for ${TARBALL_PATH}!" >&2
    rm -f "$TARBALL_PATH"
    exit 1
  fi
fi

cp -f "${SCRIPT_DIR}/Dockerfile.nut-runtime" "${BUILD_CTX}/Dockerfile.nut-runtime"
cp -f "${SCRIPT_DIR}/blazer_reply.h" "${BUILD_CTX}/blazer_reply.h"
cp -f "${SCRIPT_DIR}/package_runtime.sh" "${BUILD_CTX}/package_runtime.sh"
cp -f "${PLUGIN_DIR}/guard/ups_guard.py" "${BUILD_CTX}/ups_guard.py"
chmod +x "${BUILD_CTX}/package_runtime.sh"

build_arch() {
  local docker_platform="$1"
  local arch_name="$2"
  local base_image="$3"
  local pull_flag="${4:-false}"

  echo "================================================================"
  echo "[build] Building NUT ${NUT_VERSION} for ${arch_name} (${docker_platform})"
  echo "[build] Base image: ${base_image}"
  echo "================================================================"

  docker buildx build \
    --platform "${docker_platform}" \
    --pull="${pull_flag}" \
    --build-arg "BASE_IMAGE=${base_image}" \
    --build-arg "NUT_VERSION=${NUT_VERSION}" \
    --build-arg "NUT_URL=${NUT_URL}" \
    --build-arg "NUT_SHA256=${NUT_SHA256}" \
    --build-arg "TARGET_ARCH=${arch_name}" \
    --build-arg "DEBIAN_MIRROR=${DEBIAN_MIRROR}" \
    --target artifact \
    --output "type=local,dest=${OUT_DIR}" \
    -f "${BUILD_CTX}/Dockerfile.nut-runtime" \
    "${BUILD_CTX}"
}

if [ "$TARGET_ARCH_FILTER" = "all" ] || [ "$TARGET_ARCH_FILTER" = "x86_64" ]; then
  build_arch "linux/amd64" "x86_64" "$BASE_IMAGE_X86_64"
fi

if [ "$TARGET_ARCH_FILTER" = "all" ] || [ "$TARGET_ARCH_FILTER" = "aarch64" ]; then
  build_arch "linux/arm64" "aarch64" "$BASE_IMAGE_AARCH64"
fi

if [ "$TARGET_ARCH_FILTER" = "all" ] || [ "$TARGET_ARCH_FILTER" = "loongarch64" ]; then
  build_arch "linux/loong64" "loongarch64" "$BASE_IMAGE_LOONGARCH64"
fi

python3 - "$OUT_DIR" "$NUT_VERSION" "$NUT_URL" "$NUT_SHA256" \
  "$BASE_IMAGE_X86_64" "$BASE_IMAGE_AARCH64" "$BASE_IMAGE_LOONGARCH64" <<'PY'
import hashlib
import json
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

out_dir = Path(sys.argv[1])
nut_version = sys.argv[2]
nut_url = sys.argv[3]
nut_sha256 = sys.argv[4]
base_images = {
    "x86_64": sys.argv[5],
    "aarch64": sys.argv[6],
    "loongarch64": sys.argv[7],
}

artifacts = {}
for arch in ("x86_64", "aarch64", "loongarch64"):
    archive = out_dir / f"nut-runtime-{nut_version}-{arch}.tar.gz"
    if not archive.is_file():
        continue
    h = hashlib.sha256()
    with archive.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    with tarfile.open(archive, "r:gz") as tf:
        names = sorted(n for n in (m.name.lstrip("./") for m in tf.getmembers() if not m.isdir()) if n)
    bins = sorted(n.split("/", 1)[1] for n in names if n.startswith("bin/"))
    drivers = sorted(n.split("/", 1)[1] for n in names if n.startswith("libexec/"))
    libs = sorted(n.split("/", 1)[1] for n in names if n.startswith("lib/"))
    artifacts[arch] = {
        "filename": archive.name,
        "sha256": h.hexdigest(),
        "size_bytes": archive.stat().st_size,
        "base_image": base_images[arch],
        "binaries": bins,
        "drivers": drivers,
        "libraries_count": len(libs),
        "files": names,
    }

manifest = {
    "nut_version": nut_version,
    "source_url": nut_url,
    "source_sha256": nut_sha256,
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "artifacts": artifacts,
}
manifest_path = out_dir / "manifest.json"
manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"[build] Wrote manifest: {manifest_path}")
print(json.dumps(manifest, indent=2, ensure_ascii=False))
PY
python3 "${SCRIPT_DIR}/package_guard.py" --dist "$OUT_DIR"
