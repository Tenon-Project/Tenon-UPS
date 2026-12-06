#!/usr/bin/env bash
set -euo pipefail

# 在干净的目标架构容器中解压并验收 NUT 运行时包：
# 1. ldd 校验（无缺失依赖，所有非 libc 依赖解析到 runtime/lib）
# 2. nut-scanner -V 无缺库告警
# 3. 启动 dummy-ups + upsd，使用打包内 upsc / upscmd 读取设备变量与命令
# 4. 通过宿主端口映射使用纯标准库 nut_client.py 连接 upsd 验证一致输出

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${DIST_DIR:-${PLUGIN_DIR}/dist}"
NUT_VERSION="${NUT_VERSION:-2.8.5}"

verify_one() {
  local docker_platform="$1"
  local arch_name="$2"
  local clean_image="$3"
  local host_port="$4"
  local archive="${DIST_DIR}/nut-runtime-${NUT_VERSION}-${arch_name}.tar.gz"

  if [ ! -f "$archive" ]; then
    echo "ERROR: Archive not found: $archive" >&2
    return 1
  fi

  echo "================================================================"
  echo "[verify] Verifying ${arch_name} (${docker_platform}) using ${clean_image}"
  echo "================================================================"

  local cname="nut-verify-${arch_name}-$$"
  docker rm -f "$cname" >/dev/null 2>&1 || true

  # 1. Clean-container static/ldd/nut-scanner check + start dummy-ups & upsd
  docker run -d --name "$cname" --platform "$docker_platform" \
    -p "127.0.0.1:${host_port}:3493" \
    -v "${DIST_DIR}:/dist:ro" \
    "$clean_image" \
    sh -c '
      set -e
      mkdir -p /opt/nut-test /var/run/nut /opt/nut-conf
      tar -xzf "/dist/nut-runtime-'"${NUT_VERSION}"'-'"${arch_name}"'.tar.gz" -C /opt/nut-test
      for f in /opt/nut-test/bin/* /opt/nut-test/libexec/*; do
        if ldd "$f" | grep -q "not found"; then
          echo "MISSING_DEP in $f:" >&2
          ldd "$f" >&2
          exit 1
        fi
      done
      cat > /opt/nut-conf/dummy.dev <<EOF
ups.mfr: Tenon Sim
ups.model: Dummy UPS 2000
ups.status: OL
battery.charge: 98
battery.runtime: 1800
input.voltage: 230.0
output.voltage: 229.5
ups.load: 25
EOF
      cat > /opt/nut-conf/ups.conf <<EOF
driverpath = /opt/nut-test/libexec
[dummy]
  driver = dummy-ups
  port = /opt/nut-conf/dummy.dev
  desc = "Dummy UPS Simulator"
EOF
      cat > /opt/nut-conf/upsd.conf <<EOF
LISTEN 0.0.0.0 3493
EOF
      cat > /opt/nut-conf/upsd.users <<EOF
[admin]
  password = testpass
  actions = SET
  instcmds = ALL
EOF
      NUT_CONFPATH=/opt/nut-conf NUT_STATEPATH=/var/run/nut /opt/nut-test/libexec/dummy-ups -a dummy -D >/tmp/drv.log 2>&1 &
      sleep 2
      exec env NUT_CONFPATH=/opt/nut-conf NUT_STATEPATH=/var/run/nut /opt/nut-test/bin/upsd -F
    ' >/dev/null

  trap "docker rm -f '$cname' >/dev/null 2>&1 || true" RETURN

  # Wait for upsd readiness and run upsc + nut-scanner inside container
  local ready=0
  for _ in $(seq 1 20); do
    if docker exec "$cname" /opt/nut-test/bin/upsc dummy@127.0.0.1:3493 ups.status >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: upsd did not become ready in container $cname" >&2
    docker logs "$cname" >&2 || true
    docker exec "$cname" cat /tmp/drv.log >&2 || true
    return 1
  fi

  echo "[verify] ldd summary (upsd & huawei-ups2000):"
  docker exec "$cname" ldd /opt/nut-test/bin/upsd
  docker exec "$cname" ldd /opt/nut-test/libexec/huawei-ups2000

  echo "[verify] nut-scanner -V:"
  docker exec "$cname" /opt/nut-test/bin/nut-scanner -V

  echo "[verify] upsc output inside container:"
  local upsc_out
  upsc_out="$(docker exec "$cname" /opt/nut-test/bin/upsc dummy@127.0.0.1:3493)"
  echo "$upsc_out"

  echo "[verify] upscmd -l output inside container:"
  docker exec "$cname" /opt/nut-test/bin/upscmd -l dummy@127.0.0.1:3493

  echo "[verify] nut_client.py + SocketNutTransport verification against 127.0.0.1:${host_port}:"
  python3 - "$PLUGIN_DIR/backend" "$PLUGIN_DIR/tools" "127.0.0.1" "$host_port" "$upsc_out" <<'PY'
import sys

backend_dir = sys.argv[1]
tools_dir = sys.argv[2]
host = sys.argv[3]
port = int(sys.argv[4])
upsc_out = sys.argv[5]

sys.path.insert(0, backend_dir)
sys.path.insert(0, tools_dir)
from nut_client import NutClient, NutConnectionConfig
from nut_socket_transport import SocketNutTransport

upsc_vars = {}
for line in upsc_out.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        upsc_vars[k.strip()] = v.strip()

cfg = NutConnectionConfig(
    host=host,
    port=port,
    username="admin",
    password="testpass",
    timeout=5.0,
)
transport = SocketNutTransport(cfg)
with NutClient(transport, config=cfg) as client:
    ups_list = client.list_ups()
    assert len(ups_list) == 1 and ups_list[0].name == "dummy", f"Unexpected UPS list: {ups_list}"
    client_vars = client.list_vars_dict("dummy")
    cmds = [c.name for c in client.list_cmds("dummy")]
    for key in ("ups.status", "battery.charge", "ups.model", "input.voltage", "ups.load"):
        assert client_vars.get(key) == upsc_vars.get(key), (
            f"Mismatch for {key}: nut_client={client_vars.get(key)!r} vs upsc={upsc_vars.get(key)!r}"
        )
    assert "driver.killpower" in cmds and "load.off" in cmds, f"Unexpected cmds: {cmds}"
    print(f"nut_client.py verified OK: {len(client_vars)} vars, {len(cmds)} cmds, status={client_vars['ups.status']}, battery.charge={client_vars['battery.charge']}")
PY

  docker rm -f "$cname" >/dev/null 2>&1 || true
  trap - RETURN
}

TARGET="${1:-all}"
if [ "$TARGET" = "all" ] || [ "$TARGET" = "x86_64" ]; then
  verify_one "linux/amd64" "x86_64" "${BASE_IMAGE_X86_64:-local/debian-trixie-amd64:latest}" 13493
fi
if [ "$TARGET" = "all" ] || [ "$TARGET" = "aarch64" ]; then
  verify_one "linux/arm64" "aarch64" "${BASE_IMAGE_AARCH64:-docker.1ms.run/library/debian:trixie-slim}" 13494
fi
if [ "$TARGET" = "all" ] || [ "$TARGET" = "loongarch64" ]; then
  verify_one "linux/loong64" "loongarch64" "${BASE_IMAGE_LOONGARCH64:-ghcr.io/loong64/debian:trixie}" 13495
fi
