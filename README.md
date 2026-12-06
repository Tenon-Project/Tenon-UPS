# Tenon-UPS

[Tenon](https://github.com/skyfsj/Tenon) 的 UPS 电源监控与断电保护插件组，挂载于主仓 `src/plugins/ups/`，支持宿主直连和节点直连两种部署形态。

## 包含插件

| 插件 ID | 说明 |
|---|---|
| `ups-core` | UPS 设备状态监控、断电事件联动与关机保护策略核心 |
| `ups-driver-nut` | NUT（Network UPS Tools）协议与多架构离线运行时驱动适配 |
| `ups-vendor-apc` | APC 品牌 UPS 扩展适配 |
| `ups-vendor-dell` | Dell 品牌 UPS 扩展适配 |
| `ups-vendor-huawei` | 华为（Huawei）UPS 扩展适配 |
| `ups-vendor-santak` | 山特（Santak）UPS 扩展适配 |

## 宿主直连部署要点

- 宿主直连 UPS 由独立 Worker 监管：设置 `TENON_HOST_DEVICE_AGENT=1`，且 Panel 与 Worker 均配置 `TENON_WORKER_MODE=standalone`。
- 承担 UPS 后台任务的 Worker 需能访问该监管器的本地回环网络、插件私有目录与运行包目录；分容器部署时需共享同一网络命名空间与目录，且不要同时开启跨网络命名空间的嵌入式 Worker。
- 节点直连 UPS 通过节点侧 bundle 运行，不依赖 Panel 本机 USB 或串口。

## 构建 NUT 运行包

NUT 运行时二进制包（`nut-runtime-<ver>-<arch>.tar.gz` 与 `manifest.json`）属于构建产物，不直接入库。在 Tenon 主仓根目录执行：

```bash
src/plugins/ups/ups-driver-nut/tools/build_nut_runtime.sh
```

- `x86_64` / `aarch64` 默认基于 Debian Bookworm 构建，`loongarch64` 基于 Debian Trixie 构建；
- 输出产物包含二进制、驱动、依赖库、离线守护程序与许可证，同时生成 `dist/manifest.json` 及各架构逐文件校验清单；
- 仅更新守护程序后，可运行 `tools/package_guard.py --dist <dist目录>` 重新打包并刷新校验清单。

## 测试

```bash
DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 \
  python3 -m pytest src/plugins/ups/<plugin-id>/tests
```

## 许可证

源自原开源项目 ServerManager，本插件组全部源码统一采用 **GNU General Public License v3.0 (GPL-3.0)** 协议，详见 [LICENSE](./LICENSE)。
