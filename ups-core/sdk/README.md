# UPS Core 跨插件契约 SDK

本目录与 `../contracts` 导出 `ups-core` 的跨插件标准契约与冻结 `dataclass` DTO：

- `DriverPort`：驱动插件协议（`capabilities` / `discover` / `apply_config` / `snapshot` / `instcmd` / `probe_capabilities`）
- `VendorProfilePort`：厂商画像插件协议（`profile` / `match`）
- `NutStatusFlag` / `UpsSummaryStatus` / `UpsConnectionState` / `ParsedUpsStatus`：统一 UPS 状态模型

运行时跨插件调用通过 `ctx.plugins.call_api("ups-core", ...)` 与 `ctx.plugins.trigger_hook(...)` 传递 `to_payload()` / `from_payload()` 序列化字典，遵循严格沙箱隔离要求。
