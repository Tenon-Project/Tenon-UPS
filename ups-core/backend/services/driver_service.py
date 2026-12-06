"""UPS Core 驱动插件注册与跨插件契约调度服务。"""
from __future__ import annotations

from .hook_service import invoke_hook

from collections.abc import Mapping

from src.plugin_sdk import PluginContext
from src.plugin_sdk.cache_namespace import CacheKey

from ..constants import (
    CACHE_NS_DISCOVERY_RESULTS,
    DISCOVERY_CACHE_TTL_SECONDS,
    EVENT_UPS_DISCOVERY_COMPLETED,
    HOOK_DRIVER_APPLY_CONFIG,
    HOOK_DRIVER_CAPABILITIES,
    HOOK_DRIVER_DISCOVER,
    HOOK_DRIVER_INSTCMD,
    HOOK_DRIVER_PROBE_CAPABILITIES,
    HOOK_DRIVER_SNAPSHOT,
)
from ..contracts.driver_port import (
    DiscoveredUpsDevice,
    DriverApplyConfigResult,
    DriverCapability,
    DriverCapabilityReport,
    DriverDiscoverRequest,
    DriverDiscoverResult,
    DriverInstcmdRequest,
    DriverInstcmdResult,
    DriverPort,
    DriverTarget,
    UpsTelemetrySnapshot,
)
from ..contracts.vendor_port import VendorIdentity
from ..serializers import DiscoverInput, DiscoveryReportInput
from .telemetry_service import publish_ups_status_stream
from .vendor_service import match_vendor_identity

# 进程内驱动能力注册表：kind -> DriverCapability
_REGISTERED_DRIVERS: dict[str, DriverCapability] = {}
# 可选直接注入的 DriverPort 实例（供单元测试或同进程适配器使用）
_INJECTED_DRIVER_PORTS: dict[str, DriverPort] = {}


def clear_drivers() -> None:
    """清空驱动注册表（主要用于测试隔离）。"""
    _REGISTERED_DRIVERS.clear()
    _INJECTED_DRIVER_PORTS.clear()


def register_driver_port(driver_kind: str, port: DriverPort) -> DriverCapability:
    """直接注册实现了 `DriverPort` 的驱动实例，并登记其能力声明。"""
    cap = port.capabilities()
    key = driver_kind or cap.kind
    _REGISTERED_DRIVERS[key] = cap
    _INJECTED_DRIVER_PORTS[key] = port
    return cap


def register_driver_capability_from_mapping(payload: Mapping[str, object]) -> DriverCapability:
    """校验并登记来自驱动插件 `plugin_api` 或 Hook 的驱动能力声明。"""
    cap = DriverCapability.from_payload(payload)
    _REGISTERED_DRIVERS[cap.kind] = cap
    return cap


def unregister_driver(driver_kind: str) -> bool:
    """按 kind 注销驱动。"""
    key = str(driver_kind or "").strip()
    _INJECTED_DRIVER_PORTS.pop(key, None)
    return _REGISTERED_DRIVERS.pop(key, None) is not None


def _sync_drivers_from_hooks(ctx: PluginContext) -> None:
    try:
        responses = invoke_hook(ctx, HOOK_DRIVER_CAPABILITIES)
    except Exception:
        return
    for item in tuple(responses or ()):
        if isinstance(item, DriverCapability):
            _REGISTERED_DRIVERS[item.kind] = item
        elif isinstance(item, Mapping) and item.get("kind"):
            try:
                register_driver_capability_from_mapping(item)
            except ValueError:
                continue


def list_drivers(ctx: PluginContext | None = None) -> tuple[DriverCapability, ...]:
    """列出所有已声明的驱动插件能力。"""
    if ctx is not None and not _REGISTERED_DRIVERS:
        _sync_drivers_from_hooks(ctx)
    return tuple(sorted(_REGISTERED_DRIVERS.values(), key=lambda item: item.kind))


def invoke_driver_apply_config(
    ctx: PluginContext,
    target: DriverTarget,
    *,
    driver_kind: str = "nut",
    remove: bool = False,
) -> DriverApplyConfigResult | None:
    """下发驱动目标配置（优先本地注入 DriverPort，其次通过 Hook 广播匹配）。"""
    port = _INJECTED_DRIVER_PORTS.get(driver_kind)
    if port is not None:
        try:
            return port.apply_config(target, remove=remove)
        except TypeError as exc:
            if "unexpected keyword argument 'remove'" in str(exc):
                return port.apply_config(target)  # type: ignore[call-arg]
            raise
    try:
        responses = invoke_hook(ctx,
            HOOK_DRIVER_APPLY_CONFIG,
            target=target.to_payload(),
            driver_kind=driver_kind,
            remove=remove,
        )
    except Exception:
        return None
    for item in tuple(responses or ()):
        if isinstance(item, DriverApplyConfigResult):
            return item
        if isinstance(item, Mapping) and "ok" in item:
            try:
                return DriverApplyConfigResult.from_payload(item)
            except ValueError:
                continue
    return None


def invoke_driver_probe_capabilities(
    ctx: PluginContext,
    target: DriverTarget,
    *,
    driver_kind: str = "nut",
) -> DriverCapabilityReport | None:
    """向对应驱动发起 UPS 能力探测（变量、instcmd、可写变量、quirks）。"""
    port = _INJECTED_DRIVER_PORTS.get(driver_kind)
    if port is not None:
        return port.probe_capabilities(target)
    try:
        responses = invoke_hook(ctx,
            HOOK_DRIVER_PROBE_CAPABILITIES,
            target=target.to_payload(),
            driver_kind=driver_kind,
        )
    except Exception:
        return None
    for item in tuple(responses or ()):
        if isinstance(item, DriverCapabilityReport):
            return item
        if isinstance(item, Mapping) and item.get("ups_id"):
            try:
                return DriverCapabilityReport.from_payload(item)
            except ValueError:
                continue
    return None


def invoke_driver_instcmd(
    ctx: PluginContext,
    target: DriverTarget,
    request: DriverInstcmdRequest,
    *,
    driver_kind: str = "nut",
) -> DriverInstcmdResult | None:
    """向对应驱动下发 UPS 瞬间控制指令。"""
    port = _INJECTED_DRIVER_PORTS.get(driver_kind)
    if port is not None:
        return port.instcmd(target, request)
    try:
        responses = invoke_hook(ctx,
            HOOK_DRIVER_INSTCMD,
            target=target.to_payload(),
            request=request.to_payload(),
            driver_kind=driver_kind,
        )
    except Exception:
        return None
    for item in tuple(responses or ()):
        if isinstance(item, DriverInstcmdResult):
            return item
        if isinstance(item, Mapping) and "ok" in item:
            try:
                return DriverInstcmdResult.from_payload(item)
            except ValueError:
                continue
    return None


def invoke_driver_discover(
    ctx: PluginContext,
    request: DriverDiscoverRequest,
) -> tuple[DriverDiscoverResult, ...]:
    """调用驱动插件执行设备发现（主机/节点/网络扫描）。"""
    results: list[DriverDiscoverResult] = []
    for port in _INJECTED_DRIVER_PORTS.values():
        results.append(port.discover(request))
    if results:
        return tuple(results)
    try:
        responses = invoke_hook(ctx, HOOK_DRIVER_DISCOVER, request=request.to_payload())
    except Exception:
        return ()
    for item in tuple(responses or ()):
        if isinstance(item, DriverDiscoverResult):
            results.append(item)
        elif isinstance(item, Mapping) and "ok" in item:
            try:
                results.append(DriverDiscoverResult.from_payload(item))
            except ValueError:
                continue
    return tuple(results)


def invoke_driver_snapshot(
    ctx: PluginContext,
    target: DriverTarget,
    *,
    driver_kind: str = "nut",
) -> UpsTelemetrySnapshot | None:
    """主动拉取一次指定目标的实时遥测快照。"""
    port = _INJECTED_DRIVER_PORTS.get(driver_kind)
    if port is not None:
        return port.snapshot(target)
    try:
        responses = invoke_hook(ctx,
            HOOK_DRIVER_SNAPSHOT,
            target=target.to_payload(),
            driver_kind=driver_kind,
        )
    except Exception:
        return None
    for item in tuple(responses or ()):
        if isinstance(item, UpsTelemetrySnapshot) and item.ups_id == target.ups_id:
            return item
        if isinstance(item, Mapping) and item.get("ups_id"):
            try:
                return UpsTelemetrySnapshot.from_payload(item)
            except ValueError:
                continue
    return None


def enrich_discovered_devices(
    ctx: PluginContext,
    devices: tuple[DiscoveredUpsDevice, ...] | list[DiscoveredUpsDevice],
    *,
    driver_kind: str,
    access_mode: str = "",
) -> list[dict[str, object]]:
    """序列化发现到的 UPS 设备并尝试附带只读厂商匹配摘要。"""
    enriched: list[dict[str, object]] = []
    default_bus = "snmp" if access_mode == "network" else ""
    for dev in devices:
        item = dev.to_payload()
        item["driver_kind"] = driver_kind
        matched = match_vendor_identity(
            VendorIdentity(
                usb_vid=dev.vendor_id,
                usb_pid=dev.product_id,
                device_mfr=dev.mfr,
                device_model=dev.model,
                sys_object_id=dev.sys_object_id,
                bus_type=dev.bus_type or default_bus,
            ),
            ctx=ctx,
        )
        if matched.matched and matched.profile is not None:
            item["matched_vendor_id"] = matched.profile.vendor_id
            item["matched_vendor_name"] = matched.profile.display_name_zh or matched.profile.display_name
        enriched.append(item)
    return enriched


def seed_pending_discovery_result(
    ctx: PluginContext,
    *,
    request_id: str,
    driver_kind: str,
    node_uuid: str = "",
) -> dict[str, object]:
    """在异步节点发现派发后写入初始 pending 状态到缓存。"""
    record: dict[str, object] = {
        "request_id": request_id,
        "driver_kind": driver_kind,
        "node_uuid": node_uuid,
        "status": "pending",
        "items": [],
        "total": 0,
        "error_code": "",
        "error_message": "",
    }
    ns = ctx.cache.namespace(CACHE_NS_DISCOVERY_RESULTS)
    ns.set(key=CacheKey({"request_id": request_id}), value=record, ttl_seconds=DISCOVERY_CACHE_TTL_SECONDS)
    return record


def get_discovery_result(ctx: PluginContext, request_id: str) -> dict[str, object]:
    """从 `ups_discovery_results` 缓存读取异步发现状态与设备列表。"""
    from .async_operations import get_operation_result
    operation = get_operation_result(ctx, request_id)
    if operation is not None:
        return operation
    ns = ctx.cache.namespace(CACHE_NS_DISCOVERY_RESULTS)
    cached = ns.get(key=CacheKey({"request_id": request_id}), default=None)
    if isinstance(cached, dict):
        items = cached.get("items") if isinstance(cached.get("items"), list) else []
        return {
            **cached,
            "request_id": str(cached.get("request_id") or request_id),
            "status": str(cached.get("status") or "pending"),
            "items": items,
            "total": int(cached.get("total") if cached.get("total") is not None else len(items)),
        }
    return {
        "request_id": request_id,
        "status": "pending",
        "items": [],
        "total": 0,
    }


def report_driver_discovery(
    ctx: PluginContext,
    report: DiscoveryReportInput,
) -> dict[str, object]:
    """接收驱动插件异步发现回执，写入缓存并推送 SSE 事件。"""
    items = enrich_discovered_devices(
        ctx,
        report.devices,
        driver_kind=report.driver_kind,
        access_mode="node" if report.node_uuid else "",
    )
    status = "completed" if report.ok else "failed"
    record: dict[str, object] = {
        "request_id": report.request_id,
        "driver_kind": report.driver_kind,
        "node_uuid": report.node_uuid,
        "status": status,
        "ok": report.ok,
        "items": items,
        "total": len(items),
        "error_code": report.error_code,
        "error_message": report.error_message,
    }
    ns = ctx.cache.namespace(CACHE_NS_DISCOVERY_RESULTS)
    ns.set(
        key=CacheKey({"request_id": report.request_id}),
        value=record,
        ttl_seconds=DISCOVERY_CACHE_TTL_SECONDS,
    )
    publish_ups_status_stream(ctx, EVENT_UPS_DISCOVERY_COMPLETED, record)
    return record


def discover_ups_devices(ctx: PluginContext, query: DiscoverInput, *, actor_user_id: int) -> dict[str, object]:
    from .async_operations import enqueue_discovery
    return enqueue_discovery(ctx, actor_user_id=actor_user_id, query=query)


def _discover_ups_devices_now(ctx: PluginContext, query: DiscoverInput) -> dict[str, object]:
    """触发已注册驱动发现 UPS，汇总同步设备列表、异步 request_ids 与错误信息。"""
    req = DriverDiscoverRequest(
        access_mode=query.access_mode,
        node_uuid=query.node_uuid,
        scan_targets=query.scan_targets,
        timeout_seconds=query.timeout_seconds,
    )
    results = invoke_driver_discover(ctx, req)
    if not results:
        return {"items": [], "total": 0, "pending_request_ids": [], "errors": [{"driver_kind": "", "error_code": "DRIVER_UNAVAILABLE", "error_message": "没有可用的设备发现驱动"}]}
    devices: list[dict[str, object]] = []
    request_ids: list[str] = []
    errors: list[dict[str, str]] = []

    for res in results:
        if res.error_code == "DISPATCHED":
            req_id = str(res.error_message or "").strip()
            if req_id:
                request_ids.append(req_id)
                seed_pending_discovery_result(
                    ctx,
                    request_id=req_id,
                    driver_kind=res.driver_kind,
                    node_uuid=query.node_uuid,
                )
            continue
        if res.devices:
            devices.extend(
                enrich_discovered_devices(
                    ctx,
                    res.devices,
                    driver_kind=res.driver_kind,
                    access_mode=query.access_mode,
                )
            )
        if not res.ok or res.error_code:
            errors.append(
                {
                    "driver_kind": res.driver_kind,
                    "error_code": res.error_code,
                    "error_message": res.error_message,
                }
            )

    return {
        "items": devices,
        "total": len(devices),
        "pending_request_ids": request_ids,
        "errors": errors,
    }
