"""UPS Core 跨插件 API、域事件监听与生命周期 Hook 声明。"""
from __future__ import annotations

from collections.abc import Mapping

from src.plugin_sdk import PluginContext
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.hooks import event, plugin_api, scheduler_job
from src.plugin_sdk.logger import Log
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.runtime import get_caller_plugin_id

from .constants import (
    VALIDITY_SWEEP_TASK_TYPE, DAILY_HEALTH_SCAN_TASK_TYPE, SCHEDULED_TEST_SWEEP_TASK_TYPE,
    API_DRIVER_REGISTER,
    API_DRIVER_REPORT_CAPABILITIES,
    API_DRIVER_REPORT_DISCOVERY,
    API_DRIVER_REPORT_SNAPSHOT,
    API_DRIVER_UNREGISTER,
    API_POLICY_SYNC,
    API_PROTECTION_REPORT_OFFLINE_RUN,
    API_VENDOR_MATCH,
    API_VENDOR_REGISTER,
    API_VENDOR_UNREGISTER,
)
from .contracts.driver_port import DriverCapabilityReport, UpsTelemetrySnapshot
from .contracts.vendor_port import VendorIdentity
from .serializers import (
    parse_discovery_report_payload,
    parse_offline_run_report_payload,
    validate_node_uuid_param,
)
from .services.device_service import ingest_telemetry_snapshot, save_capability_report
from .services.driver_service import (
    clear_drivers,
    register_driver_capability_from_mapping,
    report_driver_discovery,
    unregister_driver,
)
from .services.policy_engine import (
    record_offline_protection_run,
    sync_protection_policy_snapshots,
)
from .services.vendor_service import (
    clear_vendor_profiles,
    match_vendor_identity,
    register_vendor_profile_from_mapping,
    unregister_vendor_profile,
)


@scheduler_job(id="validity-sweep", schedule={"interval_seconds": 10}, task_type=VALIDITY_SWEEP_TASK_TYPE, payload={}, single_instance=True)
def schedule_validity_sweep() -> None:
    """每 10 秒调度一次连接有效性巡检 Worker。"""
    return None


@scheduler_job(id="daily-health", schedule={"interval_seconds": 86400}, task_type=DAILY_HEALTH_SCAN_TASK_TYPE, payload={}, single_instance=True)
def schedule_daily_health() -> None:
    """每 24 小时调度一次每日健康扫描 Worker。"""
    return None


@scheduler_job(id="scheduled-tests", schedule={"interval_seconds": 60}, task_type=SCHEDULED_TEST_SWEEP_TASK_TYPE, payload={}, single_instance=True)
def schedule_tests() -> None:
    """每 60 秒调度一次定时测试扫描 Worker。"""
    return None


def _active_ctx() -> PluginContext:
    """返回当前插件上下文（供 API 处理器复用）。"""
    return get_context()


@plugin_api(name="ups.driver.delegate_secret")
def api_driver_delegate_secret(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件申请代理注入 UPS 连接凭据（不落明文）。"""
    from .services.secret_service import delegate_connection_secret
    return delegate_connection_secret(_active_ctx(), payload, get_caller_plugin_id())


@plugin_api(name=API_DRIVER_REGISTER)
def api_driver_register(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件在启用/加载时注册其 `DriverCapability`。"""
    if not isinstance(payload, Mapping):
        raise ValueError("驱动注册载荷必须是字典")
    cap = register_driver_capability_from_mapping(payload)
    return {
        "registered": True,
        "kind": cap.kind,
        "display_name": cap.display_name,
    }


@plugin_api(name=API_DRIVER_UNREGISTER)
def api_driver_unregister(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件卸载时注销。"""
    if not isinstance(payload, Mapping):
        raise ValueError("驱动注销载荷必须是字典")
    driver_kind = str(payload.get("kind") or payload.get("driver_kind") or "").strip()
    removed = unregister_driver(driver_kind)
    return {"unregistered": removed, "kind": driver_kind}


@plugin_api(name=API_DRIVER_REPORT_SNAPSHOT)
def api_driver_report_snapshot(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件异步上报单台 UPS 遥测快照。"""
    snapshot = UpsTelemetrySnapshot.from_payload(payload)
    return ingest_telemetry_snapshot(_active_ctx(), snapshot)


@plugin_api(name=API_DRIVER_REPORT_CAPABILITIES)
def api_driver_report_capabilities(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件上报 UPS 变量集合、instcmd 集合、可写变量与 quirks。"""
    report = DriverCapabilityReport.from_payload(payload)
    return save_capability_report(_active_ctx(), report)


@plugin_api(name=API_DRIVER_REPORT_DISCOVERY)
def api_driver_report_discovery(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件上报节点异步设备发现结果，写入缓存并推送实时流事件。"""
    report = parse_discovery_report_payload(payload)
    return report_driver_discovery(_active_ctx(), report)


@plugin_api(name=API_VENDOR_REGISTER)
def api_vendor_register(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供厂商插件注册其 `VendorProfileSpec`。"""
    spec = register_vendor_profile_from_mapping(payload)
    return {
        "registered": True,
        "vendor_id": spec.vendor_id,
        "plugin_id": spec.plugin_id,
    }


@plugin_api(name=API_VENDOR_UNREGISTER)
def api_vendor_unregister(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供厂商插件卸载时注销画像。"""
    if not isinstance(payload, Mapping):
        raise ValueError("厂商注销载荷必须是字典")
    vendor_id = str(payload.get("vendor_id") or "").strip()
    removed = unregister_vendor_profile(vendor_id)
    return {"unregistered": removed, "vendor_id": vendor_id}


@plugin_api(name=API_VENDOR_MATCH)
def api_vendor_match(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """供驱动插件或上层服务按身份标识匹配最佳厂商画像。"""
    identity = VendorIdentity.from_payload(payload)
    try:
        ctx = _active_ctx()
    except RuntimeError:
        ctx = None
    matched = match_vendor_identity(identity, ctx=ctx)
    return matched.to_payload()


@plugin_api(name=API_POLICY_SYNC)
def api_policy_sync(_ctx, payload: Mapping[str, object] | None = None) -> dict[str, object]:
    """生成并签名保护策略快照下发给节点与宿主机驱动。"""
    target_node = ""
    if payload is not None:
        if not isinstance(payload, Mapping):
            raise ValueError("ups.policy.sync 载荷必须是对象")
        unknown = set(str(k) for k in payload.keys()) - {"node_uuid"}
        if unknown:
            raise ValueError(f"ups.policy.sync 包含未声明字段: {', '.join(sorted(unknown))}")
        if payload.get("node_uuid"):
            target_node = validate_node_uuid_param(payload["node_uuid"], field="node_uuid")
    return sync_protection_policy_snapshots(_active_ctx(), target_node_uuid=target_node)


@plugin_api(name=API_PROTECTION_REPORT_OFFLINE_RUN)
def api_protection_report_offline_run(_ctx, payload: Mapping[str, object]) -> dict[str, object]:
    """接收节点离线守护补报的保护执行记录并幂等入库。"""
    report = parse_offline_run_report_payload(payload)
    return record_offline_protection_run(_active_ctx(), report)


@event("system.plugin_loaded")
def on_any_plugin_loaded(_ctx, payload: object) -> None:
    """相邻 UPS 驱动或厂商插件加载后输出调试日志。"""
    payload = payload.data if isinstance(payload, PluginEvent) else payload
    if isinstance(payload, Mapping):
        pid = str(payload.get("plugin_id") or "")
        if pid.startswith("ups-vendor-"):
            clear_vendor_profiles()
        if pid.startswith("ups-"):
            Log.debug(f"[ups-core] 检测到关联插件加载: {pid}")


@event("system.plugin_unloaded")
def on_any_plugin_unloaded(_ctx, payload: object) -> None:
    """关联 UPS 驱动或厂商插件卸载时清理内存缓存条目。"""
    payload = payload.data if isinstance(payload, PluginEvent) else payload
    if isinstance(payload, Mapping):
        pid = str(payload.get("plugin_id") or "")
        if pid.startswith("ups-vendor-"):
            clear_vendor_profiles()
        elif pid.startswith("ups-driver-"):
            clear_drivers()
