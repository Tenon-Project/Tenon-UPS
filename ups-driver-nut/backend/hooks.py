"""ups-driver-nut 跨插件 Hook、API、事件与节点回传声明。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.plugin_sdk.hooks import node_action, plugin_api, plugin_hook, scheduler_job

from .contracts import (
    DriverDiscoverRequest,
    DriverInstcmdRequest,
    DriverTarget,
    validate_strict_mapping,
)
from .driver_service import NUT_CAPABILITY, NutDriverService
from .host_runtime import HostNutRuntimeManager
from .plugin_app import active_context, POLL_TASK_TYPE

ALLOWED_RUNTIME_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64", "loongarch64"})


@scheduler_job(id="nut-poll-all", schedule={"interval_seconds": 10}, task_type=POLL_TASK_TYPE, payload={}, single_instance=True)
def schedule_nut_poll() -> None:
    """周期调度占位：实际轮询由 worker 消费 POLL_TASK_TYPE 任务执行。"""
    return None


def _service() -> NutDriverService:
    """构造绑定当前插件上下文的 NUT 驱动服务。"""
    return NutDriverService(active_context())


def _runtime_mgr() -> HostNutRuntimeManager:
    """构造绑定当前插件上下文的宿主机运行时管理器。"""
    return HostNutRuntimeManager(active_context())


# ===== ups-core DriverPort 跨插件 Hook 实现 =====


@plugin_hook("ups.driver.capabilities")
def hook_nut_capabilities(_ctx, **_kwargs: Any) -> dict[str, object]:
    """向 ups-core 声明 NUT 驱动能力。"""
    return NUT_CAPABILITY.to_payload()


@plugin_hook("ups.driver.discover")
def hook_nut_discover(_ctx,
    request: Mapping[str, Any] | None = None,
    **_kwargs: Any,
) -> dict[str, object]:
    """响应 ups-core 设备发现请求。"""
    if not isinstance(request, Mapping):
        raise ValueError("ups.driver.discover request 必须是映射对象")
    req = DriverDiscoverRequest.from_payload(request)
    return _service().discover(req).to_payload()


@plugin_hook("ups.driver.apply_config")
def hook_nut_apply_config(_ctx,
    target: Mapping[str, Any] | None = None,
    driver_kind: str = "nut",
    remove: bool = False,
    **_kwargs: Any,
) -> dict[str, object] | None:
    """响应 ups-core 配置下发或清理请求。"""
    if str(driver_kind or "nut").strip() != "nut":
        return None
    if not isinstance(target, Mapping):
        raise ValueError("ups.driver.apply_config target 必须是映射对象")
    tgt = DriverTarget.from_payload(target)
    return _service().apply_config(tgt, remove=bool(remove)).to_payload()


@plugin_hook("ups.driver.snapshot")
def hook_nut_snapshot(_ctx,
    target: Mapping[str, Any] | None = None,
    driver_kind: str = "nut",
    **_kwargs: Any,
) -> dict[str, object] | None:
    """响应 ups-core 单台设备实时遥测拉取请求。"""
    if str(driver_kind or "nut").strip() != "nut":
        return None
    if not isinstance(target, Mapping):
        raise ValueError("ups.driver.snapshot target 必须是映射对象")
    tgt = DriverTarget.from_payload(target)
    return _service().snapshot(tgt).to_payload()


@plugin_hook("ups.driver.probe_capabilities")
def hook_nut_probe_capabilities(_ctx,
    target: Mapping[str, Any] | None = None,
    driver_kind: str = "nut",
    **_kwargs: Any,
) -> dict[str, object] | None:
    """响应 ups-core 设备控制能力探测请求。"""
    if str(driver_kind or "nut").strip() != "nut":
        return None
    if not isinstance(target, Mapping):
        raise ValueError("ups.driver.probe_capabilities target 必须是映射对象")
    tgt = DriverTarget.from_payload(target)
    return _service().probe_capabilities(tgt).to_payload()


@plugin_hook("ups.driver.instcmd")
def hook_nut_instcmd(_ctx,
    target: Mapping[str, Any] | None = None,
    request: Mapping[str, Any] | None = None,
    driver_kind: str = "nut",
    **_kwargs: Any,
) -> dict[str, object] | None:
    """响应 ups-core 即时控制指令请求。"""
    if str(driver_kind or "nut").strip() != "nut":
        return None
    if not isinstance(target, Mapping) or not isinstance(request, Mapping):
        raise ValueError("ups.driver.instcmd target 与 request 必须是映射对象")
    tgt = DriverTarget.from_payload(target)
    req = DriverInstcmdRequest.from_payload(request)
    return _service().instcmd(tgt, req).to_payload()


@plugin_hook("ups.driver.sync_policy")
def hook_nut_sync_policy(_ctx,
    snapshots: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] | None = None,
    hmac_key: str = "",
    **_kwargs: Any,
) -> dict[str, object]:
    """接收 ups-core 签名策略快照并同步下发给节点与宿主机。"""
    return _service().sync_policy_snapshots(snapshots or (), hmac_key=str(hmac_key or ""))


@plugin_hook("ups.driver.cancel_protection")
def hook_nut_cancel_protection(_ctx,
    node_uuid: str = "",
    run_id: str = "",
    ups_id: str = "",
    reason: str = "",
    action_ids: list[str] | None = None,
    **_kwargs: Any,
) -> dict[str, object]:
    """接收 ups-core 取消保护通知并下发到对应节点 ups-guard。"""
    return _service().cancel_node_protection(
        node_uuid=str(node_uuid or "").strip(),
        run_id=str(run_id or "").strip(),
        ups_id=str(ups_id or "").strip(),
        reason=str(reason or "").strip(),
        action_ids=list(action_ids or ()),
    )


@plugin_hook("ups.driver.protection_status")
def hook_protection_status(_ctx, node_uuid: str = "", request_id: str = "") -> dict[str, object]:
    """查询指定节点的保护动作执行状态。"""
    return _service().protection_status(node_uuid=node_uuid, request_id=request_id)


@plugin_hook("ups.driver.command_status")
def hook_command_status(_ctx, ups_id: str = "", request_id: str = "") -> dict[str, object]:
    """查询指定 UPS 设备异步指令的执行状态。"""
    return _service().command_status(ups_id=ups_id, request_id=request_id)


@plugin_hook("ups.driver.capability_status")
def hook_capability_status(_ctx, ups_id: str = "", request_id: str = "") -> dict[str, object]:
    """查询指定 UPS 设备能力探测的执行状态。"""
    return _service().capability_status(ups_id=ups_id, request_id=request_id)


@plugin_hook("ups.driver.wake_node")
def hook_wake_node(_ctx, sender_node_uuid: str, mac_address: str, broadcast_address: str, interface_ip: str, port: int, recovery_id: str) -> dict[str, object]:
    """接收节点唤醒请求，向发起节点派发 WOL 魔术包发送动作。"""
    return _service().wake_node(sender_node_uuid=sender_node_uuid, mac_address=mac_address, broadcast_address=broadcast_address, interface_ip=interface_ip, port=port, recovery_id=recovery_id)


@plugin_hook("ups.driver.stop_vms")
def hook_nut_stop_vms(_ctx,
    node_uuid: str = "",
    run_id: str = "",
    action_id: str = "",
    timeout_seconds: int = 30,
    **_kwargs: Any,
) -> dict[str, object]:
    """接收 ups-core stop_vms 保护动作并派发至节点。"""
    return _service().execute_node_protection_action(
        node_uuid=str(node_uuid or "").strip(),
        action_kind="stop_vms",
        run_id=str(run_id or "").strip(),
        action_id=str(action_id or "").strip(),
        timeout_seconds=int(timeout_seconds or 30),
    )


@plugin_hook("ups.driver.shutdown_node")
def hook_nut_shutdown_node(_ctx,
    node_uuid: str = "",
    run_id: str = "",
    action_id: str = "",
    delay_seconds: int = 0,
    reason: str = "",
    **_kwargs: Any,
) -> dict[str, object]:
    """接收 ups-core shutdown_node 保护动作并派发至节点。"""
    return _service().execute_node_protection_action(
        node_uuid=str(node_uuid or "").strip(),
        action_kind="shutdown_node",
        run_id=str(run_id or "").strip(),
        action_id=str(action_id or "").strip(),
        delay_seconds=int(delay_seconds or 0),
        reason=str(reason or "").strip(),
    )


# ===== 跨插件运行时管理 API =====


@plugin_api(
    name="nut.runtime.register",
    description="注册并校验宿主机 NUT 运行时归档包",
)
def api_nut_register_runtime(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """供部署向导或 CLI 调用的宿主机 NUT 运行时包注册 API。"""
    data = validate_strict_mapping(
        payload,
        required=frozenset({"version", "arch", "archive_path"}),
        optional=frozenset({"manifest_path", "expected_archive_sha256", "manifest", "runtime_name"}),
        context="nut.runtime.register",
    )
    arch = str(data["arch"] or "").strip()
    if arch not in ALLOWED_RUNTIME_ARCHES:
        raise ValueError(f"不支持的运行架构: {arch!r}")
    manifest = data.get("manifest")
    if manifest is not None and not isinstance(manifest, Mapping):
        raise ValueError("manifest 必须是对象")
    return _runtime_mgr().register_runtime(
        version=str(data["version"]),
        arch=arch,
        archive_path=str(data["archive_path"]),
        manifest_path=str(data.get("manifest_path") or ""),
        expected_archive_sha256=str(data.get("expected_archive_sha256") or ""),
        manifest=manifest,
        runtime_name=str(data.get("runtime_name") or "nut-runtime"),
    )


@plugin_api(
    name="nut.runtime.list",
    description="列出宿主机已注册的 NUT 运行时包与托管进程状态",
)
def api_nut_list_runtimes(_ctx, payload: Mapping[str, Any] | None = None) -> dict[str, object]:
    """查询宿主机运行时包与进程列表。"""
    if payload is not None:
        validate_strict_mapping(payload, optional=frozenset({"runtime_name"}), context="nut.runtime.list")
    mgr = _runtime_mgr()
    return {
        "runtimes": mgr.list_runtimes(),
        "processes": mgr.list_processes(),
    }


# ===== 节点端 node_to_panel 动作接收 =====


@node_action(
    name="state_changed",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_state_changed(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """处理节点上报的托管服务状态或动作完成事件。"""
    if not isinstance(payload, Mapping):
        raise ValueError("state_changed payload 必须是对象")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    if data.get("request_id") and data.get("status"):
        return _service().handle_node_action_completed(node_uuid, data)
    return {"acknowledged": True, "node_uuid": node_uuid, "service_id": str(data.get("service_id") or "")}


@node_action(
    name="output",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_output(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """缓冲节点 `run_process` 实时输出分片。"""
    if not isinstance(payload, Mapping):
        raise ValueError("output payload 必须是对象")
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    _service().handle_node_output_chunk(data)
    return {"buffered": True}


@node_action(
    name="snapshot_report",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_snapshot_report(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """接收节点侧主动增量或心跳回报的 UPS 遥测快照并转报 `ups-core`。"""
    if not isinstance(payload, Mapping):
        raise ValueError("snapshot_report payload 必须是对象")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    return _service().handle_node_snapshot_report(node_uuid, data)


@node_action(
    name="capabilities_report",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_capabilities_report(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """接收节点侧能力探测回报并转报 `ups-core`。"""
    if not isinstance(payload, Mapping):
        raise ValueError("capabilities_report payload 必须是对象")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    return _service().handle_node_capabilities_report(node_uuid, data)


@node_action(
    name="discover_report",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_discover_report(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """接收节点侧异步设备发现结果，补充厂商匹配后上报 `ups-core`。"""
    if not isinstance(payload, Mapping):
        raise ValueError("discover_report payload 必须是对象")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    return _service().handle_node_discover_report(node_uuid, data)


@node_action(
    name="offline_execution_report",
    needs_signature=True,
    direction="node_to_panel",
    protocol_version=1,
    channel="telemetry",
)
def on_node_offline_execution_report(_ctx, payload: Mapping[str, Any]) -> dict[str, object]:
    """接收节点 ups-guard 离线保护补报记录并转发 `ups-core`。"""
    if not isinstance(payload, Mapping):
        raise ValueError("offline_execution_report payload 必须是对象")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    data = payload.get("data") if isinstance(payload.get("data"), Mapping) else payload
    return _service().handle_node_offline_execution_report(node_uuid, data)
