"""NUT 驱动核心服务实现（`ups-core` DriverPort）。

实现 capabilities / discover / apply_config / snapshot / probe_capabilities / instcmd：
- `host` 与 `network` 模式：通过 `ctx.host_process` 管理运行时、配置、`upsd` 与驱动，
  并通过 `HostLoopbackNutTransport` 经 `127.0.0.1:<port>` 与本机 `upsd` 通信；
- `node` 模式：通过 `ctx.ops.dispatch_node_action` 向节点下发 `discover` / `apply_config` /
  `snapshot` / `instcmd` / `deploy_runtime` / `apply_policy`，绝不直连节点 3493 端口；
- 周期轮询（10 秒 `poll_all`）：支持独立目标间隔控制与指数退避重连，采集结果经
  `ctx.plugins.call_api("ups-core", "ups.driver.report_snapshot", ...)` 上报。
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import replace
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from src.plugin_sdk.cache_namespace import CacheKey
from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, RecordKey, UpdateRecord

from .config_generator import (
    derive_ups_name,
    redact_secrets,
    render_bundle_configs,
    render_upsmon_conf,
    resolve_target_secrets,
)
from .contracts import (
    DiscoveredUpsDevice,
    DriverApplyConfigResult,
    DriverCapability,
    DriverCapabilityReport,
    DriverDiscoverRequest,
    DriverDiscoverResult,
    DriverInstcmdRequest,
    DriverInstcmdResult,
    DriverTarget,
    UpsTelemetrySnapshot,
    ensure_safe_ups_id,
    utc_now_iso,
)
from .host_runtime import DEFAULT_HOST_UPSD_PORT, HostNutRuntimeManager
from .nut_client import NutClientError, NutProtocolError
from .nut_transport import build_host_nut_client
from .scanner_parser import merge_discovered_devices, parse_enumerated_devices, parse_nut_scanner_output

NUT_CAPABILITY = DriverCapability(
    kind="nut",
    display_name="NUT (Network UPS Tools)",
    supported_transports=("host", "node", "network"),
    features=frozenset({"discover", "apply_config", "snapshot", "instcmd", "set_var"}),
    version="1.0.0",
)

MANAGED_TARGET_MODEL = "NutManagedTarget"
DEFAULT_NODE_UPSD_PORT = 3493
BACKOFF_MIN_SECONDS = 10
BACKOFF_MAX_SECONDS = 300


def _coerce_scalar_vars(var_map: Mapping[str, Any]) -> Mapping[str, str | int | float | bool]:
    """将任意变量映射规范化为标量字典并冻结为只读 Mapping。"""
    out: dict[str, str | int | float | bool] = {}
    for key, value in var_map.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            continue
        if isinstance(value, (str, int, float, bool)):
            out[clean_key] = value
        else:
            out[clean_key] = str(value)
    return MappingProxyType(out)


def _system_actor(ctx: Any) -> dict[str, Any]:
    """构造系统操作者标识；上下文缺失 actor 时回退为插件系统身份。"""
    try:
        actor = ctx.actor_context
    except AttributeError:
        actor = None
    if isinstance(actor, Mapping):
        return dict(actor)
    return {"source": "plugin", "plugin_id": "ups-driver-nut", "is_system": True}


class NutDriverService:
    """实现 `ups-core` `DriverPort` 全部契约的 NUT 驱动服务。"""

    def __init__(self, ctx: Any) -> None:
        """记录插件上下文并初始化宿主机运行时管理器。"""
        self._ctx = ctx
        self._host_runtime = HostNutRuntimeManager(ctx)

    def capabilities(self) -> DriverCapability:
        """返回 NUT 驱动能力元数据。"""
        return NUT_CAPABILITY

    def discover(self, request: DriverDiscoverRequest | Mapping[str, Any]) -> DriverDiscoverResult:
        """根据接入模式执行宿主机 / SNMP 网络扫描或向节点派发异步 discover 动作。"""
        req = (
            request
            if isinstance(request, DriverDiscoverRequest)
            else DriverDiscoverRequest.from_payload(request)
        )
        subnet = req.scan_targets[0] if req.scan_targets else ""
        scan_snmp = req.access_mode == "network" or bool(req.scan_targets)
        scan_usb = req.access_mode != "network"
        scan_serial = req.access_mode != "network"

        if req.access_mode in {"host", "network"}:
            try:
                devices = self._host_runtime.run_host_scanner(
                    access_mode=req.access_mode,
                    scan_usb=scan_usb,
                    scan_serial=scan_serial,
                    scan_snmp=scan_snmp,
                    subnet=subnet,
                    timeout_seconds=float(req.timeout_seconds),
                )
            except TimeoutError:
                return DriverDiscoverResult(ok=False, driver_kind="nut", error_code="SCAN_TIMEOUT",
                                            error_message="设备扫描超时，请增加扫描时间")
            except (ValueError, RuntimeError, OSError):
                return DriverDiscoverResult(ok=False, driver_kind="nut", error_code="SCAN_FAILED",
                                            error_message="请检查 NUT 运行包、串口配置和设备访问权限")
            devices = self._enrich_devices_with_vendor_match(
                devices,
                access_mode=req.access_mode,
            )
            return DriverDiscoverResult(
                ok=True,
                driver_kind="nut",
                devices=devices,
            )

        payload: dict[str, Any] = {
            "scan_usb": scan_usb,
            "scan_serial": scan_serial,
            "scan_snmp": scan_snmp,
            "timeout_seconds": min(55, max(3, req.timeout_seconds)),
            "use_scanner": True,
        }
        if subnet:
            payload["cidr"] = subnet
        dispatched = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            req.node_uuid,
            'plugin:ups-driver-nut:discover',
            payload,
        )
        request_id = str(dispatched.get("request_id") or "")
        self._record_node_operation(
            request_id=request_id,
            action="discover",
            node_uuid=req.node_uuid,
            ups_id="",
        )
        return DriverDiscoverResult(
            ok=True,
            driver_kind="nut",
            devices=(),
            error_code="DISPATCHED",
            error_message=request_id,
        )

    def apply_config(
        self,
        target: DriverTarget | Mapping[str, Any],
        *,
        remove: bool = False,
    ) -> DriverApplyConfigResult:
        """持久化目标配置并应用到宿主机或对应节点。"""
        tgt = target if isinstance(target, DriverTarget) else DriverTarget.from_payload(target)
        ups_name = derive_ups_name(tgt)
        if remove:
            self._remove_target_record(tgt.ups_id)
        else:
            self._upsert_target_record(tgt)
        self._ctx.cache.namespace("nut_poll_state").delete(key=CacheKey({"ups_id": tgt.ups_id}))

        if tgt.access_mode in {"host", "network"}:
            host_targets = self._list_enabled_targets(access_modes=("host", "network"))
            if not host_targets:
                stopped = self._host_runtime.stop_all_host_services()
                return DriverApplyConfigResult(
                    ok=True,
                    ups_id=tgt.ups_id,
                    driver_kind="nut",
                    applied_ups_name=ups_name,
                    error_message=f"已停止宿主机进程: {', '.join(stopped)}",
                )
            secrets_map = self._resolve_secrets_map(host_targets)
            _admin_user, admin_password = self._host_runtime.get_or_create_host_admin_credentials()
            rendered = render_bundle_configs(
                host_targets,
                secrets_by_ups_id=secrets_map,
                upsd_port=DEFAULT_HOST_UPSD_PORT,
                admin_password=admin_password,
            )
            self._host_runtime.sync_host_services(host_targets, rendered)
            return DriverApplyConfigResult(
                ok=True,
                ups_id=tgt.ups_id,
                driver_kind="nut",
                applied_ups_name=ups_name,
            )

        node_targets = self._list_enabled_targets(access_modes=("node",), node_uuid=tgt.node_uuid)
        if not node_targets:
            payload: dict[str, Any] = {"remove": True}
        else:
            secrets_map = self._resolve_secrets_map(node_targets)
            _admin_user, admin_password = self._get_or_create_node_admin_credentials(tgt.node_uuid)
            rendered = render_bundle_configs(
                node_targets,
                secrets_by_ups_id=secrets_map,
                upsd_port=DEFAULT_NODE_UPSD_PORT,
                admin_password=admin_password,
            )
            payload = {
                "remove": False,
                "configs": rendered.to_node_payload(),
                "drivers": [
                    {
                        "ups_name": derive_ups_name(item),
                        "driver": item.driver or "usbhid-ups",
                    }
                    for item in node_targets
                ],
                "devices": self._build_node_device_grants(node_targets),
            }

        dispatched = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            tgt.node_uuid,
            'plugin:ups-driver-nut:apply_config',
            payload,
        )
        request_id = str(dispatched.get("request_id") or "")
        self._record_node_operation(
            request_id=request_id,
            action="apply_config",
            node_uuid=tgt.node_uuid,
            ups_id=tgt.ups_id,
            ups_name=ups_name,
        )
        return DriverApplyConfigResult(
            ok=True,
            ups_id=tgt.ups_id,
            driver_kind="nut",
            applied_ups_name=ups_name,
            error_code="DISPATCHED",
            error_message=request_id,
        )

    def snapshot(self, target: DriverTarget | Mapping[str, Any]) -> UpsTelemetrySnapshot:
        """采集单台 UPS 快照：宿主机/网络经回环 TCP，节点经 `node_action` 派发（不直连节点 3493）。"""
        tgt = target if isinstance(target, DriverTarget) else DriverTarget.from_payload(target)
        ups_name = derive_ups_name(tgt)
        if tgt.access_mode in {"host", "network"}:
            return self._collect_host_snapshot(tgt, ups_name=ups_name)

        dispatched = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            tgt.node_uuid,
            'plugin:ups-driver-nut:snapshot',
            {"ups_names": [ups_name], "force_full": True},
        )
        request_id = str(dispatched.get("request_id") or "")
        self._record_node_operation(
            request_id=request_id,
            action="snapshot",
            node_uuid=tgt.node_uuid,
            ups_id=tgt.ups_id,
            ups_name=ups_name,
        )
        return UpsTelemetrySnapshot(
            ups_id=tgt.ups_id,
            driver_kind="nut",
            collected_at=utc_now_iso(),
            raw_status="PENDING",
            data_stale=False,
            comm_ok=True,
            variables=MappingProxyType({"request_id": request_id, "dispatched": True}),
        )

    def probe_capabilities(self, target: DriverTarget | Mapping[str, Any]) -> DriverCapabilityReport:
        """探测目标 UPS 支持的 NUT 命令、可写变量与只读变量并上报 `ups-core`。"""
        tgt = target if isinstance(target, DriverTarget) else DriverTarget.from_payload(target)
        ups_name = derive_ups_name(tgt)
        if tgt.access_mode == "node":
            dispatched = self._ctx.ops.dispatch_node_action(
                _system_actor(self._ctx),
                tgt.node_uuid,
                'plugin:ups-driver-nut:probe_capabilities',
                {
                    "ups_id": tgt.ups_id,
                    "ups_name": ups_name,
                    "port": DEFAULT_NODE_UPSD_PORT,
                },
            )
            request_id = str(dispatched.get("request_id") or "")
            self._record_node_operation(
                request_id=request_id,
                action="probe_capabilities",
                node_uuid=tgt.node_uuid,
                ups_id=tgt.ups_id,
                ups_name=ups_name,
            )
            return DriverCapabilityReport(
                ups_id=tgt.ups_id,
                driver_kind="nut",
                quirks=(f"node_dispatched:{request_id}",),
                probed_at=utc_now_iso(),
            )
        client = build_host_nut_client(self._ctx.host_process, port=DEFAULT_HOST_UPSD_PORT)
        vars_list, rw_list, cmds_list = client.list_capabilities(ups_name)
        writable_vars: dict[str, Mapping[str, object]] = {}
        for rw_item in rw_list:
            writable_vars[rw_item.name] = MappingProxyType(
                {"value": rw_item.value, "type": "string"}
            )
        report = DriverCapabilityReport(
            ups_id=tgt.ups_id,
            driver_kind="nut",
            variables=tuple(sorted(item.name for item in vars_list)),
            instcmds=tuple(sorted(item.name for item in cmds_list)),
            writable_vars=MappingProxyType(writable_vars),
            probed_at=utc_now_iso(),
        )
        self._report_capabilities_to_core(report)
        return report

    def instcmd(
        self,
        target: DriverTarget | Mapping[str, Any],
        request: DriverInstcmdRequest | Mapping[str, Any],
    ) -> DriverInstcmdResult:
        """执行 NUT INSTCMD 即时命令（瞬态解析凭据并严禁回显或记录明文）。"""
        tgt = target if isinstance(target, DriverTarget) else DriverTarget.from_payload(target)
        req = (
            request
            if isinstance(request, DriverInstcmdRequest)
            else DriverInstcmdRequest.from_payload(request)
        )
        ups_name = derive_ups_name(tgt)
        secrets_obj = resolve_target_secrets(self._ctx, tgt) if tgt.secret_ref else None
        secret_values = secrets_obj.all_non_empty() if secrets_obj else ()
        cmd_param = str(req.params.get("parameter") or "")

        if tgt.access_mode in {"host", "network"}:
            admin_user, admin_password = self._host_runtime.get_or_create_host_admin_credentials()
            password = (
                secrets_obj.nut_password if (secrets_obj and secrets_obj.nut_password) else admin_password
            )
            secret_values = (*secret_values, password)
            try:
                client = build_host_nut_client(
                    self._ctx.host_process,
                    port=DEFAULT_HOST_UPSD_PORT,
                    username=admin_user,
                    password=password,
                )
                result = client.instcmd(ups_name, req.command, cmd_param or None)
                return DriverInstcmdResult(
                    ok=True,
                    ups_id=tgt.ups_id,
                    command=req.command,
                    response_code="OK",
                    message=redact_secrets(result.raw_response, secret_values),
                )
            except (NutClientError, NutProtocolError) as exc:
                return DriverInstcmdResult(
                    ok=False,
                    ups_id=tgt.ups_id,
                    command=req.command,
                    response_code="ERROR",
                    message=redact_secrets(str(exc), secret_values),
                )

        admin_user, admin_password = self._get_or_create_node_admin_credentials(tgt.node_uuid)
        password = secrets_obj.nut_password if (secrets_obj and secrets_obj.nut_password) else admin_password
        payload: dict[str, Any] = {
            "ups_name": ups_name,
            "command": req.command,
            "username": admin_user,
            "password": password,
        }
        if cmd_param:
            payload["parameter"] = cmd_param
        dispatched = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            tgt.node_uuid,
            'plugin:ups-driver-nut:instcmd',
            payload,
        )
        request_id = str(dispatched.get("request_id") or "")
        self._record_node_operation(
            request_id=request_id,
            action="instcmd",
            node_uuid=tgt.node_uuid,
            ups_id=tgt.ups_id,
            ups_name=ups_name,
        )
        return DriverInstcmdResult(
            ok=True,
            ups_id=tgt.ups_id,
            command=req.command,
            response_code="DISPATCHED",
            message=request_id,
        )

    # ===== 周期轮询与指数退避 =====

    def poll_all(self, *, now_ts: float | None = None) -> dict[str, Any]:
        """执行全量托管 UPS 轮询（10 秒调度驱动，内部按设备间隔与指数退避节流）。"""
        now = float(now_ts if now_ts is not None else time.time())
        targets = self._list_enabled_targets()
        polled = 0
        skipped_backoff = 0
        dispatched_nodes = 0
        errors = 0

        node_groups: dict[str, list[DriverTarget]] = {}
        for target in targets:
            state = self._get_poll_state(target.ups_id)
            next_due = float(state.get("next_poll_at") or 0)
            if now < next_due:
                skipped_backoff += 1
                continue

            if target.access_mode in {"host", "network"}:
                ups_name = derive_ups_name(target)
                snap = self._collect_host_snapshot(target, ups_name=ups_name)
                if not snap.comm_ok:
                    errors += 1
                    self._mark_poll_failure(target, error=snap.error_message, now_ts=now)
                else:
                    polled += 1
                    self._mark_poll_success(target, now_ts=now)
                self._report_snapshot_to_core(snap)
            else:
                node_groups.setdefault(target.node_uuid, []).append(target)

        for node_uuid, node_targets in node_groups.items():
            ups_names = [derive_ups_name(t) for t in node_targets]
            try:
                dispatched = self._ctx.ops.dispatch_node_action(
                    _system_actor(self._ctx),
                    node_uuid,
                    'plugin:ups-driver-nut:snapshot',
                    {"ups_names": ups_names, "force_full": False, "heartbeat_seconds": 60},
                )
                request_id = str(dispatched.get("request_id") or "")
                self._record_node_operation(
                    request_id=request_id,
                    action="snapshot",
                    node_uuid=node_uuid,
                    ups_id=",".join(t.ups_id for t in node_targets),
                    ups_name=",".join(ups_names),
                )
                for target in node_targets:
                    self._mark_poll_success(target, now_ts=now)
                dispatched_nodes += 1
            except Exception as exc:
                errors += len(node_targets)
                for target in node_targets:
                    self._mark_poll_failure(target, error=str(exc), now_ts=now)

        return {
            "total_targets": len(targets),
            "polled_host": polled,
            "dispatched_nodes": dispatched_nodes,
            "skipped_backoff": skipped_backoff,
            "errors": errors,
        }

    def handle_node_snapshot_report(self, node_uuid: str, data: Mapping[str, Any]) -> dict[str, Any]:
        """处理节点端主动推送的 `snapshot_report` 并转换成 `ups-core` 标准遥测上报。"""
        ups_name = str(data.get("ups_name") or "").strip()
        variables = data.get("variables")
        if not ups_name or not isinstance(variables, Mapping):
            raise ValueError("snapshot_report 缺少 ups_name 或 variables")
        target = self._find_node_target_by_ups_name(node_uuid, ups_name)
        if target is None:
            return {"ignored": True, "reason": "unknown_target", "ups_name": ups_name}
        snap = self._vars_to_snapshot(target.ups_id, variables)
        self._report_snapshot_to_core(snap)
        return {"reported": True, "ups_id": target.ups_id, "ups_name": ups_name}

    def handle_node_capabilities_report(self, node_uuid: str, data: Mapping[str, Any]) -> dict[str, Any]:
        """处理节点端上报的 `capabilities_report` 并转报 `ups-core`。"""
        if not isinstance(data, Mapping):
            raise ValueError("capabilities_report data 必须是映射对象")
        request_id = str(data.get("request_id") or "").strip()
        op_meta = (
            self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
            if request_id
            else None
        )
        raw_ups_id = str(data.get("ups_id") or "").strip()
        if not raw_ups_id and isinstance(op_meta, Mapping):
            raw_ups_id = str(op_meta.get("ups_id") or "").strip()
        if not raw_ups_id:
            ups_name = str(data.get("ups_name") or "").strip()
            if ups_name:
                target = self._find_node_target_by_ups_name(node_uuid, ups_name)
                if target is not None:
                    raw_ups_id = target.ups_id
        ups_id = ensure_safe_ups_id(raw_ups_id, field_name="capabilities_report.ups_id")
        if isinstance(op_meta, Mapping) and (op_meta.get("node_uuid") != node_uuid or op_meta.get("action") != "probe_capabilities" or op_meta.get("ups_id") != ups_id):
            raise ValueError("能力回执与请求作用域不匹配")
        if not any(target.ups_id == ups_id for target in self._list_enabled_targets(access_modes=("node",), node_uuid=node_uuid)):
            raise ValueError("UPS 不属于上报节点")

        raw_vars = data.get("variables") or ()
        if not isinstance(raw_vars, (list, tuple)):
            raise ValueError("capabilities_report.variables 必须是列表")
        variables = tuple(sorted({str(item).strip() for item in raw_vars if str(item).strip()}))

        raw_cmds = data.get("instcmds") or ()
        if not isinstance(raw_cmds, (list, tuple)):
            raise ValueError("capabilities_report.instcmds 必须是列表")
        instcmds = tuple(sorted({str(item).strip() for item in raw_cmds if str(item).strip()}))

        raw_rw = data.get("writable_vars") or {}
        if not isinstance(raw_rw, Mapping):
            raise ValueError("capabilities_report.writable_vars 必须是对象")
        writable_vars: dict[str, Mapping[str, object]] = {}
        for var_name, meta in raw_rw.items():
            clean_name = str(var_name or "").strip()
            if not clean_name or not isinstance(meta, Mapping):
                continue
            writable_vars[clean_name] = MappingProxyType({str(k): v for k, v in meta.items()})

        raw_quirks = data.get("quirks") or ()
        if not isinstance(raw_quirks, (list, tuple)):
            raise ValueError("capabilities_report.quirks 必须是列表")
        quirks = tuple(str(item).strip() for item in raw_quirks if str(item).strip())

        raw_probed_at = data.get("probed_at")
        if isinstance(raw_probed_at, str) and raw_probed_at.strip():
            probed_at = raw_probed_at.strip()
        elif isinstance(raw_probed_at, (int, float)) and not isinstance(raw_probed_at, bool):
            probed_at = datetime.fromtimestamp(float(raw_probed_at), tz=timezone.utc).isoformat()
        else:
            probed_at = utc_now_iso()

        report = DriverCapabilityReport(
            ups_id=ups_id,
            driver_kind="nut",
            variables=variables,
            instcmds=instcmds,
            writable_vars=MappingProxyType(writable_vars),
            quirks=quirks,
            probed_at=probed_at,
        )
        self._report_capabilities_to_core(report)
        if request_id and isinstance(op_meta, Mapping):
            self._ctx.cache.namespace("nut_node_ops").set(key=CacheKey({"request_id": request_id}), value={**dict(op_meta), "confirmed": True, "state": "succeeded"}, ttl_seconds=3600)
        return {
            "reported": True,
            "ups_id": ups_id,
            "node_uuid": node_uuid,
            "request_id": request_id,
            "variables_count": len(variables),
            "instcmds_count": len(instcmds),
            "writable_vars_count": len(writable_vars),
        }

    def handle_node_discover_report(self, node_uuid: str, data: Mapping[str, Any]) -> dict[str, Any]:
        """处理节点端 `discover_report`，补充厂商匹配后转报 `ups-core`。"""
        if not isinstance(data, Mapping):
            raise ValueError("discover_report data 必须是映射对象")
        request_id = str(data.get("request_id") or "").strip()
        effective_node = str(node_uuid or data.get("node_uuid") or "").strip()
        if not effective_node and request_id:
            op_meta = self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
            if isinstance(op_meta, Mapping):
                effective_node = str(op_meta.get("node_uuid") or "").strip()

        ok = bool(data.get("ok", True))
        error_code = str(data.get("error_code") or "").strip()[:64]
        error_message = str(data.get("error_message") or "").strip()[:512]

        raw_devices = data.get("devices")
        if raw_devices is None:
            raw_devices = data.get("candidates") or ()
        if not isinstance(raw_devices, (list, tuple)):
            raise ValueError("discover_report.devices 必须是列表")

        parsed_devices: list[DiscoveredUpsDevice] = []
        for item in raw_devices:
            if not isinstance(item, Mapping):
                continue
            parsed_devices.append(self._coerce_discovered_device(item, node_uuid=effective_node))

        enum_devices: list[DiscoveredUpsDevice] = []
        if isinstance(data.get("enumerated"), Mapping):
            enum_devices = parse_enumerated_devices(
                data["enumerated"],
                access_mode="node",
                node_uuid=effective_node,
            )

        merged = merge_discovered_devices(parsed_devices, enum_devices)
        enriched = self._enrich_devices_with_vendor_match(merged, access_mode="node")
        report_payload: dict[str, Any] = {
            "request_id": request_id,
            "driver_kind": "nut",
            "node_uuid": effective_node,
            "ok": ok,
            "devices": [dev.to_payload() for dev in enriched],
            "error_code": error_code,
            "error_message": error_message,
        }
        if not request_id:
            return {"reported": False, "reason": "missing_request_id", **report_payload}
        self._report_discovery_to_core(report_payload)
        return {"reported": True, **report_payload}

    def handle_node_output_chunk(self, data: Mapping[str, Any]) -> None:
        """缓存节点 `output` 分片，便于汇总 discover/snapshot 标准输出。"""
        ctx_meta = data.get("context") if isinstance(data.get("context"), Mapping) else {}
        request_id = str(data.get("request_id") or ctx_meta.get("request_id") or "").strip()
        if not request_id:
            return
        stream = str(data.get("stream") or "stdout").strip()
        if stream not in {"stdout", "stderr"}:
            stream = "stdout"
        chunk = str(data.get("chunk") or data.get("text") or "")
        if not chunk:
            return
        ns = self._ctx.cache.namespace("nut_node_output")
        key = CacheKey({"request_id": request_id, "stream": stream})
        existing = ns.get(key=key, default="") or ""
        combined = f"{existing}{chunk}"
        if len(combined.encode("utf-8", errors="ignore")) <= 250_000:
            ns.set(key=key, value=combined, ttl_seconds=3600)

    def handle_node_action_completed(self, node_uuid: str, data: Mapping[str, Any]) -> dict[str, Any]:
        """处理节点动作执行回执，解析结果或合并缓冲区输出上报 ups-core。"""
        request_id = str(data.get("request_id") or "").strip()
        action = str(data.get("action") or "").strip()
        status = str(data.get("status") or "").strip()
        op_meta = (
            self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
            if request_id
            else None
        )
        if not action and isinstance(op_meta, Mapping):
            action = str(op_meta.get("action") or "")

        result_payload = data.get("result") if isinstance(data.get("result"), Mapping) else {}
        if isinstance(op_meta, Mapping) and str(op_meta.get("node_uuid")) != node_uuid:
            raise ValueError("节点回执与请求作用域不匹配")
        if isinstance(op_meta, Mapping) and action != op_meta.get("action"):
            raise ValueError("节点回执与请求动作不匹配")
        if action == "probe_capabilities" and isinstance(op_meta, Mapping) and (status == "failed" or result_payload.get("status") == "failed"):
            self._ctx.cache.namespace("nut_node_ops").set(key=CacheKey({"request_id": request_id}), value={**dict(op_meta), "confirmed": True, "state": "failed"}, ttl_seconds=3600)
            return {"request_id": request_id, "state": "failed"}
        if action == "instcmd" and isinstance(op_meta, Mapping):
            acknowledged = result_payload.get("ok") is True or result_payload.get("status") == "ok" and result_payload.get("exit_code") == 0 and not result_payload.get("timed_out")
            state = "succeeded" if status == "succeeded" and acknowledged else "failed"
            self._ctx.cache.namespace("nut_node_ops").set(key=CacheKey({"request_id": request_id}), value={**dict(op_meta), "confirmed": True, "state": state}, ttl_seconds=3600)
            return {"request_id": request_id, "state": state}
        if action == "protection_action" and isinstance(op_meta, Mapping):
            shutdown_accepted = status == "succeeded" and result_payload.get("ok") is True and result_payload.get("action_kind") == op_meta.get("action_kind") and result_payload.get("status") in {"scheduled", "succeeded"}
            state = str(result_payload.get("status") or status)
            if result_payload.get("ok") is False or status == "failed":
                state = "failed"
            if state not in {"succeeded", "skipped", "failed"}:
                state = "running"
            self._ctx.cache.namespace("nut_node_ops").set(key=CacheKey({"request_id": request_id}), value={**dict(op_meta), "confirmed": state != "running", "state": state, "shutdown_accepted": shutdown_accepted}, ttl_seconds=3600)
            return {"request_id": request_id, "state": state}
        if action == "discover":
            # 操作记录缺失时视为孤立/部分输出：recovery=ignore_partial_output，
            # 只采用本次回执里的结构化枚举结果。
            buffered = ""
            if isinstance(op_meta, Mapping) and op_meta.get("action") == "discover":
                buffered = (
                    self._ctx.cache.namespace("nut_node_output").get(
                        key=CacheKey({"request_id": request_id, "stream": "stdout"}),
                        default="",
                    )
                    or ""
                )
            scanner_devices = parse_nut_scanner_output(
                str(buffered),
                access_mode="node",
                node_uuid=node_uuid,
            )
            enum_devices = parse_enumerated_devices(
                result_payload.get("enumerated") or {},
                access_mode="node",
                node_uuid=node_uuid,
            )
            merged = merge_discovered_devices(scanner_devices, enum_devices)
            return {
                "request_id": request_id,
                "action": "discover",
                "status": status,
                "devices": [item.to_payload() for item in merged],
            }

        if action == "snapshot" and status == "succeeded":
            reported = 0
            for item in result_payload.get("results") or ():
                if not isinstance(item, Mapping):
                    continue
                vars_map = item.get("variables")
                ups_name = str(item.get("ups_name") or "").strip()
                if ups_name and isinstance(vars_map, Mapping) and vars_map:
                    res = self.handle_node_snapshot_report(
                        node_uuid,
                        {"ups_name": ups_name, "variables": vars_map},
                    )
                    if res.get("reported"):
                        reported += 1
            return {"request_id": request_id, "action": "snapshot", "reported": reported}

        return {"request_id": request_id, "action": action, "status": status}

    # ===== 保护策略快照同步、取消、节点动作与离线补报 =====

    def _render_snapshot_upsmon_conf(
        self,
        *,
        node_uuid: str,
        rules: Mapping[str, Any],
        is_host: bool,
    ) -> str:
        """依据策略快照中的馈线监控列表渲染 upsmon MONITOR/POWERVALUE 配置。"""
        upsmon = rules.get("upsmon") if isinstance(rules.get("upsmon"), Mapping) else {}
        monitors = upsmon.get("monitors") if isinstance(upsmon.get("monitors"), list) else []
        if not monitors:
            return ""
        min_supplies = max(1, min(16, int(upsmon.get("minsupplies") or rules.get("min_supplies") or 1)))
        targets: list[DriverTarget] = []
        power_values: dict[str, int] = {}
        for mon in monitors:
            if not isinstance(mon, Mapping):
                continue
            uid = str(mon.get("ups_id") or "").strip()
            uname = str(mon.get("ups_name") or "").strip()
            if not uid or not uname:
                continue
            pv = max(0, min(16, int(mon.get("powervalue") or 1)))
            power_values[uid] = pv
            targets.append(
                DriverTarget(
                    ups_id=uid,
                    access_mode="host" if is_host else "node",
                    node_uuid="" if is_host else node_uuid,
                    driver="usbhid-ups",
                    port="auto",
                    ups_name=uname,
                )
            )
        if not targets:
            return ""
        if is_host:
            _user, mon_pw = self._host_runtime.get_or_create_host_admin_credentials()
            listen_port = DEFAULT_HOST_UPSD_PORT
            mon_user = _user
            shutdown_cmd = "ups-guard final-shutdown --source upsmon --state-dir ups_policy"
        else:
            _user, mon_pw = self._get_or_create_node_admin_credentials(node_uuid)
            listen_port = DEFAULT_NODE_UPSD_PORT
            mon_user = _user
            shutdown_cmd = "ups-guard final-shutdown --source upsmon --state-dir retained/ups_policy"
        return render_upsmon_conf(
            targets,
            listen_port=listen_port,
            monitor_user=mon_user,
            monitor_password=mon_pw,
            min_supplies=min_supplies,
            power_values=power_values,
            shutdown_cmd=shutdown_cmd,
        )

    def sync_policy_snapshots(
        self,
        snapshots: Iterable[Mapping[str, Any]],
        *,
        hmac_key: str = "",
    ) -> dict[str, Any]:
        """将 ups-core 下发的签名策略快照同步到对应节点及宿主机。"""
        dispatched: list[dict[str, Any]] = []
        host_synced = False
        for snap in snapshots:
            if not isinstance(snap, Mapping):
                continue
            node_uuid = str(snap.get("node_uuid") or "").strip()
            rules = snap.get("rules") if isinstance(snap.get("rules"), Mapping) else {}
            policy_id = str(snap.get("policy_id") or "").strip()
            policy_version = int(snap.get("policy_version") or 1)
            signature = str(snap.get("signature") or "").strip()
            if not policy_id or not signature:
                continue

            if not node_uuid or node_uuid == "host":
                upsmon_conf = self._render_snapshot_upsmon_conf(node_uuid="host", rules=rules, is_host=True)
                self._host_runtime.sync_host_protection(snap, upsmon_conf=upsmon_conf, hmac_key=hmac_key)
                host_synced = True
                continue

            upsmon_conf = self._render_snapshot_upsmon_conf(node_uuid=node_uuid, rules=rules, is_host=False)
            payload: dict[str, Any] = {
                "policy_id": policy_id,
                "policy_version": policy_version,
                "signature": signature,
                "rules": dict(rules),
                "issued_at": snap.get("issued_at"),
                "expires_at": snap.get("expires_at"),
                "nonce": str(snap.get("nonce") or ""),
            }
            if hmac_key:
                payload["hmac_key"] = hmac_key
            if upsmon_conf:
                payload["upsmon_conf"] = upsmon_conf

            res = self._ctx.ops.dispatch_node_action(
                _system_actor(self._ctx),
                node_uuid,
                'plugin:ups-driver-nut:apply_policy',
                payload,
            )
            req_id = str(res.get("request_id") or "")
            self._record_node_operation(
                request_id=req_id,
                action="apply_policy",
                node_uuid=node_uuid,
                ups_id=policy_id,
            )
            dispatched.append({"node_uuid": node_uuid, "request_id": req_id, "policy_version": policy_version})

            # 若包含 host/network UPS 的馈线，同时同步宿主机侧保护快照
            feeds = rules.get("feeds") if isinstance(rules.get("feeds"), list) else []
            if any(isinstance(f, Mapping) and f.get("access_mode") in {"host", "network"} for f in feeds):
                host_upsmon = self._render_snapshot_upsmon_conf(node_uuid="host", rules=rules, is_host=True)
                self._host_runtime.sync_host_protection(snap, upsmon_conf=host_upsmon, hmac_key=hmac_key)
                host_synced = True

        return {"dispatched": dispatched, "host_synced": host_synced}

    def cancel_node_protection(
        self,
        *,
        node_uuid: str,
        run_id: str,
        ups_id: str = "",
        reason: str = "",
        action_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """向节点下发 cancel_protection 指令取消延时关机。"""
        if not node_uuid or node_uuid == "host":
            return {"ok": True, "status": "host_noop"}
        res = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            node_uuid,
            'plugin:ups-driver-nut:cancel_protection',
            {"run_id": run_id, "ups_id": ups_id, "reason": reason, "action_ids": list(action_ids or ())},
        )
        req_id = str(res.get("request_id") or "")
        self._record_node_operation(
            request_id=req_id,
            action="cancel_protection",
            node_uuid=node_uuid,
            ups_id=ups_id,
        )
        return {"ok": True, "status": "dispatched", "request_id": req_id}

    def wake_node(self, *, sender_node_uuid: str, mac_address: str, broadcast_address: str, interface_ip: str, port: int, recovery_id: str) -> dict[str, Any]:
        """向发起节点派发 WOL 唤醒动作，携带目标 MAC、广播地址与恢复单号。"""
        response = self._ctx.ops.dispatch_node_action(_system_actor(self._ctx), sender_node_uuid, 'plugin:ups-driver-nut:wake_node', {"mac_address": mac_address, "broadcast_address": broadcast_address, "interface_ip": interface_ip, "port": port, "recovery_id": recovery_id})
        return {"ok": bool(response.get("request_id")), "status": "dispatched", "request_id": response.get("request_id", "")}

    def command_status(self, *, ups_id: str, request_id: str) -> dict[str, Any]:
        """查询 instcmd 异步指令的操作记录状态。"""
        record = self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
        if not isinstance(record, Mapping) or record.get("ups_id") != ups_id or record.get("action") != "instcmd":
            return {"confirmed": False, "state": "running"}
        return {"confirmed": record.get("confirmed") is True, "state": str(record.get("state") or "running")}

    def capability_status(self, *, ups_id: str, request_id: str) -> dict[str, Any]:
        """查询 probe_capabilities 异步探测的操作记录状态。"""
        record = self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
        if not isinstance(record, Mapping) or record.get("ups_id") != ups_id or record.get("action") != "probe_capabilities":
            return {"confirmed": False, "state": "running"}
        return {"confirmed": record.get("confirmed") is True, "state": str(record.get("state") or "running")}

    def protection_status(self, *, node_uuid: str, request_id: str) -> dict[str, Any]:
        """查询保护动作执行状态；shutdown_node 需节点离线且过延时才判定完成。"""
        record = self._ctx.cache.namespace("nut_node_ops").get(key=CacheKey({"request_id": request_id}))
        if not isinstance(record, Mapping) or record.get("node_uuid") != node_uuid or record.get("action") != "protection_action":
            return {"confirmed": False, "state": "running"}
        if record.get("action_kind") == "shutdown_node" and record.get("state") != "failed":
            if record.get("shutdown_accepted") is not True:
                return {"confirmed": False, "state": "running"}
            if time.time() < float(record.get("not_before", 0)):
                return {"confirmed": False, "state": "running"}
            counts = self._ctx.nodes.count(node_ids=(node_uuid,))
            if counts.total != 1 or counts.online != 0:
                return {"confirmed": False, "state": "running"}
            return {"confirmed": True, "state": "succeeded"}
        return {"confirmed": record.get("confirmed") is True, "state": str(record.get("state") or "running")}

    def execute_node_protection_action(
        self,
        *,
        node_uuid: str,
        action_kind: str,
        run_id: str,
        action_id: str,
        delay_seconds: int = 0,
        reason: str = "",
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """向节点派发保护动作（stop_vms / shutdown_node）。"""
        if not node_uuid:
            return {"ok": False, "status": "failed", "error": "missing_node_uuid"}
        res = self._ctx.ops.dispatch_node_action(
            _system_actor(self._ctx),
            node_uuid,
            'plugin:ups-driver-nut:protection_action',
            {
                "action_kind": action_kind,
                "run_id": run_id,
                "action_id": action_id,
                "node_uuid": node_uuid,
                "delay_seconds": int(delay_seconds),
                "reason": reason,
                "virsh_timeout_seconds": int(timeout_seconds),
            },
        )
        req_id = str(res.get("request_id") or "")
        self._record_node_operation(
            request_id=req_id,
            action="protection_action",
            node_uuid=node_uuid,
            ups_id=run_id,
            action_kind=action_kind,
            not_before=time.time() + int(delay_seconds),
        )
        return {"ok": True, "status": "dispatched", "request_id": req_id}

    def handle_node_offline_execution_report(self, node_uuid: str, data: Mapping[str, Any]) -> dict[str, Any]:
        """接收节点离线保护补报并转发给 ups-core `ups.protection.report_offline_run`。"""
        if not isinstance(data, Mapping):
            raise ValueError("offline_execution_report data 必须是对象")
        payload = {
            "offline_run_id": str(data.get("offline_run_id") or "").strip(),
            "node_uuid": str(node_uuid or data.get("node_uuid") or "").strip(),
            "ups_id": str(data.get("ups_id") or "").strip(),
            "policy_id": str(data.get("policy_id") or "").strip(),
            "trigger_reason": str(data.get("trigger_reason") or "").strip(),
            "state": str(data.get("state") or "completed").strip(),
            "source": str(data.get("source") or "ups_guard").strip(),
            "started_at": str(data.get("started_at") or "").strip(),
            "finished_at": str(data.get("finished_at") or "").strip(),
            "actions": list(data.get("actions") or ()),
        }
        return self._ctx.plugins.call_api("ups-core", "ups.protection.report_offline_run", payload)

    # ===== 内部辅助方法 =====

    def _collect_host_snapshot(self, target: DriverTarget, *, ups_name: str) -> UpsTelemetrySnapshot:
        """经回环 TCP 拉取单台 UPS 全量变量；失败时返回脱敏的离线快照。"""
        secrets_obj = resolve_target_secrets(self._ctx, target) if target.secret_ref else None
        secret_values = secrets_obj.all_non_empty() if secrets_obj else ()
        try:
            client = build_host_nut_client(self._ctx.host_process, port=DEFAULT_HOST_UPSD_PORT)
            nut_vars = client.list_vars(ups_name)
            var_map = {item.name: item.value for item in nut_vars}
            return self._vars_to_snapshot(target.ups_id, var_map)
        except Exception as exc:
            err_code = exc.error_code if isinstance(exc, NutProtocolError) else type(exc).__name__
            return UpsTelemetrySnapshot(
                ups_id=target.ups_id,
                driver_kind="nut",
                collected_at=utc_now_iso(),
                raw_status="OFFLINE",
                data_stale=True,
                comm_ok=False,
                error_code=err_code,
                error_message=redact_secrets(str(exc), secret_values),
            )

    @staticmethod
    def _vars_to_snapshot(ups_id: str, var_map: Mapping[str, Any]) -> UpsTelemetrySnapshot:
        """将变量映射转换为标准遥测快照并提取 ups.status 原始状态。"""
        coerced = _coerce_scalar_vars(var_map)
        status_raw = str(coerced.get("ups.status") or "").strip()
        return UpsTelemetrySnapshot(
            ups_id=ups_id,
            driver_kind="nut",
            collected_at=utc_now_iso(),
            raw_status=status_raw,
            data_stale=False,
            comm_ok=True,
            variables=coerced,
        )

    def _resolve_secrets_map(self, targets: Iterable[DriverTarget]) -> dict[str, Any]:
        """按目标解析 secret_ref 凭据，返回 {ups_id: SecretResolveResult}。"""
        result: dict[str, Any] = {}
        for target in targets:
            if target.secret_ref:
                result[target.ups_id] = resolve_target_secrets(self._ctx, target)
        return result

    def _get_or_create_node_admin_credentials(self, node_uuid: str) -> tuple[str, str]:
        """读取或生成指定节点的回环 upsd 管理凭据。"""
        return self._host_runtime.get_or_create_node_admin_credentials(node_uuid)

    @staticmethod
    def _build_node_device_grants(targets: Iterable[DriverTarget]) -> list[dict[str, Any]]:
        """依据目标参数生成节点设备授权清单（by-id 路径或 USB VID/PID）。"""
        grants: list[dict[str, Any]] = []
        for target in targets:
            params = target.params or {}
            by_id_path = str(params.get("by_id_path") or "").strip()
            if not by_id_path and target.port.startswith("/dev/") and "/by-id/" in target.port:
                by_id_path = target.port
            if by_id_path:
                grants.append({"by_id_path": by_id_path, "mode": "0660"})
                continue
            vid = str(params.get("vendorid") or params.get("vendor_id") or "").strip()
            pid = str(params.get("productid") or params.get("product_id") or "").strip()
            if vid and pid:
                entry: dict[str, Any] = {"vendor_id": vid, "product_id": pid, "mode": "0660"}
                serial = str(params.get("serial") or "").strip()
                if serial:
                    entry["serial"] = serial
                grants.append(entry)
        return grants

    def _upsert_target_record(self, target: DriverTarget) -> None:
        """在事务内按 ups_id 幂等 upsert 托管目标记录（剔除明文凭据参数）。"""
        ups_name = derive_ups_name(target)
        safe_params = dict(target.params or {})
        for secret_key in ("community", "auth_password", "priv_password", "nut_password", "password"):
            safe_params.pop(secret_key, None)
        fields_payload = {
            "ups_id": target.ups_id,
            "access_mode": target.access_mode,
            "node_uuid": target.node_uuid,
            "driver": target.driver or "usbhid-ups",
            "port": target.port or "auto",
            "ups_name": ups_name,
            "params_json": json.dumps(safe_params, ensure_ascii=False),
            "secret_ref": target.secret_ref,
            "poll_interval_seconds": int(target.poll_interval_seconds),
            "host_port": DEFAULT_HOST_UPSD_PORT if target.access_mode != "node" else DEFAULT_NODE_UPSD_PORT,
            "enabled": True,
        }
        with self._ctx.data.transaction() as tx:
            repo = tx.repository(MANAGED_TARGET_MODEL)
            existing = repo.list(
                DataQuery(filters=(DataFilter("ups_id", "eq", target.ups_id),), page=1, page_size=5)
            )
            if existing.records:
                rec = existing.records[0]
                rec_id = str(rec.fields.get("id") or rec.key.id)
                changes = {k: v for k, v in fields_payload.items() if k != "ups_id"}
                repo.update(
                    RecordKey(rec_id),
                    UpdateRecord(changes),
                    expected_version=rec.version,
                )
            else:
                repo.create(
                    CreateRecord(fields_payload),
                    idempotency_key=f"nut-target:{target.ups_id}",
                )

    def _remove_target_record(self, ups_id: str) -> None:
        """按 ups_id 删除全部匹配的托管目标记录（带乐观版本校验）。"""
        repo = self._ctx.data.repository(MANAGED_TARGET_MODEL)
        page = repo.list(
            DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=10)
        )
        for rec in page.records:
            repo.delete(RecordKey(str(rec.fields.get("id") or rec.key.id)), expected_version=rec.version)

    def _list_enabled_targets(
        self,
        *,
        access_modes: tuple[str, ...] | None = None,
        node_uuid: str = "",
    ) -> list[DriverTarget]:
        """查询启用中的托管目标并可按接入模式与节点过滤。"""
        repo = self._ctx.data.repository(MANAGED_TARGET_MODEL)
        filters: list[DataFilter] = [DataFilter("enabled", "eq", True)]
        if node_uuid:
            filters.append(DataFilter("node_uuid", "eq", node_uuid))
        page = repo.list(DataQuery(filters=tuple(filters), page=1, page_size=200))
        results: list[DriverTarget] = []
        for rec in page.records:
            fields = rec.fields
            mode = str(fields.get("access_mode") or "")
            if access_modes is not None and mode not in access_modes:
                continue
            raw_params = fields.get("params_json") or "{}"
            params = json.loads(raw_params) if isinstance(raw_params, str) else dict(raw_params)
            results.append(
                DriverTarget(
                    ups_id=str(fields["ups_id"]),
                    access_mode=mode,
                    node_uuid=str(fields.get("node_uuid") or ""),
                    driver=str(fields.get("driver") or "usbhid-ups"),
                    port=str(fields.get("port") or "auto"),
                    ups_name=str(fields.get("ups_name") or ""),
                    params=MappingProxyType(params),
                    secret_ref=str(fields.get("secret_ref") or ""),
                    poll_interval_seconds=int(fields.get("poll_interval_seconds") or 10),
                )
            )
        return results

    def _find_node_target_by_ups_name(self, node_uuid: str, ups_name: str) -> DriverTarget | None:
        """在指定节点的启用目标中按派生 ups_name 查找目标。"""
        for target in self._list_enabled_targets(access_modes=("node",), node_uuid=node_uuid):
            if derive_ups_name(target) == ups_name:
                return target
        return None

    def _get_poll_state(self, ups_id: str) -> dict[str, Any]:
        """读取指定设备的轮询退避状态缓存。"""
        cached = self._ctx.cache.namespace("nut_poll_state").get(key=CacheKey({"ups_id": ups_id}))
        return dict(cached) if isinstance(cached, Mapping) else {}

    def _mark_poll_success(self, target: DriverTarget, *, now_ts: float) -> None:
        """记录轮询成功并按设备间隔设置下次轮询时间。"""
        state = {
            "consecutive_failures": 0,
            "last_success_at": now_ts,
            "next_poll_at": now_ts + max(1, int(target.poll_interval_seconds)),
        }
        self._ctx.cache.namespace("nut_poll_state").set(
            key=CacheKey({"ups_id": target.ups_id}),
            value=state,
            ttl_seconds=3600,
        )

    def _mark_poll_failure(self, target: DriverTarget, *, error: str, now_ts: float) -> None:
        """累计连续失败次数并按指数退避（10..300 秒）推迟下次轮询。"""
        prev = self._get_poll_state(target.ups_id)
        failures = int(prev.get("consecutive_failures") or 0) + 1
        base = max(BACKOFF_MIN_SECONDS, int(target.poll_interval_seconds))
        delay = min(BACKOFF_MAX_SECONDS, base * (2 ** min(failures - 1, 5)))
        state = {
            "consecutive_failures": failures,
            "last_error": str(error)[:256],
            "last_failure_at": now_ts,
            "next_poll_at": now_ts + delay,
        }
        self._ctx.cache.namespace("nut_poll_state").set(
            key=CacheKey({"ups_id": target.ups_id}),
            value=state,
            ttl_seconds=3600,
        )

    def _record_node_operation(
        self,
        *,
        request_id: str,
        action: str,
        node_uuid: str,
        ups_id: str,
        ups_name: str = "",
        action_kind: str = "",
        not_before: float = 0,
    ) -> None:
        """以 request_id 为键记录节点异步操作元数据（TTL 1 小时）。"""
        if not request_id:
            return
        self._ctx.cache.namespace("nut_node_ops").set(
            key=CacheKey({"request_id": request_id}),
            value={
                "request_id": request_id,
                "action": action,
                "node_uuid": node_uuid,
                "ups_id": ups_id,
                "ups_name": ups_name,
                "action_kind": action_kind,
                "not_before": not_before,
            },
            ttl_seconds=3600,
        )

    def _report_snapshot_to_core(self, snapshot: UpsTelemetrySnapshot) -> None:
        """调用 ups-core `ups.driver.report_snapshot` 上报遥测快照。"""
        self._ctx.plugins.call_api("ups-core", "ups.driver.report_snapshot", snapshot.to_payload())

    def _report_capabilities_to_core(self, report: DriverCapabilityReport) -> None:
        """调用 ups-core `ups.driver.report_capabilities` 上报能力探测结果。"""
        self._ctx.plugins.call_api("ups-core", "ups.driver.report_capabilities", report.to_payload())

    def _report_discovery_to_core(self, payload: Mapping[str, Any]) -> None:
        """调用 ups-core `ups.driver.report_discovery` 上报设备发现结果。"""
        self._ctx.plugins.call_api("ups-core", "ups.driver.report_discovery", dict(payload))

    @staticmethod
    def _coerce_discovered_device(item: Mapping[str, Any], *, node_uuid: str = "") -> DiscoveredUpsDevice:
        """将节点回报的设备字典规范化为 DiscoveredUpsDevice 并推断总线类型。"""
        driver = str(item.get("driver") or "usbhid-ups").strip() or "usbhid-ups"
        port = str(item.get("port") or "auto").strip() or "auto"
        vendor_id = str(item.get("vendor_id") or item.get("vendorid") or "").strip().lower()
        product_id = str(item.get("product_id") or item.get("productid") or "").strip().lower()
        raw_extra = item.get("extra") if isinstance(item.get("extra"), Mapping) else {}
        extra: dict[str, str | int | float | bool] = {
            str(k): v
            for k, v in raw_extra.items()
            if str(k).strip() and isinstance(v, (str, int, float, bool))
        }
        extra.setdefault("access_mode", "node")
        if node_uuid:
            extra.setdefault("node_uuid", node_uuid)
        bus_type = str(item.get("bus_type") or "").strip().lower()
        if not bus_type:
            if driver == "snmp-ups" or "snmp_version" in extra or "community" in extra:
                bus_type = "snmp"
            elif vendor_id or product_id or item.get("bus"):
                bus_type = "usb"
            elif port.startswith("/dev/"):
                bus_type = "serial"
            else:
                bus_type = "unknown"
        return DiscoveredUpsDevice(
            port=port,
            driver=driver,
            ups_name=str(item.get("ups_name") or item.get("section") or "").strip(),
            mfr=str(item.get("mfr") or item.get("vendor") or "").strip(),
            model=str(item.get("model") or item.get("product") or "").strip(),
            serial=str(item.get("serial") or "").strip(),
            vendor_id=vendor_id,
            product_id=product_id,
            sys_object_id=str(item.get("sys_object_id") or "").strip(),
            bus_type=bus_type,
            description=str(item.get("description") or item.get("desc") or "").strip(),
            extra=MappingProxyType(extra),
        )

    @staticmethod
    def _pick_recommended_driver(
        profile: Mapping[str, Any],
        *,
        bus_type: str,
        access_mode: str,
    ) -> str:
        """从厂商画像的驱动模板中按总线/接入模式与优先级挑选推荐驱动。"""
        direct = str(profile.get("recommended_driver") or "").strip()
        if direct:
            return direct
        templates = profile.get("driver_templates")
        if not isinstance(templates, (list, tuple)):
            return ""
        candidates = [
            tpl for tpl in templates if isinstance(tpl, Mapping) and str(tpl.get("driver") or "").strip()
        ]
        if not candidates:
            return ""
        matched = [
            tpl
            for tpl in candidates
            if (bus_type and str(tpl.get("transport") or "").strip().lower() == bus_type)
            or (access_mode and str(tpl.get("access_mode") or "").strip().lower() == access_mode)
        ]
        pool = matched or candidates
        best = sorted(pool, key=lambda tpl: int(tpl.get("priority") or 100))[0]
        return str(best.get("driver") or "").strip()

    def _enrich_devices_with_vendor_match(
        self,
        devices: Iterable[DiscoveredUpsDevice],
        *,
        access_mode: str = "",
    ) -> tuple[DiscoveredUpsDevice, ...]:
        """调用 `ups-core` `ups.vendor.match` 只读增强发现设备的厂商与推荐驱动信息。"""
        enriched: list[DiscoveredUpsDevice] = []
        for dev in devices:
            identity_payload = {
                "usb_vid": dev.vendor_id,
                "usb_pid": dev.product_id,
                "device_mfr": dev.mfr,
                "device_model": dev.model,
                "sys_object_id": dev.sys_object_id,
                "bus_type": dev.bus_type,
            }
            match_res: Any = None
            try:
                match_res = self._ctx.plugins.call_api("ups-core", "ups.vendor.match", identity_payload)
            except Exception:
                match_res = None

            if isinstance(match_res, Mapping) and match_res.get("matched"):
                profile = (
                    match_res.get("profile")
                    if isinstance(match_res.get("profile"), Mapping)
                    else {}
                )
                vendor_id = str(profile.get("vendor_id") or match_res.get("vendor_id") or "").strip()
                recommended_driver = str(match_res.get("recommended_driver") or "").strip() or (
                    self._pick_recommended_driver(
                        profile,
                        bus_type=dev.bus_type,
                        access_mode=access_mode,
                    )
                )
                extra = dict(dev.extra)
                if vendor_id:
                    extra["vendor_id"] = vendor_id
                if recommended_driver:
                    extra["recommended_driver"] = recommended_driver
                enriched.append(replace(dev, extra=MappingProxyType(extra)))
            else:
                enriched.append(dev)
        return tuple(enriched)
