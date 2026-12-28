"""ups-driver-nut HTTP 管理路由（严格类型校验与未知字段拒绝）。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.plugin_sdk import PluginContext
from src.plugin_sdk.request import RequestLoadJson, RequestLoadQuery
from src.plugin_sdk.response import api_error, api_success

from .contracts import DriverDiscoverRequest, validate_strict_mapping
from .driver_service import NutDriverService
from .host_runtime import HostNutRuntimeManager
from .plugin_app import plugin

ALLOWED_RUNTIME_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64", "loongarch64"})
ALLOWED_PROCESS_LOG_STREAMS = frozenset({"all", "stdout", "stderr"})


def _validate_process_name(raw: Any) -> str:
    """校验托管进程名仅允许 nut-upsd 或 nut-drv-* 前缀，非法时抛出 ValueError。"""
    name = str(raw or "").strip()
    if not name or not (name == "nut-upsd" or name.startswith("nut-drv-")):
        raise ValueError("仅允许查询 nut-upsd 或 nut-drv-* 托管进程")
    return name


@plugin.route("runtimes", methods=["GET"], required_permission="plugin.manage")
def list_runtimes_route(ctx: PluginContext, request: Any):
    """查询宿主机已注册的 NUT 运行时包及托管进程列表。"""
    query = RequestLoadQuery(request) or {}
    try:
        validate_strict_mapping(query, context="query")
        mgr = HostNutRuntimeManager(ctx)
        return api_success(
            {
                "runtimes": mgr.list_runtimes(),
                "processes": mgr.list_processes(),
            }
        )
    except ValueError as exc:
        return api_error(str(exc), status_code=400)


@plugin.route("runtimes/register", methods=["POST"], required_permission="plugin.manage")
def register_runtime_route(ctx: PluginContext, request: Any):
    """注册并校验宿主机 NUT 运行时归档包。"""
    payload = RequestLoadJson(request)
    try:
        data = validate_strict_mapping(
            payload,
            required=frozenset({"version", "arch", "archive_path"}),
            optional=frozenset({"manifest_path", "expected_archive_sha256", "manifest"}),
            context="register_runtime",
        )
        arch = str(data["arch"] or "").strip()
        if arch not in ALLOWED_RUNTIME_ARCHES:
            raise ValueError(f"不支持的运行架构: {arch!r}")
        manifest = data.get("manifest")
        if manifest is not None and not isinstance(manifest, Mapping):
            raise ValueError("manifest 必须是对象")
        mgr = HostNutRuntimeManager(ctx)
        record = mgr.register_runtime(
            version=str(data["version"]),
            arch=arch,
            archive_path=str(data["archive_path"]),
            manifest_path=str(data.get("manifest_path") or ""),
            expected_archive_sha256=str(data.get("expected_archive_sha256") or ""),
            manifest=manifest,
        )
        return api_success(record, message="NUT 运行时包注册并校验成功")
    except ValueError as exc:
        return api_error(str(exc), status_code=400)


@plugin.route("discover", methods=["POST"], required_permission="plugin.manage")
def discover_route(ctx: PluginContext, request: Any):
    """触发 NUT 设备发现（宿主机 USB/串口、网络 SNMP 或节点异步发现）。"""
    payload = RequestLoadJson(request)
    try:
        data = validate_strict_mapping(
            payload,
            required=frozenset({"access_mode"}),
            optional=frozenset({"node_uuid", "scan_targets", "timeout_seconds"}),
            context="discover",
        )
        req = DriverDiscoverRequest.from_payload(data)
        res = NutDriverService(ctx).discover(req)
        return api_success(res.to_payload())
    except ValueError as exc:
        return api_error(str(exc), status_code=400)


@plugin.route("processes/logs", methods=["GET"], required_permission="plugin.manage")
def process_logs_route(ctx: PluginContext, request: Any):
    """查看宿主机 NUT 托管进程日志（禁止非本插件进程越权查询）。"""
    query = RequestLoadQuery(request) or {}
    try:
        data = validate_strict_mapping(
            query,
            required=frozenset({"process_name"}),
            optional=frozenset({"stream", "tail_lines"}),
            context="process_logs",
        )
        proc_name = _validate_process_name(data["process_name"])
        stream = str(data.get("stream") or "all").strip()
        if stream not in ALLOWED_PROCESS_LOG_STREAMS:
            raise ValueError("stream 仅支持 all / stdout / stderr")
        raw_tail = data.get("tail_lines", 100)
        try:
            tail_lines = int(raw_tail)
        except (TypeError, ValueError) as exc:
            raise ValueError("tail_lines 必须是整数") from exc
        if not 1 <= tail_lines <= 1000:
            raise ValueError("tail_lines 必须在 1..1000 之间")
        mgr = HostNutRuntimeManager(ctx)
        return api_success(mgr.get_process_logs(proc_name, stream=stream, tail_lines=tail_lines))
    except ValueError as exc:
        return api_error(str(exc), status_code=400)


@plugin.route("poll", methods=["POST"], required_permission="plugin.manage")
def trigger_poll_route(ctx: PluginContext, request: Any):
    """手动触发一次全量 NUT 轮询（拒绝未知字段）。"""
    payload = RequestLoadJson(request)
    try:
        if payload is not None and payload != {}:
            validate_strict_mapping(payload, context="poll")
        summary = NutDriverService(ctx).poll_all()
        return api_success(summary)
    except ValueError as exc:
        return api_error(str(exc), status_code=400)
