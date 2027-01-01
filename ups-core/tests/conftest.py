"""ups-core 插件测试夹具（FakeHost + 真实插件命名空间加载）。"""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
import sys
import uuid

import pytest
import yaml

from src.apps.plugin.core.database import register_api_v2_models
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing.fake_host import FakeHost
from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
UPS_GROUP_DIR = PLUGIN_DIR.parent

# 注册 plugins.ups_core.backend / plugins.ups-core.backend 命名空间
ensure_plugin_namespace("ups-core", exec_package_init=False)


def load_ups_core_module(subpath: str):
    """按相对 `backend/` 的模块路径加载 `ups-core` 插件模块。

    Args:
        subpath: 相对 `backend/` 的模块路径，不含 `.py` 后缀，如 `routes`。

    Returns:
        已加载的插件模块对象。
    """
    return load_plugin_module("ups-core", subpath)


@lru_cache(maxsize=1)
def _parse_manifest(source: str) -> dict:
    """解析 plugin.yaml 文本并缓存结果，避免夹具重复读盘。

    Args:
        source: plugin.yaml 的原始文本。

    Returns:
        解析后的清单字典。
    """
    return yaml.safe_load(source)


def _load_manifest() -> dict:
    """读取 `plugin.yaml` 并返回深拷贝，防止用例间相互污染。

    Returns:
        清单字典的独立副本。
    """
    return deepcopy(_parse_manifest((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")))


def build_fake_ups_host(*, user_id: int = 1, permissions: list[str] | None = None) -> FakeHost:
    """按 `plugin.yaml` 声明构建完整的 `FakeHost` 测试宿主。

    依据清单注册全部数据模型（含字段类型、默认值、自动时间戳、读写范围、
    并发与幂等字段）与缓存命名空间，并为测试用户授予 UPS 相关权限。

    Args:
        user_id: 测试用户 ID。
        permissions: 显式权限列表；缺省时授予查看、操作、控制与策略四项权限。

    Returns:
        已完成模型与缓存命名空间声明的 FakeHost 实例。
    """
    manifest = _load_manifest()
    host = FakeHost(plugin_id="ups-core")
    host.grant("*")
    host.with_user(
        user_id,
        username="ups_admin",
        permissions=permissions
        or [
            "plugin.ups-core.view",
            "plugin.ups-core.operate",
            "plugin.ups-core.control",
            "plugin.ups-core.policy",
        ],
    )

    for model_spec in manifest.get("database_models") or []:
        fields_raw = model_spec.get("fields") or {}
        fields: dict[str, str] = {}
        defaults: dict[str, object] = {}
        auto_now_add: list[str] = []
        auto_now: list[str] = []
        for fname, fspec in fields_raw.items():
            ftype = str(fspec.get("type") or "str")
            fields[fname] = ftype
            if "default" in fspec:
                defaults[fname] = fspec["default"]
            if fspec.get("auto_now_add"):
                auto_now_add.append(fname)
            if fspec.get("auto_now"):
                auto_now.append(fname)
        access = model_spec.get("access") or {}
        concurrency = access.get("concurrency") or {}
        filters = {k: tuple(v) for k, v in (access.get("filters") or {}).items()}
        host.declare_model(
            model_spec["name"],
            fields=fields,
            operations=tuple(access.get("operations") or ("get", "list", "create", "update", "delete")),
            readable_fields=tuple(access.get("readable_fields") or tuple(fields.keys())),
            writable_fields=tuple(access.get("writable_fields") or ()),
            filters=filters,
            ordering=tuple(access.get("ordering") or ("id",)),
            scope=str((access.get("scope") or {}).get("kind") or "plugin"),
            version_field=str(concurrency.get("version_field") or ""),
            idempotency_field=str(concurrency.get("idempotency_field") or ""),
            defaults=defaults,
            auto_now_add_fields=tuple(auto_now_add),
            auto_now_fields=tuple(auto_now),
        )

    for ns_spec in manifest.get("cache_namespaces") or []:
        key_fields = tuple((str(k["name"]), str(k["type"])) for k in (ns_spec.get("key_fields") or ()))
        host.declare_cache_namespace(
            ns_spec["name"],
            operations=tuple(ns_spec.get("operations") or ("get", "set", "delete")),
            key_fields=key_fields,
            default_ttl_seconds=int(ns_spec.get("default_ttl_seconds") or 30),
            max_ttl_seconds=int(ns_spec.get("max_ttl_seconds") or 3600),
            max_value_bytes=int(ns_spec.get("max_value_bytes") or 65536),
            recovery=str(ns_spec.get("recovery") or ""),
        )

    host.gateway.settings.update(
        {
            "default_poll_interval": 10,
            "stale_multiplier": 3,
            "notify_on_comm_lost": True,
        }
    )
    return host


class InMemoryTelemetryClient:
    """内存版遥测桩，记录写入的指标点并支持按实体与时间范围回查。"""

    def __init__(self) -> None:
        """初始化空的写入记录列表。"""
        self.written: list[dict[str, object]] = []

    def write_metrics(self, stream: str, samples: tuple, *, project_id: str = "") -> int:
        """记录本批遥测采样点，供后续断言与查询。

        Args:
            stream: 指标流名称。
            samples: 采样点集合，每项含 entity_id、metric_name 等属性。
            project_id: 归属项目标识。

        Returns:
            本批写入的采样点数量。
        """
        for s in samples:
            self.written.append(
                {
                    "stream": stream,
                    "project_id": project_id,
                    "entity_id": s.entity_id,
                    "metric_name": s.metric_name,
                    "numeric_value": s.numeric_value,
                    "source": s.source,
                    "ts": s.timestamp_ms or 1_700_000_000_000,
                }
            )
        return len(samples)

    def enqueue_metrics(self, stream: str, samples: tuple, *, project_id: str = "") -> int:
        return self.write_metrics(stream, samples, project_id=project_id)

    def query(self, super_table: str, *, filters: tuple = (), time_range=None, aggregation=None):
        """按实体、数据流与时间范围过滤已写入的采样点。

        Args:
            super_table: 超级表名，测试桩不做实际区分。
            filters: 过滤条件集合，仅识别 entity_id 与 stream 两个字段。
            time_range: 时间范围对象，含 start_ts 与 end_ts（秒）。
            aggregation: 聚合方式，测试桩忽略。

        Returns:
            匹配的采样行元组，每行含 ts、tags 与 values。
        """
        _ = (super_table, aggregation)
        entity_filter = next((f.value for f in filters if f.field == "entity_id"), None)
        stream_filter = next((f.value for f in filters if f.field == "stream"), None)
        rows = []
        for item in self.written:
            if entity_filter and item["entity_id"] != entity_filter:
                continue
            if stream_filter and item["stream"] != stream_filter:
                continue
            if time_range is not None:
                ts_sec = int(item["ts"]) // 1000
                if not (time_range.start_ts <= ts_sec <= time_range.end_ts):
                    continue
            rows.append(
                SimpleNamespace(
                    ts=int(item["ts"]),
                    tags=(("entity_id", item["entity_id"]), ("stream", item["stream"])),
                    values=(("metric_name", item["metric_name"]), ("numeric_value", item["numeric_value"])),
                )
            )
        return tuple(rows)


class FakeBusinessApprovalClient:
    """以网关审批表模拟 Guard 业务审批，使插件单测可观察审批状态流转。"""

    def __init__(self, gateway) -> None:
        """绑定 FakeHost 网关，复用其审批表存放待审记录。

        Args:
            gateway: FakeHost 的网关对象，需具备 approvals 字典。
        """
        self._gateway = gateway

    def request(self, request):
        """登记一条待审的业务审批申请。

        Args:
            request: 审批请求对象，含 operation、reason、pending_context、
                requester_user_id 与 idempotency_token。

        Returns:
            状态为 pending 的审批决策对象。
        """
        from src.plugin_sdk.services.business_approval import BusinessApprovalDecision

        approval_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"ups:{request.operation}:{request.idempotency_token}:{len(self._gateway.approvals)}",
            )
        )
        self._gateway.approvals[approval_id] = {
            "approval_id": approval_id,
            "subject": request.reason,
            "payload": dict(request.pending_context),
            "requester_user_id": request.requester_user_id,
            "idempotency_key": request.idempotency_token,
            "status": "pending",
        }
        return BusinessApprovalDecision(approval_id=approval_id, status="pending")

    def status(self, approval_id, **_kwargs):
        """查询指定审批的当前状态。

        Args:
            approval_id: 审批标识。
            **_kwargs: 忽略的附加参数。

        Returns:
            审批决策对象；审批不存在时状态为 unavailable。
        """
        from src.plugin_sdk.services.business_approval import BusinessApprovalDecision

        row = self._gateway.approvals.get(str(approval_id))
        if row is None:
            return BusinessApprovalDecision(
                approval_id=str(approval_id),
                status="unavailable",
                reason="approval missing",
            )
        return BusinessApprovalDecision(
            approval_id=str(approval_id),
            status=str(row.get("status") or "missing"),
        )


class ContextWrapper:
    """包装 FakeHost 的 PluginContext，补齐测试所需的遥测、Hook 与节点能力。"""

    def __init__(self, host: FakeHost, *, hook_responses: dict[str, list[object]] | None = None) -> None:
        """组装测试上下文，注入内存遥测、Hook 应答与两个可见节点。

        Args:
            host: FakeHost 测试宿主。
            hook_responses: 按 Hook 名预置的应答集合，元素可为可调用对象或固定值。
        """
        self.host = host
        self._base_ctx: PluginContext = host.context()
        self.business_approval = FakeBusinessApprovalClient(host.gateway)
        self.telemetry = InMemoryTelemetryClient()
        self._hook_responses = hook_responses or {}
        self.visible_nodes = [
            SimpleNamespace(node_id="node-11111111", name="Rack-A-Node01", status="online"),
            SimpleNamespace(node_id="node-22222222", name="Rack-B-Node02", status="online"),
        ]
        self.plugins = SimpleNamespace(
            trigger_hook=self._trigger_hook,
            list_hook_providers=lambda hook_name: ("test-provider",),
            call_api=lambda *a, **kw: None,
        )
        self.nodes = SimpleNamespace(
            list_visible=lambda page=1, page_size=100: SimpleNamespace(
                nodes=tuple(self.visible_nodes),
                total=len(self.visible_nodes),
            )
        )

    def _trigger_hook(self, target_plugin_id: str, hook_name: str, **kwargs: object) -> object:
        """按预置应答触发 Hook，可调用元素会被实际执行。

        Args:
            target_plugin_id: 目标插件标识，测试桩不做路由校验。
            hook_name: Hook 名称，用于查找预置应答。
            **kwargs: 传给可调用应答的关键字参数。

        Returns:
            仅有一个应答时返回其结果，否则返回 None。
        """
        items = self._hook_responses.get(hook_name, [])
        results: list[object] = []
        for fn_or_val in items:
            if callable(fn_or_val):
                results.append(fn_or_val(**kwargs))
            else:
                results.append(fn_or_val)
        return results[0] if len(results) == 1 else None

    def __getattr__(self, name: str):
        """把未在本包装类上定义的特性透传给底层 PluginContext。

        Args:
            name: 待访问的特性名。

        Returns:
            底层上下文上的对应特性值。

        Raises:
            AttributeError: 底层上下文也不具备该特性时。
        """
        return object.__getattribute__(self._base_ctx, name)


@pytest.fixture
def ups_host() -> tuple[FakeHost, ContextWrapper]:
    """提供干净的 FakeHost 与包装上下文，并在用例前后清空驱动与厂商注册表。

    Yields:
        二元组 `(host, wrapper)`，分别为基础宿主与包装后的插件上下文。
    """
    host = build_fake_ups_host()
    wrapper = ContextWrapper(host)
    driver_svc = load_ups_core_module("services/driver_service")
    vendor_svc = load_ups_core_module("services/vendor_service")
    driver_svc.clear_drivers()
    vendor_svc.clear_vendor_profiles()
    try:
        with bind_context(wrapper):
            yield host, wrapper
    finally:
        driver_svc.clear_drivers()
        vendor_svc.clear_vendor_profiles()


@pytest.fixture(scope="session")
def plugin_tables_ready(django_db_setup, django_db_blocker):
    """会话级夹具：按清单物化真实数据库表，验证迁移与 ORM 模型定义合法。"""
    with django_db_blocker.unblock():
        manifest = _load_manifest()
        register_api_v2_models("ups-core", manifest.get("database_models"))
    yield
