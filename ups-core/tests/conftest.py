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
    """按相对 `backend/` 的模块路径加载 `ups-core` 模块（不含 `.py`，如 `routes`）。"""
    return load_plugin_module("ups-core", subpath)


@lru_cache(maxsize=1)
def _parse_manifest(source: str) -> dict:
    return yaml.safe_load(source)


def _load_manifest() -> dict:
    return deepcopy(_parse_manifest((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")))


def build_fake_ups_host(*, user_id: int = 1, permissions: list[str] | None = None) -> FakeHost:
    """从 `plugin.yaml` 声明构建完整 `FakeHost`（含 14 个模型与 cache namespace）。"""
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
    """记录 `write_metrics` 与支持 `query` 的轻量测试 Telemetry 桩。"""

    def __init__(self) -> None:
        self.written: list[dict[str, object]] = []

    def write_metrics(self, stream: str, samples: tuple, *, project_id: str = "") -> int:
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

    def query(self, super_table: str, *, filters: tuple = (), time_range=None, aggregation=None):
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
    """用网关审批表模拟 Guard 业务审批，保持插件单测可观察状态。"""

    def __init__(self, gateway) -> None:
        self._gateway = gateway

    def request(self, request):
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
    """包装 FakeHost 的 PluginContext，补充测试用 `telemetry`、`plugins.trigger_hook` 与 `nodes`。"""

    def __init__(self, host: FakeHost, *, hook_responses: dict[str, list[object]] | None = None) -> None:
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
        items = self._hook_responses.get(hook_name, [])
        results: list[object] = []
        for fn_or_val in items:
            if callable(fn_or_val):
                results.append(fn_or_val(**kwargs))
            else:
                results.append(fn_or_val)
        return results[0] if len(results) == 1 else None

    def __getattr__(self, name: str):
        return object.__getattribute__(self._base_ctx, name)


@pytest.fixture
def ups_host() -> tuple[FakeHost, ContextWrapper]:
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
    """物化真实数据库表以验证迁移与 ORM 模型定义合法。"""
    with django_db_blocker.unblock():
        manifest = _load_manifest()
        register_api_v2_models("ups-core", manifest.get("database_models"))
    yield
