"""TDengine 不可用时遥测降级写主库的回归：指标身份稳定性、数值合法性与越权查询拦截。"""

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yaml

from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.models import Plugin
from src.apps.tdengine import degradation
from src.apps.tdengine.models import TelemetryPluginMetric
from src.plugin_sdk.telemetry import TelemetryTimeRange
from src.tests.plugin_modules import load_plugin_module

telemetry = load_plugin_module("ups-core", "services/telemetry_service")
constants = load_plugin_module("ups-core", "constants")
contracts = load_plugin_module("ups-core", "contracts/driver_port")


class TelemetryClient:
    """把插件侧遥测调用转发到真实宿主 TelemetryPortAdapter 的测试客户端。"""

    def __init__(self, adapter):
        """绑定待转发的遥测端口适配器。

        Args:
            adapter: 宿主 TelemetryPortAdapter 实例。
        """
        self.adapter = adapter

    def write_metrics(self, stream, samples, *, project_id):
        """以 ups-core 身份写入指标采样点。

        Args:
            stream: 指标流名称。
            samples: 采样点集合。
            project_id: 归属项目标识。

        Returns:
            适配器返回的写入条数。
        """
        return self.adapter.write_metrics("ups-core", project_id, stream, samples)

    def query(self, super_table, *, filters, time_range):
        """以插件身份查询指定超级表的遥测数据。

        Args:
            super_table: 超级表名。
            filters: 过滤条件集合。
            time_range: 时间范围对象。

        Returns:
            适配器返回的查询结果。
        """
        return self.adapter.query("ups-core", None, super_table, filters, time_range)


@pytest.mark.django_db(transaction=True)
def test_real_sdk_port_writes_and_queries_primary_database_metric_types(monkeypatch):
    """校验降级模式下 9 个指标点幂等落主库、类型正确，且跨插件超级表查询被拒绝。"""
    manifest = yaml.safe_load((Path(__file__).resolve().parents[1] / "plugin.yaml").read_text())
    Plugin.objects.update_or_create(name="ups-core", defaults={"version": manifest["version"], "directory_name": "ups/ups-core", "status": "enabled", "manifest": manifest})
    monkeypatch.setattr(TelemetryPortAdapter, "_default", None)
    adapter = TelemetryPortAdapter.default()
    monkeypatch.setattr(degradation, "current_mode", lambda: degradation.TdengineMode(enabled=False, degraded=False))
    ctx = SimpleNamespace(telemetry=TelemetryClient(adapter))
    uid = str(uuid4())
    now = datetime.now(timezone.utc)
    snapshot = contracts.UpsTelemetrySnapshot(ups_id=uid, driver_kind="nut", collected_at=now.isoformat(), raw_status="OL", variables={"battery.charge": "82.5", "ups.load": "44", "battery.runtime": "3600", "ups.temperature": "31", "input.voltage": "230", "output.voltage": "229", "ups.realpower": "400", "ups.power": "500"})
    assert telemetry.write_ups_metrics(ctx, snapshot, health_score=99) == 9
    rows = list(TelemetryPluginMetric.objects.filter(plugin_id="ups-core", entity_id=uid))
    assert len(rows) == 9
    for row in rows:
        assert row.stream == constants.METRIC_STREAM == "ups_metrics"
        assert type(row.ts) is int and row.ts == int(now.timestamp() * 1000)
        assert type(row.numeric_value) is float
        assert type(row.sequence) is int
        assert type(row.partition) is int and row.partition == 0
        assert row.project_id == constants.METRIC_PROJECT_ID
        assert row.source == "driver:nut"
    assert telemetry.write_ups_metrics(ctx, snapshot, health_score=99) == 9
    assert TelemetryPluginMetric.objects.filter(plugin_id="ups-core", entity_id=uid).count() == 9
    TelemetryPluginMetric.objects.create(plugin_id="other-plugin", project_id=constants.METRIC_PROJECT_ID, stream=constants.METRIC_STREAM, entity_id=uid, metric_name="battery_charge_pct", sequence=0, partition=0, numeric_value=1, source="foreign", ts=int(now.timestamp() * 1000))
    trend = telemetry.query_ups_trends(ctx, uid, hours=24)
    assert trend["series"]["battery_charge_pct"] == [{"ts": int(now.timestamp() * 1000), "value": 82.5}]
    assert trend["series"]["battery_runtime_seconds"][0]["value"] == 3600.0
    assert trend["series"]["apparent_power_va"][0]["value"] == 500.0
    assert trend["startTs"] <= rows[0].ts <= trend["endTs"]
    assert all(type(point["ts"]) is int and type(point["value"]) is float for series in trend["series"].values() for point in series)
    with pytest.raises(PermissionError):
        adapter.query("ups-core", None, "st_node_usage", (), TelemetryTimeRange(int(now.timestamp()) - 60, int(now.timestamp()) + 1))


def test_sparse_and_invalid_samples_keep_stable_metric_identity_and_finite_values():
    """校验 NaN、Inf 与布尔等非法采样被剔除，剩余指标的名称与序号保持稳定。"""
    written = []
    ctx = SimpleNamespace(telemetry=SimpleNamespace(write_metrics=lambda stream, samples, *, project_id: written.extend(samples) or len(samples)))
    snapshot = contracts.UpsTelemetrySnapshot(ups_id=str(uuid4()), driver_kind="nut", collected_at=datetime.now(timezone.utc).isoformat(), raw_status="OL", variables={"battery.charge": "nan", "battery.runtime": "inf", "ups.load": True, "ups.temperature": "-inf", "ups.power": "150"})
    assert telemetry.write_ups_metrics(ctx, snapshot, health_score=100) == 2
    assert [(sample.metric_name, sample.sequence) for sample in written] == [("apparent_power_va", 7), ("health_score", 8)]
    assert telemetry.extract_int_var({"runtime": "nan"}, "runtime") is None
    assert telemetry.extract_numeric_var({"primary": float("inf"), "fallback": "24.5"}, "primary", "fallback") == 24.5
