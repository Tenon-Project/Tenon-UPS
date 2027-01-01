"""ups-core 缓存 TTL/丢失重建、st_plugin_metric 时序写入查询与 SSE wire 契约测试。"""
from __future__ import annotations

from datetime import datetime, timezone
import inspect
from pathlib import Path

from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
device_svc = load_plugin_module("ups-core", "services/device_service")
telemetry_svc = load_plugin_module("ups-core", "services/telemetry_service")
contracts = load_plugin_module("ups-core", "contracts/__init__")


def test_cache_ttl_3x_poll_interval_and_rebuild_on_miss(ups_host) -> None:
    """校验实时状态缓存 TTL 为 3 倍轮询间隔，且缓存全部丢失后能从仓储重建回填。"""
    host, ctx = ups_host
    create_res = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={
                "name": "Cache-Test-UPS",
                "connection": {"access_mode": "host", "driver": "usbhid-ups", "port": "auto", "poll_interval": 20},
            },
        ),
    )
    ups_id = create_res["data"]["id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    device_svc.ingest_telemetry_snapshot(
        ctx,
        contracts.UpsTelemetrySnapshot(
            ups_id=ups_id,
            driver_kind="nut",
            collected_at=now_iso,
            raw_status="OL",
            variables={"battery.charge": 95.0, "ups.load": 38.0},
        ),
    )
    cache_key = ("ups_live_state", (("ups_id", ups_id),))
    assert host.gateway.v3_cache_expires_at[cache_key] == host.gateway.fixed_time + 60  # 3 * 20s

    # 模拟缓存全部丢失，验证自动从数据库仓储重建并回填
    host.clear_cache()
    rebuilt = telemetry_svc.get_or_rebuild_live_state(ctx, ups_id)
    assert rebuilt is not None
    assert rebuilt["batteryCharge"] == 95.0
    assert rebuilt["summaryStatus"] == "online"
    assert cache_key in host.gateway.v3_cache_values


def test_telemetry_write_and_24h_trend_query(ups_host) -> None:
    """校验遥测采样写入 st_plugin_metric 后可按 24 小时窗口查出电量与负载趋势。"""
    host, ctx = ups_host
    create_res = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={"name": "Trend-UPS", "connection": {"access_mode": "host", "driver": "usbhid-ups", "port": "auto"}},
        ),
    )
    ups_id = create_res["data"]["id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    device_svc.ingest_telemetry_snapshot(
        ctx,
        contracts.UpsTelemetrySnapshot(
            ups_id=ups_id,
            driver_kind="nut",
            collected_at=now_iso,
            raw_status="OL CHRG",
            variables={"battery.charge": 82.5, "ups.load": 44.0, "ups.temperature": 31.0},
        ),
    )
    trend_res = routes.route_device_trends(
        ctx,
        host.request("GET", f"/devices/{ups_id}/trends", query={"hours": "24"}),
        ups_id=ups_id,
    )
    assert trend_res["status"] == 1
    series = trend_res["data"]["series"]
    assert series["battery_charge_pct"][0]["value"] == 82.5
    assert series["ups_load_pct"][0]["value"] == 44.0


def test_sse_ticket_and_frontend_wire_contract(ups_host) -> None:
    """校验 SSE 票据可重复签发，且适配器与前端页面的 event_type 字段契约一致。"""
    host, ctx = ups_host
    ticket_res = routes.route_stream_ticket(ctx, host.request("POST", "/streams/status/ticket"))
    assert ticket_res["status"] == 1
    assert "url" in ticket_res["data"]
    again = routes.route_stream_ticket(ctx, host.request("GET", "/streams/status/ticket"))
    assert again["status"] == 1
    assert "url" in again["data"]

    adapter_src = inspect.getsource(RealtimeStreamPortAdapter)
    assert '"event_type"' in adapter_src

    page_src = (Path(__file__).resolve().parents[1] / "frontend" / "UpsPage.vue").read_text(encoding="utf-8")
    assert "payload?.event_type" in page_src
    assert '"ups.status"' in page_src or "'ups.status'" in page_src


def test_unavailable_history_does_not_precede_realtime_or_protection(ups_host, monkeypatch):
    host, ctx = ups_host
    created = routes.route_devices_create(ctx, host.request("POST", "/devices", data={
        "name": "History-UPS", "connection": {"access_mode": "host", "driver": "usbhid-ups", "port": "auto"},
    }))
    ups_id = created["data"]["id"]
    order = []
    policy = load_plugin_module("ups-core", "services/policy_engine")
    testing = load_plugin_module("ups-core", "services/testing_service")
    monkeypatch.setattr(device_svc, "publish_ups_status_stream", lambda *a, **k: order.append("stream"))
    monkeypatch.setattr(device_svc, "_send_alert_notification", lambda *a, **k: order.append("notify"))
    monkeypatch.setattr(policy, "evaluate_protection_on_snapshot", lambda *a, **k: order.append("protect"))
    monkeypatch.setattr(testing, "sync_test_result", lambda *a, **k: order.append("test"))
    def fail(*args, **kwargs):
        order.append("history")
        raise ConnectionError("history offline")
    monkeypatch.setattr(ctx.telemetry, "enqueue_metrics", fail)
    snapshot = contracts.UpsTelemetrySnapshot(
        ups_id=ups_id, driver_kind="nut", collected_at=datetime.now(timezone.utc).isoformat(),
        raw_status="OB LB", variables={"battery.charge": 10.0},
    )
    state = device_svc.ingest_telemetry_snapshot(ctx, snapshot)
    assert state["batteryCharge"] == 10.0
    assert order == ["stream", "notify", "protect", "test", "history"]
