"""ups_live_state 缓存丢失后的仓储重建回归。"""

from __future__ import annotations

from src.plugin_sdk.data import CreateRecord


def test_rebuild_ups_live_state_from_repository(ups_host):
    """缓存未命中时按 UPS 设备与连接状态重建并回填缓存。"""
    from src.tests.plugin_modules import load_plugin_module

    telemetry_service = load_plugin_module("ups-core", "services/telemetry_service")
    _host, ctx = ups_host
    ups = ctx.data.repository("UpsDevice").create(
        CreateRecord({
            "name": "机柜 UPS",
            "summary_status": "online",
            "power_source": "mains",
            "health_score": 97,
            "battery_charge": 88.5,
            "ups_load": 32.0,
            "enabled": True,
        }),
        idempotency_key="live-state-ups",
    )
    ups_id = str(ups.key.id)
    ctx.data.repository("UpsConnection").create(
        CreateRecord({
            "ups_id": ups_id,
            "access_mode": "host",
            "driver_kind": "nut",
            "state": "online",
            "enabled": True,
        }),
        idempotency_key="live-state-conn",
    )

    state = telemetry_service.rebuild_ups_live_state_from_repository(ctx, ups_id)

    assert state is not None
    assert state["summaryStatus"] == "online"
    assert state["powerSource"] == "mains"
    assert state["connectionState"] == "online"
    assert state["healthScore"] == 97
    cached = telemetry_service.get_live_state_from_cache(ctx, ups_id)
    assert cached is not None
    assert cached["batteryCharge"] == 88.5
