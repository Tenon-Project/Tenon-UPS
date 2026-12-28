"""NUT ups.status 解析、连接有效性判定与健康分测试。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.tests.plugin_modules import load_plugin_module

status_parser = load_plugin_module("ups-core", "status_parser")
parse_ups_status = status_parser.parse_ups_status
evaluate_connection_validity = status_parser.evaluate_connection_validity
compute_health_score = status_parser.compute_health_score


@pytest.mark.parametrize(
    ("raw", "expected_summary", "expected_source"),
    [
        ("OL", "online", "mains"),
        ("OL CHRG", "charging", "mains"),
        ("OB DISCHRG", "on_battery", "battery"),
        ("OB LB", "critical", "battery"),
        ("OL RB", "alarm", "mains"),
        ("OL HB", "online", "mains"),
        ("OL TRIM", "warning", "mains"),
        ("OL BOOST", "warning", "mains"),
        ("OL BYPASS", "warning", "bypass"),
        ("OL CAL", "warning", "mains"),
        ("OFF", "critical", "off"),
        ("OL OVER", "critical", "mains"),
        ("OB FSD", "fsd", "battery"),
        ("OL ALARM", "alarm", "mains"),
        ("OL TEST", "warning", "mains"),
        ("WAIT", "warning", "unknown"),
        ("DATA-STALE", "stale", "unknown"),
        ("", "unknown", "unknown"),
    ],
)
def test_parse_ups_status_flags_and_preserves_raw(
    raw: str, expected_summary: str, expected_source: str
) -> None:
    """校验各类 ups.status 组合映射到正确的汇总状态与电源来源，且原始串被保留。"""
    parsed = parse_ups_status(raw)
    assert parsed.raw_status == raw
    assert parsed.summary_status == expected_summary
    assert parsed.power_source == expected_source


def test_parse_ups_status_preserves_unknown_flags() -> None:
    """校验未知标志被单独记录而非丢弃，且不影响已知标志的汇总判定。"""
    parsed = parse_ups_status("OL CHRG CUSTOMFLAG")
    assert parsed.flags == ("OL", "CHRG", "CUSTOMFLAG")
    assert parsed.unknown_flags == ("CUSTOMFLAG",)
    assert parsed.summary_status == "charging"


@pytest.mark.parametrize("value, expected", [
    ("2026-12-01T11:59:50+00:00", "connected"),
    ("2026-12-01T11:59:50Z", "connected"),
    ("2026-12-01T11:59:50", "connected"),
    ("2026-12-01T11:59:00+00:00", "stale"),
    ("invalid", "stale"),
])
def test_connection_validity_accepts_repository_timestamp(value, expected) -> None:
    """校验连接有效性判定能接受多种时间戳写法，超时或非法值判为 stale。"""
    assert evaluate_connection_validity(
        current_state="connected", last_seen_at=value, poll_interval=10,
        now=datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
    ) == expected


def test_connection_validity_rules() -> None:
    """校验连接有效性的四条判定规则：轮询超时、时限内、DATA-STALE 标志与通信失败。"""
    now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    # 超过 3 * 10 = 30s -> stale
    assert (
        evaluate_connection_validity(
            current_state="connected",
            last_seen_at=now - timedelta(seconds=31),
            poll_interval=10,
            now=now,
        )
        == "stale"
    )
    # 30s 以内 -> connected
    assert (
        evaluate_connection_validity(
            current_state="connected",
            last_seen_at=now - timedelta(seconds=25),
            poll_interval=10,
            now=now,
        )
        == "connected"
    )
    # DATA-STALE 标志 -> stale
    assert (
        evaluate_connection_validity(
            current_state="connected",
            last_seen_at=now,
            poll_interval=10,
            now=now,
            data_stale=True,
        )
        == "stale"
    )
    # comm_ok=False（通信失败）-> lost
    assert (
        evaluate_connection_validity(
            current_state="connected",
            last_seen_at=now,
            poll_interval=10,
            now=now,
            comm_ok=False,
        )
        == "lost"
    )


def test_health_score_penalizes_battery_load_temp_and_stale() -> None:
    """校验健康分在理想工况下为满分，在低电量高负载高温且连接失效时显著下降。"""
    healthy = parse_ups_status("OL")
    assert compute_health_score(parsed=healthy, connection_state="connected", battery_charge=100, ups_load=30, ups_temperature=28) == 100

    stressed = parse_ups_status("OB LB ALARM")
    score = compute_health_score(parsed=stressed, connection_state="stale", battery_charge=15, ups_load=90, ups_temperature=50)
    assert score < 30
