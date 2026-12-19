"""UPS Core 实时状态缓存、TDengine 趋势时序与 SSE 实时流推送服务。"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
import time
import math

from src.plugin_sdk import PluginContext
from src.plugin_sdk.cache_namespace import CacheKey
from src.plugin_sdk.data import DataFilter, DataQuery, RecordKey
from src.plugin_sdk.telemetry import TelemetryFilter, TelemetryMetricSample, TelemetryTimeRange

from ..constants import (
    CACHE_NS_LIVE_STATE,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DEFAULT_STALE_MULTIPLIER,
    LIVE_STREAM_ID,
    METRIC_PROJECT_ID,
    METRIC_STREAM,
    TREND_DEFAULT_HOURS,
)
from ..contracts.driver_port import UpsTelemetrySnapshot
from ..status_parser import compute_health_score, parse_ups_status


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_snapshot_datetime(collected_at: str) -> datetime:
    """解析快照 `collected_at` ISO 时间戳，无效或为空时回退当前 UTC 时间。"""
    text = str(collected_at or "").strip()
    if text:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def extract_numeric_var(variables: Mapping[str, object], *keys: str) -> float | None:
    """从 NUT/驱动变量映射中提取浮点数值，支持多别名候选。"""
    for key in keys:
        val = variables.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)):
            numeric = float(val)
            if math.isfinite(numeric):
                return numeric
        if isinstance(val, str) and val.strip():
            try:
                numeric = float(val.strip())
                if math.isfinite(numeric):
                    return numeric
            except ValueError:
                continue
    return None


def extract_int_var(variables: Mapping[str, object], *keys: str) -> int | None:
    """从 NUT/驱动变量映射中提取整型数值。"""
    num = extract_numeric_var(variables, *keys)
    return int(num) if num is not None else None


def extract_str_var(variables: Mapping[str, object], *keys: str) -> str:
    """从 NUT/驱动变量映射中提取非空字符串。"""
    for key in keys:
        val = variables.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _build_live_state_dict(
    *,
    ups_id: str,
    summary_status: str,
    raw_status: str,
    power_source: str,
    health_score: int,
    connection_state: str,
    battery_charge: float | None,
    battery_runtime_seconds: int | None,
    ups_load: float | None,
    ups_temperature: float | None,
    input_voltage: float | None,
    output_voltage: float | None,
    real_power_watts: float | None,
    apparent_power_va: float | None,
    last_seen_at: str | None,
) -> dict[str, object]:
    return {
        "upsId": ups_id,
        "summaryStatus": summary_status,
        "rawStatus": raw_status,
        "powerSource": power_source,
        "healthScore": int(health_score),
        "connectionState": connection_state,
        "batteryCharge": battery_charge,
        "batteryRuntimeSeconds": battery_runtime_seconds,
        "upsLoad": ups_load,
        "upsTemperature": ups_temperature,
        "inputVoltage": input_voltage,
        "outputVoltage": output_voltage,
        "realPowerWatts": real_power_watts,
        "apparentPowerVa": apparent_power_va,
        "lastSeenAt": last_seen_at,
        "updatedAt": _iso_now(),
    }


def get_live_state_from_cache(ctx: PluginContext, ups_id: str) -> dict[str, object] | None:
    """读取 `ups_live_state` 缓存；未命中时返回 None。"""
    ns = ctx.cache.namespace(CACHE_NS_LIVE_STATE)
    cached = ns.get(key=CacheKey({"ups_id": ups_id}), default=None)
    return cached if isinstance(cached, dict) else None


def update_live_state_cache(
    ctx: PluginContext,
    ups_id: str,
    live_state: dict[str, object],
    *,
    poll_interval: int = DEFAULT_POLL_INTERVAL_SECONDS,
    stale_multiplier: int = DEFAULT_STALE_MULTIPLIER,
) -> None:
    """将 UPS 最新状态写入缓存，TTL 为 3 倍采集周期。"""
    ttl_seconds = max(15, min(10800, int(poll_interval or DEFAULT_POLL_INTERVAL_SECONDS) * max(1, stale_multiplier)))
    ns = ctx.cache.namespace(CACHE_NS_LIVE_STATE)
    ns.set(key=CacheKey({"ups_id": ups_id}), value=live_state, ttl_seconds=ttl_seconds)


def delete_live_state_cache(ctx: PluginContext, ups_id: str) -> None:
    """删除已移除 UPS 的实时状态缓存。"""
    ns = ctx.cache.namespace(CACHE_NS_LIVE_STATE)
    ns.delete(key=CacheKey({"ups_id": ups_id}))


def rebuild_ups_live_state_from_repository(ctx: PluginContext, ups_id: str) -> dict[str, object] | None:
    """缓存丢失时从数据库仓储重建 `ups_live_state` 并回填缓存。"""
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        return None
    fields = device.fields
    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    conn_state = str(conn_page.records[0].fields.get("state") or "pending") if conn_page.records else "pending"
    last_seen = fields.get("last_seen_at")
    last_seen_iso = last_seen.isoformat() if isinstance(last_seen, datetime) else (str(last_seen) if last_seen else None)
    live_state = _build_live_state_dict(
        ups_id=ups_id,
        summary_status=str(fields.get("summary_status") or "unknown"),
        raw_status=str(fields.get("raw_status") or ""),
        power_source=str(fields.get("power_source") or "unknown"),
        health_score=int(fields.get("health_score") or 100),
        connection_state=conn_state,
        battery_charge=fields.get("battery_charge"),
        battery_runtime_seconds=fields.get("battery_runtime_seconds"),
        ups_load=fields.get("ups_load"),
        ups_temperature=fields.get("ups_temperature"),
        input_voltage=fields.get("input_voltage"),
        output_voltage=fields.get("output_voltage"),
        real_power_watts=fields.get("real_power_watts"),
        apparent_power_va=fields.get("apparent_power_va"),
        last_seen_at=last_seen_iso,
    )
    update_live_state_cache(ctx, ups_id, live_state)
    return live_state


def get_or_rebuild_live_state(ctx: PluginContext, ups_id: str) -> dict[str, object] | None:
    """优先从缓存获取 UPS 实时状态，未命中时自动从仓储重建。"""
    cached = get_live_state_from_cache(ctx, ups_id)
    if cached is not None:
        return cached
    return rebuild_ups_live_state_from_repository(ctx, ups_id)


def write_ups_metrics(
    ctx: PluginContext,
    snapshot: UpsTelemetrySnapshot,
    *,
    health_score: int,
) -> int:
    """将 UPS 数值遥测采样写入 st_plugin_metric。"""
    ts_ms = int(parse_snapshot_datetime(snapshot.collected_at).timestamp() * 1000) or int(time.time() * 1000)
    source = f"driver:{snapshot.driver_kind}"[:32]
    v = snapshot.variables
    metric_pairs: list[tuple[str, float | int | None]] = [
        ("battery_charge_pct", extract_numeric_var(v, "battery.charge")),
        ("ups_load_pct", extract_numeric_var(v, "ups.load")),
        ("battery_runtime_seconds", extract_int_var(v, "battery.runtime")),
        ("ups_temperature_c", extract_numeric_var(v, "ups.temperature", "battery.temperature")),
        ("input_voltage_v", extract_numeric_var(v, "input.voltage")),
        ("output_voltage_v", extract_numeric_var(v, "output.voltage")),
        ("real_power_watts", extract_numeric_var(v, "ups.realpower")),
        ("apparent_power_va", extract_numeric_var(v, "ups.power")),
        ("health_score", health_score),
    ]
    samples: list[TelemetryMetricSample] = []
    for seq, (metric_name, val) in enumerate(metric_pairs):
        if val is None or isinstance(val, bool) or not math.isfinite(val):
            continue
        samples.append(
            TelemetryMetricSample(
                entity_id=snapshot.ups_id,
                metric_name=metric_name,
                sequence=seq,
                numeric_value=float(val),
                source=source,
                partition=0,
                timestamp_ms=ts_ms,
            )
        )
    if not samples:
        return 0
    return int(
        ctx.telemetry.write_metrics(
            METRIC_STREAM,
            tuple(samples),
            project_id=METRIC_PROJECT_ID,
        )
    )


def query_ups_trends(
    ctx: PluginContext,
    ups_id: str,
    *,
    hours: int = TREND_DEFAULT_HOURS,
) -> dict[str, object]:
    """查询指定 UPS 在最近 N 小时的趋势曲线（按指标名分组）。"""
    now_dt = datetime.now(timezone.utc)
    start_dt = now_dt - timedelta(hours=max(1, int(hours)))
    time_range = TelemetryTimeRange(
        start_ts=int(start_dt.timestamp()),
        end_ts=math.ceil(now_dt.timestamp()),
    )
    filters = (
        TelemetryFilter("stream", "eq", METRIC_STREAM),
        TelemetryFilter("entity_id", "eq", ups_id),
    )
    rows = ctx.telemetry.query("st_plugin_metric", filters=filters, time_range=time_range)
    series: dict[str, list[dict[str, object]]] = {
        "battery_charge_pct": [],
        "ups_load_pct": [],
        "battery_runtime_seconds": [],
        "ups_temperature_c": [],
        "input_voltage_v": [],
        "output_voltage_v": [],
        "real_power_watts": [],
        "apparent_power_va": [],
        "health_score": [],
    }
    for row in rows:
        tag_map = dict(row.tags)
        val_map = dict(row.values)
        metric_name = str(val_map.get("metric_name") or tag_map.get("metric_name") or "")
        numeric_val = val_map.get("numeric_value")
        if metric_name not in series or numeric_val is None:
            continue
        series[metric_name].append(
            {
                "ts": row.ts,
                "value": float(numeric_val),
            }
        )
    for points in series.values():
        points.sort(key=lambda item: int(item["ts"]))
    return {
        "upsId": ups_id,
        "hours": hours,
        "startTs": time_range.start_ts * 1000,
        "endTs": time_range.end_ts * 1000,
        "series": series,
    }


def open_status_stream_ticket(ctx: PluginContext, user_id: int) -> dict[str, object]:
    """为当前登录用户签发 UPS SSE 状态实时流订阅票据。"""
    try:
        ctx.stream.open(
            LIVE_STREAM_ID,
            owner_user_id=int(user_id),
            transport="sse",
            shared=True,
        )
    except ValueError as exc:
        if "流已存在" not in str(exc):
            raise
    ticket = ctx.stream.ticket(LIVE_STREAM_ID, requester_user_id=int(user_id))
    return dict(ticket)


def publish_ups_status_stream(ctx: PluginContext, event_name: str, payload: dict[str, object]) -> None:
    """向 `plugin/ups-core/status` 实时流推送脱敏状态变更事件（必须在事务外调用）。"""
    try:
        ctx.stream.push(LIVE_STREAM_ID, event_name, payload)
    except Exception:
        return


def build_snapshot_live_state(
    snapshot: UpsTelemetrySnapshot,
    *,
    connection_state: str,
) -> dict[str, object]:
    """根据采样的原始状态与变量生成统一缓存状态字典。"""
    v = snapshot.variables
    parsed = parse_ups_status(snapshot.raw_status)
    battery_charge = extract_numeric_var(v, "battery.charge")
    battery_runtime = extract_int_var(v, "battery.runtime")
    ups_load = extract_numeric_var(v, "ups.load")
    ups_temp = extract_numeric_var(v, "ups.temperature", "battery.temperature")
    input_v = extract_numeric_var(v, "input.voltage")
    output_v = extract_numeric_var(v, "output.voltage")
    real_power = extract_numeric_var(v, "ups.realpower")
    apparent_power = extract_numeric_var(v, "ups.power")
    health_score = compute_health_score(
        parsed=parsed,
        connection_state=connection_state,
        battery_charge=battery_charge,
        ups_load=ups_load,
        ups_temperature=ups_temp,
    )
    seen_iso = parse_snapshot_datetime(snapshot.collected_at).isoformat()
    return _build_live_state_dict(
        ups_id=snapshot.ups_id,
        summary_status=parsed.summary_status,
        raw_status=parsed.raw_status,
        power_source=parsed.power_source,
        health_score=health_score,
        connection_state=connection_state,
        battery_charge=battery_charge,
        battery_runtime_seconds=battery_runtime,
        ups_load=ups_load,
        ups_temperature=ups_temp,
        input_voltage=input_v,
        output_voltage=output_v,
        real_power_watts=real_power,
        apparent_power_va=apparent_power,
        last_seen_at=seen_iso,
    )
