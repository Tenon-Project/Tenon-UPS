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
    """返回当前 UTC 时间的 ISO 8601 字符串。"""
    return datetime.now(timezone.utc).isoformat()


def parse_snapshot_datetime(collected_at: str) -> datetime:
    """解析快照 collected_at 的 ISO 时间戳，无效或为空时回退当前 UTC 时间。

    Args:
        collected_at: 驱动上报的采集时间字符串。

    Returns:
        带时区的 datetime；解析失败时返回当前 UTC 时间。
    """
    text = str(collected_at or "").strip()
    if text:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def extract_numeric_var(variables: Mapping[str, object], *keys: str) -> float | None:
    """从 NUT 驱动变量映射中按多别名候选提取浮点数值。

    Args:
        variables: 驱动上报的变量映射。
        *keys: 候选变量名，按顺序尝试。

    Returns:
        首个可解析为有限浮点数的值；全部候选无效时返回 None。
    """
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
    """从 NUT 驱动变量映射中按多别名候选提取整型数值。

    Args:
        variables: 驱动上报的变量映射。
        *keys: 候选变量名，按顺序尝试。

    Returns:
        整型数值；无有效候选时返回 None。
    """
    num = extract_numeric_var(variables, *keys)
    return int(num) if num is not None else None


def extract_str_var(variables: Mapping[str, object], *keys: str) -> str:
    """从 NUT 驱动变量映射中按多别名候选提取首个非空字符串。

    Args:
        variables: 驱动上报的变量映射。
        *keys: 候选变量名，按顺序尝试。

    Returns:
        去除首尾空白的字符串；无有效候选时返回空串。
    """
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
    """组装对外统一的 UPS 实时状态字典，并附加本次更新时间戳。

    Args:
        ups_id: UPS 设备标识。
        summary_status: 统一汇总状态枚举值。
        raw_status: 驱动原始状态字符串。
        power_source: 当前供电源枚举值。
        health_score: 健康评分。
        connection_state: 连接有效性状态。
        battery_charge: 电池电量百分比。
        battery_runtime_seconds: 电池剩余续航秒数。
        ups_load: UPS 负载百分比。
        ups_temperature: UPS 温度摄氏度。
        input_voltage: 输入电压。
        output_voltage: 输出电压。
        real_power_watts: 有功功率瓦数。
        apparent_power_va: 视在功率伏安。
        last_seen_at: 最近采样时间的 ISO 字符串。

    Returns:
        可直接序列化的实时状态字典。
    """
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
    """读取 UPS 实时状态缓存。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        缓存中的状态字典；未命中或类型不符时返回 None。
    """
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
    """写入 UPS 最新状态到缓存，TTL 取采集周期的倍数并限定在 15 秒至 3 小时。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        live_state: 待缓存的实时状态字典。
        poll_interval: 采集周期秒数。
        stale_multiplier: TTL 相对采集周期的倍数。

    Returns:
        无返回值。
    """
    ttl_seconds = max(15, min(10800, int(poll_interval or DEFAULT_POLL_INTERVAL_SECONDS) * max(1, stale_multiplier)))
    ns = ctx.cache.namespace(CACHE_NS_LIVE_STATE)
    ns.set(key=CacheKey({"ups_id": ups_id}), value=live_state, ttl_seconds=ttl_seconds)


def delete_live_state_cache(ctx: PluginContext, ups_id: str) -> None:
    """删除已移除 UPS 的实时状态缓存键。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        无返回值。
    """
    ns = ctx.cache.namespace(CACHE_NS_LIVE_STATE)
    ns.delete(key=CacheKey({"ups_id": ups_id}))


def rebuild_ups_live_state_from_repository(ctx: PluginContext, ups_id: str) -> dict[str, object] | None:
    """缓存丢失时从数据库仓储重建 UPS 实时状态并回填缓存。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        重建后的状态字典；设备记录不存在时返回 None。
    """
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
    """优先读取缓存中的 UPS 实时状态，未命中时自动从仓储重建。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        实时状态字典；设备不存在且缓存未命中时返回 None。
    """
    cached = get_live_state_from_cache(ctx, ups_id)
    if cached is not None:
        return cached
    return rebuild_ups_live_state_from_repository(ctx, ups_id)


def _ups_metric_samples(
    snapshot: UpsTelemetrySnapshot, *, health_score: int,
) -> tuple[TelemetryMetricSample, ...]:
    """将 UPS 快照转换为共享的数值采样。"""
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
    return tuple(samples)


def write_ups_metrics(ctx: PluginContext, snapshot: UpsTelemetrySnapshot, *, health_score: int) -> int:
    """同步写入 UPS 数值采样，返回实际写入数量。"""
    samples = _ups_metric_samples(snapshot, health_score=health_score)
    return int(ctx.telemetry.write_metrics(METRIC_STREAM, samples, project_id=METRIC_PROJECT_ID)) if samples else 0


def enqueue_ups_metrics(ctx: PluginContext, snapshot: UpsTelemetrySnapshot, *, health_score: int) -> int:
    """提交 UPS 历史采样，不等待持久化。"""
    samples = _ups_metric_samples(snapshot, health_score=health_score)
    return int(ctx.telemetry.enqueue_metrics(METRIC_STREAM, samples, project_id=METRIC_PROJECT_ID)) if samples else 0


def query_ups_trends(
    ctx: PluginContext,
    ups_id: str,
    *,
    hours: int = TREND_DEFAULT_HOURS,
) -> dict[str, object]:
    """查询指定 UPS 在最近 N 小时的趋势曲线，按指标名分组并按时间升序排列。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        hours: 回溯小时数，最小为 1。

    Returns:
        含设备标识、时间窗与各指标序列的字典。
    """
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
    """为当前登录用户签发 UPS SSE 状态实时流订阅票据。

    流已存在时视为正常复用，仅在其他 ValueError 时向上抛出。

    Args:
        ctx: 插件请求上下文。
        user_id: 订阅者用户标识。

    Returns:
        订阅票据字典，供 SSE 端点校验订阅权限。

    Raises:
        ValueError: 流创建失败且原因不是「流已存在」。
    """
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
    """向 UPS 状态实时流推送脱敏状态变更事件，必须在数据库事务外调用。

    推送失败时静默忽略，避免实时通道异常影响主业务流程。

    Args:
        ctx: 插件请求上下文。
        event_name: 事件名称。
        payload: 已脱敏的事件载荷。

    Returns:
        无返回值。
    """
    try:
        ctx.stream.push(LIVE_STREAM_ID, event_name, payload)
    except Exception:
        return


def build_snapshot_live_state(
    snapshot: UpsTelemetrySnapshot,
    *,
    connection_state: str,
) -> dict[str, object]:
    """根据驱动采样的原始状态与变量生成统一的实时状态字典。

    Args:
        snapshot: 驱动上报的遥测快照。
        connection_state: 本次判定的连接有效性状态。

    Returns:
        可直接写入缓存的实时状态字典。
    """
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
