"""NUT ups.status 解析、连接有效性判定与健康评分计算。"""
from __future__ import annotations

from datetime import datetime, timezone

from .contracts.status import (
    KNOWN_NUT_STATUS_FLAGS,
    NutStatusFlag,
    ParsedUpsStatus,
    PowerSourceKind,
    UpsConnectionState,
    UpsSummaryStatus,
)


def parse_ups_status(raw_status: str | None) -> ParsedUpsStatus:
    """将 NUT `ups.status` 字符串解析为统一状态枚举并保留原始标志。

    Args:
        raw_status: NUT 返回的空格分隔状态字符串（如 `"OL CHRG"`、`"OB DISCHRG LB"`）。

    Returns:
        冻结的 `ParsedUpsStatus` 对象。
    """
    raw_text = str(raw_status or "").strip()
    tokens: list[str] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for part in raw_text.split():
        upper = part.strip().upper()
        if not upper or upper in seen:
            continue
        seen.add(upper)
        tokens.append(upper)
        if upper not in KNOWN_NUT_STATUS_FLAGS:
            unknown.append(upper)

    flag_set = frozenset(tokens)
    is_on_line = NutStatusFlag.OL.value in flag_set
    is_on_battery = NutStatusFlag.OB.value in flag_set
    is_low_battery = NutStatusFlag.LB.value in flag_set
    is_high_battery = NutStatusFlag.HB.value in flag_set
    is_replace_battery = NutStatusFlag.RB.value in flag_set
    is_charging = NutStatusFlag.CHRG.value in flag_set
    is_discharging = NutStatusFlag.DISCHRG.value in flag_set
    is_bypass = NutStatusFlag.BYPASS.value in flag_set
    is_calibrating = NutStatusFlag.CAL.value in flag_set
    is_off = NutStatusFlag.OFF.value in flag_set
    is_overload = NutStatusFlag.OVER.value in flag_set
    is_trim = NutStatusFlag.TRIM.value in flag_set
    is_boost = NutStatusFlag.BOOST.value in flag_set
    is_fsd = NutStatusFlag.FSD.value in flag_set
    is_alarm = NutStatusFlag.ALARM.value in flag_set
    is_test = NutStatusFlag.TEST.value in flag_set
    is_wait = NutStatusFlag.WAIT.value in flag_set
    is_stale = NutStatusFlag.DATA_STALE.value in flag_set

    if is_off:
        power_source = PowerSourceKind.OFF.value
    elif is_bypass:
        power_source = PowerSourceKind.BYPASS.value
    elif is_on_battery or (is_discharging and not is_on_line):
        power_source = PowerSourceKind.BATTERY.value
    elif is_on_line:
        power_source = PowerSourceKind.MAINS.value
    else:
        power_source = PowerSourceKind.UNKNOWN.value

    if is_stale and not (is_fsd or is_on_battery or is_overload):
        summary_status = UpsSummaryStatus.STALE.value
    elif is_fsd:
        summary_status = UpsSummaryStatus.FSD.value
    elif (is_on_battery and is_low_battery) or is_overload or is_off:
        summary_status = UpsSummaryStatus.CRITICAL.value
    elif is_on_battery or (is_discharging and not is_on_line):
        summary_status = UpsSummaryStatus.ON_BATTERY.value
    elif is_alarm or is_replace_battery or is_low_battery:
        summary_status = UpsSummaryStatus.ALARM.value
    elif is_bypass or is_calibrating or is_trim or is_boost or is_test or is_wait:
        summary_status = UpsSummaryStatus.WARNING.value
    elif is_on_line and is_charging:
        summary_status = UpsSummaryStatus.CHARGING.value
    elif is_on_line:
        summary_status = UpsSummaryStatus.ONLINE.value
    else:
        summary_status = UpsSummaryStatus.UNKNOWN.value

    return ParsedUpsStatus(
        raw_status=raw_text,
        flags=tuple(tokens),
        unknown_flags=tuple(unknown),
        summary_status=summary_status,
        power_source=power_source,
        is_on_line=is_on_line,
        is_on_battery=is_on_battery,
        is_low_battery=is_low_battery,
        is_high_battery=is_high_battery,
        is_replace_battery=is_replace_battery,
        is_charging=is_charging,
        is_discharging=is_discharging,
        is_bypass=is_bypass,
        is_calibrating=is_calibrating,
        is_off=is_off,
        is_overload=is_overload,
        is_trim=is_trim,
        is_boost=is_boost,
        is_fsd=is_fsd,
        is_alarm=is_alarm,
        is_stale=is_stale,
    )


def evaluate_connection_validity(
    *,
    current_state: str,
    last_seen_at: datetime | str | None,
    poll_interval: int,
    now: datetime | None = None,
    data_stale: bool = False,
    comm_ok: bool = True,
    stale_multiplier: int = 3,
) -> str:
    """判定 UPS 连接有效性状态（connected / stale / lost / pending）。

    规则：
    - `comm_ok=False` → `lost`
    - `data_stale=True` → `stale`
    - 未曾收到采样（`last_seen_at is None`）→ 保持 `pending`（若已标记 lost 则保留 lost）
    - 距上次采样超过 `stale_multiplier * poll_interval`（默认 3 倍周期）→ `stale`
    - 否则 → `connected`
    """
    if not comm_ok:
        return UpsConnectionState.LOST.value
    if data_stale:
        return UpsConnectionState.STALE.value
    if last_seen_at is None:
        return (
            UpsConnectionState.LOST.value
            if current_state == UpsConnectionState.LOST.value
            else UpsConnectionState.PENDING.value
        )
    ref_now = now or datetime.now(timezone.utc)
    seen = last_seen_at
    if isinstance(seen, str):
        try:
            seen = datetime.fromisoformat(seen.replace("Z", "+00:00"))
        except ValueError:
            return UpsConnectionState.STALE.value
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    elapsed_seconds = (ref_now - seen).total_seconds()
    interval = max(1, int(poll_interval or 10))
    threshold_seconds = max(1, int(stale_multiplier)) * interval
    if elapsed_seconds > threshold_seconds:
        return UpsConnectionState.STALE.value
    return UpsConnectionState.CONNECTED.value


def compute_health_score(
    parsed: ParsedUpsStatus,
    *,
    connection_state: str,
    battery_charge: float | None = None,
    ups_load: float | None = None,
    ups_temperature: float | None = None,
) -> int:
    """基于状态标志位、通信状态与遥测数值计算 0..100 健康分。"""
    if connection_state == UpsConnectionState.LOST.value:
        return 0
    score = 100
    if connection_state == UpsConnectionState.STALE.value or parsed.is_stale:
        score -= 30
    if parsed.is_fsd:
        score -= 60
    if parsed.is_on_battery:
        score -= 25
    if parsed.is_low_battery:
        score -= 40
    if parsed.is_replace_battery:
        score -= 35
    if parsed.is_overload:
        score -= 35
    if parsed.is_alarm:
        score -= 25
    if parsed.is_off:
        score -= 40
    if parsed.is_bypass:
        score -= 15

    if battery_charge is not None:
        if battery_charge < 20.0:
            score -= 25
        elif battery_charge < 50.0:
            score -= 10
    if ups_load is not None:
        if ups_load > 90.0:
            score -= 20
        elif ups_load > 75.0:
            score -= 10
    if ups_temperature is not None:
        if ups_temperature > 45.0:
            score -= 15
        elif ups_temperature > 38.0:
            score -= 5

    return max(0, min(100, int(score)))


__all__ = [
    "compute_health_score",
    "evaluate_connection_validity",
    "parse_ups_status",
]
