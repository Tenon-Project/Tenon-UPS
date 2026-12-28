"""UPS Core 健康评分引擎、电池档案 CRUD、维护提醒 CRUD 与每日巡检服务。"""
from __future__ import annotations

from .repository_service import read_all

from datetime import date, datetime, timedelta, timezone
import json
from uuid import uuid4

from src.plugin_sdk import PluginContext
from src.plugin_sdk.cache_namespace import CacheKey
from src.plugin_sdk.data import (
    CreateRecord,
    DataFilter,
    DataQuery,
    DataSort,
    RecordDTO,
    RecordKey,
    UpdateRecord,
)
from src.plugin_sdk.telemetry import TelemetryFilter, TelemetryTimeRange

from ..constants import (
    AUDIT_BATTERY_RECORD_CHANGE,
    AUDIT_MAINTENANCE_CHANGE,
    CACHE_NS_LIVE_STATE,
    DEFAULT_HEALTH_ALERT_THRESHOLD,
    DEFAULT_SELF_TEST_OVERDUE_DAYS,
    EVENT_MAINTENANCE_DUE,
    EVENT_UPS_ALERT,
    HEALTH_ALERT_THRESHOLD_SETTING_KEY,
    MESSAGE_CATEGORY_ALERT,
    METRIC_STREAM,
    SELF_TEST_OVERDUE_DAYS_SETTING_KEY,
)
from ..contracts.status import UpsConnectionState
from ..serializers import (
    BatteryRecordCreateInput,
    BatteryRecordUpdateInput,
    MaintenanceCreateInput,
    MaintenanceListFilter,
    MaintenanceUpdateInput,
)
from ..status_parser import parse_ups_status
from .audit_service import write_audit
from .device_service import UpsConflictError, UpsNotFoundError
from .telemetry_service import extract_numeric_var, get_live_state_from_cache, update_live_state_cache


def _iso_or_none(value: object) -> str | None:
    """把日期时间或任意字段值归一为 ISO 字符串，空值返回 None。

    Args:
        value: 原始字段值。

    Returns:
        字符串形式的值；None 或空串时返回 None。
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return str(value)


def _parse_dt(value: object) -> datetime | None:
    """把多种形态的时间字段解析为带 UTC 时区的 datetime。

    Args:
        value: 原始字段值，可为 datetime、date 或 ISO 字符串。

    Returns:
        带时区的 datetime；无法解析时返回 None。
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _parse_date_only(value: object) -> date | None:
    """把多种形态的字段解析为纯日期，丢弃时间部分。

    Args:
        value: 原始字段值，可为 datetime、date 或 ISO 日期字符串。

    Returns:
        date 对象；无法解析时返回 None。
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None
    return None


def _load_json(raw: object, default: object) -> object:
    """把可能是 JSON 字符串或已解析对象的字段安全转为对象，失败回退默认值。

    Args:
        raw: 原始字段值。
        default: 解析失败或类型不符时返回的默认值。

    Returns:
        解析后的字典或列表对象，或 default。
    """
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def _read_setting_int(ctx: PluginContext, key: str, default: int, *, minimum: int = 1, maximum: int = 3650) -> int:
    """读取整型系统设置项并夹逼到指定区间，缺失或异常时回退默认值。

    Args:
        ctx: 插件请求上下文。
        key: 设置项键名。
        default: 默认值。
        minimum: 允许的最小值。
        maximum: 允许的最大值。

    Returns:
        夹逼后的设置值或默认值。
    """
    try:
        raw = ctx.settings.get(key)
        if raw is not None:
            return max(minimum, min(maximum, int(raw)))
    except Exception:
        pass
    return default


def _grade_for_score(score: int) -> str:
    """把健康分映射为 A/B/C/D 四档评级。

    Args:
        score: 0..100 的健康分。

    Returns:
        评级字母，90 分以上为 A，75 分以上为 B，60 分以上为 C，其余为 D。
    """
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    return "D"


def serialize_battery_record(rec: RecordDTO) -> dict[str, object]:
    """把电池档案记录序列化为接口响应结构。

    Args:
        rec: BatteryRecord 记录 DTO。

    Returns:
        可序列化字典。
    """
    f = rec.fields
    return {
        "id": str(rec.key.id),
        "ups_id": str(f.get("ups_id") or ""),
        "battery_model": str(f.get("battery_model") or ""),
        "installed_at": _iso_or_none(f.get("installed_at")),
        "expected_lifespan_months": int(f.get("expected_lifespan_months") or 36),
        "health_percent": float(f["health_percent"]) if f.get("health_percent") is not None else None,
        "notes": str(f.get("notes") or ""),
        "recorded_by_id": f.get("recorded_by_id"),
        "version": int(f.get("version") or rec.version or 1),
        "created_at": _iso_or_none(f.get("created_at")),
        "updated_at": _iso_or_none(f.get("updated_at")),
    }


def serialize_maintenance_item(rec: RecordDTO) -> dict[str, object]:
    """把维护事项记录序列化为接口响应结构。

    Args:
        rec: MaintenanceItem 记录 DTO。

    Returns:
        可序列化字典。
    """
    f = rec.fields
    return {
        "id": str(rec.key.id),
        "ups_id": str(f.get("ups_id") or ""),
        "title": str(f.get("title") or ""),
        "category": str(f.get("category") or "inspection"),
        "status": str(f.get("status") or "open"),
        "due_at": _iso_or_none(f.get("due_at")),
        "completed_at": _iso_or_none(f.get("completed_at")),
        "notes": str(f.get("notes") or ""),
        "assigned_user_id": f.get("assigned_user_id"),
        "version": int(f.get("version") or rec.version or 1),
        "created_at": _iso_or_none(f.get("created_at")),
        "updated_at": _iso_or_none(f.get("updated_at")),
    }


def _serialize_test_run_brief(rec: RecordDTO) -> dict[str, object]:
    """把自检运行记录序列化为健康面板所需的精简视图。

    结果摘要若为 JSON 对象则同时给出结构化明细，便于前端展开。

    Args:
        rec: TestRun 记录 DTO。

    Returns:
        可序列化字典。
    """
    f = rec.fields
    summary_text = str(f.get("result_summary") or "")
    summary_obj = _load_json(summary_text, None)
    return {
        "id": str(rec.key.id),
        "ups_id": str(f.get("ups_id") or ""),
        "test_type": str(f.get("test_type") or ""),
        "state": str(f.get("state") or "running"),
        "result_summary": summary_text,
        "summary_detail": summary_obj if isinstance(summary_obj, dict) else None,
        "triggered_by_id": f.get("triggered_by_id"),
        "started_at": _iso_or_none(f.get("started_at")),
        "finished_at": _iso_or_none(f.get("finished_at")),
        "version": int(f.get("version") or rec.version or 1),
    }


def _compute_runtime_trend_ratio(
    ctx: PluginContext,
    ups_id: str,
    *,
    now_dt: datetime,
) -> float | None:
    """对比近 30 天前期与近期在同等负载区间下的平均电池续航比。

    优先按 10% 负载分箱匹配可比区间；无重叠分箱时回退到 ±15% 负载差的
    最近邻匹配。时序查询失败或样本不足时返回 None。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        now_dt: 判定基准时间。

    Returns:
        近期相对前期的续航比值（保留 3 位小数）；不可比时返回 None。
    """
    start_dt = now_dt - timedelta(days=30)
    midpoint_ts_ms = int((now_dt - timedelta(days=15)).timestamp() * 1000)
    time_range = TelemetryTimeRange(
        start_ts=int(start_dt.timestamp()),
        end_ts=int(now_dt.timestamp()),
    )
    filters = (
        TelemetryFilter("stream", "eq", METRIC_STREAM),
        TelemetryFilter("entity_id", "eq", ups_id),
    )
    try:
        rows = ctx.telemetry.query("st_plugin_metric", filters=filters, time_range=time_range)
    except Exception:
        return None
    if not rows:
        return None

    # 按采样时间戳聚合 (ups_load_pct, battery_runtime_seconds)
    by_ts: dict[int, dict[str, float]] = {}
    for row in rows:
        ts_val = int(row.ts or 0)
        val_map = dict(row.values)
        tag_map = dict(row.tags)
        metric_name = str(val_map.get("metric_name") or tag_map.get("metric_name") or "")
        numeric_val = val_map.get("numeric_value")
        if numeric_val is None or metric_name not in {"ups_load_pct", "battery_runtime_seconds"}:
            continue
        bucket_ts = ts_val // 1000 if ts_val > 10_000_000_000 else ts_val
        entry = by_ts.setdefault(bucket_ts, {})
        entry[metric_name] = float(numeric_val)

    early_points: list[tuple[float, float]] = []
    recent_points: list[tuple[float, float]] = []
    midpoint_sec = midpoint_ts_ms // 1000
    for ts_sec, metrics in by_ts.items():
        runtime = metrics.get("battery_runtime_seconds")
        load = metrics.get("ups_load_pct")
        if runtime is None or load is None or runtime <= 0:
            continue
        if ts_sec < midpoint_sec:
            early_points.append((load, runtime))
        else:
            recent_points.append((load, runtime))

    if not early_points or not recent_points:
        return None

    # 先按 10% 负载分箱匹配同等负载区间
    early_buckets: dict[int, list[float]] = {}
    recent_buckets: dict[int, list[float]] = {}
    for load, runtime in early_points:
        early_buckets.setdefault(round(load / 10.0) * 10, []).append(runtime)
    for load, runtime in recent_points:
        recent_buckets.setdefault(round(load / 10.0) * 10, []).append(runtime)

    overlap_buckets = set(early_buckets.keys()) & set(recent_buckets.keys())
    ratios: list[float] = []
    if overlap_buckets:
        for b in sorted(overlap_buckets):
            early_avg = sum(early_buckets[b]) / len(early_buckets[b])
            recent_avg = sum(recent_buckets[b]) / len(recent_buckets[b])
            if early_avg > 0:
                ratios.append(recent_avg / early_avg)
    else:
        # 回退：在 ±15% 负载差范围内匹配最近邻对比
        for r_load, r_runtime in recent_points:
            matched_early = [e_rt for e_load, e_rt in early_points if abs(r_load - e_load) <= 15.0 and e_rt > 0]
            if matched_early:
                early_avg = sum(matched_early) / len(matched_early)
                if early_avg > 0:
                    ratios.append(r_runtime / early_avg)

    if not ratios:
        return None
    return round(sum(ratios) / len(ratios), 3)


def _count_discharge_events(
    ctx: PluginContext,
    ups_id: str,
    *,
    now_dt: datetime,
) -> tuple[int, int]:
    """统计近 30 天与近 90 天内的电池放电（on_battery）事件次数。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        now_dt: 判定基准时间。

    Returns:
        二元组，分别为近 30 天与近 90 天的放电事件次数。
    """
    cutoff_90 = now_dt - timedelta(days=90)
    cutoff_30 = now_dt - timedelta(days=30)
    page = read_all(ctx.data.repository("UpsEvent"),
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id), DataFilter("occurred_at", "gte", cutoff_90)),
            ordering=(DataSort("occurred_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=200,
        )
    )
    count_30 = 0
    count_90 = 0
    for evt in page.records:
        code = str(evt.fields.get("event_code") or "").strip().lower()
        if code != "ups.status.on_battery" and not code.endswith(".on_battery"):
            continue
        occurred = _parse_dt(evt.fields.get("occurred_at"))
        if occurred is None or occurred < cutoff_90:
            continue
        count_90 += 1
        if occurred >= cutoff_30:
            count_30 += 1
    return (count_30, count_90)


def _battery_age_months(record: dict[str, object] | None, *, ref_date: date) -> float | None:
    """按电池安装日期推算已使用月数，按平均月长 30.4375 天折算。

    Args:
        record: 电池档案字典，需含 installed_at。
        ref_date: 计算基准日期。

    Returns:
        已使用月数；档案缺失或安装日期无效时返回 None。
    """
    if not record:
        return None
    installed = _parse_date_only(record.get("installed_at"))
    if installed is None:
        return None
    days = max(0, (ref_date - installed).days)
    return days / 30.4375


def evaluate_ups_health(
    ctx: PluginContext,
    ups_id: str,
    *,
    sync_device: bool = True,
    now: datetime | None = None,
) -> dict[str, object]:
    """综合六个维度累加扣分，计算 UPS 的 0..100 健康分、评级与扣分原因列表。

    六个维度为：电池已用寿命占额定寿命比例、同等负载下的近 30 天续航衰减趋势、
    最近一次自检结果、RB 需换电池标志、温度与电池电压及档案健康度、近 30/90 天
    放电次数。此外按通信失联、数据过期、低电量、过载、强制关机做运行态补充扣分。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        sync_device: 是否把健康分写回设备记录并刷新实时缓存。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        含健康分、评级、扣分原因列表与各维度明细的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")

    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_date = ref_now.date()

    df = device.fields
    raw_status = str(df.get("raw_status") or "")
    parsed = parse_ups_status(raw_status)
    ups_temperature = float(df["ups_temperature"]) if df.get("ups_temperature") is not None else None
    last_snapshot = _load_json(df.get("last_snapshot_json"), {})
    if not isinstance(last_snapshot, dict):
        last_snapshot = {}

    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    conn_state = (
        str(conn_page.records[0].fields.get("state") or UpsConnectionState.PENDING.value)
        if conn_page.records
        else UpsConnectionState.PENDING.value
    )

    # 最新电池档案
    bat_page = ctx.data.repository("BatteryRecord").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=20,
        )
    )
    latest_bat_rec: RecordDTO | None = None
    if bat_page.records:
        # 优先按 installed_at 降序，再按 created_at 降序选最新一条
        sorted_bats = sorted(
            bat_page.records,
            key=lambda r: (
                _parse_date_only(r.fields.get("installed_at")) or date.min,
                _parse_dt(r.fields.get("created_at")) or datetime.min.replace(tzinfo=timezone.utc),
                str(r.key.id),
            ),
            reverse=True,
        )
        latest_bat_rec = sorted_bats[0]
    latest_bat_dict = serialize_battery_record(latest_bat_rec) if latest_bat_rec is not None else None

    # 最近测试记录
    test_page = ctx.data.repository("TestRun").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("started_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=20,
        )
    )
    last_test_rec = test_page.records[0] if test_page.records else None
    last_test_dict = _serialize_test_run_brief(last_test_rec) if last_test_rec is not None else None

    # 未关闭维护事项数量
    maint_page = ctx.data.repository("MaintenanceItem").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=100,
        )
    )
    open_maint_count = sum(
        1
        for m in maint_page.records
        if str(m.fields.get("status") or "open") in {"open", "in_progress"}
    )

    reasons: list[dict[str, object]] = []

    def add_reason(code: str, message: str, penalty: int) -> None:
        """在扣分大于 0 时追加一条健康度扣分依据。

        Args:
            code: 扣分项标识码。
            message: 面向用户的中文说明。
            penalty: 扣分值，非正数时忽略。

        Returns:
            无返回值；命中条件时写入 reasons 列表。
        """
        if penalty > 0:
            reasons.append({"code": code, "message": message, "penalty": int(penalty)})

    # 维度 1：电池年龄 / 额定寿命
    age_months = _battery_age_months(latest_bat_dict, ref_date=ref_date)
    if age_months is not None and latest_bat_dict is not None:
        expected_months = max(1, int(latest_bat_dict.get("expected_lifespan_months") or 36))
        usage_ratio = age_months / expected_months
        if usage_ratio >= 1.0:
            add_reason(
                "battery_lifespan_exceeded",
                f"电池已超额定寿命（已使用 {age_months:.1f} / {expected_months} 个月）",
                30,
            )
        elif usage_ratio >= 0.90:
            add_reason(
                "battery_lifespan_critical",
                f"电池使用寿命已达 {usage_ratio * 100:.0f}%（>= 90%）",
                18,
            )
        elif usage_ratio >= 0.70:
            add_reason(
                "battery_lifespan_aging",
                f"电池使用寿命已达 {usage_ratio * 100:.0f}%（>= 70%）",
                8,
            )

    # 维度 2：同等负载下近 30 天续航比趋势
    runtime_trend_ratio = _compute_runtime_trend_ratio(ctx, ups_id, now_dt=ref_now)
    if runtime_trend_ratio is not None:
        if runtime_trend_ratio < 0.65:
            add_reason(
                "runtime_trend_severe_drop",
                f"同等负载下近 30 天续航显著衰减（近期/前期比 {runtime_trend_ratio:.2f}）",
                20,
            )
        elif runtime_trend_ratio < 0.85:
            add_reason(
                "runtime_trend_declining",
                f"同等负载下近 30 天续航呈下降趋势（近期/前期比 {runtime_trend_ratio:.2f}）",
                10,
            )

    # 维度 3：最近测试结果
    evaluated_test = next(
        (
            r
            for r in test_page.records
            if str(r.fields.get("state") or "") in {"passed", "failed"}
        ),
        last_test_rec,
    )
    if evaluated_test is not None:
        t_state = str(evaluated_test.fields.get("state") or "")
        t_summary = str(evaluated_test.fields.get("result_summary") or "").lower()
        has_fail_hint = any(tok in t_summary for tok in ("fail", "error", "bad", "replace"))
        if t_state == "failed" or (t_state not in {"passed", "skipped", "cancelled", "running"} and has_fail_hint):
            add_reason(
                "last_test_failed",
                "最近一次 UPS 自检/电池测试未通过",
                25,
            )

    # 维度 4：RB 标志（需更换电池）
    if parsed.is_replace_battery:
        add_reason(
            "replace_battery_flag",
            "UPS 报告 RB（Replace Battery）需更换电池标志",
            35,
        )

    # 维度 5：电池电压 / 温度异常 + 电池档案健康度
    if ups_temperature is not None:
        if ups_temperature >= 45.0:
            add_reason(
                "ups_temperature_critical",
                f"UPS/电池温度过高（{ups_temperature:.1f}°C >= 45°C）",
                18,
            )
        elif ups_temperature >= 40.0:
            add_reason(
                "ups_temperature_high",
                f"UPS/电池温度偏高（{ups_temperature:.1f}°C >= 40°C）",
                10,
            )

    bat_voltage = extract_numeric_var(last_snapshot, "battery.voltage")
    bat_nominal = extract_numeric_var(last_snapshot, "battery.voltage.nominal")
    if bat_voltage is not None and bat_nominal is not None and bat_nominal > 0:
        if bat_voltage < bat_nominal * 0.85 or bat_voltage > bat_nominal * 1.25:
            add_reason(
                "battery_voltage_abnormal",
                f"电池电压偏离标称值（实测 {bat_voltage:.1f}V / 标称 {bat_nominal:.1f}V）",
                12,
            )

    if latest_bat_dict is not None and latest_bat_dict.get("health_percent") is not None:
        hp = float(latest_bat_dict["health_percent"])  # type: ignore[arg-type]
        if hp < 60.0:
            add_reason(
                "battery_record_low_health",
                f"电池档案记录健康度过低（{hp:.0f}% < 60%）",
                20,
            )
        elif hp < 80.0:
            add_reason(
                "battery_record_degraded",
                f"电池档案记录健康度下降（{hp:.0f}% < 80%）",
                10,
            )

    # 维度 6：近 30/90 天放电次数
    discharge_count_30d, discharge_count_90d = _count_discharge_events(ctx, ups_id, now_dt=ref_now)
    if discharge_count_30d >= 10 or discharge_count_90d >= 20:
        add_reason(
            "frequent_discharge_high",
            f"近期电池频繁放电（30天 {discharge_count_30d} 次，90天 {discharge_count_90d} 次）",
            15,
        )
    elif discharge_count_30d >= 5 or discharge_count_90d >= 10:
        add_reason(
            "frequent_discharge_moderate",
            f"近期电池放电次数偏多（30天 {discharge_count_30d} 次，90天 {discharge_count_90d} 次）",
            8,
        )

    # 运行态补充扣分（通信或紧急状态）
    if conn_state == UpsConnectionState.LOST.value:
        add_reason("comm_lost", "UPS 通信失联 (lost)", 30)
    elif conn_state == UpsConnectionState.STALE.value or parsed.is_stale:
        add_reason("data_stale", "UPS 采样数据过期 (stale)", 15)
    if parsed.is_low_battery:
        add_reason("low_battery", "UPS 报告低电量 (LB)", 25)
    if parsed.is_overload:
        add_reason("overload", "UPS 报告过载 (OVER)", 20)
    if parsed.is_fsd:
        add_reason("fsd", "UPS 处于强制关机 (FSD)", 40)

    total_penalty = sum(int(r["penalty"]) for r in reasons)  # type: ignore[arg-type]
    score = max(0, min(100, 100 - total_penalty))
    grade = _grade_for_score(score)

    if sync_device and int(df.get("health_score") if df.get("health_score") is not None else 100) != score:
        dev_ver = int(df.get("version") or device.version or 1)
        with ctx.data.transaction() as tx:
            tx.repository("UpsDevice").update(
                RecordKey(ups_id),
                UpdateRecord({"health_score": score}),
                expected_version=dev_ver,
            )
        cached = get_live_state_from_cache(ctx, ups_id)
        if cached is not None:
            cached_copy = dict(cached)
            cached_copy["healthScore"] = score
            update_live_state_cache(ctx, ups_id, cached_copy)

    return {
        "ups_id": ups_id,
        "score": score,
        "grade": grade,
        "reasons": reasons,
        "latest_battery_record": latest_bat_dict,
        "discharge_count_30d": discharge_count_30d,
        "discharge_count_90d": discharge_count_90d,
        "runtime_trend_ratio": runtime_trend_ratio,
        "last_test_run": last_test_dict,
        "open_maintenance_count": open_maint_count,
    }


# ===== 电池档案 CRUD =====


def list_battery_records(ctx: PluginContext, ups_id: str) -> dict[str, object]:
    """查询指定 UPS 的电池档案列表，按创建时间倒序返回。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        含 items 列表与 total 总数的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    if ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id)) is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    page = ctx.data.repository("BatteryRecord").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=100,
        )
    )
    items = [serialize_battery_record(rec) for rec in page.records]
    return {"items": items, "total": page.total}


def create_battery_record(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
    data: BatteryRecordCreateInput,
    idempotency_key: str,
) -> tuple[dict[str, object], bool]:
    """登记 UPS 电池安装或健康档案，新建成功后刷新健康分并写审计。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        ups_id: UPS 设备标识。
        data: 电池档案参数，含型号、安装日期、额定寿命与健康度。
        idempotency_key: 客户端幂等键，为空时自动生成。

    Returns:
        二元组，分别为档案视图与是否为本次新建。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    if ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id)) is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    idem_key = (idempotency_key or uuid4().hex).strip()
    values: dict[str, object] = {
        "ups_id": ups_id,
        "battery_model": data.battery_model,
        "installed_at": data.installed_at,
        "expected_lifespan_months": int(data.expected_lifespan_months),
        "health_percent": data.health_percent,
        "notes": data.notes,
        "recorded_by_id": int(actor_user_id),
    }
    with ctx.data.transaction() as tx:
        rec = tx.repository("BatteryRecord").create(CreateRecord(values), idempotency_key=idem_key)
    was_created = bool(rec.created)
    if was_created:
        evaluate_ups_health(ctx, ups_id, sync_device=True)
        write_audit(
            ctx,
            actor_user_id,
            AUDIT_BATTERY_RECORD_CHANGE,
            {"op": "create", "ups_id": ups_id, "record_id": str(rec.key.id)},
        )
    return (serialize_battery_record(rec), was_created)


def update_battery_record(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    record_id: str,
    data: BatteryRecordUpdateInput,
) -> dict[str, object]:
    """按 CAS 版本号更新电池档案，并重新计算设备健康分。

    仅提交实际发生变化的字段。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        record_id: 电池档案标识。
        data: 档案更新参数，含期望版本号。

    Returns:
        更新后的档案视图字典。

    Raises:
        UpsNotFoundError: 档案不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("BatteryRecord").get(key=RecordKey(record_id))
    if existing is None:
        raise UpsNotFoundError(f"电池档案不存在: {record_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if cur_ver != data.expected_version:
        raise UpsConflictError(f"电池档案版本冲突：期望 {data.expected_version}，当前 {cur_ver}")

    changes: dict[str, object] = {}
    if data.battery_model is not None:
        changes["battery_model"] = data.battery_model
    if data.has_installed_at:
        changes["installed_at"] = data.installed_at
    if data.expected_lifespan_months is not None:
        changes["expected_lifespan_months"] = int(data.expected_lifespan_months)
    if data.has_health_percent:
        changes["health_percent"] = data.health_percent
    if data.notes is not None:
        changes["notes"] = data.notes

    with ctx.data.transaction() as tx:
        updated = tx.repository("BatteryRecord").update(
            RecordKey(record_id),
            UpdateRecord(changes),
            expected_version=data.expected_version,
        )
    ups_id = str(updated.fields.get("ups_id") or "")
    if ups_id:
        evaluate_ups_health(ctx, ups_id, sync_device=True)
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_BATTERY_RECORD_CHANGE,
        {"op": "update", "ups_id": ups_id, "record_id": record_id},
    )
    return serialize_battery_record(updated)


def delete_battery_record(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    record_id: str,
    expected_version: int | None = None,
) -> None:
    """删除电池档案并重新计算设备健康分。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        record_id: 电池档案标识。
        expected_version: 期望版本号，为 None 时按当前版本删除。

    Raises:
        UpsNotFoundError: 档案不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("BatteryRecord").get(key=RecordKey(record_id))
    if existing is None:
        raise UpsNotFoundError(f"电池档案不存在: {record_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if expected_version is not None and cur_ver != expected_version:
        raise UpsConflictError(f"电池档案版本冲突：期望 {expected_version}，当前 {cur_ver}")
    ups_id = str(existing.fields.get("ups_id") or "")
    with ctx.data.transaction() as tx:
        tx.repository("BatteryRecord").delete(
            RecordKey(record_id),
            expected_version=expected_version if expected_version is not None else cur_ver,
        )
    if ups_id:
        evaluate_ups_health(ctx, ups_id, sync_device=True)
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_BATTERY_RECORD_CHANGE,
        {"op": "delete", "ups_id": ups_id, "record_id": record_id},
    )


# ===== 维护提醒 CRUD =====


def list_maintenance_items(
    ctx: PluginContext,
    ups_id: str,
    filters: MaintenanceListFilter,
) -> dict[str, object]:
    """分页查询指定 UPS 的维护事项列表，可按状态筛选。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        filters: 列表筛选条件，含状态、页码与页大小。

    Returns:
        含 items 列表与 total 总数的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    if ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id)) is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    q_filters: list[DataFilter] = [DataFilter("ups_id", "eq", ups_id)]
    if filters.status:
        q_filters.append(DataFilter("status", "eq", filters.status))
    page = ctx.data.repository("MaintenanceItem").list(
        DataQuery(
            filters=tuple(q_filters),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=filters.page,
            page_size=filters.page_size,
        )
    )
    return {
        "items": [serialize_maintenance_item(rec) for rec in page.records],
        "total": page.total,
    }


def create_maintenance_item(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
    data: MaintenanceCreateInput,
    idempotency_key: str,
) -> tuple[dict[str, object], bool]:
    """创建 UPS 维护事项，支持幂等去重；状态为已完成时自动记录完成时间。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        ups_id: UPS 设备标识。
        data: 维护事项参数，含标题、类别、状态、到期时间与负责人。
        idempotency_key: 客户端幂等键，为空时自动生成。

    Returns:
        二元组，分别为事项视图与是否为本次新建。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    if ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id)) is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    idem_key = (idempotency_key or uuid4().hex).strip()
    now_dt = datetime.now(timezone.utc)
    values: dict[str, object] = {
        "ups_id": ups_id,
        "title": data.title,
        "category": data.category,
        "status": data.status,
        "due_at": data.due_at,
        "completed_at": now_dt if data.status == "completed" else None,
        "notes": data.notes,
        "assigned_user_id": data.assigned_user_id,
    }
    with ctx.data.transaction() as tx:
        rec = tx.repository("MaintenanceItem").create(CreateRecord(values), idempotency_key=idem_key)
    was_created = bool(rec.created)
    if was_created:
        write_audit(
            ctx,
            actor_user_id,
            AUDIT_MAINTENANCE_CHANGE,
            {"op": "create", "ups_id": ups_id, "item_id": str(rec.key.id), "category": data.category},
        )
    return (serialize_maintenance_item(rec), was_created)


def update_maintenance_item(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    item_id: str,
    data: MaintenanceUpdateInput,
) -> dict[str, object]:
    """按 CAS 版本号更新维护事项的状态或内容。

    标记为 completed 时自动补齐完成时间，并触发到期提醒的重算。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        item_id: 维护事项标识。
        data: 事项更新参数，含期望版本号。

    Returns:
        更新后的事项视图字典。

    Raises:
        UpsNotFoundError: 事项不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("MaintenanceItem").get(key=RecordKey(item_id))
    if existing is None:
        raise UpsNotFoundError(f"维护事项不存在: {item_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if cur_ver != data.expected_version:
        raise UpsConflictError(f"维护事项版本冲突：期望 {data.expected_version}，当前 {cur_ver}")

    changes: dict[str, object] = {}
    if data.title is not None:
        changes["title"] = data.title
    if data.category is not None:
        changes["category"] = data.category
    if data.status is not None:
        changes["status"] = data.status
        if data.status == "completed":
            changes["completed_at"] = datetime.now(timezone.utc)
        elif data.status in {"open", "in_progress"}:
            changes["completed_at"] = None
    if data.has_due_at:
        changes["due_at"] = data.due_at
    if data.notes is not None:
        changes["notes"] = data.notes
    if data.has_assigned_user_id:
        changes["assigned_user_id"] = data.assigned_user_id

    with ctx.data.transaction() as tx:
        updated = tx.repository("MaintenanceItem").update(
            RecordKey(item_id),
            UpdateRecord(changes),
            expected_version=data.expected_version,
        )
    ups_id = str(updated.fields.get("ups_id") or "")
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_MAINTENANCE_CHANGE,
        {"op": "update", "ups_id": ups_id, "item_id": item_id, "status": str(updated.fields.get("status") or "")},
    )
    return serialize_maintenance_item(updated)


def delete_maintenance_item(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    item_id: str,
    expected_version: int | None = None,
) -> None:
    """删除维护事项并写入审计记录。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        item_id: 维护事项标识。
        expected_version: 期望版本号，为 None 时按当前版本删除。

    Raises:
        UpsNotFoundError: 事项不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("MaintenanceItem").get(key=RecordKey(item_id))
    if existing is None:
        raise UpsNotFoundError(f"维护事项不存在: {item_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if expected_version is not None and cur_ver != expected_version:
        raise UpsConflictError(f"维护事项版本冲突：期望 {expected_version}，当前 {cur_ver}")
    ups_id = str(existing.fields.get("ups_id") or "")
    with ctx.data.transaction() as tx:
        tx.repository("MaintenanceItem").delete(
            RecordKey(item_id),
            expected_version=expected_version if expected_version is not None else cur_ver,
        )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_MAINTENANCE_CHANGE,
        {"op": "delete", "ups_id": ups_id, "item_id": item_id},
    )


# ===== 每日定时健康与维护巡检 =====


def _push_maintenance_alert(
    ctx: PluginContext,
    *,
    ups_id: str,
    item_id: str,
    category: str,
    title: str,
    content: str,
    level: str,
    idempotency_key: str,
) -> None:
    """发布 UPS 告警与维护到期事件，并向全部可见用户推送站内消息。

    用户查询或消息发送失败时静默跳过，不影响巡检主流程。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        item_id: 关联的维护事项标识。
        category: 维护事项类别。
        title: 提醒标题，截断至 100 字符。
        content: 提醒正文，截断至 2000 字符。
        level: 消息级别。
        idempotency_key: 幂等键，避免同一提醒重复推送。

    Returns:
        无返回值。
    """
    ctx.events.publish(
        EVENT_UPS_ALERT,
        {
            "ups_id": ups_id,
            "maintenance_id": item_id,
            "category": category,
            "title": title,
            "message": content,
            "level": level,
        },
    )
    ctx.events.publish(
        EVENT_MAINTENANCE_DUE,
        {
            "ups_id": ups_id,
            "maintenance_id": item_id,
            "category": category,
            "title": title,
        },
    )
    try:
        users_resp = ctx.users.list_visible(page=1, page_size=100)
        user_ids = [int(u.user_id) for u in users_resp.users]
    except Exception:
        return
    if not user_ids:
        return
    try:
        ctx.messages.send(
            {
                "user_ids": user_ids,
                "title": title[:100],
                "content": content[:2000],
                "level": level,
                "category": MESSAGE_CATEGORY_ALERT,
                "idempotency_key": idempotency_key,
            }
        )
    except Exception:
        return


def run_daily_health_and_maintenance_scan(
    ctx: PluginContext,
    *,
    now: datetime | None = None,
    health_threshold: int | None = None,
    overdue_days: int | None = None,
) -> dict[str, int]:
    """每日巡检：扫描全部启用 UPS，重算健康分并生成幂等的维护提醒。

    提醒触发条件为电池寿命占比达阈值、超过设定天数未自检、健康分低于阈值；
    同类别已有未关闭事项时不重复创建，通知在数据库事务之外统一发送。

    Args:
        ctx: 插件请求上下文。
        now: 判定基准时间，缺省取当前 UTC 时间。
        health_threshold: 健康分告警阈值，缺省读系统设置。
        overdue_days: 自检逾期天数，缺省读系统设置。

    Returns:
        含 scanned 与 created_maintenance_items 计数的字典。
    """
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ref_date = ref_now.date()

    eff_health_threshold = (
        int(health_threshold)
        if health_threshold is not None
        else _read_setting_int(ctx, HEALTH_ALERT_THRESHOLD_SETTING_KEY, DEFAULT_HEALTH_ALERT_THRESHOLD, minimum=10, maximum=99)
    )
    eff_overdue_days = (
        int(overdue_days)
        if overdue_days is not None
        else _read_setting_int(ctx, SELF_TEST_OVERDUE_DAYS_SETTING_KEY, DEFAULT_SELF_TEST_OVERDUE_DAYS, minimum=1, maximum=365)
    )

    devices = read_all(ctx.data.repository("UpsDevice"),
        DataQuery(filters=(DataFilter("enabled", "eq", True),), page=1, page_size=200)
    ).records

    scanned = 0
    created_count = 0
    date_tag = ref_now.strftime("%Y-%m-%d")
    notifications: list[tuple[str, str, str, str, str, str, str]] = []

    for dev in devices:
        ups_id = str(dev.key.id)
        ups_name = str(dev.fields.get("name") or ups_id)
        scanned += 1
        health = evaluate_ups_health(ctx, ups_id, sync_device=True, now=ref_now)

        open_items = ctx.data.repository("MaintenanceItem").list(
            DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=100)
        ).records
        open_categories = {
            str(m.fields.get("category") or "")
            for m in open_items
            if str(m.fields.get("status") or "open") in {"open", "in_progress"}
        }

        candidates: list[tuple[str, str, str, str]] = []

        # 条件 1：电池超寿命 85% / 100%
        latest_bat = health.get("latest_battery_record")
        if isinstance(latest_bat, dict):
            age_months = _battery_age_months(latest_bat, ref_date=ref_date)
            if age_months is not None:
                expected = max(1, int(latest_bat.get("expected_lifespan_months") or 36))
                ratio = age_months / expected
                if ratio >= 1.0:
                    candidates.append(
                        (
                            "battery_replacement",
                            f"[{ups_name}] 电池已超额定寿命，建议立即更换",
                            f"电池已服役 {age_months:.1f} 个月（额定 {expected} 个月），已超过 100% 预期寿命。",
                            "error",
                        )
                    )
                elif ratio >= 0.85:
                    candidates.append(
                        (
                            "battery_replacement",
                            f"[{ups_name}] 电池寿命已达 85% 以上，请安排检查更换",
                            f"电池已服役 {age_months:.1f} 个月（额定 {expected} 个月，占比 {ratio * 100:.0f}%）。",
                            "warning",
                        )
                    )

        # 条件 2：超过 N 天未自检
        test_runs = ctx.data.repository("TestRun").list(
            DataQuery(
                filters=(DataFilter("ups_id", "eq", ups_id),),
                ordering=(DataSort("started_at", "desc"), DataSort("id", "asc")),
                page=1,
                page_size=20,
            )
        ).records
        completed_test = next(
            (r for r in test_runs if str(r.fields.get("state") or "") in {"passed", "failed", "running"}),
            None,
        )
        baseline_dt: datetime | None = None
        if completed_test is not None:
            baseline_dt = _parse_dt(completed_test.fields.get("finished_at")) or _parse_dt(
                completed_test.fields.get("started_at")
            )
        else:
            baseline_dt = _parse_dt(dev.fields.get("created_at"))
        if baseline_dt is not None:
            elapsed_days = (ref_now - baseline_dt).total_seconds() / 86400.0
            if elapsed_days >= eff_overdue_days:
                candidates.append(
                    (
                        "self_test",
                        f"[{ups_name}] 超过 {eff_overdue_days} 天未执行 UPS 自检",
                        f"距离上次有效自检或建档已过去 {int(elapsed_days)} 天，建议执行快速自检或电池测试。",
                        "warning",
                    )
                )

        # 条件 3：健康分低于阈值
        score = int(health.get("score") if health.get("score") is not None else 100)
        if score < eff_health_threshold:
            reasons_list = health.get("reasons")
            reason_summary = ""
            if isinstance(reasons_list, list) and reasons_list:
                reason_summary = "；".join(str(r.get("message") or "") for r in reasons_list[:3] if isinstance(r, dict))
            candidates.append(
                (
                    "health_degradation",
                    f"[{ups_name}] 健康评分偏低 ({score} 分)",
                    f"当前健康分 {score} 低于维护阈值 {eff_health_threshold}。{reason_summary}",
                    "warning" if score >= 50 else "error",
                )
            )

        for category, title, notes, level in candidates:
            if category in open_categories:
                continue
            idem = f"auto_maint:{ups_id}:{category}:{date_tag}"
            with ctx.data.transaction() as tx:
                rec = tx.repository("MaintenanceItem").create(
                    CreateRecord(
                        {
                            "ups_id": ups_id,
                            "title": title[:200],
                            "category": category,
                            "status": "open",
                            "due_at": ref_now + timedelta(days=7),
                            "notes": notes[:2000],
                        }
                    ),
                    idempotency_key=idem,
                )
            if rec.created:
                created_count += 1
                open_categories.add(category)
                notifications.append((ups_id, str(rec.key.id), category, title, notes, level, f"notify:{idem}"))

    for ups_id, item_id, category, title, notes, level, notify_idem in notifications:
        _push_maintenance_alert(
            ctx,
            ups_id=ups_id,
            item_id=item_id,
            category=category,
            title=title,
            content=notes,
            level=level,
            idempotency_key=notify_idem,
        )

    return {"scanned": scanned, "created_maintenance_items": created_count}
