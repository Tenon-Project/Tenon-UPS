"""UPS Core 设备、连接、能力与事件完整业务服务。"""
from __future__ import annotations

from .repository_service import read_all

from datetime import datetime, timezone
import hashlib
import json
from types import MappingProxyType
from uuid import uuid4

from src.plugin_sdk import PluginContext
from src.plugin_sdk.logger import Log
from src.plugin_sdk.data import (
    CreateRecord,
    DataFilter,
    DataQuery,
    DataSort,
    RecordDTO,
    RecordKey,
    UpdateRecord,
)

from ..constants import (
    INSTCMD_TO_TEST_TYPE,
    AUDIT_UPS_CAPABILITY_REFRESH,
    AUDIT_UPS_CREATE,
    AUDIT_UPS_DELETE,
    AUDIT_UPS_EVENT_ACK,
    AUDIT_UPS_INSTCMD,
    AUDIT_UPS_UPDATE,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DEFAULT_STALE_MULTIPLIER,
    EVENT_UPS_CAPABILITY_REFRESHED,
    EVENT_UPS_COMM_LOST,
    EVENT_UPS_COMM_RECOVERED,
    EVENT_UPS_CREATED,
    EVENT_UPS_DELETED,
    EVENT_UPS_STATUS_CHANGED,
    EVENT_UPS_UPDATED,
    MESSAGE_CATEGORY_ALERT,
    SECRET_NAMESPACE,
)
from ..contracts.driver_port import (
    DriverCapabilityReport,
    DriverInstcmdRequest,
    DriverTarget,
    UpsTelemetrySnapshot,
)
from ..contracts.status import UpsConnectionState, UpsSummaryStatus
from ..contracts.vendor_port import VendorIdentity
from ..serializers import (
    InstcmdInput,
    UpsConnectionInput,
    UpsCreateInput,
    UpsEventFilter,
    UpsListFilter,
    UpsUpdateInput,
)
from ..status_parser import compute_health_score, evaluate_connection_validity, parse_ups_status
from .audit_service import redact_sensitive_mapping, write_audit
from .driver_service import (
    invoke_driver_apply_config,
    invoke_driver_instcmd,
    invoke_driver_probe_capabilities,
)
from .telemetry_service import (
    build_snapshot_live_state,
    delete_live_state_cache,
    extract_int_var,
    extract_numeric_var,
    extract_str_var,
    get_or_rebuild_live_state,
    parse_snapshot_datetime,
    publish_ups_status_stream,
    update_live_state_cache,
    enqueue_ups_metrics,
)
from .vendor_service import match_vendor_identity


class UpsNotFoundError(LookupError):
    """UPS 或事件资源不存在。"""


class UpsConflictError(RuntimeError):
    """乐观锁 CAS 版本冲突或状态冲突。"""


class UpsActionNotSupportedError(ValueError):
    """UPS 设备能力不支持目标控制指令或驱动不可用。"""


def _iso_or_none(value: object) -> str | None:
    """把时间或任意字段值归一为 ISO 字符串，空值返回 None。

    Args:
        value: 原始字段值。

    Returns:
        字符串形式的值；None 或空串时返回 None。
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _load_json_value(value: object, default: object) -> object:
    """把可能是 JSON 字符串或已解析对象的字段安全转为对象，失败回退默认值。

    Args:
        value: 原始字段值。
        default: 解析失败或类型不符时返回的默认值。

    Returns:
        解析后的字典或列表对象，或 default。
    """
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return json.loads(value)
        except ValueError:
            return default
    return default


def _format_access_point(conn_fields: MappingProxyType | dict[str, object]) -> str:
    """把接入连接字段渲染为人类可读的接入点标签。

    Args:
        conn_fields: 接入连接记录字段映射。

    Returns:
        按接入方式区分的中文标签，如「SNMP · 161」「节点(xxxxxxxx) · nut:port」。
    """
    mode = str(conn_fields.get("access_mode") or "host")
    port = str(conn_fields.get("port") or "")
    node_uuid = str(conn_fields.get("node_uuid") or "")
    driver = str(conn_fields.get("driver") or "")
    if mode == "network":
        return f"SNMP · {port}"
    if mode == "node":
        short_node = node_uuid[:8] if node_uuid else "node"
        return f"节点({short_node}) · {driver}:{port}"
    return f"主机直连 · {driver}:{port}"


def _serialize_connection(conn: RecordDTO) -> dict[str, object]:
    """把接入连接记录序列化为接口响应结构，凭据仅返回掩码引用。

    Args:
        conn: UpsConnection 记录 DTO。

    Returns:
        可序列化字典，敏感参数经脱敏处理。
    """
    f = conn.fields
    secret_ref = str(f.get("secret_ref") or "")
    params_obj = _load_json_value(f.get("params_json"), {})
    safe_params = redact_sensitive_mapping(params_obj) if isinstance(params_obj, dict) else {}
    return {
        "id": str(conn.key.id),
        "upsId": str(f.get("ups_id") or ""),
        "accessMode": str(f.get("access_mode") or "host"),
        "nodeUuid": str(f.get("node_uuid") or ""),
        "driverKind": str(f.get("driver_kind") or "nut"),
        "driver": str(f.get("driver") or ""),
        "port": str(f.get("port") or ""),
        "upsName": str(f.get("ups_name") or ""),
        "params": safe_params,
        "hasSecret": bool(secret_ref),
        "secretRefMasked": f"***{secret_ref[-8:]}" if len(secret_ref) > 8 else ("***" if secret_ref else ""),
        "pollInterval": int(f.get("poll_interval") or DEFAULT_POLL_INTERVAL_SECONDS),
        "state": str(f.get("state") or UpsConnectionState.PENDING.value),
        "lastSeenAt": _iso_or_none(f.get("last_seen_at")),
        "lastErrorCode": str(f.get("last_error_code") or ""),
        "lastErrorMessage": str(f.get("last_error_message") or ""),
        "enabled": bool(f.get("enabled", True)),
        "version": int(f.get("version") or conn.version or 1),
        "accessPointLabel": _format_access_point(f),
    }


def _serialize_capability(cap: RecordDTO | None) -> dict[str, object] | None:
    """把能力记录序列化为接口响应结构。

    Args:
        cap: UpsCapability 记录 DTO，可为 None。

    Returns:
        含变量表、instcmd、可写变量与 quirks 的字典；入参为 None 时返回 None。
    """
    if cap is None:
        return None
    f = cap.fields
    variables = _load_json_value(f.get("variables_json"), [])
    instcmds = _load_json_value(f.get("instcmds_json"), [])
    writable_vars = _load_json_value(f.get("writable_vars_json"), {})
    quirks = _load_json_value(f.get("quirks_json"), [])
    return {
        "id": str(cap.key.id),
        "upsId": str(f.get("ups_id") or ""),
        "variables": list(variables) if isinstance(variables, list) else [],
        "instcmds": list(instcmds) if isinstance(instcmds, list) else [],
        "writableVars": dict(writable_vars) if isinstance(writable_vars, dict) else {},
        "quirks": list(quirks) if isinstance(quirks, list) else [],
        "probedAt": _iso_or_none(f.get("probed_at")),
        "version": int(f.get("version") or cap.version or 1),
    }


def _serialize_event(evt: RecordDTO) -> dict[str, object]:
    """把 UPS 事件记录序列化为接口响应结构，元数据经脱敏处理。

    Args:
        evt: UpsEvent 记录 DTO。

    Returns:
        可序列化字典，含确认状态与发生/解决时间。
    """
    f = evt.fields
    meta = _load_json_value(f.get("metadata_json"), {})
    safe_meta = redact_sensitive_mapping(meta) if isinstance(meta, dict) else {}
    return {
        "id": str(evt.key.id),
        "upsId": str(f.get("ups_id") or ""),
        "eventCode": str(f.get("event_code") or ""),
        "severity": str(f.get("severity") or "info"),
        "title": str(f.get("title") or ""),
        "message": str(f.get("message") or ""),
        "rawStatus": str(f.get("raw_status") or ""),
        "metadata": safe_meta,
        "acknowledged": bool(f.get("acknowledged", False)),
        "acknowledgedById": f.get("acknowledged_by_id"),
        "acknowledgedAt": _iso_or_none(f.get("acknowledged_at")),
        "occurredAt": _iso_or_none(f.get("occurred_at")),
        "resolvedAt": _iso_or_none(f.get("resolved_at")),
        "version": int(f.get("version") or evt.version or 1),
    }


def _serialize_device_summary(
    device: RecordDTO,
    *,
    connections: list[dict[str, object]],
    live_state: dict[str, object] | None,
    supplied_node_count: int,
) -> dict[str, object]:
    """组装单台 UPS 的列表摘要视图，实时字段优先取缓存值。

    Args:
        device: UpsDevice 记录 DTO。
        connections: 该设备的接入连接视图列表。
        live_state: 实时状态字典，可为 None。
        supplied_node_count: 受该 UPS 供电的节点数量。

    Returns:
        可序列化摘要字典，含状态、遥测、接入点与受供节点数。
    """
    f = device.fields
    primary_conn = connections[0] if connections else None
    summary_status = str(
        (live_state or {}).get("summaryStatus") or f.get("summary_status") or UpsSummaryStatus.UNKNOWN.value
    )
    raw_status = str((live_state or {}).get("rawStatus") or f.get("raw_status") or "")
    power_source = str((live_state or {}).get("powerSource") or f.get("power_source") or "unknown")
    health_score = int((live_state or {}).get("healthScore") or f.get("health_score") or 100)
    tags = _load_json_value(f.get("tags"), [])
    return {
        "id": str(device.key.id),
        "name": str(f.get("name") or ""),
        "description": str(f.get("description") or ""),
        "vendorId": str(f.get("vendor_id") or ""),
        "vendorPluginId": str(f.get("vendor_plugin_id") or ""),
        "mfr": str(f.get("mfr") or ""),
        "model": str(f.get("model") or ""),
        "serial": str(f.get("serial") or ""),
        "firmware": str(f.get("firmware") or ""),
        "location": str(f.get("location") or ""),
        "summaryStatus": summary_status,
        "rawStatus": raw_status,
        "powerSource": power_source,
        "healthScore": health_score,
        "batteryCharge": (live_state or {}).get("batteryCharge", f.get("battery_charge")),
        "batteryRuntimeSeconds": (live_state or {}).get("batteryRuntimeSeconds", f.get("battery_runtime_seconds")),
        "upsLoad": (live_state or {}).get("upsLoad", f.get("ups_load")),
        "upsTemperature": (live_state or {}).get("upsTemperature", f.get("ups_temperature")),
        "inputVoltage": (live_state or {}).get("inputVoltage", f.get("input_voltage")),
        "outputVoltage": (live_state or {}).get("outputVoltage", f.get("output_voltage")),
        "realPowerWatts": (live_state or {}).get("realPowerWatts", f.get("real_power_watts")),
        "apparentPowerVa": (live_state or {}).get("apparentPowerVa", f.get("apparent_power_va")),
        "lastSeenAt": (live_state or {}).get("lastSeenAt", _iso_or_none(f.get("last_seen_at"))),
        "tags": list(tags) if isinstance(tags, list) else [],
        "enabled": bool(f.get("enabled", True)),
        "version": int(f.get("version") or device.version or 1),
        "createdAt": _iso_or_none(f.get("created_at")),
        "updatedAt": _iso_or_none(f.get("updated_at")),
        "accessPoint": primary_conn["accessPointLabel"] if primary_conn else "",
        "connectionState": primary_conn["state"] if primary_conn else UpsConnectionState.PENDING.value,
        "primaryConnection": primary_conn,
        "suppliedNodeCount": int(supplied_node_count),
    }


def _read_setting_int(ctx: PluginContext, key: str, default: int) -> int:
    """读取整型系统设置项，缺失或异常时回退默认值。

    Args:
        ctx: 插件请求上下文。
        key: 设置项键名。
        default: 默认值。

    Returns:
        设置值或默认值。
    """
    try:
        raw = ctx.settings.get(key)
        return int(raw) if raw is not None else default
    except Exception:
        return default


def _read_setting_bool(ctx: PluginContext, key: str, default: bool) -> bool:
    """读取布尔型系统设置项，缺失或异常时回退默认值。

    Args:
        ctx: 插件请求上下文。
        key: 设置项键名。
        default: 默认值。

    Returns:
        设置值或默认值。
    """
    try:
        raw = ctx.settings.get(key)
        return bool(raw) if raw is not None else default
    except Exception:
        return default


def _visible_node_map(ctx: PluginContext) -> dict[str, dict[str, object]]:
    """构建当前用户可见节点的索引映射，节点服务异常时返回空映射。

    Args:
        ctx: 插件请求上下文。

    Returns:
        按节点 UUID 索引的节点信息映射。
    """
    try:
        resp = ctx.nodes.list_visible(page=1, page_size=200)
    except Exception:
        return {}
    result: dict[str, dict[str, object]] = {}
    for item in resp.nodes:
        result[str(item.node_id)] = {
            "nodeUuid": str(item.node_id),
            "name": str(item.name),
            "status": str(item.status),
        }
    return result


def list_visible_nodes(ctx: PluginContext) -> list[dict[str, object]]:
    """列出当前用户可见节点，供手动添加设备时的节点选择器使用。

    Args:
        ctx: 插件请求上下文。

    Returns:
        节点信息字典组成的列表。
    """
    return list(_visible_node_map(ctx).values())


def compute_global_summary(ctx: PluginContext) -> dict[str, int]:
    """统计仪表盘顶部概览 KPI：设备总数、电池供电数、告警数与受影响节点数。

    告警口径覆盖电池供电、告警、严重、故障保护、数据陈旧与失联六种状态。

    Args:
        ctx: 插件请求上下文。

    Returns:
        含 total、onBatteryCount、alertCount 与 affectedNodeCount 的字典。
    """
    device_repo = ctx.data.repository("UpsDevice")
    total = int(device_repo.count(DataQuery()))
    on_battery = int(
        device_repo.count(
            DataQuery(filters=(DataFilter("summary_status", "eq", UpsSummaryStatus.ON_BATTERY.value),))
        )
    )
    abnormal_statuses = [
        UpsSummaryStatus.ON_BATTERY.value,
        UpsSummaryStatus.ALARM.value,
        UpsSummaryStatus.CRITICAL.value,
        UpsSummaryStatus.FSD.value,
        UpsSummaryStatus.STALE.value,
        UpsSummaryStatus.LOST.value,
    ]
    abnormal = read_all(device_repo, DataQuery(
        filters=(DataFilter("summary_status", "in", abnormal_statuses),),
        select=("id",),
    ))
    affected_nodes: set[str] = set()
    feed_repo = ctx.data.repository("PowerFeed")
    abnormal_ids = [str(item.key.id) for item in abnormal.records]
    for batch in _id_batches(abnormal_ids):
        feeds = read_all(feed_repo, DataQuery(
            filters=(DataFilter("ups_id", "in", batch), DataFilter("enabled", "eq", True)),
            select=("node_uuid",),
        ))
        affected_nodes.update(str(feed.fields["node_uuid"]) for feed in feeds.records if feed.fields.get("node_uuid"))
    alert_devices = abnormal.total
    return {
        "total": total,
        "onBatteryCount": on_battery,
        "alertCount": alert_devices,
        "affectedNodeCount": len(affected_nodes),
    }


def _id_batches(ids: list[str]):
    # The host limits a single IN predicate to 200 values.
    for start in range(0, len(ids), 200):
        yield ids[start:start + 200]


def _device_page(ctx, filters, filter_list):
    repository = ctx.data.repository("UpsDevice")
    ordering = (DataSort("created_at", "desc"), DataSort("id", "asc"))

    def query(*, extra=(), page=filters.page, page_size=filters.page_size, select=()):
        return DataQuery(filters=(*filter_list, *extra), ordering=ordering,
                         page=page, page_size=page_size, select=select)

    if not filters.access_mode:
        result = repository.list(query())
        return result.records, result.total

    connections = read_all(ctx.data.repository("UpsConnection"), DataQuery(
        filters=(DataFilter("access_mode", "eq", filters.access_mode),),
        select=("ups_id",),
    ))
    ids = sorted({str(row.fields["ups_id"]) for row in connections.records if row.fields.get("ups_id")})
    if not ids:
        return (), 0
    if len(ids) <= 200:
        result = repository.list(query(extra=(DataFilter("id", "in", ids),)))
        return result.records, result.total

    # Only fetch lightweight ordered keys while merging the SDK's bounded IN queries.
    candidates = []
    for batch in _id_batches(ids):
        candidates.extend(read_all(repository, query(
            extra=(DataFilter("id", "in", batch),), select=("created_at",),
        )).records)

    def created_at(row):
        value = row.fields.get("created_at")
        if not isinstance(value, datetime):
            value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)

    candidates.sort(key=lambda row: str(row.key.id))
    candidates.sort(key=created_at, reverse=True)
    start = (filters.page - 1) * filters.page_size
    page_ids = [str(row.key.id) for row in candidates[start:start + filters.page_size]]
    if not page_ids:
        return (), len(candidates)
    records = repository.list(query(extra=(DataFilter("id", "in", page_ids),), page=1))
    return records.records, len(candidates)


def list_ups_devices(ctx: PluginContext, filters: UpsListFilter) -> dict[str, object]:
    """分页查询 UPS 设备列表，附带实时缓存状态、接入连接与受供电节点数。

    接入方式先通过连接记录筛选，设备分页后才加载实时状态与连接详情。

    Args:
        ctx: 插件请求上下文。
        filters: 列表筛选条件，含状态、厂商、启用开关、关键字与分页参数。

    Returns:
        含 items 列表与 total 总数的字典。
    """
    filter_list: list[DataFilter] = []
    if filters.summary_status:
        filter_list.append(DataFilter("summary_status", "eq", filters.summary_status))
    if filters.vendor_id:
        filter_list.append(DataFilter("vendor_id", "eq", filters.vendor_id))
    if filters.enabled is not None:
        filter_list.append(DataFilter("enabled", "eq", filters.enabled))
    if filters.keyword:
        filter_list.append(DataFilter("name", "contains", filters.keyword))

    devices, total = _device_page(ctx, filters, filter_list)
    ups_ids = [str(item.key.id) for item in devices]
    conn_by_ups: dict[str, list[dict[str, object]]] = {uid: [] for uid in ups_ids}
    nodes_by_ups: dict[str, set[str]] = {uid: set() for uid in ups_ids}

    if ups_ids:
        conn_page = read_all(ctx.data.repository("UpsConnection"), DataQuery(
            filters=(DataFilter("ups_id", "in", ups_ids),),
            ordering=(DataSort("created_at", "asc"),),
        ))
        for conn in conn_page.records:
            uid = str(conn.fields.get("ups_id") or "")
            if uid in conn_by_ups:
                conn_by_ups[uid].append(_serialize_connection(conn))

        feed_page = read_all(ctx.data.repository("PowerFeed"), DataQuery(
                filters=(
                    DataFilter("ups_id", "in", ups_ids),
                    DataFilter("enabled", "eq", True),
                ),
                page=1,
                page_size=100,
            ))
        for feed in feed_page.records:
            uid = str(feed.fields.get("ups_id") or "")
            node_uuid = str(feed.fields.get("node_uuid") or "")
            if uid in nodes_by_ups and node_uuid:
                nodes_by_ups[uid].add(node_uuid)

    items: list[dict[str, object]] = []
    for device in devices:
        uid = str(device.key.id)
        conns = conn_by_ups.get(uid, [])
        live_state = get_or_rebuild_live_state(ctx, uid)
        items.append(
            _serialize_device_summary(
                device,
                connections=conns,
                live_state=live_state,
                supplied_node_count=len(nodes_by_ups.get(uid, set())),
            )
        )

    return {
        "items": items,
        "total": total,
        "page": filters.page,
        "pageSize": filters.page_size,
        "summary": compute_global_summary(ctx),
    }


def get_ups_detail(ctx: PluginContext, ups_id: str) -> dict[str, object]:
    """读取单台 UPS 的完整详情，含接入连接、能力声明、受供电节点与最近事件。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        设备摘要字典，并附加 connections、capability、associatedNodes
        与 recentEvents 四个明细字段。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")

    conn_page = read_all(ctx.data.repository("UpsConnection"),
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("created_at", "asc"),),
            page=1,
            page_size=20,
        )
    )
    connections = [_serialize_connection(item) for item in conn_page.records]

    cap_page = ctx.data.repository("UpsCapability").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    capability = _serialize_capability(cap_page.records[0]) if cap_page.records else None

    feed_page = ctx.data.repository("PowerFeed").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id), DataFilter("enabled", "eq", True)),
            page=1,
            page_size=200,
        )
    )
    node_map = _visible_node_map(ctx)
    associated_nodes: list[dict[str, object]] = []
    seen_nodes: set[str] = set()
    for feed in feed_page.records:
        node_uuid = str(feed.fields.get("node_uuid") or "")
        if not node_uuid:
            continue
        seen_nodes.add(node_uuid)
        node_info = node_map.get(node_uuid, {})
        associated_nodes.append(
            {
                "feedId": str(feed.key.id),
                "nodeUuid": node_uuid,
                "nodeName": node_info.get("name") or node_uuid,
                "nodeStatus": node_info.get("status") or "unknown",
                "psuSlot": str(feed.fields.get("psu_slot") or "psu1"),
                "weight": int(feed.fields.get("weight") or 1),
            }
        )

    event_page = ctx.data.repository("UpsEvent").list(
        DataQuery(
            filters=(DataFilter("ups_id", "eq", ups_id),),
            ordering=(DataSort("occurred_at", "desc"), DataSort("id", "asc")),
            page=1,
            page_size=20,
        )
    )
    recent_events = [_serialize_event(evt) for evt in event_page.records]
    live_state = get_or_rebuild_live_state(ctx, ups_id)
    summary = _serialize_device_summary(
        device,
        connections=connections,
        live_state=live_state,
        supplied_node_count=len(seen_nodes),
    )
    summary["connections"] = connections
    summary["capability"] = capability
    summary["associatedNodes"] = associated_nodes
    summary["recentEvents"] = recent_events
    return summary


def _secret_key_for_idempotency(idempotency_key: str) -> str:
    """由幂等键派生确定性的凭据存储键，保证重复提交复用同一份凭据。

    Args:
        idempotency_key: 客户端幂等键。

    Returns:
        形如 conn_<24 位摘要> 的凭据键。
    """
    digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
    return f"conn_{digest}"


def _store_secret_if_present(
    ctx: PluginContext,
    conn_input: UpsConnectionInput,
    *,
    secret_key: str,
) -> tuple[str, str]:
    """在数据库事务之外把接入凭据写入宿主密钥服务。

    Args:
        ctx: 插件请求上下文。
        conn_input: 接入配置输入，含凭据集合。
        secret_key: 凭据存储键。

    Returns:
        二元组，分别为凭据引用串与实际存储键；无凭据时均为空串。
    """
    if not conn_input.secrets.has_any():
        return ("", "")
    stored = ctx.secrets.store(
        namespace=SECRET_NAMESPACE,
        key=secret_key,
        value=conn_input.secrets.to_secret_payload(),
        metadata={"driver": conn_input.driver, "access_mode": conn_input.access_mode},
    )
    return (str(stored.get("secret_ref") or ""), secret_key)


def _delete_secret_quietly(ctx: PluginContext, secret_ref: str) -> None:
    """按凭据引用删除宿主密钥，引用为空或删除失败时静默跳过。

    Args:
        ctx: 插件请求上下文。
        secret_ref: 凭据引用串，形如 plugin-secret://<ns>/<path>/<key>。

    Returns:
        无返回值。
    """
    if not secret_ref:
        return
    key = secret_ref.rsplit("/", 1)[-1]
    if not key:
        return
    try:
        ctx.secrets.delete(namespace=SECRET_NAMESPACE, key=key)
    except Exception:
        return


def _build_driver_target(ups_id: str, conn: RecordDTO) -> tuple[DriverTarget, str]:
    """把接入连接记录转换为驱动侧目标对象，并保留标量类型参数。

    Args:
        ups_id: UPS 设备标识。
        conn: UpsConnection 记录 DTO。

    Returns:
        二元组，分别为 DriverTarget 与驱动种类标识。
    """
    f = conn.fields
    params_obj = _load_json_value(f.get("params_json"), {})
    params: dict[str, str | int | float | bool] = {}
    if isinstance(params_obj, dict):
        for k, v in params_obj.items():
            if isinstance(v, (str, int, float, bool)):
                params[str(k)] = v
    driver_kind = str(f.get("driver_kind") or "nut")
    target = DriverTarget(
        ups_id=ups_id,
        access_mode=str(f.get("access_mode") or "host"),
        driver=str(f.get("driver") or "usbhid-ups"),
        port=str(f.get("port") or "auto"),
        node_uuid=str(f.get("node_uuid") or ""),
        ups_name=str(f.get("ups_name") or ""),
        params=params,
        secret_ref=str(f.get("secret_ref") or ""),
        poll_interval_seconds=int(f.get("poll_interval") or DEFAULT_POLL_INTERVAL_SECONDS),
    )
    return (target, driver_kind)


def create_ups_device(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    data: UpsCreateInput,
    idempotency_key: str,
) -> tuple[dict[str, object], bool]:
    """创建 UPS 设备及其初始接入配置与空能力记录。

    未指定厂商时按厂商名与型号做画像匹配自动归属；凭据在事务外先写入密钥
    服务，事务失败时回滚清理已写入的凭据。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        data: 设备创建参数，含元数据、标签与接入配置。
        idempotency_key: 客户端幂等键，为空时自动生成。

    Returns:
        二元组，分别为设备摘要视图与是否为本次新建。

    Raises:
        ValueError: 接入配置或厂商信息校验失败。
    """
    idem_key = (idempotency_key or uuid4().hex).strip()
    vendor_id = data.vendor_id
    vendor_plugin_id = ""
    if not vendor_id and (data.mfr or data.model):
        matched = match_vendor_identity(
            VendorIdentity(
                device_mfr=data.mfr,
                device_model=data.model,
                bus_type="snmp" if data.connection.access_mode == "network" else "usb",
            ),
            ctx=ctx,
        )
        if matched.matched and matched.profile is not None:
            vendor_id = matched.profile.vendor_id
            vendor_plugin_id = matched.profile.plugin_id

    temp_secret_key = _secret_key_for_idempotency(idem_key)
    secret_ref, stored_key = _store_secret_if_present(ctx, data.connection, secret_key=temp_secret_key)

    device_dto: RecordDTO | None = None
    conn_dto: RecordDTO | None = None
    was_created = False
    try:
        with ctx.data.transaction() as tx:
            device_dto = tx.repository("UpsDevice").create(
                CreateRecord(
                    {
                        "name": data.name,
                        "description": data.description,
                        "vendor_id": vendor_id,
                        "vendor_plugin_id": vendor_plugin_id,
                        "mfr": data.mfr,
                        "model": data.model,
                        "serial": data.serial,
                        "firmware": "",
                        "location": data.location,
                        "summary_status": UpsSummaryStatus.UNKNOWN.value,
                        "raw_status": "",
                        "power_source": "unknown",
                        "health_score": 100,
                        "tags": list(data.tags),
                        "enabled": data.enabled,
                        "created_by_id": int(actor_user_id),
                    }
                ),
                idempotency_key=idem_key,
            )
            ups_id = str(device_dto.key.id)
            was_created = bool(device_dto.created)

            existing_conns = tx.repository("UpsConnection").list(
                DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
            )
            if existing_conns.records:
                conn_dto = existing_conns.records[0]
            else:
                ups_name = data.connection.ups_name or f"ups_{ups_id.replace('-', '')[:12]}"
                safe_params = redact_sensitive_mapping(dict(data.connection.params))
                conn_dto = tx.repository("UpsConnection").create(
                    CreateRecord(
                        {
                            "ups_id": ups_id,
                            "access_mode": data.connection.access_mode,
                            "node_uuid": data.connection.node_uuid,
                            "driver_kind": data.connection.driver_kind,
                            "driver": data.connection.driver,
                            "port": data.connection.port,
                            "ups_name": ups_name,
                            "params_json": safe_params,
                            "secret_ref": secret_ref,
                            "poll_interval": data.connection.poll_interval,
                            "state": UpsConnectionState.PENDING.value,
                            "enabled": True,
                        }
                    ),
                    idempotency_key=f"{idem_key}:conn",
                )
                tx.repository("UpsCapability").create(
                    CreateRecord(
                        {
                            "ups_id": ups_id,
                            "variables_json": [],
                            "instcmds_json": [],
                            "writable_vars_json": {},
                            "quirks_json": [],
                        }
                    ),
                    idempotency_key=f"{idem_key}:cap",
                )
    except Exception:
        if stored_key and secret_ref:
            _delete_secret_quietly(ctx, secret_ref)
        raise

    assert device_dto is not None
    ups_id = str(device_dto.key.id)

    if was_created and conn_dto is not None:
        update_live_state_cache(
            ctx,
            ups_id,
            {
                "upsId": ups_id,
                "summaryStatus": UpsSummaryStatus.UNKNOWN.value,
                "rawStatus": "",
                "powerSource": "unknown",
                "healthScore": 100,
                "connectionState": UpsConnectionState.PENDING.value,
            },
            poll_interval=data.connection.poll_interval,
        )
        target, driver_kind = _build_driver_target(ups_id, conn_dto)
        invoke_driver_apply_config(ctx, target, driver_kind=driver_kind, remove=False)
        ctx.events.publish(
            EVENT_UPS_CREATED,
            {
                "ups_id": ups_id,
                "name": data.name,
                "vendor_id": vendor_id,
                "access_mode": data.connection.access_mode,
            },
        )
        publish_ups_status_stream(ctx, EVENT_UPS_CREATED, {"upsId": ups_id, "name": data.name})
        write_audit(
            ctx,
            actor_user_id,
            AUDIT_UPS_CREATE,
            {
                "ups_id": ups_id,
                "name": data.name,
                "access_mode": data.connection.access_mode,
                "driver": data.connection.driver,
                "port": data.connection.port,
                "has_secret": bool(secret_ref),
            },
        )

    return (get_ups_detail(ctx, ups_id), was_created)


def update_ups_device(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
    data: UpsUpdateInput,
) -> dict[str, object]:
    """更新 UPS 设备元数据及可选接入配置，强制按 CAS 版本号做并发校验。

    新凭据先在事务外写入密钥服务，事务成功后再删除旧凭据引用；
    接入配置变化会重新向驱动下发目标配置。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        ups_id: UPS 设备标识。
        data: 设备更新参数，含期望版本号与可选接入配置。

    Returns:
        更新后的设备详情字典。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsConflictError: 设备或接入配置版本号冲突。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    current_version = int(device.fields.get("version") or device.version or 1)
    if current_version != data.expected_version:
        raise UpsConflictError(f"UPS 版本冲突：期望 {data.expected_version}，当前 {current_version}")

    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    existing_conn = conn_page.records[0] if conn_page.records else None

    new_secret_ref = ""
    stored_temp_key = ""
    old_secret_ref = str(existing_conn.fields.get("secret_ref") or "") if existing_conn else ""
    if data.connection is not None and data.connection.secrets.has_any():
        stored_temp_key = f"conn_{ups_id.replace('-', '')[:16]}_{uuid4().hex[:8]}"
        new_secret_ref, stored_temp_key = _store_secret_if_present(
            ctx,
            data.connection,
            secret_key=stored_temp_key,
        )

    updated_conn: RecordDTO | None = existing_conn
    try:
        with ctx.data.transaction() as tx:
            device_changes: dict[str, object] = {}
            if data.name is not None:
                device_changes["name"] = data.name
            if data.description is not None:
                device_changes["description"] = data.description
            if data.vendor_id is not None:
                device_changes["vendor_id"] = data.vendor_id
            if data.mfr is not None:
                device_changes["mfr"] = data.mfr
            if data.model is not None:
                device_changes["model"] = data.model
            if data.serial is not None:
                device_changes["serial"] = data.serial
            if data.location is not None:
                device_changes["location"] = data.location
            if data.tags is not None:
                device_changes["tags"] = list(data.tags)
            if data.enabled is not None:
                device_changes["enabled"] = data.enabled

            if device_changes:
                tx.repository("UpsDevice").update(
                    RecordKey(ups_id),
                    UpdateRecord(device_changes),
                    expected_version=data.expected_version,
                )

            if data.connection is not None and existing_conn is not None:
                conn_expected_ver = data.connection_version or int(
                    existing_conn.fields.get("version") or existing_conn.version or 1
                )
                effective_secret_ref = new_secret_ref or old_secret_ref
                safe_params = redact_sensitive_mapping(dict(data.connection.params))
                updated_conn = tx.repository("UpsConnection").update(
                    existing_conn.key,
                    UpdateRecord(
                        {
                            "access_mode": data.connection.access_mode,
                            "node_uuid": data.connection.node_uuid,
                            "driver_kind": data.connection.driver_kind,
                            "driver": data.connection.driver,
                            "port": data.connection.port,
                            "ups_name": data.connection.ups_name
                            or str(existing_conn.fields.get("ups_name") or ""),
                            "params_json": safe_params,
                            "secret_ref": effective_secret_ref,
                            "poll_interval": data.connection.poll_interval,
                        }
                    ),
                    expected_version=conn_expected_ver,
                )
    except Exception:
        if stored_temp_key and new_secret_ref:
            _delete_secret_quietly(ctx, new_secret_ref)
        raise

    if new_secret_ref and old_secret_ref and old_secret_ref != new_secret_ref:
        _delete_secret_quietly(ctx, old_secret_ref)

    if data.connection is not None and updated_conn is not None:
        target, driver_kind = _build_driver_target(ups_id, updated_conn)
        invoke_driver_apply_config(ctx, target, driver_kind=driver_kind, remove=False)

    detail = get_ups_detail(ctx, ups_id)
    ctx.events.publish(EVENT_UPS_UPDATED, {"ups_id": ups_id, "name": detail["name"]})
    publish_ups_status_stream(ctx, EVENT_UPS_UPDATED, {"upsId": ups_id, "name": detail["name"]})
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_UPS_UPDATE,
        {
            "ups_id": ups_id,
            "name": detail["name"],
            "connection_updated": data.connection is not None,
            "secret_rotated": bool(new_secret_ref),
        },
    )
    return detail


def delete_ups_device(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
    expected_version: int | None = None,
) -> None:
    """删除 UPS 设备及其附属供电馈线、插口、事件、能力与连接记录。

    驱动配置移除、凭据清理与实时缓存删除均在数据库事务之外执行，
    避免在事务内产生外部副作用。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        ups_id: UPS 设备标识。
        expected_version: 期望版本号，为 None 时按当前版本删除。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsConflictError: 版本号冲突。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    current_version = int(device.fields.get("version") or device.version or 1)
    if expected_version is not None and current_version != expected_version:
        raise UpsConflictError(f"UPS 版本冲突：期望 {expected_version}，当前 {current_version}")

    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=20)
    )
    secret_refs = [
        str(conn.fields.get("secret_ref") or "")
        for conn in conn_page.records
        if str(conn.fields.get("secret_ref") or "")
    ]
    driver_targets = [_build_driver_target(ups_id, conn) for conn in conn_page.records]
    device_name = str(device.fields.get("name") or "")

    with ctx.data.transaction() as tx:
        for model_name in ("PowerFeed", "UpsOutlet", "UpsEvent", "UpsCapability", "UpsConnection"):
            related_page = tx.repository(model_name).list(
                DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=200)
            )
            for rec in related_page.records:
                rec_ver = int(rec.fields.get("version") or rec.version or 1)
                tx.repository(model_name).delete(rec.key, expected_version=rec_ver)
        tx.repository("UpsDevice").delete(
            RecordKey(ups_id),
            expected_version=expected_version if expected_version is not None else current_version,
        )

    for target, driver_kind in driver_targets:
        invoke_driver_apply_config(ctx, target, driver_kind=driver_kind, remove=True)
    for ref in secret_refs:
        _delete_secret_quietly(ctx, ref)
    delete_live_state_cache(ctx, ups_id)
    ctx.events.publish(EVENT_UPS_DELETED, {"ups_id": ups_id, "name": device_name})
    publish_ups_status_stream(ctx, EVENT_UPS_DELETED, {"upsId": ups_id})
    write_audit(ctx, actor_user_id, AUDIT_UPS_DELETE, {"ups_id": ups_id, "name": device_name})


def save_capability_report(
    ctx: PluginContext,
    report: DriverCapabilityReport,
) -> dict[str, object]:
    """把驱动上报或探测得到的能力报告落库，已存在则按版本 CAS 更新。

    Args:
        ctx: 插件请求上下文。
        report: 驱动能力探测报告。

    Returns:
        落库后的能力视图字典。

    Raises:
        UpsNotFoundError: 目标 UPS 设备不存在。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(report.ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {report.ups_id}")

    probed_dt = parse_snapshot_datetime(report.probed_at)
    writable_plain = {k: dict(v) for k, v in report.writable_vars.items()}
    existing_page = ctx.data.repository("UpsCapability").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", report.ups_id),), page=1, page_size=1)
    )
    with ctx.data.transaction() as tx:
        if existing_page.records:
            existing_cap = existing_page.records[0]
            cap_ver = int(existing_cap.fields.get("version") or existing_cap.version or 1)
            cap_dto = tx.repository("UpsCapability").update(
                existing_cap.key,
                UpdateRecord(
                    {
                        "variables_json": list(report.variables),
                        "instcmds_json": list(report.instcmds),
                        "writable_vars_json": writable_plain,
                        "quirks_json": list(report.quirks),
                        "probed_at": probed_dt,
                    }
                ),
                expected_version=cap_ver,
            )
        else:
            cap_dto = tx.repository("UpsCapability").create(
                CreateRecord(
                    {
                        "ups_id": report.ups_id,
                        "variables_json": list(report.variables),
                        "instcmds_json": list(report.instcmds),
                        "writable_vars_json": writable_plain,
                        "quirks_json": list(report.quirks),
                        "probed_at": probed_dt,
                    }
                ),
                idempotency_key=f"cap:{report.ups_id}",
            )
    serialized = _serialize_capability(cap_dto)
    assert serialized is not None
    ctx.events.publish(
        EVENT_UPS_CAPABILITY_REFRESHED,
        {
            "ups_id": report.ups_id,
            "instcmd_count": len(report.instcmds),
            "variable_count": len(report.variables),
        },
    )
    return serialized


def refresh_ups_capabilities(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
) -> dict[str, object]:
    """提交 UPS 能力刷新请求，转为异步操作任务执行。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起刷新的用户标识。
        ups_id: UPS 设备标识。

    Returns:
        异步操作的状态视图字典。

    Raises:
        PluginPermissionError: 操作者不具备 UPS 管理权限。
        UpsNotFoundError: 设备不存在。
        UpsActionNotSupportedError: 设备尚未配置接入连接。
    """
    from .async_operations import enqueue_capability_refresh
    return enqueue_capability_refresh(ctx, actor_user_id=actor_user_id, ups_id=ups_id)


def _refresh_ups_capabilities_now(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
) -> dict[str, object]:
    """同步向驱动插件请求能力探测，并把报告持久化到能力表。

    驱动以 quirk 声明节点侧异步派发时，返回待确认请求标识而不落库。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起刷新的用户标识，用于审计。
        ups_id: UPS 设备标识。

    Returns:
        能力视图字典；异步派发时含 pending_request_id 与原有能力版本号。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsActionNotSupportedError: 未配置接入连接，或驱动未启用、未返回能力列表。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    if not conn_page.records:
        raise UpsActionNotSupportedError("该 UPS 尚未配置接入连接，无法探测能力")
    target, driver_kind = _build_driver_target(ups_id, conn_page.records[0])
    existing = ctx.data.repository("UpsCapability").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
    report = invoke_driver_probe_capabilities(ctx, target, driver_kind=driver_kind)
    if report is None:
        raise UpsActionNotSupportedError("对应驱动插件未启用或未返回能力列表")
    pending = next((quirk.removeprefix("node_dispatched:") for quirk in report.quirks if quirk.startswith("node_dispatched:")), "")
    if pending:
        return {"pending_request_id": pending, "previous_capability_version": existing[0].version if existing else 0}
    result = save_capability_report(ctx, report)
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_UPS_CAPABILITY_REFRESH,
        {
            "ups_id": ups_id,
            "instcmds_count": len(report.instcmds),
            "variables_count": len(report.variables),
        },
    )
    return result


def execute_ups_instcmd(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
    cmd_input: InstcmdInput,
    idempotency_key: str,
    test_run_id: str = "",
) -> dict[str, object]:
    """校验设备能力集后通过驱动下发 UPS 瞬间控制指令，并记录审计与执行历史。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        ups_id: UPS 设备标识。
        cmd_input: 控制指令输入，含指令名与参数。
        idempotency_key: 幂等键，透传给驱动避免重复执行。
        test_run_id: 关联的自检运行标识，由自检流程传入。

    Returns:
        指令执行结果字典，含受理标记与响应码。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsActionNotSupportedError: 指令不被能力集支持或驱动不可用。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")

    if cmd_input.command in INSTCMD_TO_TEST_TYPE or cmd_input.command.startswith(("test.battery.", "calibrate.")):
        test = ctx.data.repository("TestRun").get(key=RecordKey(test_run_id)) if test_run_id else None
        if test is None or str(test.fields.get("ups_id")) != ups_id or test.fields.get("state") != "running" or test.fields.get("dispatch_state") != "claimed" or INSTCMD_TO_TEST_TYPE.get(cmd_input.command) != test.fields.get("test_type"):
            raise UpsActionNotSupportedError("请通过安全预检后的自检流程执行测试")

    cap_page = ctx.data.repository("UpsCapability").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    if not cap_page.records:
        raise UpsActionNotSupportedError("请先刷新设备能力，再执行控制指令")
    instcmds = _load_json_value(cap_page.records[0].fields.get("instcmds_json"), [])
    supported_cmds = set(str(c) for c in instcmds) if isinstance(instcmds, list) else set()
    if cmd_input.command not in supported_cmds:
        raise UpsActionNotSupportedError(f"设备当前能力不支持指令: {cmd_input.command}")

    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
    )
    if not conn_page.records:
        raise UpsActionNotSupportedError("该 UPS 缺少有效接入连接")
    target, driver_kind = _build_driver_target(ups_id, conn_page.records[0])
    idem = (idempotency_key or uuid4().hex).strip()
    driver_result = invoke_driver_instcmd(
        ctx,
        target,
        DriverInstcmdRequest(
            ups_id=ups_id,
            command=cmd_input.command,
            params=cmd_input.params,
            idempotency_key=idem,
        ),
        driver_kind=driver_kind,
    )
    if driver_result is None:
        raise UpsActionNotSupportedError("对应驱动插件未响应瞬间控制指令")

    state = "running" if driver_result.response_code == "DISPATCHED" else "succeeded" if driver_result.ok else "failed"
    safe_params = redact_sensitive_mapping(dict(cmd_input.params))
    with ctx.data.transaction() as tx:
        exec_dto = tx.repository("ActionExecution").create(
            CreateRecord(
                {
                    "ups_id": ups_id,
                    "action_kind": f"instcmd:{cmd_input.command}",
                    "target_ref": target.ups_name or ups_id,
                    "state": state,
                    "actor_user_id": int(actor_user_id),
                    "payload_json": {"command": cmd_input.command, "params": safe_params},
                    "result_json": {"ok": driver_result.ok, "message": driver_result.message},
                    "error_message": driver_result.response_code if not driver_result.ok else "",
                }
            ),
            idempotency_key=f"exec:{idem}",
        )
        tx.repository("UpsEvent").create(
            CreateRecord(
                {
                    "ups_id": ups_id,
                    "event_code": "ups.instcmd.executed" if driver_result.ok else "ups.instcmd.failed",
                    "severity": "info" if driver_result.ok else "warning",
                    "title": f"执行指令 {cmd_input.command}",
                    "message": driver_result.message or ("成功" if driver_result.ok else "失败"),
                    "metadata_json": {"command": cmd_input.command, "execution_id": str(exec_dto.key.id)},
                }
            ),
            idempotency_key=f"evt:exec:{idem}",
        )

    write_audit(
        ctx,
        actor_user_id,
        AUDIT_UPS_INSTCMD,
        {
            "ups_id": ups_id,
            "command": cmd_input.command,
            "ok": driver_result.ok,
        },
    )
    return {
        "executionId": str(exec_dto.key.id),
        "accepted": driver_result.ok,
        "command": driver_result.command,
        "message": driver_result.message,
        "responseCode": driver_result.response_code,
    }


def _severity_for_summary_status(summary_status: str) -> str:
    """把 UPS 汇总状态映射为告警级别。

    Args:
        summary_status: 汇总状态枚举值。

    Returns:
        critical / warning / info 三档级别之一。
    """
    if summary_status in {
        UpsSummaryStatus.CRITICAL.value,
        UpsSummaryStatus.FSD.value,
        UpsSummaryStatus.LOST.value,
    }:
        return "critical"
    if summary_status in {
        UpsSummaryStatus.ON_BATTERY.value,
        UpsSummaryStatus.ALARM.value,
        UpsSummaryStatus.STALE.value,
        UpsSummaryStatus.WARNING.value,
    }:
        return "warning"
    return "info"


def _send_alert_notification(
    ctx: PluginContext,
    *,
    title: str,
    content: str,
    level: str,
    idempotency_key: str,
) -> None:
    """向全部可见用户发送告警站内消息，受通知开关与幂等键约束。

    用户查询失败、无接收者或通知开关关闭时静默跳过。

    Args:
        ctx: 插件请求上下文。
        title: 消息标题，截断至 100 字符。
        content: 消息正文，截断至 2000 字符。
        level: 消息级别。
        idempotency_key: 幂等键，避免同一告警重复推送。

    Returns:
        无返回值。
    """
    if not _read_setting_bool(ctx, "notify_on_comm_lost", True):
        return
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


def ingest_telemetry_snapshot(
    ctx: PluginContext,
    snapshot: UpsTelemetrySnapshot,
) -> dict[str, object]:
    """消费驱动上报的 UPS 遥测快照，更新状态、生成告警事件并写缓存与时序。

    依据通信有效性推导最终汇总状态（失联优先、数据过期次之），并在状态发生
    跃变时生成对应事件与站内通知。

    Args:
        ctx: 插件请求上下文。
        snapshot: 驱动上报的遥测快照。

    Returns:
        写回缓存的实时状态字典，其中汇总状态与健康分已按本次判定覆盖。

    Raises:
        UpsNotFoundError: 目标 UPS 设备不存在。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(snapshot.ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {snapshot.ups_id}")

    conn_page = ctx.data.repository("UpsConnection").list(
        DataQuery(filters=(DataFilter("ups_id", "eq", snapshot.ups_id),), page=1, page_size=1)
    )
    conn = conn_page.records[0] if conn_page.records else None
    poll_interval = int(conn.fields.get("poll_interval") or DEFAULT_POLL_INTERVAL_SECONDS) if conn else DEFAULT_POLL_INTERVAL_SECONDS
    prev_conn_state = str(conn.fields.get("state") or UpsConnectionState.PENDING.value) if conn else UpsConnectionState.PENDING.value
    prev_summary = str(device.fields.get("summary_status") or UpsSummaryStatus.UNKNOWN.value)

    v = snapshot.variables
    effective_raw_status = snapshot.raw_status or extract_str_var(v, "ups.status")
    parsed = parse_ups_status(effective_raw_status)
    now_dt = parse_snapshot_datetime(snapshot.collected_at)
    stale_multiplier = _read_setting_int(ctx, "stale_multiplier", DEFAULT_STALE_MULTIPLIER)
    new_conn_state = evaluate_connection_validity(
        current_state=prev_conn_state,
        last_seen_at=now_dt if snapshot.comm_ok else (conn.fields.get("last_seen_at") if conn else None),
        poll_interval=poll_interval,
        now=now_dt,
        data_stale=snapshot.data_stale or parsed.is_stale,
        comm_ok=snapshot.comm_ok,
        stale_multiplier=stale_multiplier,
    )
    effective_summary = parsed.summary_status
    if new_conn_state == UpsConnectionState.LOST.value:
        effective_summary = UpsSummaryStatus.LOST.value
    elif new_conn_state == UpsConnectionState.STALE.value and effective_summary not in {
        UpsSummaryStatus.FSD.value,
        UpsSummaryStatus.CRITICAL.value,
        UpsSummaryStatus.ON_BATTERY.value,
    }:
        effective_summary = UpsSummaryStatus.STALE.value

    battery_charge = extract_numeric_var(v, "battery.charge")
    battery_runtime = extract_int_var(v, "battery.runtime")
    ups_load = extract_numeric_var(v, "ups.load")
    ups_temp = extract_numeric_var(v, "ups.temperature", "battery.temperature")
    input_v = extract_numeric_var(v, "input.voltage")
    output_v = extract_numeric_var(v, "output.voltage")
    real_power = extract_numeric_var(v, "ups.realpower")
    apparent_power = extract_numeric_var(v, "ups.power")
    mfr = extract_str_var(v, "device.mfr", "ups.mfr")
    model = extract_str_var(v, "device.model", "ups.model")
    serial = extract_str_var(v, "device.serial", "ups.serial")
    firmware = extract_str_var(v, "ups.firmware")

    health_score = compute_health_score(
        parsed=parsed,
        connection_state=new_conn_state,
        battery_charge=battery_charge,
        ups_load=ups_load,
        ups_temperature=ups_temp,
    )

    events_to_emit: list[tuple[str, str, str, str]] = []
    if prev_conn_state in {UpsConnectionState.STALE.value, UpsConnectionState.LOST.value} and new_conn_state == UpsConnectionState.CONNECTED.value:
        events_to_emit.append(
            (
                "ups.comm.recovered",
                "info",
                "UPS 通信恢复",
                f"设备 {device.fields.get('name')} 通信与采样已恢复正常",
            )
        )
    elif new_conn_state == UpsConnectionState.LOST.value and prev_conn_state != UpsConnectionState.LOST.value:
        events_to_emit.append(
            (
                "ups.comm.lost",
                "critical",
                "UPS 通信失联",
                snapshot.error_message or f"设备 {device.fields.get('name')} 通信失败",
            )
        )
    elif new_conn_state == UpsConnectionState.STALE.value and prev_conn_state != UpsConnectionState.STALE.value:
        events_to_emit.append(
            (
                "ups.comm.stale",
                "warning",
                "UPS 数据过期 (DATA-STALE)",
                f"设备 {device.fields.get('name')} 返回 DATA-STALE 或超时未更新",
            )
        )

    if effective_summary != prev_summary and effective_summary not in {UpsSummaryStatus.LOST.value, UpsSummaryStatus.STALE.value}:
        events_to_emit.append(
            (
                f"ups.status.{effective_summary}",
                _severity_for_summary_status(effective_summary),
                f"UPS 状态变更: {effective_summary}",
                f"设备 {device.fields.get('name')} 状态由 {prev_summary} 变更为 {effective_summary} ({parsed.raw_status})",
            )
        )

    safe_raw_vars = redact_sensitive_mapping(dict(v))
    with ctx.data.transaction() as tx:
        device_update: dict[str, object] = {
            "summary_status": effective_summary,
            "raw_status": parsed.raw_status,
            "power_source": parsed.power_source,
            "health_score": health_score,
            "last_snapshot_json": safe_raw_vars,
        }
        if snapshot.comm_ok:
            device_update["last_seen_at"] = now_dt
        if mfr:
            device_update["mfr"] = mfr
        if model:
            device_update["model"] = model
        if serial:
            device_update["serial"] = serial
        if firmware:
            device_update["firmware"] = firmware
        if battery_charge is not None:
            device_update["battery_charge"] = battery_charge
        if battery_runtime is not None:
            device_update["battery_runtime_seconds"] = battery_runtime
        if ups_load is not None:
            device_update["ups_load"] = ups_load
        if ups_temp is not None:
            device_update["ups_temperature"] = ups_temp
        if input_v is not None:
            device_update["input_voltage"] = input_v
        if output_v is not None:
            device_update["output_voltage"] = output_v
        if real_power is not None:
            device_update["real_power_watts"] = real_power
        if apparent_power is not None:
            device_update["apparent_power_va"] = apparent_power

        device_ver = int(device.fields.get("version") or device.version or 1)
        tx.repository("UpsDevice").update(
            RecordKey(snapshot.ups_id),
            UpdateRecord(device_update),
            expected_version=device_ver,
        )

        if conn is not None:
            conn_update: dict[str, object] = {
                "state": new_conn_state,
                "last_error_code": snapshot.error_code if not snapshot.comm_ok else "",
                "last_error_message": snapshot.error_message[:500] if not snapshot.comm_ok else "",
            }
            if snapshot.comm_ok:
                conn_update["last_seen_at"] = now_dt
            conn_ver = int(conn.fields.get("version") or conn.version or 1)
            tx.repository("UpsConnection").update(conn.key, UpdateRecord(conn_update), expected_version=conn_ver)

        for idx, (code, severity, title, message) in enumerate(events_to_emit):
            tx.repository("UpsEvent").create(
                CreateRecord(
                    {
                        "ups_id": snapshot.ups_id,
                        "event_code": code,
                        "severity": severity,
                        "title": title,
                        "message": message,
                        "raw_status": parsed.raw_status,
                        "metadata_json": {"driver_kind": snapshot.driver_kind, "connection_state": new_conn_state},
                    }
                ),
                idempotency_key=f"snap:{snapshot.ups_id}:{int(now_dt.timestamp() * 1000)}:{idx}:{code}",
            )

    live_state = build_snapshot_live_state(snapshot, connection_state=new_conn_state)
    live_state["summaryStatus"] = effective_summary
    live_state["healthScore"] = health_score
    update_live_state_cache(
        ctx,
        snapshot.ups_id,
        live_state,
        poll_interval=poll_interval,
        stale_multiplier=stale_multiplier,
    )
    publish_ups_status_stream(
        ctx,
        "ups.status",
        {
            "upsId": snapshot.ups_id,
            "summaryStatus": effective_summary,
            "connectionState": new_conn_state,
            "healthScore": health_score,
            "batteryCharge": battery_charge,
            "upsLoad": ups_load,
        },
    )
    for code, severity, title, message in events_to_emit:
        if code == "ups.comm.lost":
            ctx.events.publish(EVENT_UPS_COMM_LOST, {"ups_id": snapshot.ups_id, "message": message})
            _send_alert_notification(
                ctx,
                title=title,
                content=message,
                level="error",
                idempotency_key=f"notify:{snapshot.ups_id}:lost:{int(now_dt.timestamp())}",
            )
        elif code == "ups.comm.recovered":
            ctx.events.publish(EVENT_UPS_COMM_RECOVERED, {"ups_id": snapshot.ups_id})
            _send_alert_notification(
                ctx,
                title=title,
                content=message,
                level="success",
                idempotency_key=f"notify:{snapshot.ups_id}:rec:{int(now_dt.timestamp())}",
            )
        elif severity in {"warning", "critical"}:
            ctx.events.publish(
                EVENT_UPS_STATUS_CHANGED,
                {"ups_id": snapshot.ups_id, "summary_status": effective_summary, "severity": severity},
            )
            _send_alert_notification(
                ctx,
                title=title,
                content=message,
                level="error" if severity == "critical" else "warning",
                idempotency_key=f"notify:{snapshot.ups_id}:{code}:{int(now_dt.timestamp())}",
            )

    from .policy_engine import evaluate_protection_on_snapshot

    evaluate_protection_on_snapshot(
        ctx,
        ups_id=snapshot.ups_id,
        snapshot=snapshot,
        parsed=parsed,
        summary_status=effective_summary,
        conn_state=new_conn_state,
        now_dt=now_dt,
    )
    from .testing_service import sync_test_result

    sync_test_result(ctx, snapshot.ups_id, now=now_dt)

    if snapshot.comm_ok:
        try:
            enqueue_ups_metrics(ctx, snapshot, health_score=health_score)
        except Exception as exc:
            Log.warning(f"UPS 历史指标提交失败: {type(exc).__name__}")

    return live_state


def sweep_connection_validity(ctx: PluginContext, *, now: datetime | None = None) -> int:
    """巡检全部启用连接的有效性，超时未上报的标记为 stale 并生成告警事件。

    仅处理已确认连接（connected），pending / stale / lost 状态跳过以避免
    重复告警；失联与恢复通知在事务外统一发送。

    Args:
        ctx: 插件请求上下文。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        本轮发生状态跃变的连接数量。
    """
    ref_now = now or datetime.now(timezone.utc)
    stale_multiplier = _read_setting_int(ctx, "stale_multiplier", DEFAULT_STALE_MULTIPLIER)
    conn_page = read_all(ctx.data.repository("UpsConnection"),
        DataQuery(
            filters=(DataFilter("enabled", "eq", True),),
            page=1,
            page_size=200,
        )
    )
    transitioned = 0
    to_notify: list[tuple[str, str]] = []
    for conn in conn_page.records:
        ups_id = str(conn.fields.get("ups_id") or "")
        prev_state = str(conn.fields.get("state") or UpsConnectionState.PENDING.value)
        if prev_state in {UpsConnectionState.PENDING.value, UpsConnectionState.STALE.value, UpsConnectionState.LOST.value}:
            continue
        poll_interval = int(conn.fields.get("poll_interval") or DEFAULT_POLL_INTERVAL_SECONDS)
        last_seen = conn.fields.get("last_seen_at")
        evaluated = evaluate_connection_validity(
            current_state=prev_state,
            last_seen_at=last_seen,
            poll_interval=poll_interval,
            now=ref_now,
            stale_multiplier=stale_multiplier,
        )
        if evaluated != UpsConnectionState.STALE.value:
            continue

        device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
        device_name = str(device.fields.get("name") or ups_id) if device else ups_id
        conn_ver = int(conn.fields.get("version") or conn.version or 1)
        with ctx.data.transaction() as tx:
            tx.repository("UpsConnection").update(
                conn.key,
                UpdateRecord({"state": UpsConnectionState.STALE.value}),
                expected_version=conn_ver,
            )
            if device is not None:
                device_ver = int(device.fields.get("version") or device.version or 1)
                tx.repository("UpsDevice").update(
                    RecordKey(ups_id),
                    UpdateRecord({"summary_status": UpsSummaryStatus.STALE.value}),
                    expected_version=device_ver,
                )
            tx.repository("UpsEvent").create(
                CreateRecord(
                    {
                        "ups_id": ups_id,
                        "event_code": "ups.comm.stale",
                        "severity": "warning",
                        "title": "UPS 采样超时 (stale)",
                        "message": f"设备 {device_name} 超过 {stale_multiplier}×{poll_interval} 秒未上报新数据",
                        "metadata_json": {"poll_interval": poll_interval, "stale_multiplier": stale_multiplier},
                    }
                ),
                idempotency_key=f"sweep:{ups_id}:{int(ref_now.timestamp() // max(1, poll_interval))}",
            )
        transitioned += 1
        to_notify.append((ups_id, device_name))

    for ups_id, device_name in to_notify:
        delete_live_state_cache(ctx, ups_id)
        publish_ups_status_stream(
            ctx,
            "ups.status",
            {
                "upsId": ups_id,
                "summaryStatus": UpsSummaryStatus.STALE.value,
                "connectionState": UpsConnectionState.STALE.value,
            },
        )
        ctx.events.publish(EVENT_UPS_COMM_LOST, {"ups_id": ups_id, "state": UpsConnectionState.STALE.value})
        _send_alert_notification(
            ctx,
            title="UPS 采样超时告警",
            content=f"设备 {device_name} 超过 3 倍采集周期未上报，状态已标为 stale",
            level="warning",
            idempotency_key=f"notify:sweep:{ups_id}:{int(ref_now.timestamp() // 60)}",
        )
    return transitioned


def list_ups_events(ctx: PluginContext, filters: UpsEventFilter) -> dict[str, object]:
    """分页查询 UPS 事件列表，按发生时间倒序返回。

    Args:
        ctx: 插件请求上下文。
        filters: 事件筛选条件，含设备、级别、确认状态与分页参数。

    Returns:
        含 items、total、page 与 pageSize 的字典。
    """
    filter_list: list[DataFilter] = []
    if filters.ups_id:
        filter_list.append(DataFilter("ups_id", "eq", filters.ups_id))
    if filters.severity:
        filter_list.append(DataFilter("severity", "eq", filters.severity))
    if filters.acknowledged is not None:
        filter_list.append(DataFilter("acknowledged", "eq", filters.acknowledged))

    page_dto = ctx.data.repository("UpsEvent").list(
        DataQuery(
            filters=tuple(filter_list),
            ordering=(DataSort("occurred_at", "desc"), DataSort("id", "asc")),
            page=filters.page,
            page_size=filters.page_size,
        )
    )
    return {
        "items": [_serialize_event(item) for item in page_dto.records],
        "total": page_dto.total,
        "page": page_dto.page,
        "pageSize": page_dto.page_size,
    }


def acknowledge_ups_event(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    event_id: str,
    expected_version: int | None = None,
) -> dict[str, object]:
    """确认一条 UPS 事件告警，记录确认人与确认时间并写入审计。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 执行确认的用户标识。
        event_id: 事件标识。
        expected_version: 期望版本号，为 None 时按当前版本确认。

    Returns:
        确认后的事件视图字典。

    Raises:
        UpsNotFoundError: 事件不存在。
        UpsConflictError: 版本号冲突。
    """
    evt = ctx.data.repository("UpsEvent").get(key=RecordKey(event_id))
    if evt is None:
        raise UpsNotFoundError(f"事件不存在: {event_id}")
    current_version = int(evt.fields.get("version") or evt.version or 1)
    if expected_version is not None and current_version != expected_version:
        raise UpsConflictError(f"事件版本冲突：期望 {expected_version}，当前 {current_version}")

    with ctx.data.transaction() as tx:
        updated = tx.repository("UpsEvent").update(
            RecordKey(event_id),
            UpdateRecord(
                {
                    "acknowledged": True,
                    "acknowledged_by_id": int(actor_user_id),
                    "acknowledged_at": datetime.now(timezone.utc),
                }
            ),
            expected_version=expected_version if expected_version is not None else current_version,
        )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_UPS_EVENT_ACK,
        {"event_id": event_id, "ups_id": str(evt.fields.get("ups_id") or "")},
    )
    return _serialize_event(updated)
