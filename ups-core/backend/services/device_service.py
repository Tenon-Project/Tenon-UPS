"""UPS Core 设备、连接、能力与事件完整业务服务。"""
from __future__ import annotations

from .repository_service import read_all

from datetime import datetime, timezone
import hashlib
import json
from types import MappingProxyType
from uuid import uuid4

from src.plugin_sdk import PluginContext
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
    write_ups_metrics,
)
from .vendor_service import match_vendor_identity


class UpsNotFoundError(LookupError):
    """UPS 或事件资源不存在。"""


class UpsConflictError(RuntimeError):
    """乐观锁 CAS 版本冲突或状态冲突。"""


class UpsActionNotSupportedError(ValueError):
    """UPS 设备能力不支持目标控制指令或驱动不可用。"""


def _iso_or_none(value: object) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _load_json_value(value: object, default: object) -> object:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return json.loads(value)
        except ValueError:
            return default
    return default


def _format_access_point(conn_fields: MappingProxyType | dict[str, object]) -> str:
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
    try:
        raw = ctx.settings.get(key)
        return int(raw) if raw is not None else default
    except Exception:
        return default


def _read_setting_bool(ctx: PluginContext, key: str, default: bool) -> bool:
    try:
        raw = ctx.settings.get(key)
        return bool(raw) if raw is not None else default
    except Exception:
        return default


def _visible_node_map(ctx: PluginContext) -> dict[str, dict[str, object]]:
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
    """供手动添加对话框节点选择器使用。"""
    return list(_visible_node_map(ctx).values())


def compute_global_summary(ctx: PluginContext) -> dict[str, int]:
    """统计顶部概览 KPI：总数、电池供电、告警、受影响节点。"""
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
    alert_devices = int(
        device_repo.count(
            DataQuery(filters=(DataFilter("summary_status", "in", abnormal_statuses),))
        )
    )
    alert_device_page = device_repo.list(
        DataQuery(
            filters=(DataFilter("summary_status", "in", abnormal_statuses),),
            page=1,
            page_size=200,
        )
    )
    affected_nodes: set[str] = set()
    abnormal_ids = [str(item.key.id) for item in alert_device_page.records]
    if abnormal_ids:
        feed_page = read_all(ctx.data.repository("PowerFeed"), DataQuery(
                filters=(
                    DataFilter("ups_id", "in", abnormal_ids),
                    DataFilter("enabled", "eq", True),
                ),
                page=1,
                page_size=100,
            ))
        for feed in feed_page.records:
            node_uuid = str(feed.fields.get("node_uuid") or "")
            if node_uuid:
                affected_nodes.add(node_uuid)
    return {
        "total": total,
        "onBatteryCount": on_battery,
        "alertCount": alert_devices,
        "affectedNodeCount": len(affected_nodes),
    }


def list_ups_devices(ctx: PluginContext, filters: UpsListFilter) -> dict[str, object]:
    """分页查询 UPS 设备列表，附带实时缓存状态、主连接与受供电节点数。"""
    filter_list: list[DataFilter] = []
    if filters.summary_status:
        filter_list.append(DataFilter("summary_status", "eq", filters.summary_status))
    if filters.vendor_id:
        filter_list.append(DataFilter("vendor_id", "eq", filters.vendor_id))
    if filters.enabled is not None:
        filter_list.append(DataFilter("enabled", "eq", filters.enabled))
    if filters.keyword:
        filter_list.append(DataFilter("name", "contains", filters.keyword))

    query_page_size = filters.page_size if not filters.access_mode else 200
    query_page = filters.page if not filters.access_mode else 1
    page_dto = ctx.data.repository("UpsDevice").list(
        DataQuery(
            filters=tuple(filter_list),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=query_page,
            page_size=query_page_size,
        )
    )
    ups_ids = [str(item.key.id) for item in page_dto.records]
    conn_by_ups: dict[str, list[dict[str, object]]] = {uid: [] for uid in ups_ids}
    nodes_by_ups: dict[str, set[str]] = {uid: set() for uid in ups_ids}

    if ups_ids:
        conn_page = ctx.data.repository("UpsConnection").list(
            DataQuery(
                filters=(DataFilter("ups_id", "in", ups_ids),),
                ordering=(DataSort("created_at", "asc"),),
                page=1,
                page_size=200,
            )
        )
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
    for device in page_dto.records:
        uid = str(device.key.id)
        conns = conn_by_ups.get(uid, [])
        if filters.access_mode:
            if not any(c["accessMode"] == filters.access_mode for c in conns):
                continue
        live_state = get_or_rebuild_live_state(ctx, uid)
        items.append(
            _serialize_device_summary(
                device,
                connections=conns,
                live_state=live_state,
                supplied_node_count=len(nodes_by_ups.get(uid, set())),
            )
        )

    total = page_dto.total
    if filters.access_mode:
        total = len(items)
        start = (filters.page - 1) * filters.page_size
        items = items[start : start + filters.page_size]

    return {
        "items": items,
        "total": total,
        "page": filters.page,
        "pageSize": filters.page_size,
        "summary": compute_global_summary(ctx),
    }


def get_ups_detail(ctx: PluginContext, ups_id: str) -> dict[str, object]:
    """读取单个 UPS 完整详情（含连接、能力、关联供电节点、最近事件）。"""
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
    digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
    return f"conn_{digest}"


def _store_secret_if_present(
    ctx: PluginContext,
    conn_input: UpsConnectionInput,
    *,
    secret_key: str,
) -> tuple[str, str]:
    """在事务外将连接凭据写入宿主 SecretPort，返回 `(secret_ref, stored_key)`。"""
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
    """创建 UPS 设备及其初始接入配置与空能力记录。"""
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
    """更新 UPS 设备元数据及可选接入配置，强制执行 CAS version 校验。"""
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
    """删除 UPS 设备及其附属连接/能力/事件记录，并在事务外清理 Secret 与缓存。"""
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
    """将驱动上报或探测得到的 `DriverCapabilityReport` 落库。"""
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
    from .async_operations import enqueue_capability_refresh
    return enqueue_capability_refresh(ctx, actor_user_id=actor_user_id, ups_id=ups_id)


def _refresh_ups_capabilities_now(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    ups_id: str,
) -> dict[str, object]:
    """向驱动插件请求能力探测并持久化到 `UpsCapability`。"""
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
    """校验能力集后通过驱动执行 UPS 瞬间控制指令，并记录审计与执行历史。"""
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
    """消费驱动上报的 UPS 遥测快照，更新状态、生成状态/通信告警事件并写缓存与时序。"""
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
    if snapshot.comm_ok:
        write_ups_metrics(ctx, snapshot, health_score=health_score)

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

    return live_state


def sweep_connection_validity(ctx: PluginContext, *, now: datetime | None = None) -> int:
    """定时巡检启用连接的有效性：超 `3 * poll_interval` 未上报则标为 `stale` 并生成告警事件。"""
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
    """分页查询 UPS 事件列表。"""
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
    """确认 UPS 事件告警（支持可选 CAS version）。"""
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
