"""UPS 供电拓扑、PowerFeed 与节点电源需求服务。"""
from __future__ import annotations

from .repository_service import read_all

import json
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
    AUDIT_NODE_REQ_UPDATE,
    AUDIT_POWER_FEED_CHANGE,
)
from ..contracts.status import UpsConnectionState, UpsSummaryStatus
from ..serializers import (
    ValidationInputError,
    NodeRequirementUpsertInput,
    PowerFeedCreateInput,
    PowerFeedUpdateInput,
    validate_dag_dependencies,
)
from .audit_service import write_audit
from .device_service import UpsConflictError, UpsNotFoundError, _visible_node_map
from .redundancy_service import (
    evaluate_node_redundancy_from_records,
    read_safety_margin_seconds,
)
from .telemetry_service import get_or_rebuild_live_state, publish_ups_status_stream


def _load_json(raw: object, default: object) -> object:
    """把可能是 JSON 字符串或已解析对象的字段安全转为对象，失败回退默认值。

    Args:
        raw: 原始字段值。
        default: 解析失败或类型不符时返回的默认值。

    Returns:
        解析后的列表或字典对象，或 default。
    """
    if isinstance(raw, (list, dict)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def _serialize_power_feed(rec: RecordDTO, *, available: bool) -> dict[str, object]:
    """把 PowerFeed 记录序列化为拓扑视图所需的字典。

    Args:
        rec: PowerFeed 记录 DTO。
        available: 该馈线当前是否判定为可用供电。

    Returns:
        可序列化字典，插口标识为空时归一为 None。
    """
    f = rec.fields
    raw_outlet = f.get("outlet_id")
    outlet_id = str(raw_outlet) if raw_outlet not in (None, "") else None
    return {
        "id": str(rec.key.id),
        "ups_id": str(f.get("ups_id") or ""),
        "node_uuid": str(f.get("node_uuid") or ""),
        "outlet_id": outlet_id,
        "psu_slot": str(f.get("psu_slot") or "psu1"),
        "weight": int(f.get("weight") or 1),
        "enabled": bool(f.get("enabled", True)),
        "notes": str(f.get("notes") or ""),
        "available": bool(available),
        "version": int(f.get("version") or rec.version or 1),
    }


def _trigger_policy_sync_quietly(ctx: PluginContext) -> None:
    """静默触发保护策略快照同步，异常不影响拓扑主流程。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值。
    """
    from .policy_engine import sync_protection_policy_snapshots

    try:
        sync_protection_policy_snapshots(ctx)
    except Exception:
        return


def get_topology(ctx: PluginContext) -> dict[str, object]:
    """汇总完整的供电拓扑视图，含 UPS 节点、计算节点冗余状态、通信边与供电边。

    计算节点集合取可见节点、已有馈线节点与已有电源需求节点的并集，
    确保未纳管的节点也能在拓扑中暴露冗余缺口。

    Args:
        ctx: 插件请求上下文。

    Returns:
        含 ups_nodes、compute_nodes、comm_edges 与 power_feeds 的字典。
    """
    devices = read_all(ctx.data.repository("UpsDevice"), DataQuery(ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")), page=1, page_size=100)).records
    conns = read_all(ctx.data.repository("UpsConnection"), DataQuery(ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")), page=1, page_size=100)).records
    feeds = read_all(ctx.data.repository("PowerFeed"), DataQuery(ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")), page=1, page_size=100)).records
    reqs = read_all(ctx.data.repository("NodePowerRequirement"), DataQuery(page=1, page_size=100)).records

    device_map = {str(d.key.id): d for d in devices}
    conn_by_ups: dict[str, RecordDTO] = {}
    for c in conns:
        uid = str(c.fields.get("ups_id") or "")
        if uid and uid not in conn_by_ups:
            conn_by_ups[uid] = c

    ups_nodes: list[dict[str, object]] = []
    for d in devices:
        uid = str(d.key.id)
        df = d.fields
        live = get_or_rebuild_live_state(ctx, uid)
        conn = conn_by_ups.get(uid)
        cf = conn.fields if conn is not None else {}
        summary_status = str((live or {}).get("summaryStatus") or df.get("summary_status") or UpsSummaryStatus.UNKNOWN.value)
        battery_charge = (live or {}).get("batteryCharge", df.get("battery_charge"))
        battery_runtime = (live or {}).get("batteryRuntimeSeconds", df.get("battery_runtime_seconds"))
        health_score = int((live or {}).get("healthScore") if (live or {}).get("healthScore") is not None else (df.get("health_score") or 100))
        ups_nodes.append(
            {
                "id": uid,
                "name": str(df.get("name") or ""),
                "summary_status": summary_status,
                "access_mode": str(cf.get("access_mode") or "host"),
                "connection_node_uuid": str(cf.get("node_uuid") or ""),
                "battery_charge": float(battery_charge) if battery_charge is not None else None,
                "battery_runtime_seconds": int(battery_runtime) if battery_runtime is not None else None,
                "health_score": health_score,
            }
        )

    comm_edges: list[dict[str, object]] = []
    for c in conns:
        cf = c.fields
        comm_edges.append(
            {
                "id": str(c.key.id),
                "ups_id": str(cf.get("ups_id") or ""),
                "access_mode": str(cf.get("access_mode") or "host"),
                "node_uuid": str(cf.get("node_uuid") or ""),
                "state": str(cf.get("state") or UpsConnectionState.PENDING.value),
                "driver": str(cf.get("driver") or ""),
                "port": str(cf.get("port") or ""),
            }
        )

    visible_nodes = _visible_node_map(ctx)
    feeds_by_node: dict[str, list[RecordDTO]] = {}
    for feed in feeds:
        nuuid = str(feed.fields.get("node_uuid") or "")
        if nuuid:
            feeds_by_node.setdefault(nuuid, []).append(feed)

    req_by_node: dict[str, RecordDTO] = {}
    for req in reqs:
        nuuid = str(req.fields.get("node_uuid") or "")
        if nuuid:
            req_by_node[nuuid] = req

    all_node_uuids = sorted(set(visible_nodes.keys()) | set(feeds_by_node.keys()) | set(req_by_node.keys()))
    safety_margin = read_safety_margin_seconds(ctx)

    compute_nodes: list[dict[str, object]] = []
    feed_availability_all: dict[str, bool] = {}
    for nuuid in all_node_uuids:
        ev = evaluate_node_redundancy_from_records(
            node_uuid=nuuid,
            feeds=feeds_by_node.get(nuuid, ()),
            requirement=req_by_node.get(nuuid),
            device_map=device_map,
            conn_map=conn_by_ups,
            safety_margin_seconds=safety_margin,
        )
        feed_availability_all.update(ev.feed_availability)
        node_meta = visible_nodes.get(nuuid, {})
        compute_nodes.append(
            {
                "node_uuid": nuuid,
                "name": str(node_meta.get("name") or nuuid),
                "min_supplies": ev.min_supplies,
                "priority": ev.priority,
                "depends_on": list(ev.depends_on),
                "shutdown_seconds": ev.shutdown_seconds,
                "recovery_method": ev.recovery_method,
                "available_supplies": ev.available_supplies,
                "total_feeds": ev.total_feeds,
                "redundancy_ok": ev.redundancy_ok,
                "version": ev.requirement_version,
            }
        )

    power_feeds = [
        _serialize_power_feed(feed, available=feed_availability_all.get(str(feed.key.id), False))
        for feed in feeds
    ]

    return {
        "ups_nodes": ups_nodes,
        "compute_nodes": compute_nodes,
        "comm_edges": comm_edges,
        "power_feeds": power_feeds,
    }


def create_power_feed(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    data: PowerFeedCreateInput,
    idempotency_key: str,
) -> tuple[dict[str, object], bool]:
    """创建供电馈线（PowerFeed），并在事务提交后同步策略快照与推送拓扑事件。

    同一节点在同一 UPS 上的同一 PSU 槽位只允许绑定一条馈线。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        data: 馈线创建参数。
        idempotency_key: 客户端幂等键，为空时自动生成。

    Returns:
        二元组，分别为序列化后的馈线视图与是否为本次新建。

    Raises:
        UpsNotFoundError: UPS 或 UPS 插口不存在，或插口不属于目标 UPS。
        UpsConflictError: 节点槽位已被其他馈线占用。
    """
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(data.ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {data.ups_id}")
    if data.outlet_id:
        outlet = ctx.data.repository("UpsOutlet").get(key=RecordKey(data.outlet_id))
        if outlet is None or str(outlet.fields.get("ups_id") or "") != data.ups_id:
            raise UpsNotFoundError(f"UPS 插口不存在或不属于目标 UPS: {data.outlet_id}")

    idem_key = (idempotency_key or uuid4().hex).strip()
    with ctx.data.transaction() as tx:
        existing_same_slot = tx.repository("PowerFeed").list(
            DataQuery(
                filters=(
                    DataFilter("ups_id", "eq", data.ups_id),
                    DataFilter("node_uuid", "eq", data.node_uuid),
                ),
                page=1,
                page_size=50,
            )
        )
        feed_dto = tx.repository("PowerFeed").create(
            CreateRecord(
                {
                    "ups_id": data.ups_id,
                    "node_uuid": data.node_uuid,
                    "outlet_id": data.outlet_id,
                    "psu_slot": data.psu_slot,
                    "weight": int(data.weight),
                    "enabled": bool(data.enabled),
                    "notes": data.notes,
                }
            ),
            idempotency_key=idem_key,
        )
        was_created = bool(feed_dto.created)
        if was_created:
            for rec in existing_same_slot.records:
                if str(rec.key.id) != str(feed_dto.key.id) and str(rec.fields.get("psu_slot") or "") == data.psu_slot:
                    raise UpsConflictError(
                        f"该节点 {data.node_uuid} 的槽位 {data.psu_slot} 已绑定到此 UPS {data.ups_id}"
                    )

    if was_created:
        _trigger_policy_sync_quietly(ctx)
        publish_ups_status_stream(
            ctx,
            "ups.topology.updated",
            {"action": "feed_created", "feedId": str(feed_dto.key.id), "nodeUuid": data.node_uuid},
        )
        write_audit(
            ctx,
            actor_user_id,
            AUDIT_POWER_FEED_CHANGE,
            {
                "op": "create",
                "feed_id": str(feed_dto.key.id),
                "ups_id": data.ups_id,
                "node_uuid": data.node_uuid,
                "psu_slot": data.psu_slot,
            },
        )

    topo = get_topology(ctx)
    avail = next(
        (bool(item["available"]) for item in topo["power_feeds"] if item["id"] == str(feed_dto.key.id)),  # type: ignore[index]
        False,
    )
    return (_serialize_power_feed(feed_dto, available=avail), was_created)


def update_power_feed(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    feed_id: str,
    data: PowerFeedUpdateInput,
) -> dict[str, object]:
    """按 CAS 版本号更新供电馈线，并在事务提交后同步策略快照与推送事件。

    仅提交实际发生变化的字段；改槽位时校验同节点同 UPS 下无槽位冲突。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        feed_id: 馈线标识。
        data: 馈线更新参数，含期望版本号。

    Returns:
        更新后的馈线视图，含最新可用性判定。

    Raises:
        UpsNotFoundError: 馈线或 UPS 插口不存在。
        UpsConflictError: 版本号冲突或槽位冲突。
    """
    existing = ctx.data.repository("PowerFeed").get(key=RecordKey(feed_id))
    if existing is None:
        raise UpsNotFoundError(f"供电连接不存在: {feed_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if cur_ver != data.expected_version:
        raise UpsConflictError(f"供电连接版本冲突：期望 {data.expected_version}，当前 {cur_ver}")

    ups_id = str(existing.fields.get("ups_id") or "")
    node_uuid = str(existing.fields.get("node_uuid") or "")
    if data.has_outlet_id and data.outlet_id:
        outlet = ctx.data.repository("UpsOutlet").get(key=RecordKey(data.outlet_id))
        if outlet is None or str(outlet.fields.get("ups_id") or "") != ups_id:
            raise UpsNotFoundError(f"UPS 插口不存在或不属于目标 UPS: {data.outlet_id}")

    changes: dict[str, object] = {}
    if data.has_outlet_id:
        changes["outlet_id"] = data.outlet_id
    if data.psu_slot is not None:
        siblings = ctx.data.repository("PowerFeed").list(
            DataQuery(
                filters=(DataFilter("ups_id", "eq", ups_id), DataFilter("node_uuid", "eq", node_uuid)),
                page=1,
                page_size=50,
            )
        ).records
        for sib in siblings:
            if str(sib.key.id) != feed_id and str(sib.fields.get("psu_slot") or "") == data.psu_slot:
                raise UpsConflictError(f"节点 {node_uuid} 槽位 {data.psu_slot} 冲突")
        changes["psu_slot"] = data.psu_slot
    if data.weight is not None:
        changes["weight"] = int(data.weight)
    if data.enabled is not None:
        changes["enabled"] = bool(data.enabled)
    if data.notes is not None:
        changes["notes"] = data.notes

    updated = existing
    if changes:
        with ctx.data.transaction() as tx:
            updated = tx.repository("PowerFeed").update(
                RecordKey(feed_id),
                UpdateRecord(changes),
                expected_version=data.expected_version,
            )

    _trigger_policy_sync_quietly(ctx)
    publish_ups_status_stream(
        ctx,
        "ups.topology.updated",
        {"action": "feed_updated", "feedId": feed_id, "nodeUuid": node_uuid},
    )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_POWER_FEED_CHANGE,
        {"op": "update", "feed_id": feed_id, "ups_id": ups_id, "node_uuid": node_uuid},
    )
    topo = get_topology(ctx)
    avail = next(
        (bool(item["available"]) for item in topo["power_feeds"] if item["id"] == feed_id),  # type: ignore[index]
        False,
    )
    return _serialize_power_feed(updated, available=avail)


def delete_power_feed(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    feed_id: str,
    expected_version: int | None = None,
) -> None:
    """删除供电馈线，支持按期望版本号做 CAS 校验并触发策略同步。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        feed_id: 馈线标识。
        expected_version: 期望版本号，为 None 时按当前版本删除。

    Raises:
        UpsNotFoundError: 馈线不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("PowerFeed").get(key=RecordKey(feed_id))
    if existing is None:
        raise UpsNotFoundError(f"供电连接不存在: {feed_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if expected_version is not None and cur_ver != expected_version:
        raise UpsConflictError(f"供电连接版本冲突：期望 {expected_version}，当前 {cur_ver}")

    ups_id = str(existing.fields.get("ups_id") or "")
    node_uuid = str(existing.fields.get("node_uuid") or "")
    with ctx.data.transaction() as tx:
        tx.repository("PowerFeed").delete(
            RecordKey(feed_id),
            expected_version=expected_version if expected_version is not None else cur_ver,
        )

    _trigger_policy_sync_quietly(ctx)
    publish_ups_status_stream(
        ctx,
        "ups.topology.updated",
        {"action": "feed_deleted", "feedId": feed_id, "nodeUuid": node_uuid},
    )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_POWER_FEED_CHANGE,
        {"op": "delete", "feed_id": feed_id, "ups_id": ups_id, "node_uuid": node_uuid},
    )


def upsert_node_requirement(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    node_uuid: str,
    data: NodeRequirementUpsertInput,
) -> dict[str, object]:
    """创建或更新节点电源需求，并强制校验全拓扑 depends_on 有向无环。

    IPMI 恢复方式必须携带 BMC 凭据：新密码按引用存入密钥库并在参数中只保留
    引用键；未提供新密码时沿用既有引用键。事务失败会回滚已写入的凭据。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        node_uuid: 目标节点 UUID。
        data: 电源需求参数，含最小供电路数、优先级、关机时长与恢复配置。

    Returns:
        更新后该节点在拓扑视图中的计算节点字典。

    Raises:
        UpsConflictError: 期望版本号与当前版本不一致。
        ValidationInputError: 依赖成环，或 IPMI 方式缺少 BMC 凭据。
    """
    all_reqs = read_all(ctx.data.repository("NodePowerRequirement"), DataQuery(page=1, page_size=100)).records
    existing: RecordDTO | None = None
    adjacency: dict[str, tuple[str, ...]] = {}
    for rec in all_reqs:
        nid = str(rec.fields.get("node_uuid") or "")
        if not nid:
            continue
        if nid == node_uuid:
            existing = rec
            continue
        raw_deps = _load_json(rec.fields.get("depends_on_json"), [])
        adjacency[nid] = tuple(str(x) for x in raw_deps) if isinstance(raw_deps, list) else ()
    adjacency[node_uuid] = tuple(data.depends_on)
    validate_dag_dependencies(adjacency, context="节点供电依赖", field="depends_on")

    if existing is not None and data.expected_version is not None:
        cur_ver = int(existing.fields.get("version") or existing.version or 1)
        if cur_ver != data.expected_version:
            raise UpsConflictError(f"节点电源需求版本冲突：期望 {data.expected_version}，当前 {cur_ver}")

    recovery_params = dict(data.recovery_params)
    if data.recovery_method == "ipmi" and not recovery_params.get("credential_key") and existing is not None:
        stored_params = _load_json(existing.fields.get("recovery_params_json"), {})
        if isinstance(stored_params, dict) and stored_params.get("credential_key"):
            recovery_params["credential_key"] = stored_params["credential_key"]
    credential_key = ""
    if data.recovery_password:
        credential_key = f"recovery_{node_uuid}_{uuid4().hex}"
        ctx.secrets.store(namespace="ups_recovery", key=credential_key, value=data.recovery_password, metadata={"node_uuid": node_uuid})
        recovery_params["credential_key"] = credential_key
    if data.recovery_method == "ipmi" and (not recovery_params.get("credential_key") or not str(recovery_params["credential_key"]).startswith(f"recovery_{node_uuid}_")):
        raise ValidationInputError("请为该节点配置 BMC 密码")

    payload = {
        "min_supplies": int(data.min_supplies),
        "priority": int(data.priority),
        "depends_on_json": list(data.depends_on),
        "shutdown_seconds": int(data.shutdown_seconds),
        "recovery_method": data.recovery_method,
        "recovery_params_json": recovery_params,
    }

    try:
        with ctx.data.transaction() as tx:
            if existing is not None:
                cur_ver = int(existing.fields.get("version") or existing.version or 1)
                tx.repository("NodePowerRequirement").update(existing.key, UpdateRecord(payload), expected_version=data.expected_version if data.expected_version is not None else cur_ver)
            else:
                tx.repository("NodePowerRequirement").create(CreateRecord({"node_uuid": node_uuid, **payload}), idempotency_key=f"node-req:{node_uuid}")
    except Exception:
        if credential_key:
            ctx.secrets.delete(namespace="ups_recovery", key=credential_key)
        raise

    _trigger_policy_sync_quietly(ctx)
    publish_ups_status_stream(
        ctx,
        "ups.topology.updated",
        {"action": "node_requirement_updated", "nodeUuid": node_uuid},
    )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_NODE_REQ_UPDATE,
        {
            "node_uuid": node_uuid,
            "min_supplies": data.min_supplies,
            "priority": data.priority,
            "depends_on": list(data.depends_on),
            "shutdown_seconds": data.shutdown_seconds,
        },
    )

    topo = get_topology(ctx)
    node_item = next((item for item in topo["compute_nodes"] if item["node_uuid"] == node_uuid), None)  # type: ignore[index]
    assert node_item is not None
    return dict(node_item)
