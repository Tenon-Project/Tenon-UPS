"""UPS 供电冗余判定引擎与拓扑依赖排序服务。"""
from __future__ import annotations

from .repository_service import read_all

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import heapq
import json

from src.plugin_sdk import PluginContext
from src.plugin_sdk.data import DataFilter, DataQuery, RecordDTO

from ..constants import DEFAULT_SAFETY_MARGIN_SECONDS
from ..contracts.status import UpsConnectionState, UpsSummaryStatus


@dataclass(frozen=True, slots=True)
class NodeRedundancyEvaluation:
    """单个计算节点的供电冗余评估结果（不可变）。"""

    node_uuid: str
    min_supplies: int
    priority: int
    depends_on: tuple[str, ...]
    shutdown_seconds: int
    recovery_method: str
    available_supplies: int
    total_feeds: int
    redundancy_ok: bool
    feed_availability: Mapping[str, bool]
    requirement_version: int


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


def read_safety_margin_seconds(ctx: PluginContext) -> int:
    """读取电池供电续航安全余量配置，取值限定在 0..3600 秒。

    Args:
        ctx: 插件请求上下文。

    Returns:
        安全余量秒数；配置缺失或非法时返回默认值。
    """
    try:
        raw = ctx.settings.get("safety_margin_seconds")
        if raw is not None:
            return max(0, min(3600, int(raw)))
    except Exception:
        pass
    return DEFAULT_SAFETY_MARGIN_SECONDS


def is_ups_feed_available(
    *,
    feed_enabled: bool,
    ups_enabled: bool,
    summary_status: str,
    raw_status: str,
    connection_state: str,
    battery_runtime_seconds: int | None,
    node_shutdown_seconds: int,
    safety_margin_seconds: int = DEFAULT_SAFETY_MARGIN_SECONDS,
) -> bool:
    """判定单条 PowerFeed 当前是否可为节点提供有效供电。

    规则：
    1. feed 与所属 UPS 必须均为启用状态，且连接未处于 stale / lost。
    2. 所属 UPS 处于 online/charging（OL）且非异常状态 -> 可用。
    3. 所属 UPS 处于 on_battery（OB）且未达 LB/FSD -> 仅当
       `battery_runtime_seconds > node_shutdown_seconds + safety_margin_seconds` 时仍判定为可用。
    """
    if not feed_enabled or not ups_enabled:
        return False
    if connection_state in {UpsConnectionState.STALE.value, UpsConnectionState.LOST.value}:
        return False
    if summary_status in {
        UpsSummaryStatus.STALE.value,
        UpsSummaryStatus.LOST.value,
        UpsSummaryStatus.FSD.value,
        UpsSummaryStatus.CRITICAL.value,
        UpsSummaryStatus.ALARM.value,
        UpsSummaryStatus.UNKNOWN.value,
    }:
        return False

    tokens = frozenset(str(raw_status or "").upper().split())
    if "DATA-STALE" in tokens or "FSD" in tokens or "OFF" in tokens or "LB" in tokens:
        return False

    if summary_status in {UpsSummaryStatus.ONLINE.value, UpsSummaryStatus.CHARGING.value}:
        if "OB" not in tokens:
            return True

    if summary_status == UpsSummaryStatus.ON_BATTERY.value or ("OB" in tokens and "OL" not in tokens):
        if battery_runtime_seconds is None:
            return False
        required_seconds = int(node_shutdown_seconds) + max(0, int(safety_margin_seconds))
        return int(battery_runtime_seconds) > required_seconds

    return False


def _index_devices_and_connections(
    ctx: PluginContext,
) -> tuple[dict[str, RecordDTO], dict[str, RecordDTO]]:
    """建立 UPS 设备与接入连接的索引映射，供批量冗余评估复用。

    Args:
        ctx: 插件请求上下文。

    Returns:
        二元组，分别为按设备标识索引的设备映射与按 ups_id 索引的连接映射。
    """
    devices = read_all(ctx.data.repository("UpsDevice"), DataQuery(page=1, page_size=100)).records
    conns = read_all(ctx.data.repository("UpsConnection"), DataQuery(page=1, page_size=100)).records
    device_map = {str(d.key.id): d for d in devices}
    conn_map: dict[str, RecordDTO] = {}
    for c in conns:
        uid = str(c.fields.get("ups_id") or "")
        if uid and uid not in conn_map:
            conn_map[uid] = c
    return device_map, conn_map


def evaluate_node_redundancy_from_records(
    *,
    node_uuid: str,
    feeds: Sequence[RecordDTO],
    requirement: RecordDTO | None,
    device_map: Mapping[str, RecordDTO],
    conn_map: Mapping[str, RecordDTO],
    safety_margin_seconds: int = DEFAULT_SAFETY_MARGIN_SECONDS,
) -> NodeRedundancyEvaluation:
    """基于预加载的设备与连接记录评估单个节点的供电冗余状态。

    Args:
        node_uuid: 待评估节点 UUID。
        feeds: 该节点的供电馈线记录序列。
        requirement: 节点供电需求记录，可为 None。
        device_map: 按设备标识索引的 UPS 设备映射。
        conn_map: 按 ups_id 索引的接入连接映射。
        safety_margin_seconds: 电池续航安全余量秒数。

    Returns:
        包含可用供电权重、馈线可用性明细与冗余结论的评估结果。
    """
    req_fields = requirement.fields if requirement is not None else {}
    min_supplies = int(req_fields.get("min_supplies") or 1)
    priority = int(req_fields.get("priority") if req_fields.get("priority") is not None else 100)
    shutdown_seconds = int(req_fields.get("shutdown_seconds") or 120)
    recovery_method = str(req_fields.get("recovery_method") or "none")
    req_version = int(req_fields.get("version") or (requirement.version if requirement else 1) or 1)
    raw_deps = _load_json(req_fields.get("depends_on_json"), [])
    depends_on = tuple(str(x) for x in raw_deps) if isinstance(raw_deps, list) else ()

    available_supplies = 0
    feed_availability: dict[str, bool] = {}
    for feed in feeds:
        ff = feed.fields
        feed_id = str(feed.key.id)
        ups_id = str(ff.get("ups_id") or "")
        feed_enabled = bool(ff.get("enabled", True))
        weight = max(1, int(ff.get("weight") or 1))
        device = device_map.get(ups_id)
        if device is None:
            feed_availability[feed_id] = False
            continue
        df = device.fields
        conn = conn_map.get(ups_id)
        conn_state = (
            str(conn.fields.get("state") or UpsConnectionState.PENDING.value)
            if conn is not None
            else UpsConnectionState.PENDING.value
        )
        runtime_raw = df.get("battery_runtime_seconds")
        runtime_sec = int(runtime_raw) if runtime_raw is not None else None
        avail = is_ups_feed_available(
            feed_enabled=feed_enabled,
            ups_enabled=bool(df.get("enabled", True)),
            summary_status=str(df.get("summary_status") or UpsSummaryStatus.UNKNOWN.value),
            raw_status=str(df.get("raw_status") or ""),
            connection_state=conn_state,
            battery_runtime_seconds=runtime_sec,
            node_shutdown_seconds=shutdown_seconds,
            safety_margin_seconds=safety_margin_seconds,
        )
        feed_availability[feed_id] = avail
        if avail:
            available_supplies += weight

    return NodeRedundancyEvaluation(
        node_uuid=node_uuid,
        min_supplies=min_supplies,
        priority=priority,
        depends_on=depends_on,
        shutdown_seconds=shutdown_seconds,
        recovery_method=recovery_method,
        available_supplies=available_supplies,
        total_feeds=len(feeds),
        redundancy_ok=available_supplies >= min_supplies,
        feed_availability=feed_availability,
        requirement_version=req_version,
    )


def evaluate_node_redundancy(ctx: PluginContext, node_uuid: str) -> NodeRedundancyEvaluation:
    """评估指定节点的当前供电冗余状态。

    Args:
        ctx: 插件请求上下文。
        node_uuid: 待评估节点 UUID。

    Returns:
        该节点的供电冗余评估结果。
    """
    device_map, conn_map = _index_devices_and_connections(ctx)
    feeds = ctx.data.repository("PowerFeed").list(
        DataQuery(filters=(DataFilter("node_uuid", "eq", node_uuid),), page=1, page_size=200)
    ).records
    reqs = ctx.data.repository("NodePowerRequirement").list(
        DataQuery(filters=(DataFilter("node_uuid", "eq", node_uuid),), page=1, page_size=1)
    ).records
    req = reqs[0] if reqs else None
    margin = read_safety_margin_seconds(ctx)
    return evaluate_node_redundancy_from_records(
        node_uuid=node_uuid,
        feeds=feeds,
        requirement=req,
        device_map=device_map,
        conn_map=conn_map,
        safety_margin_seconds=margin,
    )


def order_nodes_for_shutdown(
    evaluations: Mapping[str, NodeRedundancyEvaluation],
    candidate_nodes: Sequence[str],
) -> list[str]:
    """按依赖 DAG 与节点 priority 生成有序关机序列。

    若节点 B `depends_on` 节点 A，则 B 必须在 A 之前关机。
    同层节点按 priority 升序、node_uuid 升序排列。

    Args:
        evaluations: 按节点 UUID 索引的冗余评估结果映射。
        candidate_nodes: 参与排序的候选节点序列。

    Returns:
        满足依赖约束的节点关机顺序列表。
    """
    node_set = set(candidate_nodes)
    if not node_set:
        return []
    in_degree: dict[str, int] = {n: 0 for n in node_set}
    # B 依赖 A 时建立有向边 B -> A，表示 B 需先于 A 关机
    dependents_of: dict[str, list[str]] = {n: [] for n in node_set}
    for n in node_set:
        ev = evaluations.get(n)
        if ev is None:
            continue
        for dep in ev.depends_on:
            if dep in node_set and dep != n:
                dependents_of[n].append(dep)
                in_degree[dep] += 1

    heap: list[tuple[int, str]] = []
    for n, deg in in_degree.items():
        if deg == 0:
            prio = evaluations[n].priority if n in evaluations else 100
            heapq.heappush(heap, (prio, n))

    ordered: list[str] = []
    while heap:
        _, cur = heapq.heappop(heap)
        ordered.append(cur)
        for nxt in dependents_of.get(cur, ()):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                prio = evaluations[nxt].priority if nxt in evaluations else 100
                heapq.heappush(heap, (prio, nxt))

    # 若外部数据异常存在残余节点，按优先级补齐确保不丢节点
    if len(ordered) < len(node_set):
        remaining = sorted(
            node_set - set(ordered),
            key=lambda n: (evaluations[n].priority if n in evaluations else 100, n),
        )
        ordered.extend(remaining)
    return ordered
