"""市电恢复后节点自动重上电与负载租约释放服务。

以 ActionExecution 承载 recover_node 状态机，按节点供电需求的恢复方式
（wol / ipmi / ups_delay / auto）派发上电动作，并在供电稳定后释放维护租约。
"""
from __future__ import annotations

from .hook_service import invoke_hook

from datetime import datetime, timezone
import time
import math
import json

from src.plugin_sdk import PluginContext, SecretResolveResult
from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, RecordKey, UpdateRecord
from src.plugin_sdk.host_process import HostIpmiPowerRequest, HostWolSendRequest
from src.plugin_sdk.system.node_maintenance import BackgroundMaintenanceRequest
from src.plugin_sdk.errors import PluginConflictError

from ..contracts.recovery import parse_recovery_settings
from ..constants import MESSAGE_CATEGORY_ALERT, PERM_VIEW
from .audit_service import write_audit
from .health_service import _parse_dt
from .telemetry_service import publish_ups_status_stream


RECOVERY_TASK = "ups_core.recover_node"
RELEASE_TASK = "ups_core.release_workload_leases"


def _publish_state(ctx, action):
    """通过状态流推送单条恢复记录的状态变化事件。

    Args:
        ctx: 插件请求上下文。
        action: 恢复操作的 ActionExecution 记录。

    Returns:
        无返回值。
    """
    publish_ups_status_stream(ctx, "ups.recovery.changed", {"action_id": str(action.key.id), "node_uuid": str(action.fields["node_uuid"]), "state": str(action.fields["state"])})


def mapping(value):
    """把 JSON 字符串或映射对象规范化为字典。

    Args:
        value: 原始字段值，可为字符串、字典或 None。

    Returns:
        字典；None 时返回空字典。

    Raises:
        ValueError: 解析结果不是 JSON 对象。
    """
    parsed = json.loads(value) if isinstance(value, str) else value
    if parsed is None:
        return {}
    if type(parsed) is not dict:
        raise ValueError("恢复记录必须是 JSON 对象")
    return dict(parsed)


def dependencies(value):
    """把节点依赖字段规范化为字符串列表。

    Args:
        value: 原始字段值，可为 JSON 字符串、列表或 None。

    Returns:
        依赖节点标识列表；None 时返回空列表。

    Raises:
        ValueError: 值不是列表，或列表元素不是字符串。
    """
    parsed = json.loads(value) if isinstance(value, str) else value
    if parsed is None:
        return []
    if type(parsed) is not list or any(type(item) is not str for item in parsed):
        raise ValueError("节点依赖必须是标识符列表")
    return parsed


def records(ctx, model, filters=()):
    """分页遍历指定模型的全部匹配记录，以生成器逐条产出。

    Args:
        ctx: 插件请求上下文。
        model: 模型名称。
        filters: 过滤条件元组。

    Yields:
        逐条产出匹配的记录 DTO。
    """
    page = 1
    while True:
        result = ctx.data.repository(model).list(DataQuery(filters=filters, page=page, page_size=100))
        yield from result.records
        if page * 100 >= result.total:
            break
        page += 1


def _online(ctx, node):
    """判断指定节点当前是否处于在线状态。

    Args:
        ctx: 插件请求上下文。
        node: 节点 UUID。

    Returns:
        节点存在且在线时返回 True。
    """
    count = ctx.nodes.count(node_ids=(node,))
    return count.total == 1 and count.online == 1


def _ready(ctx, node, settings, now, *, allow_output_off=False):
    """判断节点的全部供电馈线是否已满足自动恢复的供电与健康条件。

    要求每条馈线所属 UPS 均启用、处于在线（OL）状态、不含禁用标志位、
    电量不低于配置阈值，且接入连接处于 connected 且采样新鲜。

    Args:
        ctx: 插件请求上下文。
        node: 节点 UUID。
        settings: 已校验的恢复配置。
        now: 当前时间戳（秒）。
        allow_output_off: 是否允许 UPS 输出处于关闭状态（ups_delay 场景）。

    Returns:
        全部馈线均满足条件时返回 True，否则返回 False。
    """
    feeds = list(records(ctx, "PowerFeed", (DataFilter("node_uuid", "eq", node), DataFilter("enabled", "eq", True))))
    if not feeds:
        return False
    for feed in feeds:
        uid = str(feed.fields["ups_id"])
        device = ctx.data.repository("UpsDevice").get(key=RecordKey(uid))
        connections = list(records(ctx, "UpsConnection", (DataFilter("ups_id", "eq", uid),)))
        if device is None or not device.fields.get("enabled", True) or not connections:
            return False
        fields = device.fields
        tokens = set(str(fields.get("raw_status") or "").upper().split())
        charge = fields.get("battery_charge")
        forbidden = {"OB", "LB", "FSD", "ALARM", "OVER", "DATA-STALE", "NOCOMM"} | (set() if allow_output_off else {"OFF"})
        if "OL" not in tokens or tokens & forbidden or type(charge) not in {int, float} or not math.isfinite(charge) or charge < settings.min_battery_charge:
            return False
        last_seen = _parse_dt(fields.get("last_seen_at"))
        for connection in connections:
            if connection.fields.get("state") != "connected" or not connection.fields.get("enabled", True) or last_seen is None or not 0 <= now - last_seen.timestamp() <= 3 * int(connection.fields.get("poll_interval") or 10):
                return False
    return True


def release_workload_leases(ctx, run_id, node_uuid=""):
    """释放指定保护运行中已停止任务的节点后台维护租约。

    Args:
        ctx: 插件请求上下文。
        run_id: 保护运行标识。
        node_uuid: 限定释放的节点 UUID，为空时处理全部节点。

    Raises:
        RuntimeError: 维护租约尚未成功退出。
    """
    for action in records(ctx, "ActionExecution", (DataFilter("run_id", "eq", run_id), DataFilter("action_kind", "eq", "stop_tasks"))):
        if node_uuid and str(action.fields.get("node_uuid")) != node_uuid:
            continue
        result = mapping(action.fields.get("result_json"))
        if result.get("maintenance_key") and not result.get("lease_released"):
            lease = ctx.node_maintenance.background(BackgroundMaintenanceRequest(str(action.fields["node_uuid"]), str(result["maintenance_key"]), operation="exit"))
            if lease.status != "completed":
                raise RuntimeError("维护租约尚未退出")
            ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": {**result, "release_pending": False, "lease_released": True}}), expected_version=action.version)


def sweep_workload_lease_cleanup(ctx):
    """扫描待释放的维护租约，供电稳定达标后逐个执行释放。

    仅当保护运行已完成、节点供电健康且稳定时长满足配置时才标记待释放，
    单个节点释放失败不影响其余节点。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值；释放结果写回 ActionExecution 记录。
    """
    pending_nodes = set()
    now = time.time()
    for action in records(ctx, "ActionExecution", (DataFilter("action_kind", "eq", "stop_tasks"),)):
        result = mapping(action.fields.get("result_json"))
        if not result.get("maintenance_key") or result.get("lease_released"):
            continue
        if not result.get("release_pending"):
            run = ctx.data.repository("ProtectionRun").get(key=RecordKey(str(action.fields["run_id"])))
            if run is None or run.fields.get("state") != "completed":
                continue
            settings = parse_recovery_settings("auto", {})
            node = str(action.fields["node_uuid"])
            healthy = _ready(ctx, node, settings, now) and _online(ctx, node)
            stable_since = float(result.get("restore_ol_since") or now) if healthy else 0
            if result.get("restore_ol_since") != stable_since:
                result = {**result, "restore_ol_since": stable_since}
                action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": result}), expected_version=action.version)
            if not healthy or now - stable_since < settings.stability_seconds:
                continue
            result = {**result, "release_pending": True}
            ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": result}), expected_version=action.version)
        if result.get("release_pending") and not result.get("lease_released"):
            pending_nodes.add((str(action.fields["run_id"]), str(action.fields["node_uuid"])))
    for run_id, node_uuid in pending_nodes:
        try:
            release_workload_leases(ctx, run_id, node_uuid)
        except Exception:
            continue


def release_leases_worker(ctx, payload):
    """维护租约释放 worker 入口。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，必须仅含 run_id。

    Returns:
        含 released 标记的字典。

    Raises:
        ValueError: worker 载荷结构非法。
    """
    from ..serializers import validate_run_id_param
    if type(payload) is not dict or set(payload) != {"run_id"}:
        raise ValueError("租约清理参数非法")
    release_workload_leases(ctx, validate_run_id_param(payload["run_id"]))
    return {"released": True}


def sweep_recovery(ctx: PluginContext, *, now: datetime | None = None) -> int:
    """扫描节点供电需求与恢复记录，驱动来电自动恢复状态机前进。

    负责为已配置恢复方式的已关机节点补建恢复记录、按稳定时长与依赖关系
    投递上电任务、确认上线结果、判定超时与配置变更取消，并推送终态通知。

    Args:
        ctx: 插件请求上下文。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        本轮新投递的上电任务数量。
    """
    timestamp = (now or datetime.now(timezone.utc)).timestamp()
    requirements = {str(row.fields["node_uuid"]): row for row in records(ctx, "NodePowerRequirement")}
    recoveries = {(str(row.fields["run_id"]), str(row.fields["node_uuid"])): row for row in records(ctx, "ActionExecution", (DataFilter("action_kind", "eq", "recover_node"),))}
    for shutdown in records(ctx, "ActionExecution", (DataFilter("action_kind", "eq", "shutdown_node"), DataFilter("state", "eq", "succeeded"))):
        node = str(shutdown.fields.get("node_uuid") or "")
        requirement = requirements.get(node)
        if requirement is None or requirement.fields.get("recovery_method", "none") == "none":
            continue
        method = str(requirement.fields["recovery_method"])
        config = mapping(requirement.fields.get("recovery_params_json"))
        recovery_key = (str(shutdown.fields["run_id"]), node)
        action = recoveries.get(recovery_key)
        if action is None:
            action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": shutdown.fields["run_id"], "ups_id": shutdown.fields.get("ups_id"), "node_uuid": node, "action_kind": "recover_node", "state": "scheduled", "payload_json": {"method": method, "config": config, "requirement_version": requirement.version}}), idempotency_key=f"recovery:{recovery_key[0]}:{node}")
            recoveries[recovery_key] = action
            _publish_state(ctx, action)
    scheduled = 0
    for action in recoveries.values():
        node = str(action.fields["node_uuid"])
        requirement = requirements.get(node)
        state = str(action.fields["state"])
        if state == "succeeded":
            _complete_lease_cleanup(ctx, action)
            continue
        if state in {"failed", "cancelled"}:
            continue
        payload = mapping(action.fields["payload_json"])
        method = str(payload["method"])
        settings = parse_recovery_settings(method, mapping(payload["config"]))
        result = mapping(action.fields.get("result_json"))
        if state == "scheduled" and (requirement is None or requirement.fields.get("recovery_method", "none") == "none" or payload["requirement_version"] != requirement.version):
            cancelled = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "cancelled", "error_message": "recovery_configuration_changed"}), expected_version=action.version)
            _publish_state(ctx, cancelled)
            continue
        healthy = _ready(ctx, node, settings, timestamp, allow_output_off=method == "ups_delay" and state == "scheduled")
        if state == "running":
            if healthy and _online(ctx, node):
                action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "succeeded", "result_json": {**result, "confirmed_online_at": timestamp}}), expected_version=action.version)
                _publish_state(ctx, action)
                _complete_lease_cleanup(ctx, action)
                write_audit(ctx, 0, "ups_core.recovery", {"node_uuid": node, "state": "succeeded", "method": method})
            elif timestamp >= float(result.get("deadline", timestamp + 1)):
                failed = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "recovery_timeout"}), expected_version=action.version)
                _publish_state(ctx, failed)
            continue
        stable_since = float(result.get("ol_since") or timestamp) if healthy else 0
        if result.get("ol_since") != stable_since:
            action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": {"ol_since": stable_since}}), expected_version=action.version)
        if not healthy or timestamp - stable_since < settings.stability_seconds:
            continue
        node_dependencies = dependencies(requirement.fields.get("depends_on_json"))
        if any(not _online(ctx, dependency) for dependency in node_dependencies):
            continue
        ctx.workers.enqueue("default", RECOVERY_TASK, {"action_id": str(action.key.id)}, idempotency_key=f"recovery:{action.key.id}:{action.version}")
        scheduled += 1
    _notify_terminal_recoveries(ctx)
    return scheduled


def _notify_terminal_recoveries(ctx):
    """对处于终态且尚未通知过的恢复记录发送站内消息。

    按记录状态与尝试次数生成幂等键，避免重复通知；单个记录失败不影响其余。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值。
    """
    titles = {"succeeded": "节点来电恢复完成", "failed": "节点来电恢复失败", "cancelled": "节点来电恢复已取消"}
    for action in records(ctx, "ActionExecution", (DataFilter("action_kind", "eq", "recover_node"), DataFilter("state", "in", list(titles)))):
        state = str(action.fields["state"])
        result = mapping(action.fields.get("result_json"))
        if result.get("notified_state") == state:
            continue
        try:
            users = ctx.users.list_visible(page=1, page_size=100)
            recipients = [user.user_id for user in users.users if ctx.permissions.check(user.user_id, PERM_VIEW)]
            if not recipients:
                continue
            sent = ctx.messages.send({"user_ids": recipients, "title": titles[state], "content": f"节点 {action.fields['node_uuid']}，恢复记录 {action.key.id}", "level": "info" if state == "succeeded" else "warning", "category": MESSAGE_CATEGORY_ALERT, "idempotency_key": f"recovery:{action.key.id}:{state}:{mapping(action.fields['payload_json']).get('attempt', 0)}"})
            if sent:
                ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": {**result, "notified_state": state}}), expected_version=action.version)
        except Exception:
            continue


def _complete_lease_cleanup(ctx, action):
    """在恢复成功后补齐维护租约释放，并记录释放完成标记。

    Args:
        ctx: 插件请求上下文。
        action: 已成功的恢复 ActionExecution 记录。

    Returns:
        无返回值；释放失败时静默跳过，等待后续扫描重试。
    """
    result = mapping(action.fields.get("result_json"))
    if result.get("leases_released") is True:
        return
    try:
        release_workload_leases(ctx, str(action.fields["run_id"]), str(action.fields["node_uuid"]))
    except Exception:
        return
    ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": {**result, "leases_released": True}}), expected_version=action.version)


def recover_node_worker(ctx: PluginContext, payload: object) -> dict:
    """执行一条节点来电恢复任务，按配置方式派发上电指令。

    执行前复核恢复配置版本、供电健康度、稳定时长与依赖节点在线状态；
    支持 WoL 魔术包、IPMI 上电、UPS 输出恢复与等待硬件自恢复四种方式。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，必须仅含 action_id。

    Returns:
        含 executed 标记的字典；失败时附带 state=failed。

    Raises:
        ValueError: worker 载荷结构非法，或 WoL 发送节点配置不合法。
    """
    if type(payload) is not dict or set(payload) != {"action_id"}:
        raise ValueError("恢复任务参数非法")
    from ..serializers import validate_run_id_param
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(validate_run_id_param(payload["action_id"])))
    if action is None or action.fields.get("action_kind") != "recover_node" or action.fields["state"] != "scheduled":
        return {"executed": False}
    node = str(action.fields["node_uuid"])
    data = mapping(action.fields["payload_json"])
    method = str(data["method"])
    settings = parse_recovery_settings(method, dict(data["config"]))
    now = time.time()
    requirements = list(records(ctx, "NodePowerRequirement", (DataFilter("node_uuid", "eq", node),)))
    if not requirements or requirements[0].version != data["requirement_version"] or requirements[0].fields.get("recovery_method", "none") == "none":
        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "cancelled", "error_message": "recovery_configuration_changed"}), expected_version=action.version)
        return {"executed": False}
    if not _ready(ctx, node, settings, now, allow_output_off=method == "ups_delay") or now - float(mapping(action.fields.get("result_json")).get("ol_since") or now) < settings.stability_seconds or any(not _online(ctx, dep) for dep in dependencies(requirements[0].fields.get("depends_on_json"))):
        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"result_json": {"ol_since": 0}}), expected_version=action.version)
        return {"executed": False}
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "running", "result_json": {"sent_at": now, "deadline": now + settings.timeout_seconds}}), expected_version=action.version)
        _publish_state(ctx, action)
    except PluginConflictError:
        return {"executed": False}
    try:
        if settings.sender_node_uuid == node:
            raise ValueError("WoL 发送节点不能是待恢复节点")
        if _online(ctx, node):
            result = {"already_online": True}
        elif method == "wol":
            if settings.sender_node_uuid:
                if not _online(ctx, settings.sender_node_uuid):
                    raise ValueError("发送节点离线")
                replies = invoke_hook(ctx, "ups.driver.wake_node", sender_node_uuid=settings.sender_node_uuid, mac_address=settings.mac_address, broadcast_address=settings.broadcast_address, interface_ip=settings.interface_ip, port=settings.port, recovery_id=f"{action.key.id}:{int(data.get('attempt', 0))}")
                result = next((dict(item) for item in replies or () if isinstance(item, dict) and item.get("ok") is True), {})
            else:
                result = ctx.host_process.send_wol(HostWolSendRequest(settings.mac_address, settings.broadcast_address, settings.port, settings.interface_ip))
        elif method == "ipmi":
            secret = ctx.secrets.resolve("ups_recovery", settings.credential_key)
            if type(secret) is not SecretResolveResult:
                raise TypeError("Secret 返回契约非法")
            result = ctx.host_process.ipmi_power(HostIpmiPowerRequest(settings.bmc_host, settings.username, secret.value, "on", timeout_seconds=10))
        elif method == "ups_delay":
            from ..serializers import InstcmdInput
            from .device_service import execute_ups_instcmd
            ups_ids = {str(feed.fields["ups_id"]) for feed in records(ctx, "PowerFeed", (DataFilter("node_uuid", "eq", node), DataFilter("enabled", "eq", True)))}
            for uid in sorted(ups_ids):
                response = execute_ups_instcmd(ctx, actor_user_id=0, ups_id=uid, cmd_input=InstcmdInput(command="load.on", params={}), idempotency_key=f"restore-output:{action.fields['run_id']}:{uid}")
                if not response.get("accepted"):
                    raise RuntimeError("设备未接受恢复输出命令")
            result = {"ok": True, "mode": "ups_output_restore"}
        else:
            result = {"ok": True, "mode": "waiting_for_hardware_restore"}
        if result.get("ok") is False or not result:
            raise RuntimeError("恢复指令未被接受")
        write_audit(ctx, 0, "ups_core.recovery", {"node_uuid": node, "state": "requested", "method": method})
        return {"executed": True, "action_id": str(action.key.id)}
    except Exception:
        failed = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "recovery_dispatch_failed"}), expected_version=action.version)
        _publish_state(ctx, failed)
        return {"executed": False, "state": "failed"}


def list_recovery(ctx):
    """汇总节点供电恢复需求与历史恢复记录，供前端配置页展示。

    Args:
        ctx: 插件请求上下文。

    Returns:
        含 requirements 与 actions 两个列表的字典；凭据仅返回是否已配置，
        不回传密钥内容。
    """
    requirements = []
    for row in records(ctx, "NodePowerRequirement"):
        fields = row.fields
        params = mapping(fields.get("recovery_params_json"))
        has_credentials = bool(params.pop("credential_key", ""))
        requirements.append({"node_uuid": fields["node_uuid"], "recovery_method": fields.get("recovery_method", "none"), "recovery_params": params, "has_credentials": has_credentials, "min_supplies": fields["min_supplies"], "priority": fields["priority"], "depends_on": dependencies(fields.get("depends_on_json")), "shutdown_seconds": fields["shutdown_seconds"], "version": row.version})
    actions = [{"id": str(row.key.id), "run_id": str(row.fields["run_id"]), "node_uuid": row.fields["node_uuid"], "state": row.fields["state"], "error_message": row.fields.get("error_message", ""), "version": row.version} for row in records(ctx, "ActionExecution", (DataFilter("action_kind", "eq", "recover_node"),))]
    return {"requirements": requirements, "actions": actions}


def retry_recovery(ctx, action_id, expected_version, actor_user_id):
    """按当前供电需求配置重试一条失败或已取消的恢复记录。

    Args:
        ctx: 插件请求上下文。
        action_id: 恢复记录标识。
        expected_version: 期望的记录版本号，用于乐观锁并发控制。
        actor_user_id: 发起重试的用户标识，用于审计。

    Returns:
        含记录标识、状态与新版本号的字典。

    Raises:
        UpsNotFoundError: 恢复记录不存在或动作类型不匹配。
        UpsConflictError: 记录状态或版本已变化，或节点未启用恢复策略。
    """
    from .device_service import UpsConflictError, UpsNotFoundError
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(action_id))
    if action is None or action.fields.get("action_kind") != "recover_node":
        raise UpsNotFoundError("恢复记录不存在")
    if action.fields["state"] not in {"failed", "cancelled"} or action.version != expected_version:
        raise UpsConflictError("恢复记录状态或版本已变化")
    requirements = list(records(ctx, "NodePowerRequirement", (DataFilter("node_uuid", "eq", str(action.fields["node_uuid"])),)))
    if not requirements or requirements[0].fields.get("recovery_method", "none") == "none":
        raise UpsConflictError("请先启用该节点的恢复策略")
    requirement = requirements[0]
    previous = mapping(action.fields["payload_json"])
    payload = {"method": requirement.fields["recovery_method"], "config": mapping(requirement.fields.get("recovery_params_json")), "requirement_version": requirement.version, "attempt": int(previous.get("attempt", 0)) + 1}
    updated = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "scheduled", "error_message": "", "result_json": {}, "payload_json": payload}), expected_version=expected_version)
    _publish_state(ctx, updated)
    write_audit(ctx, actor_user_id, "ups_core.recovery", {"node_uuid": action.fields["node_uuid"], "state": "retry_requested"})
    return {"id": str(updated.key.id), "state": "scheduled", "version": updated.version}
