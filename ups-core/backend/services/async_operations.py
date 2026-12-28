"""UPS 长耗时操作（设备发现、能力探测）的异步任务编排服务。

以 ActionExecution 记录承载操作状态机（queued → running → succeeded/failed），
通过 worker 队列异步执行，并对节点侧待确认请求做轮询收敛与超时判定。
"""
from __future__ import annotations

import json
import time
from uuid import UUID, uuid4

from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, DataSort, RecordKey, UpdateRecord
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError

from ..constants import EVENT_UPS_CAPABILITY_REFRESHED, EVENT_UPS_DISCOVERY_COMPLETED, PERM_OPERATE
from ..serializers import parse_discover_payload
from .telemetry_service import publish_ups_status_stream


DISCOVERY_TASK = "ups_core.discover_devices"
CAPABILITY_TASK = "ups_core.refresh_capabilities"
_KINDS = {"discover_devices": DISCOVERY_TASK, "refresh_capabilities": CAPABILITY_TASK}


def _mapping(value):
    """把 JSON 字符串或映射对象统一转换为字典。"""
    return json.loads(value) if isinstance(value, str) else dict(value or {})


def _public(action):
    """把 ActionExecution 内部记录投影为对外暴露的操作状态视图。"""
    result = _mapping(action.fields.get("result_json"))
    state = str(action.fields["state"])
    status = "completed" if state == "succeeded" else "pending" if state == "running" and result.get("pending_request_ids") else state
    return {"request_id": str(action.key.id), "status": status, "ups_id": str(action.fields.get("ups_id") or ""), "items": result.get("items", []), "total": result.get("total", 0), "pending_request_ids": result.get("pending_request_ids", []), "errors": result.get("errors", []), "capabilities": result.get("capabilities"), "error_code": str(action.fields.get("error_message") or ""), "error_message": "请求未完成，请重试" if state == "failed" else ""}


def get_operation_result(ctx, request_id):
    """按请求标识查询异步操作的当前状态。

    Args:
        ctx: 插件请求上下文。
        request_id: 异步操作请求标识（UUID 字符串）。

    Returns:
        操作状态视图字典；标识非法、记录不存在或动作类型不匹配时返回 None。
    """
    try:
        key = str(UUID(request_id))
    except (ValueError, TypeError, AttributeError):
        return None
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(key))
    if action is None or action.fields.get("action_kind") not in _KINDS:
        return None
    return _public(action)


def _enqueue(ctx, *, actor_user_id, kind, payload, ups_id=""):
    """校验操作权限并创建 ActionExecution 记录，随后投递到 worker 队列。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起操作的用户标识。
        kind: 动作类型，discover_devices 或 refresh_capabilities。
        payload: 动作参数字典。
        ups_id: 关联的 UPS 设备标识，可为空。

    Returns:
        新建操作的状态视图字典。

    Raises:
        PluginPermissionError: 操作者不具备 UPS 管理权限。
    """
    if type(actor_user_id) is not int or actor_user_id <= 0 or not ctx.permissions.check(actor_user_id, PERM_OPERATE):
        raise PluginPermissionError("没有 UPS 管理权限")
    fields = {"action_kind": kind, "state": "queued", "actor_user_id": actor_user_id, "payload_json": payload}
    if ups_id:
        fields["ups_id"] = ups_id
    action = ctx.data.repository("ActionExecution").create(CreateRecord(fields), idempotency_key=f"operation:{uuid4().hex}")
    try:
        ctx.workers.enqueue("default", _KINDS[kind], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:initial")
    except Exception:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"error_message": "worker_unavailable"}), expected_version=action.version)
    result = _public(action)
    if action.fields["state"] == "queued":
        result["pending_request_ids"] = [str(action.key.id)]
    return result


def enqueue_discovery(ctx, *, actor_user_id, query):
    """提交一次 UPS 设备发现异步任务。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起操作的用户标识。
        query: 发现参数，含接入方式、节点、扫描目标与超时。

    Returns:
        新建发现操作的状态视图字典。

    Raises:
        PluginPermissionError: 操作者不具备 UPS 管理权限。
    """
    payload = {"access_mode": query.access_mode, "node_uuid": query.node_uuid, "scan_targets": list(query.scan_targets), "timeout_seconds": query.timeout_seconds}
    return _enqueue(ctx, actor_user_id=actor_user_id, kind="discover_devices", payload=payload)


def enqueue_capability_refresh(ctx, *, actor_user_id, ups_id):
    """提交一次 UPS 设备能力刷新异步任务。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起操作的用户标识。
        ups_id: 目标 UPS 设备标识。

    Returns:
        新建能力刷新操作的状态视图字典。

    Raises:
        PluginPermissionError: 操作者不具备 UPS 管理权限。
        UpsNotFoundError: 目标 UPS 设备不存在。
        UpsActionNotSupportedError: 目标 UPS 尚未配置接入连接。
    """
    from .device_service import UpsActionNotSupportedError, UpsNotFoundError
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    connections = ctx.data.repository("UpsConnection").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
    if not connections:
        raise UpsActionNotSupportedError("该 UPS 尚未配置接入连接，无法探测能力")
    return _enqueue(ctx, actor_user_id=actor_user_id, kind="refresh_capabilities", payload={"ups_id": ups_id}, ups_id=ups_id)


def _save(ctx, action, *, state, result, error=""):
    """以乐观锁写回操作终态或中间态，终态时向状态流发布事件。

    Args:
        ctx: 插件请求上下文。
        action: 当前 ActionExecution 记录。
        state: 目标状态。
        result: 结果载荷字典。
        error: 错误码字符串，成功时为空。

    Returns:
        写回后的 ActionExecution 记录；版本冲突时返回库中最新记录。
    """
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": state, "result_json": result, "error_message": error}), expected_version=action.version)
    except PluginConflictError:
        return ctx.data.repository("ActionExecution").get(key=action.key)
    if state in {"succeeded", "failed"}:
        event = EVENT_UPS_DISCOVERY_COMPLETED if action.fields["action_kind"] == "discover_devices" else EVENT_UPS_CAPABILITY_REFRESHED
        publish_ups_status_stream(ctx, event, _public(action))
    return action


def _poll_later(ctx, action):
    """安排一次延时轮询任务，用于收敛节点侧待确认请求。

    Args:
        ctx: 插件请求上下文。
        action: 当前 ActionExecution 记录。

    Returns:
        投递成功返回 True，worker 不可用返回 False。
    """
    try:
        ctx.workers.enqueue("default", _KINDS[action.fields["action_kind"]], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:poll:{int(time.time() // 10)}", delay_seconds=10)
    except Exception:
        return False
    return True


def sweep_async_operations(ctx):
    """扫描所有处于 queued/running 的异步操作并重新投递，防止任务悬挂。

    Args:
        ctx: 插件请求上下文。

    Returns:
        本轮成功重新投递的任务数量。
    """
    actions = []
    for kind in _KINDS:
        page = 1
        while True:
            result = ctx.data.repository("ActionExecution").list(DataQuery(filters=(DataFilter("action_kind", "eq", kind), DataFilter("state", "in", ["queued", "running"])), ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")), page=page, page_size=100))
            actions.extend(result.records)
            if page * 100 >= result.total:
                break
            page += 1
    queued = 0
    for action in actions:
        try:
            ctx.workers.enqueue("default", _KINDS[action.fields["action_kind"]], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:sweep:{action.version}:{int(time.time() // 30)}")
        except Exception:
            continue
        queued += 1
    return queued


def _poll(ctx, action):
    """轮询收敛一次异步操作的节点侧结果，必要时判定超时或落终态。

    Args:
        ctx: 插件请求上下文。
        action: 当前 ActionExecution 记录。

    Returns:
        写回后的 ActionExecution 记录；未收敛时保持 running 并安排下次轮询。
    """
    result = _mapping(action.fields.get("result_json"))
    if time.time() >= float(result.get("deadline", 0)):
        return _save(ctx, action, state="failed", result=result, error="operation_timeout")
    # 设备发现：等待全部子请求完成后合并明细与错误
    if action.fields["action_kind"] == "discover_devices" and result.get("pending_request_ids"):
        from .driver_service import get_discovery_result
        children = [get_discovery_result(ctx, request_id) for request_id in result["pending_request_ids"]]
        if all(child["status"] in {"completed", "failed"} for child in children):
            items = list(result.get("items", []))
            errors = list(result.get("errors", []))
            for child in children:
                items.extend(child.get("items", []))
                if child["status"] == "failed":
                    errors.append({"error_code": child.get("error_code") or "discovery_failed", "error_message": "设备发现失败"})
            return _save(ctx, action, state="failed" if errors else "succeeded", result={**result, "items": items, "total": len(items), "errors": errors, "pending_request_ids": []}, error="discovery_failed" if errors else "")
    # 能力刷新：等待驱动上报确认结果，并以能力版本号判定是否更新成功
    elif action.fields["action_kind"] == "refresh_capabilities" and result.get("pending_request_ids"):
        from .device_service import _serialize_capability
        from .hook_service import invoke_hook
        replies = invoke_hook(ctx, "ups.driver.capability_status", ups_id=str(action.fields["ups_id"]), request_id=str(result["pending_request_ids"][0]))
        confirmed = next((reply for reply in replies if isinstance(reply, dict) and reply.get("confirmed") is True and reply.get("state") in {"succeeded", "failed"}), None)
        if confirmed is not None and confirmed["state"] == "failed":
            return _save(ctx, action, state="failed", result=result, error="capability_probe_failed")
        rows = ctx.data.repository("UpsCapability").list(DataQuery(filters=(DataFilter("ups_id", "eq", str(action.fields["ups_id"])),), page_size=1)).records
        if confirmed is not None and rows and rows[0].version > int(result.get("previous_capability_version", 0)):
            return _save(ctx, action, state="succeeded", result={**result, "capabilities": _serialize_capability(rows[0]), "pending_request_ids": []})
    _poll_later(ctx, action)
    return action


def _execute(ctx, payload, kind):
    """执行一个异步操作任务：状态校验、权限复核、动作派发与结果落盘。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，必须仅含 action_id。
        kind: 动作类型，discover_devices 或 refresh_capabilities。

    Returns:
        操作状态视图字典；记录不存在、类型不符或状态不可执行时返回
        executed 为 False 的字典。

    Raises:
        ValueError: worker 载荷结构非法。
    """
    from ..serializers import validate_run_id_param
    if type(payload) is not dict or set(payload) != {"action_id"}:
        raise ValueError("异步请求参数非法")
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(validate_run_id_param(payload["action_id"])))
    if action is None or action.fields["action_kind"] != kind or action.fields["state"] not in {"queued", "running"}:
        return {"executed": False}
    # 执行前复核发起者权限，防止权限回收后仍继续执行
    if not ctx.permissions.check(int(action.fields["actor_user_id"]), PERM_OPERATE):
        return _public(_save(ctx, action, state="failed", result={}, error="permission_revoked"))
    if action.fields["state"] == "running":
        return _public(_poll(ctx, action))
    data = _mapping(action.fields["payload_json"])
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "running", "error_message": "", "result_json": {"deadline": time.time() + 180}}), expected_version=action.version)
    except PluginConflictError:
        return {"executed": False}
    result = _mapping(action.fields["result_json"])
    try:
        if kind == "discover_devices":
            from .driver_service import _discover_ups_devices_now
            discovered = _discover_ups_devices_now(ctx, parse_discover_payload(data))
            result = {**result, **discovered}
        else:
            from .device_service import _refresh_ups_capabilities_now
            capability = _refresh_ups_capabilities_now(ctx, actor_user_id=int(action.fields["actor_user_id"]), ups_id=str(action.fields["ups_id"]))
            if capability.get("pending_request_id"):
                result = {**result, "pending_request_ids": [capability["pending_request_id"]], "previous_capability_version": capability["previous_capability_version"]}
            else:
                result["capabilities"] = capability
        if result.get("pending_request_ids"):
            action = _save(ctx, action, state="running", result=result)
            _poll_later(ctx, action)
        else:
            failed = bool(result.get("errors"))
            action = _save(ctx, action, state="failed" if failed else "succeeded", result=result, error="discovery_failed" if failed else "")
    except Exception:
        action = _save(ctx, action, state="failed", result={}, error="operation_failed")
    return _public(action)


def discover_worker(ctx, payload):
    """设备发现 worker 入口，执行 discover_devices 类型任务。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，仅含 action_id。

    Returns:
        操作状态视图字典，或未执行时的 executed=False 字典。

    Raises:
        ValueError: worker 载荷结构非法。
    """
    return _execute(ctx, payload, "discover_devices")


def refresh_capabilities_worker(ctx, payload):
    """能力刷新 worker 入口，执行 refresh_capabilities 类型任务。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，仅含 action_id。

    Returns:
        操作状态视图字典，或未执行时的 executed=False 字典。

    Raises:
        ValueError: worker 载荷结构非法。
    """
    return _execute(ctx, payload, "refresh_capabilities")
