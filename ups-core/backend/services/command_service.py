"""UPS 手动供电控制指令的请求受理与异步执行服务。

指令经幂等键绑定、权限与二次码校验、业务审批门控后进入 ActionExecution
状态机，由 worker 通过驱动 Hook 下发并轮询确认执行结果。
"""
from __future__ import annotations

from .hook_service import invoke_hook

import hashlib
import json
import time
from datetime import datetime
from uuid import NAMESPACE_URL, uuid5

from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, RecordKey, UpdateRecord
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError
from src.plugin_sdk.services.business_approval import BusinessApprovalRequest

from ..constants import PERM_CONTROL
from ..serializers import InstcmdInput
from .device_service import UpsActionNotSupportedError, UpsConflictError, UpsNotFoundError, execute_ups_instcmd


COMMAND_TASK = "ups_core.execute_command"
COMMAND_TIMEOUT_SECONDS = 180


def _mapping(value):
    """把 JSON 字符串或映射对象统一转换为字典。"""
    return json.loads(value) if isinstance(value, str) else dict(value or {})


def _fingerprint(payload):
    """计算指令载荷的 SHA-256 指纹，用于幂等键冲突检测与审批范围校验。"""
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _response(action):
    """把 ActionExecution 记录投影为指令受理响应视图。"""
    result = _mapping(action.fields["result_json"])
    return {"executionId": str(action.key.id), "accepted": True, "state": action.fields["state"], "approvalId": result.get("approval_id", "")}


def _report_approval_result(result, state, action_id):
    """命令进入终态后向 Guard 回报最终结果；无审批绑定则跳过。"""
    approval_id = str(_mapping(result).get("approval_id") or "")
    if not approval_id:
        return
    try:
        from src.plugin_sdk import guard

        guard.report_result(
            approval_id,
            ok=state == "succeeded",
            detail={"state": state, "action_id": str(action_id)},
        )
    except Exception:
        pass


def request_command(ctx, *, actor_user_id, ups_id, command, idempotency_key):
    """受理一次 UPS 手动供电控制指令，建立幂等记录并投递执行任务。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 发起指令的用户标识。
        ups_id: 目标 UPS 设备标识。
        command: 控制指令输入，含指令名、参数与二次验证码。
        idempotency_key: 客户端幂等键，长度不超过 128。

    Returns:
        指令受理响应视图，含执行标识与审批标识。

    Raises:
        PluginPermissionError: 操作者不具备 UPS 供电控制权限。
        ValueError: 幂等键缺失或超长。
        UpsConflictError: 幂等键已绑定其他指令内容。
        UpsNotFoundError: 目标 UPS 设备不存在。
        UpsActionNotSupportedError: 指令不受设备支持或二次码校验失败。
    """
    if not ctx.permissions.check(actor_user_id, PERM_CONTROL):
        raise PluginPermissionError("没有 UPS 供电控制权限")
    if type(idempotency_key) is not str or not idempotency_key.strip() or len(idempotency_key) > 128:
        raise ValueError("控制指令必须提供有效幂等键")
    payload = {"ups_id": ups_id, "command": command.command, "params": dict(command.params), "actor_user_id": actor_user_id}
    fingerprint = _fingerprint(payload)
    # 以「用户 + 幂等键」派生确定性记录键，重复提交时直接返回既有记录
    operation_key = hashlib.sha256(f"{actor_user_id}:{idempotency_key}".encode()).hexdigest()
    key = RecordKey(str(uuid5(NAMESPACE_URL, f"ups-core:manual:{operation_key}")))
    existing = ctx.data.repository("ActionExecution").get(key=key)
    if existing is not None:
        if _mapping(existing.fields["payload_json"]).get("fingerprint") != fingerprint:
            raise UpsConflictError("幂等键已绑定其他控制指令")
        return _response(existing)
    if ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id)) is None:
        raise UpsNotFoundError(ups_id)
    caps = ctx.data.repository("UpsCapability").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
    supported = caps[0].fields.get("instcmds_json", []) if caps else []
    supported = json.loads(supported) if isinstance(supported, str) else supported
    # 电池测试与校准类指令有专用入口，不允许从通用控制通道执行
    if command.command not in supported or command.command.startswith(("test.battery.", "calibrate.")):
        raise UpsActionNotSupportedError("请使用设备支持的控制指令或安全自检入口")
    if ctx.auth.has_two_factor(actor_user_id) and (not command.otp_code or not ctx.auth.verify_two_factor(actor_user_id, command.otp_code, purpose="operation", method=command.otp_method)):
        raise UpsActionNotSupportedError("请输入有效的二次验证码")
    # 蜂鸣器类低风险指令免审批，其余供电控制指令必须走业务审批
    approval = {}
    if not command.command.startswith("beeper."):
        decision = ctx.business_approval.request(
            BusinessApprovalRequest(
                kind="power_control",
                operation="ups.power_control",
                resource_id=ups_id,
                requester_user_id=actor_user_id,
                reason="UPS 供电控制审批",
                idempotency_token=f"command:{operation_key}",
                pending_context={**payload, "action_id": str(key.id)},
                risk="high",
            )
        )
        approval = {"approval_id": decision.approval_id, "approval_fingerprint": fingerprint}
    try:
        action = ctx.data.repository("ActionExecution").create(CreateRecord({"ups_id": ups_id, "action_kind": "manual_command", "actor_user_id": actor_user_id, "state": "pending" if approval else "scheduled", "payload_json": {**payload, "fingerprint": fingerprint, "idempotency_key": idempotency_key}, "result_json": approval}), idempotency_key="manual:" + operation_key, key=key)
    except PluginConflictError:
        action = ctx.data.repository("ActionExecution").get(key=key)
        if action is None or _mapping(action.fields["payload_json"]).get("fingerprint") != fingerprint:
            raise UpsConflictError("幂等键已绑定其他控制指令")
    ctx.workers.enqueue("default", COMMAND_TASK, {"action_id": str(action.key.id)}, idempotency_key=f"command:{action.key.id}:{action.version}")
    return _response(action)


def sweep_commands(ctx):
    """扫描未终结的手动控制指令并重新驱动执行，防止任务悬挂。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值；扫描到的指令逐条交给 execute_command_worker 推进。
    """
    page = 1
    actions = []
    while True:
        result = ctx.data.repository("ActionExecution").list(DataQuery(filters=(DataFilter("action_kind", "eq", "manual_command"), DataFilter("state", "in", ["pending", "scheduled", "running"])), page=page, page_size=100))
        actions.extend(result.records)
        if page * 100 >= result.total:
            break
        page += 1
    for action in actions:
        execute_command_worker(ctx, {"action_id": str(action.key.id)})


def execute_command_worker(ctx, payload):
    """执行一条手动控制指令任务，覆盖审批等待、下发、轮询确认与超时判定。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，必须仅含 action_id。

    Returns:
        执行结果字典，含 executed 标记与可选的 state；未执行时 executed 为 False。

    Raises:
        ValueError: worker 载荷结构非法。
    """
    from ..serializers import validate_run_id_param
    if type(payload) is not dict or set(payload) != {"action_id"}:
        raise ValueError("控制任务参数非法")
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(validate_run_id_param(payload["action_id"])))
    if action is None or action.fields["action_kind"] != "manual_command":
        return {"executed": False}
    result = _mapping(action.fields["result_json"])
    # running 状态：向驱动 Hook 查询执行确认，超过截止时间则判定未确认失败
    if action.fields["state"] == "running":
        if result.get("request_id"):
            try:
                replies = invoke_hook(ctx, "ups.driver.command_status", ups_id=str(action.fields["ups_id"]), request_id=result["request_id"])
                for reply in replies or ():
                    if isinstance(reply, dict) and reply.get("confirmed") is True and reply.get("state") in {"succeeded", "failed"}:
                        state = reply["state"]
                        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": state, "error_message": "" if state == "succeeded" else "command_execution_failed"}), expected_version=action.version)
                        _report_approval_result(result, state, action.key.id)
                        return {"executed": False, "state": state}
            except Exception:
                pass
        updated_at = action.fields.get("updated_at") or action.fields.get("created_at")
        if isinstance(updated_at, str):
            updated_at = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        fallback = updated_at.timestamp() + COMMAND_TIMEOUT_SECONDS if isinstance(updated_at, datetime) else 0
        if time.time() >= float(result.get("deadline", fallback)):
            try:
                ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "command_execution_unconfirmed"}), expected_version=action.version)
            except PluginConflictError:
                pass
            _report_approval_result(result, "failed", action.key.id)
        return {"executed": False}
    if action.fields["state"] not in {"pending", "scheduled"}:
        return {"executed": False}
    data = _mapping(action.fields["payload_json"])
    # 载荷指纹与审批范围必须一致，防止审批通过后被篡改执行内容
    fingerprint = _fingerprint({key: data[key] for key in ("ups_id", "command", "params", "actor_user_id")})
    if data.get("fingerprint") != fingerprint or action.fields["state"] == "pending" and result.get("approval_fingerprint") != fingerprint:
        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "approval_scope_changed"}), expected_version=action.version)
        _report_approval_result(result, "failed", action.key.id)
        return {"executed": False}
    if not ctx.permissions.check(int(data["actor_user_id"]), PERM_CONTROL):
        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "permission_revoked"}), expected_version=action.version)
        _report_approval_result(result, "failed", action.key.id)
        return {"executed": False}
    if action.fields["state"] == "pending":
        decision = ctx.business_approval.status(result["approval_id"])
        if decision.status != "approved":
            if decision.status in {"rejected", "denied", "expired", "cancelled"}:
                ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "failed", "error_message": "approval_rejected"}), expected_version=action.version)
                _report_approval_result(result, "failed", action.key.id)
            return {"executed": False}
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "running", "result_json": {**result, "deadline": time.time() + COMMAND_TIMEOUT_SECONDS}}), expected_version=action.version)
    except PluginConflictError:
        return {"executed": False}
    try:
        result = execute_ups_instcmd(ctx, actor_user_id=int(data["actor_user_id"]), ups_id=data["ups_id"], cmd_input=InstcmdInput(data["command"], data["params"]), idempotency_key=f"manual:{action.key.id}")
        state = "succeeded" if result["accepted"] else "failed"
        # DISPATCHED 表示仅受理，需继续等待驱动确认实际执行结果
        if result["accepted"] and result.get("responseCode") == "DISPATCHED":
            result = {**result, "request_id": result.get("message", "")}
            state = "running"
    except Exception:
        result, state = {"error_code": "command_execution_unconfirmed"}, "failed"
    try:
        ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": state, "error_message": str(result.get("error_code", "command_execution_failed")) if state == "failed" else "", "result_json": {**_mapping(action.fields["result_json"]), **result}}), expected_version=action.version)
    except PluginConflictError:
        return {"executed": False}
    if state in {"succeeded", "failed"}:
        _report_approval_result(result, state, action.key.id)
    return {"executed": True, "state": state}
