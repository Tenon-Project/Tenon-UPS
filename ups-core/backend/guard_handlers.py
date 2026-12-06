"""UPS 控制与保护动作的 Guard 执行器。

审批通过后由 Guard outbox 调用：手动控制直接推进命令 worker，保护动作把
待执行动作置为 scheduled 交给策略引擎。长任务返回 accepted，最终状态由
worker / 策略引擎通过 ``guard.report_result`` 回报。
"""
from __future__ import annotations

from collections.abc import Mapping

from src.plugin_sdk import guard
from src.plugin_sdk.runtime import get_context

from .services.command_service import execute_command_worker


def _context(ctx: guard.ExecuteContext) -> dict[str, object]:
    """读取原始业务上下文。"""
    value = ctx.payload.get("context")
    return dict(value) if isinstance(value, Mapping) else {}


def _failed(error: str, exc: Exception | None = None) -> guard.ExecuteResult:
    """构造失败结果。"""
    detail: dict[str, object] = {"error": error}
    if exc is not None:
        detail["message"] = str(exc)[:500]
    return guard.ExecuteResult(ok=False, status="failed", detail=detail)


@guard.summary("power_control")
def _summary_power_control(payload: Mapping[str, object]) -> str:
    """摘要。"""
    return f"UPS 供电控制：{payload.get('resource_id')}"


@guard.executor("power_control")
def _execute_power_control(ctx: guard.ExecuteContext) -> guard.ExecuteResult:
    """推进手动控制命令；最终结果由命令 worker 回报。"""
    try:
        action_id = str(_context(ctx).get("action_id") or "")
        if not action_id:
            return _failed("action_id_missing")
        result = execute_command_worker(get_context(), {"action_id": action_id})
    except Exception as exc:
        return _failed("power_control_failed", exc)
    if result.get("state") in {"succeeded", "failed"}:
        return guard.ExecuteResult(
            ok=result.get("state") == "succeeded",
            status="succeeded" if result.get("state") == "succeeded" else "failed",
            detail=dict(result),
        )
    if result.get("executed") is True:
        return guard.ExecuteResult(
            ok=True,
            accepted=True,
            status="accepted",
            detail=dict(result),
        )
    return guard.ExecuteResult(
        ok=True,
        accepted=True,
        status="accepted",
        detail={**dict(result), "note": "action_pending"},
    )


@guard.summary("protection_action")
def _summary_protection_action(payload: Mapping[str, object]) -> str:
    """摘要。"""
    return f"UPS 保护动作：{payload.get('resource_id')}"


@guard.executor("protection_action")
def _execute_protection_action(ctx: guard.ExecuteContext) -> guard.ExecuteResult:
    """把待审批动作置为 scheduled，等待策略引擎执行并回报。"""
    try:
        from src.plugin_sdk.data import RecordKey, UpdateRecord

        context = _context(ctx)
        action_id = str(context.get("action_id") or "")
        if not action_id:
            return _failed("action_id_missing")
        repository = get_context().data.repository("ActionExecution")
        action = repository.get(key=RecordKey(action_id))
        if action is None:
            return _failed("action_not_found")
        state = str(action.fields.get("state") or "")
        if state == "pending":
            repository.update(
                action.key,
                UpdateRecord({"state": "scheduled"}),
                expected_version=action.version,
            )
            state = "scheduled"
    except Exception as exc:
        return _failed("protection_action_failed", exc)
    if state in {"scheduled", "queued", "running", "succeeded"}:
        return guard.ExecuteResult(
            ok=True,
            accepted=state in {"scheduled", "queued", "running"},
            status="accepted" if state in {"scheduled", "queued", "running"} else "succeeded",
            detail={"action_id": action_id, "state": state},
        )
    return _failed(f"action_state_{state or 'unknown'}")
