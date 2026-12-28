"""UPS Guard 执行器的最终结果与状态推进测试。"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.plugin_sdk import guard


def _handlers():
    """在插件沙箱上下文中加载 guard_handlers 模块并返回。

    Returns:
        已加载的 guard_handlers 模块对象。
    """
    root = str(Path(__file__).resolve().parents[1])
    token = enter_plugin_context("ups-core", [], root, True)
    try:
        from backend import guard_handlers
    finally:
        exit_plugin_context(token)
    return guard_handlers


def _power_ctx(action_id: str = "action-1") -> guard.ExecuteContext:
    """构造 UPS 电源控制类 guard 执行上下文。

    Args:
        action_id: 待执行的动作标识，传空串用于模拟缺失场景。

    Returns:
        kind_id 为 `plugin:ups-core/power_control` 的执行上下文。
    """
    return guard.ExecuteContext(
        guard_id="guard-1",
        revision=1,
        kind_id="plugin:ups-core/power_control",
        payload={
            "operation": "ups.power_control",
            "resource_id": "ups-1",
            "context": {"action_id": action_id},
        },
        payload_hash="a" * 64,
        actor_user_id=1,
        approved_by=(1,),
        idempotency_key="guard-1:1",
    )


def _protection_ctx(action_id: str = "action-1") -> guard.ExecuteContext:
    """构造保护动作类 guard 执行上下文，操作者为系统账号（user_id=0）。

    Args:
        action_id: 待执行的保护动作标识。

    Returns:
        kind_id 为 `plugin:ups-core/protection_action` 的执行上下文。
    """
    return guard.ExecuteContext(
        guard_id="guard-2",
        revision=1,
        kind_id="plugin:ups-core/protection_action",
        payload={
            "operation": "ups.protection_action",
            "resource_id": "ups-1",
            "context": {"action_id": action_id},
        },
        payload_hash="b" * 64,
        actor_user_id=0,
        approved_by=(),
        idempotency_key="guard-2:1",
    )


def test_power_control_executor_keeps_long_running_command_accepted(monkeypatch):
    """命令仍在运行或已派发时返回 accepted，等待 worker 最终回报。"""
    handlers = _handlers()
    monkeypatch.setattr(handlers, "get_context", lambda: SimpleNamespace())
    monkeypatch.setattr(
        handlers,
        "execute_command_worker",
        lambda ctx, payload: {"executed": True, "state": "running"},
    )

    result = handlers._execute_power_control(_power_ctx())

    assert result.ok is True
    assert result.accepted is True
    assert result.status == "accepted"


def test_power_control_executor_reports_immediate_terminal_result(monkeypatch):
    """命令同步进入终态时直接返回成功/失败。"""
    handlers = _handlers()
    monkeypatch.setattr(handlers, "get_context", lambda: SimpleNamespace())
    monkeypatch.setattr(
        handlers,
        "execute_command_worker",
        lambda ctx, payload: {"executed": True, "state": "succeeded"},
    )

    result = handlers._execute_power_control(_power_ctx())

    assert result.ok is True
    assert result.accepted is False
    assert result.status == "succeeded"


def test_protection_action_executor_schedules_action(monkeypatch):
    """保护动作由 pending 推进到 scheduled，交给策略引擎执行。"""
    handlers = _handlers()
    updates: list[dict[str, object]] = []
    action = SimpleNamespace(
        fields={"state": "pending", "result_json": {"approval_id": "guard-2"}},
        version=3,
        key=SimpleNamespace(id="action-1"),
    )

    class Repository:
        """记录 update 调用的内存仓储桩，用于断言乐观锁版本号。"""

        def get(self, *, key):
            """按主键返回预置的保护动作记录。

            Args:
                key: 记录主键。

            Returns:
                预置的 action 桩对象。
            """
            return action

        def update(self, key, record, *, expected_version):
            """记录本次更新参数并按乐观锁校验版本。

            Args:
                key: 记录主键。
                record: 待写入的记录。
                expected_version: 期望的当前版本号。

            Returns:
                预置的 action 桩对象。
            """
            updates.append({"key": key, "record": record, "expected_version": expected_version})
            return action

    monkeypatch.setattr(
        handlers,
        "get_context",
        lambda: SimpleNamespace(data=SimpleNamespace(repository=lambda name: Repository())),
    )

    result = handlers._execute_protection_action(_protection_ctx())

    assert result.ok is True
    assert result.accepted is True
    assert updates and updates[0]["expected_version"] == 3


def test_power_control_executor_requires_action_id(monkeypatch):
    """缺少动作标识时失败关闭，不执行任何命令。"""
    handlers = _handlers()
    called: list[object] = []
    monkeypatch.setattr(handlers, "get_context", lambda: SimpleNamespace())
    monkeypatch.setattr(
        handlers,
        "execute_command_worker",
        lambda *args: called.append(args) or {"executed": True},
    )

    result = handlers._execute_power_control(_power_ctx(""))

    assert result.ok is False
    assert result.detail["error"] == "action_id_missing"
    assert called == []
