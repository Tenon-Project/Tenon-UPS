"""UPS 手动命令测试：审批前置、幂等去重、OTP 校验、乐观锁抢占与节点回执收敛。"""

from uuid import uuid4

import pytest

from src.plugin_sdk.data import CreateRecord, DataQuery, RecordKey, UpdateRecord
from src.plugin_sdk.errors import PluginPermissionError
from src.tests.plugin_modules import load_plugin_module

service = load_plugin_module("ups-core", "services/command_service")


def setup_command(ctx):
    """创建一台带常用 instcmd 能力声明的 UPS 设备。

    Args:
        ctx: 插件请求上下文。

    Returns:
        新建设备的 ID 字符串。
    """
    ups = ctx.data.repository("UpsDevice").create(CreateRecord({"name": "Command UPS"}), idempotency_key="command-ups")
    ctx.data.repository("UpsCapability").create(CreateRecord({"ups_id": str(ups.key.id), "instcmds_json": ["load.off", "load.on", "beeper.disable", "test.battery.start.quick"]}), idempotency_key="command-caps")
    return str(ups.key.id)


def request(ctx, uid, name="load.off", *, actor=1, key="operation-1", params=None, otp=""):
    """发起一次 UPS 命令请求。

    Args:
        ctx: 插件请求上下文。
        uid: 目标设备 ID。
        name: instcmd 命令名。
        actor: 发起人用户 ID。
        key: 幂等键。
        params: 命令参数，缺省为空字典。
        otp: 一次性口令。

    Returns:
        命令请求的响应字典。
    """
    return service.request_command(ctx, actor_user_id=actor, ups_id=uid, command=service.InstcmdInput(name, params or {}, otp_code=otp), idempotency_key=key)


def action(ctx, response):
    """按响应中的执行标识取出对应的 ActionExecution 记录。

    Args:
        ctx: 插件请求上下文。
        response: 命令请求响应字典。

    Returns:
        ActionExecution 记录对象。
    """
    return ctx.data.repository("ActionExecution").get(key=RecordKey(response["executionId"]))


def test_approval_precedes_execution_and_replays_return_same_operation(ups_host, monkeypatch):
    """校验审批未通过前不执行命令，批准后放行，且重放请求返回同一操作与审批。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    calls = []
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **kw: calls.append(kw) or {"accepted": True})
    first = request(ctx, uid)
    assert request(ctx, uid) == first
    assert len(host.gateway.approvals) == 1
    payload = {"action_id": first["executionId"]}
    assert service.execute_command_worker(ctx, payload)["executed"] is False
    assert not calls
    host.gateway.approvals[first["approvalId"]]["status"] = "approved"
    assert service.execute_command_worker(ctx, payload) == {"executed": True, "state": "succeeded"}
    assert service.execute_command_worker(ctx, payload)["executed"] is False
    replay = request(ctx, uid)
    assert replay["executionId"] == first["executionId"]
    assert replay["approvalId"] == first["approvalId"]
    assert replay["state"] == "succeeded"
    assert len(calls) == 1


@pytest.mark.parametrize("status", ["rejected", "denied", "expired", "cancelled"])
def test_negative_approval_never_dispatches(ups_host, monkeypatch, status):
    """校验审批被拒、否决、过期或取消时命令一律不派发并标记为失败。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx))
    host.gateway.approvals[response["approvalId"]]["status"] = status
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **_kw: pytest.fail("unapproved command dispatched"))
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["state"] == "failed"
    assert action(ctx, response).fields["error_message"] == "approval_rejected"


def test_permission_revocation_after_approval_blocks_dispatch(ups_host, monkeypatch):
    """校验审批通过后权限被撤销时，sweep 阻断派发并记录 permission_revoked。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx))
    host.gateway.approvals[response["approvalId"]]["status"] = "approved"
    monkeypatch.setattr(type(ctx.permissions), "check", lambda *_a, **_kw: False)
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **_kw: pytest.fail("revoked command dispatched"))
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["error_message"] == "permission_revoked"


def test_request_requires_control_and_approval_capability(ups_host, monkeypatch):
    """校验缺少控制权限或审批能力时请求被拒，且不产生执行记录与队列任务。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    with monkeypatch.context() as denied:
        denied.setattr(type(ctx.permissions), "check", lambda *_a, **_kw: False)
        with pytest.raises(PluginPermissionError):
            request(ctx, uid)
    monkeypatch.setattr(type(ctx.business_approval), "request", lambda *_a, **_kw: (_ for _ in ()).throw(PluginPermissionError("approval capability denied")))
    with pytest.raises(PluginPermissionError):
        request(ctx, uid)
    assert ctx.data.repository("ActionExecution").list(DataQuery()).total == 0
    assert not host.gateway.tasks


def test_same_key_cannot_change_target_command_or_parameters(ups_host):
    """校验同一幂等键不得改变目标设备、命令名或参数，否则报冲突。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    request(ctx, uid, params={"delay": 10})
    for target, name, params in [(uid, "load.on", {"delay": 10}), (uid, "load.off", {"delay": 20}), (str(uuid4()), "load.off", {"delay": 10})]:
        with pytest.raises(service.UpsConflictError):
            request(ctx, target, name, params=params)
    assert len(host.gateway.approvals) == 1
    assert ctx.data.repository("ActionExecution").list(DataQuery()).total == 1


def test_identical_keys_from_different_actors_have_separate_approvals(ups_host, monkeypatch):
    """校验不同发起人使用相同幂等键时生成互相独立的执行与审批。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    monkeypatch.setattr(type(ctx.auth), "has_two_factor", lambda *_a: False)
    first = request(ctx, uid, actor=1)
    second = request(ctx, uid, actor=2)
    assert first["executionId"] != second["executionId"]
    assert first["approvalId"] != second["approvalId"]
    approvals = tuple(host.gateway.approvals.values())
    assert approvals[0]["idempotency_key"] != approvals[1]["idempotency_key"]


def test_otp_is_verified_once_and_never_persisted_or_dispatched(ups_host, monkeypatch):
    """校验 OTP 错误即拒、正确后不再重复索要，且口令不落库不入审批与派发参数。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    verifications, calls = [], []
    monkeypatch.setattr(type(ctx.auth), "has_two_factor", lambda *_a: True)
    monkeypatch.setattr(type(ctx.auth), "verify_two_factor", lambda _self, user, code, **kw: verifications.append(code) or code == "728391")
    with pytest.raises(service.UpsActionNotSupportedError):
        request(ctx, uid, otp="bad-otp")
    assert not host.gateway.approvals
    first = request(ctx, uid, otp="728391")
    assert request(ctx, uid) == first
    assert verifications == ["bad-otp", "728391"]
    host.gateway.approvals[first["approvalId"]]["status"] = "approved"
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **kw: calls.append(kw) or {"accepted": True})
    service.sweep_commands(ctx)
    stored = repr(ctx.data.repository("ActionExecution").list(DataQuery()).records)
    assert "728391" not in stored + repr(host.gateway.approvals) + repr(host.gateway.tasks) + repr(calls)
    assert calls[0]["cmd_input"].otp_code == ""


def test_interleaved_workers_claim_once(ups_host, monkeypatch):
    """校验两个 worker 交错执行时靠乐观锁只有一个抢到执行权。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx), "beeper.disable")
    calls = []
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **kw: calls.append(kw) or {"accepted": True})
    repository_type = type(ctx.data.repository("ActionExecution"))
    update = repository_type.update
    competing = {"started": False}

    def interleave(repository, key, record, **kw):
        """在状态改为 running 的同一刻插入竞争 worker，模拟并发抢占。

        Args:
            repository: 仓储实例。
            key: 记录主键。
            record: 待写入记录。
            **kw: 传给真实 update 的附加参数。

        Returns:
            真实 update 的返回值。
        """
        if key.id == response["executionId"] and record.changes.get("state") == "running" and not competing["started"]:
            competing["started"] = True
            service.execute_command_worker(ctx, {"action_id": response["executionId"]})
        return update(repository, key, record, **kw)

    monkeypatch.setattr(repository_type, "update", interleave)
    assert service.execute_command_worker(ctx, {"action_id": response["executionId"]})["executed"] is False
    assert len(calls) == 1
    assert action(ctx, response).fields["state"] == "succeeded"


def test_crashed_running_command_times_out_without_resending(ups_host, monkeypatch):
    """校验 worker 崩溃后 running 命令不重发，超时才判失败且后续请求复用该失败态。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx), "beeper.disable")
    monkeypatch.setattr(service.time, "time", lambda: 1000)
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **_kw: (_ for _ in ()).throw(SystemExit("worker crash")))
    with pytest.raises(SystemExit):
        service.execute_command_worker(ctx, {"action_id": response["executionId"]})
    assert action(ctx, response).fields["state"] == "running"
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **_kw: pytest.fail("crashed command resent"))
    monkeypatch.setattr(service.time, "time", lambda: 1179)
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["state"] == "running"
    monkeypatch.setattr(service.time, "time", lambda: 1180)
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["state"] == "failed"
    assert action(ctx, response).fields["error_message"] == "command_execution_unconfirmed"
    assert request(ctx, action(ctx, response).fields["ups_id"], "beeper.disable")["state"] == "failed"


def test_changed_approved_payload_fails_closed(ups_host, monkeypatch):
    """校验已审批载荷被篡改时失败关闭，记录 approval_scope_changed。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx))
    host.gateway.approvals[response["approvalId"]]["status"] = "approved"
    row = action(ctx, response)
    payload = dict(row.fields["payload_json"], command="load.on")
    ctx.data.repository("ActionExecution").update(row.key, UpdateRecord({"payload_json": payload}), expected_version=row.version)
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **_kw: pytest.fail("changed payload dispatched"))
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["error_message"] == "approval_scope_changed"


@pytest.mark.parametrize("reported", ["succeeded", "failed"])
def test_node_dispatch_waits_for_scoped_receipt_without_resending(ups_host, monkeypatch, reported):
    """校验节点派发后保持 running 等待定向回执，回执到达才收敛且不重复派发。"""
    host, ctx = ups_host
    uid = setup_command(ctx)
    response = request(ctx, uid, "beeper.disable")
    calls, receipt_calls = [], []
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **kw: calls.append(kw) or {"accepted": True, "responseCode": "DISPATCHED", "message": "request-node-1"})
    payload = {"action_id": response["executionId"]}
    assert service.execute_command_worker(ctx, payload) == {"executed": True, "state": "running"}
    assert service.execute_command_worker(ctx, payload)["executed"] is False
    assert action(ctx, response).fields["state"] == "running"

    def receipt(**kw):
        """桩函数：记录回执查询参数并返回可配置的确认结果。

        Args:
            **kw: 回执查询的关键字参数。

        Returns:
            含 confirmed、state 与 ok 的回执字典。
        """
        receipt_calls.append(kw)
        return {"confirmed": True, "state": reported, "ok": reported == "succeeded"}

    ctx._hook_responses["ups.driver.command_status"] = [receipt]
    service.sweep_commands(ctx)
    assert receipt_calls == [{"ups_id": uid, "request_id": "request-node-1"}]
    assert action(ctx, response).fields["state"] == reported
    assert len(calls) == 1


def test_node_dispatch_never_treats_missing_receipt_as_success(ups_host, monkeypatch):
    """校验回执未被确认时不得视为成功，超时后判为失败。"""
    host, ctx = ups_host
    response = request(ctx, setup_command(ctx), "beeper.disable")
    monkeypatch.setattr(service.time, "time", lambda: 1000)
    monkeypatch.setattr(service, "execute_ups_instcmd", lambda *_a, **kw: {"accepted": True, "responseCode": "DISPATCHED", "message": "request-node-2"})
    service.execute_command_worker(ctx, {"action_id": response["executionId"]})
    ctx._hook_responses["ups.driver.command_status"] = [{"confirmed": False, "state": "succeeded", "ok": True}]
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["state"] == "running"
    monkeypatch.setattr(service.time, "time", lambda: 1180)
    service.sweep_commands(ctx)
    assert action(ctx, response).fields["state"] == "failed"


@pytest.mark.parametrize("payload", [{}, {"action_id": str(uuid4()), "actor_user_id": 1}, {"action_id": "invalid"}])
def test_worker_rejects_untyped_and_unknown_payload_fields(ups_host, payload):
    """校验 worker 拒绝缺字段、缺 action_id 或含未知字段的载荷。"""
    with pytest.raises(ValueError):
        service.execute_command_worker(ups_host[1], payload)
