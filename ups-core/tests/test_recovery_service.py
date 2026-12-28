"""节点掉电恢复测试：稳定性等待、依赖复核、租约释放重试与显式版本化重试。"""

from datetime import datetime, timezone
from uuid import uuid4
import json

import pytest

from src.plugin_sdk.data import CreateRecord, DataQuery, RecordKey, UpdateRecord
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
recovery = load_plugin_module("ups-core", "services/recovery_service")
contracts = load_plugin_module("ups-core", "contracts/recovery")
device_service = load_plugin_module("ups-core", "services/device_service")


def setup_recovery(host, ctx):
    """搭建可恢复场景：设备在线、WoL 参数齐备、存在电源馈线与已关机记录。

    Args:
        host: FakeHost 测试宿主。
        ctx: 插件请求上下文。

    Returns:
        新建设备的 ID 字符串。
    """
    device = routes.route_devices_create(ctx, host.request("POST", "/devices", data={"name": "Recovery UPS", "connection": {"access_mode": "host", "driver": "dummy-ups", "port": "auto", "poll_interval": 60}}))["data"]
    uid = str(device["id"])
    params = {"mac_address": "10:20:30:40:50:60", "subnet_cidr": "192.168.10.0/24", "interface_ip": "192.168.10.2", "min_battery_charge": 90}
    request = {"min_supplies": 1, "recovery_method": "wol", "recovery_params": params}
    response = routes.route_node_requirements_upsert(ctx, host.request("PUT", "/requirements", data=request), "node-11111111")
    assert response["http_status"] == 200, response
    row = ctx.data.repository("UpsDevice").get(key=RecordKey(uid))
    ctx.data.repository("UpsDevice").update(row.key, UpdateRecord({"raw_status": "OL", "battery_charge": 100, "last_seen_at": datetime.now(timezone.utc)}), expected_version=row.version)
    connection = ctx.data.repository("UpsConnection").list(DataQuery()).records[0]
    ctx.data.repository("UpsConnection").update(connection.key, UpdateRecord({"state": "connected"}), expected_version=connection.version)
    ctx.data.repository("PowerFeed").create(CreateRecord({"ups_id": uid, "node_uuid": "node-11111111", "psu_slot": "psu1", "enabled": True}), idempotency_key="recovery-feed")
    ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(uuid4()), "ups_id": uid, "node_uuid": "node-11111111", "action_kind": "shutdown_node", "state": "succeeded"}), idempotency_key="shutdown")
    return uid


def test_recovery_waits_for_stable_power_and_online_confirmation(ups_host, monkeypatch):
    """校验恢复需等市电稳定后才入队，WoL 只发一次，节点上线后才判成功。"""
    host, ctx = ups_host
    setup_recovery(host, ctx)
    start = datetime.now(timezone.utc).timestamp()
    now = {"value": start}
    online = {"value": False}
    monkeypatch.setattr(recovery.time, "time", lambda: now["value"])
    monkeypatch.setattr(recovery, "_online", lambda _ctx, node: online["value"])
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(start, timezone.utc)) == 0
    now["value"] += 31
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(now["value"], timezone.utc)) == 1
    job = next(item for item in host.gateway.tasks.values() if item["task_type"] == recovery.RECOVERY_TASK)
    calls = []
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: calls.append(request) or {"ok": True})
    assert recovery.recover_node_worker(ctx, job["payload"])["executed"] is True
    assert recovery.recover_node_worker(ctx, job["payload"])["executed"] is False
    assert len(calls) == 1
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(now["value"], timezone.utc))
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(job["payload"]["action_id"]))
    assert action.fields["state"] == "running"
    online["value"] = True
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(now["value"], timezone.utc))
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["state"] == "succeeded"


def test_completed_drain_releases_after_stable_power_and_online_without_recovery_action(ups_host, monkeypatch):
    """校验已完成的排空运行在电源稳定且节点上线后释放租约，且不触发新的恢复动作。"""
    from src.plugin_sdk.system.node_maintenance import NodeMaintenanceMode
    host, ctx = ups_host
    uid = setup_recovery(host, ctx)
    clock = {"now": datetime.now(timezone.utc).timestamp()}
    monkeypatch.setattr(recovery.time, "time", lambda: clock["now"])
    monkeypatch.setattr(recovery, "_online", lambda _ctx, _node: True)
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": uid, "state": "completed"}), idempotency_key="completed-drain-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-11111111", "action_kind": "stop_tasks", "state": "succeeded", "result_json": {"maintenance_key": "completed-drain"}}), idempotency_key="completed-drain-action")
    other = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-22222222", "action_kind": "stop_tasks", "state": "succeeded", "result_json": {"maintenance_key": "other-drain"}}), idempotency_key="other-drain-action")
    calls = []
    monkeypatch.setattr(type(ctx.node_maintenance), "background", lambda _self, request: calls.append(request) or NodeMaintenanceMode("window", request.node_id, status="completed"))
    recovery.sweep_workload_lease_cleanup(ctx)
    assert calls == []
    clock["now"] += 31
    recovery.sweep_workload_lease_cleanup(ctx)
    assert len(calls) == 1
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["result_json"]["lease_released"] is True
    assert not ctx.data.repository("ActionExecution").get(key=other.key).fields["result_json"].get("lease_released")


@pytest.mark.parametrize("field,value", [("broadcast_address", "192.168.20.255"), ("interface_ip", "192.168.20.2"), ("subnet_cidr", "0.0.0.0/0"), ("password", "forbidden")])
def test_wol_configuration_rejects_cross_subnet_and_plain_credentials(field, value):
    """校验 WoL 配置拒绝跨子网地址与明文口令等禁用字段。"""
    params = {"mac_address": "10:20:30:40:50:60", "subnet_cidr": "192.168.10.0/24", "interface_ip": "192.168.10.2", field: value}
    with pytest.raises(ValueError):
        contracts.parse_recovery_settings("wol", params)


def test_low_battery_blocks_recovery_and_api_never_returns_password(ups_host, monkeypatch):
    """校验低电量阻断恢复入队，且接口只回显凭据存在标志而不返回口令。"""
    host, ctx = ups_host
    uid = setup_recovery(host, ctx)
    record = ctx.data.repository("UpsDevice").get(key=RecordKey(uid))
    ctx.data.repository("UpsDevice").update(record.key, UpdateRecord({"battery_charge": 50}), expected_version=record.version)
    now = datetime.now(timezone.utc)
    assert recovery.sweep_recovery(ctx, now=now) == 0
    assert not any(item["task_type"] == recovery.RECOVERY_TASK for item in host.gateway.tasks.values())
    request = {"min_supplies": 1, "recovery_method": "ipmi", "recovery_params": {"bmc_host": "192.168.10.8", "username": "operator"}, "recovery_password": "private-bmc-password"}
    result = routes.route_node_requirements_upsert(ctx, host.request("PUT", "/requirements", data=request), "node-11111111")
    assert result["http_status"] == 200
    public = recovery.list_recovery(ctx)
    assert "private-bmc-password" not in repr(public)
    assert "credential_key" not in public["requirements"][0]["recovery_params"]
    assert public["requirements"][0]["has_credentials"] is True


def scheduled_recovery(host, ctx, monkeypatch):
    """推进到已排程状态：桩化时钟与离线判定，返回时钟、动作记录与派发载荷。

    Args:
        host: FakeHost 测试宿主。
        ctx: 插件请求上下文。
        monkeypatch: pytest 补丁夹具。

    Returns:
        三元组 `(clock, action_record, payload)`。
    """
    setup_recovery(host, ctx)
    clock = {"value": datetime.now(timezone.utc).timestamp()}
    monkeypatch.setattr(recovery.time, "time", lambda: clock["value"])
    monkeypatch.setattr(recovery, "_online", lambda _ctx, node: False)
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
    clock["value"] += 31
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc)) == 1
    action = next(recovery.records(ctx, "ActionExecution", (recovery.DataFilter("action_kind", "eq", "recover_node"),)))
    return clock, action, {"action_id": str(action.key.id)}


def test_recovery_consumes_serialized_repository_json(ups_host, monkeypatch):
    """校验恢复流程能消费被序列化为 JSON 字符串的仓储字段而非只认对象。"""
    host, ctx = ups_host
    _clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    requirement = next(recovery.records(ctx, "NodePowerRequirement"))
    ctx.data.repository("NodePowerRequirement").update(requirement.key, UpdateRecord({"depends_on_json": "[]"}), expected_version=requirement.version)
    data = dict(action.fields["payload_json"])
    data["requirement_version"] = requirement.version + 1
    ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"payload_json": json.dumps(data), "result_json": json.dumps(dict(action.fields["result_json"]))}), expected_version=action.version)
    calls = []
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: calls.append(request) or {"ok": True})
    assert recovery.list_recovery(ctx)["requirements"][0]["depends_on"] == []
    assert recovery.recover_node_worker(ctx, payload)["executed"] is True
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    assert len(calls) == 1


def test_online_cleanup_is_retried_after_transient_failure(ups_host, monkeypatch):
    """校验租约释放遇到临时故障时不阻断成功判定，并在后续 sweep 中重试至完成。"""
    host, ctx = ups_host
    clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: {"ok": True})
    recovery.recover_node_worker(ctx, payload)
    monkeypatch.setattr(recovery, "_online", lambda _ctx, node: True)
    attempts = []

    def release(_ctx, run_id, node):
        """桩函数：首次调用抛异常模拟临时故障，后续调用成功。

        Args:
            _ctx: 插件请求上下文。
            run_id: 保护运行标识。
            node: 节点标识。

        Raises:
            RuntimeError: 首次调用时抛出，模拟维护接口临时不可用。
        """
        attempts.append((run_id, node))
        if len(attempts) == 1:
            raise RuntimeError("temporary maintenance failure")

    monkeypatch.setattr(recovery, "release_workload_leases", release)
    now = datetime.fromtimestamp(clock["value"], timezone.utc)
    recovery.sweep_recovery(ctx, now=now)
    first = ctx.data.repository("ActionExecution").get(key=action.key)
    assert first.fields["state"] == "succeeded"
    assert not first.fields["result_json"].get("leases_released")
    recovery.sweep_recovery(ctx, now=now)
    recovery.sweep_recovery(ctx, now=now)
    assert len(attempts) == 2
    assert attempts[-1][1] == "node-11111111"
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["result_json"]["leases_released"] is True


@pytest.mark.parametrize("already_dispatched", [False, True])
def test_configuration_change_cancels_unsent_but_keeps_sent_receipt_tracking(ups_host, monkeypatch, already_dispatched):
    """校验恢复配置变更后，未派发的动作被取消，已派发的仍跟踪回执至成功。"""
    host, ctx = ups_host
    clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    calls = []
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: calls.append(request) or {"ok": True})
    if already_dispatched:
        assert recovery.recover_node_worker(ctx, payload)["executed"] is True
    requirement = ctx.data.repository("NodePowerRequirement").list(DataQuery()).records[0]
    ctx.data.repository("NodePowerRequirement").update(requirement.key, UpdateRecord({"recovery_method": "none"}), expected_version=requirement.version)
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    current = ctx.data.repository("ActionExecution").get(key=action.key)
    assert current.fields["state"] == ("running" if already_dispatched else "cancelled")
    if already_dispatched:
        monkeypatch.setattr(recovery, "_online", lambda _ctx, node: True)
        recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
        assert ctx.data.repository("ActionExecution").get(key=action.key).fields["state"] == "succeeded"
    assert len(calls) == int(already_dispatched)


def test_dispatch_rechecks_dependencies_and_requires_new_stability_after_power_loss(ups_host, monkeypatch):
    """校验派发前复核依赖节点，新增依赖后需重新积累稳定性窗口才允许恢复。"""
    host, ctx = ups_host
    clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    calls = []
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: calls.append(request) or {"ok": True})
    monkeypatch.setattr(recovery, "_ready", lambda *_args, **_kwargs: False)
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    monkeypatch.setattr(recovery, "_ready", lambda *_args, **_kwargs: True)
    now = datetime.fromtimestamp(clock["value"], timezone.utc)
    assert recovery.sweep_recovery(ctx, now=now) == 0
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    requirement = ctx.data.repository("NodePowerRequirement").list(DataQuery()).records[0]
    requirement = ctx.data.repository("NodePowerRequirement").update(requirement.key, UpdateRecord({"depends_on_json": ["node-22222222"]}), expected_version=requirement.version)
    current = ctx.data.repository("ActionExecution").get(key=action.key)
    data = dict(current.fields["payload_json"], requirement_version=requirement.version)
    ctx.data.repository("ActionExecution").update(current.key, UpdateRecord({"payload_json": data, "result_json": {"ol_since": clock["value"]}}), expected_version=current.version)
    clock["value"] += 31
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc)) == 0
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    assert not calls
    monkeypatch.setattr(recovery, "_online", lambda _ctx, node: node == "node-22222222")
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
    clock["value"] += 31
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc)) == 1
    assert recovery.recover_node_worker(ctx, payload)["executed"] is True
    assert len(calls) == 1


def test_timeout_does_not_resend_without_versioned_explicit_retry(ups_host, monkeypatch):
    """校验超时不自动重发，只有携带正确版本号的显式重试才重置计数并再次派发。"""
    host, ctx = ups_host
    clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    calls = []
    monkeypatch.setattr(type(ctx.host_process), "send_wol", lambda _self, request: calls.append(request) or {"ok": True})
    recovery.recover_node_worker(ctx, payload)
    clock["value"] += 301
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
    current = ctx.data.repository("ActionExecution").get(key=action.key)
    assert current.fields["state"] == "failed"
    assert current.fields["error_message"] == "recovery_timeout"
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    with pytest.raises(device_service.UpsConflictError, match="版本"):
        recovery.retry_recovery(ctx, str(action.key.id), current.version - 1, 1)
    retry = recovery.retry_recovery(ctx, str(action.key.id), current.version, 1)
    assert retry["state"] == "scheduled"
    current = ctx.data.repository("ActionExecution").get(key=action.key)
    assert current.fields["payload_json"]["attempt"] == 1
    assert current.fields["result_json"] == {}
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    assert len(calls) == 1
    device = ctx.data.repository("UpsDevice").list(DataQuery()).records[0]
    ctx.data.repository("UpsDevice").update(device.key, UpdateRecord({"last_seen_at": datetime.fromtimestamp(clock["value"], timezone.utc)}), expected_version=device.version)
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc)) == 0
    clock["value"] += 31
    assert recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc)) == 1
    assert recovery.recover_node_worker(ctx, payload)["executed"] is True
    assert len(calls) == 2


def test_dispatch_exception_is_persisted_and_not_automatically_repeated(ups_host, monkeypatch):
    """校验派发异常被持久化为失败且不自动重试，原始异常细节不外泄。"""
    host, ctx = ups_host
    clock, action, payload = scheduled_recovery(host, ctx, monkeypatch)
    calls = []

    def fail(_self, request):
        """桩函数：记录请求后抛出含内部网络细节的异常。

        Args:
            _self: 被调用的宿主进程适配器。
            request: WoL 发送请求对象。

        Raises:
            RuntimeError: 固定抛出，异常信息带内部细节用于脱敏断言。
        """
        calls.append(request)
        raise RuntimeError("private network detail")

    monkeypatch.setattr(type(ctx.host_process), "send_wol", fail)
    assert recovery.recover_node_worker(ctx, payload) == {"executed": False, "state": "failed"}
    recovery.sweep_recovery(ctx, now=datetime.fromtimestamp(clock["value"], timezone.utc))
    assert recovery.recover_node_worker(ctx, payload)["executed"] is False
    current = ctx.data.repository("ActionExecution").get(key=action.key)
    assert current.fields["error_message"] == "recovery_dispatch_failed"
    assert "private network detail" not in repr(recovery.list_recovery(ctx))
    assert len(calls) == 1


@pytest.mark.parametrize("method,params", [("unrecognized", {}), ("wol", {"mac_address": "10:20:30:40:50:60", "subnet_cidr": "127.0.0.0/8", "interface_ip": "127.0.0.2"}), ("ipmi", {"bmc_host": "::ffff:127.0.0.1", "username": "operator"}), ("ipmi", {"bmc_host": "192.0.0.192", "username": "operator"})])
def test_recovery_rejects_unknown_method_and_non_management_network(method, params):
    """校验未识别的恢复方式与指向回环、链路本地等非管理网的地址被拒绝。"""
    with pytest.raises(ValueError):
        contracts.parse_recovery_settings(method, params)
