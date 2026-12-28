"""电池档案、自检安全预检、自检执行幂等与权限撤销后跳过调度的测试。"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from src.plugin_sdk.data import CreateRecord, DataQuery, RecordKey, UpdateRecord
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
health_routes = load_plugin_module("ups-core", "health_routes")
tests = load_plugin_module("ups-core", "services/testing_service")
serializers = load_plugin_module("ups-core", "serializers")


def ready_device(host, ctx):
    """创建一台状态就绪的 UPS 设备：市电在线、满电、连接正常且支持快速自检。

    Args:
        host: FakeHost 测试宿主，用于构造请求。
        ctx: 插件请求上下文。

    Returns:
        新建设备的 ID 字符串。
    """
    response = routes.route_devices_create(ctx, host.request("POST", "/devices", data={"name": "Battery UPS", "connection": {"access_mode": "host", "driver": "dummy-ups", "port": "auto", "poll_interval": 10}}))
    assert response["http_status"] == 201
    uid = str(response["data"]["id"])
    repo = ctx.data.repository("UpsDevice")
    device = repo.get(key=RecordKey(uid))
    repo.update(device.key, UpdateRecord({"raw_status": "OL", "battery_charge": 100.0, "ups_load": 20.0, "last_seen_at": datetime.now(timezone.utc)}), expected_version=device.version)
    conn = ctx.data.repository("UpsConnection").list(DataQuery()).records[0]
    ctx.data.repository("UpsConnection").update(conn.key, UpdateRecord({"state": "connected"}), expected_version=conn.version)
    caps = ctx.data.repository("UpsCapability").list(DataQuery()).records[0]
    ctx.data.repository("UpsCapability").update(caps.key, UpdateRecord({"instcmds_json": ["test.battery.start.quick"]}), expected_version=caps.version)
    return uid


def test_battery_routes_validate_cas_and_idempotency(ups_host):
    """校验电池档案接口遵循幂等键、乐观锁版本冲突返回 409，并拒绝未知字段。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    request = host.request("POST", "/batteries", data={"battery_model": "RBC", "installed_at": "2026-01-01", "health_percent": 90}, headers={"Idempotency-Key": "battery-one"})
    created = health_routes.route_battery_create(ctx, request, uid)
    assert created["http_status"] == 201
    duplicate = health_routes.route_battery_create(ctx, request, uid)
    assert duplicate["http_status"] == 200
    assert duplicate["data"]["id"] == created["data"]["id"]
    record_id = str(created["data"]["id"])
    version = created["data"]["version"]
    result = health_routes.route_battery_update(ctx, host.request("PUT", "/batteries", data={"version": version, "notes": "检修完成"}), record_id)
    assert result["http_status"] == 200
    conflict = health_routes.route_battery_update(ctx, host.request("PUT", "/batteries", data={"version": version, "notes": "过期写入"}), record_id)
    assert conflict["http_status"] == 409
    invalid = health_routes.route_battery_create(ctx, host.request("POST", "/batteries", data={"actor_user_id": 2}), uid)
    assert invalid["http_status"] == 400
    assert ctx.data.repository("BatteryRecord").list(DataQuery()).total == 1
    assert health_routes.route_health(ctx, host.request("GET", "/health"), uid)["http_status"] == 200


def test_test_precheck_rejects_stale_unsafe_and_unconfirmed_single_supply(ups_host):
    """校验自检预检会拒绝数据过期、单路电源未确认以及已排程的自检请求。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    data = serializers.StartTestInput(test_type="quick")
    result = tests.evaluate_test_precheck(ctx, uid, data)
    assert result["allowed"] is True, result
    ctx.data.repository("PowerFeed").create(CreateRecord({"ups_id": uid, "node_uuid": "node-11111111", "psu_slot": "psu1"}), idempotency_key="single-feed")
    assert tests.evaluate_test_precheck(ctx, uid, data)["allowed"] is False
    assert tests.evaluate_test_precheck(ctx, uid, serializers.StartTestInput(test_type="quick", confirm_single_path=True))["allowed"] is True
    assert tests.evaluate_test_precheck(ctx, uid, serializers.StartTestInput(test_type="quick", confirm_single_path=True, scheduled=True))["allowed"] is False
    repo = ctx.data.repository("UpsDevice")
    record = repo.get(key=RecordKey(uid))
    repo.update(record.key, UpdateRecord({"last_seen_at": datetime.now(timezone.utc) - timedelta(minutes=1)}), expected_version=record.version)
    result = tests.evaluate_test_precheck(ctx, uid, serializers.StartTestInput(test_type="quick", confirm_single_path=True))
    assert result["allowed"] is False
    assert any(item["check"] == "online" and not item["ok"] for item in result["checks"])


def test_test_worker_claims_once_and_keeps_requested_thresholds(ups_host, monkeypatch):
    """校验同一幂等键只派发一次自检，用户设定的电量阈值被保留，换阈值复用幂等键报冲突。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    result = tests.start_test(ctx, uid, serializers.StartTestInput(test_type="quick", min_battery_charge=98), actor_user_id=1, idempotency_key="one-test")
    duplicate = tests.start_test(ctx, uid, serializers.StartTestInput(test_type="quick", min_battery_charge=98), actor_user_id=1, idempotency_key="one-test")
    assert duplicate["id"] == result["id"]
    calls = []

    def command(*args, **kwargs):
        """桩函数：记录派发参数并在首次调用时驱动自检 worker 执行。

        Args:
            *args: 位置参数，测试不校验。
            **kwargs: 关键字参数，被记录用于断言派发次数。

        Returns:
            固定返回已受理标记。
        """
        calls.append(kwargs)
        tests.execute_test_worker(ctx, {"run_id": result["id"]})
        return {"accepted": True}

    monkeypatch.setattr(tests, "execute_ups_instcmd", command)
    tests.execute_test_worker(ctx, {"run_id": result["id"]})
    tests.execute_test_worker(ctx, {"run_id": result["id"]})
    assert len(calls) == 1
    record = ctx.data.repository("TestRun").get(key=RecordKey(result["id"]))
    assert record.fields["dispatch_state"] == "sent"
    assert record.fields["min_battery_charge"] == 98
    with pytest.raises(tests.UpsTestError, match="IDEMPOTENCY_CONFLICT"):
        tests.start_test(ctx, uid, serializers.StartTestInput(test_type="quick", min_battery_charge=99), actor_user_id=1, idempotency_key="one-test")


def test_schedule_retains_user_and_does_not_run_after_permission_revocation(ups_host, monkeypatch):
    """校验排程保留创建人，权限被撤销后自检任务标记为 skipped 而非继续执行。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    now = datetime.now(timezone.utc)
    result = tests.save_test_schedule(ctx, uid, serializers.TestScheduleUpsertInput(enabled=True, test_type="quick", interval_days=30, preferred_hour=now.hour, min_battery_charge=95, max_ups_load=50), actor_user_id=1)
    assert result["created_by_id"] == 1
    monkeypatch.setattr(ctx.permissions, "check", lambda *_args: False)
    assert tests.sweep_scheduled_tests(ctx, now=now)["attempted"] == 1
    assert tests.sweep_scheduled_tests(ctx, now=now)["attempted"] == 0
    rows = ctx.data.repository("TestRun").list(DataQuery()).records
    assert len(rows) == 1
    assert rows[0].fields["state"] == "skipped"
    assert rows[0].fields["result_summary"] == "permission_revoked"


def test_generic_command_route_cannot_bypass_test_safety(ups_host):
    """校验通用 instcmd 接口无法绕开自检安全预检，且不产生任何执行记录。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    service = load_plugin_module("ups-core", "services/device_service")
    with pytest.raises(service.UpsActionNotSupportedError, match="安全预检"):
        service.execute_ups_instcmd(ctx, actor_user_id=1, ups_id=uid, cmd_input=serializers.InstcmdInput(command="test.battery.start.quick", params={}), idempotency_key="bypass")
    assert ctx.data.repository("ActionExecution").list(DataQuery()).total == 0


@pytest.mark.parametrize("result_text,expected", [("Done and passed", "passed"), ("Test failed", "failed"), ("unknown", "running"), ("not ok", "running")])
def test_result_requires_an_unambiguous_success(ups_host, result_text, expected):
    """校验只有语义明确的通过文本才判定自检成功，模糊文本保持 running。"""
    host, ctx = ups_host
    uid = ready_device(host, ctx)
    record = ctx.data.repository("TestRun").create(CreateRecord({"ups_id": uid, "test_type": "quick", "state": "running", "dispatch_state": "sent"}), idempotency_key=str(uuid4()))
    repo = ctx.data.repository("UpsDevice")
    device = repo.get(key=RecordKey(uid))
    repo.update(device.key, UpdateRecord({"last_snapshot_json": {"ups.test.result": result_text}}), expected_version=device.version)
    tests.sync_test_result(ctx, uid)
    assert ctx.data.repository("TestRun").get(key=record.key).fields["state"] == expected
