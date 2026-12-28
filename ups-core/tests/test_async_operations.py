"""异步操作测试：HTTP 只入队、worker 复核权限后落库，覆盖崩溃恢复、超时收敛与错误脱敏。"""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from src.plugin_sdk.data import CreateRecord, DataQuery
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
operations = load_plugin_module("ups-core", "services/async_operations")
driver_service = load_plugin_module("ups-core", "services/driver_service")
device_service = load_plugin_module("ups-core", "services/device_service")
contracts = load_plugin_module("ups-core", "contracts/__init__")


class Driver:
    """记录调用轨迹的驱动桩，可模拟失败与节点侧延迟回报能力探测。"""

    def __init__(self):
        """初始化调用记录与故障、延迟开关。"""
        self.calls = []
        self.pending_probe = False
        self.fail = False

    def capabilities(self):
        """返回驱动自身能力声明。

        Returns:
            支持发现与快照能力的 nut 驱动能力对象。
        """
        return contracts.DriverCapability(kind="nut", display_name="NUT", supported_transports=("host", "node", "network"), features=frozenset({"discover", "snapshot"}))

    def discover(self, query):
        """返回一台自动发现设备；故障模式下抛出含敏感词的异常。

        Args:
            query: 发现请求参数，测试不校验内容。

        Returns:
            含一台 USB 直连设备的发现结果。

        Raises:
            RuntimeError: fail 开关打开时，异常信息带敏感标记用于脱敏断言。
        """
        self.calls.append("discover")
        if self.fail:
            raise RuntimeError("private-community-not-for-errors")
        return contracts.DriverDiscoverResult(ok=True, driver_kind="nut", devices=(contracts.DiscoveredUpsDevice(port="auto", driver="usbhid-ups"),))

    def probe_capabilities(self, target):
        """探测目标设备能力；延迟模式下不回报 instcmds 并带 quirk 标记。

        Args:
            target: 驱动目标对象。

        Returns:
            能力报告；pending_probe 打开时 instcmds 为空并携带探测中 quirk。

        Raises:
            RuntimeError: fail 开关打开时，异常信息带敏感标记用于脱敏断言。
        """
        self.calls.append("capabilities")
        if self.fail:
            raise RuntimeError("private-password-not-for-errors")
        return contracts.DriverCapabilityReport(ups_id=target.ups_id, driver_kind="nut", instcmds=() if self.pending_probe else ("beeper.mute",), quirks=("node_dispatched:probe-request-1",) if self.pending_probe else (), probed_at=datetime.now(timezone.utc).isoformat())


def setup(ctx):
    """注册驱动桩并创建一台带连接记录的 UPS 设备。

    Args:
        ctx: 插件请求上下文。

    Returns:
        二元组 `(ups_id, driver)`。
    """
    driver = Driver()
    driver_service.register_driver_port("nut", driver)
    device = ctx.data.repository("UpsDevice").create(CreateRecord({"name": "Async UPS"}), idempotency_key="async-ups")
    uid = str(device.key.id)
    ctx.data.repository("UpsConnection").create(CreateRecord({"ups_id": uid, "driver_kind": "nut"}), idempotency_key="async-connection")
    return uid, driver


def queued_request(host, ctx, uid, kind):
    """按类型发起设备发现或能力刷新请求，返回响应中的 data 段。

    Args:
        host: FakeHost 测试宿主。
        ctx: 插件请求上下文。
        uid: 目标设备 ID。
        kind: 请求类型，`discover` 表示全局发现，其余表示单设备能力刷新。

    Returns:
        路由响应中的 data 字典。
    """
    if kind == "discover":
        return routes.route_discover(ctx, host.request("POST", "/discover", data={"access_mode": "host"}))["data"]
    return routes.route_device_refresh_capabilities(ctx, host.request("POST", f"/devices/{uid}/refresh-capabilities"), ups_id=uid)["data"]


@pytest.mark.parametrize("kind", ["discover", "capabilities"])
def test_http_only_queues_and_worker_persists_actual_result(ups_host, kind):
    """校验 HTTP 只入队不触发驱动 IO，worker 执行后结果可查且重复执行被忽略。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    queued = queued_request(host, ctx, uid, kind)
    assert queued["status"] == "queued"
    assert queued["pending_request_ids"] == [queued["request_id"]]
    assert driver.calls == []
    status = routes.route_discover_status(ctx, host.request("GET", "/discover/status"), request_id=queued["request_id"])["data"]
    assert status["status"] == "queued"
    worker = operations.discover_worker if kind == "discover" else operations.refresh_capabilities_worker
    result = worker(ctx, {"action_id": queued["request_id"]})
    assert result["status"] == "completed"
    assert driver.calls == [kind]
    assert worker(ctx, {"action_id": queued["request_id"]}) == {"executed": False}
    status = driver_service.get_discovery_result(ctx, queued["request_id"])
    assert status["status"] == "completed"
    if kind == "discover":
        assert status["total"] == 1
    else:
        assert "beeper.mute" in status["capabilities"]["instcmds"]
        assert ctx.data.repository("UpsCapability").list(DataQuery()).total == 1


@pytest.mark.parametrize("kind", ["discover", "capabilities"])
def test_worker_rechecks_actor_permission_before_driver_io(ups_host, monkeypatch, kind):
    """校验 worker 在驱动 IO 前复核发起人权限，权限被撤销时以 permission_revoked 失败。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    queued = queued_request(host, ctx, uid, kind)
    monkeypatch.setattr(type(ctx.permissions), "check", lambda *_a, **_kw: False)
    worker = operations.discover_worker if kind == "discover" else operations.refresh_capabilities_worker
    result = worker(ctx, {"action_id": queued["request_id"]})
    assert result["status"] == "failed"
    assert result["error_code"] == "permission_revoked"
    assert driver.calls == []
    assert driver_service.get_discovery_result(ctx, queued["request_id"])["error_code"] == "permission_revoked"


@pytest.mark.parametrize("kind", ["discover", "capabilities"])
def test_worker_errors_are_queryable_and_do_not_expose_driver_exception(ups_host, kind):
    """校验驱动异常被归一为 operation_failed 可查询，且原始异常信息不外泄。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    driver.fail = True
    queued = queued_request(host, ctx, uid, kind)
    worker = operations.discover_worker if kind == "discover" else operations.refresh_capabilities_worker
    result = worker(ctx, {"action_id": queued["request_id"]})
    assert result["status"] == "failed"
    status = driver_service.get_discovery_result(ctx, queued["request_id"])
    assert status["error_code"] == "operation_failed"
    assert "private-" not in repr(status)
    assert worker(ctx, {"action_id": queued["request_id"]}) == {"executed": False}
    assert len(driver.calls) == 1


def test_node_probe_preserves_old_capabilities_until_real_report(ups_host):
    """校验节点侧延迟回报期间保留旧能力，收到真实报告后才完成并更新能力集。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    driver.pending_probe = True
    old = ctx.data.repository("UpsCapability").create(CreateRecord({"ups_id": uid, "instcmds_json": ["beeper.old"]}), idempotency_key="existing-capability")
    queued = queued_request(host, ctx, uid, "capabilities")
    payload = {"action_id": queued["request_id"]}
    result = operations.refresh_capabilities_worker(ctx, payload)
    assert result["status"] == "pending"
    assert ctx.data.repository("UpsCapability").get(key=old.key).fields["instcmds_json"] == ["beeper.old"]
    operations.refresh_capabilities_worker(ctx, payload)
    assert driver.calls == ["capabilities"]
    device_service.save_capability_report(ctx, contracts.DriverCapabilityReport(ups_id=uid, driver_kind="nut", instcmds=("beeper.new",), probed_at=datetime.now(timezone.utc).isoformat()))
    assert operations.refresh_capabilities_worker(ctx, payload)["status"] == "pending"
    ctx._hook_responses["ups.driver.capability_status"] = [{"confirmed": True, "state": "succeeded"}]
    result = operations.refresh_capabilities_worker(ctx, payload)
    assert result["status"] == "completed"
    assert result["capabilities"]["instcmds"] == ["beeper.new"]
    assert driver.calls == ["capabilities"]


def test_lost_queue_and_initial_enqueue_failure_recover_from_durable_actions(ups_host, monkeypatch):
    """校验队列不可用时仍落库为 queued，队列恢复后由 sweep 依据持久记录补投。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    original_enqueue = type(ctx.workers).enqueue

    def unavailable(*_a, **_kw):
        """桩函数：模拟任务队列连接不可用。

        Raises:
            ConnectionError: 固定抛出队列不可用异常。
        """
        raise ConnectionError("queue unavailable")

    monkeypatch.setattr(type(ctx.workers), "enqueue", unavailable)
    queued = queued_request(host, ctx, uid, "capabilities")
    assert queued["status"] == "queued"
    assert queued["error_code"] == "worker_unavailable"
    assert driver.calls == []
    assert operations.sweep_async_operations(ctx) == 0
    monkeypatch.setattr(type(ctx.workers), "enqueue", original_enqueue)
    host.gateway.tasks.clear()
    assert operations.sweep_async_operations(ctx) == 1
    task = next(iter(host.gateway.tasks.values()))
    assert task["task_type"] == operations.CAPABILITY_TASK
    result = operations.refresh_capabilities_worker(ctx, task["payload"])
    assert result["status"] == "completed"
    assert result["error_code"] == ""
    assert driver.calls == ["capabilities"]


def test_sweep_pages_active_operations_without_loading_finished_history(ups_host):
    """校验 sweep 分页处理全部活动操作，已结束历史与其他类型操作不被重投。"""
    host, ctx = ups_host
    expected = set()
    for index in range(105):
        row = ctx.data.repository("ActionExecution").create(CreateRecord({"action_kind": "discover_devices", "state": "queued", "actor_user_id": 1, "payload_json": {"access_mode": "host"}}), idempotency_key=f"active-operation:{index}")
        expected.add(str(row.key.id))
    ctx.data.repository("ActionExecution").create(CreateRecord({"action_kind": "discover_devices", "state": "succeeded"}), idempotency_key="finished-operation")
    ctx.data.repository("ActionExecution").create(CreateRecord({"action_kind": "manual_command", "state": "running"}), idempotency_key="other-operation")
    assert operations.sweep_async_operations(ctx) == 105
    queued = {task["payload"]["action_id"] for task in host.gateway.tasks.values()}
    assert queued == expected


def test_discovery_without_any_driver_response_is_a_queryable_failure(ups_host, monkeypatch):
    """校验驱动完全无响应时归一为 DRIVER_UNAVAILABLE 可查询失败。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    queued = queued_request(host, ctx, uid, "discover")
    monkeypatch.setattr(driver_service, "invoke_driver_discover", lambda *_a, **_kw: ())
    result = operations.discover_worker(ctx, {"action_id": queued["request_id"]})
    assert result["status"] == "failed"
    assert result["errors"][0]["error_code"] == "DRIVER_UNAVAILABLE"
    assert driver_service.get_discovery_result(ctx, queued["request_id"])["status"] == "failed"


def test_pending_node_probe_survives_poll_queue_failure_without_redispatch(ups_host, monkeypatch):
    """校验等待节点回报期间轮询队列故障不导致重复派发驱动 IO。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    driver.pending_probe = True
    queued = queued_request(host, ctx, uid, "capabilities")
    payload = {"action_id": queued["request_id"]}
    original_enqueue = type(ctx.workers).enqueue
    monkeypatch.setattr(type(ctx.workers), "enqueue", lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionError("queue temporarily unavailable")))
    assert operations.refresh_capabilities_worker(ctx, payload)["status"] == "pending"
    assert driver.calls == ["capabilities"]
    monkeypatch.setattr(type(ctx.workers), "enqueue", original_enqueue)
    device_service.save_capability_report(ctx, contracts.DriverCapabilityReport(ups_id=uid, driver_kind="nut", instcmds=("beeper.recovered",), probed_at=datetime.now(timezone.utc).isoformat()))
    ctx._hook_responses["ups.driver.capability_status"] = [{"confirmed": True, "state": "succeeded"}]
    assert operations.sweep_async_operations(ctx) == 1
    assert operations.refresh_capabilities_worker(ctx, payload)["status"] == "completed"
    assert driver.calls == ["capabilities"]


def test_crashed_worker_does_not_repeat_driver_io_and_converges_to_timeout(ups_host, monkeypatch):
    """校验 worker 崩溃重启后不重复驱动 IO，并最终收敛为 operation_timeout。"""
    host, ctx = ups_host
    uid, driver = setup(ctx)
    monkeypatch.setattr(operations.time, "time", lambda: 1000)
    queued = queued_request(host, ctx, uid, "capabilities")
    payload = {"action_id": queued["request_id"]}
    monkeypatch.setattr(device_service, "_refresh_ups_capabilities_now", lambda *_a, **_kw: (_ for _ in ()).throw(SystemExit("worker crash")))
    with pytest.raises(SystemExit):
        operations.refresh_capabilities_worker(ctx, payload)
    assert driver_service.get_discovery_result(ctx, queued["request_id"])["status"] == "running"
    monkeypatch.setattr(device_service, "_refresh_ups_capabilities_now", lambda *_a, **_kw: pytest.fail("driver IO repeated after restart"))
    operations.refresh_capabilities_worker(ctx, payload)
    host.gateway.tasks.clear()
    assert operations.sweep_async_operations(ctx) == 1
    monkeypatch.setattr(operations.time, "time", lambda: 1181)
    assert operations.refresh_capabilities_worker(ctx, payload)["error_code"] == "operation_timeout"


def test_status_query_never_exposes_unrelated_command_execution(ups_host):
    """校验状态查询不会把无关的手工命令执行结果暴露为发现结果。"""
    host, ctx = ups_host
    row = ctx.data.repository("ActionExecution").create(CreateRecord({"action_kind": "manual_command", "state": "failed", "result_json": {"private": "do-not-expose"}}), idempotency_key="unrelated-command")
    result = driver_service.get_discovery_result(ctx, str(row.key.id))
    assert result["status"] == "pending"
    assert "do-not-expose" not in repr(result)


@pytest.mark.parametrize("payload", [{}, {"action_id": str(uuid4()), "actor_user_id": 1}, {"action_id": "invalid"}])
def test_async_worker_rejects_unknown_or_untyped_payloads(ups_host, payload):
    """校验 worker 拒绝缺少 action_id 或 action_id 非法的载荷。"""
    with pytest.raises(ValueError):
        operations.discover_worker(ups_host[1], payload)
