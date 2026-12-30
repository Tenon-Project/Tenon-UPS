"""ups-core 供电拓扑、冗余判定、DAG 校验、保护策略状态机、安全边界与故障注入测试。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
hooks = load_plugin_module("ups-core", "hooks")
plugin_app = load_plugin_module("ups-core", "plugin_app")
device_svc = load_plugin_module("ups-core", "services/device_service")
policy_svc = load_plugin_module("ups-core", "services/policy_engine")
redundancy_svc = load_plugin_module("ups-core", "services/redundancy_service")
contracts = load_plugin_module("ups-core", "contracts/__init__")


def test_recent_policy_runs_preserves_quiet_policy_cooldown(ups_host):
    _, ctx = ups_host
    repo = ctx.data.repository("ProtectionRun")
    ups, quiet, busy = (str(uuid4()) for _ in range(3))
    for i in range(13):
        repo.create(CreateRecord({
            "ups_id": ups, "policy_id": quiet if not i else busy,
            "state": "pending", "trigger_reason": "test", "context_json": {},
        }), idempotency_key=f"history-{i}")
    result = policy_svc._recent_policy_runs(repo, ups, (quiet, busy))
    assert len(result[quiet]) == 1
    assert len(result[busy]) == 5
    assert all(item.fields["policy_id"] == busy for item in result[busy])


@pytest.mark.parametrize("queue_failure", [False, True])
def test_cancelled_run_lease_cleanup_survives_lost_queue(ups_host, monkeypatch, queue_failure):
    """校验取消保护运行后的租约清理不依赖队列，队列丢失与临时失败下仍能收敛。"""
    from src.plugin_sdk.data import RecordKey
    from src.plugin_sdk.system.node_maintenance import NodeMaintenanceMode
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "running"}), idempotency_key="cleanup-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-11111111", "action_kind": "stop_tasks", "state": "running", "result_json": {"maintenance_key": "owned-lease"}}), idempotency_key="cleanup-action")
    if queue_failure:
        def unavailable(*args, **kwargs):
            """桩函数：模拟任务队列不可用。

            Raises:
                RuntimeError: 固定抛出队列不可用异常。
            """
            raise RuntimeError("queue unavailable")
        monkeypatch.setattr(type(ctx.workers), "enqueue", unavailable)
    policy_svc.cancel_protection_run(ctx, actor_user_id=1, run_id=str(run.key.id))
    host.gateway.tasks.clear()
    assert ctx.data.repository("ProtectionRun").get(key=run.key).fields["state"] == "cancelled"
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["result_json"]["release_pending"] is True
    calls = []
    status = {"value": "failed"}
    monkeypatch.setattr(type(ctx.node_maintenance), "background", lambda _self, request: calls.append(request) or NodeMaintenanceMode("window", request.node_id, status=status["value"]))
    policy_svc.sweep_protection_runs(ctx)
    assert not ctx.data.repository("ActionExecution").get(key=action.key).fields["result_json"].get("lease_released")
    status["value"] = "completed"
    policy_svc.sweep_protection_runs(ctx)
    released = ctx.data.repository("ActionExecution").get(key=RecordKey(str(action.key.id)))
    assert released.fields["result_json"]["lease_released"] is True
    policy_svc.sweep_protection_runs(ctx)
    assert len(calls) == 2


def test_cancel_during_lease_creation_keeps_durable_cleanup_marker(ups_host, monkeypatch):
    """校验租约创建过程中发生取消时，持久化的清理标记仍在并最终释放租约。"""
    from src.plugin_sdk.system.node_maintenance import NodeMaintenanceMode
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "scheduled"}), idempotency_key="cleanup-race-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-11111111", "action_kind": "stop_tasks", "state": "scheduled"}), idempotency_key="cleanup-race-action")
    def enter(_self, request):
        """桩函数：进入维护窗口前先触发取消，模拟竞态。

        Args:
            _self: 被调用的节点维护适配器。
            request: 维护窗口请求。

        Returns:
            状态为 draining 的维护模式对象。
        """
        policy_svc.cancel_protection_run(ctx, actor_user_id=1, run_id=str(run.key.id))
        return NodeMaintenanceMode("window", request.node_id, status="draining")
    monkeypatch.setattr(type(ctx.node_maintenance), "background", enter)
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=datetime.now(timezone.utc))
    row = ctx.data.repository("ActionExecution").get(key=action.key)
    assert row.fields["state"] == "cancelled"
    assert row.fields["result_json"]["maintenance_key"] == f"{run.key.id}:{action.key.id}"
    assert row.fields["result_json"]["release_pending"] is True
    monkeypatch.setattr(type(ctx.node_maintenance), "background", lambda _self, request: NodeMaintenanceMode("window", request.node_id, status="completed"))
    policy_svc.sweep_protection_runs(ctx)
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["result_json"]["lease_released"] is True


def test_claimed_drain_without_created_lease_fails_after_persisted_deadline(ups_host, monkeypatch):
    """校验租约未真正创建的排空动作在持久化截止时间到达后判失败，且不再反复查询。"""
    from src.plugin_sdk.errors import PluginNotFoundError
    host, ctx = ups_host
    start = datetime.now(timezone.utc)
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "running"}), idempotency_key="claim-crash-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-11111111", "action_kind": "stop_tasks", "state": "running", "result_json": {"maintenance_key": "uncreated-lease", "claimed_at": start.timestamp()}}), idempotency_key="claim-crash-action")
    calls = []
    def missing(_self, request):
        """桩函数：记录查询的操作类型并抛出租约不存在异常。

        Args:
            _self: 被调用的节点维护适配器。
            request: 维护窗口请求。

        Raises:
            PluginNotFoundError: 固定抛出，模拟租约未创建成功。
        """
        calls.append(request.operation)
        raise PluginNotFoundError("lease not created")
    monkeypatch.setattr(type(ctx.node_maintenance), "background", missing)
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=start + timedelta(seconds=60))
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["state"] == "running"
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=start + timedelta(seconds=121))
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["state"] == "failed"
    assert ctx.data.repository("ProtectionRun").get(key=run.key).fields["state"] == "failed"
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=start + timedelta(seconds=180))
    assert calls == ["status", "status"]


def test_snapshot_version_survives_context_restart_and_setting_loss(ups_host):
    """校验策略快照版本号单调递增，设置被清零后仍不回退。"""
    _host, ctx = ups_host
    ctx.settings.set(policy_svc.POLICY_VERSION_SETTING_KEY, 40)
    assert policy_svc._next_policy_snapshot_version(ctx) == 41
    assert policy_svc._next_policy_snapshot_version(ctx) == 42
    ctx.settings.set(policy_svc.POLICY_VERSION_SETTING_KEY, 0)
    assert policy_svc._next_policy_snapshot_version(ctx) == 43


def test_signing_key_failure_does_not_issue_temporary_authorization(ups_host, monkeypatch):
    """校验签名密钥不可用时直接失败，不签发任何临时授权。"""
    _host, ctx = ups_host
    def unavailable(*args, **kwargs):
        """桩函数：模拟凭据存储不可用。

        Raises:
            RuntimeError: 固定抛出存储不可用异常。
        """
        raise RuntimeError("secret storage unavailable")
    monkeypatch.setattr(type(ctx.secrets), "resolve", unavailable)
    with pytest.raises(RuntimeError, match="unavailable"):
        policy_svc._get_or_create_policy_hmac_key(ctx)


def _create_ups(host, ctx, *, name: str, node_uuid: str = "", access_mode: str = "host") -> str:
    """按指定接入方式创建一台 UPS 设备。

    Args:
        host: FakeHost 测试宿主。
        ctx: 插件请求上下文。
        name: 设备名称，同时用于派生幂等键。
        node_uuid: 节点接入时的归属节点标识。
        access_mode: 接入方式，host / node / network。

    Returns:
        新建设备的 ID 字符串。
    """
    conn = {
        "access_mode": access_mode,
        "driver": "dummy-ups",
        "port": "auto",
        "poll_interval": 10,
    }
    if access_mode == "node":
        conn["node_uuid"] = node_uuid or "node-11111111"
    res = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={"name": name, "connection": conn},
            headers={"Idempotency-Key": f"create-{name}-{uuid4().hex[:8]}"},
        ),
    )
    assert res["http_status"] == 201
    return str(res["data"]["id"])


def _ingest_status(
    ctx,
    *,
    ups_id: str,
    raw_status: str,
    battery_charge: float = 100.0,
    battery_runtime: int = 1200,
    ups_load: float = 25.0,
    comm_ok: bool = True,
    collected_at: datetime | None = None,
) -> dict[str, object]:
    """上报一次遥测快照并随即触发保护运行巡检。

    Args:
        ctx: 插件请求上下文。
        ups_id: 目标设备 ID。
        raw_status: 原始 ups.status 标志串。
        battery_charge: 电池电量百分比。
        battery_runtime: 电池剩余续航秒数。
        ups_load: UPS 负载百分比。
        comm_ok: 通信是否正常，为 False 时同时置 data_stale。
        collected_at: 采集时间，缺省取当前时间。

    Returns:
        遥测摄取后的实时状态字典。
    """
    dt = collected_at or datetime.now(timezone.utc)
    variables: dict[str, object] = {
        "ups.status": raw_status,
        "battery.charge": battery_charge,
        "battery.runtime": battery_runtime,
        "ups.load": ups_load,
    }
    snap = contracts.UpsTelemetrySnapshot(
        ups_id=ups_id,
        driver_kind="nut",
        collected_at=dt.isoformat(),
        raw_status=raw_status,
        comm_ok=comm_ok,
        data_stale=not comm_ok,
        variables=variables,
    )
    result = device_svc.ingest_telemetry_snapshot(ctx, snap)
    policy_svc.sweep_protection_runs(ctx, now=dt)
    return result


@pytest.mark.parametrize(
    ("access_mode", "collector", "action", "require_approval", "allow_shutdown", "allow_stop_vms"),
    [
        ("node", "node-11111111", "shutdown_node", False, True, False),
        ("host", "", "shutdown_node", False, False, False),
        ("node", "node-22222222", "shutdown_node", False, False, False),
        ("node", "node-11111111", "alert", False, False, False),
        ("node", "node-11111111", "shutdown_node", True, False, False),
        ("node", "node-11111111", "stop_vms", False, False, True),
    ],
)
def test_offline_snapshot_only_authorizes_explicit_local_actions(ups_host, access_mode: str, collector: str, action: str, require_approval: bool, allow_shutdown: bool, allow_stop_vms: bool) -> None:
    """仅本机采集及无需即时审批的明确动作可下发离线执行。"""
    host, ctx = ups_host
    ups_id = _create_ups(host, ctx, name="Local safety", node_uuid=collector, access_mode=access_mode)
    feed = routes.route_power_feeds_create(ctx, host.request("POST", "/power-feeds", data={"ups_id": ups_id, "node_uuid": "node-11111111", "psu_slot": "psu1"}))
    assert feed["status"] == 1
    before = policy_svc.sync_protection_policy_snapshots(ctx)["snapshots"][0]["rules"]
    assert before["thresholds"]["shutdown_node"] is False
    assert before["thresholds"]["stop_vms"] is False
    response = routes.route_policies_create(ctx, host.request("POST", "/policies", data={"name": "Explicit actions", "enabled": True, "rules": [{"trigger_kind": "low_battery", "action_kind": action, "require_approval": require_approval}]}))
    assert response["http_status"] == 201, response
    rules = policy_svc.sync_protection_policy_snapshots(ctx)["snapshots"][0]["rules"]
    assert rules["thresholds"]["shutdown_node"] is allow_shutdown
    assert rules["thresholds"]["stop_vms"] is allow_stop_vms
    assert rules["offline_supported"] is (access_mode == "node" and collector == "node-11111111")


@pytest.mark.parametrize("cancel_during_dispatch", [False, True])
def test_action_claim_prevents_reentrant_dispatch_and_preserves_cancellation(ups_host, monkeypatch, cancel_during_dispatch: bool) -> None:
    """校验动作抢占避免重入派发，且派发期间的取消意图不被覆盖。"""
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "scheduled"}), idempotency_key="claim-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "action_kind": "alert", "state": "scheduled", "payload_json": {"due_at_ts": 0}}), idempotency_key="claim-action")
    calls = []
    now = datetime.now(timezone.utc)

    def dispatch(*args, **kwargs):
        """桩函数：记录派发并按需在同一次调用中插入取消。

        Args:
            *args: 位置参数，测试不使用。
            **kwargs: 关键字参数，需含 action_rec。

        Returns:
            三元组 `(状态, 错误信息, 结果字典)`，固定表示成功。
        """
        calls.append(str(kwargs["action_rec"].key.id))
        policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
        if cancel_during_dispatch:
            policy_svc.cancel_protection_run(ctx, actor_user_id=1, run_id=str(run.key.id))
        return "succeeded", "", {}

    monkeypatch.setattr(policy_svc, "_execute_single_action", dispatch)
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert calls == [str(action.key.id)]
    final = ctx.data.repository("ProtectionRun").get(key=run.key)
    assert final.fields["state"] == ("cancelled" if cancel_during_dispatch else "completed")


def test_dry_run_policy_never_authorizes_offline_shutdown(ups_host) -> None:
    """校验演练模式策略不产生任何离线动作授权，关机阈值保持关闭。"""
    host, ctx = ups_host
    uid = _create_ups(host, ctx, name="Offline dry run", access_mode="node", node_uuid="node-11111111")
    routes.route_power_feeds_create(ctx, host.request("POST", "/power-feeds", data={"ups_id": uid, "node_uuid": "node-11111111", "psu_slot": "psu1"}))
    response = routes.route_policies_create(ctx, host.request("POST", "/policies", data={"name": "Dry run", "dry_run": True, "rules": [{"trigger_kind": "on_battery", "action_kind": "shutdown_node"}]}))
    assert response["http_status"] == 201
    rules = policy_svc.sync_protection_policy_snapshots(ctx)["snapshots"][0]["rules"]
    assert rules["offline_actions"] == []
    assert rules["thresholds"]["shutdown_node"] is False


def test_drain_and_node_receipt_gate_shutdown_completion(ups_host, monkeypatch) -> None:
    """校验关机动作被排空状态与节点回执双重门控，回执确认前运行不得完成。"""
    from src.plugin_sdk.system.node_maintenance import NodeMaintenanceMode
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "scheduled"}), idempotency_key="drain-run")
    common = {"run_id": str(run.key.id), "node_uuid": "node-11111111", "state": "scheduled"}
    drain = ctx.data.repository("ActionExecution").create(CreateRecord({**common, "action_kind": "stop_tasks", "payload_json": {"rule_id": "drain"}}), idempotency_key="drain-action")
    shutdown = ctx.data.repository("ActionExecution").create(CreateRecord({**common, "action_kind": "shutdown_node", "payload_json": {"rule_id": "shutdown", "depends_on_rule_ids": ["drain"]}}), idempotency_key="shutdown-action")
    lease_state = {"status": "draining", "drain_status": "draining"}
    monkeypatch.setattr(type(ctx.node_maintenance), "background", lambda _self, request: NodeMaintenanceMode("window", request.node_id, **lease_state))
    calls = []
    ctx._hook_responses["ups.driver.shutdown_node"] = [lambda **kw: calls.append(kw) or {"ok": True, "status": "dispatched", "request_id": "node-request"}]
    now = datetime.now(timezone.utc)
    for _ in range(2):
        policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert calls == []
    assert ctx.data.repository("ActionExecution").get(key=drain.key).fields["state"] == "running"
    lease_state.update(status="active", drain_status="drained")
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert len(calls) == 1
    assert ctx.data.repository("ActionExecution").get(key=shutdown.key).fields["state"] == "running"
    ctx._hook_responses["ups.driver.protection_status"] = [{"confirmed": True, "state": "succeeded"}]
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert ctx.data.repository("ProtectionRun").get(key=run.key).fields["state"] == "completed"
    assert len(calls) == 1


def test_cancelled_run_reconciles_inflight_receipt_without_dispatch(ups_host, monkeypatch):
    """校验已取消运行的在途动作只按回执对账，不再派发新动作。"""
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "cancelled"}), idempotency_key="cancelled-receipt-run")
    action = ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "node_uuid": "node-11111111", "action_kind": "shutdown_node", "state": "running", "result_json": {"request_id": "receipt-one", "deadline": 9999999999}}), idempotency_key="cancelled-receipt-action")
    ctx._hook_responses["ups.driver.protection_status"] = [{"confirmed": True, "state": "succeeded"}]
    monkeypatch.setattr(policy_svc, "_execute_single_action", lambda *a, **kw: pytest.fail("cancelled run dispatched an action"))
    policy_svc.sweep_protection_runs(ctx)
    assert ctx.data.repository("ActionExecution").get(key=action.key).fields["state"] == "succeeded"
    assert ctx.data.repository("ProtectionRun").get(key=run.key).fields["state"] == "cancelled"


@pytest.mark.parametrize("decision,expected_calls,expected_state", [("approved", 1, "completed"), ("rejected", 0, "failed")])
def test_protection_approval_resumes_only_the_bound_action(ups_host, monkeypatch, decision, expected_calls, expected_state) -> None:
    """校验审批通过只放行绑定的那个动作，被拒时整个运行判失败。"""
    host, ctx = ups_host
    run = ctx.data.repository("ProtectionRun").create(CreateRecord({"policy_id": str(uuid4()), "ups_id": str(uuid4()), "state": "scheduled"}), idempotency_key="approval-run")
    ctx.data.repository("ActionExecution").create(CreateRecord({"run_id": str(run.key.id), "state": "pending", "action_kind": "alert", "payload_json": {"rule_id": "approved-alert"}}), idempotency_key="approval-action")
    calls = []
    monkeypatch.setattr(policy_svc, "_execute_single_action", lambda *a, **kw: calls.append(kw) or ("succeeded", "", {}))
    now = datetime.now(timezone.utc)
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert calls == []
    assert len(host.gateway.approvals) == 1
    next(iter(host.gateway.approvals.values()))["status"] = decision
    policy_svc._execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=now)
    assert len(calls) == expected_calls
    assert ctx.data.repository("ProtectionRun").get(key=run.key).fields["state"] == expected_state


def test_topology_policy_routes_declare_least_privilege_permissions() -> None:
    """校验拓扑与策略路由的权限声明：读取用 view，写操作统一要求 policy。"""
    declared = {
        (tuple(route_spec["methods"]), route_spec["path"]): route_spec.get("permission")
        for route_spec in plugin_app.plugin._hook_routes
    }
    assert declared[(("GET",), "topology")] == "plugin.ups-core.view"
    assert declared[(("POST",), "power-feeds")] == "plugin.ups-core.policy"
    assert declared[(("PATCH",), "power-feeds/<str:feed_id>")] == "plugin.ups-core.policy"
    assert declared[(("DELETE",), "power-feeds/<str:feed_id>")] == "plugin.ups-core.policy"
    assert declared[(("PUT",), "node-requirements/<str:node_uuid>")] == "plugin.ups-core.policy"
    assert declared[(("GET",), "policies")] == "plugin.ups-core.view"
    assert declared[(("POST",), "policies")] == "plugin.ups-core.policy"
    assert declared[(("PATCH",), "policies/<str:policy_id>")] == "plugin.ups-core.policy"
    assert declared[(("DELETE",), "policies/<str:policy_id>")] == "plugin.ups-core.policy"
    assert declared[(("GET",), "protection-runs")] == "plugin.ups-core.view"
    assert declared[(("POST",), "protection-runs/<str:run_id>/cancel")] == "plugin.ups-core.policy"


def test_topology_crud_dag_cycle_rejection_and_exact_schema(ups_host) -> None:
    """校验供电边与节点需求的增删改、幂等、CAS、自依赖与循环依赖拒绝，并核对拓扑返回结构。"""
    host, ctx = ups_host
    ups_a = _create_ups(host, ctx, name="UPS-A")
    ups_b = _create_ups(host, ctx, name="UPS-B")
    _ingest_status(ctx, ups_id=ups_a, raw_status="OL", battery_charge=100, battery_runtime=1500)
    _ingest_status(ctx, ups_id=ups_b, raw_status="OL", battery_charge=98, battery_runtime=1400)

    # 创建供电边（含未知字段拒绝、404 校验、幂等与 CAS）
    bad_feed = routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": ups_a, "node_uuid": "node-11111111", "evil": 1}),
    )
    assert bad_feed["http_status"] == 400

    missing_ups_feed = routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": str(uuid4()), "node_uuid": "node-11111111"}),
    )
    assert missing_ups_feed["http_status"] == 404

    feed_payload = {
        "ups_id": ups_a,
        "node_uuid": "node-11111111",
        "psu_slot": "psu1",
        "weight": 1,
        "enabled": True,
        "notes": "Main A",
        "idempotency_key": "feed-a-n1",
    }
    f1 = routes.route_power_feeds_create(ctx, host.request("POST", "/power-feeds", data=feed_payload))
    f1_replay = routes.route_power_feeds_create(ctx, host.request("POST", "/power-feeds", data=feed_payload))
    assert f1["http_status"] == 201
    assert f1_replay["http_status"] == 200
    assert f1["data"]["id"] == f1_replay["data"]["id"]
    feed_id = f1["data"]["id"]

    # CAS 冲突测试 & 正常更新
    conflict = routes.route_power_feeds_update(
        ctx,
        host.request("PATCH", f"/power-feeds/{feed_id}", data={"version": 99, "notes": "stale"}),
        feed_id=feed_id,
    )
    assert conflict["http_status"] == 409

    patched = routes.route_power_feeds_update(
        ctx,
        host.request("PATCH", f"/power-feeds/{feed_id}", data={"version": 1, "notes": "Updated A"}),
        feed_id=feed_id,
    )
    assert patched["status"] == 1
    assert patched["data"]["version"] == 2
    assert patched["data"]["notes"] == "Updated A"

    f2 = routes.route_power_feeds_create(
        ctx,
        host.request(
            "POST",
            "/power-feeds",
            data={"ups_id": ups_b, "node_uuid": "node-11111111", "psu_slot": "psu2", "weight": 1},
        ),
    )
    assert f2["http_status"] == 201

    # 节点电源需求：自依赖拒绝 & 循环依赖拒绝
    self_dep = routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 50, "depends_on": ["node-11111111"], "shutdown_seconds": 90},
        ),
        node_uuid="node-11111111",
    )
    assert self_dep["http_status"] == 400

    # A(node-1) <- B(node-2) <- C(node-3), 然后尝试 A -> C 构成 3 节点环
    r1 = routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-22222222",
            data={"min_supplies": 1, "priority": 20, "depends_on": ["node-11111111"], "shutdown_seconds": 60},
        ),
        node_uuid="node-22222222",
    )
    assert r1["status"] == 1
    r2 = routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-33333333",
            data={"min_supplies": 1, "priority": 10, "depends_on": ["node-22222222"], "shutdown_seconds": 60},
        ),
        node_uuid="node-33333333",
    )
    assert r2["status"] == 1
    cyc = routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 100, "depends_on": ["node-33333333"], "shutdown_seconds": 120},
        ),
        node_uuid="node-11111111",
    )
    assert cyc["http_status"] == 400

    ok_req = routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 100, "depends_on": [], "shutdown_seconds": 120},
        ),
        node_uuid="node-11111111",
    )
    assert ok_req["status"] == 1

    # 校验 GET topology 精确返回结构
    topo_res = routes.route_topology_get(ctx, host.request("GET", "/topology"))
    assert topo_res["status"] == 1
    topo = topo_res["data"]
    assert set(topo.keys()) == {"ups_nodes", "compute_nodes", "comm_edges", "power_feeds"}
    assert set(topo["ups_nodes"][0].keys()) == {
        "id",
        "name",
        "summary_status",
        "access_mode",
        "connection_node_uuid",
        "battery_charge",
        "battery_runtime_seconds",
        "health_score",
    }
    n1 = next(n for n in topo["compute_nodes"] if n["node_uuid"] == "node-11111111")
    assert set(n1.keys()) == {
        "node_uuid",
        "name",
        "min_supplies",
        "priority",
        "depends_on",
        "shutdown_seconds",
        "recovery_method",
        "available_supplies",
        "total_feeds",
        "redundancy_ok",
        "version",
    }
    assert n1["available_supplies"] == 2
    assert n1["total_feeds"] == 2
    assert n1["redundancy_ok"] is True
    assert set(topo["comm_edges"][0].keys()) == {"id", "ups_id", "access_mode", "node_uuid", "state", "driver", "port"}
    assert set(topo["power_feeds"][0].keys()) == {
        "id",
        "ups_id",
        "node_uuid",
        "outlet_id",
        "psu_slot",
        "weight",
        "enabled",
        "notes",
        "available",
        "version",
    }

    # 删除 feed 测试（query version 校验）
    del_bad = routes.route_power_feeds_delete(
        ctx,
        host.request("DELETE", f"/power-feeds/{feed_id}", query={"version": "99"}),
        feed_id=feed_id,
    )
    assert del_bad["http_status"] == 409
    del_ok = routes.route_power_feeds_delete(
        ctx,
        host.request("DELETE", f"/power-feeds/{feed_id}", query={"version": "2"}),
        feed_id=feed_id,
    )
    assert del_ok["status"] == 1


def test_policy_crud_dag_hook_whitelist_and_sync_signature(ups_host, monkeypatch) -> None:
    """校验策略增删改、规则 DAG 依赖、Hook 白名单拦截、快照签名与阈值前置关系。"""
    host, ctx = ups_host
    ups_id = _create_ups(host, ctx, name="UPS-Policy-01", access_mode="node", node_uuid="node-11111111")
    routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": ups_id, "node_uuid": "node-11111111", "weight": 1}),
    )
    routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 50, "depends_on": [], "shutdown_seconds": 120},
        ),
        node_uuid="node-11111111",
    )

    # Hook 路径穿越、相对路径、shell 元字符与未登记白名单必须全部拒绝
    for bad_hook in (
        "relative/hook.sh",
        "/opt/hooks/../etc/passwd",
        "/opt/hooks/run.sh;rm -rf /",
        "/opt/hooks/run.sh|cat",
        "/opt/hooks/unregistered.sh",
    ):
        res = routes.route_policies_create(
            ctx,
            host.request(
                "POST",
                "/policies",
                data={
                    "name": "Bad Hook Policy",
                    "rules": [
                        {
                            "trigger_kind": "on_battery",
                            "action_kind": "run_hook",
                            "action_params": {"hook_path": bad_hook},
                        }
                    ],
                },
            ),
        )
        assert res["http_status"] == 400, f"预期拒绝 hook 路径: {bad_hook}"

    # 策略规则循环依赖拒绝
    cyc_policy = routes.route_policies_create(
        ctx,
        host.request(
            "POST",
            "/policies",
            data={
                "name": "Cycle Policy",
                "rules": [
                    {"id": "r1", "trigger_kind": "on_battery", "action_kind": "alert", "depends_on_rule_ids": ["r2"]},
                    {"id": "r2", "trigger_kind": "on_battery", "action_kind": "stop_tasks", "depends_on_rule_ids": ["r1"]},
                ],
            },
        ),
    )
    assert cyc_policy["http_status"] == 400

    # 注册合法 Hook 白名单，并创建合法策略（含规则 DAG 依赖与 guard 早于 LB 校验）
    host.gateway.settings["hook_whitelist_paths"] = json.dumps(["/opt/ups_hooks/pre_shutdown.sh"])
    exec_calls: list[object] = []
    ctx.host_process = SimpleNamespace(
        list_runtimes=lambda: [{"name": "ups-hooks", "version": "1.0.0", "arch": "x86_64"}],
        exec_once=lambda req: (exec_calls.append(req) or {"exit_code": 0, "stdout": "hook_ok"}),
    )

    synced_calls: list[dict[str, object]] = []
    ctx._hook_responses["ups.driver.sync_policy"] = [
        lambda **kw: (synced_calls.append(kw) or {"ok": True})
    ]

    create_res = routes.route_policies_create(
        ctx,
        host.request(
            "POST",
            "/policies",
            data={
                "name": "Prod Rack Protection",
                "description": "优雅降载并保护宿主机",
                "scope_kind": "ups",
                "target_ups_ids": [ups_id],
                "enabled": True,
                "dry_run": False,
                "cooldown_seconds": 60,
                "rules": [
                    {
                        "id": "r_hook",
                        "order_index": 0,
                        "trigger_kind": "low_battery",
                        "trigger_params": {"threshold": 10},  # 故意设低于 LB(15)，快照应强制拉高至 >=20
                        "action_kind": "run_hook",
                        "action_params": {"hook_path": "/opt/ups_hooks/pre_shutdown.sh"},
                        "delay_seconds": 0,
                        "priority": 10,
                        "depends_on_rule_ids": [],
                    },
                    {
                        "id": "r_tasks",
                        "order_index": 1,
                        "trigger_kind": "on_battery",
                        "action_kind": "stop_tasks",
                        "delay_seconds": 0,
                        "priority": 20,
                        "depends_on_rule_ids": ["r_hook"],
                    },
                ],
            },
            headers={"Idempotency-Key": "pol-prod-01"},
        ),
    )
    assert create_res["http_status"] == 201
    pol = create_res["data"]
    assert len(pol["rules"]) == 2
    assert pol["rules"][1]["depends_on_rule_ids"] == [pol["rules"][0]["id"]]

    # 校验策略快照签名、单调递增 version 与 guard 阈值早于 NUT LB 阈值
    assert len(synced_calls) >= 1
    last_sync = synced_calls[-1]
    snap = last_sync["snapshots"][0]
    hmac_key = str(last_sync["hmac_key"])
    signable = {
        "policy_id": snap["policy_id"],
        "policy_version": snap["policy_version"],
        "rules": snap["rules"],
        "issued_at": snap["issued_at"],
        "expires_at": snap["expires_at"],
        "nonce": snap["nonce"],
    }
    expected_sig = hmac.new(
        hmac_key.encode("utf-8"),
        json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert snap["signature"] == expected_sig
    thresholds = snap["rules"]["thresholds"]
    assert thresholds["guard_low_battery_pct"] > thresholds["nut_lb_charge_pct"]
    assert thresholds["guard_runtime_below_seconds"] > thresholds["nut_lb_runtime_seconds"]
    assert snap["rules"]["upsmon"]["minsupplies"] == 1

    # CAS 更新 & 删除测试
    upd = routes.route_policies_update(
        ctx,
        host.request("PATCH", f"/policies/{pol['id']}", data={"version": 1, "cooldown_seconds": 120}),
        policy_id=pol["id"],
    )
    assert upd["status"] == 1
    assert upd["data"]["version"] == 2
    assert upd["data"]["cooldown_seconds"] == 120
    assert synced_calls[-1]["policy_version"] > last_sync["policy_version"]

    from src.plugin_sdk.system.node_maintenance import NodeMaintenanceMode
    monkeypatch.setattr(type(ctx.node_maintenance), "background", lambda _self, request: NodeMaintenanceMode("window-one", request.node_id, "active", drain_status="drained"))
    # 触发快照后由巡检 worker 执行 run_hook 并确认工作负载已排空
    _ingest_status(ctx, ups_id=ups_id, raw_status="OB LB", battery_charge=8, battery_runtime=90)
    assert len(exec_calls) == 1
    assert exec_calls[0].executable == "/opt/ups_hooks/pre_shutdown.sh"
    stop_task_events = [e for e in host.gateway.events if e["event_name"] == "ups.protection.stop_tasks"]
    assert len(stop_task_events) == 1
    assert stop_task_events[0]["data"]["node_uuid"] == "node-11111111"


def test_fault_injection_multi_ups_redundancy_never_shuts_down(ups_host) -> None:
    """故障注入 3：双 UPS 冗余供电同一节点，单台断电/失联但剩余路数 >= min_supplies 时绝不误关机。"""
    host, ctx = ups_host
    ups_a = _create_ups(host, ctx, name="UPS-Redundant-A")
    ups_b = _create_ups(host, ctx, name="UPS-Redundant-B")
    _ingest_status(ctx, ups_id=ups_a, raw_status="OL", battery_runtime=1500)
    _ingest_status(ctx, ups_id=ups_b, raw_status="OL", battery_runtime=1500)

    routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": ups_a, "node_uuid": "node-11111111", "psu_slot": "psu1"}),
    )
    routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": ups_b, "node_uuid": "node-11111111", "psu_slot": "psu2"}),
    )
    routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 50, "depends_on": [], "shutdown_seconds": 120},
        ),
        node_uuid="node-11111111",
    )

    shutdown_calls: list[dict[str, object]] = []
    ctx._hook_responses["ups.driver.shutdown_node"] = [
        lambda **kw: (shutdown_calls.append(kw) or {"ok": True, "status": "dispatched"})
    ]

    routes.route_policies_create(
        ctx,
        host.request(
            "POST",
            "/policies",
            data={
                "name": "Shutdown On Outage",
                "rules": [
                    {"trigger_kind": "on_battery", "action_kind": "shutdown_node", "delay_seconds": 0}
                ],
            },
        ),
    )

    # UPS-A 断电且续航不足，但 UPS-B 仍 OL（available_supplies=1 >= min_supplies=1）
    _ingest_status(ctx, ups_id=ups_a, raw_status="OB", battery_charge=20, battery_runtime=60)
    assert len(shutdown_calls) == 0
    runs = routes.route_protection_runs_list(ctx, host.request("GET", "/protection-runs"))["data"]["items"]
    assert len(runs) == 0

    # UPS-B 也断电且续航不足 -> available_supplies=0 < 1 -> 触发保护关机
    _ingest_status(ctx, ups_id=ups_b, raw_status="OB", battery_charge=18, battery_runtime=50)
    assert len(shutdown_calls) == 1
    assert shutdown_calls[0]["node_uuid"] == "node-11111111"


def test_fault_injection_recovery_debounce_cancels_pending_shutdown(ups_host) -> None:
    """故障注入 2（Panel 端）：OB -> 30s 去抖前恢复 OL 不误取消也不误关机；稳定满 30s 后自动取消并通知节点。"""
    host, ctx = ups_host
    ups_id = _create_ups(host, ctx, name="UPS-Debounce-01")
    routes.route_power_feeds_create(
        ctx,
        host.request("POST", "/power-feeds", data={"ups_id": ups_id, "node_uuid": "node-11111111"}),
    )
    routes.route_node_requirements_upsert(
        ctx,
        host.request(
            "PUT",
            "/node-requirements/node-11111111",
            data={"min_supplies": 1, "priority": 50, "depends_on": [], "shutdown_seconds": 120},
        ),
        node_uuid="node-11111111",
    )

    cancel_calls: list[dict[str, object]] = []
    shutdown_calls: list[dict[str, object]] = []
    ctx._hook_responses["ups.driver.cancel_protection"] = [
        lambda **kw: (cancel_calls.append(kw) or {"ok": True})
    ]
    ctx._hook_responses["ups.driver.shutdown_node"] = [
        lambda **kw: (shutdown_calls.append(kw) or {"ok": True})
    ]

    routes.route_policies_create(
        ctx,
        host.request(
            "POST",
            "/policies",
            data={
                "name": "Delayed Shutdown",
                "rules": [
                    {"trigger_kind": "on_battery", "action_kind": "shutdown_node", "delay_seconds": 45}
                ],
            },
        ),
    )

    t0 = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
    _ingest_status(ctx, ups_id=ups_id, raw_status="OB", battery_runtime=100, collected_at=t0)
    runs = routes.route_protection_runs_list(ctx, host.request("GET", "/protection-runs"))["data"]["items"]
    assert len(runs) == 1
    run_id = runs[0]["id"]
    assert runs[0]["state"] == "scheduled"
    assert len(shutdown_calls) == 0

    # t0 + 10s：市电恢复 OL，但未满 30s 去抖期，不能提前取消，也不执行关机
    _ingest_status(ctx, ups_id=ups_id, raw_status="OL", battery_runtime=1200, collected_at=t0 + timedelta(seconds=10))
    runs = routes.route_protection_runs_list(ctx, host.request("GET", "/protection-runs"))["data"]["items"]
    assert runs[0]["state"] == "scheduled"
    assert len(cancel_calls) == 0
    assert len(shutdown_calls) == 0

    # t0 + 45s：在 OL 稳定满 35s (>=30s) 后自动取消运行及动作并下发取消指令到节点
    _ingest_status(ctx, ups_id=ups_id, raw_status="OL", battery_runtime=1200, collected_at=t0 + timedelta(seconds=45))
    runs = routes.route_protection_runs_list(ctx, host.request("GET", "/protection-runs"))["data"]["items"]
    assert runs[0]["id"] == run_id
    assert runs[0]["state"] == "cancelled"
    assert runs[0]["actions"][0]["state"] == "cancelled"
    assert len(cancel_calls) == 1
    assert cancel_calls[0]["run_id"] == run_id
    assert len(shutdown_calls) == 0


def test_transaction_rollback_has_zero_external_side_effects_and_offline_report_idempotent(ups_host) -> None:
    """事务回滚无外部副作用 + 离线保护补报幂等去重 + 手动取消路由。"""
    host, ctx = ups_host
    ups_id = _create_ups(host, ctx, name="UPS-Tx-01")
    events_before = len(host.gateway.events)
    audit_before = len(host.gateway.audit_records)

    # 1. 事务中注入失败 -> 回滚后事件/审计/缓存同步数量完全不变
    orig_create = ctx.data.repository("PolicyRule").__class__.create

    def boom_on_policy_rule(self, record, **kwargs):
        """桩函数：在事务内写入规则时强制抛错以触发回滚。

        Args:
            self: 仓储实例。
            record: 待创建记录。
            **kwargs: 附加参数。

        Returns:
            非目标模型时委托原始 create。

        Raises:
            RuntimeError: 命中目标模型时抛出，模拟事务内数据库错误。
        """
        if getattr(self, "_model_name", None) == "PolicyRule" or "action_kind" in record.fields:
            raise RuntimeError("simulated db error inside tx")
        return orig_create(self, record, **kwargs)

    # 直接测试 ctx.data.transaction() 回滚行为
    with pytest.raises(RuntimeError):
        with ctx.data.transaction() as tx:
            tx.repository("ProtectionPolicy").create(
                CreateRecord({"name": "ShouldRollback", "scope_kind": "global"}),
                idempotency_key="tx-rollback-test",
            )
            raise RuntimeError("abort transaction")

    assert len(ctx.data.repository("ProtectionPolicy").list(DataQuery()).records) == 0
    assert len(host.gateway.events) == events_before
    assert len(host.gateway.audit_records) == audit_before

    # 2. 离线补报幂等测试（相同 offline_run_id 上报两次只落库一次）
    offline_payload = {
        "offline_run_id": "guard-offline-001",
        "node_uuid": "node-11111111",
        "ups_id": ups_id,
        "trigger_reason": "redundancy_insufficient:0/1",
        "state": "completed",
        "source": "ups_guard",
        "started_at": "2026-12-02T09:00:00+00:00",
        "finished_at": "2026-12-02T09:00:35+00:00",
        "actions": [
            {"action_kind": "stop_vms", "node_uuid": "node-11111111", "state": "skipped", "error_message": "virsh_not_available"},
            {"action_kind": "shutdown_node", "node_uuid": "node-11111111", "state": "succeeded"},
        ],
    }
    r1 = hooks.api_protection_report_offline_run(None, offline_payload)
    r2 = hooks.api_protection_report_offline_run(None, offline_payload)
    assert r1["recorded"] is True and r1["created"] is True
    assert r2["recorded"] is True and r2["created"] is False
    assert r1["run_id"] == r2["run_id"]

    # 3. 节点依赖排序校验：依赖节点 B(depends_on=[A]) 必须排在 A 之前关机
    ev_a = redundancy_svc.NodeRedundancyEvaluation("node-A", 1, 10, (), 120, "none", 0, 1, False, {}, 1)
    ev_b = redundancy_svc.NodeRedundancyEvaluation("node-B", 1, 100, ("node-A",), 60, "none", 0, 1, False, {}, 1)
    order = redundancy_svc.order_nodes_for_shutdown({"node-A": ev_a, "node-B": ev_b}, ["node-A", "node-B"])
    assert order == ["node-B", "node-A"]
