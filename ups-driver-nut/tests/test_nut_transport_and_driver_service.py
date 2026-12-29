"""HostLoopbackNutTransport、HostNutRuntimeManager、DriverPort 服务与路由/Hook 集成测试。"""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace

import pytest

from src.plugin_sdk.testing.fake_host import FakeRequest
from src.plugin_sdk.cache_namespace import CacheKey

from ups_driver_nut_test_support import load_nut_module

contracts = load_nut_module("contracts")
driver_mod = load_nut_module("driver_service")
hooks_mod = load_nut_module("hooks")
nut_transport_mod = load_nut_module("nut_transport")
routes_mod = load_nut_module("routes")
init_mod = load_nut_module("__init__")


def test_stale_host_data_reports_offline(nut_env, monkeypatch):
    """验证 upsd 返回 DATA-STALE 时快照标记为过期且通信失败。"""
    def list_vars(name):
        """伪造 upsd 客户端并抛出 DATA-STALE 错误。"""
        raise load_nut_module("nut_client").NutDataStaleError("DATA-STALE")

    monkeypatch.setattr(driver_mod, "build_host_nut_client", lambda *a, **kw: SimpleNamespace(list_vars=list_vars))
    target = contracts.DriverTarget(
        ups_id=str(uuid.uuid4()), access_mode="host", driver="usbhid-ups", port="auto",
        poll_interval_seconds=10,
    )
    snapshot = driver_mod.NutDriverService(nut_env.ctx)._collect_host_snapshot(target, ups_name="test")
    assert snapshot.data_stale and not snapshot.comm_ok
    assert snapshot.error_code == "DATA-STALE"


def test_nut_poll_state_recovers_from_target_config_after_cache_loss(nut_env):
    """recovery=rebuild_from_target_config：缓存丢失后按目标配置重建轮询状态。"""
    service = driver_mod.NutDriverService(nut_env.ctx)
    target = contracts.DriverTarget(
        ups_id=str(uuid.uuid4()),
        access_mode="host",
        driver="usbhid-ups",
        port="auto",
        poll_interval_seconds=17,
    )
    assert service._get_poll_state(target.ups_id) == {}

    service._mark_poll_success(target, now_ts=1000)

    state = service._get_poll_state(target.ups_id)
    assert state["consecutive_failures"] == 0
    assert state["last_success_at"] == 1000
    assert state["next_poll_at"] == 1017


def test_nut_node_ops_recovery_requires_redispatch(nut_env):
    """recovery=re_dispatch_node_action：缓存丢失后状态回到未确认，调用方需重派。"""
    service = driver_mod.NutDriverService(nut_env.ctx)
    ups_id = str(uuid.uuid4())
    service._record_node_operation(
        request_id="lost-op",
        action="instcmd",
        node_uuid="node-1",
        ups_id=ups_id,
        action_kind="load.off",
    )
    nut_env.ctx.cache.namespace("nut_node_ops").delete(key=CacheKey({"request_id": "lost-op"}))

    assert service.command_status(ups_id=ups_id, request_id="lost-op") == {
        "confirmed": False,
        "state": "running",
    }


def test_nut_node_output_recovery_ignores_partial_output(nut_env):
    """recovery=ignore_partial_output：缺失节点操作时丢弃孤立输出片段。"""
    service = driver_mod.NutDriverService(nut_env.ctx)

    service.handle_node_output_chunk({
        "request_id": "missing-op",
        "stream": "stdout",
        "text": "device: 1\n",
    })
    result = service.handle_node_action_completed(
        "node-1",
        {
            "request_id": "missing-op",
            "action": "discover",
            "status": "succeeded",
            "result": {"enumerated": {}},
        },
    )

    assert result["devices"] == []


def test_shutdown_requires_authenticated_acceptance_before_offline_confirmation(nut_env, monkeypatch):
    """验证关机完成判定需节点回执被接受、延时到期且节点确认离线，跨节点回执被拒绝。"""
    service = driver_mod.NutDriverService(nut_env.ctx)
    node = "node-shutdown"
    request_id = "shutdown-receipt"
    clock = {"now": 100}
    monkeypatch.setattr(driver_mod.time, "time", lambda: clock["now"])
    monkeypatch.setattr(type(nut_env.ctx.nodes), "count", lambda *args, **kwargs: SimpleNamespace(total=1, online=0))
    service._record_node_operation(request_id=request_id, action="protection_action", node_uuid=node, ups_id=str(uuid.uuid4()), action_kind="shutdown_node", not_before=120)
    clock["now"] = 130
    assert service.protection_status(node_uuid=node, request_id=request_id) == {"confirmed": False, "state": "running"}
    data = {"request_id": request_id, "action": "protection_action", "status": "succeeded", "result": {"ok": True, "status": "scheduled", "action_kind": "shutdown_node"}}
    with pytest.raises(ValueError, match="作用域"):
        service.handle_node_action_completed("other-node", data)
    service.handle_node_action_completed(node, data)
    clock["now"] = 110
    assert service.protection_status(node_uuid=node, request_id=request_id)["confirmed"] is False
    clock["now"] = 130
    assert service.protection_status(node_uuid=node, request_id=request_id) == {"confirmed": True, "state": "succeeded"}
    nut_env.ctx.cache.namespace("nut_node_ops").delete(key=CacheKey({"request_id": request_id}))
    assert service.protection_status(node_uuid=node, request_id=request_id)["confirmed"] is False


@pytest.mark.parametrize("status, ok, kind", [("cancelled", False, "shutdown_node"), ("failed", False, "shutdown_node"), ("scheduled", True, "stop_vms")])
def test_unaccepted_shutdown_receipt_cannot_complete_from_offline(nut_env, monkeypatch, status, ok, kind):
    """验证取消/失败/动作类型不符的回执均不能把保护状态判定为已完成。"""
    service = driver_mod.NutDriverService(nut_env.ctx)
    monkeypatch.setattr(type(nut_env.ctx.nodes), "count", lambda *args, **kwargs: SimpleNamespace(total=1, online=0))
    service._record_node_operation(request_id="shutdown-negative", action="protection_action", node_uuid="node-shutdown", ups_id=str(uuid.uuid4()), action_kind="shutdown_node")
    service.handle_node_action_completed("node-shutdown", {"request_id": "shutdown-negative", "action": "protection_action", "status": "succeeded", "result": {"ok": ok, "status": status, "action_kind": kind}})
    assert service.protection_status(node_uuid="node-shutdown", request_id="shutdown-negative") != {"confirmed": True, "state": "succeeded"}


def test_capability_read_falls_back_to_individual_budgets(nut_env):
    """验证批量 LIST VAR/RW/CMD 超行数上限时回退为逐条单独查询。"""
    calls = []

    def responder(req):
        """记录批量命令；命令数超过 1 时抛错以触发逐条回退查询。"""
        calls.append(req.commands)
        if len(req.commands) > 1:
            raise ValueError("响应总行数超过上限")
        command = req.commands[0]
        return {"responses": [[f"BEGIN {command}", f"END {command}"]]}

    nut_env.ctx.host_process.loopback_responder = responder
    client = nut_transport_mod.build_host_nut_client(nut_env.ctx.host_process)
    assert client.list_capabilities("rack1") == ((), (), ())
    assert [len(batch) for batch in calls] == [3, 1, 1, 1]


def test_host_loopback_transport_and_nut_client_auth_batch(nut_env) -> None:
    """验证回环传输下凭据批处理前置命令顺序与 LIST VAR 解析结果。"""
    captured_batches: list[list[str]] = []

    def responder(req):
        """记录命令批次并回放凭据 OK 与 LIST VAR 变量响应。"""
        cmds = list(req.commands)
        captured_batches.append(cmds)
        responses = []
        for cmd in cmds:
            if cmd == "LIST VAR rack1":
                responses.append(
                    [
                        "BEGIN LIST VAR rack1",
                        'VAR rack1 ups.status "OL"',
                        'VAR rack1 battery.charge "100"',
                        'VAR rack1 input.voltage "229.5"',
                        "END LIST VAR rack1",
                    ]
                )
            else:
                responses.append(["OK"])
        return {"responses": responses}

    nut_env.ctx.host_process.loopback_responder = responder
    client = nut_transport_mod.build_host_nut_client(
        nut_env.ctx.host_process,
        port=13493,
        username="upsmon_admin",
        password="super_secret_password",
    )
    vars_list = client.list_vars("rack1")
    assert {v.name: v.value for v in vars_list}["battery.charge"] == "100"

    res = client.instcmd("rack1", "test.battery.start.quick")
    assert res.ok is True
    assert captured_batches[-1][0] == "USERNAME upsmon_admin"
    assert captured_batches[-1][1] == "PASSWORD super_secret_password"
    assert captured_batches[-1][2] == "INSTCMD rack1 test.battery.start.quick"


def test_driver_service_host_and_snmp_end_to_end(nut_env) -> None:
    """验证宿主机/SNMP 模式端到端：注册运行时、配置应用、快照、能力探测、指令与移除清理。"""
    svc = driver_mod.NutDriverService(nut_env.ctx)
    assert isinstance(svc, contracts.DriverPort)

    # 先注册宿主机运行时包
    hooks_mod.api_nut_register_runtime(None,
        {
            "version": "2.8.2",
            "arch": "x86_64",
            "archive_path": "/tmp/nut-runtime-2.8.2-x86_64.tar.gz",
            "manifest": {"name": "nut-runtime", "version": "2.8.2", "arch": "x86_64"},
        }
    )

    ups_id = str(uuid.uuid4())
    nut_env.host.gateway.secrets[("ups_conn", ups_id)] = json.dumps(
        {"community": "snmp_comm_never_leak", "nut_password": "nut_pw_never_leak"}
    )
    target = contracts.DriverTarget(
        ups_id=ups_id,
        access_mode="network",
        driver="snmp-ups",
        port="192.168.50.10",
        ups_name="core_snmp",
        params={"snmp_version": "v2c", "ups_name": "core_snmp"},
        secret_ref=f"plugin-secret://ups-driver-nut/ups_conn/{ups_id}",
        poll_interval_seconds=10,
    )
    apply_res = svc.apply_config(target)
    assert apply_res.ok is True
    assert apply_res.applied_ups_name == "core_snmp"
    assert "nut-drv-core_snmp" in nut_env.ctx.host_process.processes
    assert "nut-upsd" in nut_env.ctx.host_process.processes

    # 验证持久化存储中不含明文凭据
    from src.plugin_sdk.data import DataQuery

    rows = nut_env.ctx.data.repository("NutManagedTarget").list(DataQuery()).records
    assert len(rows) == 1
    assert "snmp_comm_never_leak" not in str(rows[0].fields["params_json"])

    # 模拟本机 upsd 响应 snapshot / probe_capabilities / instcmd
    batches = []

    def loopback(req):
        """模拟本机 upsd：回放 LIST VAR/RW/CMD 与认证、INSTCMD 的 OK 响应。"""
        batches.append(tuple(req.commands))
        resps = []
        for cmd in req.commands:
            if cmd == "LIST VAR core_snmp":
                resps.append(
                    [
                        "BEGIN LIST VAR core_snmp",
                        'VAR core_snmp ups.status "OL CHRG"',
                        'VAR core_snmp battery.charge "98"',
                        'VAR core_snmp ups.load "22"',
                        "END LIST VAR core_snmp",
                    ]
                )
            elif cmd == "LIST RW core_snmp":
                resps.append(
                    [
                        "BEGIN LIST RW core_snmp",
                        'RW core_snmp battery.charge.low "20"',
                        "END LIST RW core_snmp",
                    ]
                )
            elif cmd == "LIST CMD core_snmp":
                resps.append(
                    [
                        "BEGIN LIST CMD core_snmp",
                        "CMD core_snmp beeper.mute",
                        "CMD core_snmp test.battery.start.quick",
                        "END LIST CMD core_snmp",
                    ]
                )
            elif cmd.startswith("USERNAME ") or cmd.startswith("PASSWORD ") or cmd.startswith("INSTCMD "):
                resps.append(["OK"])
            else:
                resps.append(["OK"])
        return {"responses": resps}

    nut_env.ctx.host_process.loopback_responder = loopback
    snap = svc.snapshot(target)
    assert snap.comm_ok is True
    assert snap.raw_status == "OL CHRG"
    assert snap.variables["battery.charge"] == "98"

    batches.clear()
    cap_report = svc.probe_capabilities(target)
    assert batches == [("LIST VAR core_snmp", "LIST RW core_snmp", "LIST CMD core_snmp")]
    assert "beeper.mute" in cap_report.instcmds
    assert "battery.charge.low" in cap_report.writable_vars
    assert any(api == "ups.driver.report_capabilities" for _tgt, api, _pl in nut_env.ctx.plugins.calls)

    cmd_res = svc.instcmd(
        target,
        contracts.DriverInstcmdRequest(ups_id=ups_id, command="beeper.mute"),
    )
    assert cmd_res.ok is True
    assert "nut_pw_never_leak" not in cmd_res.message

    # 移除配置后应停止全部宿主托管进程
    rem_res = svc.apply_config(target, remove=True)
    assert rem_res.ok is True
    assert nut_env.ctx.host_process.processes["nut-upsd"]["status"] == "stopped"


def test_node_mode_uses_node_actions_never_loopback_tcp_and_poll_backoff(nut_env) -> None:
    """验证节点模式全走 node_action 派发、回执作用域校验、主动回报转报与轮询指数退避。"""
    svc = driver_mod.NutDriverService(nut_env.ctx)
    node_uuid = str(uuid.uuid4())
    node_ups_id = str(uuid.uuid4())

    node_target = contracts.DriverTarget(
        ups_id=node_ups_id,
        access_mode="node",
        node_uuid=node_uuid,
        driver="usbhid-ups",
        port="auto",
        ups_name="node_apc",
        params={"vendorid": "051d", "productid": "0002", "ups_name": "node_apc"},
        poll_interval_seconds=10,
    )
    res = svc.apply_config(node_target)
    assert res.ok is True
    assert res.error_code == "DISPATCHED"
    # 节点模式下绝不调用宿主机 loopback TCP
    assert len(nut_env.ctx.host_process.loopback_calls) == 0
    assert nut_env.ctx.ops.dispatched[-1]["action"] == "plugin:ups-driver-nut:apply_config"
    sent_payload = nut_env.ctx.ops.dispatched[-1]["payload"]
    assert "LISTEN 127.0.0.1 3493" in sent_payload["configs"]["upsd_conf"]
    assert sent_payload["devices"] == [{"vendor_id": "051d", "product_id": "0002", "mode": "0660"}]

    # snapshot 走 node_action，不直连节点 3493
    snap_res = svc.snapshot(node_target)
    assert snap_res.raw_status == "PENDING"
    assert nut_env.ctx.ops.dispatched[-1]["action"] == "plugin:ups-driver-nut:snapshot"
    assert len(nut_env.ctx.host_process.loopback_calls) == 0

    # probe_capabilities 节点模式下派发 probe_capabilities 并记录 request_id
    probe_res = svc.probe_capabilities(node_target)
    assert nut_env.ctx.ops.dispatched[-1]["action"] == "plugin:ups-driver-nut:probe_capabilities"
    dispatched_probe = nut_env.ctx.ops.dispatched[-1]
    assert dispatched_probe["payload"] == {
        "ups_id": node_ups_id,
        "ups_name": "node_apc",
        "port": 3493,
    }
    assert probe_res.quirks == (f"node_dispatched:{dispatched_probe['request_id']}",)
    assert len(nut_env.ctx.host_process.loopback_calls) == 0

    for invalid_node, invalid_ups in [(str(uuid.uuid4()), node_ups_id), (node_uuid, str(uuid.uuid4()))]:
        with pytest.raises(ValueError, match="作用域|不属于"):
            svc.handle_node_capabilities_report(invalid_node, {
                "request_id": dispatched_probe["request_id"], "ups_id": invalid_ups,
                "variables": [], "instcmds": [],
            })

    # 节点主动回报 capabilities_report -> 转报 ups-core ups.driver.report_capabilities
    cap_ack = hooks_mod.on_node_capabilities_report(None,
        {
            "node_uuid": node_uuid,
            "data": {
                "request_id": dispatched_probe["request_id"],
                "ups_name": "node_apc",
                "variables": ["ups.status", "battery.charge"],
                "instcmds": ["beeper.mute", "test.battery.start.quick"],
                "writable_vars": {"battery.charge.low": {"value": "20", "type": "string"}},
                "quirks": [],
            },
        }
    )
    assert cap_ack["reported"] is True
    assert cap_ack["ups_id"] == node_ups_id
    cap_calls = [
        p for _t, api, p in nut_env.ctx.plugins.calls if api == "ups.driver.report_capabilities"
    ]
    assert cap_calls[-1]["ups_id"] == node_ups_id
    assert "beeper.mute" in cap_calls[-1]["instcmds"]
    assert cap_calls[-1]["writable_vars"]["battery.charge.low"]["value"] == "20"

    # 节点主动回报 snapshot_report -> 上报 ups-core
    report_ack = hooks_mod.on_node_snapshot_report(None,
        {
            "node_uuid": node_uuid,
            "data": {
                "ups_name": "node_apc",
                "variables": {"ups.status": "OB DISCHRG", "battery.charge": "65"},
            },
        }
    )
    assert report_ack["reported"] is True
    snap_calls = [p for _t, api, p in nut_env.ctx.plugins.calls if api == "ups.driver.report_snapshot"]
    assert snap_calls[-1]["raw_status"] == "OB DISCHRG"
    assert snap_calls[-1]["variables"]["battery.charge"] == "65"

    # poll_all 指数退避验证：增加一个宿主失败目标，连续失败后在退避窗口内被跳过
    hooks_mod.api_nut_register_runtime(None,
        {
            "version": "2.8.2",
            "arch": "x86_64",
            "archive_path": "/tmp/nut-runtime.tar.gz",
            "manifest": {"name": "nut-runtime", "version": "2.8.2", "arch": "x86_64"},
        }
    )
    bad_host_target = contracts.DriverTarget(
        ups_id=str(uuid.uuid4()),
        access_mode="host",
        driver="usbhid-ups",
        port="auto",
        ups_name="bad_host_ups",
        poll_interval_seconds=10,
    )
    svc.apply_config(bad_host_target)

    def failing_loopback(_req):
        """模拟 upsd 超时，用于验证失败退避窗口。"""
        raise TimeoutError("simulated upsd timeout")

    nut_env.ctx.host_process.loopback_responder = failing_loopback
    r1 = svc.poll_all(now_ts=1000.0)
    assert r1["errors"] == 1
    # +5s 内在 10s 退避窗中应跳过
    r2 = svc.poll_all(now_ts=1005.0)
    assert r2["skipped_backoff"] >= 1
    # +11s 到期后第 2 次失败，退避拉长到 20s；+25s（< 1011+20）仍被跳过
    r3 = svc.poll_all(now_ts=1011.0)
    assert r3["errors"] == 1
    r4 = svc.poll_all(now_ts=1025.0)
    assert r4["skipped_backoff"] >= 1


def test_hooks_ignore_non_nut_and_routes_reject_unknown_fields_and_scope(nut_env) -> None:
    """验证非 nut 驱动 Hook 返回 None、路由拒绝未知字段与越权进程日志查询。"""
    # 非 nut 驱动 Hook 返回 None 互不干扰
    assert hooks_mod.hook_nut_apply_config(None, target={}, driver_kind="apcupsd") is None
    assert hooks_mod.hook_nut_snapshot(None, target={}, driver_kind="snmp") is None
    assert hooks_mod.hook_nut_instcmd(None, target={}, request={}, driver_kind="snmp") is None

    # 路由未知字段拒绝
    resp_bad = routes_mod.register_runtime_route(
        nut_env.ctx,
        FakeRequest(
            method="POST",
            path="/runtimes/register",
            data={
                "version": "2.8.2",
                "arch": "x86_64",
                "archive_path": "/tmp/a.tar.gz",
                "injected_extra": "boom",
            },
        ),
    )
    assert resp_bad["status"] == 0
    assert resp_bad["status_code"] == 400

    # 进程日志越权查询非 NUT 进程应拒绝
    resp_idor = routes_mod.process_logs_route(
        nut_env.ctx,
        FakeRequest(method="GET", path="/processes/logs", query_params={"process_name": "host-sshd"}),
    )
    assert resp_idor["status"] == 0
    assert resp_idor["status_code"] == 400

    # 合法注册路由 + worker 入口检查
    resp_ok = routes_mod.register_runtime_route(
        nut_env.ctx,
        FakeRequest(
            method="POST",
            path="/runtimes/register",
            data={
                "version": "2.8.2",
                "arch": "x86_64",
                "archive_path": "/tmp/a.tar.gz",
                "manifest": {"name": "nut-runtime", "version": "2.8.2", "arch": "x86_64"},
            },
        ),
    )
    assert resp_ok["status"] == 1
    assert init_mod.poll_all_worker({})["total_targets"] == 0


def test_discover_vendor_match_enrichment_node_discover_report_and_ups_id_validation(nut_env) -> None:
    """验证 ups_id 安全校验、厂商匹配只读增强（含容错）与节点发现回流上报链路。"""
    svc = driver_mod.NutDriverService(nut_env.ctx)

    # 1. DriverTarget.ups_id 兼容 UUID 与安全非 UUID 设备 ID，拒绝控制字符与路径分隔符
    non_uuid_target = contracts.DriverTarget.from_payload(
        {
            "ups_id": "ups-node_01",
            "access_mode": "node",
            "node_uuid": str(uuid.uuid4()),
            "driver": "usbhid-ups",
            "port": "auto",
            "ups_name": "rack_apc",
        }
    )
    assert non_uuid_target.ups_id == "ups-node_01"

    uuid_val = str(uuid.uuid4())
    uuid_target = contracts.DriverTarget.from_payload(
        {
            "ups_id": uuid_val,
            "access_mode": "host",
            "driver": "usbhid-ups",
            "port": "auto",
        }
    )
    assert uuid_target.ups_id == uuid_val

    for bad_ups_id in ("", "   ", "../escape", "ups/1", "ups\\1", "ups\n1", "ups\x00", "a" * 65, "ups 1"):
        with pytest.raises(ValueError):
            contracts.DriverTarget.from_payload(
                {
                    "ups_id": bad_ups_id,
                    "access_mode": "host",
                    "driver": "usbhid-ups",
                    "port": "auto",
                }
            )

    # 2. 宿主机 discover 调用 ups.vendor.match 做只读增强，且支持异常容错
    hooks_mod.api_nut_register_runtime(None,
        {
            "version": "2.8.2",
            "arch": "x86_64",
            "archive_path": "/tmp/nut-runtime-2.8.2-x86_64.tar.gz",
            "manifest": {"name": "nut-runtime", "version": "2.8.2", "arch": "x86_64"},
        }
    )
    nut_env.ctx.host_process.exec_responder = lambda _req: {
        "exit_code": 0,
        "stdout": '[nutdev1]\n\tdriver = "usbhid-ups"\n\tport = "auto"\n\tvendorid = "051d"\n\tproductid = "0002"\n',
        "stderr": "",
        "timed_out": False,
    }

    orig_call_api = nut_env.ctx.plugins.call_api

    def vendor_match_call_api(target_plugin_id: str, api_name: str, payload=None):
        """伪造 plugins.call_api：对 ups.vendor.match 返回匹配的 apc 画像。"""
        nut_env.ctx.plugins.calls.append((target_plugin_id, api_name, payload))
        if api_name == "ups.vendor.match":
            return {
                "matched": True,
                "score": 90,
                "profile": {
                    "vendor_id": "apc",
                    "driver_templates": [
                        {"access_mode": "host", "transport": "usb", "driver": "usbhid-ups", "priority": 10}
                    ],
                },
            }
        return {"ok": True, "target": target_plugin_id, "api": api_name}

    nut_env.ctx.plugins.call_api = vendor_match_call_api
    host_disc = svc.discover(contracts.DriverDiscoverRequest(access_mode="host"))
    assert host_disc.ok is True
    assert len(host_disc.devices) == 1
    assert host_disc.devices[0].extra["vendor_id"] == "apc"
    assert host_disc.devices[0].extra["recommended_driver"] == "usbhid-ups"

    # 容错：ups.vendor.match 抛错不阻断 host discover
    def failing_vendor_match(target_plugin_id: str, api_name: str, payload=None):
        """ups.vendor.match 抛错，验证发现流程容错降级。"""
        if api_name == "ups.vendor.match":
            raise RuntimeError("ups-core unavailable")
        return orig_call_api(target_plugin_id, api_name, payload)

    nut_env.ctx.plugins.call_api = failing_vendor_match
    host_disc_fallback = svc.discover(contracts.DriverDiscoverRequest(access_mode="host"))
    assert host_disc_fallback.ok is True
    assert len(host_disc_fallback.devices) == 1
    assert "vendor_id" not in host_disc_fallback.devices[0].extra

    # 3. 节点 discover_report 回流：先调 ups.vendor.match 补充厂商信息，再调 ups.driver.report_discovery
    nut_env.ctx.plugins.call_api = vendor_match_call_api
    node_uuid = str(uuid.uuid4())
    disc_ack = hooks_mod.on_node_discover_report(None,
        {
            "node_uuid": node_uuid,
            "data": {
                "request_id": "req-node-disc-42",
                "ok": True,
                "devices": [
                    {
                        "driver": "usbhid-ups",
                        "port": "auto",
                        "vendor_id": "051d",
                        "product_id": "0002",
                        "bus_type": "usb",
                    }
                ],
                "error_code": "",
                "error_message": "",
            },
        }
    )
    assert disc_ack["reported"] is True
    assert disc_ack["devices"][0]["extra"]["vendor_id"] == "apc"
    assert disc_ack["devices"][0]["extra"]["recommended_driver"] == "usbhid-ups"
    disc_calls = [
        p for _t, api, p in nut_env.ctx.plugins.calls if api == "ups.driver.report_discovery"
    ]
    assert len(disc_calls) == 1
    assert disc_calls[0]["request_id"] == "req-node-disc-42"
    assert disc_calls[0]["driver_kind"] == "nut"
    assert disc_calls[0]["node_uuid"] == node_uuid
    assert disc_calls[0]["ok"] is True
    assert disc_calls[0]["devices"][0]["extra"]["vendor_id"] == "apc"
    assert disc_calls[0]["error_code"] == ""
    assert disc_calls[0]["error_message"] == ""
