"""ups-core 设备/连接/能力/事件完整业务流与 API 路由测试。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
driver_svc = load_plugin_module("ups-core", "services/driver_service")
vendor_svc = load_plugin_module("ups-core", "services/vendor_service")
device_svc = load_plugin_module("ups-core", "services/device_service")
async_ops = load_plugin_module("ups-core", "services/async_operations")
contracts = load_plugin_module("ups-core", "contracts/__init__")


class _StubNutDriver:
    """NUT 驱动桩，按接入方式返回差异化的发现结果并记录全部调用。"""

    def __init__(self) -> None:
        """初始化配置应用、命令与发现请求的记录列表。"""
        self.applied: list[tuple[str, bool]] = []
        self.commands: list[tuple[str, str]] = []
        self.discover_requests: list[object] = []

    def capabilities(self):
        """返回驱动支持的能力集合。

        Returns:
            含发现、应用配置、快照与 instcmd 能力的 nut 驱动能力对象。
        """
        return contracts.DriverCapability(
            kind="nut",
            display_name="NUT",
            supported_transports=("host", "node", "network"),
            features=frozenset({"discover", "apply_config", "snapshot", "instcmd"}),
        )

    def discover(self, request):
        """按接入方式返回发现结果：node 派发中、network SNMP 扫描、host USB 枚举。

        Args:
            request: 发现请求，含 access_mode 与扫描目标。

        Returns:
            对应接入方式的发现结果；node 模式返回 DISPATCHED 与子请求号。
        """
        self.discover_requests.append(request)
        if request.access_mode == "node":
            return contracts.DriverDiscoverResult(
                ok=True,
                driver_kind="nut",
                devices=(),
                error_code="DISPATCHED",
                error_message="disc-req-node-001",
            )
        if request.access_mode == "network":
            port = request.scan_targets[0] if request.scan_targets else "192.168.1.50"
            return contracts.DriverDiscoverResult(
                ok=True,
                driver_kind="nut",
                devices=(
                    contracts.DiscoveredUpsDevice(
                        port=port,
                        driver="snmp-ups",
                        mfr="APC",
                        model="Smart-UPS 3000 RM",
                        serial="AS12345678",
                        sys_object_id="1.3.6.1.4.1.318.1.3.27",
                        bus_type="snmp",
                    ),
                ),
            )
        return contracts.DriverDiscoverResult(
            ok=True,
            driver_kind="nut",
            devices=(
                contracts.DiscoveredUpsDevice(
                    port="auto",
                    driver="usbhid-ups",
                    vendor_id="051d",
                    product_id="0002",
                    mfr="American Power Conversion",
                    model="Smart-UPS 1500",
                    bus_type="usb",
                ),
            ),
        )

    def apply_config(self, target, *, remove: bool = False):
        """记录配置应用调用。

        Args:
            target: 驱动目标。
            remove: 是否移除配置。

        Returns:
            应用成功的结果对象。
        """
        self.applied.append((target.ups_id, remove))
        return contracts.DriverApplyConfigResult(ok=True, ups_id=target.ups_id, driver_kind="nut")

    def snapshot(self, target):
        """采集一次遥测快照。

        Args:
            target: 驱动目标。

        Returns:
            状态为 OL CHRG 的固定快照。
        """
        return contracts.UpsTelemetrySnapshot(
            ups_id=target.ups_id,
            driver_kind="nut",
            collected_at="2026-12-01T12:00:00+00:00",
            raw_status="OL CHRG",
            variables={"battery.charge": 98.0, "ups.load": 25.0},
        )

    def probe_capabilities(self, target):
        """探测目标设备的能力、可写变量与 quirk。

        Args:
            target: 驱动目标。

        Returns:
            含变量、instcmd、可写变量与 quirk 的能力报告。
        """
        return contracts.DriverCapabilityReport(
            ups_id=target.ups_id,
            driver_kind="nut",
            variables=("battery.charge", "ups.load", "ups.status"),
            instcmds=("beeper.mute", "test.battery.start.quick"),
            writable_vars={"battery.charge.low": {"type": "enum", "values": ["10", "20", "30"]}},
            quirks=("apc_usb_hid_interrupt_poll",),
            probed_at="2026-12-01T12:00:00+00:00",
        )

    def instcmd(self, target, request):
        """记录并执行一次 instcmd 命令。

        Args:
            target: 驱动目标。
            request: 命令请求。

        Returns:
            执行成功的结果对象。
        """
        self.commands.append((target.ups_id, request.command))
        return contracts.DriverInstcmdResult(
            ok=True,
            ups_id=target.ups_id,
            command=request.command,
            message="OK",
        )


def test_full_ups_crud_capabilities_commands_and_events(ups_host) -> None:
    """校验 UPS 全生命周期业务流：创建、能力刷新、命令、告警事件、超时巡检与删除。"""
    host, ctx = ups_host
    driver = _StubNutDriver()
    driver_svc.register_driver_port("nut", driver)

    vendor_svc.register_vendor_profile_from_mapping(
        {
            "vendor_id": "apc",
            "plugin_id": "ups-vendor-apc",
            "display_name": "APC / Schneider",
            "display_name_zh": "APC / 施耐德",
            "match_rules": {
                "usb_vid_pids": [["051d", "*"]],
                "mfr_patterns": ["APC|American Power Conversion"],
            },
            "driver_templates": [
                {"access_mode": "host", "transport": "usb", "driver": "usbhid-ups", "default_port": "auto"}
            ],
        }
    )

    # 1. 创建主机直连 UPS（带 NUT password，应进入 SecretPort）
    create_req = host.request(
        "POST",
        "/devices",
        data={
            "name": "核心机柜 UPS-01",
            "mfr": "American Power Conversion",
            "model": "Smart-UPS 1500",
            "connection": {
                "access_mode": "host",
                "driver": "usbhid-ups",
                "port": "auto",
                "poll_interval": 10,
                "nut_password": "secret-nut-password",
            },
        },
        headers={"Idempotency-Key": "create-ups-01"},
    )
    create_res = routes.route_devices_create(ctx, create_req)
    assert create_res["status"] == 1
    assert create_res["http_status"] == 201
    ups_id = create_res["data"]["id"]
    assert create_res["data"]["vendorId"] == "apc"
    assert create_res["data"]["connections"][0]["hasSecret"] is True
    assert driver.applied == [(ups_id, False)]

    # 2. 刷新能力并执行能力内命令
    cap_res = routes.route_device_refresh_capabilities(
        ctx,
        host.request("POST", f"/devices/{ups_id}/refresh-capabilities"),
        ups_id=ups_id,
    )
    assert cap_res["status"] == 1
    assert cap_res["data"]["status"] == "queued"
    cap_job = async_ops.refresh_capabilities_worker(ctx, {"action_id": cap_res["data"]["request_id"]})
    assert "beeper.mute" in cap_job["capabilities"]["instcmds"]

    cmd_res = routes.route_device_instcmd(
        ctx,
        host.request("POST", f"/devices/{ups_id}/commands", data={"command": "beeper.mute"}),
        ups_id=ups_id,
    )
    assert cmd_res["status"] == 1
    assert cmd_res["data"]["accepted"] is True
    assert driver.commands == []
    commands = load_plugin_module("ups-core", "services/command_service")
    commands.execute_command_worker(ctx, {"action_id": cmd_res["data"]["executionId"]})
    assert driver.commands == [(ups_id, "beeper.mute")]

    # 未在能力列表里的命令拒绝
    bad_cmd = routes.route_device_instcmd(
        ctx,
        host.request("POST", f"/devices/{ups_id}/commands", data={"command": "shutdown.return"}),
        ups_id=ups_id,
    )
    assert bad_cmd["http_status"] == 400

    # 3. 绑定供电节点并查询列表 KPI
    ctx.data.repository("PowerFeed").create(
        CreateRecord({"ups_id": ups_id, "node_uuid": "node-11111111", "psu_slot": "psu1"}),
        idempotency_key="feed-1",
    )

    # 4. 上报电池供电快照 -> 告警事件 + 受影响节点数=1 + 通知
    now_dt = datetime.now(timezone.utc)
    snap_res = device_svc.ingest_telemetry_snapshot(
        ctx,
        contracts.UpsTelemetrySnapshot(
            ups_id=ups_id,
            driver_kind="nut",
            collected_at=now_dt.isoformat(),
            raw_status="OB DISCHRG",
            comm_ok=True,
            variables={"battery.charge": 76.0, "ups.load": 42.0, "ups.temperature": 33.5},
        ),
    )
    assert snap_res["summaryStatus"] == "on_battery"
    assert snap_res["connectionState"] == "connected"
    assert len(host.gateway.messages) >= 1

    list_res = routes.route_devices_list(ctx, host.request("GET", "/devices"))
    assert list_res["data"]["summary"]["total"] == 1
    assert list_res["data"]["summary"]["onBatteryCount"] == 1
    assert list_res["data"]["summary"]["affectedNodeCount"] == 1

    # 5. 事件列表与确认
    events_res = routes.route_events_list(ctx, host.request("GET", "/events", query={"upsId": ups_id}))
    assert events_res["data"]["total"] >= 2
    evt_id = events_res["data"]["items"][0]["id"]
    ack_res = routes.route_event_ack(ctx, host.request("POST", f"/events/{evt_id}/ack", data={"version": 1}), event_id=evt_id)
    assert ack_res["data"]["acknowledged"] is True

    # 6. 超时巡检 -> stale -> 恢复 connected
    future_now = now_dt + timedelta(seconds=35)
    swept = device_svc.sweep_connection_validity(ctx, now=future_now)
    assert swept == 1
    detail_after_sweep = routes.route_device_detail(ctx, host.request("GET", f"/devices/{ups_id}"), ups_id=ups_id)
    assert detail_after_sweep["data"]["summaryStatus"] == "stale"

    recovered = device_svc.ingest_telemetry_snapshot(
        ctx,
        contracts.UpsTelemetrySnapshot(
            ups_id=ups_id,
            driver_kind="nut",
            collected_at=(future_now + timedelta(seconds=5)).isoformat(),
            raw_status="OL",
            comm_ok=True,
            variables={"battery.charge": 88.0, "ups.load": 30.0},
        ),
    )
    assert recovered["connectionState"] == "connected"
    assert recovered["summaryStatus"] == "online"

    # 7. 更新与删除（带 CAS version）
    upd_res = routes.route_device_update(
        ctx,
        host.request(
            "PUT",
            f"/devices/{ups_id}",
            data={"version": detail_after_sweep["data"]["version"] + 1, "location": "机房 B-02"},
        ),
        ups_id=ups_id,
    )
    assert upd_res["status"] == 1
    assert upd_res["data"]["location"] == "机房 B-02"

    del_res = routes.route_device_delete(
        ctx,
        host.request("DELETE", f"/devices/{ups_id}", data={"version": upd_res["data"]["version"]}),
        ups_id=ups_id,
    )
    assert del_res["status"] == 1
    assert driver.applied[-1] == (ups_id, True)
    assert ctx.data.repository("UpsConnection").count(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),))) == 0


def test_injected_driver_port_forwards_remove_kwarg(ups_host) -> None:
    """校验应用配置时 remove 关键字参数被正确透传到驱动 Port。"""
    _host, ctx = ups_host
    driver = _StubNutDriver()
    driver_svc.register_driver_port("nut", driver)
    target = contracts.DriverTarget(
        ups_id="ups-remove-test",
        access_mode="host",
        driver="usbhid-ups",
        port="auto",
    )

    res_add = driver_svc.invoke_driver_apply_config(ctx, target, driver_kind="nut", remove=False)
    res_rem = driver_svc.invoke_driver_apply_config(ctx, target, driver_kind="nut", remove=True)
    assert res_add is not None and res_add.ok is True
    assert res_rem is not None and res_rem.ok is True
    assert driver.applied == [("ups-remove-test", False), ("ups-remove-test", True)]


def test_discover_network_sync_and_node_async_report_flow(ups_host) -> None:
    """校验网络同步扫描、节点异步派发与驱动回流上报的完整发现链路。"""
    host, ctx = ups_host
    hooks = load_plugin_module("ups-core", "hooks")
    driver = _StubNutDriver()
    driver_svc.register_driver_port("nut", driver)

    vendor_svc.register_vendor_profile_from_mapping(
        {
            "vendor_id": "apc",
            "plugin_id": "ups-vendor-apc",
            "display_name": "APC / Schneider",
            "display_name_zh": "APC / 施耐德",
            "match_rules": {
                "usb_vid_pids": [["051d", "*"]],
                "snmp_sys_oid_prefixes": ["1.3.6.1.4.1.318"],
                "mfr_patterns": ["APC|American Power Conversion"],
            },
        }
    )

    # 1. network 模式携带 scan_targets 与 timeout_seconds 同步扫描 + 厂商摘要附带
    net_res = routes.route_discover(
        ctx,
        host.request(
            "POST",
            "/discover",
            data={
                "access_mode": "network",
                "scan_targets": ["192.168.10.0/24", "192.168.10.50"],
                "timeout_seconds": 25,
            },
        ),
    )
    assert net_res["status"] == 1
    assert net_res["data"]["status"] == "queued"
    assert driver.discover_requests == []
    net_res["data"] = async_ops.discover_worker(ctx, {"action_id": net_res["data"]["request_id"]})
    assert net_res["data"]["total"] == 1
    assert net_res["data"]["pending_request_ids"] == []
    assert net_res["data"]["errors"] == []
    net_dev = net_res["data"]["items"][0]
    assert net_dev["port"] == "192.168.10.0/24"
    assert net_dev["driver"] == "snmp-ups"
    assert net_dev["matched_vendor_id"] == "apc"
    assert net_dev["matched_vendor_name"] == "APC / 施耐德"
    assert driver.discover_requests[-1].scan_targets == ("192.168.10.0/24", "192.168.10.50")
    assert driver.discover_requests[-1].timeout_seconds == 25

    # 2. node 模式派发异步发现 -> 返回 pending_request_ids，查询状态为 pending
    node_res = routes.route_discover(
        ctx,
        host.request(
            "POST",
            "/discover",
            data={"access_mode": "node", "node_uuid": "node-11111111", "timeout_seconds": 30},
        ),
    )
    assert node_res["status"] == 1
    assert node_res["data"]["total"] == 0
    parent_request = node_res["data"]["request_id"]
    node_result = async_ops.discover_worker(ctx, {"action_id": parent_request})
    assert node_result["pending_request_ids"] == ["disc-req-node-001"]

    pending_status = routes.route_discover_status(
        ctx,
        host.request("GET", "/discover/disc-req-node-001"),
        request_id="disc-req-node-001",
    )
    assert pending_status["status"] == 1
    assert pending_status["data"]["status"] == "pending"
    assert pending_status["data"]["total"] == 0

    # 3. 驱动通过 @plugin_api("ups.driver.report_discovery") 回流结果 -> 缓存更新 + SSE 推送
    reported = hooks.api_driver_report_discovery(None,
        {
            "request_id": "disc-req-node-001",
            "driver_kind": "nut",
            "node_uuid": "node-11111111",
            "ok": True,
            "devices": [
                {
                    "port": "/dev/usb/hiddev0",
                    "driver": "usbhid-ups",
                    "vendor_id": "051d",
                    "product_id": "0002",
                    "mfr": "American Power Conversion",
                    "model": "Smart-UPS 1500",
                    "serial": "AS998877",
                    "bus_type": "usb",
                }
            ],
            "error_code": "",
            "error_message": "",
        }
    )
    assert reported["status"] == "completed"
    assert reported["total"] == 1
    assert reported["items"][0]["matched_vendor_id"] == "apc"

    completed_status = routes.route_discover_status(
        ctx,
        host.request("GET", "/discover/disc-req-node-001"),
        request_id="disc-req-node-001",
    )
    assert completed_status["data"]["status"] == "completed"
    assert completed_status["data"]["total"] == 1
    assert completed_status["data"]["items"][0]["serial"] == "AS998877"
    parent_result = async_ops.discover_worker(ctx, {"action_id": parent_request})
    assert parent_result["status"] == "completed"
    assert parent_result["items"][0]["serial"] == "AS998877"

    stream_events = host.gateway.streams.get("plugin/ups-core/status") or []
    disc_events = [evt for evt in stream_events if evt["event_type"] == "ups.discovery.completed"]
    child_events = [event for event in disc_events if event["data"]["request_id"] == "disc-req-node-001"]
    assert len(child_events) == 1
    assert child_events[0]["data"]["total"] == 1

    # 4. 失败回执写入 status=failed
    fail_report = hooks.api_driver_report_discovery(None,
        {
            "request_id": "disc-req-node-002",
            "driver_kind": "nut",
            "node_uuid": "node-11111111",
            "ok": False,
            "devices": [],
            "error_code": "NODE_OFFLINE",
            "error_message": "节点离线",
        }
    )
    assert fail_report["status"] == "failed"
    failed_status = routes.route_discover_status(
        ctx,
        host.request("GET", "/discover/disc-req-node-002"),
        request_id="disc-req-node-002",
    )
    assert failed_status["data"]["status"] == "failed"
    assert failed_status["data"]["error_code"] == "NODE_OFFLINE"


def test_large_device_mode_filter_and_summary_pagination(ups_host, monkeypatch):
    host, ctx = ups_host
    devices = ctx.data.repository("UpsDevice")
    connections = ctx.data.repository("UpsConnection")
    feeds = ctx.data.repository("PowerFeed")
    expected = set()
    for index in range(241):
        device = devices.create(CreateRecord({"name": f"UPS-{index:03d}", "summary_status": "on_battery"}),
                                idempotency_key=f"bulk-device-{index}")
        uid = str(device.key.id)
        connections.create(CreateRecord({"ups_id": uid, "access_mode": "network" if index < 211 else "host"}),
                           idempotency_key=f"bulk-conn-{index}")
        feeds.create(CreateRecord({"ups_id": uid, "node_uuid": f"node-{index:03d}", "enabled": True}),
                     idempotency_key=f"bulk-feed-{index}")
        if index < 211:
            expected.add(uid)
    connections.create(CreateRecord({"ups_id": uid, "access_mode": "host"}), idempotency_key="bulk-duplicate")
    feeds.create(CreateRecord({"ups_id": uid, "node_uuid": "node-000", "enabled": True}), idempotency_key="bulk-duplicate-feed")
    feeds.create(CreateRecord({"ups_id": uid, "node_uuid": "disabled-node", "enabled": False}), idempotency_key="bulk-disabled-feed")
    observed_live = []
    monkeypatch.setattr(device_svc, "get_or_rebuild_live_state", lambda _ctx, uid: observed_live.append(uid))
    Filter = load_plugin_module("ups-core", "serializers").UpsListFilter
    result = device_svc.list_ups_devices(ctx, Filter(access_mode="network", page=11, page_size=20))
    assert result["total"] == 211
    assert len(result["items"]) == 11
    assert result["summary"] == {"total": 241, "onBatteryCount": 241, "alertCount": 241, "affectedNodeCount": 241}
    assert len(observed_live) == 11
    assert {item["id"] for item in result["items"]} <= expected
    host_result = device_svc.list_ups_devices(ctx, Filter(access_mode="host", page=2, page_size=20))
    assert host_result["total"] == 30
    assert len(host_result["items"]) == 10
    tail = device_svc.list_ups_devices(ctx, Filter(access_mode="network", keyword="UPS-000"))
    assert tail["total"] == 1 and tail["items"][0]["name"] == "UPS-000"
    empty = device_svc.list_ups_devices(ctx, Filter(access_mode="node"))
    assert empty["total"] == 0 and empty["items"] == []


def test_connection_tail_is_preserved_after_200_connections(ups_host, monkeypatch):
    _, ctx = ups_host
    devices = ctx.data.repository("UpsDevice")
    connections = ctx.data.repository("UpsConnection")
    first = devices.create(CreateRecord({"name": "First"}), idempotency_key="connection-tail-first")
    second = devices.create(CreateRecord({"name": "Second"}), idempotency_key="connection-tail-second")
    for i in range(201):
        connections.create(CreateRecord({"ups_id": str(first.key.id), "access_mode": "host"}),
                           idempotency_key=f"connection-tail-{i}")
    connections.create(CreateRecord({"ups_id": str(second.key.id), "access_mode": "network"}),
                       idempotency_key="connection-tail-last")
    monkeypatch.setattr(device_svc, "get_or_rebuild_live_state", lambda *_: None)
    Filter = load_plugin_module("ups-core", "serializers").UpsListFilter
    result = device_svc.list_ups_devices(ctx, Filter())
    by_id = {item["id"]: item for item in result["items"]}
    assert by_id[str(second.key.id)]["primaryConnection"]["accessMode"] == "network"
    result = device_svc.list_ups_devices(ctx, Filter(access_mode="network"))
    assert result["total"] == 1 and result["items"][0]["id"] == str(second.key.id)
