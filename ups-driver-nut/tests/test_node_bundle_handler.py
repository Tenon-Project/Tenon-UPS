"""ups-driver-nut node_bundle (`node/handler.py`) 沙箱与全动作单测。"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ups_driver_nut_test_support import NODE_ROOT, PLUGIN_DIR


class FakeNodeRuntimePort:
    """模拟 `NodePluginRuntimePort` 全方法，记录并校验路径/权限/服务/进程调用。"""

    def __init__(self, root: Path) -> None:
        """以临时目录为根初始化各作用域的记录容器与默认枚举载荷。"""
        self.root = root
        self.json_store: dict[tuple[str, str, str], Any] = {}
        self.text_store: dict[tuple[str, str, str], tuple[str, int]] = {}
        self.existing: set[tuple[str, str, str]] = set()
        self.downloaded: list[dict[str, Any]] = []
        self.extracted: list[dict[str, Any]] = []
        self.grants: list[dict[str, Any]] = []
        self.revoked: list[str] = []
        self.services: dict[str, dict[str, Any]] = {}
        self.stopped_services: list[str] = []
        self.process_calls: list[dict[str, Any]] = []
        self.process_responder = None
        self.shutdown_calls: list[dict[str, Any]] = []
        self.cancel_shutdown_calls: list[dict[str, Any]] = []
        self.enumerated_payload: dict[str, Any] = {
            "usb_devices": [
                {"vendor_id": "051d", "product_id": "0002", "serial": "APC001", "bus_num": 1}
            ],
            "serial_ports": [],
        }

    def ensure_directory(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """创建目录并返回路径字符串。"""
        path = self.root / scope / resource_id / relative_path
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    def resolve_path(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """返回作用域内相对路径的绝对路径解析结果。"""
        rel = "" if relative_path in {"", "."} else relative_path
        return str((self.root / scope / resource_id / rel).resolve())

    def exists(self, scope: str, resource_id: str, relative_path: str = "") -> bool:
        """判断三元组是否已登记（存在集合或 JSON/文本存储）。"""
        key = (scope, resource_id, relative_path)
        return key in self.existing or key in self.json_store or key in self.text_store

    def read_json(self, scope: str, resource_id: str, relative_path: str) -> Any:
        """读取已存储的 JSON 数据。"""
        return self.json_store[(scope, resource_id, relative_path)]

    def write_json(self, scope: str, resource_id: str, relative_path: str, payload: Any) -> None:
        """深拷贝存储 JSON 数据并登记存在标记。"""
        key = (scope, resource_id, relative_path)
        self.json_store[key] = json.loads(json.dumps(payload))
        self.existing.add(key)

    def read_text(self, scope: str, resource_id: str, relative_path: str) -> str:
        """读取已存储的文本内容与权限元组中的文本部分。"""
        return self.text_store[(scope, resource_id, relative_path)][0]

    def write_text(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        content: str,
        *,
        mode: int = 0o640,
    ) -> None:
        """存储文本与权限模式并登记存在标记。"""
        key = (scope, resource_id, relative_path)
        self.text_store[key] = (content, mode)
        self.existing.add(key)

    async def download(self, **kwargs) -> dict[str, Any]:
        """记录下载请求并返回含 sha256 的成功占位结果。"""
        self.downloaded.append(dict(kwargs))
        self.existing.add((kwargs["scope"], kwargs["resource_id"], kwargs["relative_path"]))
        return {"ok": True, "sha256": kwargs["sha256"]}

    def extract_tar(self, **kwargs) -> None:
        """记录解压请求并模拟写入运行时清单与标准二进制。"""
        self.extracted.append(dict(kwargs))
        target_scope = kwargs["target_scope"]
        target_id = kwargs["target_id"]
        # 模拟解压出 NUT 运行时标准清单与二进制文件
        self.write_json(
            target_scope,
            target_id,
            "manifest.json",
            {
                "name": "nut-runtime",
                "version": "2.8.2",
                "arch": "x86_64",
                "manifest_sha256": "c" * 64,
            },
        )
        for rel in (
            "bin/upsd",
            "bin/upsc",
            "bin/upscmd",
            "bin/nut-scanner",
            "libexec/usbhid-ups",
        ):
            self.existing.add((target_scope, target_id, rel))

    async def enumerate_devices(self) -> dict[str, Any]:
        """返回预置的设备枚举载荷副本。"""
        return dict(self.enumerated_payload)

    async def grant_device_access(self, **kwargs) -> dict[str, Any]:
        """记录设备授权请求并返回带 rule_id 的授权条目。"""
        rule_id = f"rule-{len(self.grants) + 1}"
        entry = {"rule_id": rule_id, **kwargs}
        self.grants.append(entry)
        return entry

    async def revoke_device_access(self, rule_id: str) -> None:
        """记录被撤销的设备授权规则 id。"""
        self.revoked.append(rule_id)

    async def start_managed_service(self, **kwargs) -> dict[str, Any]:
        """记录托管服务启动参数并返回 running 状态。"""
        svc_id = kwargs["service_id"]
        self.services[svc_id] = dict(kwargs)
        return {"service_id": svc_id, "status": "running"}

    async def stop_managed_service(self, service_id: str) -> None:
        """记录停止的服务并移除其启动参数。"""
        self.stopped_services.append(service_id)
        self.services.pop(service_id, None)

    async def run_process(self, **kwargs) -> dict[str, Any]:
        """记录进程调用；可注入 responder 定制结果，默认返回成功。"""
        self.process_calls.append(dict(kwargs))
        if self.process_responder is not None:
            return self.process_responder(kwargs)
        return {"pid": 4321, "exit_code": 0, "timed_out": False, "stdout": ""}

    async def shutdown_system(self, **kwargs) -> dict[str, Any]:
        """记录系统关机请求；有延时时返回 scheduled，否则 completed。"""
        self.shutdown_calls.append(dict(kwargs))
        return {"ok": True, "status": "scheduled" if kwargs.get("delay_seconds") else "completed", **kwargs}

    async def cancel_system_shutdown(self, **kwargs) -> dict[str, Any]:
        """记录取消关机请求并返回取消成功。"""
        self.cancel_shutdown_calls.append(dict(kwargs))
        return {"cancelled": True, **kwargs}


class FakeNodeWs:
    """记录节点 plugin.send_to_server 上行遥测帧。"""

    def __init__(self) -> None:
        """初始化上行帧记录列表。"""
        self.sent: list[dict[str, Any]] = []

    async def websocket_send_json(self, frame: dict[str, Any]) -> None:
        """记录一帧上行 JSON 消息。"""
        self.sent.append(frame)


def _load_node_plugin(tmp_path: Path):
    """加载 node/handler.py 并注入 FakeNodeRuntimePort 与 FakeNodeWs。"""
    if str(NODE_ROOT) not in sys.path:
        sys.path.insert(0, str(NODE_ROOT))
    spec = importlib.util.spec_from_file_location(
        "ups_driver_nut_node_handler",
        PLUGIN_DIR / "node" / "handler.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plugin = module.UpsDriverNutNodePlugin()
    runtime = FakeNodeRuntimePort(tmp_path / "node_ws")
    ws = FakeNodeWs()
    plugin.set_runtime(runtime)
    plugin.set_ws(ws)
    return plugin, runtime, ws


def test_node_deploy_runtime_discover_apply_config_snapshot_instcmd_and_policy(tmp_path: Path) -> None:
    """验证节点侧部署、发现、配置应用、增量快照、即时指令与策略单调版本的完整链路。"""
    plugin, runtime, ws = _load_node_plugin(tmp_path)

    # 1. deploy_runtime 校验未知字段拒绝 + 正常下载解压校验
    with pytest.raises(ValueError):
        asyncio.run(
            plugin.handle_deploy_runtime(
                {
                    "version": "2.8.2",
                    "arch": "x86_64",
                    "url": "https://panel.example.local/nut.tar.gz",
                    "sha256": "a" * 64,
                    "rogue_field": 1,
                }
            )
        )

    dep_res = asyncio.run(
        plugin.handle_deploy_runtime(
            {
                "version": "2.8.2",
                "arch": "x86_64",
                "url": "https://panel.example.local/nut.tar.gz",
                "sha256": "a" * 64,
                "expected_manifest_sha256": "c" * 64,
            }
        )
    )
    assert dep_res["status"] == "deployed"
    assert runtime.exists("retained", "active_runtime", "runtime.json")

    # 2. discover 合并 enumerate_devices + 包内 nut-scanner 并回传 state_changed + discover_report
    runtime.process_responder = lambda kw: {
        "pid": 1001,
        "exit_code": 0,
        "timed_out": False,
        "stdout": '[nutdev1]\n\tdriver = "usbhid-ups"\n\tport = "auto"\n\tvendorid = "051d"\n',
    }
    disc_res = asyncio.run(
        plugin.handle_discover({"request_id": "req-disc-001", "scan_usb": True, "scan_serial": False})
    )
    assert disc_res["scanner"]["executed"] is True
    assert disc_res["candidates"][0]["driver"] == "usbhid-ups"
    assert runtime.process_calls[-1]["argv"][0].endswith("bin/nut-scanner")
    sent_actions = [item["action"] for item in ws.sent]
    assert "plugin:ups-driver-nut:state_changed" in sent_actions
    assert "plugin:ups-driver-nut:discover_report" in sent_actions
    disc_report = [item["data"] for item in ws.sent if item["action"] == "plugin:ups-driver-nut:discover_report"][-1]
    assert disc_report["request_id"] == "req-disc-001"
    assert disc_report["ok"] is True
    assert len(disc_report["devices"]) >= 1
    assert disc_report["devices"][0]["driver"] == "usbhid-ups"

    # 3. apply_config：拒绝非回环 LISTEN、严格授权给 nut 用户、0640 写配置并分别托管服务
    base_configs = {
        "nut_conf": "MODE=netserver\n",
        "ups_conf": "[apc1]\n  driver = usbhid-ups\n  port = auto\n",
        "upsd_conf": "LISTEN 127.0.0.1 3493\n",
        "upsd_users": "[upsmon_admin]\n  password = secret\n",
    }
    with pytest.raises(ValueError):
        asyncio.run(
            plugin.handle_apply_config(
                {
                    "configs": {**base_configs, "upsd_conf": "LISTEN 0.0.0.0 3493\n"},
                    "drivers": [{"ups_name": "apc1", "driver": "usbhid-ups"}],
                }
            )
        )

    app_res = asyncio.run(
        plugin.handle_apply_config(
            {
                "configs": base_configs,
                "drivers": [{"ups_name": "apc1", "driver": "usbhid-ups"}],
                "devices": [{"vendor_id": "051d", "product_id": "0002", "mode": "0660"}],
            }
        )
    )
    assert app_res["status"] == "applied"
    assert runtime.grants[-1]["user"] == "nut"
    assert runtime.grants[-1]["group"] == "nut"
    assert runtime.text_store[("workload", "nut_conf", "ups.conf")][1] == 0o640
    assert "nut_drv_apc1" in runtime.services
    assert "nut_upsd" in runtime.services
    assert runtime.services["nut_upsd"]["run_as_user"] == "nut"

    # 4. snapshot：增量计算 + 心跳控制，且仅访问 127.0.0.1:3493
    runtime.process_responder = lambda kw: {
        "pid": 1002,
        "exit_code": 0,
        "timed_out": False,
        "stdout": "ups.status: OL\nbattery.charge: 100\ninput.voltage: 230.0\n",
    }
    s1 = asyncio.run(plugin.handle_snapshot({"ups_names": ["apc1"], "heartbeat_seconds": 60}))
    assert s1["reported_count"] == 1
    assert ws.sent[-1]["action"] == "plugin:ups-driver-nut:snapshot_report"
    assert runtime.process_calls[-1]["argv"][-1] == "apc1@127.0.0.1:3493"

    # 未变化且心跳未到期 -> 跳过上传
    s2 = asyncio.run(plugin.handle_snapshot({"ups_names": ["apc1"], "heartbeat_seconds": 60}))
    assert s2["reported_count"] == 0
    assert s2["skipped_unchanged_count"] == 1

    # 电量变化 -> 增量上报仅含变化键
    runtime.process_responder = lambda kw: {
        "pid": 1003,
        "exit_code": 0,
        "timed_out": False,
        "stdout": "ups.status: OB\nbattery.charge: 95\ninput.voltage: 230.0\n",
    }
    s3 = asyncio.run(plugin.handle_snapshot({"ups_names": ["apc1"], "heartbeat_seconds": 60}))
    assert s3["reported_count"] == 1
    assert ws.sent[-1]["data"]["mode"] == "delta"
    assert set(ws.sent[-1]["data"]["variables"].keys()) == {"ups.status", "battery.charge"}

    # 5. instcmd：不回显密码
    cmd_res = asyncio.run(
        plugin.handle_instcmd(
            {
                "ups_name": "apc1",
                "command": "beeper.mute",
                "username": "upsmon_admin",
                "password": "node_secret_password_99",
            }
        )
    )
    assert cmd_res["status"] == "ok"
    assert "node_secret_password_99" not in json.dumps(cmd_res)

    # 6. apply_policy：单调版本号控制与回滚拒绝
    def signed_policy(version: int) -> dict[str, object]:
        """构造包含明确有效窗口的签名策略。"""
        payload = {"policy_id": "pol-main", "policy_version": version, "rules": {"low_battery_pct": 20}, "issued_at": int(time.time()) - 1, "expires_at": int(time.time()) + 3600, "nonce": "policy-nonce"}
        signature = hmac.new(b"node-policy-test-key", json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
        return {**payload, "signature": signature, "hmac_key": "node-policy-test-key"}

    runtime.existing.add(("workload", "ups_guard", "bin/ups-guard"))
    p1 = asyncio.run(plugin.handle_apply_policy(signed_policy(2)))
    assert p1["policy_version"] == 2
    with pytest.raises(ValueError, match="严格单调"):
        asyncio.run(plugin.handle_apply_policy(signed_policy(2)))
    with pytest.raises(ValueError, match="严格单调"):
        asyncio.run(plugin.handle_apply_policy(signed_policy(1)))

    # 7. remove=True 停止托管服务并撤销设备权限
    rem_res = asyncio.run(plugin.handle_apply_config({"remove": True}))
    assert rem_res["status"] == "removed"
    assert "nut_upsd" in runtime.stopped_services
    assert len(runtime.revoked) == 1


def test_node_probe_capabilities_and_sandbox_validation(tmp_path: Path) -> None:
    """验证 handler 源码通过 NodePluginSandbox 校验，且能力探测拒绝非法入参并正确回报。"""
    if str(NODE_ROOT) not in sys.path:
        sys.path.insert(0, str(NODE_ROOT))
    from utils.plugin_manager import NodePluginSandbox

    handler_source = (PLUGIN_DIR / "node" / "handler.py").read_text(encoding="utf-8")
    warnings = NodePluginSandbox().validate_plugin_source(
        handler_source,
        label="ups-driver-nut/node/handler.py",
    )
    assert not warnings, f"NodePluginSandbox 告警: {warnings}"

    plugin, runtime, ws = _load_node_plugin(tmp_path)
    asyncio.run(
        plugin.handle_deploy_runtime(
            {
                "version": "2.8.2",
                "arch": "x86_64",
                "url": "https://panel.example.local/nut.tar.gz",
                "sha256": "a" * 64,
                "expected_manifest_sha256": "c" * 64,
            }
        )
    )

    # 非法 ups_id、未知字段及非 3493 端口必须拒绝
    for bad_payload in (
        {"ups_id": "../evil", "ups_name": "apc1"},
        {"ups_id": "ups/1", "ups_name": "apc1"},
        {"ups_id": "ups\n1", "ups_name": "apc1"},
        {"ups_id": "ups-01", "ups_name": "apc1", "port": 13493},
        {"ups_id": "ups-01", "ups_name": "apc1", "extra_field": 1},
    ):
        with pytest.raises(ValueError):
            asyncio.run(plugin.handle_probe_capabilities(bad_payload))

    def probe_responder(kw: dict[str, Any]) -> dict[str, Any]:
        """按被调用的 NUT 二进制返回伪造的 upsc/upscmd/upsrw 标准输出。"""
        argv = kw["argv"]
        bin_path = argv[0]
        if bin_path.endswith("bin/upsc"):
            return {
                "pid": 2001,
                "exit_code": 0,
                "timed_out": False,
                "stdout": "ups.status: OL\nbattery.charge: 100\ninput.voltage: 230.0\n",
            }
        if bin_path.endswith("bin/upscmd"):
            return {
                "pid": 2002,
                "exit_code": 0,
                "timed_out": False,
                "stdout": (
                    "Instant commands supported on UPS [apc1]:\n\n"
                    "beeper.mute - Temporarily mute the UPS beeper\n"
                    "test.battery.start.quick - Start a quick battery test\n"
                ),
            }
        if bin_path.endswith("bin/upsrw"):
            return {
                "pid": 2003,
                "exit_code": 0,
                "timed_out": False,
                "stdout": (
                    "[battery.charge.low]\n"
                    "Remaining battery level when UPS switches to LB (percent)\n"
                    "Type: STRING\n"
                    "Maximum length: 10\n"
                    "Value: 20\n"
                ),
            }
        return {"pid": 2099, "exit_code": 0, "timed_out": False, "stdout": ""}

    runtime.process_responder = probe_responder
    # 先测试无 bin/upsrw 时不崩溃
    res_no_rw = asyncio.run(
        plugin.handle_probe_capabilities(
            {"ups_id": "ups-node-01", "ups_name": "apc1", "request_id": "req-cap-1"}
        )
    )
    assert res_no_rw["status"] == "ok"
    assert res_no_rw["writable_vars"] == {}
    assert "beeper.mute" in res_no_rw["instcmds"]
    assert "battery.charge" in res_no_rw["variables"]

    # 模拟运行时包包含 bin/upsrw
    runtime.existing.add(("workload", "nut_2.8.2_x86_64", "bin/upsrw"))
    res_full = asyncio.run(
        plugin.handle_probe_capabilities(
            {"ups_id": "ups-node-01", "ups_name": "apc1", "port": 3493, "request_id": "req-cap-2"}
        )
    )
    assert res_full["status"] == "ok"
    assert res_full["writable_vars"]["battery.charge.low"]["value"] == "20"
    assert res_full["writable_vars"]["battery.charge.low"]["type"] == "string"
    cap_report = ws.sent[-1]
    assert cap_report["action"] == "plugin:ups-driver-nut:capabilities_report"
    assert cap_report["data"]["ups_id"] == "ups-node-01"
    assert cap_report["data"]["request_id"] == "req-cap-2"
    assert "beeper.mute" in cap_report["data"]["instcmds"]
    assert "battery.charge.low" in cap_report["data"]["writable_vars"]
    # 校验全部进程均以 direct argv 且仅访问 127.0.0.1:3493
    for call in runtime.process_calls[-3:]:
        assert call["argv"][-1] == "apc1@127.0.0.1:3493"
