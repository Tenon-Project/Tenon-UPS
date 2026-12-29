"""ups-guard 离线守护、upsmon 兜底硬去重、node_bundle 策略联动与故障注入测试。"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import uuid
from typing import Any

import pytest

from ups_driver_nut_test_support import NODE_ROOT, PLUGIN_DIR, load_nut_module, load_nut_test_module

cfg = load_nut_module("config_generator")
contracts = load_nut_module("contracts")
driver_mod = load_nut_module("driver_service")
hooks_mod = load_nut_module("hooks")

GUARD_SCRIPT = PLUGIN_DIR / "guard" / "ups_guard.py"


def _load_guard_module():
    """按文件路径加载 guard/ups_guard.py 离线守护脚本模块。"""
    spec = importlib.util.spec_from_file_location("ups_guard_mod", GUARD_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_node_plugin(tmp_path: Path):
    """加载 node/handler.py 插件实例并注入 FakeNodeRuntimePort 与 FakeNodeWs 测试双。"""
    helpers = load_nut_test_module("test_node_bundle_handler")

    if str(NODE_ROOT) not in sys.path:
        sys.path.insert(0, str(NODE_ROOT))
    spec = importlib.util.spec_from_file_location(
        "ups_driver_nut_node_handler_fi",
        PLUGIN_DIR / "node" / "handler.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plugin = module.UpsDriverNutNodePlugin()
    runtime = helpers.FakeNodeRuntimePort(tmp_path / "node_ws")
    ws = helpers.FakeNodeWs()
    plugin.set_runtime(runtime)
    plugin.set_ws(ws)
    return plugin, runtime, ws


def test_offline_trigger_is_bound_to_its_ups_scope() -> None:
    """验证离线触发条件严格绑定到策略声明的 UPS 作用域，未声明的 UPS 不触发。"""
    guard = _load_guard_module()
    action = {"ups_ids": ["ups-a"], "trigger_kind": "on_battery"}
    assert guard._matches_offline_trigger(action, {"ups.status": "OB LB"}, "ups-b") is False
    assert guard._matches_offline_trigger(action, {"ups.status": "OB LB"}, "ups-a") is True
    assert guard._matches_offline_trigger({"trigger_kind": "on_battery"}, {"ups.status": "OB LB"}, "ups-a") is False


def test_vm_command_never_invokes_node_shutdown(tmp_path, monkeypatch):
    """验证 stop-vms 命令只停止虚拟机，绝不调用节点关机命令。"""
    guard = _load_guard_module()
    calls = []
    monkeypatch.setattr(guard, "_stop_vms_with_virsh", lambda **kwargs: calls.append(kwargs) or {"state": "succeeded", "action_kind": "stop_vms"})
    monkeypatch.setattr(guard, "_execute_shutdown_command", lambda *args: pytest.fail("stop-vms must never shut down the node"))
    result_file = tmp_path / "vms.json"
    assert guard.main(["stop-vms", "--result-file", str(result_file), "--timeout-seconds", "20"]) == 0
    assert calls == [{"timeout_seconds": 20}]
    assert json.loads(result_file.read_text())["state"] == "succeeded"


def test_vm_shutdown_requires_final_confirmation(tmp_path, monkeypatch):
    """验证停机流程绝不执行 virsh destroy，关机后复核仍在线时标记 vm_shutdown_unconfirmed。"""
    guard = _load_guard_module()
    virsh = tmp_path / "virsh"
    virsh.touch()
    calls = []
    def run(argv, **kwargs):
        """伪造 subprocess.run：记录 virsh 调用并让 destroy 返回失败。"""
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1 if "destroy" in argv else 0, stdout="guest-one\n", stderr="")
    monkeypatch.setattr(guard.subprocess, "run", run)
    result = guard._stop_vms_with_virsh(virsh_bin=str(virsh), timeout_seconds=0)
    assert result["state"] == "failed"
    assert result["reason"] == "vm_shutdown_unconfirmed"
    assert calls[-1] == [str(virsh), "list", "--name"]
    assert not any("destroy" in command for command in calls)


def test_wake_node_is_idempotent_and_rejects_unknown_fields(tmp_path):
    """验证同一 recovery_id 的 WOL 唤醒幂等只发一次，且未声明字段被拒绝。"""
    plugin, runtime, _ws = _load_node_plugin(tmp_path)
    calls = []

    async def send(**kwargs):
        """伪造 WOL 发包并记录调用次数，用于幂等断言。"""
        calls.append(kwargs)
        return {"ok": True}

    runtime.send_wol_magic_packet = send
    payload = {"mac_address": "10:20:30:40:50:60", "broadcast_address": "192.168.10.255", "interface_ip": "192.168.10.2", "port": 9, "recovery_id": "recovery-one"}
    assert asyncio.run(plugin.handle_wake_node(payload))["ok"] is True
    assert asyncio.run(plugin.handle_wake_node(payload))["ok"] is True
    assert len(calls) == 1
    with pytest.raises(ValueError, match="未声明字段"):
        asyncio.run(plugin.handle_wake_node({**payload, "shell": "injected"}))


class _MockUpsdServer:
    """线程化 NUT upsd 协议模拟端点（通过 socketpair 承载真实 NUT LIST VAR 线协议）。"""

    def __init__(self, vars_by_ups: dict[str, dict[str, str]], guard_mod: Any, *, real_socket: bool = False) -> None:
        """初始化按 UPS 名映射的变量表、监听端口与服务线程容器。"""
        self.vars_by_ups = vars_by_ups
        self._guard_mod = guard_mod
        self.port = 13493
        self._orig_create_connection = None
        self._threads: list[threading.Thread] = []
        self._real_socket = real_socket
        self._listener: socket.socket | None = None
        self._stop = threading.Event()

    def _serve_sock(self, srv_sock: socket.socket) -> None:
        """按 NUT LIST VAR 线协议逐行应答，未知 UPS 回 ERR UNKNOWN-UPS。"""
        with srv_sock:
            rfile = srv_sock.makefile("rb")
            wfile = srv_sock.makefile("wb")
            while True:
                line_bytes = rfile.readline()
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="replace").strip()
                if line.startswith("LIST VAR "):
                    ups_name = line[len("LIST VAR ") :].strip()
                    vars_map = self.vars_by_ups.get(ups_name)
                    if vars_map is None:
                        wfile.write(b"ERR UNKNOWN-UPS\n")
                    else:
                        out = [f"BEGIN LIST VAR {ups_name}"]
                        for k, v in vars_map.items():
                            out.append(f'VAR {ups_name} {k} "{v}"')
                        out.append(f"END LIST VAR {ups_name}")
                        wfile.write(("\n".join(out) + "\n").encode("utf-8"))
                    wfile.flush()
                else:
                    wfile.write(b"ERR INVALID-ARGUMENT\n")
                    wfile.flush()

    def _connect(self, address: tuple[str, int], timeout: float = 3.0) -> socket.socket:
        """以 socketpair 客户端替身接入后台服务线程，模拟 upsd 连接。"""
        _ = (address, timeout)
        cli_sock, srv_sock = socket.socketpair()
        t = threading.Thread(target=self._serve_sock, args=(srv_sock,), daemon=True)
        t.start()
        self._threads.append(t)
        return cli_sock

    def __enter__(self) -> "_MockUpsdServer":
        """进入上下文：真实回环模式启动监听，否则替换 socket.create_connection。"""
        if self._real_socket:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.1)
            self._listener = listener
            self.port = listener.getsockname()[1]

            def accept_connections() -> None:
                """为命令行子进程提供真实回环协议端点。"""
                while not self._stop.is_set():
                    try:
                        stream, _address = listener.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    thread = threading.Thread(target=self._serve_sock, args=(stream,), daemon=True)
                    thread.start()
                    self._threads.append(thread)

            thread = threading.Thread(target=accept_connections, daemon=True)
            thread.start()
            self._threads.append(thread)
            return self
        self._orig_create_connection = self._guard_mod.socket.create_connection
        self._guard_mod.socket.create_connection = self._connect
        return self

    def __exit__(self, *_args: object) -> None:
        """退出上下文：停止监听、还原 create_connection 并等待服务线程结束。"""
        self._stop.set()
        if self._listener is not None:
            self._listener.close()
        if self._orig_create_connection is not None:
            self._guard_mod.socket.create_connection = self._orig_create_connection
        for t in self._threads:
            t.join(timeout=1.0)


def _write_signed_policy(
    state_dir: Path,
    *,
    hmac_key: str,
    policy_version: int,
    feeds: list[dict[str, Any]],
    min_supplies: int = 1,
    delay_seconds: int = 5,
    recovery_debounce_seconds: int = 30,
    trigger_on_battery: bool = True,
    stop_vms: bool = True,
    shutdown_node: bool = True,
) -> Path:
    """生成 HMAC-SHA256 签名的离线保护策略文档并落盘，返回策略文件路径。"""
    state_dir.mkdir(parents=True, exist_ok=True)
    rules = {
        "node_uuid": "node-11111111",
        "min_supplies": min_supplies,
        "priority": 100,
        "depends_on": [],
        "shutdown_seconds": 120,
        "safety_margin_seconds": 60,
        "recovery_debounce_seconds": recovery_debounce_seconds,
        "feeds": [{"offline_eligible": True, **feed} for feed in feeds],
        "offline_actions": [
            {"action_kind": kind, "trigger_kind": "on_battery" if trigger_on_battery else "low_battery", "trigger_params": {"threshold": 25}, "ups_ids": [str(feed.get("ups_id") or "") for feed in feeds], "delay_seconds": delay_seconds}
            for kind, enabled in (("stop_vms", stop_vms), ("shutdown_node", shutdown_node)) if enabled
        ],
        "thresholds": {
            "guard_low_battery_pct": 25,
            "guard_runtime_below_seconds": 180,
            "nut_lb_charge_pct": 15,
            "nut_lb_runtime_seconds": 120,
            "trigger_on_battery": trigger_on_battery,
            "delay_seconds": delay_seconds,
            "stop_vms": stop_vms,
            "virsh_timeout_seconds": 2,
            "shutdown_node": shutdown_node,
        },
    }
    policy_id = "ups-policy-node-11111111"
    issued_at = 1_700_000_000
    expires_at = 1_900_000_000
    nonce = "nonce001"
    signable = {
        "policy_id": policy_id,
        "policy_version": policy_version,
        "rules": rules,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "nonce": nonce,
    }
    sig = hmac.new(
        hmac_key.encode("utf-8"),
        json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    policy_doc = {**signable, "signature": sig}
    (state_dir / "policy_hmac.key").write_text(hmac_key, encoding="utf-8")
    policy_path = state_dir / "active_policy.json"
    policy_path.write_text(json.dumps(policy_doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return policy_path


def _make_mock_script(path: Path, body: str) -> Path:
    """写出带 shebang 的可执行 mock 脚本并返回路径。"""
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body, encoding="utf-8")
    os.chmod(path, 0o755)
    return path


@pytest.mark.parametrize("case", ["missing_key", "expired", "future"])
def test_guard_rejects_unverifiable_or_out_of_window_policy(tmp_path: Path, monkeypatch, case: str) -> None:
    """缺密钥和无效时间窗均拒绝执行，不推进已接受版本。"""
    guard = _load_guard_module()
    policy = _write_signed_policy(tmp_path, hmac_key="verification-test-key", policy_version=1, feeds=[])
    if case == "missing_key":
        (tmp_path / "policy_hmac.key").unlink()
        monkeypatch.delenv("UPS_GUARD_HMAC_KEY", raising=False)
    else:
        data = json.loads(policy.read_text(encoding="utf-8"))
        data["issued_at"] = int(time.time()) - 120 if case == "expired" else int(time.time()) + 600
        data["expires_at"] = int(time.time()) - 60 if case == "expired" else int(time.time()) + 3600
        signable = {key: value for key, value in data.items() if key != "signature"}
        data["signature"] = guard.compute_policy_signature(signable, "verification-test-key")
        policy.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        guard.verify_and_load_policy(policy, state_dir=tmp_path)
    assert guard._load_guard_state(tmp_path)["last_accepted_version"] == 0


@pytest.mark.parametrize("case", ["connection_lost", "stale", "remote", "healthy", "unauthorized"])
def test_offline_guard_does_not_treat_unknown_or_unauthorized_data_as_outage(tmp_path: Path, monkeypatch, case: str) -> None:
    """失联、过期、远程采样及未授权策略不触发设备控制。"""
    guard = _load_guard_module()
    calls: list[str] = []
    monkeypatch.setattr(guard, "_execute_shutdown_command", lambda *_args: calls.append("shutdown"))
    monkeypatch.setattr(guard, "_stop_vms_with_virsh", lambda **_kwargs: calls.append("stop_vms"))
    feed = {"ups_id": "local", "ups_name": "dummy", "upsd_host": "127.0.0.1", "offline_eligible": case != "remote"}
    policy = _write_signed_policy(tmp_path, hmac_key="offline-test-key", policy_version=1, feeds=[feed], delay_seconds=0, stop_vms=case != "unauthorized", shutdown_node=case != "unauthorized")
    variables = {"ups.status": "OB LB", "battery.charge": "5", "battery.runtime": "20"}
    if case == "healthy":
        variables["ups.status"] = "OL"
    if case == "stale":
        variables["ups.status"] = "OB LB DATA-STALE"
    if case == "connection_lost":
        def fail_query(*_args, **_kwargs):
            """模拟采集器无法连接。"""
            raise ConnectionError("connection unavailable")
        monkeypatch.setattr(guard, "query_upsd_vars", fail_query)
    result = guard.run_daemon_tick(state_dir=tmp_path, policy_path=policy, ups_vars_override=None if case == "connection_lost" else {"dummy": variables})
    assert calls == []
    assert result["state"] == "idle"


def test_upsmon_fallback_requires_a_signed_local_policy(tmp_path: Path, monkeypatch) -> None:
    """兜底入口不能绕过策略验证或远程采样限制。"""
    guard = _load_guard_module()
    calls: list[str] = []
    monkeypatch.setattr(guard, "_execute_shutdown_command", lambda *_args: calls.append("shutdown"))
    with pytest.raises(ValueError):
        guard.run_final_shutdown(state_dir=tmp_path, source="upsmon")
    policy = _write_signed_policy(tmp_path, hmac_key="fallback-test-key", policy_version=1, feeds=[{"ups_id": "remote", "ups_name": "remote", "offline_eligible": False}])
    with pytest.raises(ValueError, match="跨主机"):
        guard.run_final_shutdown(state_dir=tmp_path, source="upsmon", policy_path=policy)
    assert calls == []


@pytest.mark.parametrize("case", ["missing_key", "expired", "future"])
def test_node_rejects_unverifiable_or_expired_policy_before_persisting(tmp_path: Path, case: str) -> None:
    """节点拒绝缺密钥或越过时间窗的策略，且不落盘或启动服务。"""
    plugin, runtime, _ws = _load_node_plugin(tmp_path)
    issued = int(time.time()) - 100 if case == "expired" else int(time.time()) + (600 if case == "future" else -1)
    expires = int(time.time()) - 1 if case == "expired" else int(time.time()) + 3600
    payload = {"policy_id": "invalid-policy", "policy_version": 1, "rules": {}, "issued_at": issued, "expires_at": expires, "nonce": "nonce"}
    signature = hmac.new(b"node-policy-key", json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
    with pytest.raises(ValueError):
        asyncio.run(plugin.handle_apply_policy({**payload, "signature": signature, **({"hmac_key": "node-policy-key"} if case != "missing_key" else {})}))
    assert not runtime.exists("retained", "ups_policy", "active_policy.json")
    assert runtime.services == {}
    assert not runtime.exists("retained", "ups_policy", "active_policy.json")


def test_fault_injection_1_offline_ups_guard_stop_vms_and_shutdown(tmp_path: Path) -> None:
    """故障注入 1：断开 Panel 连接，upsd 切换至 OB -> 冗余不足 -> ups-guard 独立执行 stop_vms（含 mock virsh 与无 virsh）与延时关机。"""
    guard = _load_guard_module()
    hmac_key = "test_hmac_secret_key_0123456789"
    shutdown_log = tmp_path / "shutdown_calls.log"
    virsh_log = tmp_path / "virsh_calls.log"
    vm_state = tmp_path / "vm_running"
    vm_state.write_text("vm-web-01\n", encoding="utf-8")

    mock_shutdown = _make_mock_script(
        tmp_path / "mock_shutdown.sh",
        f'echo "SHUTDOWN:$*" >> "{shutdown_log}"\n',
    )
    mock_virsh = _make_mock_script(
        tmp_path / "mock_virsh.sh",
        f"""
cmd="${{1:-}}"
echo "$*" >> "{virsh_log}"
if [ "$cmd" = "list" ]; then
  cat "{vm_state}"
elif [ "$cmd" = "shutdown" ]; then
  : > "{vm_state}"
fi
""",
    )

    upsd_vars = {
        "dummy1": {"ups.status": "OL", "battery.charge": "100", "battery.runtime": "1200"},
    }
    with _MockUpsdServer(upsd_vars, guard) as upsd:
        # 1a: 带 mock virsh 场景
        state_dir_a = tmp_path / "state_with_virsh"
        policy_a = _write_signed_policy(
            state_dir_a,
            hmac_key=hmac_key,
            policy_version=1,
            feeds=[{"ups_id": "11111111-1111-1111-1111-111111111111", "ups_name": "dummy1", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True}],
            delay_seconds=5,
        )
        # OL 状态：保持 idle
        r_ol = guard.run_daemon_tick(
            state_dir=state_dir_a,
            policy_path=policy_a,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin=str(mock_virsh),
            now_ts=1000.0,
        )
        assert r_ol["state"] == "idle"
        assert r_ol["redundancy_ok"] is True

        # 切换至 OB：进入 pending_delay
        upsd_vars["dummy1"] = {"ups.status": "OB DISCHRG", "battery.charge": "40", "battery.runtime": "120"}
        r_ob1 = guard.run_daemon_tick(
            state_dir=state_dir_a,
            policy_path=policy_a,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin=str(mock_virsh),
            now_ts=1001.0,
        )
        assert r_ob1["state"] == "pending_delay"
        assert not shutdown_log.exists()

        # 延时到达 -> 执行 virsh shutdown 并关机
        r_ob2 = guard.run_daemon_tick(
            state_dir=state_dir_a,
            policy_path=policy_a,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin=str(mock_virsh),
            now_ts=1007.0,
        )
        assert r_ob2["state"] == "completed"
        assert "shutdown vm-web-01" in virsh_log.read_text(encoding="utf-8")
        assert len(shutdown_log.read_text(encoding="utf-8").splitlines()) == 1
        offline_runs = json.loads((state_dir_a / "offline_runs.json").read_text(encoding="utf-8"))
        assert len(offline_runs) == 1
        assert offline_runs[0]["actions"][0]["action_kind"] == "stop_vms"
        assert offline_runs[0]["actions"][0]["state"] == "succeeded"

        # 1b: 无 virsh 场景 -> stop_vms 标记 skipped 且关机照常执行
        state_dir_b = tmp_path / "state_no_virsh"
        policy_b = _write_signed_policy(
            state_dir_b,
            hmac_key=hmac_key,
            policy_version=1,
            feeds=[{"ups_id": "11111111-1111-1111-1111-111111111111", "ups_name": "dummy1", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True}],
            delay_seconds=0,
        )
        r_no_virsh = guard.run_daemon_tick(
            state_dir=state_dir_b,
            policy_path=policy_b,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin="/nonexistent/virsh_bin",
            now_ts=2000.0,
        )
        assert r_no_virsh["state"] == "completed"
        assert r_no_virsh["actions"][0]["state"] == "skipped"
        assert r_no_virsh["actions"][0]["error_message"] == "virsh_not_available"
        assert len(shutdown_log.read_text(encoding="utf-8").splitlines()) == 2


def test_fault_injection_2_guard_recovery_debounce_cancels_pending_shutdown(tmp_path: Path) -> None:
    """故障注入 2（ups-guard 端）：OB -> 30s 去抖前恢复 OL 不关机 -> 稳定 30s 后自动取消。"""
    guard = _load_guard_module()
    hmac_key = "debounce_hmac_key_999"
    shutdown_log = tmp_path / "debounce_shutdown.log"
    mock_shutdown = _make_mock_script(tmp_path / "mock_shutdown.sh", f'echo "SHUTDOWN" >> "{shutdown_log}"\n')

    upsd_vars = {
        "dummy1": {"ups.status": "OB", "battery.charge": "50", "battery.runtime": "150"},
    }
    with _MockUpsdServer(upsd_vars, guard) as upsd:
        state_dir = tmp_path / "guard_debounce"
        policy = _write_signed_policy(
            state_dir,
            hmac_key=hmac_key,
            policy_version=1,
            feeds=[{"ups_id": "11111111-1111-1111-1111-111111111111", "ups_name": "dummy1", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True}],
            delay_seconds=60,
            recovery_debounce_seconds=30,
        )
        r1 = guard.run_daemon_tick(state_dir=state_dir, policy_path=policy, shutdown_cmd=str(mock_shutdown), virsh_bin="/nonexistent", now_ts=1000.0)
        assert r1["state"] == "pending_delay"

        # t=1010 恢复 OL：开始 30s 去抖计时，未满 30s 前保持 pending_delay 且不执行关机
        upsd_vars["dummy1"] = {"ups.status": "OL", "battery.charge": "80", "battery.runtime": "1200"}
        r2 = guard.run_daemon_tick(state_dir=state_dir, policy_path=policy, shutdown_cmd=str(mock_shutdown), virsh_bin="/nonexistent", now_ts=1010.0)
        assert r2["state"] == "pending_delay"

        # t=1030（仅 20s < 30s）：仍处于去抖等待中
        r3 = guard.run_daemon_tick(state_dir=state_dir, policy_path=policy, shutdown_cmd=str(mock_shutdown), virsh_bin="/nonexistent", now_ts=1030.0)
        assert r3["state"] == "pending_delay"

        # t=1041（31s >= 30s）：自动取消
        r4 = guard.run_daemon_tick(state_dir=state_dir, policy_path=policy, shutdown_cmd=str(mock_shutdown), virsh_bin="/nonexistent", now_ts=1041.0)
        assert r4["state"] == "cancelled"
        assert not shutdown_log.exists()


def test_fault_injection_3_guard_multi_ups_redundancy_never_shuts_down(tmp_path: Path) -> None:
    """故障注入 3（ups-guard 端）：双 UPS 冗余供电时单台断电但剩余路数 >= min_supplies 绝不关机。"""
    guard = _load_guard_module()
    shutdown_log = tmp_path / "redundant_shutdown.log"
    mock_shutdown = _make_mock_script(tmp_path / "mock_shutdown.sh", f'echo "SHUTDOWN" >> "{shutdown_log}"\n')

    upsd_vars = {
        "ups_a": {"ups.status": "OB LB", "battery.charge": "10", "battery.runtime": "30"},
        "ups_b": {"ups.status": "OL", "battery.charge": "100", "battery.runtime": "1800"},
    }
    with _MockUpsdServer(upsd_vars, guard) as upsd:
        state_dir = tmp_path / "guard_redundant"
        policy = _write_signed_policy(
            state_dir,
            hmac_key="redundant_key_123",
            policy_version=1,
            min_supplies=1,
            feeds=[
                {"ups_id": "11111111-1111-1111-1111-111111111111", "ups_name": "ups_a", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True},
                {"ups_id": "22222222-2222-2222-2222-222222222222", "ups_name": "ups_b", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True},
            ],
            delay_seconds=0,
        )
        res = guard.run_daemon_tick(
            state_dir=state_dir,
            policy_path=policy,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin="/nonexistent",
            now_ts=1000.0,
        )
        assert res["redundancy_ok"] is True
        assert res["available_supplies"] == 1
        assert res["state"] == "idle"
        assert not shutdown_log.exists()


def test_fault_injection_4_and_5_upsmon_fallback_and_hard_dedup(tmp_path: Path) -> None:
    """故障注入 4 & 5：ups-guard 挂掉时 upsmon 兜底关机；ups-guard 已关机时 upsmon 再次触发硬去重绝不重复关机。"""
    shutdown_log = tmp_path / "final_shutdown.log"
    mock_shutdown = _make_mock_script(
        tmp_path / "mock_shutdown.sh",
        f'echo "SHUTDOWN" >> "{shutdown_log}"\n',
    )

    # 场景 4：ups-guard 未启动/被 kill，upsmon 因 LB/FSD 调用 final-shutdown -> 兜底关机成功
    state_fallback = tmp_path / "state_fallback"
    guard = _load_guard_module()
    with _MockUpsdServer({"dummy1": {"ups.status": "OB LB", "battery.charge": "10", "battery.runtime": "40"}}, guard, real_socket=True) as upsd:
        _write_signed_policy(state_fallback, hmac_key="fallback-key", policy_version=1, feeds=[{"ups_id": "local", "ups_name": "dummy1", "upsd_host": "127.0.0.1", "upsd_port": upsd.port}], delay_seconds=0, stop_vms=False)
        proc_fb = subprocess.run(
            [
            sys.executable,
            str(GUARD_SCRIPT),
            "final-shutdown",
            "--source",
            "upsmon",
            "--state-dir",
            str(state_fallback),
            "--reason",
            "FSD",
            "--shutdown-cmd",
            str(mock_shutdown),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    assert proc_fb.returncode == 0
    fb_json = json.loads(proc_fb.stdout.strip())
    assert fb_json["executed"] is True
    assert fb_json["deduplicated"] is False
    assert len(shutdown_log.read_text(encoding="utf-8").splitlines()) == 1

    # 场景 5：ups-guard 已经执行关机，upsmon 随后再次触发 final-shutdown -> 硬去重，绝不重复关机
    guard = _load_guard_module()
    state_dedup = tmp_path / "state_dedup"
    upsd_vars = {"dummy1": {"ups.status": "OB LB", "battery.charge": "10", "battery.runtime": "40"}}
    with _MockUpsdServer(upsd_vars, guard) as upsd:
        policy = _write_signed_policy(
            state_dedup,
            hmac_key="dedup_hmac_key_001",
            policy_version=1,
            feeds=[{"ups_id": "11111111-1111-1111-1111-111111111111", "ups_name": "dummy1", "upsd_host": "127.0.0.1", "upsd_port": upsd.port, "weight": 1, "enabled": True}],
            delay_seconds=0,
        )
        r_guard = guard.run_daemon_tick(
            state_dir=state_dedup,
            policy_path=policy,
            shutdown_cmd=str(mock_shutdown),
            virsh_bin="/nonexistent",
            now_ts=5000.0,
        )
        assert r_guard["state"] == "completed"
        assert len(shutdown_log.read_text(encoding="utf-8").splitlines()) == 2

    proc_dup = subprocess.run(
        [
            sys.executable,
            str(GUARD_SCRIPT),
            "final-shutdown",
            "--source",
            "upsmon",
            "--state-dir",
            str(state_dedup),
            "--reason",
            "LB_FSD",
            "--shutdown-cmd",
            str(mock_shutdown),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_dup.returncode == 0
    dup_json = json.loads(proc_dup.stdout.strip())
    assert dup_json["executed"] is False
    assert dup_json["deduplicated"] is True
    # 关机脚本总调用次数仍为 2（没有第 3 次！）
    assert len(shutdown_log.read_text(encoding="utf-8").splitlines()) == 2
    audit_text = (state_dedup / "audit.log").read_text(encoding="utf-8")
    assert "final_shutdown_deduplicated" in audit_text


def test_upsmon_config_generation_and_guard_before_lb_threshold() -> None:
    """验证 upsmon.conf 按 min_supplies / power_values / ups-guard SHUTDOWNCMD 生成，且 guard 阈值早于 NUT LB。"""
    t1 = contracts.DriverTarget(ups_id=str(uuid.uuid4()), access_mode="node", node_uuid="node-1", driver="usbhid-ups", port="auto", ups_name="ups_a")
    t2 = contracts.DriverTarget(ups_id=str(uuid.uuid4()), access_mode="node", node_uuid="node-1", driver="usbhid-ups", port="auto", ups_name="ups_b")
    conf = cfg.render_upsmon_conf(
        [t1, t2],
        listen_port=3493,
        monitor_user="upsmon_local",
        monitor_password="mon_secret_pw",
        min_supplies=2,
        power_values={t1.ups_id: 1, t2.ups_id: 2},
        shutdown_cmd="/opt/ups/ups-guard final-shutdown --source upsmon --state-dir /var/lib/ups_policy",
    )
    assert "MONITOR ups_a@127.0.0.1:3493 1 upsmon_local mon_secret_pw primary" in conf
    assert "MONITOR ups_b@127.0.0.1:3493 2 upsmon_local mon_secret_pw primary" in conf
    assert "MINSUPPLIES 2" in conf
    assert 'SHUTDOWNCMD "/opt/ups/ups-guard final-shutdown --source upsmon --state-dir /var/lib/ups_policy"' in conf

    g_charge, g_runtime = cfg.ensure_guard_before_nut_lb(
        guard_low_battery_pct=10,
        guard_runtime_below_seconds=90,
        nut_lb_charge_pct=15,
        nut_lb_runtime_seconds=120,
    )
    assert g_charge > 15
    assert g_runtime > 120


def test_node_bundle_signed_policy_managed_services_cancel_and_offline_report(tmp_path: Path, nut_env) -> None:
    """验证 node/handler.py HMAC 签名校验、artifact 下载托管 ups_guard/upsmon、取消保护与离线补报转发。"""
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
    # 模拟 runtime 包中包含 bin/upsmon
    runtime.existing.add(("workload", "nut_2.8.2_x86_64", "bin/upsmon"))

    hmac_key = "node_hmac_secret_xyz"
    rules = {"node_uuid": "node-1", "min_supplies": 1, "feeds": []}
    signable = {
        "policy_id": "pol-node-1",
        "policy_version": 5,
        "rules": rules,
        "issued_at": 1_700_000_000,
        "expires_at": 1_900_000_000,
        "nonce": "n1",
    }
    valid_sig = hmac.new(
        hmac_key.encode("utf-8"),
        json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    # 篡改签名必须被拒绝
    with pytest.raises(ValueError, match="签名"):
        asyncio.run(
            plugin.handle_apply_policy(
                {
                    **signable,
                    "signature": "0" * 64,
                    "hmac_key": hmac_key,
                }
            )
        )

    # 合法签名 + guard_artifact + upsmon_conf -> 下载校验后启动 ups_guard 与 nut_upsmon
    res = asyncio.run(
        plugin.handle_apply_policy(
            {
                **signable,
                "signature": valid_sig,
                "hmac_key": hmac_key,
                "guard_artifact": {
                    "url": "https://panel.example.local/ups_guard.py",
                    "sha256": "d" * 64,
                },
                "upsmon_conf": "MINSUPPLIES 1\n",
            }
        )
    )
    assert res["status"] == "applied"
    assert "ups_guard" in res["started_services"]
    assert "nut_upsmon" in res["started_services"]
    assert "ups_guard" in runtime.services
    assert "nut_upsmon" in runtime.services
    conf = runtime.read_text("workload", "nut_conf", "upsmon.conf")
    assert f"--state-dir {runtime.resolve_path('retained', 'ups_policy', '.')}" in conf
    assert "SHUTDOWNCMD" in conf
    assert "--state-dir retained/ups_policy" not in conf

    # cancel_protection & protection_action
    cancel_res = asyncio.run(plugin.handle_cancel_protection({"run_id": "run-123", "action_ids": ["act-1"], "reason": "ol_restored"}))
    assert cancel_res["status"] == "cancelled"
    assert len(runtime.cancel_shutdown_calls) == 1
    assert runtime.cancel_shutdown_calls[0]["idempotency_key"] == "run-123:act-1"

    shut_res = asyncio.run(
        plugin.handle_protection_action(
            {"action_kind": "shutdown_node", "run_id": "run-123", "action_id": "act-1", "delay_seconds": 0}
        )
    )
    assert shut_res["ok"] is True
    assert runtime.shutdown_calls[-1]["idempotency_key"] == "run-123:act-1"

    # 离线运行记录通过 snapshot 上行补报并由 backend hooks 转发 ups-core
    runtime.write_json(
        "retained",
        "ups_policy",
        "offline_runs.json",
        [
            {
                "offline_run_id": "guard-off-99",
                "node_uuid": "node-1",
                "ups_id": "11111111-1111-1111-1111-111111111111",
                "policy_id": "",
                "trigger_reason": "outage",
                "state": "completed",
                "source": "ups_guard",
                "started_at": "2026-12-02T09:00:00+00:00",
                "finished_at": "2026-12-02T09:01:00+00:00",
                "actions": [],
            }
        ],
    )
    runtime.process_responder = lambda kw: {
        "pid": 1099,
        "exit_code": 0,
        "timed_out": False,
        "stdout": "ups.status: OL\nbattery.charge: 100\n",
    }
    asyncio.run(plugin.handle_snapshot({"ups_names": ["apc1"]}))
    offline_frames = [f for f in ws.sent if f["action"] == "plugin:ups-driver-nut:offline_execution_report"]
    assert len(offline_frames) == 1
    assert offline_frames[0]["data"]["offline_run_id"] == "guard-off-99"

    hooks_mod.on_node_offline_execution_report(None, {"node_uuid": "node-1", "data": offline_frames[0]["data"]})
    assert any(api == "ups.protection.report_offline_run" for _t, api, _p in nut_env.ctx.plugins.calls)

    # 宿主侧 sync_host_protection 托管 upsmon 与 ups-guard
    hooks_mod.api_nut_register_runtime(None,
        {
            "version": "2.8.2",
            "arch": "x86_64",
            "archive_path": "/tmp/nut-runtime-2.8.2-x86_64.tar.gz",
            "manifest": {"name": "nut-runtime", "version": "2.8.2", "arch": "x86_64"},
        }
    )
    nut_env.ctx.host_process.runtimes[-1]["executables"].extend(["bin/upsmon", "bin/ups-guard"])
    host_res = nut_env.ctx.host_process.runtimes[-1]
    assert "bin/upsmon" in host_res["executables"]
    sync_out = driver_mod.NutDriverService(nut_env.ctx).sync_policy_snapshots(
        [
            {
                "node_uuid": "host",
                "policy_id": "pol-host",
                "policy_version": 1,
                "signature": "sig_" + "a" * 32,
                "rules": {
                    "min_supplies": 1,
                    "upsmon": {
                        "minsupplies": 1,
                        "monitors": [{"ups_id": str(uuid.uuid4()), "ups_name": "host_ups", "powervalue": 1}],
                    },
                },
            }
        ],
        hmac_key="host_hmac_key",
    )
    assert sync_out["host_synced"] is True
    assert "nut-upsmon" in nut_env.ctx.host_process.processes
    assert "ups-guard" in nut_env.ctx.host_process.processes
    conf = str(nut_env.ctx.storage.read("nut_conf/upsmon.conf"))
    assert f"{host_res['install_dir']}/bin/ups-guard final-shutdown" in conf
    assert "--state-dir ups_policy" not in conf


def test_missing_guard_does_not_report_protection_started(tmp_path: Path, nut_env) -> None:
    """验证缺少已验证离线保护程序时节点与宿主均拒绝启动保护服务。"""
    plugin, runtime, _ws = _load_node_plugin(tmp_path)
    payload = {"policy_id": "no-guard", "policy_version": 1, "rules": {}, "issued_at": int(time.time()) - 1, "expires_at": int(time.time()) + 3600, "nonce": "no-guard"}
    signature = hmac.new(b"no-guard-key", json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
    with pytest.raises(ValueError, match="缺少已验证的离线保护程序"):
        asyncio.run(plugin.handle_apply_policy({**payload, "signature": signature, "hmac_key": "no-guard-key"}))
    assert runtime.services == {}
    manager = load_nut_module("host_runtime").HostNutRuntimeManager(nut_env.ctx)
    manager.register_runtime(version="2.8.5", arch="x86_64", archive_path="/tmp/nut-test.tar.gz", manifest={"name": "nut-runtime", "version": "2.8.5", "arch": "x86_64"})
    with pytest.raises(RuntimeError, match="缺少已验证的离线保护程序"):
        manager.sync_host_protection(payload, hmac_key="no-guard-key", upsmon_conf="MINSUPPLIES 1\n")
    assert nut_env.ctx.host_process.processes == {}


def test_host_scanner_limits_serial_ports_and_reads_ini(nut_env, monkeypatch):
    """验证宿主扫描器串口白名单限制、nut-scanner 参数组装与 ini 端口读取。"""
    manager = load_nut_module("host_runtime").HostNutRuntimeManager(nut_env.ctx)
    monkeypatch.setattr(manager, "resolve_runtime", lambda **kw: ("2.8.5", "x86_64", {}))
    monkeypatch.setattr(nut_env.ctx.storage, "exists", lambda name: True, raising=False)
    monkeypatch.setattr(nut_env.ctx.storage, "read", lambda name: '["/dev/ttyUSB1"]')
    calls = []

    def scan(req):
        """伪造 nut-scanner 执行：记录参数并回显串口设备 ini 输出。"""
        calls.append(req.args)
        return {"exit_code": 0, "stdout": '[nutdev-serial1]\ndriver = "blazer_ser"\nport = "/dev/ttyUSB1"'}

    monkeypatch.setattr(nut_env.ctx.host_process, "exec_once", scan, raising=False)
    rows = manager.run_host_scanner(access_mode="host", scan_serial=True, scan_usb=True)
    assert calls == [("-N", "-U", "-E", "/dev/ttyUSB1")]
    assert rows[0].port == "/dev/ttyUSB1"
    monkeypatch.setattr(nut_env.ctx.storage, "read", lambda name: '["/dev/ttyUSB0,/dev/sda"]')
    with pytest.raises(ValueError):
        manager.run_host_scanner(access_mode="host", scan_serial=True)
    assert len(calls) == 1


def test_serial_probe_requires_real_response(nut_env, monkeypatch):
    """验证串口探测要求驱动真实响应，失败或端口被占用时返回空结果。"""
    manager = load_nut_module("host_runtime").HostNutRuntimeManager(nut_env.ctx)
    monkeypatch.setattr(manager, "resolve_runtime", lambda **kw: ("2.8.5", "x86_64", {}))
    monkeypatch.setattr(nut_env.ctx.storage, "exists", lambda name: True, raising=False)
    monkeypatch.setattr(nut_env.ctx.storage, "read", lambda name:
                        '{"/dev/ttyUSB1":{"driver":"blazer_ser","manufacturer":"Santak"}}')
    def scan(req):
        """伪造 blazer_ser 串口探测执行：断言驱动与参数并回显 ups.status。"""
        assert req.executable == "libexec/blazer_ser"
        assert req.args[-2:] == ("-d", "1")
        return {"exit_code": 0, "stdout": "ups.status: OL"}

    monkeypatch.setattr(nut_env.ctx.host_process, "exec_once", scan)
    assert manager.run_host_scanner(access_mode="host", scan_usb=False)[0].mfr == "Santak"
    monkeypatch.setattr(nut_env.ctx.host_process, "exec_once", lambda req: {"exit_code": 1})
    assert manager.run_host_scanner(access_mode="host", scan_usb=False) == ()

    def read(name):
        """伪造存储读取：ups.conf 返回 ini 内容，其余返回串口画像 JSON。"""
        if name == "nut_conf/ups.conf":
            return '[ups_test]\n  port = /dev/ttyUSB1\n'
        return '{"/dev/ttyUSB1":{"driver":"blazer_ser"}}'

    monkeypatch.setattr(nut_env.ctx.storage, "read", read)
    monkeypatch.setattr(nut_env.ctx.host_process, "exec_once", lambda req: pytest.fail("occupied port"))
    assert manager.run_host_scanner(access_mode="host", scan_usb=False) == ()
