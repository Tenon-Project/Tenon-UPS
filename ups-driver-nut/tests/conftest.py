"""ups-driver-nut 测试夹具与内存端口桩（FakeHost + HostProcess/Ops/Plugins）。"""

from __future__ import annotations
from src.tests.plugin_modules import REPOSITORY_ROOT

import logging
import importlib.util
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest
import yaml

from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing.fake_host import FakeHost
from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = REPOSITORY_ROOT
NODE_ROOT = REPO_ROOT / "node"

ensure_plugin_namespace("ups-driver-nut", exec_package_init=False)
sys.modules["ups_driver_nut_test_support"] = sys.modules[__name__]


def load_nut_test_module(name: str):
    """按文件名加载 tests/ 目录下的测试支持模块并缓存到 sys.modules。"""
    module_name = f"ups_driver_nut_test_{name}"
    if module_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(module_name, PLUGIN_DIR / "tests" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    return sys.modules[module_name]


def load_nut_module(subpath: str):
    """按相对 `backend/` 路径加载 `ups-driver-nut` 模块（如 `driver_service`）。"""
    return load_plugin_module("ups-driver-nut", subpath)


def load_nut_manifest() -> dict[str, Any]:
    """读取并解析插件 plugin.yaml 清单。"""
    return yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))


class FakeHostProcessPort:
    """记录并模拟宿主 `HostProcessPort` 行为的测试双。"""

    def __init__(self) -> None:
        """初始化运行时、进程、回环交换与 exec_once 的记录容器。"""
        self.runtimes: list[dict[str, Any]] = []
        self.processes: dict[str, dict[str, Any]] = {}
        self.loopback_calls: list[Any] = []
        self.exec_calls: list[Any] = []
        self.loopback_responder = None
        self.exec_responder = None

    def register_runtime(self, req: Any) -> dict[str, Any]:
        """记录运行时注册请求并返回已验证的运行时快照。"""
        snap = {
            "id": f"rt-{len(self.runtimes) + 1}",
            "plugin_id": "ups-driver-nut",
            "name": req.name,
            "version": req.version,
            "arch": req.arch,
            "install_dir": f"/tmp/nut-runtime/{req.version}/{req.arch}",
            "archive_sha256": req.expected_archive_sha256 or ("a" * 64),
            "manifest_sha256": "b" * 64,
            "executables": [
                "bin/upsd",
                "bin/upsc",
                "bin/upscmd",
                "bin/nut-scanner",
                "libexec/usbhid-ups",
                "libexec/snmp-ups",
                "libexec/nutdrv_qx",
            ],
            "file_count": 12,
            "verified": True,
        }
        self.runtimes.append(snap)
        return snap

    def list_runtimes(self, *, name: str = "") -> list[dict[str, Any]]:
        """返回已注册运行时快照列表。"""
        return list(self.runtimes)

    def start(self, req: Any) -> dict[str, Any]:
        """记录托管进程启动请求并返回 running 状态。"""
        state = {
            "process_name": req.process_name,
            "runtime_name": req.runtime_name,
            "runtime_version": req.runtime_version,
            "runtime_arch": req.runtime_arch,
            "executable": req.executable,
            "args": list(req.args),
            "env": list(req.env),
            "env_whitelist": list(req.env_whitelist),
            "status": "running",
        }
        self.processes[req.process_name] = state
        return state

    def stop(self, process_name: str) -> dict[str, Any]:
        """将进程标记为 stopped；未知进程同样返回 stopped。"""
        if process_name in self.processes:
            self.processes[process_name]["status"] = "stopped"
            return self.processes[process_name]
        return {"process_name": process_name, "status": "stopped"}

    def restart(self, process_name: str) -> dict[str, Any]:
        """将进程重置为 running；未知进程抛出 KeyError。"""
        if process_name in self.processes:
            self.processes[process_name]["status"] = "running"
            return self.processes[process_name]
        raise KeyError(process_name)

    def status(self, process_name: str) -> dict[str, Any]:
        """返回进程状态副本，未知进程返回 unknown。"""
        return dict(self.processes.get(process_name) or {"process_name": process_name, "status": "unknown"})

    def list(self, runtime_name: str = "") -> list[dict[str, Any]]:
        """按运行时名过滤返回进程状态副本列表。"""
        return [
            dict(item)
            for item in self.processes.values()
            if not runtime_name or item.get("runtime_name") == runtime_name
        ]

    def logs(self, process_name: str, *, stream: str = "all", tail_lines: int = 100) -> dict[str, Any]:
        """返回占位日志结构（单行启动记录）。"""
        return {
            "process_name": process_name,
            "stream": stream,
            "lines": [f"[{process_name}] started"],
        }

    def loopback_tcp_exchange(self, req: Any) -> dict[str, Any]:
        """记录回环交换请求；可注入 responder 定制响应，默认逐命令回 OK。"""
        self.loopback_calls.append(req)
        if self.loopback_responder is not None:
            return self.loopback_responder(req)
        return {"responses": [["OK"] for _ in req.commands]}

    def exec_once(self, req: Any) -> dict[str, Any]:
        """记录一次性执行请求；可注入 responder 定制结果，默认返回成功空输出。"""
        self.exec_calls.append(req)
        if self.exec_responder is not None:
            return self.exec_responder(req)
        return {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}


class FakeOpsPort:
    """记录节点动作派发的测试双。"""

    def __init__(self) -> None:
        """初始化派发记录列表。"""
        self.dispatched: list[dict[str, Any]] = []

    def dispatch_node_action(
        self,
        actor_context: Any,
        node_uuid: str,
        action: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """记录节点动作派发请求并返回伪造的 request_id。"""
        req_id = f"req-{uuid.uuid4().hex[:12]}"
        entry = {
            "request_id": req_id,
            "node_uuid": node_uuid,
            "action": action,
            "payload": dict(payload),
            "actor": actor_context,
        }
        self.dispatched.append(entry)
        return {"request_id": req_id, "status": "dispatched", "action": action}


class FakePluginsPort:
    """记录跨插件 API 调用的测试双。"""

    def __init__(self) -> None:
        """初始化调用记录列表。"""
        self.calls: list[tuple[str, str, Any]] = []

    def call_api(self, target_plugin_id: str, api_name: str, payload: Any = None) -> dict[str, Any]:
        """记录跨插件 API 调用并返回成功占位响应。"""
        self.calls.append((target_plugin_id, api_name, payload))
        return {"ok": True, "target": target_plugin_id, "api": api_name}


class FakeStoragePort:
    """工作区隔离的临时文件存储端口。"""

    def __init__(self, root: Path) -> None:
        """以临时目录为根并创建根目录。"""
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, rel: str) -> Path:
        """解析相对路径并拒绝越出根目录的路径。"""
        target = (self.root / rel).resolve()
        if target != self.root.resolve() and self.root.resolve() not in target.parents:
            raise ValueError(f"路径越界: {rel}")
        return target

    def ensure_dir(self, dirname: str = "") -> str:
        """确保目录存在并返回绝对路径。"""
        target = self._resolve(dirname) if dirname else self.root.resolve()
        target.mkdir(parents=True, exist_ok=True)
        return str(target)

    def write(self, filename: str, content: str, mode: str = "w") -> None:
        """写入文本文件（自动创建父目录）。"""
        target = self._resolve(filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")

    def write_private(self, filename: str, content: str, *, managed_reader: bool = False) -> None:
        """写入文件并强制 0600 权限。"""
        self.write(filename, content)
        self._resolve(filename).chmod(0o600)

    def ensure_managed_dir(self, dirname: str) -> str:
        """创建 0700 权限的受管目录。"""
        target = self.ensure_dir(dirname)
        Path(target).chmod(0o700)
        return target

    def read(self, filename: str, mode: str = "r") -> str:
        """读取文件文本内容。"""
        return self._resolve(filename).read_text(encoding="utf-8")

    def exists(self, filename: str) -> bool:
        """判断文件是否存在。"""
        return self._resolve(filename).exists()


class NutContextWrapper:
    """包装 FakeHost 上下文并注入 host_process / ops / plugins / storage。"""

    def __init__(self, host: FakeHost, tmp_path: Path) -> None:
        """绑定 FakeHost 基础上下文并注入四个测试双端口与系统 actor。"""
        self.host = host
        self._base: PluginContext = host.context()
        self.host_process = FakeHostProcessPort()
        self.ops = FakeOpsPort()
        self.plugins = FakePluginsPort()
        self.storage = FakeStoragePort(tmp_path / "plugin_storage")
        self.actor_context = {"source": "plugin", "plugin_id": "ups-driver-nut", "is_system": True}

    @property
    def data(self):
        """透传宿主数据端口。"""
        return self._base.data

    @property
    def nodes(self):
        """透传宿主节点端口。"""
        return self._base.nodes

    @property
    def cache(self):
        """透传宿主缓存端口。"""
        return self._base.cache

    @property
    def secrets(self):
        """透传宿主密钥端口。"""
        return self._base.secrets

    @property
    def workers(self):
        """透传宿主 worker 端口。"""
        return self._base.workers

    @property
    def events(self):
        """透传宿主事件端口。"""
        return self._base.events

    @property
    def http(self):
        """透传宿主 HTTP 客户端端口。"""
        return self._base.http


def build_fake_nut_host(tmp_path: Path) -> tuple[FakeHost, NutContextWrapper]:
    """根据 `plugin.yaml` 声明初始化完整的 `FakeHost` 与 `NutContextWrapper`。"""
    manifest = load_nut_manifest()
    host = FakeHost(plugin_id="ups-driver-nut")
    host.grant("*")
    host.with_user(1, username="admin", permissions=["plugin.manage"])

    for model_spec in manifest.get("database_models") or ():
        fields_raw = model_spec.get("fields") or {}
        fields: dict[str, str] = {}
        defaults: dict[str, object] = {}
        auto_now_add: list[str] = []
        auto_now: list[str] = []
        for fname, fspec in fields_raw.items():
            fields[fname] = str(fspec.get("type") or "str")
            if "default" in fspec:
                defaults[fname] = fspec["default"]
            if fspec.get("auto_now_add"):
                auto_now_add.append(fname)
            if fspec.get("auto_now"):
                auto_now.append(fname)
        access = model_spec.get("access") or {}
        concurrency = access.get("concurrency") or {}
        filters = {k: tuple(v) for k, v in (access.get("filters") or {}).items()}
        host.declare_model(
            model_spec["name"],
            fields=fields,
            operations=tuple(access.get("operations") or ("get", "list", "create", "update", "delete")),
            readable_fields=tuple(access.get("readable_fields") or tuple(fields.keys())),
            writable_fields=tuple(access.get("writable_fields") or ()),
            filters=filters,
            ordering=tuple(access.get("ordering") or ("id",)),
            scope=str((access.get("scope") or {}).get("kind") or "plugin"),
            version_field=str(concurrency.get("version_field") or ""),
            idempotency_field=str(concurrency.get("idempotency_field") or ""),
            defaults=defaults,
            auto_now_add_fields=tuple(auto_now_add),
            auto_now_fields=tuple(auto_now),
        )

    for ns_spec in manifest.get("cache_namespaces") or ():
        key_fields = tuple((str(k["name"]), str(k["type"])) for k in (ns_spec.get("key_fields") or ()))
        host.declare_cache_namespace(
            ns_spec["name"],
            operations=tuple(ns_spec.get("operations") or ("get", "set", "delete")),
            key_fields=key_fields,
            default_ttl_seconds=int(ns_spec.get("default_ttl_seconds") or 30),
            max_ttl_seconds=int(ns_spec.get("max_ttl_seconds") or 3600),
            max_value_bytes=int(ns_spec.get("max_value_bytes") or 65536),
            recovery=str(ns_spec.get("recovery") or ""),
        )

    wrapper = NutContextWrapper(host, tmp_path)
    return host, wrapper


@pytest.fixture()
def nut_env(tmp_path: Path):
    """提供绑定上下文的测试宿主与 NUT 运行时预注册。"""
    host, wrapper = build_fake_nut_host(tmp_path)
    with bind_context(wrapper):  # type: ignore[arg-type]
        yield SimpleNamespace(host=host, ctx=wrapper, tmp_path=tmp_path)
