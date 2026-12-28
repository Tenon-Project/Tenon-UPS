"""NUT 宿主机独立运行时与托管进程管理模块。

封装 `ctx.host_process` 的运行时注册、宿主机多驱动与 `upsd` 启动/停止/日志查询，
以及通过 `exec_once` 执行只读 `nut-scanner` 设备发现。
"""

from __future__ import annotations

import json
import re
import hashlib
from pathlib import PurePosixPath
import secrets
import shlex
import time
from typing import Any, Iterable, Mapping

from src.plugin_sdk.host_process import (
    HostManagedProcessExecRequest,
    HostManagedProcessStartRequest,
    HostRuntimePackageRegisterRequest,
)

from .config_generator import (
    RenderedNutConfigs,
    derive_ups_name,
    validate_ups_section_name,
)
from .contracts import DiscoveredUpsDevice, DriverTarget
from .scanner_parser import parse_nut_scanner_output

DEFAULT_RUNTIME_NAME = "nut-runtime"
DEFAULT_HOST_UPSD_PORT = 13493
HOST_UPSD_PROCESS_NAME = "nut-upsd"
HOST_UPSMON_PROCESS_NAME = "nut-upsmon"
HOST_GUARD_PROCESS_NAME = "ups-guard"
HOST_DRIVER_PROCESS_PREFIX = "nut-drv-"
NUT_ENV_WHITELIST = ("NUT_CONFPATH", "NUT_STATEPATH", "NUT_ALTPIDPATH", "UPS_GUARD_HMAC_KEY")


class HostNutRuntimeManager:
    """宿主机 NUT 运行时与托管进程管理器。"""

    def __init__(self, ctx: Any) -> None:
        """记录插件上下文，供后续访问 host_process 与 storage 能力。"""
        self._ctx = ctx

    @property
    def host_process(self) -> Any:
        """返回宿主进程管理端口（HostProcessPort）。"""
        return self._ctx.host_process

    def register_runtime(
        self,
        *,
        version: str,
        arch: str,
        archive_path: str,
        manifest_path: str = "",
        expected_archive_sha256: str = "",
        manifest: Mapping[str, Any] | None = None,
        runtime_name: str = DEFAULT_RUNTIME_NAME,
    ) -> dict[str, Any]:
        """向宿主注册并校验 NUT 运行时包。"""
        req = HostRuntimePackageRegisterRequest(
            name=runtime_name,
            version=str(version).strip(),
            arch=str(arch).strip(),
            archive_path=str(archive_path).strip(),
            manifest_path=str(manifest_path or "").strip(),
            expected_archive_sha256=str(expected_archive_sha256 or "").strip().lower(),
            manifest=dict(manifest) if manifest is not None else None,
        )
        return self.host_process.register_runtime(req)

    def list_runtimes(self, *, runtime_name: str = DEFAULT_RUNTIME_NAME) -> list[dict[str, Any]]:
        """列出宿主机已注册的 NUT 运行时包。"""
        items = self.host_process.list_runtimes(name=runtime_name)
        return list(items or [])

    def resolve_runtime(
        self,
        *,
        version: str = "",
        arch: str = "",
        runtime_name: str = DEFAULT_RUNTIME_NAME,
    ) -> tuple[str, str, dict[str, Any]]:
        """解析可用运行时版本与架构。"""
        runtimes = self.list_runtimes(runtime_name=runtime_name)
        if not runtimes:
            raise RuntimeError("宿主机尚未注册任何 NUT 运行时包，请先调用运行时注册接口")
        for item in runtimes:
            if not isinstance(item, Mapping):
                continue
            item_ver = str(item.get("version") or "").strip()
            item_arch = str(item.get("arch") or "").strip()
            if version and item_ver != version:
                continue
            if arch and item_arch != arch:
                continue
            if item.get("verified", True):
                return item_ver, item_arch, dict(item)
        raise RuntimeError(
            f"未找到匹配的已验证 NUT 运行时包 (version={version or '*'}, arch={arch or '*'})"
        )

    def get_or_create_host_admin_credentials(self) -> tuple[str, str]:
        """读取或生成宿主机回环 `upsd` 本地管理凭据（只存插件私有存储）。"""
        return self._get_admin_credentials("host")

    def get_or_create_node_admin_credentials(self, node_uuid: str) -> tuple[str, str]:
        """按节点 UUID 派生存储键，读取或生成该节点的回环管理凭据。"""
        return self._get_admin_credentials("node_" + hashlib.sha256(node_uuid.encode()).hexdigest())

    def _get_admin_credentials(self, key: str) -> tuple[str, str]:
        """从插件私有 Secret 存储解析管理密码，缺失时生成随机密码并落盘。"""
        from src.plugin_sdk import SecretResolveResult
        from src.plugin_sdk.errors import PluginNotFoundError
        try:
            resolved = self._ctx.secrets.resolve("nut_admin", key)
            raw = resolved.value if isinstance(resolved, SecretResolveResult) else resolved
            if isinstance(raw, str) and raw:
                return "upsmon_admin", raw
        except (PluginNotFoundError, KeyError):
            pass
        username = "upsmon_admin"
        password = secrets.token_urlsafe(24)
        self._ctx.secrets.store("nut_admin", key, password)
        return username, password

    def write_host_configs(self, rendered: RenderedNutConfigs) -> tuple[str, str]:
        """将渲染后的 NUT 配置文件写入插件私有目录，并返回 `(conf_dir, state_dir)`。"""
        storage = self._ctx.storage
        conf_dir = str(storage.ensure_managed_dir("nut_conf"))
        state_dir = str(storage.ensure_managed_dir("nut_state"))
        storage.write_private("nut_conf/nut.conf", rendered.nut_conf, managed_reader=True)
        storage.write_private("nut_conf/ups.conf", rendered.ups_conf, managed_reader=True)
        storage.write_private("nut_conf/upsd.conf", rendered.upsd_conf, managed_reader=True)
        storage.write_private("nut_conf/upsd.users", rendered.upsd_users, managed_reader=True)
        if rendered.upsmon_conf:
            storage.write_private("nut_conf/upsmon.conf", rendered.upsmon_conf, managed_reader=True)
        return conf_dir, state_dir

    @staticmethod
    def _select_driver_executable(runtime_meta: Mapping[str, Any], driver: str) -> str:
        """在运行时包清单声明的可执行文件中选择驱动程序相对路径。"""
        clean_driver = validate_ups_section_name(driver)
        executables = tuple(str(item) for item in (runtime_meta.get("executables") or ()))
        if executables:
            for candidate in (f"libexec/{clean_driver}", f"bin/{clean_driver}"):
                if candidate in executables:
                    return candidate
        return f"libexec/{clean_driver}"

    def sync_host_services(
        self,
        targets: Iterable[DriverTarget],
        rendered: RenderedNutConfigs,
        *,
        runtime_version: str = "",
        runtime_arch: str = "",
    ) -> dict[str, Any]:
        """写出宿主机配置并同步托管各个驱动进程与唯一 `upsd` 服务。"""
        target_list = list(targets)
        ver, arch, runtime_meta = self.resolve_runtime(version=runtime_version, arch=runtime_arch)
        conf_dir, state_dir = self.write_host_configs(rendered)
        env = (
            ("NUT_CONFPATH", conf_dir),
            ("NUT_STATEPATH", state_dir),
            ("NUT_ALTPIDPATH", state_dir),
        )

        # 停止已失效的驱动进程，避免旧驱动继续占用设备
        existing = self.list_processes()
        desired_driver_procs = {
            f"{HOST_DRIVER_PROCESS_PREFIX}{derive_ups_name(t)}": t for t in target_list
        }
        for proc in existing:
            name = str(proc.get("process_name") or "")
            if name.startswith(HOST_DRIVER_PROCESS_PREFIX) and name not in desired_driver_procs:
                self.stop_process(name)

        # 先停 upsd（如已运行），待新驱动就绪后再拉起 upsd
        self.stop_process(HOST_UPSD_PROCESS_NAME)

        started_drivers: list[dict[str, Any]] = []
        for proc_name, target in desired_driver_procs.items():
            ups_name = derive_ups_name(target)
            driver = target.driver or ("snmp-ups" if target.access_mode == "network" else "usbhid-ups")
            executable = self._select_driver_executable(runtime_meta, driver)
            req = HostManagedProcessStartRequest(
                process_name=proc_name,
                runtime_name=DEFAULT_RUNTIME_NAME,
                runtime_version=ver,
                runtime_arch=arch,
                executable=executable,
                args=("-F", "-a", ups_name),
                env=env,
                env_whitelist=NUT_ENV_WHITELIST,
                restart_policy="on_failure",
                max_restarts=10,
                reset_backoff=True,
            )
            started_drivers.append(self.host_process.start(req))

        upsd_req = HostManagedProcessStartRequest(
            process_name=HOST_UPSD_PROCESS_NAME,
            runtime_name=DEFAULT_RUNTIME_NAME,
            runtime_version=ver,
            runtime_arch=arch,
            executable="bin/upsd",
            args=("-F",),
            env=env,
            env_whitelist=NUT_ENV_WHITELIST,
            restart_policy="on_failure",
            max_restarts=10,
            reset_backoff=True,
        )
        upsd_state = self.host_process.start(upsd_req)
        return {
            "runtime_version": ver,
            "runtime_arch": arch,
            "drivers": started_drivers,
            "upsd": upsd_state,
        }

    def stop_all_host_services(self) -> list[str]:
        """停止宿主机所有 NUT 托管进程。"""
        stopped: list[str] = []
        for proc_name in (HOST_GUARD_PROCESS_NAME, HOST_UPSMON_PROCESS_NAME, HOST_UPSD_PROCESS_NAME):
            self.stop_process(proc_name)
            stopped.append(proc_name)
        for proc in self.list_processes():
            name = str(proc.get("process_name") or "")
            if name.startswith(HOST_DRIVER_PROCESS_PREFIX):
                self.stop_process(name)
                stopped.append(name)
        return stopped

    def sync_host_protection(
        self,
        snapshot: Mapping[str, Any],
        *,
        upsmon_conf: str = "",
        hmac_key: str = "",
        runtime_version: str = "",
        runtime_arch: str = "",
    ) -> dict[str, Any]:
        """将保护策略快照与 upsmon 配置落盘到宿主机插件存储，并托管宿主机 upsmon 与 ups-guard。"""
        storage = self._ctx.storage
        conf_dir = str(storage.ensure_managed_dir("nut_conf"))
        state_dir = str(storage.ensure_managed_dir("nut_state"))
        policy_dir = str(storage.ensure_managed_dir("ups_policy"))
        storage.write_private("ups_policy/active_policy.json", json.dumps(dict(snapshot), ensure_ascii=False, indent=2), managed_reader=True)
        if hmac_key:
            storage.write_private("ups_policy/policy_hmac.key", hmac_key, managed_reader=True)
        started: list[str] = []
        ver, arch, runtime_meta = self.resolve_runtime(version=runtime_version, arch=runtime_arch)
        executables = set(str(item) for item in (runtime_meta.get("executables") or ()))
        guard_exec = next((p for p in ("bin/ups-guard", "bin/ups_guard.py") if p in executables), "")
        install_dir = PurePosixPath(str(runtime_meta.get("install_dir") or ""))
        if not guard_exec or not install_dir.is_absolute():
            raise RuntimeError("NUT 运行包缺少已验证的离线保护程序，请更新运行包")
        if upsmon_conf:
            command = shlex.join((str(install_dir / guard_exec), "final-shutdown", "--source", "upsmon", "--state-dir", policy_dir))
            if any(c in command for c in ('"', '\\', '\n', '\r', '\x00')):
                raise ValueError("离线保护程序路径非法")
            lines = [line for line in upsmon_conf.splitlines() if not line.lstrip().startswith("SHUTDOWNCMD")]
            storage.write_private("nut_conf/upsmon.conf", "\n".join([*lines, f'SHUTDOWNCMD "{command}"', ""]), managed_reader=True)
        env = (
            ("NUT_CONFPATH", conf_dir),
            ("NUT_STATEPATH", state_dir),
            ("NUT_ALTPIDPATH", state_dir),
        )
        if upsmon_conf and "bin/upsmon" in executables:
            self.stop_process(HOST_UPSMON_PROCESS_NAME)
            self.host_process.start(
                HostManagedProcessStartRequest(
                    process_name=HOST_UPSMON_PROCESS_NAME,
                    runtime_name=DEFAULT_RUNTIME_NAME,
                    runtime_version=ver,
                    runtime_arch=arch,
                    executable="bin/upsmon",
                    args=("-F",),
                    env=env,
                    env_whitelist=NUT_ENV_WHITELIST,
                    restart_policy="on_failure",
                    max_restarts=10,
                    reset_backoff=True,
                )
            )
            started.append(HOST_UPSMON_PROCESS_NAME)

        if guard_exec:
            self.stop_process(HOST_GUARD_PROCESS_NAME)
            self.host_process.start(
                HostManagedProcessStartRequest(
                    process_name=HOST_GUARD_PROCESS_NAME,
                    runtime_name=DEFAULT_RUNTIME_NAME,
                    runtime_version=ver,
                    runtime_arch=arch,
                    executable=guard_exec,
                    args=(
                        "daemon",
                        "--state-dir",
                        policy_dir,
                        "--policy-file",
                        f"{policy_dir}/active_policy.json",
                        "--upsd-host",
                        "127.0.0.1",
                        "--upsd-port",
                        str(DEFAULT_HOST_UPSD_PORT),
                    ),
                    env=env,
                    env_whitelist=NUT_ENV_WHITELIST,
                    restart_policy="on_failure",
                    max_restarts=10,
                    reset_backoff=True,
                )
            )
            started.append(HOST_GUARD_PROCESS_NAME)

        return {"persisted": True, "started_services": started}

    def start_process(self, req: HostManagedProcessStartRequest) -> dict[str, Any]:
        """按请求启动一个宿主机托管进程。"""
        return self.host_process.start(req)

    def stop_process(self, process_name: str) -> dict[str, Any]:
        """停止指定托管进程；进程不存在时返回 not_running 状态。"""
        try:
            return self.host_process.stop(process_name)
        except Exception:
            return {"process_name": process_name, "status": "not_running"}

    def restart_process(self, process_name: str) -> dict[str, Any]:
        """重启指定托管进程。"""
        return self.host_process.restart(process_name)

    def get_process_status(self, process_name: str) -> dict[str, Any]:
        """查询指定托管进程的当前状态。"""
        return self.host_process.status(process_name)

    def list_processes(self) -> list[dict[str, Any]]:
        """列出当前运行时包下的全部托管进程。"""
        return list(self.host_process.list(runtime_name=DEFAULT_RUNTIME_NAME) or [])

    def get_process_logs(
        self,
        process_name: str,
        *,
        stream: str = "all",
        tail_lines: int = 100,
    ) -> dict[str, Any]:
        """读取指定托管进程的日志尾部。"""
        return self.host_process.logs(process_name, stream=stream, tail_lines=tail_lines)

    def _probe_serial(self, version, arch, port, driver, manufacturer, timeout):
        """以 exec_once 单次运行串口驱动探测指定端口，解析出候选设备或返回 None。"""
        state = str(self._ctx.storage.ensure_managed_dir("nut_probe"))
        request = HostManagedProcessExecRequest(
            runtime_name=DEFAULT_RUNTIME_NAME, runtime_version=version, runtime_arch=arch,
            executable=f"libexec/{driver}",
            args=("-s", "probe-" + port.rsplit("/", 1)[-1], "-x", "port=" + port, "-d", "1"),
            env=(("NUT_STATEPATH", state), ("NUT_ALTPIDPATH", state)),
            env_whitelist=NUT_ENV_WHITELIST, timeout_seconds=timeout,
        )
        result = self.host_process.exec_once(request)
        if result.get("timed_out"):
            raise TimeoutError("串口探测超时")
        if result.get("exit_code") != 0:
            return None
        fields = {}
        for line in str(result.get("stdout") or "").splitlines():
            key, sep, value = line.partition(": ")
            if sep and key in {"device.mfr", "ups.mfr", "device.model", "ups.model", "ups.status", "input.voltage", "battery.charge"}:
                fields[key] = value.strip()[:100]
        if not any(fields.get(key) for key in ("ups.status", "input.voltage", "battery.charge", "device.model", "ups.model")):
            return None
        return DiscoveredUpsDevice(
            port=port, driver=driver, bus_type="serial",
            mfr=fields.get("device.mfr") or fields.get("ups.mfr") or manufacturer,
            model=fields.get("device.model") or fields.get("ups.model", ""),
        )

    def run_host_scanner(
        self,
        *,
        access_mode: str = "host",
        scan_usb: bool = True,
        scan_serial: bool = True,
        scan_snmp: bool = False,
        subnet: str = "",
        timeout_seconds: float = 15.0,
        runtime_version: str = "",
        runtime_arch: str = "",
    ) -> tuple[DiscoveredUpsDevice, ...]:
        """通过 `host_process.exec_once` 在宿主机运行 `nut-scanner -N` 并解析候选设备。"""
        ver, arch, _ = self.resolve_runtime(version=runtime_version, arch=runtime_arch)
        deadline = time.monotonic() + float(timeout_seconds)
        serial_devices = []
        args: list[str] = ["-N"]
        if scan_usb:
            args.append("-U")
        if scan_serial and self._ctx.storage.exists("serial-ports.json"):
            ports = json.loads(self._ctx.storage.read("serial-ports.json"))
            if not isinstance(ports, (list, dict)) or len(ports) > 16 or any(
                not isinstance(port, str) or not re.fullmatch(r"/dev/tty(?:USB|ACM|S)[0-9]{1,3}", port)
                for port in ports
            ):
                raise ValueError("串口配置无效")
            occupied = set()
            if self._ctx.storage.exists("nut_conf/ups.conf"):
                config = self._ctx.storage.read("nut_conf/ups.conf")
                occupied.update(re.findall(r'''(?m)^\s*port\s*=\s*["']?(/dev/tty\w+)\b''', config))
            if isinstance(ports, dict):
                for spec in ports.values():
                    if (not isinstance(spec, dict) or set(spec) - {"driver", "manufacturer"}
                            or spec.get("driver") not in ("huawei-ups2000", "blazer_ser")
                            or not isinstance(spec.get("manufacturer", ""), str)
                            or len(spec.get("manufacturer", "")) > 100):
                        raise ValueError("串口探测配置无效")
                for port, spec in ports.items():
                    if port in occupied:
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining < 0.1:
                        raise TimeoutError("设备扫描超时")
                    device = self._probe_serial(ver, arch, port, spec["driver"],
                                                spec.get("manufacturer", ""), min(remaining, 15.0))
                    if device:
                        serial_devices.append(device)
            else:
                available = [p for p in dict.fromkeys(ports) if p not in occupied]
                if available:
                    args.extend(["-E", ",".join(available)])
        if len(args) == 1 and not scan_snmp:
            return tuple(serial_devices)
        if scan_snmp:
            args.append("-S")
            if subnet:
                args.extend(["-m", str(subnet).strip()])
        req = HostManagedProcessExecRequest(
            runtime_name=DEFAULT_RUNTIME_NAME,
            runtime_version=ver,
            runtime_arch=arch,
            executable="bin/nut-scanner",
            args=tuple(args),
            timeout_seconds=max(0.1, min(deadline - time.monotonic(), 30.0)),
        )
        result = self.host_process.exec_once(req)
        if result.get("timed_out"):
            raise TimeoutError("设备扫描超时，请增加扫描时间")
        if result.get("exit_code") != 0:
            raise RuntimeError("设备扫描失败，请检查运行包及设备访问权限")
        stdout = str(result.get("stdout") or "")
        devices = parse_nut_scanner_output(stdout, access_mode=access_mode)
        return tuple(serial_devices + devices)
