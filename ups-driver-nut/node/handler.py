"""ups-driver-nut 节点侧插件包处理器。

严格遵循 NodePluginSandbox AST 白名单约束：仅依赖白名单标准库与
NodePluginBase.runtime 端口完成运行时部署、设备授权、服务托管、本地采样与策略落盘。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shlex
import time
from typing import Any

from utils.plugin_manager import NodePluginBase

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_UPS_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_UPS_ID_FORBIDDEN = ("\r", "\n", "\x00", "/", "\\")
SAFE_ARCH_RE = re.compile(r"^(x86_64|amd64|aarch64|arm64|loongarch64)$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]{2,64}(?:/\d{1,3})?$")
BY_ID_RE = re.compile(r"^/dev/(?:serial|ups|usb)/by-id/[A-Za-z0-9._:+@-]{1,160}$")
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{4}$")
COMMAND_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SAFE_LINE_FORBIDDEN = ("\r", "\n", "\x00")
ALLOWED_DEVICE_MODES = frozenset({"0660", "0600"})
ALLOWED_RESTART_POLICIES = frozenset({"never", "on_failure", "always"})
DEFAULT_RUNTIME_BINARIES = ("bin/upsd", "bin/upsc", "bin/upscmd", "bin/nut-scanner")
DEFAULT_NUT_PORT = 3493
DEFAULT_HEARTBEAT_SECONDS = 60
KNOWN_UPS_USB_VENDORS = {
    "051d": ("APC", "usbhid-ups"),
    "0463": ("Eaton / MGE", "usbhid-ups"),
    "0764": ("CyberPower", "usbhid-ups"),
    "06da": ("Phoenixtec / Santak", "nutdrv_qx"),
    "09ae": ("Tripp Lite", "usbhid-ups"),
    "050d": ("Belkin", "usbhid-ups"),
    "0f03": ("Liebert / Vertiv", "usbhid-ups"),
    "0665": ("Cypress / Voltronic", "nutdrv_qx"),
}
NUT_CONF_FILENAMES = {
    "nut_conf": "nut.conf",
    "ups_conf": "ups.conf",
    "upsd_conf": "upsd.conf",
    "upsd_users": "upsd.users",
    "upsmon_conf": "upsmon.conf",
}
REQUIRED_CONFIG_KEYS = frozenset({"nut_conf", "ups_conf", "upsd_conf", "upsd_users"})
OPTIONAL_CONFIG_KEYS = frozenset({"upsmon_conf"})


def validate_strict_mapping(
    raw: Any,
    *,
    required: frozenset[str] = frozenset(),
    optional: frozenset[str] = frozenset(),
    context: str,
) -> dict[str, Any]:
    """校验字典字段集合，拒绝任何未声明的未知字段。"""
    if not isinstance(raw, dict):
        raise ValueError(f"{context} 必须是对象")
    allowed = required | optional
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ValueError(f"{context} 包含未声明字段: {', '.join(unknown)}")
    missing = sorted(key for key in required if key not in raw)
    if missing:
        raise ValueError(f"{context} 缺少必填字段: {', '.join(missing)}")
    return dict(raw)


def validate_safe_token(value: Any, *, field_name: str) -> str:
    """校验安全标识符（禁止空白、引号、换行及路径穿越字符）。"""
    text = str(value or "").strip()
    if not SAFE_TOKEN_RE.fullmatch(text) or text in {".", ".."} or ".." in text:
        raise ValueError(f"{field_name} 非法: {value!r}")
    return text


def validate_ups_id(value: Any, *, field_name: str = "ups_id") -> str:
    """校验安全非空 UPS 设备 ID（兼容 UUID 与 `[A-Za-z0-9_-]{1,64}`）。"""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} 必须是字符串")
    if any(ch in value for ch in SAFE_UPS_ID_FORBIDDEN):
        raise ValueError(f"{field_name} 含非法控制字符或路径分隔符")
    cleaned = value.strip()
    if not SAFE_UPS_ID_RE.fullmatch(cleaned):
        raise ValueError(f"{field_name} 非法: {value!r}")
    return cleaned


def validate_no_control_chars(value: Any, *, field_name: str, max_len: int = 256) -> str:
    """校验单行参数不含控制字符或换行。"""
    text = str(value if value is not None else "")
    if not text or len(text) > max_len:
        raise ValueError(f"{field_name} 长度非法")
    if any(ch in text for ch in SAFE_LINE_FORBIDDEN):
        raise ValueError(f"{field_name} 含非法控制字符")
    return text


def validate_sha256(value: Any, *, field_name: str) -> str:
    """校验 64 位十六进制 SHA-256 摘要。"""
    text = str(value or "").strip().lower()
    if not SHA256_RE.fullmatch(text):
        raise ValueError(f"{field_name} 必须是 64 位 SHA-256 十六进制串")
    return text


def validate_int_range(
    value: Any,
    *,
    field_name: str,
    minimum: int,
    maximum: int,
) -> int:
    """校验整数范围，拒绝 bool 混入。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} 必须是整数")
    if value < minimum or value > maximum:
        raise ValueError(f"{field_name} 超出范围 [{minimum}, {maximum}]")
    return value


def validate_loopback_upsd_conf(content: str) -> None:
    """强制节点 upsd.conf 只监听 127.0.0.1 回环地址。"""
    if not isinstance(content, str) or not content.strip():
        raise ValueError("upsd_conf 不能为空")
    listen_lines: list[str] = []
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("LISTEN "):
            listen_lines.append(stripped)
            tokens = stripped.split()
            if len(tokens) < 2 or tokens[1] != "127.0.0.1":
                raise ValueError("节点 upsd.conf 禁止监听非 127.0.0.1 回环地址")
            if len(tokens) >= 3 and tokens[2] != str(DEFAULT_NUT_PORT):
                raise ValueError(f"节点 upsd.conf 仅允许监听端口 {DEFAULT_NUT_PORT}")
    if not listen_lines:
        raise ValueError("节点 upsd.conf 必须显式包含 LISTEN 127.0.0.1 3493")


def parse_nut_scanner_ini(stdout: str) -> list[dict[str, Any]]:
    """解析 nut-scanner INI/标准分段输出为候选设备列表。"""
    devices: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]") and len(line) > 2:
            if current is not None:
                devices.append(current)
            current = {"section": line[1:-1].strip(), "params": {}}
            continue
        if current is not None and "=" in line:
            key, val = line.split("=", 1)
            k = key.strip()
            v = val.strip().strip('"').strip("'")
            if k == "driver":
                current["driver"] = v
            elif k == "port":
                current["port"] = v
            elif k in {"vendorid", "productid", "serial", "vendor", "product", "bus"}:
                current[k] = v
            else:
                current["params"][k] = v
    if current is not None:
        devices.append(current)
    return devices


def parse_upsc_output(stdout: str) -> dict[str, str]:
    """解析 upsc key: value 输出为扁平变量字典。"""
    variables: dict[str, str] = {}
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        clean_key = key.strip()
        if clean_key:
            variables[clean_key] = val.strip()
    return variables


def parse_upscmd_list_output(stdout: str) -> list[str]:
    """解析 `upscmd -l` 输出为去重排序后的瞬时命令列表。"""
    commands: set[str] = set()
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.endswith(":"):
            continue
        if " - " in line:
            candidate = line.split(" - ", 1)[0].strip()
        else:
            candidate = line
        if COMMAND_TOKEN_RE.fullmatch(candidate):
            commands.add(candidate)
    return sorted(commands)


def parse_upsrw_output(stdout: str) -> dict[str, dict[str, Any]]:
    """解析 `upsrw` 输出为可写变量元数据字典。"""
    writable: dict[str, dict[str, Any]] = {}
    current_var = ""
    current_meta: dict[str, Any] = {}
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]") and len(line) > 2:
            if current_var:
                current_meta.setdefault("type", "string")
                writable[current_var] = current_meta
            current_var = line[1:-1].strip()
            current_meta = {}
            continue
        if not current_var:
            continue
        if line.startswith("Type:"):
            current_meta["type"] = line.split(":", 1)[1].strip().lower() or "string"
        elif line.startswith("Value:"):
            current_meta["value"] = line.split(":", 1)[1].strip()
        elif line.startswith("Maximum length:"):
            raw_len = line.split(":", 1)[1].strip()
            if raw_len.isdigit():
                current_meta["max_length"] = int(raw_len)
        elif line.startswith("Option:"):
            opt_val = line.split(":", 1)[1].strip()
            opts = current_meta.setdefault("options", [])
            if isinstance(opts, list):
                opts.append(opt_val)
        elif "description" not in current_meta:
            current_meta["description"] = line
    if current_var:
        current_meta.setdefault("type", "string")
        writable[current_var] = current_meta
    return writable


def build_discovered_devices(
    candidates: list[dict[str, Any]],
    enumerated: Any,
) -> list[dict[str, Any]]:
    """将 nut-scanner 候选列表与 enumerate_devices 结果归一化并去重为设备字典列表。"""
    devices: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()

    for item in candidates:
        if not isinstance(item, dict):
            continue
        driver = str(item.get("driver") or "usbhid-ups").strip() or "usbhid-ups"
        port = str(item.get("port") or "auto").strip() or "auto"
        vid = str(item.get("vendorid") or item.get("vendor_id") or "").strip().lower()
        pid = str(item.get("productid") or item.get("product_id") or "").strip().lower()
        serial = str(item.get("serial") or "").strip()
        key = (driver, port, vid, pid, serial)
        if key in seen:
            continue
        seen.add(key)
        params = item.get("params") if isinstance(item.get("params"), dict) else {}
        bus_type = "snmp" if (driver == "snmp-ups" or "snmp_version" in params or "community" in params) else (
            "usb" if (vid or pid or item.get("bus")) else ("serial" if port.startswith("/dev/") else "unknown")
        )
        extra: dict[str, Any] = {"access_mode": "node"}
        if item.get("section"):
            extra["scanner_section"] = str(item["section"])
        for pk, pv in params.items():
            if isinstance(pv, (str, int, float, bool)):
                extra[str(pk)] = pv
        devices.append(
            {
                "port": port,
                "driver": driver,
                "ups_name": str(item.get("section") or "").strip(),
                "mfr": str(item.get("vendor") or "").strip(),
                "model": str(item.get("product") or "").strip(),
                "serial": serial,
                "vendor_id": vid,
                "product_id": pid,
                "sys_object_id": str(params.get("sys_object_id") or "").strip(),
                "bus_type": bus_type,
                "description": str(params.get("desc") or "").strip(),
                "extra": extra,
            }
        )

    if isinstance(enumerated, dict):
        usb_items = enumerated.get("usb_devices") or []
        if isinstance(usb_items, list):
            for item in usb_items:
                if not isinstance(item, dict):
                    continue
                vid = str(item.get("vendor_id") or "").strip().lower()
                pid = str(item.get("product_id") or "").strip().lower()
                if vid not in KNOWN_UPS_USB_VENDORS:
                    continue
                default_vendor, default_driver = KNOWN_UPS_USB_VENDORS[vid]
                serial = str(item.get("serial") or "").strip()
                key = (default_driver, "auto", vid, pid, serial)
                if key in seen:
                    continue
                seen.add(key)
                extra_usb: dict[str, Any] = {
                    "source": "enumerate_devices.usb",
                    "access_mode": "node",
                }
                if item.get("bus_num") is not None:
                    extra_usb["bus"] = str(item["bus_num"])
                devices.append(
                    {
                        "port": "auto",
                        "driver": default_driver,
                        "ups_name": "",
                        "mfr": str(item.get("manufacturer") or default_vendor).strip(),
                        "model": str(item.get("product") or "").strip(),
                        "serial": serial,
                        "vendor_id": vid,
                        "product_id": pid,
                        "sys_object_id": "",
                        "bus_type": "usb",
                        "description": "",
                        "extra": extra_usb,
                    }
                )
        serial_items = enumerated.get("serial_ports") or []
        if isinstance(serial_items, list):
            for item in serial_items:
                if not isinstance(item, dict):
                    continue
                by_id = str(item.get("by_id") or "").strip()
                port = by_id or str(item.get("path") or "").strip()
                if not port:
                    continue
                serial = str(item.get("serial") or "").strip()
                key = ("nutdrv_qx", port, "", "", serial)
                if key in seen:
                    continue
                seen.add(key)
                devices.append(
                    {
                        "port": port,
                        "driver": "nutdrv_qx",
                        "ups_name": "",
                        "mfr": str(item.get("vendor") or "").strip(),
                        "model": str(item.get("model") or "").strip(),
                        "serial": serial,
                        "vendor_id": "",
                        "product_id": "",
                        "sys_object_id": "",
                        "bus_type": "serial",
                        "description": "",
                        "extra": {"source": "enumerate_devices.serial", "access_mode": "node"},
                    }
                )
    return devices


def compute_variable_delta(
    previous: dict[str, str],
    current: dict[str, str],
) -> tuple[dict[str, str], list[str]]:
    """计算前后两次快照的变量增量及移除键。"""
    changed: dict[str, str] = {}
    for key, value in current.items():
        if previous.get(key) != value:
            changed[key] = value
    removed = sorted(key for key in previous if key not in current)
    return changed, removed


def normalize_runtime_relpath(relpath: str) -> str:
    """规范化并校验运行时包内相对路径。"""
    cleaned = str(relpath or "").strip().lstrip("/")
    if not cleaned or ".." in cleaned.split("/") or "\x00" in cleaned:
        raise ValueError(f"运行时包内路径非法: {relpath!r}")
    return cleaned


class UpsDriverNutNodePlugin(NodePluginBase):
    """NUT 节点端插件运行时实现。"""

    plugin_id = "ups-driver-nut"
    plugin_name = "ups-driver-nut-node"
    version = "1.0.0"
    permissions = [
        "node.action",
        "node.action.critical",
        "runtime.workspace",
        "runtime.artifact.download",
        "runtime.device.read",
        "runtime.device.access",
        "runtime.service",
        "runtime.process",
        "runtime.system.power",
    ]

    def _read_json_optional(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
    ) -> dict[str, Any] | None:
        """若工作区 JSON 文件存在则读取，否则返回 None。"""
        if not self.runtime.exists(scope, resource_id, relative_path):
            return None
        data = self.runtime.read_json(scope, resource_id, relative_path)
        if not isinstance(data, dict):
            return None
        return data

    def _get_active_runtime(self) -> dict[str, Any]:
        """获取当前已部署并激活的 NUT 运行时元数据。"""
        active = self._read_json_optional("retained", "active_runtime", "runtime.json")
        if not active:
            raise RuntimeError("节点尚未部署 NUT 运行时，请先执行 deploy_runtime")
        resource_id = str(active.get("resource_id") or "").strip()
        if not resource_id:
            raise RuntimeError("激活的 NUT 运行时元数据缺少 resource_id")
        return active

    def _resolve_runtime_bin(self, active: dict[str, Any], relpath: str) -> str:
        """校验运行时可执行文件存在并返回绝对路径。"""
        resource_id = str(active["resource_id"])
        clean_rel = normalize_runtime_relpath(relpath)
        if not self.runtime.exists("workload", resource_id, clean_rel):
            raise RuntimeError(f"NUT 运行时缺少可执行文件: {clean_rel}")
        return str(self.runtime.resolve_path("workload", resource_id, clean_rel))

    def _build_runtime_env(self, active: dict[str, Any]) -> dict[str, str]:
        """构造仅含可控路径的 NUT 环境变量。"""
        conf_dir = str(self.runtime.resolve_path("workload", "nut_conf", "."))
        state_dir = str(self.runtime.resolve_path("workload", "nut_state", "."))
        lib_dir = str(self.runtime.resolve_path("workload", str(active["resource_id"]), "lib"))
        return {
            "NUT_CONFPATH": conf_dir,
            "NUT_STATEPATH": state_dir,
            "NUT_ALTPIDPATH": state_dir,
            "LD_LIBRARY_PATH": lib_dir,
        }

    async def handle_deploy_runtime(self, payload: dict[str, Any]) -> dict[str, Any]:
        """下载、校验并解压 NUT 运行时包，记录激活版本。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"version", "arch", "url", "sha256"}),
            optional=frozenset(
                {
                    "max_bytes",
                    "expected_manifest_sha256",
                    "required_binaries",
                    "request_id",
                }
            ),
            context="deploy_runtime",
        )
        version = validate_safe_token(data["version"], field_name="version")
        arch = str(data["arch"] or "").strip()
        if not SAFE_ARCH_RE.fullmatch(arch):
            raise ValueError(f"不支持的架构: {arch!r}")
        url = validate_no_control_chars(data["url"], field_name="url", max_len=2048)
        if not (url.startswith("https://") or url.startswith("http://")):
            raise ValueError("url 必须使用 http:// 或 https:// 协议")
        archive_sha256 = validate_sha256(data["sha256"], field_name="sha256")
        max_bytes = validate_int_range(
            data.get("max_bytes", 134217728),
            field_name="max_bytes",
            minimum=1024,
            maximum=536870912,
        )
        expected_manifest_sha256 = ""
        if data.get("expected_manifest_sha256"):
            expected_manifest_sha256 = validate_sha256(
                data["expected_manifest_sha256"],
                field_name="expected_manifest_sha256",
            )
        raw_bins = data.get("required_binaries", list(DEFAULT_RUNTIME_BINARIES))
        if not isinstance(raw_bins, list) or not raw_bins:
            raise ValueError("required_binaries 必须是非空列表")
        required_binaries = [normalize_runtime_relpath(str(item)) for item in raw_bins]

        archive_rel = f"nut-runtime-{version}-{arch}.tar.gz"
        runtime_id = f"nut_{version}_{arch}"
        download_result = await self.runtime.download(
            scope="cache",
            resource_id="runtime_dl",
            relative_path=archive_rel,
            url=url,
            sha256=archive_sha256,
            max_bytes=max_bytes,
        )
        self.runtime.extract_tar(
            source_scope="cache",
            source_id="runtime_dl",
            source_relative=archive_rel,
            target_scope="workload",
            target_id=runtime_id,
            target_relative=".",
            allow_links=False,
        )
        if not self.runtime.exists("workload", runtime_id, "manifest.json"):
            raise RuntimeError("解压后的 NUT 运行时包缺少 manifest.json")
        manifest = self.runtime.read_json("workload", runtime_id, "manifest.json")
        if not isinstance(manifest, dict):
            raise RuntimeError("NUT 运行时 manifest.json 格式非法")
        if expected_manifest_sha256:
            manifest_sha = str(manifest.get("manifest_sha256") or "").strip().lower()
            if manifest_sha and manifest_sha != expected_manifest_sha256:
                raise RuntimeError("NUT 运行时 manifest_sha256 校验不匹配")
        manifest_arch = str(manifest.get("arch") or "").strip()
        if manifest_arch and manifest_arch != arch:
            raise RuntimeError(f"NUT 运行时架构不匹配: manifest={manifest_arch}, expected={arch}")
        manifest_ver = str(manifest.get("version") or "").strip()
        if manifest_ver and manifest_ver != version:
            raise RuntimeError(f"NUT 运行时版本不匹配: manifest={manifest_ver}, expected={version}")

        verified_binaries: list[str] = []
        for rel_bin in required_binaries:
            if not self.runtime.exists("workload", runtime_id, rel_bin):
                raise RuntimeError(f"NUT 运行时缺少核心可执行文件: {rel_bin}")
            verified_binaries.append(rel_bin)

        record = {
            "version": version,
            "arch": arch,
            "resource_id": runtime_id,
            "archive_sha256": archive_sha256,
            "verified_binaries": verified_binaries,
            "deployed_at": int(time.time()),
            "request_id": str(data.get("request_id") or ""),
        }
        self.runtime.write_json("retained", "active_runtime", "runtime.json", record)
        return {
            "status": "deployed",
            "version": version,
            "arch": arch,
            "resource_id": runtime_id,
            "archive_sha256": archive_sha256,
            "verified_binaries": verified_binaries,
            "download": download_result if isinstance(download_result, dict) else {},
        }

    async def handle_discover(self, payload: dict[str, Any]) -> dict[str, Any]:
        """枚举 USB/串口设备并调用包内 nut-scanner（若可用）识别候选 UPS。"""
        data = validate_strict_mapping(
            payload,
            optional=frozenset(
                {
                    "request_id",
                    "scan_usb",
                    "scan_serial",
                    "scan_snmp",
                    "cidr",
                    "timeout_seconds",
                    "use_scanner",
                }
            ),
            context="discover",
        )
        request_id = str(data.get("request_id") or "")
        scan_usb = bool(data.get("scan_usb", True))
        scan_serial = bool(data.get("scan_serial", True))
        scan_snmp = bool(data.get("scan_snmp", False))
        timeout_seconds = validate_int_range(
            data.get("timeout_seconds", 15),
            field_name="timeout_seconds",
            minimum=3,
            maximum=55,
        )
        cidr = ""
        if data.get("cidr") is not None:
            cidr = validate_no_control_chars(data["cidr"], field_name="cidr", max_len=64).strip()
            if cidr and not CIDR_RE.fullmatch(cidr):
                raise ValueError(f"cidr 参数非法: {cidr!r}")

        enumerated = await self.runtime.enumerate_devices()
        scanner_result: dict[str, Any] = {"executed": False}
        parsed_candidates: list[dict[str, Any]] = []

        active = self._read_json_optional("retained", "active_runtime", "runtime.json")
        use_scanner = bool(data.get("use_scanner", True))
        if use_scanner and active and self.runtime.exists("workload", str(active["resource_id"]), "bin/nut-scanner"):
            scanner_bin = self._resolve_runtime_bin(active, "bin/nut-scanner")
            argv = [scanner_bin, "-P"]
            if scan_usb:
                argv.append("-U")
            if scan_serial:
                argv.append("-O")
            if scan_snmp:
                argv.append("-S")
                if cidr:
                    argv.extend(["-m", cidr])
            self.runtime.ensure_directory("workload", "nut_conf", ".")
            self.runtime.ensure_directory("workload", "nut_state", ".")
            proc = await self.runtime.run_process(
                workload_id="nut_discover",
                argv=argv,
                cwd=str(self.runtime.resolve_path("workload", str(active["resource_id"]), ".")),
                env=self._build_runtime_env(active),
                timeout_seconds=timeout_seconds,
                output_action="output",
                output_context={"action": "discover", "request_id": request_id},
            )
            stdout_text = str(proc.get("stdout") or "") if isinstance(proc, dict) else ""
            if stdout_text:
                parsed_candidates = parse_nut_scanner_ini(stdout_text)
            scanner_result = {
                "executed": True,
                "pid": proc.get("pid") if isinstance(proc, dict) else None,
                "exit_code": proc.get("exit_code") if isinstance(proc, dict) else None,
                "timed_out": bool(proc.get("timed_out")) if isinstance(proc, dict) else False,
                "output_forwarded": True,
            }

        discovered_devices = build_discovered_devices(parsed_candidates, enumerated)
        discover_ok = not scanner_result.get("executed") or (
            scanner_result.get("exit_code") == 0 and not scanner_result.get("timed_out")
        )
        error_code = "" if discover_ok else "DISCOVER_FAILED"
        error_message = "" if discover_ok else (
            "nut-scanner 执行超时" if scanner_result.get("timed_out") else f"nut-scanner 退出码非零: {scanner_result.get('exit_code')}"
        )
        await self.send_to_server(
            "state_changed",
            {
                "request_id": request_id,
                "action": "discover",
                "status": "succeeded" if discover_ok else "failed",
                "result": {
                    "enumerated": enumerated,
                    "scanner": scanner_result,
                    "candidates": parsed_candidates,
                    "devices": discovered_devices,
                },
            },
        )
        await self.send_to_server(
            "discover_report",
            {
                "request_id": request_id,
                "ok": discover_ok,
                "devices": discovered_devices,
                "error_code": error_code,
                "error_message": error_message,
            },
        )

        return {
            "status": "ok" if discover_ok else "failed",
            "request_id": request_id,
            "enumerated": enumerated,
            "scanner": scanner_result,
            "candidates": parsed_candidates,
            "devices": discovered_devices,
        }

    def _validate_device_grant(self, item: Any) -> dict[str, Any]:
        """校验单条节点设备访问授权请求，强制仅授权给 nut 用户。"""
        grant = validate_strict_mapping(
            item,
            optional=frozenset({"by_id_path", "vendor_id", "product_id", "serial", "mode"}),
            context="devices[]",
        )
        mode = str(grant.get("mode") or "0660").strip()
        if mode not in ALLOWED_DEVICE_MODES:
            raise ValueError(f"非法设备权限 mode: {mode!r}")
        by_id_path = str(grant.get("by_id_path") or "").strip()
        vendor_id = str(grant.get("vendor_id") or "").strip()
        product_id = str(grant.get("product_id") or "").strip()
        serial = str(grant.get("serial") or "").strip()
        if by_id_path:
            if vendor_id or product_id:
                raise ValueError("设备授权禁止同时传入 by_id_path 与 vendor_id/product_id")
            if not BY_ID_RE.fullmatch(by_id_path):
                raise ValueError(f"by_id_path 非法: {by_id_path!r}")
            return {"by_id_path": by_id_path, "user": "nut", "group": "nut", "mode": mode}
        if not (HEX_ID_RE.fullmatch(vendor_id) and HEX_ID_RE.fullmatch(product_id)):
            raise ValueError("USB 设备授权必须提供 4 位十六进制 vendor_id 与 product_id，或合法 by_id_path")
        payload: dict[str, Any] = {
            "vendor_id": vendor_id.lower(),
            "product_id": product_id.lower(),
            "user": "nut",
            "group": "nut",
            "mode": mode,
        }
        if serial:
            payload["serial"] = validate_no_control_chars(serial, field_name="serial", max_len=128)
        return payload

    def _validate_driver_unit(self, item: Any) -> dict[str, Any]:
        """校验需托管的 NUT 驱动实例定义。"""
        unit = validate_strict_mapping(
            item,
            required=frozenset({"ups_name", "driver"}),
            optional=frozenset({"service_id", "restart_policy", "max_restarts"}),
            context="drivers[]",
        )
        ups_name = validate_safe_token(unit["ups_name"], field_name="ups_name")
        driver = validate_safe_token(unit["driver"], field_name="driver")
        service_id = str(unit.get("service_id") or f"nut_drv_{ups_name}").strip()
        validate_safe_token(service_id, field_name="service_id")
        restart_policy = str(unit.get("restart_policy") or "on_failure").strip()
        if restart_policy not in ALLOWED_RESTART_POLICIES:
            raise ValueError(f"非法 restart_policy: {restart_policy!r}")
        max_restarts = validate_int_range(
            unit.get("max_restarts", 10),
            field_name="max_restarts",
            minimum=0,
            maximum=100,
        )
        return {
            "ups_name": ups_name,
            "driver": driver,
            "service_id": service_id,
            "restart_policy": restart_policy,
            "max_restarts": max_restarts,
        }

    async def _stop_existing_services_and_grants(self) -> list[str]:
        """停用先前登记的托管服务与设备授权规则。"""
        stopped: list[str] = []
        service_state = self._read_json_optional("retained", "managed_services", "services.json")
        if service_state:
            service_ids = service_state.get("service_ids")
            if isinstance(service_ids, list):
                for raw_id in service_ids:
                    service_id = str(raw_id or "").strip()
                    if service_id:
                        await self.runtime.stop_managed_service(service_id)
                        stopped.append(service_id)
        grants_state = self._read_json_optional("retained", "device_grants", "rules.json")
        if grants_state:
            rule_ids = grants_state.get("rule_ids")
            if isinstance(rule_ids, list):
                for raw_rule in rule_ids:
                    rule_id = str(raw_rule or "").strip()
                    if rule_id:
                        await self.runtime.revoke_device_access(rule_id)
        return stopped

    def _resolve_driver_relpath(self, active: dict[str, Any], driver: str) -> str:
        """在运行时包中定位驱动可执行文件路径（libexec 优先，回退 bin）。"""
        resource_id = str(active["resource_id"])
        for prefix in ("libexec", "bin"):
            candidate = f"{prefix}/{driver}"
            if self.runtime.exists("workload", resource_id, candidate):
                return candidate
        raise RuntimeError(f"NUT 运行时不包含驱动二进制: {driver}")

    async def handle_apply_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        """授权设备（仅 nut 用户）、写出配置文件并启动驱动与 upsd 托管服务。"""
        data = validate_strict_mapping(
            payload,
            optional=frozenset({"remove", "configs", "devices", "drivers", "request_id"}),
            context="apply_config",
        )
        remove = bool(data.get("remove", False))
        request_id = str(data.get("request_id") or "")

        if remove:
            stopped = await self._stop_existing_services_and_grants()
            self.runtime.write_json("retained", "managed_services", "services.json", {"service_ids": []})
            self.runtime.write_json("retained", "device_grants", "rules.json", {"rule_ids": []})
            return {
                "status": "removed",
                "request_id": request_id,
                "stopped_services": stopped,
            }

        raw_configs = data.get("configs")
        configs = validate_strict_mapping(
            raw_configs,
            required=REQUIRED_CONFIG_KEYS,
            optional=OPTIONAL_CONFIG_KEYS,
            context="configs",
        )
        validate_loopback_upsd_conf(str(configs["upsd_conf"]))

        raw_drivers = data.get("drivers")
        if not isinstance(raw_drivers, list) or not raw_drivers:
            raise ValueError("apply_config 启用状态下 drivers 必须是非空列表")
        drivers = [self._validate_driver_unit(item) for item in raw_drivers]

        raw_devices = data.get("devices") or []
        if not isinstance(raw_devices, list):
            raise ValueError("devices 必须是列表")
        device_grants = [self._validate_device_grant(item) for item in raw_devices]

        active = self._get_active_runtime()
        resource_id = str(active["resource_id"])
        upsd_bin = self._resolve_runtime_bin(active, "bin/upsd")
        driver_bins = {
            unit["ups_name"]: self._resolve_runtime_bin(
                active, self._resolve_driver_relpath(active, unit["driver"])
            )
            for unit in drivers
        }

        await self._stop_existing_services_and_grants()

        granted_rules: list[dict[str, Any]] = []
        rule_ids: list[str] = []
        for grant in device_grants:
            grant_res = await self.runtime.grant_device_access(**grant)
            if isinstance(grant_res, dict):
                granted_rules.append(grant_res)
                if grant_res.get("rule_id"):
                    rule_ids.append(str(grant_res["rule_id"]))
        self.runtime.write_json("retained", "device_grants", "rules.json", {"rule_ids": rule_ids})

        self.runtime.ensure_directory("workload", "nut_conf", ".")
        self.runtime.ensure_directory("workload", "nut_state", ".")
        written_files: list[str] = []
        for key, filename in NUT_CONF_FILENAMES.items():
            if key not in configs or configs[key] is None:
                continue
            text = str(configs[key])
            self.runtime.write_text("workload", "nut_conf", filename, text, mode=0o640)
            written_files.append(filename)

        env = self._build_runtime_env(active)
        env_allowlist = ("NUT_CONFPATH", "NUT_STATEPATH", "NUT_ALTPIDPATH", "LD_LIBRARY_PATH")
        workdir = str(self.runtime.resolve_path("workload", resource_id, "."))

        started_services: list[dict[str, Any]] = []
        started_ids: list[str] = []
        for unit in drivers:
            svc_id = unit["service_id"]
            res = await self.runtime.start_managed_service(
                service_id=svc_id,
                scope="workload",
                resource_id=resource_id,
                argv=[driver_bins[unit["ups_name"]], "-F", "-a", unit["ups_name"]],
                cwd=workdir,
                env=env,
                env_allowlist=env_allowlist,
                run_as_user="nut",
                restart_policy=unit["restart_policy"],
                max_restarts=unit["max_restarts"],
                state_action="state_changed",
                event_context={"role": "driver", "ups_name": unit["ups_name"], "request_id": request_id},
            )
            started_ids.append(svc_id)
            started_services.append({"service_id": svc_id, "role": "driver", "result": res})

        upsd_res = await self.runtime.start_managed_service(
            service_id="nut_upsd",
            scope="workload",
            resource_id=resource_id,
            argv=[upsd_bin, "-F"],
            cwd=workdir,
            env=env,
            env_allowlist=env_allowlist,
            run_as_user="nut",
            restart_policy="on_failure",
            max_restarts=10,
            state_action="state_changed",
            event_context={"role": "upsd", "request_id": request_id},
        )
        started_ids.append("nut_upsd")
        started_services.append({"service_id": "nut_upsd", "role": "upsd", "result": upsd_res})
        self.runtime.write_json("retained", "managed_services", "services.json", {"service_ids": started_ids})

        return {
            "status": "applied",
            "request_id": request_id,
            "written_files": written_files,
            "granted_rules": granted_rules,
            "services": started_services,
        }

    async def handle_snapshot(self, payload: dict[str, Any]) -> dict[str, Any]:
        """调用包内 upsc 查询 127.0.0.1:3493，计算增量并按变化或心跳回报。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"ups_names"}),
            optional=frozenset(
                {
                    "request_id",
                    "force_full",
                    "heartbeat_seconds",
                    "timeout_seconds",
                    "report_via_channel",
                }
            ),
            context="snapshot",
        )
        raw_names = data["ups_names"]
        if not isinstance(raw_names, list) or not raw_names:
            raise ValueError("ups_names 必须是非空列表")
        ups_names = [validate_safe_token(item, field_name="ups_names[]") for item in raw_names]
        request_id = str(data.get("request_id") or "")
        force_full = bool(data.get("force_full", False))
        heartbeat_seconds = validate_int_range(
            data.get("heartbeat_seconds", DEFAULT_HEARTBEAT_SECONDS),
            field_name="heartbeat_seconds",
            minimum=10,
            maximum=600,
        )
        timeout_seconds = validate_int_range(
            data.get("timeout_seconds", 10),
            field_name="timeout_seconds",
            minimum=2,
            maximum=25,
        )
        report_via_channel = bool(data.get("report_via_channel", True))

        active = self._get_active_runtime()
        upsc_bin = self._resolve_runtime_bin(active, "bin/upsc")
        workdir = str(self.runtime.resolve_path("workload", str(active["resource_id"]), "."))
        env = self._build_runtime_env(active)
        now_ts = int(time.time())

        results: list[dict[str, Any]] = []
        reported_count = 0
        skipped_count = 0

        for ups_name in ups_names:
            proc = await self.runtime.run_process(
                workload_id=f"nut_upsc_{ups_name}",
                argv=[upsc_bin, f"{ups_name}@127.0.0.1:{DEFAULT_NUT_PORT}"],
                cwd=workdir,
                env=env,
                timeout_seconds=timeout_seconds,
                output_action="output",
                output_context={"action": "snapshot", "ups_name": ups_name, "request_id": request_id},
            )
            exit_code = proc.get("exit_code") if isinstance(proc, dict) else None
            timed_out = bool(proc.get("timed_out")) if isinstance(proc, dict) else False
            stdout_text = str(proc.get("stdout") or "") if isinstance(proc, dict) else ""

            if stdout_text and exit_code == 0 and not timed_out:
                current_vars = parse_upsc_output(stdout_text)
                state_rel = f"{ups_name}.json"
                previous_state = self._read_json_optional("cache", "snapshot_state", state_rel) or {}
                prev_vars = previous_state.get("vars")
                if not isinstance(prev_vars, dict):
                    prev_vars = {}
                last_reported_at = int(previous_state.get("last_reported_at") or 0)
                changed, removed = compute_variable_delta(prev_vars, current_vars)
                heartbeat_due = (now_ts - last_reported_at) >= heartbeat_seconds
                should_report = force_full or bool(changed) or bool(removed) or heartbeat_due

                if should_report:
                    self.runtime.write_json(
                        "cache",
                        "snapshot_state",
                        state_rel,
                        {"vars": current_vars, "last_reported_at": now_ts},
                    )
                    reported_count += 1
                    report_payload = {
                        "ups_name": ups_name,
                        "request_id": request_id,
                        "mode": "full" if (force_full or heartbeat_due or not prev_vars) else "delta",
                        "variables": current_vars if (force_full or heartbeat_due or not prev_vars) else changed,
                        "removed": removed,
                        "collected_at": now_ts,
                    }
                    if report_via_channel:
                        await self.send_to_server("snapshot_report", report_payload)
                else:
                    skipped_count += 1

                results.append(
                    {
                        "ups_name": ups_name,
                        "exit_code": exit_code,
                        "timed_out": timed_out,
                        "reported": should_report,
                        "variables": current_vars if should_report else {},
                        "changed_keys": sorted(changed.keys()),
                        "removed_keys": removed,
                        "output_forwarded": True,
                    }
                )
            else:
                results.append(
                    {
                        "ups_name": ups_name,
                        "exit_code": exit_code,
                        "timed_out": timed_out,
                        "reported": False,
                        "output_forwarded": True,
                    }
                )

        if report_via_channel:
            await self._flush_offline_execution_reports()

        return {
            "status": "ok",
            "request_id": request_id,
            "reported_count": reported_count,
            "skipped_unchanged_count": skipped_count,
            "results": results,
        }

    async def handle_instcmd(self, payload: dict[str, Any]) -> dict[str, Any]:
        """调用包内 upscmd 对本机 127.0.0.1:3493 执行 NUT 即时指令（凭据不回显）。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"ups_name", "command", "username", "password"}),
            optional=frozenset({"parameter", "request_id", "timeout_seconds"}),
            context="instcmd",
        )
        ups_name = validate_safe_token(data["ups_name"], field_name="ups_name")
        command = validate_safe_token(data["command"], field_name="command")
        username = validate_no_control_chars(data["username"], field_name="username", max_len=128)
        password = validate_no_control_chars(data["password"], field_name="password", max_len=256)
        parameter = ""
        if data.get("parameter") is not None and str(data["parameter"]) != "":
            parameter = validate_no_control_chars(data["parameter"], field_name="parameter", max_len=128)
        request_id = str(data.get("request_id") or "")
        timeout_seconds = validate_int_range(
            data.get("timeout_seconds", 10),
            field_name="timeout_seconds",
            minimum=2,
            maximum=25,
        )

        active = self._get_active_runtime()
        upscmd_bin = self._resolve_runtime_bin(active, "bin/upscmd")
        workdir = str(self.runtime.resolve_path("workload", str(active["resource_id"]), "."))
        argv = [
            upscmd_bin,
            "-u",
            username,
            "-p",
            password,
            f"{ups_name}@127.0.0.1:{DEFAULT_NUT_PORT}",
            command,
        ]
        if parameter:
            argv.append(parameter)

        proc = await self.runtime.run_process(
            workload_id=f"nut_upscmd_{ups_name}",
            argv=argv,
            cwd=workdir,
            env=self._build_runtime_env(active),
            timeout_seconds=timeout_seconds,
            output_action="output",
            output_context={
                "action": "instcmd",
                "ups_name": ups_name,
                "command": command,
                "request_id": request_id,
            },
        )
        return {
            "status": "ok" if isinstance(proc, dict) and proc.get("exit_code") == 0 and not proc.get("timed_out") else "failed",
            "request_id": request_id,
            "ups_name": ups_name,
            "command": command,
            "exit_code": proc.get("exit_code") if isinstance(proc, dict) else None,
            "timed_out": bool(proc.get("timed_out")) if isinstance(proc, dict) else False,
            "output_forwarded": True,
        }

    def _resolve_ups_guard_bin(self) -> tuple[str, str, str] | None:
        """定位经过 VerifiedArtifactLedger 校验落盘的 ups-guard 可执行文件 `(scope_id, bin_path, workdir)`。"""
        active = self._read_json_optional("retained", "active_runtime", "runtime.json")
        if active and active.get("resource_id"):
            rid = str(active["resource_id"])
            for rel in ("bin/ups-guard", "bin/ups_guard.py"):
                if self.runtime.exists("workload", rid, rel):
                    return (
                        rid,
                        str(self.runtime.resolve_path("workload", rid, rel)),
                        str(self.runtime.resolve_path("workload", rid, ".")),
                    )
        for rel in ("bin/ups-guard", "ups_guard.py"):
            if self.runtime.exists("workload", "ups_guard", rel):
                return (
                    "ups_guard",
                    str(self.runtime.resolve_path("workload", "ups_guard", rel)),
                    str(self.runtime.resolve_path("workload", "ups_guard", ".")),
                )
        return None

    async def _flush_offline_execution_reports(self) -> int:
        """重连或心跳采样时将 ups-guard 本地记录的离线保护执行补报给 Panel。"""
        if not self.runtime.exists("retained", "ups_policy", "offline_runs.json"):
            return 0
        raw_runs = self.runtime.read_json("retained", "ups_policy", "offline_runs.json")
        if not isinstance(raw_runs, list) or not raw_runs:
            return 0
        reported_meta = self._read_json_optional("retained", "ups_policy", "reported_offline_ids.json") or {}
        reported_ids = set(str(x) for x in (reported_meta.get("ids") or []))
        sent_count = 0
        for item in raw_runs:
            if not isinstance(item, dict):
                continue
            off_id = str(item.get("offline_run_id") or "").strip()
            if not off_id or off_id in reported_ids:
                continue
            await self.send_to_server("offline_execution_report", item)
            reported_ids.add(off_id)
            sent_count += 1
        if sent_count:
            self.runtime.write_json(
                "retained",
                "ups_policy",
                "reported_offline_ids.json",
                {"ids": sorted(reported_ids)[-200:]},
            )
        return sent_count

    async def handle_apply_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        """校验 HMAC-SHA256 签名与单调版本号后原子落盘保护策略快照，并托管 ups-guard / upsmon。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"policy_id", "policy_version", "signature", "rules", "issued_at", "expires_at"}),
            optional=frozenset(
                {
                    "issued_at",
                    "expires_at",
                    "nonce",
                    "request_id",
                    "hmac_key",
                    "guard_artifact",
                    "upsmon_conf",
                    "start_services",
                }
            ),
            context="apply_policy",
        )
        policy_id = validate_safe_token(data["policy_id"], field_name="policy_id")
        policy_version = validate_int_range(
            data["policy_version"],
            field_name="policy_version",
            minimum=1,
            maximum=2_147_483_647,
        )
        signature = validate_no_control_chars(data["signature"], field_name="signature", max_len=512).strip()
        if len(signature) < 16:
            raise ValueError("signature 长度非法")
        rules = data["rules"]
        if not isinstance(rules, (dict, list)):
            raise ValueError("rules 必须是对象或列表")

        incoming_hmac_key = ""
        if data.get("hmac_key") is not None and str(data["hmac_key"]).strip():
            incoming_hmac_key = validate_no_control_chars(
                data["hmac_key"], field_name="hmac_key", max_len=256
            ).strip()

        stored_hmac_key = ""
        if self.runtime.exists("retained", "ups_policy", "policy_hmac.key"):
            stored_hmac_key = str(self.runtime.read_text("retained", "ups_policy", "policy_hmac.key") or "").strip()

        effective_hmac_key = incoming_hmac_key or stored_hmac_key
        if not effective_hmac_key:
            raise ValueError("apply_policy 缺少签名验证密钥")
        issued_at = validate_int_range(data["issued_at"], field_name="issued_at", minimum=1, maximum=9_999_999_999)
        expires_at = validate_int_range(data["expires_at"], field_name="expires_at", minimum=1, maximum=9_999_999_999)
        now = time.time()
        if issued_at > now + 300 or expires_at <= now or expires_at <= issued_at:
            raise ValueError("apply_policy 策略尚未生效或已过期")
        if effective_hmac_key:
            signable = {
                "policy_id": policy_id,
                "policy_version": policy_version,
                "rules": rules,
                "issued_at": data.get("issued_at"),
                "expires_at": data.get("expires_at"),
                "nonce": str(data.get("nonce") or ""),
            }
            canonical = json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            expected_sig = hmac.new(
                effective_hmac_key.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected_sig, signature):
                raise ValueError("apply_policy HMAC-SHA256 签名校验失败")

        current = self._read_json_optional("retained", "ups_policy", "active_policy.json")
        if current is not None:
            current_ver = int(current.get("policy_version") or 0)
            if policy_version <= current_ver:
                raise ValueError(
                    f"策略版本号必须严格单调递增: incoming={policy_version}, current={current_ver}"
                )

        snapshot = {
            "policy_id": policy_id,
            "policy_version": policy_version,
            "signature": signature,
            "rules": rules,
            "issued_at": data.get("issued_at"),
            "expires_at": data.get("expires_at"),
            "nonce": str(data.get("nonce") or ""),
            "applied_at": int(time.time()),
        }
        if data.get("guard_artifact") is not None:
            art = validate_strict_mapping(
                data["guard_artifact"],
                required=frozenset({"url", "sha256"}),
                optional=frozenset({"archive_type", "relative_path", "max_bytes"}),
                context="guard_artifact",
            )
            art_url = validate_no_control_chars(art["url"], field_name="guard_artifact.url", max_len=2048)
            if not (art_url.startswith("https://") or art_url.startswith("http://")):
                raise ValueError("guard_artifact.url 必须使用 http:// 或 https://")
            art_sha = validate_sha256(art["sha256"], field_name="guard_artifact.sha256")
            art_type = str(art.get("archive_type") or "").strip().lower()
            max_bytes = validate_int_range(
                art.get("max_bytes", 16777216),
                field_name="guard_artifact.max_bytes",
                minimum=64,
                maximum=134217728,
            )
            if art_type in {"tar", "tar.gz", "tgz"} or art_url.endswith((".tar.gz", ".tgz")):
                dl_rel = "ups-guard.tar.gz"
                await self.runtime.download(
                    scope="cache",
                    resource_id="ups_guard_dl",
                    relative_path=dl_rel,
                    url=art_url,
                    sha256=art_sha,
                    max_bytes=max_bytes,
                )
                self.runtime.extract_tar(
                    source_scope="cache",
                    source_id="ups_guard_dl",
                    source_relative=dl_rel,
                    target_scope="workload",
                    target_id="ups_guard",
                    target_relative=".",
                    allow_links=False,
                )
            else:
                rel = normalize_runtime_relpath(str(art.get("relative_path") or "ups_guard.py"))
                await self.runtime.download(
                    scope="workload",
                    resource_id="ups_guard",
                    relative_path=rel,
                    url=art_url,
                    sha256=art_sha,
                    max_bytes=max_bytes,
                )

        if data.get("upsmon_conf") is not None:
            upsmon_text = str(data["upsmon_conf"])
            if "\x00" in upsmon_text or not upsmon_text.strip():
                raise ValueError("upsmon_conf 内容非法")
            guard = self._resolve_ups_guard_bin()
            if guard is None:
                raise ValueError("NUT 运行包缺少已验证的离线保护程序，请更新运行包")
            policy_dir = str(self.runtime.resolve_path("retained", "ups_policy", "."))
            command = shlex.join((guard[1], "final-shutdown", "--source", "upsmon", "--state-dir", policy_dir))
            if any(c in command for c in ('"', '\\', '\n', '\r', '\x00')):
                raise ValueError("离线保护程序路径非法")
            lines = [line for line in upsmon_text.splitlines() if not line.lstrip().startswith("SHUTDOWNCMD")]
            upsmon_text = "\n".join([*lines, f'SHUTDOWNCMD "{command}"', ""])
            self.runtime.ensure_directory("workload", "nut_conf", ".")
            self.runtime.write_text("workload", "nut_conf", "upsmon.conf", upsmon_text, mode=0o640)

        started_services: list[str] = []
        start_services = data.get("start_services", True)
        if not isinstance(start_services, bool):
            raise ValueError("start_services 必须是布尔值")
        if start_services and self._resolve_ups_guard_bin() is None:
            raise ValueError("NUT 运行包缺少已验证的离线保护程序，请更新运行包")
        self.runtime.ensure_directory("retained", "ups_policy", ".")
        if incoming_hmac_key:
            self.runtime.write_text("retained", "ups_policy", "policy_hmac.key", incoming_hmac_key, mode=0o600)
        self.runtime.write_json("retained", "ups_policy", "active_policy.json", snapshot)
        if start_services:
            policy_dir = str(self.runtime.resolve_path("retained", "ups_policy", "."))
            policy_file = str(self.runtime.resolve_path("retained", "ups_policy", "active_policy.json"))
            guard_resolved = self._resolve_ups_guard_bin()
            if guard_resolved is None:
                raise ValueError("NUT 运行包缺少已验证的离线保护程序，请更新运行包")
            if guard_resolved is not None:
                g_res_id, g_bin, g_workdir = guard_resolved
                await self.runtime.stop_managed_service("ups_guard")
                await self.runtime.start_managed_service(
                    service_id="ups_guard",
                    scope="workload",
                    resource_id=g_res_id,
                    argv=[
                        g_bin,
                        "daemon",
                        "--state-dir",
                        policy_dir,
                        "--policy-file",
                        policy_file,
                        "--upsd-host",
                        "127.0.0.1",
                        "--upsd-port",
                        str(DEFAULT_NUT_PORT),
                    ],
                    cwd=g_workdir,
                    env={},
                    env_allowlist=(),
                    run_as_user="nut",
                    restart_policy="on_failure",
                    max_restarts=10,
                    state_action="state_changed",
                    event_context={"role": "ups_guard", "policy_version": policy_version},
                )
                started_services.append("ups_guard")

            active = self._read_json_optional("retained", "active_runtime", "runtime.json")
            has_upsmon_conf = self.runtime.exists("workload", "nut_conf", "upsmon.conf")
            if (
                active
                and active.get("resource_id")
                and has_upsmon_conf
                and self.runtime.exists("workload", str(active["resource_id"]), "bin/upsmon")
            ):
                rid = str(active["resource_id"])
                upsmon_bin = self._resolve_runtime_bin(active, "bin/upsmon")
                workdir = str(self.runtime.resolve_path("workload", rid, "."))
                env = self._build_runtime_env(active)
                env_allowlist = ("NUT_CONFPATH", "NUT_STATEPATH", "NUT_ALTPIDPATH", "LD_LIBRARY_PATH")
                await self.runtime.stop_managed_service("nut_upsmon")
                await self.runtime.start_managed_service(
                    service_id="nut_upsmon",
                    scope="workload",
                    resource_id=rid,
                    argv=[upsmon_bin, "-F"],
                    cwd=workdir,
                    env=env,
                    env_allowlist=env_allowlist,
                    run_as_user="nut",
                    restart_policy="on_failure",
                    max_restarts=10,
                    state_action="state_changed",
                    event_context={"role": "upsmon", "policy_version": policy_version},
                )
                started_services.append("nut_upsmon")

        return {
            "status": "applied",
            "policy_id": policy_id,
            "policy_version": policy_version,
            "started_services": started_services,
            "request_id": str(data.get("request_id") or ""),
        }

    async def handle_cancel_protection(self, payload: dict[str, Any]) -> dict[str, Any]:
        """取消节点侧待执行的系统关机与 ups-guard 本地延时动作。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"run_id", "action_ids"}),
            optional=frozenset({"ups_id", "reason", "request_id"}),
            context="cancel_protection",
        )
        run_id = validate_no_control_chars(data["run_id"], field_name="run_id", max_len=128).strip()
        reason = str(data.get("reason") or "cancelled_by_panel").strip()[:256]

        action_ids = data["action_ids"]
        if type(action_ids) is not list or len(action_ids) > 200:
            raise ValueError("取消动作列表非法")
        keys = [f"{run_id}:{validate_safe_token(action_id, field_name='action_id')}" for action_id in action_ids]
        cancel_res = [await self.runtime.cancel_system_shutdown(idempotency_key=key) for key in dict.fromkeys(keys)]
        guard_resolved = self._resolve_ups_guard_bin()
        if guard_resolved is not None:
            _res_id, g_bin, g_workdir = guard_resolved
            policy_dir = str(self.runtime.resolve_path("retained", "ups_policy", "."))
            await self.runtime.run_process(
                workload_id="ups_guard_cancel",
                argv=[g_bin, "cancel", "--state-dir", policy_dir, "--reason", reason],
                cwd=g_workdir,
                env={},
                timeout_seconds=10,
                output_action="output",
                output_context={"action": "cancel_protection", "run_id": run_id},
            )
        return {
            "status": "cancelled",
            "run_id": run_id,
            "reason": reason,
            "system_power": cancel_res,
            "request_id": str(data.get("request_id") or ""),
        }

    async def handle_wake_node(self, payload: dict[str, Any]) -> dict[str, Any]:
        """按 recovery_id 幂等发送 WOL 魔术包唤醒目标节点，结果落盘防重放。"""
        data = validate_strict_mapping(payload, required=frozenset({"mac_address", "broadcast_address", "interface_ip", "port", "recovery_id"}), optional=frozenset({"request_id"}), context="wake_node")
        recovery_id = validate_safe_token(data["recovery_id"], field_name="recovery_id")
        self.runtime.ensure_directory("retained", "wake_requests", ".")
        if self.runtime.exists("retained", "wake_requests", recovery_id + ".json"):
            return self.runtime.read_json("retained", "wake_requests", recovery_id + ".json")
        self.runtime.write_json("retained", "wake_requests", recovery_id + ".json", {"ok": False, "status": "unconfirmed"})
        result = await self.runtime.send_wol_magic_packet(mac_address=data["mac_address"], broadcast_address=data["broadcast_address"], interface_ip=data["interface_ip"], port=data["port"])
        response = {"ok": result.get("ok") is True, "status": "sent", "recovery_id": recovery_id}
        self.runtime.write_json("retained", "wake_requests", recovery_id + ".json", response)
        return response

    async def handle_protection_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        """执行 Panel 下发的节点级保护动作（stop_vms / shutdown_node）。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"action_kind", "run_id", "action_id"}),
            optional=frozenset({"node_uuid", "delay_seconds", "reason", "virsh_timeout_seconds", "request_id"}),
            context="protection_action",
        )
        action_kind = str(data["action_kind"] or "").strip()
        if action_kind not in {"stop_vms", "shutdown_node"}:
            raise ValueError(f"不支持的 protection_action: {action_kind!r}")
        run_id = validate_no_control_chars(data["run_id"], field_name="run_id", max_len=128).strip()
        action_id = validate_no_control_chars(data["action_id"], field_name="action_id", max_len=128).strip()
        reason = str(data.get("reason") or "ups_protection").strip()[:256]

        if action_kind == "shutdown_node":
            delay_seconds = validate_int_range(
                data.get("delay_seconds", 0),
                field_name="delay_seconds",
                minimum=0,
                maximum=3600,
            )
            res = await self.runtime.shutdown_system(
                idempotency_key=f"{run_id}:{action_id}",
                delay_seconds=delay_seconds,
                reason=reason,
            )
            state = str(res.get("status") or "failed") if isinstance(res, dict) else "failed"
            return {
                "ok": state in {"scheduled", "completed"},
                "status": "scheduled" if state == "scheduled" else "succeeded" if state == "completed" else "failed",
                "action_kind": action_kind,
                "result": res if isinstance(res, dict) else {},
            }

        # stop_vms 分支：经 ups-guard stop-vms 子命令优雅关闭全部虚拟机
        guard_resolved = self._resolve_ups_guard_bin()
        if guard_resolved is not None:
            _res_id, g_bin, g_workdir = guard_resolved
            policy_dir = str(self.runtime.resolve_path("retained", "ups_policy", "."))
            result_name = "vms-" + hashlib.sha256(f"{run_id}:{action_id}".encode()).hexdigest() + ".json"
            self.runtime.ensure_directory("retained", "ups_policy", ".")
            result_file = str(self.runtime.resolve_path("retained", "ups_policy", result_name))
            if self.runtime.exists("retained", "ups_policy", result_name):
                prior = self.runtime.read_json("retained", "ups_policy", result_name)
                return {"ok": prior.get("state") in {"succeeded", "skipped"}, "status": prior.get("state", "failed"), "action_kind": action_kind, "result": prior}
            proc = await self.runtime.run_process(
                workload_id="ups_guard_stop_vms",
                argv=[g_bin, "stop-vms", "--result-file", result_file, "--timeout-seconds", str(min(120, max(1, int(data.get("virsh_timeout_seconds") or 30))))],
                cwd=g_workdir,
                env={},
                timeout_seconds=min(120, max(1, int(data.get("virsh_timeout_seconds") or 30))) + 15,
                output_action="output",
                output_context={"action": "protection_action", "run_id": run_id},
            )
            result = self.runtime.read_json("retained", "ups_policy", result_name) if self.runtime.exists("retained", "ups_policy", result_name) else {}
            state = result.get("state", "failed") if isinstance(result, dict) else "failed"
            return {
                "ok": isinstance(proc, dict) and proc.get("exit_code") == 0 and state in {"succeeded", "skipped"},
                "status": state,
                "action_kind": action_kind,
                "result": result,
            }
        return {
            "ok": True,
            "status": "skipped",
            "available": False,
            "reason": "virsh_not_available",
            "action_kind": action_kind,
        }

    async def handle_probe_capabilities(self, payload: dict[str, Any]) -> dict[str, Any]:
        """调用包内 upsc / upscmd -l / upsrw 探测本机 127.0.0.1:3493 上 UPS 能力并上报。"""
        data = validate_strict_mapping(
            payload,
            required=frozenset({"ups_id", "ups_name"}),
            optional=frozenset({"port", "request_id", "timeout_seconds"}),
            context="probe_capabilities",
        )
        ups_id = validate_ups_id(data["ups_id"], field_name="ups_id")
        ups_name = validate_safe_token(data["ups_name"], field_name="ups_name")
        port = validate_int_range(
            data.get("port", DEFAULT_NUT_PORT),
            field_name="port",
            minimum=1,
            maximum=65535,
        )
        if port != DEFAULT_NUT_PORT:
            raise ValueError(f"节点能力探测仅允许访问回环端口 {DEFAULT_NUT_PORT}")
        request_id = ""
        if data.get("request_id") is not None and str(data.get("request_id")) != "":
            request_id = validate_no_control_chars(
                data["request_id"],
                field_name="request_id",
                max_len=128,
            ).strip()
        timeout_seconds = validate_int_range(
            data.get("timeout_seconds", 10),
            field_name="timeout_seconds",
            minimum=2,
            maximum=25,
        )

        active = self._get_active_runtime()
        resource_id = str(active["resource_id"])
        upsc_bin = self._resolve_runtime_bin(active, "bin/upsc")
        upscmd_bin = self._resolve_runtime_bin(active, "bin/upscmd")
        workdir = str(self.runtime.resolve_path("workload", resource_id, "."))
        env = self._build_runtime_env(active)
        target_addr = f"{ups_name}@127.0.0.1:{port}"
        out_ctx = {
            "action": "probe_capabilities",
            "ups_id": ups_id,
            "ups_name": ups_name,
            "request_id": request_id,
        }

        upsc_proc = await self.runtime.run_process(
            workload_id=f"nut_probe_vars_{ups_name}",
            argv=[upsc_bin, target_addr],
            cwd=workdir,
            env=env,
            timeout_seconds=timeout_seconds,
            output_action="output",
            output_context=out_ctx,
        )
        upsc_ok = isinstance(upsc_proc, dict) and upsc_proc.get("exit_code") == 0 and not upsc_proc.get("timed_out")
        variables = sorted(parse_upsc_output(str(upsc_proc.get("stdout") or "")).keys()) if upsc_ok else []

        upscmd_proc = await self.runtime.run_process(
            workload_id=f"nut_probe_cmds_{ups_name}",
            argv=[upscmd_bin, "-l", target_addr],
            cwd=workdir,
            env=env,
            timeout_seconds=timeout_seconds,
            output_action="output",
            output_context=out_ctx,
        )
        upscmd_ok = isinstance(upscmd_proc, dict) and upscmd_proc.get("exit_code") == 0 and not upscmd_proc.get("timed_out")
        instcmds = parse_upscmd_list_output(str(upscmd_proc.get("stdout") or "")) if upscmd_ok else []

        writable_vars: dict[str, dict[str, Any]] = {}
        upsrw_ok = True
        if self.runtime.exists("workload", resource_id, "bin/upsrw"):
            upsrw_bin = self._resolve_runtime_bin(active, "bin/upsrw")
            upsrw_proc = await self.runtime.run_process(
                workload_id=f"nut_probe_rw_{ups_name}",
                argv=[upsrw_bin, target_addr],
                cwd=workdir,
                env=env,
                timeout_seconds=timeout_seconds,
                output_action="output",
                output_context=out_ctx,
            )
            upsrw_ok = isinstance(upsrw_proc, dict) and upsrw_proc.get("exit_code") == 0 and not upsrw_proc.get("timed_out")
            if upsrw_ok:
                writable_vars = parse_upsrw_output(str(upsrw_proc.get("stdout") or ""))

        report_payload = {
            "ups_id": ups_id,
            "ups_name": ups_name,
            "driver_kind": "nut",
            "request_id": request_id,
            "variables": variables,
            "instcmds": instcmds,
            "writable_vars": writable_vars,
            "quirks": [],
            "ok": bool(upsc_ok and upscmd_ok and upsrw_ok),
            "probed_at": int(time.time()),
        }
        await self.send_to_server("capabilities_report", report_payload)

        return {
            "status": "ok" if (upsc_ok and upscmd_ok) else ("partial" if (upsc_ok or upscmd_ok) else "failed"),
            "request_id": request_id,
            "ups_id": ups_id,
            "ups_name": ups_name,
            "variables": variables,
            "instcmds": instcmds,
            "writable_vars": writable_vars,
            "quirks": [],
        }
