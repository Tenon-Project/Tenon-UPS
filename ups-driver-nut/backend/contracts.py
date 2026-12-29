"""ups-driver-nut 本地驱动契约 DTO 与输入校验。

字段、序列化结构与 `ups-core` `DriverPort` 契约完全对齐，
同时避免跨插件包直接导入以严格满足宿主静态与运行期沙箱隔离。
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

ALLOWED_ACCESS_MODES = frozenset({"host", "node", "network"})
ALLOWED_DRIVER_FEATURES = frozenset(
    {"discover", "apply_config", "snapshot", "instcmd", "set_var", "events"}
)
SAFE_FIELD_FORBIDDEN_CHARS = ("\r", "\n", "\x00")
SAFE_UPS_ID_FORBIDDEN_CHARS = ("\r", "\n", "\x00", "/", "\\")
SAFE_UPS_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_SECRET_REF_PREFIX = "plugin-secret://"


def utc_now_iso() -> str:
    """返回 UTC ISO-8601 时间戳字符串。"""
    return datetime.now(timezone.utc).isoformat()


def validate_strict_mapping(
    raw: Any,
    *,
    required: frozenset[str] = frozenset(),
    optional: frozenset[str] = frozenset(),
    context: str,
) -> dict[str, Any]:
    """校验字典对象字段集合，拒绝未知字段与缺失必填字段。"""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context} 必须是对象")
    allowed = required | optional
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ValueError(f"{context} 包含未声明字段: {', '.join(unknown)}")
    missing = sorted(key for key in required if key not in raw)
    if missing:
        raise ValueError(f"{context} 缺少必填字段: {', '.join(missing)}")
    return {key: raw[key] for key in raw}


def ensure_uuid_str(value: Any, *, field_name: str) -> str:
    """校验 UUID 字符串或 uuid.UUID 实例。"""
    raw = str(value or "").strip()
    try:
        parsed = uuid.UUID(raw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field_name} 必须是合法 UUID") from exc
    return str(parsed)


def ensure_safe_ups_id(value: Any, *, field_name: str) -> str:
    """校验安全非空 UPS 设备 ID（兼容 UUID 与 `[A-Za-z0-9_-]{1,64}`，拒绝控制字符与路径分隔符）。"""
    if isinstance(value, uuid.UUID):
        return str(value)
    if not isinstance(value, str):
        raise ValueError(f"{field_name} 必须是字符串")
    if any(ch in value for ch in SAFE_UPS_ID_FORBIDDEN_CHARS):
        raise ValueError(f"{field_name} 含非法控制字符或路径分隔符")
    cleaned = value.strip()
    if not SAFE_UPS_ID_RE.fullmatch(cleaned):
        raise ValueError(f"{field_name} 必须为 1..64 位安全字符 [A-Za-z0-9_-]")
    return cleaned


def _to_payload_dict(obj: Any, context: str) -> dict[str, Any]:
    """将 DTO 对象（含跨插件同名 DTO）或 Mapping 规范化为字典。"""
    if isinstance(obj, Mapping):
        return dict(obj)
    try:
        to_payload = obj.to_payload
    except AttributeError:
        to_payload = None
    if callable(to_payload):
        res = to_payload()
        if isinstance(res, Mapping):
            return dict(res)
    raise ValueError(f"{context} 必须是对象或支持 to_payload() 的 DTO")


def _freeze_scalar_mapping(raw: Any, *, field_name: str) -> Mapping[str, str | int | float | bool]:
    """将标量映射冻结为只读 MappingProxyType，拒绝空键与非标量值。"""
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field_name} 必须是映射对象")
    cleaned: dict[str, str | int | float | bool] = {}
    for key, value in raw.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError(f"{field_name} 键不能为空")
        if not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"{field_name}.{clean_key} 只允许标量值")
        cleaned[clean_key] = value
    return MappingProxyType(cleaned)


def _freeze_nested_mapping(raw: Any, *, field_name: str) -> Mapping[str, Mapping[str, object]]:
    """将嵌套映射逐层冻结为只读 MappingProxyType，拒绝空键与非映射值。"""
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field_name} 必须是映射对象")
    cleaned: dict[str, Mapping[str, object]] = {}
    for key, value in raw.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError(f"{field_name} 键不能为空")
        if not isinstance(value, Mapping):
            raise ValueError(f"{field_name}.{clean_key} 必须是映射对象")
        cleaned[clean_key] = MappingProxyType({str(sk): sv for sk, sv in value.items()})
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class DriverCapability:
    """驱动声明的能力元数据。"""

    kind: str
    display_name: str
    supported_transports: tuple[str, ...]
    features: frozenset[str] = field(default_factory=frozenset)
    version: str = "1.0.0"

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "kind": self.kind,
            "display_name": self.display_name,
            "supported_transports": list(self.supported_transports),
            "features": sorted(self.features),
            "version": self.version,
        }


@dataclass(frozen=True, slots=True)
class DriverTarget:
    """驱动操作目标设备描述符。"""

    ups_id: str
    access_mode: str
    driver: str
    port: str
    node_uuid: str = ""
    ups_name: str = ""
    params: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    secret_ref: str = ""
    poll_interval_seconds: int = 10

    def __post_init__(self) -> None:
        """构造后校验访问模式、驱动、端口、密钥引用与轮询间隔合法性。"""
        ensure_safe_ups_id(self.ups_id, field_name="DriverTarget.ups_id")
        if self.access_mode not in ALLOWED_ACCESS_MODES:
            raise ValueError(f"DriverTarget.access_mode 非法: {self.access_mode!r}")
        if self.access_mode == "node" and not str(self.node_uuid or "").strip():
            raise ValueError("DriverTarget.access_mode=node 时必须指定 node_uuid")
        if not isinstance(self.driver, str) or not self.driver.strip():
            raise ValueError("DriverTarget.driver 不能为空")
        if not isinstance(self.port, str) or not self.port.strip():
            raise ValueError("DriverTarget.port 不能为空")
        if self.secret_ref and not self.secret_ref.startswith(SAFE_SECRET_REF_PREFIX):
            raise ValueError("secret_ref 仅支持引用格式（plugin-secret://...），禁止明文凭据")
        if isinstance(self.poll_interval_seconds, bool) or not isinstance(self.poll_interval_seconds, int):
            raise ValueError("poll_interval_seconds 必须是整数")
        if not (1 <= self.poll_interval_seconds <= 3600):
            raise ValueError("poll_interval_seconds 必须在 1..3600 之间")

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ups_id": self.ups_id,
            "access_mode": self.access_mode,
            "node_uuid": self.node_uuid,
            "driver": self.driver,
            "port": self.port,
            "ups_name": self.ups_name,
            "params": dict(self.params),
            "secret_ref": self.secret_ref,
            "poll_interval_seconds": int(self.poll_interval_seconds),
        }

    @classmethod
    def from_payload(cls, payload: Any) -> "DriverTarget":
        """从字典或 DTO 载荷严格解析并构造 DriverTarget。"""
        raw = _to_payload_dict(payload, "target")
        data = validate_strict_mapping(
            raw,
            required=frozenset({"ups_id", "access_mode", "driver", "port"}),
            optional=frozenset(
                {
                    "node_uuid",
                    "ups_name",
                    "params",
                    "secret_ref",
                    "poll_interval_seconds",
                }
            ),
            context="target",
        )
        poll_interval = data.get("poll_interval_seconds", 10)
        if isinstance(poll_interval, bool) or not isinstance(poll_interval, int):
            raise ValueError("target.poll_interval_seconds 必须是整数")
        return cls(
            ups_id=ensure_safe_ups_id(data["ups_id"], field_name="target.ups_id"),
            access_mode=str(data["access_mode"]).strip(),
            node_uuid=str(data.get("node_uuid") or "").strip(),
            driver=str(data["driver"]).strip(),
            port=str(data["port"]).strip(),
            ups_name=str(data.get("ups_name") or "").strip(),
            params=_freeze_scalar_mapping(data.get("params"), field_name="target.params"),
            secret_ref=str(data.get("secret_ref") or "").strip(),
            poll_interval_seconds=poll_interval,
        )


@dataclass(frozen=True, slots=True)
class DiscoveredUpsDevice:
    """驱动 discover 返回的候选设备记录（与 ups-core DiscoveredUpsDevice 对齐）。"""

    port: str
    driver: str
    ups_name: str = ""
    mfr: str = ""
    model: str = ""
    serial: str = ""
    vendor_id: str = ""
    product_id: str = ""
    sys_object_id: str = ""
    bus_type: str = ""
    description: str = ""
    extra: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "port": self.port,
            "driver": self.driver,
            "ups_name": self.ups_name,
            "mfr": self.mfr,
            "model": self.model,
            "serial": self.serial,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "sys_object_id": self.sys_object_id,
            "bus_type": self.bus_type,
            "description": self.description,
            "extra": dict(self.extra),
        }


@dataclass(frozen=True, slots=True)
class DriverDiscoverRequest:
    """触发驱动发现设备请求。"""

    access_mode: str
    node_uuid: str = ""
    scan_targets: tuple[str, ...] = ()
    timeout_seconds: int = 15

    def __post_init__(self) -> None:
        """构造后校验访问模式、node_uuid 与超时范围合法性。"""
        if self.access_mode not in ALLOWED_ACCESS_MODES:
            raise ValueError(f"DriverDiscoverRequest.access_mode 非法: {self.access_mode!r}")
        if self.access_mode == "node" and not str(self.node_uuid or "").strip():
            raise ValueError("DriverDiscoverRequest.access_mode=node 时必须指定 node_uuid")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, int) or not 1 <= self.timeout_seconds <= 120:
            raise ValueError("DriverDiscoverRequest.timeout_seconds 必须位于 1..120")

    @classmethod
    def from_payload(cls, payload: Any) -> "DriverDiscoverRequest":
        """从字典或 DTO 载荷严格解析并构造发现请求。"""
        raw = _to_payload_dict(payload, "discover_request")
        data = validate_strict_mapping(
            raw,
            required=frozenset({"access_mode"}),
            optional=frozenset({"node_uuid", "scan_targets", "timeout_seconds"}),
            context="discover_request",
        )
        scan_targets_raw = data.get("scan_targets") or ()
        if not isinstance(scan_targets_raw, (list, tuple)):
            raise ValueError("discover_request.scan_targets 必须是列表")
        timeout = data.get("timeout_seconds", 15)
        if isinstance(timeout, bool) or not isinstance(timeout, int):
            raise ValueError("discover_request.timeout_seconds 必须是整数")
        return cls(
            access_mode=str(data["access_mode"]).strip(),
            node_uuid=str(data.get("node_uuid") or "").strip(),
            scan_targets=tuple(str(item).strip() for item in scan_targets_raw if str(item).strip()),
            timeout_seconds=timeout,
        )


@dataclass(frozen=True, slots=True)
class DriverDiscoverResult:
    """驱动设备发现结果。"""

    ok: bool
    driver_kind: str
    devices: tuple[DiscoveredUpsDevice, ...] = ()
    error_code: str = ""
    error_message: str = ""

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ok": self.ok,
            "driver_kind": self.driver_kind,
            "devices": [item.to_payload() for item in self.devices],
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


@dataclass(frozen=True, slots=True)
class DriverApplyConfigResult:
    """下发驱动配置结果。"""

    ok: bool
    ups_id: str
    driver_kind: str
    applied_ups_name: str = ""
    error_code: str = ""
    error_message: str = ""

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ok": self.ok,
            "ups_id": self.ups_id,
            "driver_kind": self.driver_kind,
            "applied_ups_name": self.applied_ups_name,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


@dataclass(frozen=True, slots=True)
class UpsTelemetrySnapshot:
    """一次 UPS 采样快照（不可变）。"""

    ups_id: str
    driver_kind: str
    collected_at: str = field(default_factory=utc_now_iso)
    raw_status: str = ""
    data_stale: bool = False
    comm_ok: bool = True
    variables: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    error_code: str = ""
    error_message: str = ""

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ups_id": self.ups_id,
            "driver_kind": self.driver_kind,
            "collected_at": self.collected_at,
            "raw_status": self.raw_status,
            "data_stale": self.data_stale,
            "comm_ok": self.comm_ok,
            "variables": dict(self.variables),
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


@dataclass(frozen=True, slots=True)
class DriverCapabilityReport:
    """单个 UPS 设备探测到的变量、instcmd 与可写变量集合。"""

    ups_id: str
    driver_kind: str
    variables: tuple[str, ...] = ()
    instcmds: tuple[str, ...] = ()
    writable_vars: Mapping[str, Mapping[str, object]] = field(default_factory=lambda: MappingProxyType({}))
    quirks: tuple[str, ...] = ()
    probed_at: str = field(default_factory=utc_now_iso)

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ups_id": self.ups_id,
            "driver_kind": self.driver_kind,
            "variables": list(self.variables),
            "instcmds": list(self.instcmds),
            "writable_vars": {k: dict(v) for k, v in self.writable_vars.items()},
            "quirks": list(self.quirks),
            "probed_at": self.probed_at,
        }


@dataclass(frozen=True, slots=True)
class DriverInstcmdRequest:
    """向 UPS 下发瞬间控制命令的请求。"""

    ups_id: str
    command: str
    params: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    idempotency_key: str = ""

    @classmethod
    def from_payload(cls, payload: Any) -> "DriverInstcmdRequest":
        """从字典或 DTO 载荷严格解析控制命令请求并校验参数安全字符。"""
        raw = _to_payload_dict(payload, "instcmd_request")
        data = validate_strict_mapping(
            raw,
            required=frozenset({"ups_id", "command"}),
            optional=frozenset({"params", "idempotency_key"}),
            context="instcmd_request",
        )
        cmd = str(data["command"] or "").strip()
        if not cmd or any(ch in cmd for ch in SAFE_FIELD_FORBIDDEN_CHARS):
            raise ValueError("instcmd_request.command 非法")
        params = _freeze_scalar_mapping(data.get("params"), field_name="instcmd_request.params")
        for key, value in params.items():
            if isinstance(value, str) and any(ch in value for ch in SAFE_FIELD_FORBIDDEN_CHARS):
                raise ValueError(f"instcmd_request.params.{key} 含非法控制字符")
        return cls(
            ups_id=ensure_safe_ups_id(data["ups_id"], field_name="instcmd_request.ups_id"),
            command=cmd,
            params=params,
            idempotency_key=str(data.get("idempotency_key") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class DriverInstcmdResult:
    """UPS 控制指令执行回执。"""

    ok: bool
    ups_id: str
    command: str
    response_code: str = ""
    message: str = ""

    def to_payload(self) -> dict[str, object]:
        """序列化为可 JSON 化的字典载荷。"""
        return {
            "ok": self.ok,
            "ups_id": self.ups_id,
            "command": self.command,
            "response_code": self.response_code,
            "message": self.message,
        }


@runtime_checkable
class DriverPort(Protocol):
    """UPS 驱动插件跨插件标准端口契约。"""

    def capabilities(self) -> DriverCapability:
        """返回驱动自身的能力声明。"""
        ...

    def discover(self, request: DriverDiscoverRequest) -> DriverDiscoverResult:
        """按请求发现可用 UPS 设备。"""
        ...

    def apply_config(self, target: DriverTarget, *, remove: bool = False) -> DriverApplyConfigResult:
        """下发驱动配置；remove=True 表示移除配置。"""
        ...

    def snapshot(self, target: DriverTarget) -> UpsTelemetrySnapshot:
        """采集一次 UPS 遥测快照。"""
        ...

    def instcmd(self, target: DriverTarget, request: DriverInstcmdRequest) -> DriverInstcmdResult:
        """向 UPS 下发瞬间控制命令（instcmd）。"""
        ...

    def probe_capabilities(self, target: DriverTarget) -> DriverCapabilityReport:
        """探测 UPS 的变量、instcmd 与可写变量能力。"""
        ...
