"""UPS DriverPort 的跨插件契约定义。

参照 training-core / RunnerPort 的设计：
- 驱动插件在 plugin.yaml 中声明 `provides_driver_kinds`（如 `["nut"]`）；
- 核心运行时与测试通过 `DriverPort` Protocol 与冻结 dataclass DTO 通信；
- 跨越插件边界的值通过 `to_payload()` / `from_payload()` 序列化；
  明文凭据绝不允许传递。
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol, runtime_checkable


ALLOWED_ACCESS_MODES: frozenset[str] = frozenset({"host", "node", "network"})
ALLOWED_DRIVER_FEATURES: frozenset[str] = frozenset(
    {"discover", "apply_config", "snapshot", "instcmd", "set_var", "events"}
)


def _validate_scalar_mapping(raw: object, *, field_name: str) -> None:
    """校验标量映射：键非空且值只允许 str/int/float/bool。"""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field_name} 必须是映射对象")
    for key, value in raw.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError(f"{field_name} 键不能为空")
        if not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"{field_name}.{clean_key} 只允许标量值")


def _validate_nested_mapping(raw: object, *, field_name: str) -> None:
    """校验嵌套映射：键非空且每个值必须是映射对象。"""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field_name} 必须是映射对象")
    for key, value in raw.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError(f"{field_name} 键不能为空")
        if not isinstance(value, Mapping):
            raise ValueError(f"{field_name}.{clean_key} 必须是映射对象")


def _freeze_scalar_mapping(raw: object, *, field_name: str) -> Mapping[str, str | int | float | bool]:
    """校验后返回键去空白的只读标量映射（None 视为空映射）。"""
    if raw is None:
        return MappingProxyType({})
    _validate_scalar_mapping(raw, field_name=field_name)
    assert isinstance(raw, Mapping)
    return MappingProxyType({str(k).strip(): v for k, v in raw.items()})


def _freeze_nested_mapping(raw: object, *, field_name: str) -> Mapping[str, Mapping[str, object]]:
    """校验后返回双层只读嵌套映射（None 视为空映射）。"""
    if raw is None:
        return MappingProxyType({})
    _validate_nested_mapping(raw, field_name=field_name)
    assert isinstance(raw, Mapping)
    return MappingProxyType(
        {
            str(k).strip(): MappingProxyType({str(sk): sv for sk, sv in v.items()})
            for k, v in raw.items()
        }
    )


@dataclass(frozen=True, slots=True)
class DriverCapability:
    """驱动插件声明的能力描述。"""

    kind: str
    display_name: str
    supported_transports: tuple[str, ...]
    features: frozenset[str] = field(default_factory=frozenset)
    version: str = "1.0.0"

    def __post_init__(self) -> None:
        """构造后校验：kind/display_name 非空、传输方式非空、特性在白名单内。"""
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("DriverCapability.kind 不能为空")
        if not isinstance(self.display_name, str) or not self.display_name.strip():
            raise ValueError("DriverCapability.display_name 不能为空")
        if not isinstance(self.supported_transports, tuple) or not self.supported_transports:
            raise ValueError("DriverCapability.supported_transports 必须是非空元组")
        if not isinstance(self.features, frozenset):
            raise ValueError("DriverCapability.features 必须是 frozenset")
        invalid_features = self.features - ALLOWED_DRIVER_FEATURES
        if invalid_features:
            raise ValueError(f"DriverCapability 包含不支持的特性: {sorted(invalid_features)}")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "kind": self.kind,
            "display_name": self.display_name,
            "supported_transports": list(self.supported_transports),
            "features": sorted(self.features),
            "version": self.version,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverCapability":
        """从跨插件载荷构造冻结 DTO。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverCapability payload 必须是对象")
        return cls(
            kind=str(payload.get("kind") or "").strip(),
            display_name=str(payload.get("display_name") or "").strip(),
            supported_transports=tuple(str(item) for item in (payload.get("supported_transports") or ())),
            features=frozenset(str(item) for item in (payload.get("features") or ())),
            version=str(payload.get("version") or "1.0.0").strip(),
        )


@dataclass(frozen=True, slots=True)
class DriverTarget:
    """驱动执行所需的 UPS 接入目标（仅携带 secret_ref，绝不含明文凭据）。"""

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
        """构造后校验：接入模式合法、node 模式须有 node_uuid、轮询间隔在 1..3600、secret_ref 为合法引用。"""
        if not isinstance(self.ups_id, str) or not self.ups_id.strip():
            raise ValueError("DriverTarget.ups_id 不能为空")
        if self.access_mode not in ALLOWED_ACCESS_MODES:
            raise ValueError(f"DriverTarget.access_mode 非法: {self.access_mode!r}")
        if self.access_mode == "node" and not str(self.node_uuid or "").strip():
            raise ValueError("DriverTarget.access_mode=node 时必须指定 node_uuid")
        if not isinstance(self.driver, str) or not self.driver.strip():
            raise ValueError("DriverTarget.driver 不能为空")
        if not isinstance(self.port, str) or not self.port.strip():
            raise ValueError("DriverTarget.port 不能为空")
        if isinstance(self.poll_interval_seconds, bool) or not isinstance(self.poll_interval_seconds, int):
            raise ValueError("DriverTarget.poll_interval_seconds 必须是整数")
        if not 1 <= self.poll_interval_seconds <= 3600:
            raise ValueError("DriverTarget.poll_interval_seconds 必须位于 1..3600")
        if self.secret_ref and not self.secret_ref.startswith("plugin-secret://"):
            raise ValueError("DriverTarget.secret_ref 必须是合法的 plugin-secret:// 引用")
        _validate_scalar_mapping(self.params, field_name="DriverTarget.params")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "ups_id": self.ups_id,
            "access_mode": self.access_mode,
            "node_uuid": self.node_uuid,
            "driver": self.driver,
            "port": self.port,
            "ups_name": self.ups_name,
            "params": dict(self.params),
            "secret_ref": self.secret_ref,
            "poll_interval_seconds": self.poll_interval_seconds,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverTarget":
        """从载荷构造 DriverTarget。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverTarget payload 必须是对象")
        return cls(
            ups_id=str(payload.get("ups_id") or "").strip(),
            access_mode=str(payload.get("access_mode") or "").strip(),
            node_uuid=str(payload.get("node_uuid") or "").strip(),
            driver=str(payload.get("driver") or "").strip(),
            port=str(payload.get("port") or "").strip(),
            ups_name=str(payload.get("ups_name") or "").strip(),
            params=_freeze_scalar_mapping(payload.get("params"), field_name="DriverTarget.params"),
            secret_ref=str(payload.get("secret_ref") or "").strip(),
            poll_interval_seconds=int(payload.get("poll_interval_seconds") or 10),
        )


@dataclass(frozen=True, slots=True)
class DiscoveredUpsDevice:
    """自动发现到的单个 UPS 设备描述。"""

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

    def __post_init__(self) -> None:
        """构造后校验：port/driver 非空且 extra 为合法标量映射。"""
        if not isinstance(self.port, str) or not self.port.strip():
            raise ValueError("DiscoveredUpsDevice.port 不能为空")
        if not isinstance(self.driver, str) or not self.driver.strip():
            raise ValueError("DiscoveredUpsDevice.driver 不能为空")
        _validate_scalar_mapping(self.extra, field_name="DiscoveredUpsDevice.extra")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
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

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DiscoveredUpsDevice":
        """从载荷构造 DiscoveredUpsDevice。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DiscoveredUpsDevice payload 必须是对象")
        return cls(
            port=str(payload.get("port") or "").strip(),
            driver=str(payload.get("driver") or "").strip(),
            ups_name=str(payload.get("ups_name") or "").strip(),
            mfr=str(payload.get("mfr") or "").strip(),
            model=str(payload.get("model") or "").strip(),
            serial=str(payload.get("serial") or "").strip(),
            vendor_id=str(payload.get("vendor_id") or "").strip().lower(),
            product_id=str(payload.get("product_id") or "").strip().lower(),
            sys_object_id=str(payload.get("sys_object_id") or "").strip(),
            bus_type=str(payload.get("bus_type") or "").strip(),
            description=str(payload.get("description") or "").strip(),
            extra=_freeze_scalar_mapping(payload.get("extra"), field_name="DiscoveredUpsDevice.extra"),
        )


@dataclass(frozen=True, slots=True)
class DriverDiscoverRequest:
    """触发驱动发现设备请求。"""

    access_mode: str
    node_uuid: str = ""
    scan_targets: tuple[str, ...] = ()
    timeout_seconds: int = 15

    def __post_init__(self) -> None:
        """构造后校验：接入模式合法、超时在 1..120 秒。"""
        if self.access_mode not in ALLOWED_ACCESS_MODES:
            raise ValueError(f"DriverDiscoverRequest.access_mode 非法: {self.access_mode!r}")
        if self.access_mode == "node" and not str(self.node_uuid or "").strip():
            raise ValueError("DriverDiscoverRequest.access_mode=node 时必须指定 node_uuid")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, int) or not 1 <= self.timeout_seconds <= 120:
            raise ValueError("DriverDiscoverRequest.timeout_seconds 必须位于 1..120")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "access_mode": self.access_mode,
            "node_uuid": self.node_uuid,
            "scan_targets": list(self.scan_targets),
            "timeout_seconds": self.timeout_seconds,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverDiscoverRequest":
        """从载荷构造 DriverDiscoverRequest。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverDiscoverRequest payload 必须是对象")
        return cls(
            access_mode=str(payload.get("access_mode") or "host").strip(),
            node_uuid=str(payload.get("node_uuid") or "").strip(),
            scan_targets=tuple(str(item) for item in (payload.get("scan_targets") or ())),
            timeout_seconds=int(payload.get("timeout_seconds") or 15),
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
        """序列化为 JSON 安全字典。"""
        return {
            "ok": self.ok,
            "driver_kind": self.driver_kind,
            "devices": [item.to_payload() for item in self.devices],
            "error_code": self.error_code,
            "error_message": self.error_message,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverDiscoverResult":
        """从载荷构造 DriverDiscoverResult。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverDiscoverResult payload 必须是对象")
        raw_devices = payload.get("devices") or ()
        devices = tuple(
            item if isinstance(item, DiscoveredUpsDevice) else DiscoveredUpsDevice.from_payload(item)
            for item in raw_devices
        )
        return cls(
            ok=bool(payload.get("ok")),
            driver_kind=str(payload.get("driver_kind") or "").strip(),
            devices=devices,
            error_code=str(payload.get("error_code") or "").strip(),
            error_message=str(payload.get("error_message") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class DriverApplyConfigResult:
    """下发驱动配置的结果。"""

    ok: bool
    ups_id: str
    driver_kind: str
    applied_ups_name: str = ""
    error_code: str = ""
    error_message: str = ""

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "ok": self.ok,
            "ups_id": self.ups_id,
            "driver_kind": self.driver_kind,
            "applied_ups_name": self.applied_ups_name,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverApplyConfigResult":
        """从载荷构造 DriverApplyConfigResult。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverApplyConfigResult payload 必须是对象")
        return cls(
            ok=bool(payload.get("ok")),
            ups_id=str(payload.get("ups_id") or "").strip(),
            driver_kind=str(payload.get("driver_kind") or "").strip(),
            applied_ups_name=str(payload.get("applied_ups_name") or "").strip(),
            error_code=str(payload.get("error_code") or "").strip(),
            error_message=str(payload.get("error_message") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class UpsTelemetrySnapshot:
    """一次 UPS 采样快照（不可变）。"""

    ups_id: str
    driver_kind: str
    collected_at: str
    raw_status: str = ""
    data_stale: bool = False
    comm_ok: bool = True
    variables: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    error_code: str = ""
    error_message: str = ""

    def __post_init__(self) -> None:
        """构造后校验：ups_id/driver_kind 非空且 variables 为合法标量映射。"""
        if not isinstance(self.ups_id, str) or not self.ups_id.strip():
            raise ValueError("UpsTelemetrySnapshot.ups_id 不能为空")
        if not isinstance(self.driver_kind, str) or not self.driver_kind.strip():
            raise ValueError("UpsTelemetrySnapshot.driver_kind 不能为空")
        _validate_scalar_mapping(self.variables, field_name="UpsTelemetrySnapshot.variables")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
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

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "UpsTelemetrySnapshot":
        """从载荷构造 UpsTelemetrySnapshot。"""
        if not isinstance(payload, Mapping):
            raise ValueError("UpsTelemetrySnapshot payload 必须是对象")
        return cls(
            ups_id=str(payload.get("ups_id") or "").strip(),
            driver_kind=str(payload.get("driver_kind") or "").strip(),
            collected_at=str(payload.get("collected_at") or "").strip(),
            raw_status=str(payload.get("raw_status") or "").strip(),
            data_stale=bool(payload.get("data_stale", False)),
            comm_ok=bool(payload.get("comm_ok", True)),
            variables=_freeze_scalar_mapping(payload.get("variables"), field_name="UpsTelemetrySnapshot.variables"),
            error_code=str(payload.get("error_code") or "").strip(),
            error_message=str(payload.get("error_message") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class DriverCapabilityReport:
    """单个 UPS 设备探测到的变量、instcmd 与可写变量集合。"""

    ups_id: str
    driver_kind: str
    variables: tuple[str, ...] = ()
    instcmds: tuple[str, ...] = ()
    writable_vars: Mapping[str, Mapping[str, object]] = field(default_factory=lambda: MappingProxyType({}))
    quirks: tuple[str, ...] = ()
    probed_at: str = ""

    def __post_init__(self) -> None:
        """构造后校验：ups_id/driver_kind 非空且 writable_vars 为合法嵌套映射。"""
        if not isinstance(self.ups_id, str) or not self.ups_id.strip():
            raise ValueError("DriverCapabilityReport.ups_id 不能为空")
        if not isinstance(self.driver_kind, str) or not self.driver_kind.strip():
            raise ValueError("DriverCapabilityReport.driver_kind 不能为空")
        _validate_nested_mapping(self.writable_vars, field_name="DriverCapabilityReport.writable_vars")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "ups_id": self.ups_id,
            "driver_kind": self.driver_kind,
            "variables": list(self.variables),
            "instcmds": list(self.instcmds),
            "writable_vars": {k: dict(v) for k, v in self.writable_vars.items()},
            "quirks": list(self.quirks),
            "probed_at": self.probed_at,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverCapabilityReport":
        """从载荷构造 DriverCapabilityReport。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverCapabilityReport payload 必须是对象")
        return cls(
            ups_id=str(payload.get("ups_id") or "").strip(),
            driver_kind=str(payload.get("driver_kind") or "").strip(),
            variables=tuple(str(item) for item in (payload.get("variables") or ())),
            instcmds=tuple(str(item) for item in (payload.get("instcmds") or ())),
            writable_vars=_freeze_nested_mapping(payload.get("writable_vars"), field_name="DriverCapabilityReport.writable_vars"),
            quirks=tuple(str(item) for item in (payload.get("quirks") or ())),
            probed_at=str(payload.get("probed_at") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class DriverInstcmdRequest:
    """向 UPS 下发瞬间控制命令（instcmd）的请求。"""

    ups_id: str
    command: str
    params: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    idempotency_key: str = ""

    def __post_init__(self) -> None:
        """构造后校验：ups_id/command 非空且 params 为合法标量映射。"""
        if not isinstance(self.ups_id, str) or not self.ups_id.strip():
            raise ValueError("DriverInstcmdRequest.ups_id 不能为空")
        if not isinstance(self.command, str) or not self.command.strip():
            raise ValueError("DriverInstcmdRequest.command 不能为空")
        _validate_scalar_mapping(self.params, field_name="DriverInstcmdRequest.params")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "ups_id": self.ups_id,
            "command": self.command,
            "params": dict(self.params),
            "idempotency_key": self.idempotency_key,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverInstcmdRequest":
        """从载荷构造 DriverInstcmdRequest。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverInstcmdRequest payload 必须是对象")
        return cls(
            ups_id=str(payload.get("ups_id") or "").strip(),
            command=str(payload.get("command") or "").strip(),
            params=_freeze_scalar_mapping(payload.get("params"), field_name="DriverInstcmdRequest.params"),
            idempotency_key=str(payload.get("idempotency_key") or "").strip(),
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
        """序列化为 JSON 安全字典。"""
        return {
            "ok": self.ok,
            "ups_id": self.ups_id,
            "command": self.command,
            "response_code": self.response_code,
            "message": self.message,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "DriverInstcmdResult":
        """从载荷构造 DriverInstcmdResult。"""
        if not isinstance(payload, Mapping):
            raise ValueError("DriverInstcmdResult payload 必须是对象")
        return cls(
            ok=bool(payload.get("ok")),
            ups_id=str(payload.get("ups_id") or "").strip(),
            command=str(payload.get("command") or "").strip(),
            response_code=str(payload.get("response_code") or "").strip(),
            message=str(payload.get("message") or "").strip(),
        )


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


__all__ = [
    "ALLOWED_ACCESS_MODES",
    "ALLOWED_DRIVER_FEATURES",
    "DiscoveredUpsDevice",
    "DriverApplyConfigResult",
    "DriverCapability",
    "DriverCapabilityReport",
    "DriverDiscoverRequest",
    "DriverDiscoverResult",
    "DriverInstcmdRequest",
    "DriverInstcmdResult",
    "DriverPort",
    "DriverTarget",
    "UpsTelemetrySnapshot",
]
