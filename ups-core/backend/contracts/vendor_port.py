"""UPS VendorProfilePort 的跨插件契约定义。

每个厂商插件（ups-vendor-apc / dell / huawei / santak）只携带声明式的设备识别规则、
NUT 驱动参数模板、设备 quirks 与状态/告警码映射，并通过 VendorProfilePort
向 ups-core 暴露匹配与参数模板能力。
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol, runtime_checkable


def _validate_scalar_params(raw: object) -> None:
    """校验驱动模板参数：键非空且值只允许 str/int/float/bool。"""
    if not isinstance(raw, Mapping):
        raise ValueError("VendorDriverTemplate.params 必须是映射对象")
    for key, value in raw.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            raise ValueError("VendorDriverTemplate.params 键不能为空")
        if not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"VendorDriverTemplate.params.{clean_key} 只允许标量值")


def _freeze_scalar_params(raw: object) -> Mapping[str, str | int | float | bool]:
    """校验后返回键去空白的只读参数映射（None 视为空映射）。"""
    if raw is None:
        return MappingProxyType({})
    _validate_scalar_params(raw)
    assert isinstance(raw, Mapping)
    return MappingProxyType({str(k).strip(): v for k, v in raw.items()})


@dataclass(frozen=True, slots=True)
class VendorIdentity:
    """待匹配 UPS 的硬件/SNMP 身份信息。"""

    usb_vid: str = ""
    usb_pid: str = ""
    device_mfr: str = ""
    device_model: str = ""
    sys_object_id: str = ""
    bus_type: str = ""

    def __post_init__(self) -> None:
        """构造后校验：所有身份字段必须为字符串类型。"""
        for field_name, val in (
            ("usb_vid", self.usb_vid),
            ("usb_pid", self.usb_pid),
            ("device_mfr", self.device_mfr),
            ("device_model", self.device_model),
            ("sys_object_id", self.sys_object_id),
            ("bus_type", self.bus_type),
        ):
            if not isinstance(val, str):
                raise ValueError(f"VendorIdentity.{field_name} 必须是字符串")

    def to_payload(self) -> dict[str, str]:
        """序列化为 JSON 安全字典。"""
        return {
            "usb_vid": self.usb_vid.strip().lower(),
            "usb_pid": self.usb_pid.strip().lower(),
            "device_mfr": self.device_mfr.strip(),
            "device_model": self.device_model.strip(),
            "sys_object_id": self.sys_object_id.strip(),
            "bus_type": self.bus_type.strip().lower(),
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorIdentity":
        """从载荷构造 VendorIdentity。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorIdentity payload 必须是对象")
        return cls(
            usb_vid=str(payload.get("usb_vid") or "").strip().lower(),
            usb_pid=str(payload.get("usb_pid") or "").strip().lower(),
            device_mfr=str(payload.get("device_mfr") or "").strip(),
            device_model=str(payload.get("device_model") or "").strip(),
            sys_object_id=str(payload.get("sys_object_id") or "").strip(),
            bus_type=str(payload.get("bus_type") or "").strip().lower(),
        )


@dataclass(frozen=True, slots=True)
class VendorDriverTemplate:
    """厂商推荐的 NUT 驱动与参数模板。"""

    access_mode: str
    transport: str
    driver: str
    default_port: str = "auto"
    params: Mapping[str, str | int | float | bool] = field(default_factory=lambda: MappingProxyType({}))
    priority: int = 100

    def __post_init__(self) -> None:
        """构造后校验：接入模式合法、transport/driver 非空、params 为标量映射。"""
        if self.access_mode not in {"host", "node", "network"}:
            raise ValueError(f"VendorDriverTemplate.access_mode 非法: {self.access_mode!r}")
        if not isinstance(self.transport, str) or not self.transport.strip():
            raise ValueError("VendorDriverTemplate.transport 不能为空")
        if not isinstance(self.driver, str) or not self.driver.strip():
            raise ValueError("VendorDriverTemplate.driver 不能为空")
        _validate_scalar_params(self.params)

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "access_mode": self.access_mode,
            "transport": self.transport,
            "driver": self.driver,
            "default_port": self.default_port,
            "params": dict(self.params),
            "priority": self.priority,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorDriverTemplate":
        """从载荷构造 VendorDriverTemplate。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorDriverTemplate payload 必须是对象")
        return cls(
            access_mode=str(payload.get("access_mode") or "host").strip(),
            transport=str(payload.get("transport") or "").strip(),
            driver=str(payload.get("driver") or "").strip(),
            default_port=str(payload.get("default_port") or "auto").strip(),
            params=_freeze_scalar_params(payload.get("params")),
            priority=int(payload.get("priority") or 100),
        )


@dataclass(frozen=True, slots=True)
class VendorStatusMapping:
    """厂商特定状态/告警码到统一状态与告警级别的映射。"""

    raw_code: str
    unified_status: str
    alert_level: str = "info"
    event_code: str = ""
    description_zh: str = ""
    description_en: str = ""

    def __post_init__(self) -> None:
        """构造后校验：raw_code/unified_status 非空且告警级别在白名单内。"""
        if not isinstance(self.raw_code, str) or not self.raw_code.strip():
            raise ValueError("VendorStatusMapping.raw_code 不能为空")
        if not isinstance(self.unified_status, str) or not self.unified_status.strip():
            raise ValueError("VendorStatusMapping.unified_status 不能为空")
        if self.alert_level not in {"info", "warning", "critical"}:
            raise ValueError(f"VendorStatusMapping.alert_level 非法: {self.alert_level!r}")

    def to_payload(self) -> dict[str, str]:
        """序列化为 JSON 安全字典。"""
        return {
            "raw_code": self.raw_code,
            "unified_status": self.unified_status,
            "alert_level": self.alert_level,
            "event_code": self.event_code,
            "description_zh": self.description_zh,
            "description_en": self.description_en,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorStatusMapping":
        """从载荷构造 VendorStatusMapping。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorStatusMapping payload 必须是对象")
        return cls(
            raw_code=str(payload.get("raw_code") or "").strip(),
            unified_status=str(payload.get("unified_status") or "").strip(),
            alert_level=str(payload.get("alert_level") or "info").strip(),
            event_code=str(payload.get("event_code") or "").strip(),
            description_zh=str(payload.get("description_zh") or "").strip(),
            description_en=str(payload.get("description_en") or "").strip(),
        )


@dataclass(frozen=True, slots=True)
class VendorMatchRule:
    """声明式设备识别规则。"""

    usb_vid_pids: tuple[tuple[str, str], ...] = ()
    mfr_patterns: tuple[str, ...] = ()
    model_patterns: tuple[str, ...] = ()
    snmp_sys_oid_prefixes: tuple[str, ...] = ()

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "usb_vid_pids": [[vid, pid] for vid, pid in self.usb_vid_pids],
            "mfr_patterns": list(self.mfr_patterns),
            "model_patterns": list(self.model_patterns),
            "snmp_sys_oid_prefixes": list(self.snmp_sys_oid_prefixes),
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorMatchRule":
        """从载荷构造 VendorMatchRule。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorMatchRule payload 必须是对象")
        pairs: list[tuple[str, str]] = []
        for pair in payload.get("usb_vid_pids") or ():
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                pairs.append((str(pair[0]).strip().lower(), str(pair[1]).strip().lower()))
        return cls(
            usb_vid_pids=tuple(pairs),
            mfr_patterns=tuple(str(item) for item in (payload.get("mfr_patterns") or ())),
            model_patterns=tuple(str(item) for item in (payload.get("model_patterns") or ())),
            snmp_sys_oid_prefixes=tuple(str(item).strip() for item in (payload.get("snmp_sys_oid_prefixes") or ())),
        )


@dataclass(frozen=True, slots=True)
class VendorProfileSpec:
    """完整的厂商配置画像。"""

    vendor_id: str
    plugin_id: str
    display_name: str
    display_name_zh: str
    match_rules: VendorMatchRule
    driver_templates: tuple[VendorDriverTemplate, ...] = ()
    quirks: tuple[str, ...] = ()
    status_mappings: tuple[VendorStatusMapping, ...] = ()
    recommended_instcmds: tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        """构造后校验：vendor_id/plugin_id/display_name 均不能为空。"""
        if not isinstance(self.vendor_id, str) or not self.vendor_id.strip():
            raise ValueError("VendorProfileSpec.vendor_id 不能为空")
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("VendorProfileSpec.plugin_id 不能为空")
        if not isinstance(self.display_name, str) or not self.display_name.strip():
            raise ValueError("VendorProfileSpec.display_name 不能为空")

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "vendor_id": self.vendor_id,
            "plugin_id": self.plugin_id,
            "display_name": self.display_name,
            "display_name_zh": self.display_name_zh,
            "match_rules": self.match_rules.to_payload(),
            "driver_templates": [item.to_payload() for item in self.driver_templates],
            "quirks": list(self.quirks),
            "status_mappings": [item.to_payload() for item in self.status_mappings],
            "recommended_instcmds": list(self.recommended_instcmds),
            "notes": self.notes,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorProfileSpec":
        """从载荷构造 VendorProfileSpec。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorProfileSpec payload 必须是对象")
        raw_rules = payload.get("match_rules")
        rules = (
            raw_rules
            if isinstance(raw_rules, VendorMatchRule)
            else VendorMatchRule.from_payload(raw_rules if isinstance(raw_rules, Mapping) else {})
        )
        templates = tuple(
            item if isinstance(item, VendorDriverTemplate) else VendorDriverTemplate.from_payload(item)
            for item in (payload.get("driver_templates") or ())
        )
        mappings = tuple(
            item if isinstance(item, VendorStatusMapping) else VendorStatusMapping.from_payload(item)
            for item in (payload.get("status_mappings") or ())
        )
        return cls(
            vendor_id=str(payload.get("vendor_id") or "").strip(),
            plugin_id=str(payload.get("plugin_id") or "").strip(),
            display_name=str(payload.get("display_name") or "").strip(),
            display_name_zh=str(payload.get("display_name_zh") or payload.get("display_name") or "").strip(),
            match_rules=rules,
            driver_templates=templates,
            quirks=tuple(str(item) for item in (payload.get("quirks") or ())),
            status_mappings=mappings,
            recommended_instcmds=tuple(str(item) for item in (payload.get("recommended_instcmds") or ())),
            notes=str(payload.get("notes") or ""),
        )


@dataclass(frozen=True, slots=True)
class VendorMatchResult:
    """厂商识别匹配结果。"""

    matched: bool
    score: int = 0
    match_reason: str = ""
    profile: VendorProfileSpec | None = None

    def to_payload(self) -> dict[str, object]:
        """序列化为 JSON 安全字典。"""
        return {
            "matched": self.matched,
            "score": self.score,
            "match_reason": self.match_reason,
            "profile": self.profile.to_payload() if self.profile is not None else None,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> "VendorMatchResult":
        """从载荷构造 VendorMatchResult。"""
        if not isinstance(payload, Mapping):
            raise ValueError("VendorMatchResult payload 必须是对象")
        raw_profile = payload.get("profile")
        profile = (
            None
            if raw_profile is None
            else (
                raw_profile
                if isinstance(raw_profile, VendorProfileSpec)
                else VendorProfileSpec.from_payload(raw_profile)
            )
        )
        return cls(
            matched=bool(payload.get("matched", False)),
            score=int(payload.get("score") or 0),
            match_reason=str(payload.get("match_reason") or ""),
            profile=profile,
        )


@runtime_checkable
class VendorProfilePort(Protocol):
    """厂商画像插件跨插件标准端口契约。"""

    def profile(self) -> VendorProfileSpec:
        """返回本厂商的完整配置画像。"""
        ...

    def match(self, identity: VendorIdentity) -> VendorMatchResult:
        """按硬件/SNMP 身份信息匹配本厂商画像。"""
        ...


__all__ = [
    "VendorDriverTemplate",
    "VendorIdentity",
    "VendorMatchResult",
    "VendorMatchRule",
    "VendorProfilePort",
    "VendorProfileSpec",
    "VendorStatusMapping",
]
