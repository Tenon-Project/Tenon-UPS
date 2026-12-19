"""UPS Core 厂商画像注册与身份匹配服务。"""
from __future__ import annotations

from .hook_service import invoke_hook

from collections.abc import Mapping
import re

from src.plugin_sdk import PluginContext

from ..constants import HOOK_VENDOR_DESCRIBE
from ..contracts.vendor_port import (
    VendorDriverTemplate,
    VendorIdentity,
    VendorMatchResult,
    VendorProfileSpec,
)

# 进程内厂商画像注册表：vendor_id -> VendorProfileSpec
_VENDOR_PROFILES: dict[str, VendorProfileSpec] = {}


def clear_vendor_profiles() -> None:
    """清空进程内厂商画像注册表（主要用于测试隔离）。"""
    _VENDOR_PROFILES.clear()


def register_vendor_profile(spec: VendorProfileSpec) -> VendorProfileSpec:
    """注册或更新一条厂商画像规格。"""
    _VENDOR_PROFILES[spec.vendor_id] = spec
    return spec


def unregister_vendor_profile(vendor_id: str) -> bool:
    """按 vendor_id 注销厂商画像。"""
    return _VENDOR_PROFILES.pop(str(vendor_id or "").strip(), None) is not None


def register_vendor_profile_from_mapping(payload: Mapping[str, object]) -> VendorProfileSpec:
    """将来自跨插件 API 或 Hook 的字典载荷校验并转换为冻结 `VendorProfileSpec`。"""
    spec = VendorProfileSpec.from_payload(payload)
    return register_vendor_profile(spec)


def _sync_vendor_profiles_from_hooks(ctx: PluginContext) -> None:
    """主动拉取已启用厂商插件通过 `ups.vendor_profile.describe` 声明的画像。"""
    try:
        responses = invoke_hook(ctx, HOOK_VENDOR_DESCRIBE)
    except Exception:
        return
    for item in tuple(responses or ()):
        if isinstance(item, VendorProfileSpec):
            register_vendor_profile(item)
        elif isinstance(item, Mapping) and item.get("vendor_id") and item.get("plugin_id"):
            try:
                register_vendor_profile_from_mapping(item)
            except ValueError:
                continue


def list_vendor_profiles(ctx: PluginContext | None = None, *, refresh: bool = False) -> tuple[VendorProfileSpec, ...]:
    """返回所有已注册的厂商画像（必要时向已启用厂商插件拉取最新声明）。"""
    if ctx is not None and (refresh or not _VENDOR_PROFILES):
        _sync_vendor_profiles_from_hooks(ctx)
    return tuple(sorted(_VENDOR_PROFILES.values(), key=lambda item: item.vendor_id))


def _score_profile(identity: VendorIdentity, spec: VendorProfileSpec) -> tuple[int, str]:
    """计算厂商画像规则对设备身份的匹配分与命中依据。"""
    rule = spec.match_rules
    reasons: list[str] = []
    score = 0
    usb_vid = identity.usb_vid.strip().lower()
    usb_pid = identity.usb_pid.strip().lower()

    if usb_vid and rule.usb_vid_pids:
        for vid, pid in rule.usb_vid_pids:
            if usb_vid == vid:
                if pid == "*" or not usb_pid or usb_pid == pid:
                    score += 90 if pid != "*" and usb_pid == pid else 65
                    reasons.append(f"usb:{vid}:{usb_pid or pid}")
                    break

    norm_oid = identity.sys_object_id.strip().lstrip(".")
    if norm_oid and rule.snmp_sys_oid_prefixes:
        for prefix in rule.snmp_sys_oid_prefixes:
            clean_prefix = prefix.lstrip(".")
            if norm_oid == clean_prefix or norm_oid.startswith(clean_prefix + "."):
                score += 85
                reasons.append(f"sys_oid:{clean_prefix}")
                break

    device_mfr = identity.device_mfr.strip()
    if device_mfr and rule.mfr_patterns:
        for pattern in rule.mfr_patterns:
            if re.search(pattern, device_mfr, re.IGNORECASE):
                score += 40
                reasons.append("mfr_pattern")
                break

    device_model = identity.device_model.strip()
    if device_model and rule.model_patterns:
        for pattern in rule.model_patterns:
            if re.search(pattern, device_model, re.IGNORECASE):
                score += 45
                reasons.append("model_pattern")
                break

    if score == 0:
        return (0, "")
    return (min(100, score), ",".join(reasons))


def pick_driver_template(
    spec: VendorProfileSpec,
    bus_type: str = "",
) -> VendorDriverTemplate | None:
    """从厂商画像中选择最适合当前总线/接入方式的驱动模板。"""
    if not spec.driver_templates:
        return None
    normalized = str(bus_type or "").strip().lower()
    if normalized:
        matched = [
            tpl
            for tpl in spec.driver_templates
            if tpl.transport == normalized or tpl.access_mode == normalized
        ]
        if matched:
            return sorted(matched, key=lambda item: item.priority)[0]
    return sorted(spec.driver_templates, key=lambda item: item.priority)[0]


def match_vendor_identity(
    identity: VendorIdentity,
    *,
    ctx: PluginContext | None = None,
) -> VendorMatchResult:
    """根据硬件/SNMP/MFR 身份匹配最佳厂商画像。"""
    profiles = list_vendor_profiles(ctx)
    best_score = 0
    best_spec: VendorProfileSpec | None = None
    best_reason = ""
    for spec in profiles:
        score, reason = _score_profile(identity, spec)
        if score > best_score:
            best_score = score
            best_spec = spec
            best_reason = reason

    if best_spec is None or best_score <= 0:
        return VendorMatchResult(matched=False)

    return VendorMatchResult(
        matched=True,
        score=best_score,
        match_reason=best_reason,
        profile=best_spec,
    )


def serialize_vendor_profile(spec: VendorProfileSpec) -> dict[str, object]:
    """将 `VendorProfileSpec` 序列化为安全的 API JSON 响应字典。"""
    return spec.to_payload()
