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
    """清空进程内厂商画像注册表。

    主要用于测试隔离，避免用例间相互污染。

    Returns:
        无返回值。
    """
    _VENDOR_PROFILES.clear()


def register_vendor_profile(spec: VendorProfileSpec) -> VendorProfileSpec:
    """注册或按 vendor_id 覆盖更新一条厂商画像规格。

    Args:
        spec: 冻结的厂商画像规格。

    Returns:
        已登记的画像规格。
    """
    _VENDOR_PROFILES[spec.vendor_id] = spec
    return spec


def unregister_vendor_profile(vendor_id: str) -> bool:
    """按厂商标识注销画像。

    Args:
        vendor_id: 厂商标识。

    Returns:
        确实注销掉一个已登记画像时返回 True，否则返回 False。
    """
    return _VENDOR_PROFILES.pop(str(vendor_id or "").strip(), None) is not None


def register_vendor_profile_from_mapping(payload: Mapping[str, object]) -> VendorProfileSpec:
    """校验跨插件 API 或 Hook 的字典载荷并登记为冻结的厂商画像规格。

    Args:
        payload: 厂商画像声明载荷映射。

    Returns:
        校验通过并登记的画像规格。

    Raises:
        ValueError: 载荷结构非法或字段不满足契约。
    """
    spec = VendorProfileSpec.from_payload(payload)
    return register_vendor_profile(spec)


def _sync_vendor_profiles_from_hooks(ctx: PluginContext) -> None:
    """主动拉取已启用厂商插件通过 ups.vendor_profile.describe 声明的画像。

    Hook 异常或单条载荷非法时静默跳过，不影响其余画像同步。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值；同步结果写入 _VENDOR_PROFILES。
    """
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
    """返回所有已注册的厂商画像，必要时向已启用厂商插件拉取最新声明。

    Args:
        ctx: 插件请求上下文，为 None 时跳过 Hook 同步。
        refresh: 是否强制刷新注册表。

    Returns:
        按 vendor_id 升序排列的画像规格元组。
    """
    if ctx is not None and (refresh or not _VENDOR_PROFILES):
        _sync_vendor_profiles_from_hooks(ctx)
    return tuple(sorted(_VENDOR_PROFILES.values(), key=lambda item: item.vendor_id))


def _score_profile(identity: VendorIdentity, spec: VendorProfileSpec) -> tuple[int, str]:
    """按 USB VID/PID、SNMP sysObjectID、厂商名与型号模式计算匹配分。

    各维度权重独立累加，总分上限 100；无任何命中时返回 0 分与空依据。

    Args:
        identity: 设备硬件与 SNMP 身份。
        spec: 待评估的厂商画像规格。

    Returns:
        二元组，分别为匹配分（0..100）与逗号分隔的命中依据。
    """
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
    """从厂商画像中挑选最适合当前总线或接入方式的驱动模板。

    无匹配总线时回退到 priority 最高的模板。

    Args:
        spec: 厂商画像规格。
        bus_type: 总线类型或接入方式，可为空。

    Returns:
        选中的驱动模板；画像未声明任何模板时返回 None。
    """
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
    """根据 USB、SNMP 与厂商型号身份匹配得分最高的厂商画像。

    Args:
        identity: 设备身份描述。
        ctx: 插件请求上下文，为 None 时仅使用已注册画像。

    Returns:
        匹配结果；无任何命中时 matched 为 False 且不带画像。
    """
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
    """把厂商画像规格序列化为可安全返回给前端的 JSON 字典。

    Args:
        spec: 厂商画像规格。

    Returns:
        可序列化字典，不含任何凭据明文。
    """
    return spec.to_payload()
