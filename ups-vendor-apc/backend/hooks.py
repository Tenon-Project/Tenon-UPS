"""APC 厂商插件 Hook 声明。"""
from __future__ import annotations

from collections.abc import Mapping

from src.plugin_sdk.hooks import plugin_hook

from .vendor_rules import describe_profile, match_identity


@plugin_hook("ups.vendor_profile.describe")
def hook_describe_apc_profile(_ctx) -> dict[str, object]:
    """向 ups-core 返回 APC 厂商画像规格。"""
    return describe_profile()


@plugin_hook("ups.vendor_profile.match")
def hook_match_apc_profile(_ctx, identity: Mapping[str, object] | None = None, **_kwargs: object) -> dict[str, object] | None:
    """按身份标识尝试匹配 APC 设备。"""
    if not isinstance(identity, Mapping):
        return None
    return match_identity(identity)
