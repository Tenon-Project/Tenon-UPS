"""Dell 厂商插件后端入口。"""
from __future__ import annotations

from src.plugin_sdk import Plugin, PluginContext
from src.plugin_sdk.logger import Log

from . import hooks  # noqa: F401
from .vendor_rules import PROFILE_PAYLOAD, VENDOR_ID

plugin = Plugin("ups-vendor-dell")


@plugin.lifecycle("enable")
def on_enable(ctx: PluginContext) -> None:
    """插件启用后主动向 ups-core 注册 Dell 厂商画像。"""
    try:
        ctx.plugins.call_api("ups-core", "ups.vendor.register", PROFILE_PAYLOAD)
    except Exception as exc:
        Log.debug(f"[ups-vendor-dell] 延迟同步 Dell 厂商画像: {exc}")


@plugin.lifecycle("unload")
def on_unload(ctx: PluginContext) -> None:
    """插件卸载时从 ups-core 注销 Dell 厂商画像。"""
    try:
        ctx.plugins.call_api("ups-core", "ups.vendor.unregister", {"vendor_id": VENDOR_ID})
    except Exception:
        return


__all__ = ["plugin"]
