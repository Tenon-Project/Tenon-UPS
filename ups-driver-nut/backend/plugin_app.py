"""ups-driver-nut SDK 插件实例持有模块。"""

from __future__ import annotations

from src.plugin_sdk import Plugin, PluginContext
from src.plugin_sdk.runtime import get_context

PLUGIN_ID = "ups-driver-nut"
POLL_TASK_TYPE = "ups_driver_nut.poll_all"

plugin = Plugin(PLUGIN_ID)

_fallback_context: PluginContext | None = None


def set_fallback_context(ctx: PluginContext | None) -> None:
    """在插件 load/enable 阶段缓存上下文（仅供后台或单测回退使用）。"""
    global _fallback_context
    _fallback_context = ctx


def active_context() -> PluginContext:
    """获取当前调用关联的 `PluginContext`。"""
    try:
        return get_context()
    except RuntimeError:
        if _fallback_context is not None:
            return _fallback_context
        raise
