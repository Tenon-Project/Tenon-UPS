"""ups-driver-nut 插件后端入口：绑定生命周期、路由、Hook 与周期轮询 Worker。"""

from __future__ import annotations

from typing import Any

from src.plugin_sdk import PluginContext
from src.plugin_sdk.logger import Log

from . import hooks  # noqa: F401
from . import routes  # noqa: F401
from .driver_service import NUT_CAPABILITY, NutDriverService
from .plugin_app import POLL_TASK_TYPE, plugin, set_fallback_context


def poll_all_worker(payload: object) -> dict[str, Any]:
    """10 秒周期轮询所有已启用 NUT UPS 目标。"""
    if payload != {}:
        raise ValueError("轮询任务参数非法")
    from .plugin_app import active_context
    return NutDriverService(active_context()).poll_all()


@plugin.lifecycle("load")
def on_load(ctx: PluginContext) -> None:
    """加载期注册 Worker 处理器并缓存回退上下文。"""
    set_fallback_context(ctx)
    ctx.workers.register_handler(POLL_TASK_TYPE, poll_all_worker)
    Log.info("ups-driver-nut 插件已加载")


@plugin.lifecycle("enable")
def on_enable(ctx: PluginContext) -> None:
    """启用后向 ups-core 注册 NUT 驱动能力。"""
    set_fallback_context(ctx)
    try:
        ctx.plugins.call_api("ups-core", "ups.driver.register", NUT_CAPABILITY.to_payload())
    except Exception as exc:
        Log.warning(f"ups-driver-nut 延迟等待 ups-core 注册（将由 Hook 自动同步）: {exc}")


@plugin.lifecycle("unload")
def on_unload(ctx: PluginContext) -> None:
    """卸载期从 ups-core 注销 NUT 驱动能力并清理上下文引用。"""
    try:
        ctx.plugins.call_api("ups-core", "ups.driver.unregister", {"kind": "nut"})
    except Exception:
        pass
    set_fallback_context(None)
    Log.info("ups-driver-nut 插件已卸载")


__all__ = ["plugin", "poll_all_worker"]
