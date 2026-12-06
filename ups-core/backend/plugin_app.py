"""UPS Core 插件实例持有模块（供路由、生命周期与 Hook 共享）。"""
from __future__ import annotations

from src.plugin_sdk import Plugin

from .constants import PLUGIN_ID

plugin = Plugin(PLUGIN_ID)
