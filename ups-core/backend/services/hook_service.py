"""UPS 核心向驱动插件广播 Hook 的轻量转发入口。"""
from __future__ import annotations


def invoke_hook(ctx, hook_name, **kwargs):
    """遍历 Hook 提供方并逐个触发，收集非空返回值。

    Args:
        ctx: 插件请求上下文。
        hook_name: 要触发的 Hook 名称。
        **kwargs: 传给各驱动插件的关键字参数。

    Returns:
        各提供方返回值的列表，跳过返回 None 的提供方。
    """
    results = []
    for plugin_id in ctx.plugins.list_hook_providers(hook_name):
        result = ctx.plugins.trigger_hook(plugin_id, hook_name, **kwargs)
        if result is not None:
            results.append(result)
    return results
