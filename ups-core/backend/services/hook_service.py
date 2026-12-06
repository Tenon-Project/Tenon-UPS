from __future__ import annotations


def invoke_hook(ctx, hook_name, **kwargs):
    results = []
    for plugin_id in ctx.plugins.list_hook_providers(hook_name):
        result = ctx.plugins.trigger_hook(plugin_id, hook_name, **kwargs)
        if result is not None:
            results.append(result)
    return results
