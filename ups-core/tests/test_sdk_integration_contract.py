"""验证 ups-core 与宿主 SDK 适配层的集成契约：审计动作注册、上下文注入与 worker 绑定。"""

from src.apps.plugin.core.sdk_adapter import SdkPluginAdapter
from src.plugin_sdk.runtime import bind_context
from src.tests.plugin_modules import load_plugin_module


def test_all_business_audit_actions_are_registered():
    """校验插件声明的审计动作覆盖 constants 中的全量清单。"""
    entry = load_plugin_module("ups-core", "__init__")
    constants = load_plugin_module("ups-core", "constants")
    actions = {item["action"] for item in entry.plugin._hook_audit_actions}
    assert constants.ALL_AUDIT_ACTIONS <= actions
    assert "ups_core.recovery" in actions


def test_public_api_and_hook_receive_the_host_injected_context(ups_host):
    """校验经 SDK 适配层绑定的外部处理器能拿到宿主注入的插件上下文。"""
    _host, ctx = ups_host
    hooks = load_plugin_module("ups-core", "hooks")
    driver = load_plugin_module("ups-driver-nut", "hooks")
    class Adapter:
        """仅注入 SDK 上下文的最小适配器，用于走真实 SDK 调用链。"""

        _sdk_context = ctx

        def _invoke(self, handler, *args, **kwargs):
            """复用宿主 SDK 适配器的调用逻辑执行外部处理器。

            Args:
                handler: 待调用的外部处理器。
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                处理器的执行结果。
            """
            return SdkPluginAdapter._invoke(self, handler, *args, **kwargs)
    adapter = Adapter()
    describe = SdkPluginAdapter.bind_external_handler(adapter, driver.hook_nut_capabilities)
    capability = describe()
    assert capability["kind"] == "nut"
    register = SdkPluginAdapter.bind_external_handler(adapter, hooks.api_driver_register)
    assert register(capability)["registered"] is True


def test_worker_registration_binds_the_current_invocation_context(ups_host):
    """校验 worker 处理器在执行时绑定到当前调用上下文。"""
    _host, ctx = ups_host
    entry = load_plugin_module("ups-core", "__init__")
    received = []
    worker = entry._worker_handler(lambda context, payload: received.append((context, payload)))
    with bind_context(ctx):
        worker({})
    assert received == [(ctx, {})]
