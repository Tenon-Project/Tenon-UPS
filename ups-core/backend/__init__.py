"""UPS Core 插件后端入口：绑定生命周期钩子、API 路由、跨插件 Hook 与周期 Worker。"""
from __future__ import annotations

from src.plugin_sdk import PluginContext
from src.plugin_sdk.logger import Log
from src.plugin_sdk.runtime import get_context

from . import hooks  # noqa: F401
from . import routes  # noqa: F401
if str(__package__ or "").startswith("plugins."):
    from . import guard_handlers  # noqa: F401
from . import health_routes
from .constants import VALIDITY_SWEEP_TASK_TYPE, DAILY_HEALTH_SCAN_TASK_TYPE, SCHEDULED_TEST_SWEEP_TASK_TYPE, TEST_EXECUTION_TASK_TYPE
from .plugin_app import plugin
from .services.device_service import sweep_connection_validity
from .services.driver_service import clear_drivers, list_drivers
from .services.policy_engine import sweep_protection_runs
from .services.vendor_service import clear_vendor_profiles, list_vendor_profiles
from .services.health_service import run_daily_health_and_maintenance_scan
from .services.testing_service import execute_test_worker, sweep_scheduled_tests
from .services.recovery_service import RECOVERY_TASK, RELEASE_TASK, recover_node_worker, sweep_recovery, release_leases_worker
from .services.command_service import COMMAND_TASK, execute_command_worker, sweep_commands
from .services.async_operations import DISCOVERY_TASK, CAPABILITY_TASK, discover_worker, refresh_capabilities_worker, sweep_async_operations


def validity_sweep_worker(ctx: PluginContext, payload: object) -> dict[str, object]:
    """定期检查 UPS 连接是否超过 3×poll_interval 未采样并收敛为 stale，同时推进保护策略状态机。"""
    if payload != {}:
        raise ValueError("invalid_worker_payload")
    transitioned = sweep_connection_validity(ctx)
    runs_checked = sweep_protection_runs(ctx)
    sweep_commands(ctx)
    sweep_async_operations(ctx)
    recovery_checked = sweep_recovery(ctx)
    return {"transitioned": transitioned, "protection_runs_checked": runs_checked, "recovery_scheduled": recovery_checked}


def health_scan_worker(ctx: PluginContext, payload: object) -> dict[str, int]:
    """健康扫描 Worker：执行每日健康检查与维护建议扫描并返回统计计数。"""
    if payload != {}:
        raise ValueError("invalid_worker_payload")
    return run_daily_health_and_maintenance_scan(ctx)


def scheduled_test_worker(ctx: PluginContext, payload: object) -> dict[str, int]:
    """定时测试 Worker：扫描到期计划并派发测试执行任务，返回统计计数。"""
    if payload != {}:
        raise ValueError("invalid_worker_payload")
    return sweep_scheduled_tests(ctx)


@plugin.lifecycle("load")
def on_load(ctx: PluginContext) -> None:
    """插件加载时注册有效性巡检 Worker 处理器。"""
    for task_type, handler in ((VALIDITY_SWEEP_TASK_TYPE, validity_sweep_worker), (DAILY_HEALTH_SCAN_TASK_TYPE, health_scan_worker), (SCHEDULED_TEST_SWEEP_TASK_TYPE, scheduled_test_worker), (TEST_EXECUTION_TASK_TYPE, execute_test_worker), (RECOVERY_TASK, recover_node_worker), (RELEASE_TASK, release_leases_worker), (COMMAND_TASK, execute_command_worker)):
        ctx.workers.register_handler(task_type, _worker_handler(handler))
    ctx.workers.register_handler(DISCOVERY_TASK, _worker_handler(discover_worker))
    ctx.workers.register_handler(CAPABILITY_TASK, _worker_handler(refresh_capabilities_worker))
    Log.info("ups-core 插件已加载")


def _worker_handler(handler):
    """把业务 Worker 函数包装为插件 SDK 签名（仅接收 payload）的处理器。"""
    def execute(payload):
        """以当前插件上下文调用底层 Worker 业务函数。"""
        return handler(get_context(), payload)
    return execute


@plugin.lifecycle("enable")
def on_enable(ctx: PluginContext) -> None:
    """插件启用后同步已加载的驱动与厂商画像声明。"""
    drivers = list_drivers(ctx)
    vendors = list_vendor_profiles(ctx)
    Log.info(f"ups-core 已同步 {len(drivers)} 个驱动与 {len(vendors)} 个厂商画像")


@plugin.lifecycle("unload")
def on_unload(_ctx: PluginContext) -> None:
    """插件卸载时清理进程内注册表缓存。"""
    clear_drivers()
    clear_vendor_profiles()
    Log.info("ups-core 插件已卸载")


__all__ = ["plugin", "validity_sweep_worker"]
