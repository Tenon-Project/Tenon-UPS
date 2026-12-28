"""UPS Core constants: permission codes, live streams, cache namespaces, audit actions, event names."""
from __future__ import annotations

from types import MappingProxyType
from typing import Final

PLUGIN_ID: Final = "ups-core"
METRIC_STREAM: Final = "ups_metrics"
METRIC_PROJECT_ID: Final = "ups_core_default"
LIVE_STREAM_ID: Final = "plugin/ups-core/status"
CACHE_NS_LIVE_STATE: Final = "ups_live_state"
CACHE_NS_DISCOVERY_RESULTS: Final = "ups_discovery_results"
DISCOVERY_CACHE_TTL_SECONDS: Final = 300
SECRET_NAMESPACE: Final = "ups_conn"
VALIDITY_SWEEP_TASK_TYPE: Final = "ups_core.validity_sweep"
DAILY_HEALTH_SCAN_TASK_TYPE: Final = "ups_core.daily_health_scan"
SCHEDULED_TEST_SWEEP_TASK_TYPE: Final = "ups_core.scheduled_test_sweep"
TEST_EXECUTION_TASK_TYPE: Final = "ups_core.test_execution"
MESSAGE_CATEGORY_ALERT: Final = "alert"

# Permission codes
PERM_VIEW: Final = "plugin.ups-core.view"
PERM_OPERATE: Final = "plugin.ups-core.operate"
PERM_CONTROL: Final = "plugin.ups-core.control"
PERM_POLICY: Final = "plugin.ups-core.policy"

# Audit actions (must match the @audit_action declarations; passing module="" on write
# normalizes the module to 插件:ups-core)
AUDIT_UPS_CREATE: Final = "ups_core.ups.create"
AUDIT_UPS_UPDATE: Final = "ups_core.ups.update"
AUDIT_UPS_DELETE: Final = "ups_core.ups.delete"
AUDIT_UPS_CAPABILITY_REFRESH: Final = "ups_core.ups.capability_refresh"
AUDIT_UPS_INSTCMD: Final = "ups_core.ups.instcmd"
AUDIT_UPS_EVENT_ACK: Final = "ups_core.event.ack"
AUDIT_POWER_FEED_CHANGE: Final = "ups_core.power_feed.change"
AUDIT_NODE_REQ_UPDATE: Final = "ups_core.node_requirement.update"
AUDIT_POLICY_CHANGE: Final = "ups_core.policy.change"
AUDIT_PROTECTION_RUN: Final = "ups_core.protection.run"
AUDIT_PROTECTION_CANCEL: Final = "ups_core.protection.cancel"
AUDIT_BATTERY_RECORD_CHANGE: Final = "ups_core.battery_record.change"
AUDIT_MAINTENANCE_CHANGE: Final = "ups_core.maintenance.change"
AUDIT_TEST_RUN: Final = "ups_core.test.run"
AUDIT_TEST_SCHEDULE_UPDATE: Final = "ups_core.test_schedule.update"

ALL_AUDIT_ACTIONS: Final = frozenset(
    {
        AUDIT_UPS_CREATE,
        AUDIT_UPS_UPDATE,
        AUDIT_UPS_DELETE,
        AUDIT_UPS_CAPABILITY_REFRESH,
        AUDIT_UPS_INSTCMD,
        AUDIT_UPS_EVENT_ACK,
        AUDIT_POWER_FEED_CHANGE,
        AUDIT_NODE_REQ_UPDATE,
        AUDIT_POLICY_CHANGE,
        AUDIT_PROTECTION_RUN,
        AUDIT_PROTECTION_CANCEL,
        AUDIT_BATTERY_RECORD_CHANGE,
        AUDIT_MAINTENANCE_CHANGE,
        AUDIT_TEST_RUN,
        AUDIT_TEST_SCHEDULE_UPDATE,
    }
)

# Domain event names
EVENT_UPS_CREATED: Final = "ups.device.created"
EVENT_UPS_UPDATED: Final = "ups.device.updated"
EVENT_UPS_DELETED: Final = "ups.device.deleted"
EVENT_UPS_STATUS_CHANGED: Final = "ups.status.changed"
EVENT_UPS_COMM_LOST: Final = "ups.comm.lost"
EVENT_UPS_COMM_RECOVERED: Final = "ups.comm.recovered"
EVENT_UPS_CAPABILITY_REFRESHED: Final = "ups.capability.refreshed"
EVENT_UPS_DISCOVERY_COMPLETED: Final = "ups.discovery.completed"
EVENT_PROTECTION_STOP_TASKS: Final = "ups.protection.stop_tasks"
EVENT_PROTECTION_TRIGGERED: Final = "ups.protection.triggered"
EVENT_PROTECTION_CANCELLED: Final = "ups.protection.cancelled"
EVENT_PROTECTION_COMPLETED: Final = "ups.protection.completed"
EVENT_POLICY_SYNCED: Final = "ups.policy.synced"
EVENT_UPS_ALERT: Final = "ups.alert"
EVENT_MAINTENANCE_DUE: Final = "ups.maintenance.due"
EVENT_TEST_STARTED: Final = "ups.test.started"
EVENT_TEST_COMPLETED: Final = "ups.test.completed"
EVENT_TEST_SKIPPED: Final = "ups.test.skipped"

# Cross-plugin API / hook names
API_DRIVER_REGISTER: Final = "ups.driver.register"
API_DRIVER_UNREGISTER: Final = "ups.driver.unregister"
API_DRIVER_REPORT_SNAPSHOT: Final = "ups.driver.report_snapshot"
API_DRIVER_REPORT_CAPABILITIES: Final = "ups.driver.report_capabilities"
API_DRIVER_REPORT_DISCOVERY: Final = "ups.driver.report_discovery"
API_VENDOR_REGISTER: Final = "ups.vendor.register"
API_VENDOR_UNREGISTER: Final = "ups.vendor.unregister"
API_VENDOR_MATCH: Final = "ups.vendor.match"
API_POLICY_SYNC: Final = "ups.policy.sync"
API_PROTECTION_REPORT_OFFLINE_RUN: Final = "ups.protection.report_offline_run"

HOOK_DRIVER_CAPABILITIES: Final = "ups.driver.capabilities"
HOOK_DRIVER_DISCOVER: Final = "ups.driver.discover"
HOOK_DRIVER_APPLY_CONFIG: Final = "ups.driver.apply_config"
HOOK_DRIVER_SNAPSHOT: Final = "ups.driver.snapshot"
HOOK_DRIVER_INSTCMD: Final = "ups.driver.instcmd"
HOOK_DRIVER_PROBE_CAPABILITIES: Final = "ups.driver.probe_capabilities"
HOOK_DRIVER_SYNC_POLICY: Final = "ups.driver.sync_policy"
HOOK_DRIVER_CANCEL_PROTECTION: Final = "ups.driver.cancel_protection"
HOOK_DRIVER_STOP_VMS: Final = "ups.driver.stop_vms"
HOOK_DRIVER_SHUTDOWN_NODE: Final = "ups.driver.shutdown_node"

HOOK_VENDOR_DESCRIBE: Final = "ups.vendor_profile.describe"
HOOK_VENDOR_MATCH: Final = "ups.vendor_profile.match"

# Default limits
DEFAULT_POLL_INTERVAL_SECONDS: Final = 10
MIN_POLL_INTERVAL_SECONDS: Final = 5
MAX_POLL_INTERVAL_SECONDS: Final = 3600
DEFAULT_STALE_MULTIPLIER: Final = 3
DEFAULT_SAFETY_MARGIN_SECONDS: Final = 60
DEFAULT_RECOVERY_DEBOUNCE_SECONDS: Final = 30
POLICY_HMAC_SECRET_KEY: Final = "policy_hmac_key"
POLICY_VERSION_SETTING_KEY: Final = "policy_snapshot_version"
HOOK_WHITELIST_SETTING_KEY: Final = "hook_whitelist_paths"
HEALTH_ALERT_THRESHOLD_SETTING_KEY: Final = "health_alert_threshold"
SELF_TEST_OVERDUE_DAYS_SETTING_KEY: Final = "self_test_overdue_days"
DEFAULT_HEALTH_ALERT_THRESHOLD: Final = 70
DEFAULT_SELF_TEST_OVERDUE_DAYS: Final = 30
DEFAULT_TEST_MIN_CHARGE: Final = 90.0
DEFAULT_TEST_MAX_LOAD: Final = 80.0
MAX_PAGE_SIZE: Final = 200
TREND_DEFAULT_HOURS: Final = 24
TREND_MAX_HOURS: Final = 168

# Protection policy enums
ALLOWED_TRIGGER_KINDS: Final = frozenset(
    {"on_battery", "low_battery", "runtime_below", "overload", "fault", "comm_lost"}
)
ALLOWED_ACTION_KINDS: Final = frozenset(
    {"alert", "stop_tasks", "stop_vms", "run_hook", "shutdown_node", "ups_shutdown_return"}
)
ALLOWED_POLICY_SCOPES: Final = frozenset({"global", "ups", "node", "selected"})
ALLOWED_RECOVERY_METHODS: Final = frozenset({"none", "wol", "ipmi", "ups_delay", "auto"})

# Health management and automated test constants
ALLOWED_MAINTENANCE_CATEGORIES: Final = frozenset(
    {"battery_replacement", "self_test", "health_degradation", "inspection", "firmware", "other"}
)
ALLOWED_MAINTENANCE_STATUSES: Final = frozenset({"open", "in_progress", "completed", "dismissed"})
TEST_TYPE_TO_INSTCMD: Final = MappingProxyType(
    {
        "quick": "test.battery.start.quick",
        "deep": "test.battery.start.deep",
        "panel": "test.panel.start",
        "calibrate": "calibrate.start",
    }
)
INSTCMD_TO_TEST_TYPE: Final = MappingProxyType({v: k for k, v in TEST_TYPE_TO_INSTCMD.items()})
ALLOWED_TEST_TYPES: Final = frozenset(TEST_TYPE_TO_INSTCMD.keys())
ALLOWED_TEST_STATES: Final = frozenset({"running", "passed", "failed", "skipped", "cancelled"})

# Sensitive field names (redacted from logs, audits, and responses)
SENSITIVE_SECRET_KEYS: Final = frozenset(
    {
        "community",
        "auth_password",
        "authPassword",
        "priv_password",
        "privPassword",
        "nut_password",
        "nutPassword",
        "password",
        "secret",
        "passphrase",
    }
)
