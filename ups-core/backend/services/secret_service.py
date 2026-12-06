from __future__ import annotations

import time
import re
from uuid import uuid4

from src.plugin_sdk import PluginService
from src.plugin_sdk.data import DataFilter, DataQuery, RecordKey

from ..constants import HOOK_DRIVER_CAPABILITIES, SECRET_NAMESPACE
from ..contracts.driver_port import DriverCapability
from ..serializers import validate_ups_id_param


def delegate_connection_secret(ctx, payload, caller_plugin_id):
    if type(payload) is not dict or set(payload) != {"ups_id"}:
        raise ValueError("凭据委托参数非法")
    ups_id = validate_ups_id_param(payload["ups_id"])
    if caller_plugin_id not in ctx.plugins.list_hook_providers(HOOK_DRIVER_CAPABILITIES):
        raise PermissionError("调用方不是已授权驱动")
    capability = DriverCapability.from_payload(ctx.plugins.trigger_hook(caller_plugin_id, HOOK_DRIVER_CAPABILITIES))
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None or not device.fields.get("enabled", True):
        raise PermissionError("UPS 不存在或已停用")
    connections = ctx.data.repository("UpsConnection").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
    if not connections or not connections[0].fields.get("enabled", True) or connections[0].fields.get("driver_kind") != capability.kind:
        raise PermissionError("驱动与 UPS 接入范围不匹配")
    reference = str(connections[0].fields.get("secret_ref") or "")
    matched = re.fullmatch(r"plugin-secret://ups-core/ups_conn/(conn_[0-9a-f]{16,64}(?:_[0-9a-f]{8,32})?)", reference)
    if matched is None:
        raise ValueError("UPS 没有可委托的凭据")
    namespace, key = SECRET_NAMESPACE, matched.group(1)
    lease = PluginService("ups-core").host_issue_secret_delegation(target_plugin_id=caller_plugin_id, source_namespace=namespace, source_key=key, target_namespace="ups_runtime", target_key=uuid4().hex, purpose="ups_connection", expires_at=int(time.time()) + 120, retain_source=True)
    return {"token": lease.token, "target_namespace": lease.target_namespace, "target_key": lease.target_key, "purpose": lease.purpose}
