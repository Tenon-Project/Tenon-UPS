from __future__ import annotations

import json
import time
from uuid import UUID, uuid4

from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, DataSort, RecordKey, UpdateRecord
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError

from ..constants import EVENT_UPS_CAPABILITY_REFRESHED, EVENT_UPS_DISCOVERY_COMPLETED, PERM_OPERATE
from ..serializers import parse_discover_payload
from .telemetry_service import publish_ups_status_stream


DISCOVERY_TASK = "ups_core.discover_devices"
CAPABILITY_TASK = "ups_core.refresh_capabilities"
_KINDS = {"discover_devices": DISCOVERY_TASK, "refresh_capabilities": CAPABILITY_TASK}


def _mapping(value):
    return json.loads(value) if isinstance(value, str) else dict(value or {})


def _public(action):
    result = _mapping(action.fields.get("result_json"))
    state = str(action.fields["state"])
    status = "completed" if state == "succeeded" else "pending" if state == "running" and result.get("pending_request_ids") else state
    return {"request_id": str(action.key.id), "status": status, "ups_id": str(action.fields.get("ups_id") or ""), "items": result.get("items", []), "total": result.get("total", 0), "pending_request_ids": result.get("pending_request_ids", []), "errors": result.get("errors", []), "capabilities": result.get("capabilities"), "error_code": str(action.fields.get("error_message") or ""), "error_message": "请求未完成，请重试" if state == "failed" else ""}


def get_operation_result(ctx, request_id):
    try:
        key = str(UUID(request_id))
    except (ValueError, TypeError, AttributeError):
        return None
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(key))
    if action is None or action.fields.get("action_kind") not in _KINDS:
        return None
    return _public(action)


def _enqueue(ctx, *, actor_user_id, kind, payload, ups_id=""):
    if type(actor_user_id) is not int or actor_user_id <= 0 or not ctx.permissions.check(actor_user_id, PERM_OPERATE):
        raise PluginPermissionError("没有 UPS 管理权限")
    fields = {"action_kind": kind, "state": "queued", "actor_user_id": actor_user_id, "payload_json": payload}
    if ups_id:
        fields["ups_id"] = ups_id
    action = ctx.data.repository("ActionExecution").create(CreateRecord(fields), idempotency_key=f"operation:{uuid4().hex}")
    try:
        ctx.workers.enqueue("default", _KINDS[kind], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:initial")
    except Exception:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"error_message": "worker_unavailable"}), expected_version=action.version)
    result = _public(action)
    if action.fields["state"] == "queued":
        result["pending_request_ids"] = [str(action.key.id)]
    return result


def enqueue_discovery(ctx, *, actor_user_id, query):
    payload = {"access_mode": query.access_mode, "node_uuid": query.node_uuid, "scan_targets": list(query.scan_targets), "timeout_seconds": query.timeout_seconds}
    return _enqueue(ctx, actor_user_id=actor_user_id, kind="discover_devices", payload=payload)


def enqueue_capability_refresh(ctx, *, actor_user_id, ups_id):
    from .device_service import UpsActionNotSupportedError, UpsNotFoundError
    device = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if device is None:
        raise UpsNotFoundError(f"UPS 不存在: {ups_id}")
    connections = ctx.data.repository("UpsConnection").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
    if not connections:
        raise UpsActionNotSupportedError("该 UPS 尚未配置接入连接，无法探测能力")
    return _enqueue(ctx, actor_user_id=actor_user_id, kind="refresh_capabilities", payload={"ups_id": ups_id}, ups_id=ups_id)


def _save(ctx, action, *, state, result, error=""):
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": state, "result_json": result, "error_message": error}), expected_version=action.version)
    except PluginConflictError:
        return ctx.data.repository("ActionExecution").get(key=action.key)
    if state in {"succeeded", "failed"}:
        event = EVENT_UPS_DISCOVERY_COMPLETED if action.fields["action_kind"] == "discover_devices" else EVENT_UPS_CAPABILITY_REFRESHED
        publish_ups_status_stream(ctx, event, _public(action))
    return action


def _poll_later(ctx, action):
    try:
        ctx.workers.enqueue("default", _KINDS[action.fields["action_kind"]], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:poll:{int(time.time() // 10)}", delay_seconds=10)
    except Exception:
        return False
    return True


def sweep_async_operations(ctx):
    actions = []
    for kind in _KINDS:
        page = 1
        while True:
            result = ctx.data.repository("ActionExecution").list(DataQuery(filters=(DataFilter("action_kind", "eq", kind), DataFilter("state", "in", ["queued", "running"])), ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")), page=page, page_size=100))
            actions.extend(result.records)
            if page * 100 >= result.total:
                break
            page += 1
    queued = 0
    for action in actions:
        try:
            ctx.workers.enqueue("default", _KINDS[action.fields["action_kind"]], {"action_id": str(action.key.id)}, idempotency_key=f"operation:{action.key.id}:sweep:{action.version}:{int(time.time() // 30)}")
        except Exception:
            continue
        queued += 1
    return queued


def _poll(ctx, action):
    result = _mapping(action.fields.get("result_json"))
    if time.time() >= float(result.get("deadline", 0)):
        return _save(ctx, action, state="failed", result=result, error="operation_timeout")
    if action.fields["action_kind"] == "discover_devices" and result.get("pending_request_ids"):
        from .driver_service import get_discovery_result
        children = [get_discovery_result(ctx, request_id) for request_id in result["pending_request_ids"]]
        if all(child["status"] in {"completed", "failed"} for child in children):
            items = list(result.get("items", []))
            errors = list(result.get("errors", []))
            for child in children:
                items.extend(child.get("items", []))
                if child["status"] == "failed":
                    errors.append({"error_code": child.get("error_code") or "discovery_failed", "error_message": "设备发现失败"})
            return _save(ctx, action, state="failed" if errors else "succeeded", result={**result, "items": items, "total": len(items), "errors": errors, "pending_request_ids": []}, error="discovery_failed" if errors else "")
    elif action.fields["action_kind"] == "refresh_capabilities" and result.get("pending_request_ids"):
        from .device_service import _serialize_capability
        from .hook_service import invoke_hook
        replies = invoke_hook(ctx, "ups.driver.capability_status", ups_id=str(action.fields["ups_id"]), request_id=str(result["pending_request_ids"][0]))
        confirmed = next((reply for reply in replies if isinstance(reply, dict) and reply.get("confirmed") is True and reply.get("state") in {"succeeded", "failed"}), None)
        if confirmed is not None and confirmed["state"] == "failed":
            return _save(ctx, action, state="failed", result=result, error="capability_probe_failed")
        rows = ctx.data.repository("UpsCapability").list(DataQuery(filters=(DataFilter("ups_id", "eq", str(action.fields["ups_id"])),), page_size=1)).records
        if confirmed is not None and rows and rows[0].version > int(result.get("previous_capability_version", 0)):
            return _save(ctx, action, state="succeeded", result={**result, "capabilities": _serialize_capability(rows[0]), "pending_request_ids": []})
    _poll_later(ctx, action)
    return action


def _execute(ctx, payload, kind):
    from ..serializers import validate_run_id_param
    if type(payload) is not dict or set(payload) != {"action_id"}:
        raise ValueError("异步请求参数非法")
    action = ctx.data.repository("ActionExecution").get(key=RecordKey(validate_run_id_param(payload["action_id"])))
    if action is None or action.fields["action_kind"] != kind or action.fields["state"] not in {"queued", "running"}:
        return {"executed": False}
    if not ctx.permissions.check(int(action.fields["actor_user_id"]), PERM_OPERATE):
        return _public(_save(ctx, action, state="failed", result={}, error="permission_revoked"))
    if action.fields["state"] == "running":
        return _public(_poll(ctx, action))
    data = _mapping(action.fields["payload_json"])
    try:
        action = ctx.data.repository("ActionExecution").update(action.key, UpdateRecord({"state": "running", "error_message": "", "result_json": {"deadline": time.time() + 180}}), expected_version=action.version)
    except PluginConflictError:
        return {"executed": False}
    result = _mapping(action.fields["result_json"])
    try:
        if kind == "discover_devices":
            from .driver_service import _discover_ups_devices_now
            discovered = _discover_ups_devices_now(ctx, parse_discover_payload(data))
            result = {**result, **discovered}
        else:
            from .device_service import _refresh_ups_capabilities_now
            capability = _refresh_ups_capabilities_now(ctx, actor_user_id=int(action.fields["actor_user_id"]), ups_id=str(action.fields["ups_id"]))
            if capability.get("pending_request_id"):
                result = {**result, "pending_request_ids": [capability["pending_request_id"]], "previous_capability_version": capability["previous_capability_version"]}
            else:
                result["capabilities"] = capability
        if result.get("pending_request_ids"):
            action = _save(ctx, action, state="running", result=result)
            _poll_later(ctx, action)
        else:
            failed = bool(result.get("errors"))
            action = _save(ctx, action, state="failed" if failed else "succeeded", result=result, error="discovery_failed" if failed else "")
    except Exception:
        action = _save(ctx, action, state="failed", result={}, error="operation_failed")
    return _public(action)


def discover_worker(ctx, payload):
    return _execute(ctx, payload, "discover_devices")


def refresh_capabilities_worker(ctx, payload):
    return _execute(ctx, payload, "refresh_capabilities")
