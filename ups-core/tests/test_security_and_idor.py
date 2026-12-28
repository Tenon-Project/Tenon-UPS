"""ups-core 安全边界测试：RBAC、未知字段拒绝、凭据脱敏、CAS 并发冲突、幂等与 404。"""
from __future__ import annotations

import json
from uuid import uuid4

from src.plugin_sdk.data import DataFilter, DataQuery
from src.tests.plugin_modules import load_plugin_module

routes = load_plugin_module("ups-core", "routes")
plugin_app = load_plugin_module("ups-core", "plugin_app")
serializers = load_plugin_module("ups-core", "serializers")


def test_routes_declare_least_privilege_permissions() -> None:
    """校验各路由声明的权限符合最小授权：查询用 view，控制类操作单独用 control。"""
    declared = {
        (tuple(route_spec["methods"]), route_spec["path"]): route_spec.get("permission")
        for route_spec in plugin_app.plugin._hook_routes
    }
    assert declared[(("GET",), "devices")] == "plugin.ups-core.view"
    assert declared[(("POST",), "devices")] == "plugin.ups-core.operate"
    assert declared[(("PUT",), "devices/<str:ups_id>")] == "plugin.ups-core.operate"
    assert declared[(("DELETE",), "devices/<str:ups_id>")] == "plugin.ups-core.operate"
    assert declared[(("POST",), "devices/<str:ups_id>/commands")] == "plugin.ups-core.control"
    assert declared[(("POST",), "events/<str:event_id>/ack")] == "plugin.ups-core.operate"
    assert declared[(("POST",), "discover")] == "plugin.ups-core.operate"
    assert declared[(("GET",), "discover/<str:request_id>")] == "plugin.ups-core.view"


def test_unknown_fields_and_invalid_enums_rejected(ups_host) -> None:
    """校验未知字段、非法枚举、非法查询参数与畸形 JSON 均被 400 拒绝。"""
    host, ctx = ups_host

    bad_create = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={
                "name": "UPS-Bad",
                "unexpected_admin_flag": True,
                "connection": {"access_mode": "host", "driver": "usbhid-ups", "port": "auto"},
            },
        ),
    )
    assert bad_create["http_status"] == 400
    assert bad_create["code"] == "VALIDATION_ERROR"

    bad_enum = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={
                "name": "UPS-BadEnum",
                "connection": {"access_mode": "bluetooth", "driver": "usbhid-ups", "port": "auto"},
            },
        ),
    )
    assert bad_enum["http_status"] == 400

    bad_query = routes.route_devices_list(
        ctx,
        host.request("GET", "/devices", query={"__proto__": "evil"}),
    )
    assert bad_query["http_status"] == 400

    raw_bad_json = host.request("POST", "/devices", data=b"{not-valid-json")
    bad_json_res = routes.route_devices_create(ctx, raw_bad_json)
    assert bad_json_res["http_status"] == 400
    assert bad_json_res["code"] == "INVALID_JSON"


def test_snmp_and_nut_secrets_never_leak_to_db_audit_or_response(ups_host) -> None:
    """校验 SNMP 与 NUT 明文凭据不出现在响应、数据库、审计与事件中，且随删除清理。"""
    host, ctx = ups_host
    secret_community = "UltraSecretCommunity!99"
    secret_auth = "AuthPass#8877"
    secret_priv = "PrivPass#6655"

    res = routes.route_devices_create(
        ctx,
        host.request(
            "POST",
            "/devices",
            data={
                "name": "SNMP-UPS-01",
                "connection": {
                    "access_mode": "network",
                    "driver": "snmp-ups",
                    "port": "10.20.30.40",
                    "snmp_version": "v3",
                    "sec_level": "authPriv",
                    "sec_name": "upsmon",
                    "auth_protocol": "SHA",
                    "priv_protocol": "AES",
                    "community": secret_community,
                    "auth_password": secret_auth,
                    "priv_password": secret_priv,
                },
            },
            headers={"Idempotency-Key": "snmp-secret-test"},
        ),
    )
    assert res["http_status"] == 201
    ups_id = res["data"]["id"]

    # 1. API 创建与详情响应绝不含明文凭据
    serialized_res = json.dumps(res, ensure_ascii=False, default=str)
    detail_res = routes.route_device_detail(ctx, host.request("GET", f"/devices/{ups_id}"), ups_id=ups_id)
    serialized_detail = json.dumps(detail_res, ensure_ascii=False, default=str)
    for secret_val in (secret_community, secret_auth, secret_priv):
        assert secret_val not in serialized_res
        assert secret_val not in serialized_detail

    # 2. 数据库连接表绝不含明文凭据，仅存 secret_ref
    conn_rows = ctx.data.repository("UpsConnection").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),))).records
    assert len(conn_rows) == 1
    conn_fields_dump = json.dumps(dict(conn_rows[0].fields), ensure_ascii=False, default=str)
    for secret_val in (secret_community, secret_auth, secret_priv):
        assert secret_val not in conn_fields_dump
    assert str(conn_rows[0].fields["secret_ref"]).startswith("plugin-secret://ups-core/ups_conn/")

    # 3. 审计记录与领域事件绝不含明文凭据
    audit_dump = json.dumps(host.gateway.audit_records, ensure_ascii=False)
    events_dump = json.dumps(host.gateway.events, ensure_ascii=False)
    for secret_val in (secret_community, secret_auth, secret_priv):
        assert secret_val not in audit_dump
        assert secret_val not in events_dump

    # 4. Secret 确实已托管存入宿主 Secret 端口且可随删除清理
    assert len(host.gateway.secrets) == 1
    del_res = routes.route_device_delete(
        ctx,
        host.request("DELETE", f"/devices/{ups_id}", data={"version": 1}),
        ups_id=ups_id,
    )
    assert del_res["status"] == 1
    assert len(host.gateway.secrets) == 0


def test_idempotency_cas_conflict_and_consistent_404(ups_host) -> None:
    """校验幂等键复用返回同一资源、版本冲突返回 409，且各接口 404 结构一致。"""
    host, ctx = ups_host
    payload = {
        "name": "Idempotent-UPS",
        "connection": {"access_mode": "host", "driver": "usbhid-ups", "port": "auto"},
    }
    first = routes.route_devices_create(ctx, host.request("POST", "/devices", data=payload))
    second = routes.route_devices_create(ctx, host.request("POST", "/devices", data=payload))
    assert first["http_status"] == 201
    assert second["http_status"] == 200
    assert first["data"]["id"] == second["data"]["id"]

    ups_id = first["data"]["id"]
    conflict = routes.route_device_update(
        ctx,
        host.request("PUT", f"/devices/{ups_id}", data={"version": 99, "name": "Stale-Edit"}),
        ups_id=ups_id,
    )
    assert conflict["http_status"] == 409
    assert conflict["code"] == "VERSION_CONFLICT"

    missing_id = str(uuid4())
    for res in (
        routes.route_device_detail(ctx, host.request("GET", f"/devices/{missing_id}"), ups_id=missing_id),
        routes.route_device_update(ctx, host.request("PUT", f"/devices/{missing_id}", data={"version": 1, "name": "X"}), ups_id=missing_id),
        routes.route_device_delete(ctx, host.request("DELETE", f"/devices/{missing_id}"), ups_id=missing_id),
        routes.route_device_trends(ctx, host.request("GET", f"/devices/{missing_id}/trends"), ups_id=missing_id),
    ):
        assert res["http_status"] == 404
        assert res["code"] == "NOT_FOUND"


def test_discover_validation_boundaries_and_report_unknown_fields_rejected(ups_host) -> None:
    """校验发现接口的参数边界，以及驱动上报载荷的未知字段被拒绝。"""
    host, ctx = ups_host
    hooks = load_plugin_module("ups-core", "hooks")

    bad_cases = [
        {"access_mode": "host", "unexpected": True},
        {"access_mode": "bluetooth"},
        {"access_mode": "node"},
        {"access_mode": "network", "scan_targets": "192.168.1.0/24"},
        {"access_mode": "network", "scan_targets": ["192.168.1.1\nrm -rf"]},
        {"access_mode": "network", "scan_targets": [""]},
        {"access_mode": "network", "scan_targets": [f"10.0.0.{i}" for i in range(33)]},
        {"access_mode": "network", "timeout_seconds": 0},
        {"access_mode": "network", "timeout_seconds": 61},
        {"access_mode": "network", "timeout_seconds": True},
    ]
    for payload in bad_cases:
        res = routes.route_discover(ctx, host.request("POST", "/discover", data=payload))
        assert res["http_status"] == 400, f"预期拒绝载荷: {payload}"
        assert res["code"] == "VALIDATION_ERROR"

    bad_req_id = routes.route_discover_status(ctx, host.request("GET", "/discover/bad/id"), request_id="../bad")
    assert bad_req_id["http_status"] == 400
    assert bad_req_id["code"] == "VALIDATION_ERROR"

    import pytest

    with pytest.raises(ValueError, match="未声明字段"):
        hooks.api_driver_report_discovery(None,
            {
                "request_id": "req-1",
                "driver_kind": "nut",
                "node_uuid": "node-1",
                "ok": True,
                "devices": [],
                "extra_evil": 1,
            }
        )
