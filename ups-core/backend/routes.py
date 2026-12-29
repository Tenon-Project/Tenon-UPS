"""UPS Core HTTP API 路由、审计动作与前端组件声明。"""
from __future__ import annotations

from collections.abc import Mapping
import hashlib

from src.plugin_sdk import PluginContext
from src.plugin_sdk.request import RequestLoadJson, RequestLoadQuery
from src.plugin_sdk.response import api_error, api_success, i18n_text

from .constants import (
    AUDIT_NODE_REQ_UPDATE,
    AUDIT_POLICY_CHANGE,
    AUDIT_POWER_FEED_CHANGE,
    AUDIT_PROTECTION_CANCEL,
    AUDIT_PROTECTION_RUN,
    AUDIT_UPS_CAPABILITY_REFRESH,
    AUDIT_UPS_CREATE,
    AUDIT_UPS_DELETE,
    AUDIT_UPS_EVENT_ACK,
    AUDIT_UPS_INSTCMD,
    AUDIT_UPS_UPDATE,
    PERM_CONTROL,
    PERM_OPERATE,
    PERM_POLICY,
    PERM_VIEW,
)
from .contracts.vendor_port import VendorIdentity
from .plugin_app import plugin
from .services.recovery_service import list_recovery, retry_recovery
from .serializers import (
    ValidationInputError,
    parse_ack_event_payload,
    parse_cancel_run_payload,
    parse_create_policy_payload,
    parse_create_power_feed_payload,
    parse_create_ups_payload,
    parse_delete_ups_payload,
    parse_delete_version,
    parse_discover_payload,
    parse_instcmd_payload,
    parse_list_events_query,
    parse_list_policies_query,
    parse_list_runs_query,
    parse_list_ups_query,
    parse_trend_query,
    parse_update_policy_payload,
    parse_update_power_feed_payload,
    parse_update_ups_payload,
    parse_upsert_node_requirement_payload,
    parse_vendor_match_payload,
    validate_discovery_request_id_param,
    validate_event_id_param,
    validate_feed_id_param,
    validate_node_uuid_param,
    validate_policy_id_param,
    validate_run_id_param,
    validate_ups_id_param,
)
from .services.device_service import (
    UpsActionNotSupportedError,
    UpsConflictError,
    UpsNotFoundError,
    acknowledge_ups_event,
    compute_global_summary,
    create_ups_device,
    delete_ups_device,
    execute_ups_instcmd,
    get_ups_detail,
    list_ups_devices,
    list_ups_events,
    list_visible_nodes,
    refresh_ups_capabilities,
    update_ups_device,
)
from .services.driver_service import discover_ups_devices, get_discovery_result, list_drivers
from .services.policy_engine import (
    cancel_protection_run,
    create_policy,
    delete_policy,
    list_policies,
    list_protection_runs,
    update_policy,
)
from .services.telemetry_service import open_status_stream_ticket, query_ups_trends
from .services.topology_service import (
    create_power_feed,
    delete_power_feed,
    get_topology,
    update_power_feed,
    upsert_node_requirement,
)
from .services.vendor_service import (
    list_vendor_profiles,
    match_vendor_identity,
    pick_driver_template,
    serialize_vendor_profile,
)


@plugin.route("recovery", methods=["GET"], required_permission=PERM_VIEW)
def route_recovery(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """列出当前进行中的节点上电恢复动作。"""
    return api_success(data=list_recovery(ctx))


@plugin.audit_action("ups_core.recovery", description="节点上电恢复")
def _audit_recovery() -> None:
    """声明「节点上电恢复」审计动作（由恢复服务落审计）。"""
    return None


@plugin.route("recovery/<str:action_id>/retry", methods=["POST"], required_permission=PERM_POLICY)
def route_recovery_retry(ctx: PluginContext, request: object, action_id: str, **_kwargs: object) -> object:
    """按版本号 CAS 重试一次失败的节点上电恢复动作。

    Args:
        ctx: 插件上下文。
        request: HTTP 请求对象，需携带 JSON 版本号。
        action_id: 恢复动作 ID。

    Returns:
        统一 API 响应；重试成功时携带最新恢复状态。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        version = parse_delete_version(raw)
        if version is None:
            raise ValidationInputError("重试必须携带版本号")
        result = retry_recovery(ctx, validate_run_id_param(action_id), version, actor)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


def _actor_user_id(ctx: PluginContext) -> int | None:
    """读取当前登录用户 ID；无法识别身份时返回 None。"""
    try:
        profile = ctx.users.get_current_profile()
        return int(profile.user_id)
    except Exception:
        return None


def _idempotency_key_from_request(request: object, *parts: object) -> str:
    """推导幂等键：优先取 Idempotency-Key 请求头，否则对操作要素做 SHA-256 摘要。

    Args:
        request: HTTP 请求对象。
        *parts: 参与摘要的操作要素（操作名、用户、资源等）。

    Returns:
        最长 128 字符的幂等键字符串。
    """
    try:
        headers = request.headers
    except AttributeError:
        headers = {}
    if isinstance(headers, Mapping):
        supplied = str(headers.get("Idempotency-Key") or headers.get("idempotency-key") or "").strip()
        if supplied:
            return supplied[:128]
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _request_has_body(request: object) -> bool:
    """判断请求是否携带非空 body。"""
    try:
        return bool(request.body)
    except AttributeError:
        return False


def _load_json_safe(request: object) -> tuple[object | None, object | None]:
    """安全解析请求 JSON body。

    Returns:
        二元组 `(解析结果, None)` 或 `(None, 400 错误响应)`。
    """
    try:
        return (RequestLoadJson(request), None)
    except Exception as exc:
        return (
            None,
            api_error(
                message=i18n_text("api.plugin.ups_core.invalidJson", fallback=f"JSON 解析失败: {exc}"),
                code="INVALID_JSON",
                http_status=400,
            ),
        )


def _handle_domain_error(exc: Exception) -> object:
    """把 UPS 领域异常统一映射为 API 错误响应。

    Args:
        exc: 捕获到的领域异常。

    Returns:
        对应语义的 4xx 错误响应。

    Raises:
        Exception: 未识别的异常原样抛出。
    """
    if isinstance(exc, ValidationInputError):
        return api_error(
            message=str(exc),
            code="VALIDATION_ERROR",
            errors=exc.field_errors,
            http_status=400,
        )
    if isinstance(exc, UpsNotFoundError):
        return api_error(
            message=i18n_text("api.plugin.ups_core.notFound", fallback=str(exc)),
            code="NOT_FOUND",
            http_status=404,
        )
    if isinstance(exc, UpsConflictError):
        return api_error(
            message=i18n_text("api.plugin.ups_core.versionConflict", fallback=str(exc)),
            code="VERSION_CONFLICT",
            http_status=409,
        )
    if isinstance(exc, UpsActionNotSupportedError):
        return api_error(
            message=str(exc),
            code="ACTION_NOT_SUPPORTED",
            http_status=400,
        )
    raise exc


@plugin.audit_action(AUDIT_UPS_CREATE, description="添加 UPS 设备与接入配置")
def _audit_ups_create() -> None:
    """声明「添加 UPS 设备」审计动作。"""
    return None


@plugin.audit_action(AUDIT_UPS_UPDATE, description="更新 UPS 设备或接入配置")
def _audit_ups_update() -> None:
    """声明「更新 UPS 设备」审计动作。"""
    return None


@plugin.audit_action(AUDIT_UPS_DELETE, description="删除 UPS 设备")
def _audit_ups_delete() -> None:
    """声明「删除 UPS 设备」审计动作。"""
    return None


@plugin.audit_action(AUDIT_UPS_CAPABILITY_REFRESH, description="刷新 UPS 设备能力集合")
def _audit_ups_capability_refresh() -> None:
    """声明「刷新 UPS 能力集合」审计动作。"""
    return None


@plugin.audit_action(AUDIT_UPS_INSTCMD, description="执行 UPS 瞬间控制指令")
def _audit_ups_instcmd() -> None:
    """声明「执行 UPS 控制指令」审计动作。"""
    return None


@plugin.audit_action(AUDIT_UPS_EVENT_ACK, description="确认 UPS 告警事件")
def _audit_ups_event_ack() -> None:
    """声明「确认 UPS 告警事件」审计动作。"""
    return None


@plugin.audit_action(AUDIT_POWER_FEED_CHANGE, description="变更 UPS 供电拓扑连接")
def _audit_power_feed_change() -> None:
    """声明「变更供电拓扑连接」审计动作。"""
    return None


@plugin.audit_action(AUDIT_NODE_REQ_UPDATE, description="更新节点电源需求与依赖拓扑")
def _audit_node_req_update() -> None:
    """声明「更新节点电源需求」审计动作。"""
    return None


@plugin.audit_action(AUDIT_POLICY_CHANGE, description="变更 UPS 保护联动策略")
def _audit_policy_change() -> None:
    """声明「变更保护联动策略」审计动作。"""
    return None


@plugin.audit_action(AUDIT_PROTECTION_RUN, description="触发 UPS 自动保护策略运行")
def _audit_protection_run() -> None:
    """声明「触发保护策略运行」审计动作。"""
    return None


@plugin.audit_action(AUDIT_PROTECTION_CANCEL, description="取消待执行的 UPS 保护动作")
def _audit_protection_cancel() -> None:
    """声明「取消保护动作」审计动作。"""
    return None


@plugin.frontend_component(
    "page",
    name="UpsPage",
    entry="UpsPage.vue",
    route="/plugins/ups-core/page",
    menu_title="UPS 电源",
    menu_title_key="plugin.ups-core.menu.title",
    menu_section="operations",
    menu_icon="mdi-battery-charging-high",
    menu_order=35,
    required_permission=PERM_VIEW,
    props={"apiBase": "/api/plugins/ups-core"},
)
def ups_management_page() -> None:
    """注册 UPS 管理单页入口。"""
    return None


@plugin.frontend_component(
    "dashboard",
    name="UpsDashboardWidget",
    entry="UpsDashboardWidget.vue",
    title="UPS 电源健康",
    icon="mdi-battery-alert-variant-outline",
    required_permission=PERM_VIEW,
    dashboard={
        "description": "展示异常、电池供电及通信告警中的 UPS 设备摘要",
        "color": "warning",
        "default_size": "medium",
        "min_size": "small",
        "allowed_sizes": ["small", "medium", "large", "wide"],
        "defaultW": 6,
        "defaultH": 4,
        "minW": 4,
        "minH": 3,
        "maxW": 12,
        "maxH": 8,
        "order": 35,
    },
    props={"apiBase": "/api/plugins/ups-core"},
)
def ups_dashboard_widget() -> None:
    """注册异常 UPS 仪表盘小组件。"""
    return None


@plugin.route("summary", methods=["GET"], required_permission=PERM_VIEW)
def route_summary(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """获取 UPS 全局汇总 KPI、已注册驱动与厂商数量。"""
    summary = compute_global_summary(ctx)
    summary["driverCount"] = len(list_drivers(ctx))
    summary["vendorCount"] = len(list_vendor_profiles(ctx))
    return api_success(data=summary)


@plugin.route("devices", methods=["GET"], required_permission=PERM_VIEW)
def route_devices_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """分页查询 UPS 设备列表。"""
    try:
        raw_query = RequestLoadQuery(request)
        filters = parse_list_ups_query(raw_query)
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=list_ups_devices(ctx, filters))


@plugin.route("devices", methods=["POST"], required_permission=PERM_OPERATE)
def route_devices_create(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """手动添加 UPS 设备与接入配置（支持 Idempotency-Key 幂等）。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        data = parse_create_ups_payload(raw_body)
        raw_idem = raw_body.get("idempotency_key") if isinstance(raw_body, dict) else None
        idem_key = (
            str(raw_idem).strip()[:128]
            if raw_idem
            else _idempotency_key_from_request(
                request,
                "ups_create",
                actor_id,
                data.name,
                data.connection.driver,
                data.connection.port,
            )
        )
        detail, created = create_ups_device(
            ctx,
            actor_user_id=actor_id,
            data=data,
            idempotency_key=idem_key,
        )
    except (ValidationInputError, UpsNotFoundError, UpsConflictError, UpsActionNotSupportedError) as exc:
        return _handle_domain_error(exc)
    return api_success(
        data=detail,
        message=i18n_text("api.plugin.ups_core.created", fallback="UPS 创建成功"),
        http_status=201 if created else 200,
    )


@plugin.route("devices/<str:ups_id>", methods=["GET"], required_permission=PERM_VIEW)
def route_device_detail(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """获取单台 UPS 详情（凭据永不返回）。"""
    try:
        clean_id = validate_ups_id_param(ups_id)
        detail = get_ups_detail(ctx, clean_id)
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=detail)


@plugin.route("devices/<str:ups_id>", methods=["PUT"], required_permission=PERM_OPERATE)
def route_device_update(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """更新 UPS 设备与接入配置（强制 version CAS 校验）。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        clean_id = validate_ups_id_param(ups_id)
        data = parse_update_ups_payload(raw_body)
        detail = update_ups_device(
            ctx,
            actor_user_id=actor_id,
            ups_id=clean_id,
            data=data,
        )
    except (ValidationInputError, UpsNotFoundError, UpsConflictError, UpsActionNotSupportedError) as exc:
        return _handle_domain_error(exc)
    return api_success(
        data=detail,
        message=i18n_text("api.plugin.ups_core.updated", fallback="UPS 更新成功"),
    )


@plugin.route("devices/<str:ups_id>", methods=["DELETE"], required_permission=PERM_OPERATE)
def route_device_delete(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """删除 UPS 设备及其附属连接/能力/事件记录与 Secret。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body: object = {}
    if _request_has_body(request):
        raw_body, err = _load_json_safe(request)
        if err is not None:
            return err
    try:
        clean_id = validate_ups_id_param(ups_id)
        expected_version = parse_delete_ups_payload(raw_body)
        delete_ups_device(
            ctx,
            actor_user_id=actor_id,
            ups_id=clean_id,
            expected_version=expected_version,
        )
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(message=i18n_text("api.plugin.ups_core.deleted", fallback="UPS 已删除"))


@plugin.route("devices/<str:ups_id>/refresh-capabilities", methods=["POST"], required_permission=PERM_OPERATE)
def route_device_refresh_capabilities(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """向驱动插件触发 UPS 能力重新探测。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    try:
        clean_id = validate_ups_id_param(ups_id)
        cap = refresh_ups_capabilities(ctx, actor_user_id=actor_id, ups_id=clean_id)
    except (ValidationInputError, UpsNotFoundError, UpsActionNotSupportedError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=cap)


@plugin.route("devices/<str:ups_id>/commands", methods=["POST"], required_permission=PERM_CONTROL)
def route_device_instcmd(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """执行 UPS 能力集内的瞬间控制指令（需要高危 control 权限）。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        clean_id = validate_ups_id_param(ups_id)
        cmd_input = parse_instcmd_payload(raw_body)
        raw_idem = raw_body.get("idempotency_key") if isinstance(raw_body, dict) else None
        idem_key = (
            str(raw_idem).strip()[:128]
            if raw_idem
            else _idempotency_key_from_request(request, "instcmd", actor_id, clean_id, cmd_input.command)
        )
        from .services.command_service import request_command
        res = request_command(
            ctx,
            actor_user_id=actor_id,
            ups_id=clean_id,
            command=cmd_input,
            idempotency_key=idem_key,
        )
    except (ValidationInputError, UpsNotFoundError, UpsActionNotSupportedError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=res)


@plugin.route("devices/<str:ups_id>/commands", methods=["GET"], required_permission=PERM_CONTROL)
def route_device_commands(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """分页列出单台 UPS 最近的手动控制指令执行记录。

    Args:
        ctx: 插件上下文。
        request: HTTP 请求对象，不允许携带额外查询参数。
        ups_id: UPS 设备 ID。

    Returns:
        统一 API 响应，含记录列表与总数。
    """
    from src.plugin_sdk.data import DataFilter, DataQuery, DataSort
    try:
        clean_id = validate_ups_id_param(ups_id)
        get_ups_detail(ctx, clean_id)
        if RequestLoadQuery(request):
            raise ValidationInputError("控制记录查询不支持额外参数")
        result = ctx.data.repository("ActionExecution").list(DataQuery(filters=(DataFilter("ups_id", "eq", clean_id), DataFilter("action_kind", "eq", "manual_command")), ordering=(DataSort("created_at", "desc"),), page_size=20))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data={"items": [{"id": str(row.key.id), "command": row.fields["payload_json"]["command"], "state": row.fields["state"], "error_message": row.fields.get("error_message", "")} for row in result.records], "total": result.total})


@plugin.route("devices/<str:ups_id>/trends", methods=["GET"], required_permission=PERM_VIEW)
def route_device_trends(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """查询单台 UPS 在最近 N 小时内的时序趋势曲线。"""
    try:
        clean_id = validate_ups_id_param(ups_id)
        hours = parse_trend_query(RequestLoadQuery(request))
        get_ups_detail(ctx, clean_id)
        trends = query_ups_trends(ctx, clean_id, hours=hours)
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=trends)


@plugin.route("events", methods=["GET"], required_permission=PERM_VIEW)
def route_events_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """分页查询 UPS 事件列表。"""
    try:
        filters = parse_list_events_query(RequestLoadQuery(request))
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=list_ups_events(ctx, filters))


@plugin.route("events/<str:event_id>/ack", methods=["POST"], required_permission=PERM_OPERATE)
def route_event_ack(ctx: PluginContext, request: object, event_id: str, **_kwargs: object) -> object:
    """确认 UPS 事件告警。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body: object = {}
    if _request_has_body(request):
        raw_body, err = _load_json_safe(request)
        if err is not None:
            return err
    try:
        clean_id = validate_event_id_param(event_id)
        expected_version = parse_ack_event_payload(raw_body)
        evt = acknowledge_ups_event(
            ctx,
            actor_user_id=actor_id,
            event_id=clean_id,
            expected_version=expected_version,
        )
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=evt)


@plugin.route("vendors", methods=["GET"], required_permission=PERM_VIEW)
def route_vendors_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """列出已启用的 UPS 厂商画像及参数模板。"""
    profiles = [serialize_vendor_profile(spec) for spec in list_vendor_profiles(ctx, refresh=True)]
    return api_success(data={"items": profiles, "total": len(profiles)})


@plugin.route("vendors/match", methods=["POST"], required_permission=PERM_VIEW)
def route_vendors_match(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """按硬件 VID/PID、MFR/Model 或 SNMP sysObjectID 匹配推荐厂商与驱动模板。"""
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        query = parse_vendor_match_payload(raw_body)
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    matched = match_vendor_identity(
        VendorIdentity(
            usb_vid=query.usb_vid,
            usb_pid=query.usb_pid,
            device_mfr=query.device_mfr,
            device_model=query.device_model,
            sys_object_id=query.sys_object_id,
            bus_type=query.bus_type,
        ),
        ctx=ctx,
    )
    if not matched.matched or matched.profile is None:
        return api_success(data={"matched": False, "result": None})
    tpl = pick_driver_template(matched.profile, query.bus_type)
    return api_success(
        data={
            "matched": True,
            "result": {
                "vendorId": matched.profile.vendor_id,
                "pluginId": matched.profile.plugin_id,
                "displayName": matched.profile.display_name_zh or matched.profile.display_name,
                "score": matched.score,
                "matchReason": matched.match_reason,
                "quirks": list(matched.profile.quirks),
                "recommendedTemplate": tpl.to_payload() if tpl is not None else None,
            },
        }
    )


@plugin.route("drivers", methods=["GET"], required_permission=PERM_VIEW)
def route_drivers_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """列出已注册的 UPS 驱动能力。"""
    drivers = [d.to_payload() for d in list_drivers(ctx)]
    return api_success(data={"items": drivers, "total": len(drivers)})


@plugin.route("discover", methods=["POST"], required_permission=PERM_OPERATE)
def route_discover(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """触发已注册驱动对宿主机、指定节点或网络 SNMP 网段的 UPS 设备扫描。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        query = parse_discover_payload(raw_body)
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=discover_ups_devices(ctx, query, actor_user_id=actor_id))


@plugin.route("discover/<str:request_id>", methods=["GET"], required_permission=PERM_VIEW)
def route_discover_status(ctx: PluginContext, request: object, request_id: str, **_kwargs: object) -> object:
    """查询异步发现请求的最新状态与扫描结果。"""
    try:
        clean_id = validate_discovery_request_id_param(request_id)
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=get_discovery_result(ctx, clean_id))


@plugin.route("nodes", methods=["GET"], required_permission=PERM_VIEW)
def route_nodes_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """列出当前用户可见的节点摘要，用于接入点及关联供电节点选择。"""
    nodes = list_visible_nodes(ctx)
    return api_success(data={"items": nodes, "total": len(nodes)})


@plugin.route("streams/status/ticket", methods=["POST", "GET"], required_permission=PERM_VIEW)
def route_stream_ticket(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """签发 UPS SSE 实时状态订阅票据。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    ticket = open_status_stream_ticket(ctx, actor_id)
    return api_success(data=ticket)


# ===== 供电拓扑、节点电源需求与冗余策略路由 =====


@plugin.route("topology", methods=["GET"], required_permission=PERM_VIEW)
def route_topology_get(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """获取完整 UPS-节点供电拓扑与实时冗余状态。"""
    return api_success(data=get_topology(ctx))


@plugin.route("power-feeds", methods=["POST"], required_permission=PERM_POLICY)
def route_power_feeds_create(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """创建供电拓扑边（PowerFeed）。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        data = parse_create_power_feed_payload(raw_body)
        raw_idem = raw_body.get("idempotency_key") if isinstance(raw_body, dict) else None
        idem_key = (
            str(raw_idem).strip()[:128]
            if raw_idem
            else _idempotency_key_from_request(
                request,
                "power_feed",
                actor_id,
                data.ups_id,
                data.node_uuid,
                data.psu_slot,
            )
        )
        feed, created = create_power_feed(
            ctx,
            actor_user_id=actor_id,
            data=data,
            idempotency_key=idem_key,
        )
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=feed, http_status=201 if created else 200)


@plugin.route("power-feeds/<str:feed_id>", methods=["PATCH"], required_permission=PERM_POLICY)
def route_power_feeds_update(ctx: PluginContext, request: object, feed_id: str, **_kwargs: object) -> object:
    """CAS 更新供电拓扑边（PowerFeed）。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        clean_id = validate_feed_id_param(feed_id)
        data = parse_update_power_feed_payload(raw_body)
        feed = update_power_feed(ctx, actor_user_id=actor_id, feed_id=clean_id, data=data)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=feed)


@plugin.route("power-feeds/<str:feed_id>", methods=["DELETE"], required_permission=PERM_POLICY)
def route_power_feeds_delete(ctx: PluginContext, request: object, feed_id: str, **_kwargs: object) -> object:
    """删除供电拓扑边（PowerFeed），支持 query/body version 校验。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body: object = {}
    if _request_has_body(request):
        raw_body, err = _load_json_safe(request)
        if err is not None:
            return err
    try:
        clean_id = validate_feed_id_param(feed_id)
        raw_query = RequestLoadQuery(request)
        expected_version = parse_delete_version(raw_body, raw_query)
        delete_power_feed(ctx, actor_user_id=actor_id, feed_id=clean_id, expected_version=expected_version)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(message="供电连接已删除")


@plugin.route("node-requirements/<str:node_uuid>", methods=["PUT"], required_permission=PERM_POLICY)
def route_node_requirements_upsert(ctx: PluginContext, request: object, node_uuid: str, **_kwargs: object) -> object:
    """配置或更新节点电源需求与依赖 DAG。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        clean_node = validate_node_uuid_param(node_uuid)
        data = parse_upsert_node_requirement_payload(raw_body, target_node_uuid=clean_node)
        res = upsert_node_requirement(ctx, actor_user_id=actor_id, node_uuid=clean_node, data=data)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=res)


@plugin.route("policies", methods=["GET"], required_permission=PERM_VIEW)
def route_policies_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """查询保护策略与规则列表。"""
    try:
        filters = parse_list_policies_query(RequestLoadQuery(request))
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=list_policies(ctx, filters))


@plugin.route("policies", methods=["POST"], required_permission=PERM_POLICY)
def route_policies_create(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """原子创建保护策略及其规则列表。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        data = parse_create_policy_payload(raw_body)
        raw_idem = raw_body.get("idempotency_key") if isinstance(raw_body, dict) else None
        idem_key = (
            str(raw_idem).strip()[:128]
            if raw_idem
            else _idempotency_key_from_request(request, "policy_create", actor_id, data.name)
        )
        policy, created = create_policy(ctx, actor_user_id=actor_id, data=data, idempotency_key=idem_key)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=policy, http_status=201 if created else 200)


@plugin.route("policies/<str:policy_id>", methods=["PATCH"], required_permission=PERM_POLICY)
def route_policies_update(ctx: PluginContext, request: object, policy_id: str, **_kwargs: object) -> object:
    """CAS 更新保护策略及规则列表。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body, err = _load_json_safe(request)
    if err is not None:
        return err
    try:
        clean_id = validate_policy_id_param(policy_id)
        data = parse_update_policy_payload(raw_body)
        policy = update_policy(ctx, actor_user_id=actor_id, policy_id=clean_id, data=data)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=policy)


@plugin.route("policies/<str:policy_id>", methods=["DELETE"], required_permission=PERM_POLICY)
def route_policies_delete(ctx: PluginContext, request: object, policy_id: str, **_kwargs: object) -> object:
    """删除保护策略及关联规则。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body: object = {}
    if _request_has_body(request):
        raw_body, err = _load_json_safe(request)
        if err is not None:
            return err
    try:
        clean_id = validate_policy_id_param(policy_id)
        expected_version = parse_delete_version(raw_body, RequestLoadQuery(request))
        delete_policy(ctx, actor_user_id=actor_id, policy_id=clean_id, expected_version=expected_version)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(message="保护策略已删除")


@plugin.route("protection-runs", methods=["GET"], required_permission=PERM_VIEW)
def route_protection_runs_list(ctx: PluginContext, request: object, **_kwargs: object) -> object:
    """查询保护策略执行历史。"""
    try:
        filters = parse_list_runs_query(RequestLoadQuery(request))
    except ValidationInputError as exc:
        return _handle_domain_error(exc)
    return api_success(data=list_protection_runs(ctx, filters))


@plugin.route("protection-runs/<str:run_id>/cancel", methods=["POST"], required_permission=PERM_POLICY)
def route_protection_run_cancel(ctx: PluginContext, request: object, run_id: str, **_kwargs: object) -> object:
    """取消待执行的保护动作并通知节点 ups-guard。"""
    actor_id = _actor_user_id(ctx)
    if actor_id is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw_body: object = {}
    if _request_has_body(request):
        raw_body, err = _load_json_safe(request)
        if err is not None:
            return err
    try:
        clean_id = validate_run_id_param(run_id)
        reason = parse_cancel_run_payload(raw_body)
        run = cancel_protection_run(ctx, actor_user_id=actor_id, run_id=clean_id, reason=reason)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=run)
