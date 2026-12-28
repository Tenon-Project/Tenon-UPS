"""UPS 健康域 HTTP 路由：健康评估、电池档案、维护事项与自检管理。

所有路由仅做参数校验、权限声明与领域服务转发，业务逻辑位于
health_service 与 testing_service。
"""
from __future__ import annotations

from src.plugin_sdk import PluginContext
from src.plugin_sdk.request import RequestLoadQuery
from src.plugin_sdk.response import api_error, api_success

from .constants import (
    PERM_CONTROL, PERM_OPERATE, PERM_VIEW, AUDIT_BATTERY_RECORD_CHANGE,
    AUDIT_MAINTENANCE_CHANGE, AUDIT_TEST_RUN, AUDIT_TEST_SCHEDULE_UPDATE,
)
from .plugin_app import plugin
from .routes import _actor_user_id, _handle_domain_error, _idempotency_key_from_request, _load_json_safe
from .serializers import (
    StartTestInput, ValidationInputError, parse_create_battery_record_payload, parse_delete_version,
    parse_create_maintenance_payload, parse_list_maintenance_query, parse_list_tests_query,
    parse_start_test_payload, parse_test_precheck_query, parse_update_battery_record_payload,
    parse_update_maintenance_payload, parse_upsert_test_schedule_payload, validate_run_id_param,
    validate_ups_id_param,
)
from .services.device_service import UpsConflictError, UpsNotFoundError
from .services.health_service import (
    create_battery_record, create_maintenance_item, evaluate_ups_health, list_battery_records,
    list_maintenance_items, update_battery_record, update_maintenance_item, delete_battery_record, delete_maintenance_item,
)
from .services.testing_service import (
    UpsTestError, evaluate_test_precheck, get_test_schedule, list_test_runs, save_test_schedule, start_test,
)


@plugin.audit_action(AUDIT_BATTERY_RECORD_CHANGE, description="变更 UPS 电池档案")
def _audit_battery_record() -> None:
    """声明电池档案变更类审计动作，具体审计记录由审计框架落盘。"""
    return None


@plugin.audit_action(AUDIT_MAINTENANCE_CHANGE, description="变更 UPS 维护事项")
def _audit_maintenance() -> None:
    """声明维护事项变更类审计动作，具体审计记录由审计框架落盘。"""
    return None


@plugin.audit_action(AUDIT_TEST_RUN, description="执行 UPS 设备自检")
def _audit_test_run() -> None:
    """声明设备自检类审计动作，具体审计记录由审计框架落盘。"""
    return None


@plugin.audit_action(AUDIT_TEST_SCHEDULE_UPDATE, description="变更 UPS 自检计划")
def _audit_test_schedule() -> None:
    """声明自检计划变更类审计动作，具体审计记录由审计框架落盘。"""
    return None


@plugin.route("devices/<str:ups_id>/health", methods=["GET"], required_permission=PERM_VIEW)
def route_health(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """查询指定 UPS 的当前健康评估结果。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含健康评估结果的成功响应，或统一格式的错误响应。
    """
    try:
        result = evaluate_ups_health(ctx, validate_ups_id_param(ups_id), sync_device=False)
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/batteries", methods=["GET"], required_permission=PERM_VIEW)
def route_batteries(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """列出指定 UPS 的电池更换档案记录。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含电池档案列表的成功响应，或统一格式的错误响应。
    """
    try:
        result = list_battery_records(ctx, validate_ups_id_param(ups_id))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/batteries", methods=["POST"], required_permission=PERM_OPERATE)
def route_battery_create(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """为指定 UPS 新建电池档案记录，支持幂等键去重。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含 JSON 请求体与幂等键头。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        新建成功返回 201 与记录详情；幂等命中返回 200；
        校验或权限失败返回统一格式错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        clean_id = validate_ups_id_param(ups_id)
        result, created = create_battery_record(ctx, actor_user_id=actor, ups_id=clean_id, data=parse_create_battery_record_payload(raw), idempotency_key=_idempotency_key_from_request(request, "battery", actor, clean_id, raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result, http_status=201 if created else 200)


@plugin.route("batteries/<str:record_id>", methods=["PUT"], required_permission=PERM_OPERATE)
def route_battery_update(ctx: PluginContext, request: object, record_id: str, **_kwargs: object) -> object:
    """更新指定电池档案记录。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含 JSON 请求体。
        record_id: 电池档案记录标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        更新成功后的记录详情，或统一格式的错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        result = update_battery_record(ctx, actor_user_id=actor, record_id=validate_run_id_param(record_id), data=parse_update_battery_record_payload(raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/maintenance", methods=["GET"], required_permission=PERM_VIEW)
def route_maintenance(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """按查询条件列出指定 UPS 的维护事项。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含分页与筛选查询参数。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含维护事项列表的成功响应，或统一格式的错误响应。
    """
    try:
        result = list_maintenance_items(ctx, validate_ups_id_param(ups_id), parse_list_maintenance_query(RequestLoadQuery(request)))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("batteries/<str:record_id>", methods=["DELETE"], required_permission=PERM_OPERATE)
def route_battery_delete(ctx: PluginContext, request: object, record_id: str, **_kwargs: object) -> object:
    """删除指定电池档案记录，需携带期望版本号以防并发覆盖。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含期望版本号。
        record_id: 电池档案记录标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        删除成功的空数据响应，或统一格式的错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        delete_battery_record(ctx, actor_user_id=actor, record_id=validate_run_id_param(record_id), expected_version=parse_delete_version(raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data={})


@plugin.route("maintenance/<str:item_id>", methods=["DELETE"], required_permission=PERM_OPERATE)
def route_maintenance_delete(ctx: PluginContext, request: object, item_id: str, **_kwargs: object) -> object:
    """删除指定维护事项，需携带期望版本号以防并发覆盖。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含期望版本号。
        item_id: 维护事项标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        删除成功的空数据响应，或统一格式的错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        delete_maintenance_item(ctx, actor_user_id=actor, item_id=validate_run_id_param(item_id), expected_version=parse_delete_version(raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data={})


@plugin.route("devices/<str:ups_id>/maintenance", methods=["POST"], required_permission=PERM_OPERATE)
def route_maintenance_create(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """为指定 UPS 新建维护事项，支持幂等键去重。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含 JSON 请求体与幂等键头。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        新建成功返回 201 与事项详情；幂等命中返回 200；
        校验或权限失败返回统一格式错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        clean_id = validate_ups_id_param(ups_id)
        result, created = create_maintenance_item(ctx, actor_user_id=actor, ups_id=clean_id, data=parse_create_maintenance_payload(raw), idempotency_key=_idempotency_key_from_request(request, "maintenance", actor, clean_id, raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result, http_status=201 if created else 200)


@plugin.route("maintenance/<str:item_id>", methods=["PUT"], required_permission=PERM_OPERATE)
def route_maintenance_update(ctx: PluginContext, request: object, item_id: str, **_kwargs: object) -> object:
    """更新指定维护事项。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含 JSON 请求体。
        item_id: 维护事项标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        更新成功后的事项详情，或统一格式的错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        result = update_maintenance_item(ctx, actor_user_id=actor, item_id=validate_run_id_param(item_id), data=parse_update_maintenance_payload(raw))
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/tests/precheck", methods=["GET"], required_permission=PERM_CONTROL)
def route_test_precheck(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """执行自检前置检查，评估当前是否满足启动自检的条件。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含自检类型与阈值查询参数。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含前置检查结论的成功响应，或统一格式的错误响应。
    """
    try:
        query = parse_test_precheck_query(RequestLoadQuery(request))
        result = evaluate_test_precheck(ctx, validate_ups_id_param(ups_id), StartTestInput(test_type=query.test_type, confirm_single_path=query.confirm_single_path, min_battery_charge=query.min_battery_charge, max_ups_load=query.max_ups_load))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/tests", methods=["GET"], required_permission=PERM_VIEW)
def route_tests(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """列出指定 UPS 的历史自检运行记录。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含分页与筛选查询参数。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含自检记录列表的成功响应，或统一格式的错误响应。
    """
    try:
        result = list_test_runs(ctx, validate_ups_id_param(ups_id), parse_list_tests_query(RequestLoadQuery(request)))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/tests", methods=["POST"], required_permission=PERM_CONTROL)
def route_test_start(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """异步启动一次 UPS 设备自检，返回 202 受理响应。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含自检参数与幂等键头。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        受理成功返回 202 与运行标识；自检条件不满足返回对应错误码；
        其他校验或权限失败返回统一格式错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        clean_id = validate_ups_id_param(ups_id)
        result = start_test(ctx, clean_id, parse_start_test_payload(raw), actor_user_id=actor, idempotency_key=_idempotency_key_from_request(request, "test", actor, clean_id, raw))
    except UpsTestError as exc:
        return api_error(message=str(exc), code=exc.code, http_status=exc.status)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result, http_status=202)


@plugin.route("devices/<str:ups_id>/test-schedule", methods=["GET"], required_permission=PERM_VIEW)
def route_test_schedule(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """查询指定 UPS 的自检计划配置。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        包含自检计划的成功响应，或统一格式的错误响应。
    """
    try:
        result = get_test_schedule(ctx, validate_ups_id_param(ups_id))
    except (ValidationInputError, UpsNotFoundError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)


@plugin.route("devices/<str:ups_id>/test-schedule", methods=["PUT"], required_permission=PERM_CONTROL)
def route_test_schedule_update(ctx: PluginContext, request: object, ups_id: str, **_kwargs: object) -> object:
    """保存（新增或覆盖）指定 UPS 的自检计划配置。

    Args:
        ctx: 插件请求上下文。
        request: 原始 HTTP 请求对象，含 JSON 请求体。
        ups_id: UPS 设备标识。
        _kwargs: 路由框架透传的多余关键字参数。

    Returns:
        保存成功后的自检计划详情，或统一格式的错误响应。
    """
    actor = _actor_user_id(ctx)
    if actor is None:
        return api_error(message="当前用户身份不可用", code="PERMISSION_DENIED", http_status=403)
    raw, error = _load_json_safe(request)
    if error is not None:
        return error
    try:
        result = save_test_schedule(ctx, validate_ups_id_param(ups_id), parse_upsert_test_schedule_payload(raw), actor_user_id=actor)
    except (ValidationInputError, UpsNotFoundError, UpsConflictError) as exc:
        return _handle_domain_error(exc)
    return api_success(data=result)
