"""UPS 联动保护策略 CRUD、执行状态机、市电恢复去抖取消与签名快照下发引擎。"""
from __future__ import annotations

from .hook_service import invoke_hook

from .repository_service import read_all

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets
import time
from uuid import NAMESPACE_URL, uuid4, uuid5

from src.plugin_sdk import PluginContext, SecretResolveResult
from src.plugin_sdk.data import (
    CreateRecord,
    DataFilter,
    DataQuery,
    DataSort,
    RecordDTO,
    RecordKey,
    UpdateRecord,
)
from src.plugin_sdk.host_process import HostManagedProcessExecRequest
from src.plugin_sdk.errors import PluginConflictError, PluginNotFoundError
from src.plugin_sdk.services.business_approval import BusinessApprovalRequest
from src.plugin_sdk.system.node_maintenance import BackgroundMaintenanceRequest
from src.plugin_sdk.logger import Log

from ..constants import (
    VALIDITY_SWEEP_TASK_TYPE,
    AUDIT_POLICY_CHANGE,
    AUDIT_PROTECTION_CANCEL,
    AUDIT_PROTECTION_RUN,
    DEFAULT_RECOVERY_DEBOUNCE_SECONDS,
    EVENT_POLICY_SYNCED,
    EVENT_PROTECTION_CANCELLED,
    EVENT_PROTECTION_COMPLETED,
    EVENT_PROTECTION_STOP_TASKS,
    EVENT_PROTECTION_TRIGGERED,
    HOOK_DRIVER_CANCEL_PROTECTION,
    HOOK_DRIVER_SHUTDOWN_NODE,
    HOOK_DRIVER_STOP_VMS,
    HOOK_DRIVER_SYNC_POLICY,
    HOOK_WHITELIST_SETTING_KEY,
    MESSAGE_CATEGORY_ALERT,
    POLICY_HMAC_SECRET_KEY,
    POLICY_VERSION_SETTING_KEY,
    SECRET_NAMESPACE,
)
from ..contracts.driver_port import DriverInstcmdRequest, UpsTelemetrySnapshot
from ..contracts.status import ParsedUpsStatus, UpsConnectionState, UpsSummaryStatus
from ..serializers import (
    OfflineRunReportInput,
    PolicyCreateInput,
    PolicyListFilter,
    PolicyRuleInput,
    PolicyUpdateInput,
    ProtectionRunFilter,
    ValidationInputError,
    validate_hook_executable_path,
)
from ..status_parser import parse_ups_status
from .audit_service import write_audit
from .device_service import UpsConflictError, UpsNotFoundError, _build_driver_target
from .driver_service import invoke_driver_instcmd
from .redundancy_service import (
    NodeRedundancyEvaluation,
    evaluate_node_redundancy_from_records,
    order_nodes_for_shutdown,
    read_safety_margin_seconds,
)
from .telemetry_service import extract_int_var, extract_numeric_var, publish_ups_status_stream

def _load_json(raw: object, default: object) -> object:
    """把可能是 JSON 字符串或已解析对象的字段安全转为对象，失败回退默认值。

    Args:
        raw: 原始字段值。
        default: 解析失败或类型不符时返回的默认值。

    Returns:
        解析后的列表或字典对象，或 default。
    """
    if isinstance(raw, (list, dict)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except ValueError:
            return default
    return default


def _report_approval_result(action: RecordDTO, state: str) -> None:
    """保护动作进入终态后向审批中心回报最终结果。

    动作未绑定审批标识时跳过；回报失败不影响动作状态落盘。

    Args:
        action: 保护动作 ActionExecution 记录。
        state: 动作终态状态值。

    Returns:
        无返回值。
    """
    fields = action.fields
    result = _load_json(fields.get("result_json"), {})
    if not isinstance(result, dict):
        return
    approval_id = str(result.get("approval_id") or "")
    if not approval_id:
        return
    try:
        from src.plugin_sdk import guard

        guard.report_result(
            approval_id,
            ok=state in {"succeeded", "skipped"},
            detail={"state": state, "action_id": str(action.key.id)},
        )
    except Exception:
        pass


def _iso_or_none(value: object) -> str | None:
    """把时间或任意字段值归一为 ISO 字符串，空值返回 None。

    Args:
        value: 原始字段值。

    Returns:
        字符串形式的值；None 或空串时返回 None。
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _read_recovery_debounce_seconds(ctx: PluginContext) -> int:
    """读取市电恢复去抖时长配置，取值夹逼在 0..3600 秒。

    Args:
        ctx: 插件请求上下文。

    Returns:
        去抖秒数；配置缺失或非法时返回默认值。
    """
    try:
        raw = ctx.settings.get("recovery_debounce_seconds")
        if raw is not None:
            return max(0, min(3600, int(raw)))
    except Exception:
        pass
    return DEFAULT_RECOVERY_DEBOUNCE_SECONDS


def read_hook_whitelist(ctx: PluginContext) -> tuple[str, ...]:
    """读取管理员在系统设置中预登记的 Hook 可执行路径白名单。

    支持列表、JSON 数组字符串、逗号或换行分隔三种配置写法，结果按出现顺序去重。

    Args:
        ctx: 插件请求上下文。

    Returns:
        白名单路径元组；未配置或读取失败时为空元组。
    """
    try:
        raw = ctx.settings.get(HOOK_WHITELIST_SETTING_KEY)
    except Exception:
        return ()
    if raw is None or raw == "":
        return ()
    items: list[str] = []
    if isinstance(raw, (list, tuple)):
        candidates = [str(x).strip() for x in raw]
    elif isinstance(raw, str):
        text = raw.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                candidates = [str(x).strip() for x in parsed] if isinstance(parsed, list) else []
            except ValueError:
                candidates = []
        else:
            candidates = [part.strip() for part in text.replace("\n", ",").split(",")]
    else:
        candidates = []
    for path in candidates:
        if path and path not in items:
            items.append(path)
    return tuple(items)


def _validate_policy_hooks_against_whitelist(
    ctx: PluginContext,
    rules: Sequence[PolicyRuleInput],
) -> None:
    """按白名单校验策略规则中声明的 Hook 可执行路径。

    Args:
        ctx: 插件请求上下文。
        rules: 待校验的策略规则序列。

    Raises:
        ValidationInputError: Hook 路径不在白名单内或形态非法。
    """
    whitelist = read_hook_whitelist(ctx)
    for rule in rules:
        if rule.action_kind == "run_hook":
            raw_hook = rule.action_params.get("hook_path") or rule.action_params.get("path")
            validate_hook_executable_path(raw_hook, whitelist=whitelist)


def _toposort_policy_rules(rules: Sequence[PolicyRuleInput]) -> list[PolicyRuleInput]:
    """按依赖关系与 (priority, order_index) 对策略规则做拓扑排序。

    依赖无法满足时（存在环）退化为按优先级顺序排列，保证不丢规则。

    Args:
        rules: 待排序的策略规则序列。

    Returns:
        排序后的规则列表。
    """
    by_id = {r.rule_id: r for r in rules}
    remaining = set(by_id.keys())
    ordered: list[PolicyRuleInput] = []
    while remaining:
        ready = [
            by_id[rid]
            for rid in remaining
            if all(dep not in remaining for dep in by_id[rid].depends_on_rule_ids)
        ]
        if not ready:
            ready = [by_id[rid] for rid in remaining]
        ready.sort(key=lambda r: (r.priority, r.order_index, r.rule_id))
        chosen = ready[0]
        ordered.append(chosen)
        remaining.remove(chosen.rule_id)
    return ordered


def _extract_rule_fields(rec: RecordDTO) -> dict[str, object]:
    """把 PolicyRule 记录摊平为统一规则视图，兼容两种历史 JSON 布局。

    新版布局把延时、优先级与依赖放在 action_params_json 中，旧版放在
    trigger_expr_json 中，此处按是否存在 params 子对象自动判别。

    Args:
        rec: PolicyRule 记录 DTO。

    Returns:
        含触发器、动作、延时、优先级与依赖标识的字典。
    """
    f = rec.fields
    trig = _load_json(f.get("trigger_expr_json"), {})
    if not isinstance(trig, dict):
        trig = {}
    act = _load_json(f.get("action_params_json"), {})
    if not isinstance(act, dict):
        act = {}
    if "params" in act and isinstance(act["params"], dict):
        action_params = dict(act["params"])
        delay_seconds = int(act.get("delay_seconds") or 0)
        priority = int(act.get("priority") if act.get("priority") is not None else 100)
        deps_raw = act.get("depends_on_rule_ids") or []
    else:
        action_params = dict(act)
        delay_seconds = int(trig.get("delay_seconds") or 0)
        priority = int(trig.get("priority") if trig.get("priority") is not None else 100)
        deps_raw = trig.get("depends_on_rule_ids") or []
    depends_on_rule_ids = [str(x) for x in deps_raw] if isinstance(deps_raw, list) else []
    trigger_params = trig.get("trigger_params") if isinstance(trig.get("trigger_params"), dict) else {}
    return {
        "id": str(rec.key.id),
        "order_index": int(f.get("order_index") or 0),
        "trigger_kind": str(trig.get("trigger_kind") or "on_battery"),
        "trigger_params": dict(trigger_params),
        "action_kind": str(f.get("action_kind") or "alert"),
        "action_params": action_params,
        "delay_seconds": delay_seconds,
        "priority": priority,
        "depends_on_rule_ids": depends_on_rule_ids,
        "require_approval": bool(f.get("require_approval", False)),
        "enabled": bool(f.get("enabled", True)),
        "version": int(f.get("version") or rec.version or 1),
    }


def _serialize_policy(policy: RecordDTO, rules: Sequence[RecordDTO]) -> dict[str, object]:
    """把保护策略记录与其规则列表序列化为接口响应结构。

    Args:
        policy: ProtectionPolicy 记录 DTO。
        rules: 该策略关联的规则记录序列。

    Returns:
        可序列化字典，规则按 order_index 升序排列。
    """
    f = policy.fields
    target_ids = _load_json(f.get("target_ups_ids_json"), [])
    serialized_rules = [_extract_rule_fields(r) for r in rules]
    serialized_rules.sort(key=lambda item: (int(item["order_index"]), str(item["id"])))  # type: ignore[arg-type]
    return {
        "id": str(policy.key.id),
        "name": str(f.get("name") or ""),
        "description": str(f.get("description") or ""),
        "scope_kind": str(f.get("scope_kind") or "global"),
        "target_ups_ids": [str(x) for x in target_ids] if isinstance(target_ids, list) else [],
        "enabled": bool(f.get("enabled", True)),
        "dry_run": bool(f.get("dry_run", False)),
        "cooldown_seconds": int(f.get("cooldown_seconds") if f.get("cooldown_seconds") is not None else 300),
        "version": int(f.get("version") or policy.version or 1),
        "rules": serialized_rules,
    }


def _serialize_action_execution(rec: RecordDTO) -> dict[str, object]:
    """把保护动作执行记录序列化为精简视图。

    Args:
        rec: ActionExecution 记录 DTO。

    Returns:
        含动作标识、目标、状态与错误信息的字典。
    """
    f = rec.fields
    return {
        "id": str(rec.key.id),
        "node_uuid": str(f.get("node_uuid") or ""),
        "action_kind": str(f.get("action_kind") or ""),
        "target_ref": str(f.get("target_ref") or ""),
        "state": str(f.get("state") or "queued"),
        "error_message": str(f.get("error_message") or ""),
    }


def _serialize_protection_run(run: RecordDTO, actions: Sequence[RecordDTO]) -> dict[str, object]:
    """把保护运行记录与其动作列表序列化为接口响应结构。

    Args:
        run: ProtectionRun 记录 DTO。
        actions: 该运行关联的动作记录序列。

    Returns:
        可序列化字典，含运行状态与动作明细。
    """
    f = run.fields
    return {
        "id": str(run.key.id),
        "policy_id": str(f.get("policy_id") or ""),
        "ups_id": str(f.get("ups_id") or ""),
        "state": str(f.get("state") or "pending"),
        "trigger_reason": str(f.get("trigger_reason") or ""),
        "started_at": _iso_or_none(f.get("started_at")),
        "finished_at": _iso_or_none(f.get("finished_at")),
        "actions": [_serialize_action_execution(a) for a in actions],
    }


def list_policies(ctx: PluginContext, filters: PolicyListFilter) -> dict[str, object]:
    """分页查询保护策略及其关联规则列表，按创建时间倒序返回。

    Args:
        ctx: 插件请求上下文。
        filters: 列表筛选条件，含启用开关与分页参数。

    Returns:
        含 items 列表与 total 总数的字典。
    """
    q_filters: list[DataFilter] = []
    if filters.enabled is not None:
        q_filters.append(DataFilter("enabled", "eq", filters.enabled))
    page_dto = ctx.data.repository("ProtectionPolicy").list(
        DataQuery(
            filters=tuple(q_filters),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "asc")),
            page=filters.page,
            page_size=filters.page_size,
        )
    )
    rules_all = read_all(ctx.data.repository("PolicyRule"), DataQuery(ordering=(DataSort("order_index", "asc"), DataSort("id", "asc")), page=1, page_size=100)).records
    rules_by_policy: dict[str, list[RecordDTO]] = {}
    for rule in rules_all:
        pid = str(rule.fields.get("policy_id") or "")
        rules_by_policy.setdefault(pid, []).append(rule)

    items = [
        _serialize_policy(pol, rules_by_policy.get(str(pol.key.id), ()))
        for pol in page_dto.records
    ]
    return {"items": items, "total": page_dto.total}


def _create_rules_in_tx(
    tx: object,
    *,
    policy_id: str,
    rules: Sequence[PolicyRuleInput],
    idem_prefix: str,
) -> list[RecordDTO]:
    """在同一事务内按拓扑顺序创建策略规则，并把临时规则标识映射为真实主键。

    Args:
        tx: 事务对象，需提供 repository 方法。
        policy_id: 所属保护策略标识。
        rules: 待创建的规则输入序列。
        idem_prefix: 幂等键前缀。

    Returns:
        已创建的规则记录列表，顺序与拓扑排序结果一致。
    """
    ordered_rules = _toposort_policy_rules(rules)
    id_map: dict[str, str] = {}
    created_records: list[RecordDTO] = []
    for idx, rule in enumerate(ordered_rules):
        mapped_deps = [id_map.get(dep, dep) for dep in rule.depends_on_rule_ids]
        rec = tx.repository("PolicyRule").create(  # type: ignore[attr-defined]
            CreateRecord(
                {
                    "policy_id": policy_id,
                    "order_index": int(rule.order_index),
                    "trigger_expr_json": {
                        "trigger_kind": rule.trigger_kind,
                        "trigger_params": dict(rule.trigger_params),
                    },
                    "action_kind": rule.action_kind,
                    "action_params_json": {
                        "params": dict(rule.action_params),
                        "delay_seconds": int(rule.delay_seconds),
                        "priority": int(rule.priority),
                        "depends_on_rule_ids": mapped_deps,
                    },
                    "require_approval": bool(rule.require_approval),
                    "enabled": bool(rule.enabled),
                }
            ),
            idempotency_key=f"{idem_prefix}:rule:{idx}:{rule.rule_id}",
        )
        id_map[rule.rule_id] = str(rec.key.id)
        created_records.append(rec)
    return created_records


def create_policy(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    data: PolicyCreateInput,
    idempotency_key: str,
) -> tuple[dict[str, object], bool]:
    """在同一事务内原子创建保护策略与其规则列表，提交后下发签名策略快照。

    幂等命中时不重复创建规则，直接读取既有规则返回。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        data: 策略创建参数，含作用域、目标设备与规则列表。
        idempotency_key: 客户端幂等键，为空时自动生成。

    Returns:
        二元组，分别为策略视图与是否为本次新建。

    Raises:
        ValidationInputError: 规则中的 Hook 路径不在白名单内。
    """
    _validate_policy_hooks_against_whitelist(ctx, data.rules)
    idem_key = (idempotency_key or uuid4().hex).strip()
    rule_records: list[RecordDTO] = []

    with ctx.data.transaction() as tx:
        policy_dto = tx.repository("ProtectionPolicy").create(
            CreateRecord(
                {
                    "name": data.name,
                    "description": data.description,
                    "scope_kind": data.scope_kind,
                    "target_ups_ids_json": list(data.target_ups_ids),
                    "enabled": bool(data.enabled),
                    "dry_run": bool(data.dry_run),
                    "cooldown_seconds": int(data.cooldown_seconds),
                }
            ),
            idempotency_key=idem_key,
        )
        policy_id = str(policy_dto.key.id)
        was_created = bool(policy_dto.created)
        if was_created:
            rule_records = _create_rules_in_tx(
                tx,
                policy_id=policy_id,
                rules=data.rules,
                idem_prefix=idem_key,
            )
        else:
            rule_records = list(
                read_all(tx.repository("PolicyRule"), DataQuery(filters=(DataFilter("policy_id", "eq", policy_id),), page=1, page_size=200))
                .records
            )

    if was_created:
        _sync_policy_quietly(ctx)
        publish_ups_status_stream(
            ctx,
            "ups.policy.updated",
            {"action": "created", "policyId": policy_id, "name": data.name},
        )
        write_audit(
            ctx,
            actor_user_id,
            AUDIT_POLICY_CHANGE,
            {"op": "create", "policy_id": policy_id, "name": data.name, "rules_count": len(rule_records)},
        )

    return (_serialize_policy(policy_dto, rule_records), was_created)


def update_policy(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    policy_id: str,
    data: PolicyUpdateInput,
) -> dict[str, object]:
    """按 CAS 版本号更新保护策略；传入规则列表时整体替换关联规则。

    规则替换在同一事务内先删后建，提交后同步签名策略快照。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        policy_id: 保护策略标识。
        data: 策略更新参数，含期望版本号与可选规则列表。

    Returns:
        更新后的策略视图字典。

    Raises:
        UpsNotFoundError: 策略不存在。
        UpsConflictError: 版本号冲突。
        ValidationInputError: 规则中的 Hook 路径不在白名单内。
    """
    existing = ctx.data.repository("ProtectionPolicy").get(key=RecordKey(policy_id))
    if existing is None:
        raise UpsNotFoundError(f"保护策略不存在: {policy_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if cur_ver != data.expected_version:
        raise UpsConflictError(f"保护策略版本冲突：期望 {data.expected_version}，当前 {cur_ver}")

    if data.rules is not None:
        _validate_policy_hooks_against_whitelist(ctx, data.rules)

    changes: dict[str, object] = {}
    if data.name is not None:
        changes["name"] = data.name
    if data.description is not None:
        changes["description"] = data.description
    if data.scope_kind is not None:
        changes["scope_kind"] = data.scope_kind
    if data.target_ups_ids is not None:
        changes["target_ups_ids_json"] = list(data.target_ups_ids)
    if data.enabled is not None:
        changes["enabled"] = bool(data.enabled)
    if data.dry_run is not None:
        changes["dry_run"] = bool(data.dry_run)
    if data.cooldown_seconds is not None:
        changes["cooldown_seconds"] = int(data.cooldown_seconds)

    with ctx.data.transaction() as tx:
        updated_policy = tx.repository("ProtectionPolicy").update(
            RecordKey(policy_id),
            UpdateRecord(changes),
            expected_version=data.expected_version,
        )
        if data.rules is not None:
            old_rules = read_all(tx.repository("PolicyRule"), DataQuery(filters=(DataFilter("policy_id", "eq", policy_id),), page=1, page_size=200)).records
            for old_r in old_rules:
                r_ver = int(old_r.fields.get("version") or old_r.version or 1)
                tx.repository("PolicyRule").delete(old_r.key, expected_version=r_ver)
            rule_records = _create_rules_in_tx(
                tx,
                policy_id=policy_id,
                rules=data.rules,
                idem_prefix=f"upd:{policy_id}:v{data.expected_version}:{uuid4().hex[:8]}",
            )
        else:
            rule_records = list(
                read_all(tx.repository("PolicyRule"), DataQuery(filters=(DataFilter("policy_id", "eq", policy_id),), page=1, page_size=200))
                .records
            )

    _sync_policy_quietly(ctx)
    publish_ups_status_stream(
        ctx,
        "ups.policy.updated",
        {"action": "updated", "policyId": policy_id},
    )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_POLICY_CHANGE,
        {"op": "update", "policy_id": policy_id, "rules_replaced": data.rules is not None},
    )
    return _serialize_policy(updated_policy, rule_records)


def delete_policy(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    policy_id: str,
    expected_version: int | None = None,
) -> None:
    """在同一事务内删除保护策略及其全部关联规则，并提交后同步策略快照。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        policy_id: 保护策略标识。
        expected_version: 期望版本号，为 None 时按当前版本删除。

    Raises:
        UpsNotFoundError: 策略不存在。
        UpsConflictError: 版本号冲突。
    """
    existing = ctx.data.repository("ProtectionPolicy").get(key=RecordKey(policy_id))
    if existing is None:
        raise UpsNotFoundError(f"保护策略不存在: {policy_id}")
    cur_ver = int(existing.fields.get("version") or existing.version or 1)
    if expected_version is not None and cur_ver != expected_version:
        raise UpsConflictError(f"保护策略版本冲突：期望 {expected_version}，当前 {cur_ver}")

    with ctx.data.transaction() as tx:
        rules = read_all(tx.repository("PolicyRule"), DataQuery(filters=(DataFilter("policy_id", "eq", policy_id),), page=1, page_size=200)).records
        for rule in rules:
            r_ver = int(rule.fields.get("version") or rule.version or 1)
            tx.repository("PolicyRule").delete(rule.key, expected_version=r_ver)
        tx.repository("ProtectionPolicy").delete(
            RecordKey(policy_id),
            expected_version=expected_version if expected_version is not None else cur_ver,
        )

    _sync_policy_quietly(ctx)
    publish_ups_status_stream(ctx, "ups.policy.updated", {"action": "deleted", "policyId": policy_id})
    write_audit(ctx, actor_user_id, AUDIT_POLICY_CHANGE, {"op": "delete", "policy_id": policy_id})


def list_protection_runs(ctx: PluginContext, filters: ProtectionRunFilter) -> dict[str, object]:
    """分页查询保护策略执行历史，并附带每次运行的动作明细。

    Args:
        ctx: 插件请求上下文。
        filters: 历史筛选条件，含设备、策略、状态与分页参数。

    Returns:
        含 items 列表与 total 总数的字典。
    """
    q_filters: list[DataFilter] = []
    if filters.ups_id:
        q_filters.append(DataFilter("ups_id", "eq", filters.ups_id))
    if filters.policy_id:
        q_filters.append(DataFilter("policy_id", "eq", filters.policy_id))
    if filters.state:
        q_filters.append(DataFilter("state", "eq", filters.state))
    page_dto = ctx.data.repository("ProtectionRun").list(
        DataQuery(
            filters=tuple(q_filters),
            ordering=(DataSort("started_at", "desc"), DataSort("id", "asc")),
            page=filters.page,
            page_size=filters.page_size,
        )
    )
    run_ids = [str(r.key.id) for r in page_dto.records]
    actions_by_run: dict[str, list[RecordDTO]] = {rid: [] for rid in run_ids}
    if run_ids:
        act_page = read_all(ctx.data.repository("ActionExecution"), DataQuery(
                filters=(DataFilter("run_id", "in", run_ids),),
                ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")),
                page=1,
                page_size=100,
            ))
        for act in act_page.records:
            rid = str(act.fields.get("run_id") or "")
            if rid in actions_by_run:
                actions_by_run[rid].append(act)

    return {
        "items": [_serialize_protection_run(r, actions_by_run.get(str(r.key.id), ())) for r in page_dto.records],
        "total": page_dto.total,
    }


def _notify_nodes_cancel_protection(
    ctx: PluginContext,
    *,
    run_id: str,
    ups_id: str,
    node_uuids: Sequence[str],
    reason: str,
) -> None:
    """通过驱动 Hook 通知节点取消正在进行的保护动作（终止延时关机）。

    节点标识去重后逐个通知，单节点失败不影响其余节点。

    Args:
        ctx: 插件请求上下文。
        run_id: 保护运行标识。
        ups_id: 触发保护的 UPS 标识。
        node_uuids: 需要通知的节点标识序列。
        reason: 取消原因说明。

    Returns:
        无返回值。
    """
    for node_uuid in dict.fromkeys(str(n) for n in node_uuids if str(n).strip()):
        try:
            actions = read_all(ctx.data.repository("ActionExecution"), DataQuery(filters=(DataFilter("run_id", "eq", run_id),))).records
            action_ids = [str(action.key.id) for action in actions if action.fields.get("action_kind") == "shutdown_node" and action.fields.get("node_uuid") == node_uuid]
            invoke_hook(ctx,
                HOOK_DRIVER_CANCEL_PROTECTION,
                node_uuid=node_uuid,
                run_id=run_id,
                ups_id=ups_id,
                reason=reason,
                action_ids=action_ids,
            )
        except Exception:
            continue


def _cancel_action_changes(action, reason):
    """推导单条保护动作的取消字段变更集，无需变更时返回空字典。

    处于待执行态的动作直接标记取消；停止任务类动作若仍持有维护租约，
    额外标记待释放以便后续巡检回收。

    Args:
        action: ActionExecution 记录 DTO。
        reason: 取消原因说明。

    Returns:
        待写入的字段变更字典；无需变更时为空字典。
    """
    changes = {}
    state = str(action.fields.get("state") or "")
    if state in {"pending", "scheduled", "queued"} or state == "running" and action.fields.get("action_kind") == "stop_tasks":
        changes.update(state="cancelled", error_message=reason)
    result = _load_json(action.fields.get("result_json"), {})
    if action.fields.get("action_kind") == "stop_tasks" and result.get("maintenance_key") and not result.get("lease_released"):
        changes["result_json"] = {**result, "release_pending": True}
    return changes


def _enqueue_lease_release(ctx, run_id):
    """把维护租约清理任务投递到队列，入队失败时交由巡检重试。

    Args:
        ctx: 插件请求上下文。
        run_id: 保护运行标识。

    Returns:
        无返回值。
    """
    from .recovery_service import RELEASE_TASK
    try:
        ctx.workers.enqueue("default", RELEASE_TASK, {"run_id": run_id}, idempotency_key=f"release-leases:{run_id}")
    except Exception:
        Log.warning("UPS 维护租约清理暂未入队，将由巡检重试")


def cancel_protection_run(
    ctx: PluginContext,
    *,
    actor_user_id: int,
    run_id: str,
    reason: str = "",
) -> dict[str, object]:
    """取消保护运行中尚未执行的动作，并通知节点终止延时关机。

    在事务内改状态、事务外投递租约清理与节点取消通知，最后发布事件与审计。

    Args:
        ctx: 插件请求上下文。
        actor_user_id: 操作者用户标识，用于审计。
        run_id: 保护运行标识。
        reason: 取消原因，缺省为 manual_cancel。

    Returns:
        取消后的保护运行视图，含最终动作明细。

    Raises:
        UpsNotFoundError: 保护运行记录不存在。
    """
    run_rec = ctx.data.repository("ProtectionRun").get(key=RecordKey(run_id))
    if run_rec is None:
        raise UpsNotFoundError(f"保护运行记录不存在: {run_id}")

    ups_id = str(run_rec.fields.get("ups_id") or "")
    cancel_reason = reason or "manual_cancel"
    now_dt = datetime.now(timezone.utc)
    affected_nodes: list[str] = []

    with ctx.data.transaction() as tx:
        actions = read_all(tx.repository("ActionExecution"), DataQuery(filters=(DataFilter("run_id", "eq", run_id),), page=1, page_size=200)).records
        for act in actions:
            nuuid = str(act.fields.get("node_uuid") or "")
            if nuuid:
                affected_nodes.append(nuuid)
            changes = _cancel_action_changes(act, cancel_reason)
            if changes:
                a_ver = int(act.fields.get("version") or act.version or 1)
                tx.repository("ActionExecution").update(
                    act.key,
                    UpdateRecord(changes),
                    expected_version=a_ver,
                )
        run_state = str(run_rec.fields.get("state") or "")
        if run_state in {"pending", "scheduled", "running"}:
            r_ver = int(run_rec.fields.get("version") or run_rec.version or 1)
            run_rec = tx.repository("ProtectionRun").update(
                run_rec.key,
                UpdateRecord({"state": "cancelled", "finished_at": now_dt}),
                expected_version=r_ver,
            )

    _enqueue_lease_release(ctx, run_id)
    _notify_nodes_cancel_protection(
        ctx,
        run_id=run_id,
        ups_id=ups_id,
        node_uuids=affected_nodes,
        reason=cancel_reason,
    )
    ctx.events.publish(
        EVENT_PROTECTION_CANCELLED,
        {"run_id": run_id, "ups_id": ups_id, "reason": cancel_reason, "nodes": list(dict.fromkeys(affected_nodes))},
    )
    publish_ups_status_stream(
        ctx,
        EVENT_PROTECTION_CANCELLED,
        {"runId": run_id, "upsId": ups_id, "reason": cancel_reason},
    )
    write_audit(
        ctx,
        actor_user_id,
        AUDIT_PROTECTION_CANCEL,
        {"run_id": run_id, "ups_id": ups_id, "reason": cancel_reason},
    )

    final_actions = read_all(ctx.data.repository("ActionExecution"), DataQuery(filters=(DataFilter("run_id", "eq", run_id),), page=1, page_size=200)).records
    return _serialize_protection_run(run_rec, final_actions)


# ===== 触发匹配、执行与市电恢复去抖 =====


def _rule_matches_trigger(
    *,
    trigger_kind: str,
    trigger_params: Mapping[str, object],
    parsed: ParsedUpsStatus,
    summary_status: str,
    conn_state: str,
    battery_charge: float | None,
    battery_runtime_seconds: int | None,
    ups_load: float | None,
) -> bool:
    """判断单条规则的触发条件在当前遥测状态下是否成立。

    支持六种触发类型：电池供电、低电量、剩余续航不足、过载、故障与通信失联；
    未识别的触发类型一律返回 False。

    Args:
        trigger_kind: 触发类型标识。
        trigger_params: 触发参数字典，含阈值配置。
        parsed: 解析后的 UPS 状态对象。
        summary_status: 统一汇总状态枚举值。
        conn_state: 连接有效性状态。
        battery_charge: 电池电量百分比。
        battery_runtime_seconds: 电池剩余续航秒数。
        ups_load: UPS 负载百分比。

    Returns:
        触发条件成立返回 True。
    """
    if trigger_kind == "on_battery":
        return parsed.is_on_battery or summary_status == UpsSummaryStatus.ON_BATTERY.value
    if trigger_kind == "low_battery":
        threshold = float(trigger_params.get("threshold") or trigger_params.get("battery_charge") or 20.0)
        return parsed.is_low_battery or (
            battery_charge is not None and float(battery_charge) <= threshold
        )
    if trigger_kind == "runtime_below":
        threshold_sec = int(trigger_params.get("seconds") or trigger_params.get("threshold") or 300)
        on_bat = parsed.is_on_battery or summary_status == UpsSummaryStatus.ON_BATTERY.value
        return on_bat and battery_runtime_seconds is not None and int(battery_runtime_seconds) <= threshold_sec
    if trigger_kind == "overload":
        threshold_load = float(trigger_params.get("threshold") or trigger_params.get("ups_load") or 95.0)
        return parsed.is_overload or (ups_load is not None and float(ups_load) >= threshold_load)
    if trigger_kind == "fault":
        return (
            parsed.is_alarm
            or parsed.is_replace_battery
            or parsed.is_fsd
            or summary_status in {UpsSummaryStatus.ALARM.value, UpsSummaryStatus.CRITICAL.value, UpsSummaryStatus.FSD.value}
        )
    if trigger_kind == "comm_lost":
        return conn_state == UpsConnectionState.LOST.value or summary_status == UpsSummaryStatus.LOST.value
    return False


def _policy_applies_to_ups(policy: RecordDTO, ups_id: str) -> bool:
    """判断保护策略是否作用于指定 UPS。

    停用策略一律不生效；全局作用域恒生效；设备作用域需命中目标清单。

    Args:
        policy: ProtectionPolicy 记录 DTO。
        ups_id: 待判断的 UPS 标识。

    Returns:
        策略适用返回 True。
    """
    f = policy.fields
    if not bool(f.get("enabled", True)):
        return False
    scope_kind = str(f.get("scope_kind") or "global")
    if scope_kind == "global":
        return True
    target_ids = _load_json(f.get("target_ups_ids_json"), [])
    if isinstance(target_ids, list) and target_ids:
        return ups_id in {str(x) for x in target_ids}
    return scope_kind != "ups"


def _send_protection_alert(
    ctx: PluginContext,
    *,
    title: str,
    content: str,
    level: str,
    idempotency_key: str,
) -> None:
    """向全部可见用户推送保护告警站内消息。

    用户查询或消息发送失败时静默跳过，不影响保护动作主流程。

    Args:
        ctx: 插件请求上下文。
        title: 消息标题，截断至 100 字符。
        content: 消息正文，截断至 2000 字符。
        level: 消息级别。
        idempotency_key: 幂等键，避免同一告警重复推送。

    Returns:
        无返回值。
    """
    try:
        users_resp = ctx.users.list_visible(page=1, page_size=100)
        user_ids = [int(u.user_id) for u in users_resp.users]
    except Exception:
        return
    if not user_ids:
        return
    try:
        ctx.messages.send(
            {
                "user_ids": user_ids,
                "title": title[:100],
                "content": content[:2000],
                "level": level,
                "category": MESSAGE_CATEGORY_ALERT,
                "idempotency_key": idempotency_key,
            }
        )
    except Exception:
        return


def _execute_single_action(
    ctx: PluginContext,
    *,
    run_id: str,
    ups_id: str,
    trigger_reason: str,
    action_rec: RecordDTO,
) -> tuple[str, str, dict[str, object]]:
    """在数据库事务之外执行单条保护动作，覆盖告警、停任务、停虚机、关机与 Hook。

    所有外部副作用（事件、消息、维护窗口、节点 Hook）都在此完成，
    调用方负责把返回值写回动作记录。

    Args:
        ctx: 插件请求上下文。
        run_id: 保护运行标识。
        ups_id: 触发保护的 UPS 标识。
        trigger_reason: 触发原因说明。
        action_rec: 待执行的动作 ActionExecution 记录。

    Returns:
        三元组，分别为动作状态、错误码与结果载荷字典。
    """
    af = action_rec.fields
    action_id = str(action_rec.key.id)
    action_kind = str(af.get("action_kind") or "")
    node_uuid = str(af.get("node_uuid") or "")
    payload = _load_json(af.get("payload_json"), {})
    if not isinstance(payload, dict):
        payload = {}
    action_params = payload.get("action_params") if isinstance(payload.get("action_params"), dict) else {}
    idem = f"{run_id}:{action_id}"

    if action_kind == "alert":
        title = str(action_params.get("title") or "UPS 保护策略告警")
        msg = str(action_params.get("message") or trigger_reason or "UPS 触发保护规则")
        _send_protection_alert(
            ctx,
            title=title,
            content=msg,
            level="warning",
            idempotency_key=f"alert:{idem}",
        )
        return ("succeeded", "", {"notified": True})

    if action_kind == "stop_tasks":
        timeout = min(7200, max(60, int(action_params.get("timeout_seconds") or 1800)))
        lease = ctx.node_maintenance.background(BackgroundMaintenanceRequest(node_id=node_uuid, idempotency_key=idem, reason="UPS 保护：等待运行任务结束", duration_minutes=max(1, timeout // 60)))
        ctx.events.publish(
            EVENT_PROTECTION_STOP_TASKS,
            {
                "node_uuid": node_uuid,
                "ups_id": ups_id,
                "run_id": run_id,
                "action_id": action_id,
                "reason": trigger_reason,
                "idempotency_key": idem,
            },
        )
        return ("succeeded" if lease.status == "active" and lease.drain_status == "drained" else "running", "", {"maintenance_key": idem, "window_id": lease.window_id, "deadline": time.time() + timeout})

    if action_kind == "stop_vms":
        timeout_sec = int(action_params.get("timeout_seconds") or 30)
        try:
            responses = invoke_hook(ctx,
                HOOK_DRIVER_STOP_VMS,
                node_uuid=node_uuid,
                run_id=run_id,
                action_id=action_id,
                timeout_seconds=timeout_sec,
            )
        except Exception as exc:
            return ("failed", str(exc)[:500], {})
        for res in tuple(responses or ()):
            if isinstance(res, Mapping):
                status = str(res.get("status") or "")
                if status in {"skipped", "not_available"} or res.get("available") is False:
                    return ("skipped", str(res.get("reason") or "virsh_not_available"), dict(res))
                if status == "dispatched":
                    return ("running", "", {**dict(res), "deadline": time.time() + timeout_sec + 60})
                if res.get("ok") is True or status in {"succeeded", "ok"}:
                    return ("succeeded", "", dict(res))
                return ("failed", str(res.get("error") or "stop_vms_failed"), dict(res))
        return ("skipped", "virsh_not_available", {"available": False})

    if action_kind == "run_hook":
        raw_hook = action_params.get("hook_path") or action_params.get("path")
        try:
            hook_path = validate_hook_executable_path(raw_hook, whitelist=read_hook_whitelist(ctx))
        except ValidationInputError as exc:
            return ("failed", str(exc), {})
        raw_args = action_params.get("args")
        args_tuple = tuple(str(a) for a in raw_args) if isinstance(raw_args, (list, tuple)) else ()
        host_proc = ctx.host_process
        if host_proc is not None:
            try:
                runtimes = host_proc.list_runtimes()
                rt_meta = runtimes[0] if runtimes else {}
                req = HostManagedProcessExecRequest(
                    runtime_name=str(rt_meta.get("name") or "ups-hooks"),
                    runtime_version=str(rt_meta.get("version") or "1.0.0"),
                    runtime_arch=str(rt_meta.get("arch") or "x86_64"),
                    executable=hook_path,
                    args=args_tuple,
                    timeout_seconds=min(30.0, float(action_params.get("timeout_seconds") or 15.0)),
                )
                exec_res = host_proc.exec_once(req)
                exit_code = int(exec_res.get("exit_code") or 0) if isinstance(exec_res, Mapping) else 0
                if exit_code == 0:
                    return ("succeeded", "", dict(exec_res) if isinstance(exec_res, Mapping) else {"exit_code": 0})
                return ("failed", f"hook exit_code={exit_code}", dict(exec_res) if isinstance(exec_res, Mapping) else {})
            except Exception as exc:
                return ("failed", str(exc)[:500], {})
        return ("failed", "host_process_unavailable", {})

    if action_kind == "shutdown_node":
        delay_sec = int(action_params.get("shutdown_delay_seconds") or 0)
        try:
            responses = invoke_hook(ctx,
                HOOK_DRIVER_SHUTDOWN_NODE,
                node_uuid=node_uuid,
                run_id=run_id,
                action_id=action_id,
                idempotency_key=idem,
                delay_seconds=delay_sec,
                reason=trigger_reason,
            )
        except Exception as exc:
            return ("failed", str(exc)[:500], {})
        for res in tuple(responses or ()):
            if isinstance(res, Mapping):
                if str(res.get("status") or "") in {"dispatched", "scheduled"}:
                    return ("running", "", {**dict(res), "deadline": time.time() + delay_sec + 180})
                if res.get("ok") is True or str(res.get("status") or "") in {"ok", "dispatched", "scheduled", "succeeded"}:
                    return ("succeeded", "", dict(res))
                return ("failed", str(res.get("error") or "shutdown_node_failed"), dict(res))
        return ("failed", "no_node_driver_responded", {})

    if action_kind == "ups_shutdown_return":
        cap_page = ctx.data.repository("UpsCapability").list(
            DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
        )
        supported_cmds: set[str] = set()
        if cap_page.records:
            raw_cmds = _load_json(cap_page.records[0].fields.get("instcmds_json"), [])
            if isinstance(raw_cmds, list):
                supported_cmds = {str(x) for x in raw_cmds}
        chosen_cmd = ""
        for candidate in ("shutdown.return", "load.off.delay"):
            if candidate in supported_cmds:
                chosen_cmd = candidate
                break
        if not chosen_cmd:
            return ("skipped", "ups_instcmd_shutdown_not_supported", {"supported": sorted(supported_cmds)})
        conn_page = ctx.data.repository("UpsConnection").list(
            DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=1)
        )
        if not conn_page.records:
            return ("failed", "missing_ups_connection", {})
        target, driver_kind = _build_driver_target(ups_id, conn_page.records[0])
        res = invoke_driver_instcmd(
            ctx,
            target,
            DriverInstcmdRequest(ups_id=ups_id, command=chosen_cmd, idempotency_key=idem),
            driver_kind=driver_kind,
        )
        if res is not None and res.ok:
            return ("succeeded", "", {"command": chosen_cmd, "message": res.message})
        return ("failed", res.response_code if res else "driver_no_response", {"command": chosen_cmd})

    return ("failed", f"unknown_action_kind:{action_kind}", {})


def _cancel_runs_on_recovery_if_debounced(
    ctx: PluginContext,
    *,
    ups_id: str,
    is_healthy_ol: bool,
    now_dt: datetime,
) -> list[dict[str, object]]:
    """按市电恢复去抖状态更新或取消活跃的保护运行。

    市电不稳定时清零稳定起点；稳定时长达到去抖窗口后取消运行并收集取消通知，
    节点通知与租约清理放到事务之外执行。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        is_healthy_ol: 当前是否处于健康的在线供电状态。
        now_dt: 判定基准时间。

    Returns:
        需要在事务外发送取消通知的运行信息字典列表。
    """
    debounce_seconds = _read_recovery_debounce_seconds(ctx)
    now_ts = now_dt.timestamp()
    active_runs = ctx.data.repository("ProtectionRun").list(
        DataQuery(
            filters=(
                DataFilter("ups_id", "eq", ups_id),
                DataFilter("state", "in", ["pending", "scheduled", "running"]),
            ),
            page=1,
            page_size=50,
        )
    ).records
    if not active_runs:
        return []

    cancelled_notifications: list[dict[str, object]] = []
    with ctx.data.transaction() as tx:
        for run in active_runs:
            run_id = str(run.key.id)
            ctx_json = _load_json(run.fields.get("context_json"), {})
            if not isinstance(ctx_json, dict):
                ctx_json = {}
            r_ver = int(run.fields.get("version") or run.version or 1)

            if not is_healthy_ol:
                if ctx_json.get("ol_stable_since") is not None:
                    ctx_json["ol_stable_since"] = None
                    tx.repository("ProtectionRun").update(
                        run.key,
                        UpdateRecord({"context_json": ctx_json}),
                        expected_version=r_ver,
                    )
                continue

            ol_since = ctx_json.get("ol_stable_since")
            if ol_since is None:
                ctx_json["ol_stable_since"] = now_ts
                tx.repository("ProtectionRun").update(
                    run.key,
                    UpdateRecord({"context_json": ctx_json}),
                    expected_version=r_ver,
                )
                continue

            if (now_ts - float(ol_since)) < debounce_seconds:
                continue

            actions = read_all(tx.repository("ActionExecution"), DataQuery(filters=(DataFilter("run_id", "eq", run_id),), page=1, page_size=200)).records
            affected_nodes: list[str] = []
            for act in actions:
                nuuid = str(act.fields.get("node_uuid") or "")
                if nuuid:
                    affected_nodes.append(nuuid)
                changes = _cancel_action_changes(act, "cancelled_by_power_recovery")
                if changes:
                    a_ver = int(act.fields.get("version") or act.version or 1)
                    tx.repository("ActionExecution").update(
                        act.key,
                        UpdateRecord(changes),
                        expected_version=a_ver,
                    )
            tx.repository("ProtectionRun").update(
                run.key,
                UpdateRecord({"state": "cancelled", "finished_at": now_dt, "context_json": ctx_json}),
                expected_version=r_ver,
            )
            cancelled_notifications.append(
                {"run_id": run_id, "ups_id": ups_id, "nodes": affected_nodes}
            )

    for item in cancelled_notifications:
        _enqueue_lease_release(ctx, str(item["run_id"]))
        _notify_nodes_cancel_protection(
            ctx,
            run_id=str(item["run_id"]),
            ups_id=str(item["ups_id"]),
            node_uuids=item["nodes"],  # type: ignore[arg-type]
            reason="power_recovered_debounced",
        )
        ctx.events.publish(
            EVENT_PROTECTION_CANCELLED,
            {
                "run_id": item["run_id"],
                "ups_id": item["ups_id"],
                "reason": "power_recovered_debounced",
                "nodes": item["nodes"],
            },
        )
        publish_ups_status_stream(
            ctx,
            EVENT_PROTECTION_CANCELLED,
            {"runId": item["run_id"], "upsId": item["ups_id"], "reason": "power_recovered_debounced"},
        )
    return cancelled_notifications


def _execute_due_actions_for_run(
    ctx: PluginContext,
    *,
    run_id: str,
    now_dt: datetime,
) -> None:
    """在事务之外推进指定保护运行中已到期且依赖满足的动作，随后入事务回写状态。

    运行处于终态或市电已恢复但仍在去抖等待期时暂停派发；对 running 状态的动作
    先查询维护窗口或节点确认结果，再决定是否落终态。

    Args:
        ctx: 插件请求上下文。
        run_id: 保护运行标识。
        now_dt: 判定基准时间。

    Returns:
        无返回值；动作状态变更直接写回数据库。
    """
    run_rec = ctx.data.repository("ProtectionRun").get(key=RecordKey(run_id))
    if run_rec is None:
        return
    run_state = str(run_rec.fields.get("state") or "")
    pause_dispatch = run_state in {"cancelled", "completed", "failed"}
    ctx_json = _load_json(run_rec.fields.get("context_json"), {})
    if isinstance(ctx_json, dict) and ctx_json.get("ol_stable_since") is not None:
        # 市电已恢复但处于去抖等待期内，暂停执行任何待执行关机/保护动作
        pause_dispatch = True

    ups_id = str(run_rec.fields.get("ups_id") or "")
    trigger_reason = str(run_rec.fields.get("trigger_reason") or "")
    now_ts = now_dt.timestamp()

    devices = read_all(ctx.data.repository("UpsDevice"), DataQuery(page=1, page_size=100)).records
    conns = read_all(ctx.data.repository("UpsConnection"), DataQuery(page=1, page_size=100)).records
    feeds_all = read_all(ctx.data.repository("PowerFeed"), DataQuery(page=1, page_size=100)).records
    reqs_all = read_all(ctx.data.repository("NodePowerRequirement"), DataQuery(page=1, page_size=100)).records
    device_map = {str(d.key.id): d for d in devices}
    conn_map = {str(c.fields.get("ups_id") or ""): c for c in conns if c.fields.get("ups_id")}
    feeds_by_node: dict[str, list[RecordDTO]] = {}
    for f in feeds_all:
        nu = str(f.fields.get("node_uuid") or "")
        if nu:
            feeds_by_node.setdefault(nu, []).append(f)
    req_by_node = {str(r.fields.get("node_uuid") or ""): r for r in reqs_all if r.fields.get("node_uuid")}
    safety_margin = read_safety_margin_seconds(ctx)

    actions = list(
        read_all(ctx.data.repository("ActionExecution"), DataQuery(
                filters=(DataFilter("run_id", "eq", run_id),),
                ordering=(DataSort("created_at", "asc"), DataSort("id", "asc")),
                page=1,
                page_size=200,
            ))
        .records
    )
    action_state_by_id: dict[str, str] = {}
    action_rule_by_id: dict[str, str] = {}
    for act in actions:
        aid = str(act.key.id)
        action_state_by_id[aid] = str(act.fields.get("state") or "")
        payload = _load_json(act.fields.get("payload_json"), {})
        if isinstance(payload, dict):
            rid = str(payload.get("rule_id") or "")
            if rid:
                action_rule_by_id[aid] = rid

    def _rule_deps_satisfied(deps: object) -> bool:
        """判断规则声明的依赖规则是否均已到达可放行的终态。"""
        if not isinstance(deps, list) or not deps:
            return True
        rule_states: dict[str, set[str]] = {}
        for aid, rid in action_rule_by_id.items():
            rule_states.setdefault(rid, set()).add(action_state_by_id.get(aid, ""))
        for dep in deps:
            st_set = rule_states.get(str(dep), set())
            if not st_set or not st_set.issubset({"succeeded", "skipped", "dry_run"}):
                return False
        return True

    executed_updates: list[tuple[RecordKey, int, str, str, dict[str, object]]] = []
    approval_progress = False
    processed_ids: set[str] = set()
    while True:
        made_progress = False
        for act in actions:
            aid = str(act.key.id)
            if aid in processed_ids:
                continue
            st = str(act.fields.get("state") or "")
            if st == "running":
                result = _load_json(act.fields.get("result_json"), {})
                deadline = float(result.get("deadline") or float(result.get("claimed_at", now_ts)) + 120)
                next_state = "running"
                error = ""
                try:
                    if result.get("maintenance_key"):
                        lease = ctx.node_maintenance.background(BackgroundMaintenanceRequest(node_id=str(act.fields.get("node_uuid")), idempotency_key=str(result["maintenance_key"]), operation="status"))
                        if lease.status == "active" and lease.drain_status == "drained":
                            next_state = "succeeded"
                        elif lease.status in {"failed", "expired", "cancelled", "completed"}:
                            next_state, error = "failed", "maintenance_not_drained"
                    elif result.get("request_id"):
                        replies = invoke_hook(ctx, "ups.driver.protection_status", node_uuid=str(act.fields.get("node_uuid")), request_id=str(result["request_id"]))
                        for reply in replies or ():
                            if isinstance(reply, Mapping) and reply.get("confirmed") is True:
                                reported = str(reply.get("state") or "failed")
                                next_state = reported if reported in {"succeeded", "skipped", "failed"} else "running"
                                break
                    if next_state == "running" and deadline < now_ts:
                        next_state, error = "failed", "execution_unconfirmed_timeout"
                except Exception:
                    if deadline < now_ts:
                        next_state, error = "failed", "execution_status_unavailable"
                if next_state != "running":
                    action_state_by_id[aid] = next_state
                    executed_updates.append((act.key, act.version, next_state, error, result))
                processed_ids.add(aid)
                continue
            if pause_dispatch:
                processed_ids.add(aid)
                continue
            if st == "pending":
                approval_payload = {"run_id": run_id, "action_id": aid, "ups_id": ups_id, "node_uuid": str(act.fields.get("node_uuid") or ""), "action_kind": str(act.fields.get("action_kind") or ""), "parameters": _load_json(act.fields.get("payload_json"), {})}
                fingerprint = hashlib.sha256(json.dumps(approval_payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                result = _load_json(act.fields.get("result_json"), {})
                try:
                    if isinstance(result, dict) and result.get("approval_id"):
                        if result.get("approval_fingerprint") != fingerprint:
                            raise UpsConflictError("approval_scope_changed")
                        decision = ctx.business_approval.status(str(result["approval_id"]))
                    else:
                        decision = ctx.business_approval.request(
                            BusinessApprovalRequest(
                                kind="protection_action",
                                operation="ups.protection_action",
                                resource_id=ups_id,
                                requester_user_id=0,
                                reason="UPS 保护动作审批",
                                idempotency_token=f"ups:{run_id}:{aid}",
                                pending_context=approval_payload,
                                risk="high",
                            )
                        )
                        result = {"approval_id": decision.approval_id, "approval_fingerprint": fingerprint}
                    status = decision.status
                    next_state = "scheduled" if status == "approved" else "failed" if status in {"rejected", "denied", "expired", "cancelled"} else "pending"
                    act = ctx.data.repository("ActionExecution").update(act.key, UpdateRecord({"state": next_state, "result_json": result}), expected_version=act.version)
                    st = next_state
                    approval_progress = approval_progress or next_state != "pending"
                    action_state_by_id[aid] = st
                except Exception:
                    processed_ids.add(aid)
                    continue
            if st not in {"scheduled", "queued"}:
                processed_ids.add(aid)
                continue
            payload = _load_json(act.fields.get("payload_json"), {})
            if not isinstance(payload, dict):
                payload = {}
            due_at = float(payload.get("due_at_ts") or 0)
            if due_at > now_ts:
                processed_ids.add(aid)
                continue
            deps = payload.get("depends_on_rule_ids") or []
            if any(action_state_by_id.get(dep_aid) in {"failed", "cancelled"} for dep_aid, dep_rule in action_rule_by_id.items() if dep_rule in deps):
                action_state_by_id[aid] = "cancelled"
                executed_updates.append((act.key, act.version, "cancelled", "dependency_failed", {}))
                processed_ids.add(aid)
                made_progress = True
                continue
            if not _rule_deps_satisfied(deps):
                continue

            node_uuid = str(act.fields.get("node_uuid") or "")
            action_kind = str(act.fields.get("action_kind") or "")
            a_ver = int(act.fields.get("version") or act.version or 1)
            if node_uuid and action_kind in {"stop_tasks", "stop_vms", "shutdown_node"}:
                ev = evaluate_node_redundancy_from_records(
                    node_uuid=node_uuid,
                    feeds=feeds_by_node.get(node_uuid, ()),
                    requirement=req_by_node.get(node_uuid),
                    device_map=device_map,
                    conn_map=conn_map,
                    safety_margin_seconds=safety_margin,
                )
                if ev.redundancy_ok:
                    action_state_by_id[aid] = "skipped"
                    executed_updates.append((act.key, a_ver, "skipped", "redundancy_ok", {"redundancy_ok": True}))
                    processed_ids.add(aid)
                    made_progress = True
                    continue

            try:
                with ctx.data.transaction() as tx:
                    current_run = tx.repository("ProtectionRun").get(key=RecordKey(run_id))
                    if current_run is None or str(current_run.fields.get("state")) in {"cancelled", "completed", "failed"}:
                        return
                    claimed_result = {**_load_json(act.fields.get("result_json"), {}), "claimed_at": now_ts}
                    if action_kind == "stop_tasks":
                        claimed_result["maintenance_key"] = f"{run_id}:{act.key.id}"
                    act = tx.repository("ActionExecution").update(
                        act.key,
                        UpdateRecord({"state": "running", "result_json": claimed_result}),
                        expected_version=a_ver,
                    )
            except PluginConflictError:
                processed_ids.add(aid)
                continue
            a_ver = act.version
            try:
                new_state, err_msg, res_json = _execute_single_action(ctx, run_id=run_id, ups_id=ups_id, trigger_reason=trigger_reason, action_rec=act)
            except Exception:
                new_state, err_msg, res_json = "failed", "execution_failed", {}
            res_json = {**_load_json(act.fields.get("result_json"), {}), **res_json}
            action_state_by_id[aid] = new_state
            executed_updates.append((act.key, a_ver, new_state, err_msg, res_json))
            processed_ids.add(aid)
            made_progress = True
        if not made_progress:
            break

    if not executed_updates and not approval_progress:
        return

    final_run_state = ""
    with ctx.data.transaction() as tx:
        for key, ver, new_st, err_msg, res_json in executed_updates:
            latest = tx.repository("ActionExecution").get(key=key)
            if latest is None or latest.version != ver:
                continue
            if res_json.get("maintenance_key") and new_st in {"failed", "cancelled"}:
                res_json = {**res_json, "release_pending": True}
            tx.repository("ActionExecution").update(
                key,
                UpdateRecord({"state": new_st, "error_message": err_msg[:500], "result_json": res_json}),
                expected_version=ver,
            )
        refreshed_actions = read_all(tx.repository("ActionExecution"), DataQuery(filters=(DataFilter("run_id", "eq", run_id),), page=1, page_size=200)).records
        states = {str(a.fields.get("state") or "") for a in refreshed_actions}
        refreshed_run = tx.repository("ProtectionRun").get(key=RecordKey(run_id))
        if refreshed_run is not None and str(refreshed_run.fields.get("state")) not in {"cancelled", "completed", "failed"}:
            r_ver = int(refreshed_run.fields.get("version") or refreshed_run.version or 1)
            if states & {"pending", "scheduled", "queued", "running"}:
                final_run_state = "running"
                tx.repository("ProtectionRun").update(
                    refreshed_run.key,
                    UpdateRecord({"state": "running"}),
                    expected_version=r_ver,
                )
            elif "failed" in states:
                final_run_state = "failed"
                tx.repository("ProtectionRun").update(
                    refreshed_run.key,
                    UpdateRecord({"state": "failed", "finished_at": now_dt}),
                    expected_version=r_ver,
                )
            else:
                final_run_state = "completed"
                tx.repository("ProtectionRun").update(
                    refreshed_run.key,
                    UpdateRecord({"state": "completed", "finished_at": now_dt}),
                    expected_version=r_ver,
                )

    if final_run_state in {"completed", "failed"}:
        ctx.events.publish(
            EVENT_PROTECTION_COMPLETED,
            {"run_id": run_id, "ups_id": ups_id, "state": final_run_state},
        )
    updated_action_ids = {str(key.id) for key, _version, _state, _error, _result in executed_updates}
    for action in refreshed_actions:
        if str(action.key.id) not in updated_action_ids:
            continue
        state = str(action.fields.get("state") or "")
        if state in {"succeeded", "failed", "skipped", "cancelled"}:
            _report_approval_result(action, state)


def _recent_policy_runs(repository, ups_id, policy_ids):
    recent = {key: [] for key in policy_ids}
    order = (DataSort("started_at", "desc"), DataSort("id", "asc"))
    fields = ("policy_id", "started_at", "state")

    def read(ids, size):
        return repository.list(DataQuery(
            filters=(DataFilter("policy_id", "in", ids), DataFilter("ups_id", "eq", ups_id)),
            ordering=order, select=fields, page_size=size,
        ))

    for start in range(0, len(policy_ids), 40):
        group = policy_ids[start:start + 40]
        page = read(group, 5 * len(group))
        for row in page.records:
            entries = recent[str(row.fields["policy_id"])]
            if len(entries) < 5:
                entries.append(row)
        if page.total > len(page.records):
            for key in group:
                if len(recent[key]) < 5:
                    recent[key] = list(read((key,), 5).records)
    return recent


def evaluate_protection_on_snapshot(
    ctx: PluginContext,
    *,
    ups_id: str,
    snapshot: UpsTelemetrySnapshot,
    parsed: ParsedUpsStatus,
    summary_status: str,
    conn_state: str,
    now_dt: datetime,
) -> list[str]:
    """在遥测快照入库后评估关联保护策略，驱动保护运行的创建、执行与取消。

    先按市电健康度处理恢复去抖取消，再筛选适用策略、按触发条件匹配规则，
    结合节点冗余评估结果生成保护运行并推进到期动作。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        snapshot: 驱动上报的遥测快照。
        parsed: 解析后的 UPS 状态对象。
        summary_status: 统一汇总状态枚举值。
        conn_state: 连接有效性状态。
        now_dt: 判定基准时间。

    Returns:
        本轮受影响的节点标识列表；无适用策略时为空列表。
    """
    is_healthy_ol = (
        snapshot.comm_ok
        and conn_state == UpsConnectionState.CONNECTED.value
        and summary_status in {UpsSummaryStatus.ONLINE.value, UpsSummaryStatus.CHARGING.value}
        and not parsed.is_on_battery
        and not parsed.is_overload
        and not parsed.is_alarm
        and not parsed.is_fsd
    )
    _cancel_runs_on_recovery_if_debounced(ctx, ups_id=ups_id, is_healthy_ol=is_healthy_ol, now_dt=now_dt)

    v = snapshot.variables
    battery_charge = extract_numeric_var(v, "battery.charge")
    battery_runtime = extract_int_var(v, "battery.runtime")
    ups_load = extract_numeric_var(v, "ups.load")

    policies = read_all(ctx.data.repository("ProtectionPolicy"), DataQuery(filters=(DataFilter("enabled", "eq", True),), page=1, page_size=100)).records
    matching_policies = [p for p in policies if _policy_applies_to_ups(p, ups_id)]
    if not matching_policies:
        return []

    def related(model, field, values, *filters):
        ids = tuple(dict.fromkeys(values))
        for start in range(0, len(ids), 100):
            yield from read_all(ctx.data.repository(model), DataQuery(
                filters=(DataFilter(field, "in", ids[start:start + 100]), *filters),
                page_size=100,
            )).records

    direct = related("PowerFeed", "ups_id", (ups_id,), DataFilter("enabled", "eq", True))
    affected_node_uuids = list(dict.fromkeys(
        str(feed.fields["node_uuid"]) for feed in direct if feed.fields.get("node_uuid")
    ))
    feeds_by_node: dict[str, list[RecordDTO]] = {}
    power_sources = set()
    for feed in related("PowerFeed", "node_uuid", affected_node_uuids):
        feeds_by_node.setdefault(str(feed.fields["node_uuid"]), []).append(feed)
        if feed.fields.get("ups_id"):
            power_sources.add(str(feed.fields["ups_id"]))
    devices = related("UpsDevice", "id", sorted(power_sources))
    conns = related("UpsConnection", "ups_id", sorted(power_sources))
    reqs_all = related("NodePowerRequirement", "node_uuid", affected_node_uuids)
    device_map = {str(d.key.id): d for d in devices}
    conn_map = {str(c.fields["ups_id"]): c for c in conns}
    req_by_node = {str(r.fields.get("node_uuid") or ""): r for r in reqs_all if r.fields.get("node_uuid")}
    safety_margin = read_safety_margin_seconds(ctx)

    node_evals: dict[str, NodeRedundancyEvaluation] = {}
    non_redundant_nodes: list[str] = []
    for nu in affected_node_uuids:
        ev = evaluate_node_redundancy_from_records(
            node_uuid=nu,
            feeds=feeds_by_node.get(nu, ()),
            requirement=req_by_node.get(nu),
            device_map=device_map,
            conn_map=conn_map,
            safety_margin_seconds=safety_margin,
        )
        node_evals[nu] = ev
        if not ev.redundancy_ok:
            non_redundant_nodes.append(nu)
    ordered_nodes = order_nodes_for_shutdown(node_evals, non_redundant_nodes)

    rules_all = related("PolicyRule", "policy_id", (str(p.key.id) for p in matching_policies),
                        DataFilter("enabled", "eq", True))
    rules_by_policy: dict[str, list[RecordDTO]] = {}
    for r in rules_all:
        rules_by_policy.setdefault(str(r.fields.get("policy_id") or ""), []).append(r)

    created_run_ids: list[str] = []
    now_ts = now_dt.timestamp()
    policy_ids = tuple(str(p.key.id) for p in matching_policies if str(p.key.id) in rules_by_policy)
    recent = _recent_policy_runs(ctx.data.repository("ProtectionRun"), ups_id, policy_ids)
    for policy in matching_policies:
        policy_id = str(policy.key.id)
        pf = policy.fields
        dry_run = bool(pf.get("dry_run", False))
        cooldown = int(pf.get("cooldown_seconds") if pf.get("cooldown_seconds") is not None else 300)

        existing_runs = recent.get(policy_id, ())
        skip_due_to_active_or_cooldown = False
        for er in existing_runs:
            est = str(er.fields.get("state") or "")
            if est in {"pending", "scheduled", "running"}:
                skip_due_to_active_or_cooldown = True
                break
            started_at = er.fields.get("started_at")
            if est != "cancelled" and isinstance(started_at, datetime):
                st_dt = started_at if started_at.tzinfo else started_at.replace(tzinfo=timezone.utc)
                if (now_ts - st_dt.timestamp()) < cooldown:
                    skip_due_to_active_or_cooldown = True
                    break
        if skip_due_to_active_or_cooldown:
            continue

        rule_dtos = rules_by_policy.get(policy_id, [])
        if not rule_dtos:
            continue
        parsed_rules: list[PolicyRuleInput] = []
        for rdto in rule_dtos:
            rf = _extract_rule_fields(rdto)
            parsed_rules.append(
                PolicyRuleInput(
                    rule_id=str(rf["id"]),
                    order_index=int(rf["order_index"]),  # type: ignore[arg-type]
                    trigger_kind=str(rf["trigger_kind"]),
                    trigger_params=dict(rf["trigger_params"]),  # type: ignore[arg-type]
                    action_kind=str(rf["action_kind"]),
                    action_params=dict(rf["action_params"]),  # type: ignore[arg-type]
                    delay_seconds=int(rf["delay_seconds"]),  # type: ignore[arg-type]
                    priority=int(rf["priority"]),  # type: ignore[arg-type]
                    depends_on_rule_ids=tuple(rf["depends_on_rule_ids"]),  # type: ignore[arg-type]
                    require_approval=bool(rf["require_approval"]),
                    enabled=bool(rf["enabled"]),
                )
            )
        ordered_rules = _toposort_policy_rules(parsed_rules)
        matched_rules = [
            rule
            for rule in ordered_rules
            if _rule_matches_trigger(
                trigger_kind=rule.trigger_kind,
                trigger_params=rule.trigger_params,
                parsed=parsed,
                summary_status=summary_status,
                conn_state=conn_state,
                battery_charge=battery_charge,
                battery_runtime_seconds=battery_runtime,
                ups_load=ups_load,
            )
        ]
        if not matched_rules:
            continue

        planned_actions: list[tuple[PolicyRuleInput, str, str]] = []
        for rule in matched_rules:
            if rule.action_kind in {"stop_tasks", "stop_vms", "shutdown_node"}:
                for nu in ordered_nodes:
                    planned_actions.append((rule, nu, nu))
            elif rule.action_kind == "run_hook":
                target_node = str(rule.action_params.get("node_uuid") or "")
                if target_node:
                    if target_node in ordered_nodes:
                        planned_actions.append((rule, target_node, target_node))
                elif not affected_node_uuids or ordered_nodes or bool(rule.action_params.get("ignore_redundancy", False)):
                    planned_actions.append((rule, "", ups_id))
            elif rule.action_kind == "ups_shutdown_return":
                if not affected_node_uuids or ordered_nodes:
                    planned_actions.append((rule, "", ups_id))
            else:
                planned_actions.append((rule, ordered_nodes[0] if ordered_nodes else "", ups_id))

        if not planned_actions:
            continue

        trigger_reason = f"{matched_rules[0].trigger_kind}:{summary_status}"
        run_idem = f"run:{policy_id}:{ups_id}:{int(now_ts)}"
        run_state_initial = "completed" if dry_run else "scheduled"

        with ctx.data.transaction() as tx:
            run_dto = tx.repository("ProtectionRun").create(
                CreateRecord(
                    {
                        "policy_id": policy_id,
                        "ups_id": ups_id,
                        "state": run_state_initial,
                        "trigger_reason": trigger_reason,
                        "context_json": {"dry_run": dry_run, "non_redundant_nodes": ordered_nodes},
                        "finished_at": now_dt if dry_run else None,
                    }
                ),
                idempotency_key=run_idem,
            )
            run_id = str(run_dto.key.id)
            if run_dto.created:
                for idx, (rule, node_uuid, target_ref) in enumerate(planned_actions):
                    action_id = uuid4().hex
                    init_state = (
                        "dry_run"
                        if dry_run
                        else ("pending" if rule.require_approval else "scheduled")
                    )
                    due_at_ts = now_ts + int(rule.delay_seconds)
                    tx.repository("ActionExecution").create(
                        CreateRecord(
                            {
                                "run_id": run_id,
                                "ups_id": ups_id,
                                "node_uuid": node_uuid,
                                "action_kind": rule.action_kind,
                                "target_ref": target_ref,
                                "state": init_state,
                                "payload_json": {
                                    "action_id": action_id,
                                    "rule_id": rule.rule_id,
                                    "delay_seconds": int(rule.delay_seconds),
                                    "due_at_ts": due_at_ts,
                                    "depends_on_rule_ids": list(rule.depends_on_rule_ids),
                                    "action_params": dict(rule.action_params),
                                },
                                "result_json": {"dry_run": True} if dry_run else {},
                            }
                        ),
                        idempotency_key=f"{run_id}:{action_id}",
                    )
                tx.repository("UpsEvent").create(
                    CreateRecord(
                        {
                            "ups_id": ups_id,
                            "event_code": "ups.protection.triggered",
                            "severity": "warning",
                            "title": f"触发保护策略 {pf.get('name')}",
                            "message": f"原因: {trigger_reason}，计划动作 {len(planned_actions)} 项",
                            "raw_status": parsed.raw_status,
                            "metadata_json": {"run_id": run_id, "policy_id": policy_id, "dry_run": dry_run},
                        }
                    ),
                    idempotency_key=f"evt:run:{run_id}",
                )

        if run_dto.created:
            created_run_ids.append(run_id)
            ctx.events.publish(
                EVENT_PROTECTION_TRIGGERED,
                {"run_id": run_id, "policy_id": policy_id, "ups_id": ups_id, "dry_run": dry_run},
            )
            write_audit(
                ctx,
                0,
                AUDIT_PROTECTION_RUN,
                {"run_id": run_id, "policy_id": policy_id, "ups_id": ups_id, "actions": len(planned_actions)},
            )
            if not dry_run:
                ctx.workers.enqueue("default", VALIDITY_SWEEP_TASK_TYPE, {}, idempotency_key=f"protection:{run_id}")

    return created_run_ids


def sweep_protection_runs(ctx: PluginContext, *, now: datetime | None = None) -> int:
    """周期巡检活跃保护运行：推进到期动作并在市电恢复去抖期满后自动取消。

    同时兜底把仍有 running 动作（排除节点恢复类）的运行纳回巡检范围，
    并顺带触发维护租约清理扫描。

    Args:
        ctx: 插件请求上下文。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        本轮巡检的活跃保护运行数量。
    """
    ref_now = now or datetime.now(timezone.utc)
    from .recovery_service import sweep_workload_lease_cleanup
    sweep_workload_lease_cleanup(ctx)
    active_runs = read_all(ctx.data.repository("ProtectionRun"), DataQuery(filters=(DataFilter("state", "in", ["pending", "scheduled", "running"]),), page=1, page_size=100)).records
    active_runs = list(active_runs)
    known_ids = {str(run.key.id) for run in active_runs}
    inflight = read_all(ctx.data.repository("ActionExecution"), DataQuery(filters=(DataFilter("state", "eq", "running"),), page=1, page_size=100)).records
    for action in inflight:
        if action.fields.get("action_kind") == "recover_node":
            continue
        run_id = str(action.fields.get("run_id") or "")
        if run_id and run_id not in known_ids:
            run = ctx.data.repository("ProtectionRun").get(key=RecordKey(run_id))
            if run is not None:
                active_runs.append(run)
                known_ids.add(run_id)
    if not active_runs:
        return 0

    devices = read_all(ctx.data.repository("UpsDevice"), DataQuery(page=1, page_size=100)).records
    conns = read_all(ctx.data.repository("UpsConnection"), DataQuery(page=1, page_size=100)).records
    device_map = {str(d.key.id): d for d in devices}
    conn_map = {str(c.fields.get("ups_id") or ""): c for c in conns if c.fields.get("ups_id")}

    checked_ups: set[str] = set()
    for run in active_runs:
        uid = str(run.fields.get("ups_id") or "")
        if not uid or uid in checked_ups:
            continue
        checked_ups.add(uid)
        dev = device_map.get(uid)
        conn = conn_map.get(uid)
        summary_status = str(dev.fields.get("summary_status") or "") if dev else ""
        raw_status = str(dev.fields.get("raw_status") or "") if dev else ""
        conn_state = str(conn.fields.get("state") or "") if conn else ""
        parsed = parse_ups_status(raw_status)
        is_healthy_ol = (
            conn_state == UpsConnectionState.CONNECTED.value
            and summary_status in {UpsSummaryStatus.ONLINE.value, UpsSummaryStatus.CHARGING.value}
            and not parsed.is_on_battery
            and not parsed.is_overload
            and not parsed.is_alarm
            and not parsed.is_fsd
        )
        _cancel_runs_on_recovery_if_debounced(ctx, ups_id=uid, is_healthy_ol=is_healthy_ol, now_dt=ref_now)

    for run in active_runs:
        _execute_due_actions_for_run(ctx, run_id=str(run.key.id), now_dt=ref_now)
    return len(active_runs)


# ===== 策略快照签名与版本下发 + 离线执行补报 =====


def _get_or_create_policy_hmac_key(ctx: PluginContext) -> str:
    """读取策略快照签名密钥，不存在时生成并写入密钥库。

    Args:
        ctx: 插件请求上下文。

    Returns:
        用于 HMAC-SHA256 签名的密钥字符串。
    """
    try:
        resolved = ctx.secrets.resolve(SECRET_NAMESPACE, POLICY_HMAC_SECRET_KEY)
        if isinstance(resolved, SecretResolveResult):
            val = resolved.value
        elif isinstance(resolved, Mapping):
            val = str(resolved.get("value") or "")
        else:
            val = resolved if isinstance(resolved, str) else ""
        if val:
            return val
    except (PluginNotFoundError, KeyError):
        pass
    new_key = secrets.token_hex(32)
    ctx.secrets.store(
        namespace=SECRET_NAMESPACE,
        key=POLICY_HMAC_SECRET_KEY,
        value=new_key,
        metadata={"purpose": "ups_protection_policy_hmac"},
    )
    return new_key


def _next_policy_snapshot_version(ctx: PluginContext) -> int:
    """以乐观锁自增并返回下一个策略快照版本号。

    并发竞争时最多重试 8 次，仍失败则抛出版本冲突。

    Args:
        ctx: 插件请求上下文。

    Returns:
        单调递增的快照版本号。

    Raises:
        UpsConflictError: 版本记录丢失或竞争持续繁忙。
    """
    repository = ctx.data.repository("PolicySnapshotState")
    key = RecordKey(str(uuid5(NAMESPACE_URL, "ups-core:policy-snapshot-sequence")))
    state = repository.get(key=key)
    if state is None:
        try:
            state = repository.create(CreateRecord({"value": int(ctx.settings.get(POLICY_VERSION_SETTING_KEY) or 0)}), idempotency_key="policy-snapshot-sequence", key=key)
        except PluginConflictError:
            state = repository.get(key=key)
            if state is None:
                raise
    for _attempt in range(8):
        next_version = int(state.fields["value"]) + 1
        try:
            repository.update(state.key, UpdateRecord({"value": next_version}), expected_version=state.version)
            return next_version
        except PluginConflictError:
            state = repository.get(key=state.key)
            if state is None:
                raise UpsConflictError("保护策略版本记录已变化")
    raise UpsConflictError("保护策略版本竞争繁忙，请重试")


def compute_policy_signature(signable: Mapping[str, object], hmac_key: str) -> str:
    """对策略快照载荷计算标准 HMAC-SHA256 十六进制签名。

    Args:
        signable: 待签名的规范化载荷映射。
        hmac_key: 签名密钥字符串。

    Returns:
        十六进制签名字符串。
    """
    canonical = json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _resolve_nut_lb_thresholds(
    cap: RecordDTO | None,
    conn: RecordDTO | None,
    shutdown_seconds: int,
) -> tuple[int, int]:
    """推导下发给 NUT 的低电量（LB）阈值，保证早于宿主保护动作触发。

    Args:
        cap: UPS 能力记录，可为 None。
        conn: UPS 接入连接记录，可为 None，其参数可覆盖默认阈值。
        shutdown_seconds: 节点关机延时秒数，用于推算续航阈值。

    Returns:
        二元组，分别为低电量百分比阈值与低续航秒数阈值。
    """
    lb_charge = 15
    lb_runtime = max(60, min(180, int(shutdown_seconds)))
    if conn is not None:
        params = _load_json(conn.fields.get("params_json"), {})
        if isinstance(params, dict):
            if params.get("override.battery.charge.low") is not None:
                lb_charge = int(float(params["override.battery.charge.low"]))
            if params.get("override.battery.runtime.low") is not None:
                lb_runtime = int(float(params["override.battery.runtime.low"]))
    if cap is not None:
        rw = _load_json(cap.fields.get("writable_vars_json"), {})
        if isinstance(rw, dict):
            c_meta = rw.get("battery.charge.low")
            if isinstance(c_meta, dict) and c_meta.get("value") is not None:
                try:
                    lb_charge = int(float(c_meta["value"]))
                except (TypeError, ValueError):
                    pass
            r_meta = rw.get("battery.runtime.low")
            if isinstance(r_meta, dict) and r_meta.get("value") is not None:
                try:
                    lb_runtime = int(float(r_meta["value"]))
                except (TypeError, ValueError):
                    pass
    return (max(5, min(80, lb_charge)), max(30, min(1800, lb_runtime)))


def sync_protection_policy_snapshots(
    ctx: PluginContext,
    *,
    target_node_uuid: str = "",
) -> dict[str, object]:
    """生成并签名下发保护策略快照，强制宿主保护阈值早于 NUT 低电量阈值。

    快照按节点维度聚合供电馈线、电源需求、策略与规则，并附带签名与版本号，
    供节点侧 ups-guard 离线校验后执行。

    Args:
        ctx: 插件请求上下文。
        target_node_uuid: 仅下发指定节点的快照，为空时下发全部节点。

    Returns:
        含下发节点数、策略版本与签名的结果字典。

    Raises:
        UpsConflictError: 快照版本自增持续竞争失败。
    """
    conns = read_all(ctx.data.repository("UpsConnection"), DataQuery(page=1, page_size=100)).records
    caps = read_all(ctx.data.repository("UpsCapability"), DataQuery(page=1, page_size=100)).records
    feeds = read_all(ctx.data.repository("PowerFeed"), DataQuery(page=1, page_size=100)).records
    reqs = read_all(ctx.data.repository("NodePowerRequirement"), DataQuery(page=1, page_size=100)).records
    policies = read_all(ctx.data.repository("ProtectionPolicy"), DataQuery(filters=(DataFilter("enabled", "eq", True),), page=1, page_size=200)).records
    rules_all = read_all(ctx.data.repository("PolicyRule"), DataQuery(filters=(DataFilter("enabled", "eq", True),), page=1, page_size=100)).records

    conn_map = {str(c.fields.get("ups_id") or ""): c for c in conns if c.fields.get("ups_id")}
    cap_map = {str(c.fields.get("ups_id") or ""): c for c in caps if c.fields.get("ups_id")}
    req_map = {str(r.fields.get("node_uuid") or ""): r for r in reqs if r.fields.get("node_uuid")}
    rules_by_policy: dict[str, list[dict[str, object]]] = {}
    for r in rules_all:
        rules_by_policy.setdefault(str(r.fields.get("policy_id") or ""), []).append(_extract_rule_fields(r))

    feeds_by_node: dict[str, list[RecordDTO]] = {}
    for feed in feeds:
        if not bool(feed.fields.get("enabled", True)):
            continue
        nu = str(feed.fields.get("node_uuid") or "")
        if nu:
            feeds_by_node.setdefault(nu, []).append(feed)

    target_nodes = sorted(set(feeds_by_node.keys()) | set(req_map.keys()))
    if target_node_uuid:
        target_nodes = [n for n in target_nodes if n == target_node_uuid] or [target_node_uuid]

    safety_margin = read_safety_margin_seconds(ctx)
    debounce_seconds = _read_recovery_debounce_seconds(ctx)
    hmac_key = _get_or_create_policy_hmac_key(ctx)
    policy_version = _next_policy_snapshot_version(ctx)
    issued_at = int(time.time())
    expires_at = issued_at + 86400 * 30

    snapshots: list[dict[str, object]] = []
    for node_uuid in target_nodes:
        req = req_map.get(node_uuid)
        rf = req.fields if req is not None else {}
        min_supplies = int(rf.get("min_supplies") or 1)
        priority = int(rf.get("priority") if rf.get("priority") is not None else 100)
        shutdown_seconds = int(rf.get("shutdown_seconds") or 120)
        raw_deps = _load_json(rf.get("depends_on_json"), [])
        depends_on = [str(x) for x in raw_deps] if isinstance(raw_deps, list) else []

        node_feeds = feeds_by_node.get(node_uuid, [])
        feed_entries: list[dict[str, object]] = []
        ups_ids_for_node: set[str] = set()
        max_lb_charge = 15
        max_lb_runtime = 60

        for feed in node_feeds:
            ff = feed.fields
            uid = str(ff.get("ups_id") or "")
            ups_ids_for_node.add(uid)
            conn = conn_map.get(uid)
            cap = cap_map.get(uid)
            lb_c, lb_r = _resolve_nut_lb_thresholds(cap, conn, shutdown_seconds)
            max_lb_charge = max(max_lb_charge, lb_c)
            max_lb_runtime = max(max_lb_runtime, lb_r)
            cf = conn.fields if conn is not None else {}
            access_mode = str(cf.get("access_mode") or "host")
            ups_name = str(cf.get("ups_name") or f"ups_{uid.replace('-', '')[:16]}")
            upsd_port = 13493 if access_mode in {"host", "network"} else 3493
            feed_entries.append(
                {
                    "feed_id": str(feed.key.id),
                    "ups_id": uid,
                    "ups_name": ups_name,
                    "access_mode": access_mode,
                    "connection_node_uuid": str(cf.get("node_uuid") or ""),
                    "offline_eligible": access_mode == "node" and str(cf.get("node_uuid") or "") == node_uuid,
                    "upsd_host": "127.0.0.1",
                    "upsd_port": upsd_port,
                    "secret_ref": str(cf.get("secret_ref") or ""),
                    "psu_slot": str(ff.get("psu_slot") or "psu1"),
                    "weight": max(1, int(ff.get("weight") or 1)),
                    "enabled": True,
                    "nut_lb_charge_pct": lb_c,
                    "nut_lb_runtime_seconds": lb_r,
                }
            )

        # 提取策略中的阈值，并强制 guard 早于 NUT LB 阈值
        configured_guard_pct = 20
        configured_guard_runtime = shutdown_seconds + safety_margin
        configured_delay = 10
        trigger_on_battery = False
        stop_vms = False
        shutdown_node = False
        offline_actions: list[dict[str, object]] = []
        node_policies_payload: list[dict[str, object]] = []

        for pol in policies:
            pf = pol.fields
            if pf.get("dry_run"):
                continue
            scope_kind = str(pf.get("scope_kind") or "global")
            target_ups_ids = _load_json(pf.get("target_ups_ids_json"), [])
            target_set = {str(x) for x in target_ups_ids} if isinstance(target_ups_ids, list) else set()
            if scope_kind != "global" and ups_ids_for_node and not (ups_ids_for_node & target_set):
                continue
            p_rules = rules_by_policy.get(str(pol.key.id), [])
            for r in p_rules:
                tk = str(r.get("trigger_kind") or "")
                tp = r.get("trigger_params") if isinstance(r.get("trigger_params"), dict) else {}
                ak = str(r.get("action_kind") or "")
                if r.get("require_approval") or r.get("depends_on_rule_ids") or ak not in {"shutdown_node", "stop_vms"} or tk not in {"on_battery", "low_battery", "runtime_below", "overload", "ups_fault"}:
                    continue
                offline_actions.append({"action_kind": ak, "trigger_kind": tk, "trigger_params": tp, "ups_ids": sorted(ups_ids_for_node if scope_kind == "global" else ups_ids_for_node & target_set), "delay_seconds": max(0, int(r.get("delay_seconds") or 0))})
                stop_vms = stop_vms or ak == "stop_vms"
                shutdown_node = shutdown_node or ak == "shutdown_node"
                if tk == "on_battery":
                    trigger_on_battery = True
                if tk == "low_battery":
                    val = int(float(tp.get("threshold") or tp.get("battery_charge") or 20))
                    configured_guard_pct = max(configured_guard_pct, val)
                if tk == "runtime_below":
                    val = int(float(tp.get("seconds") or tp.get("threshold") or configured_guard_runtime))
                    configured_guard_runtime = max(configured_guard_runtime, val)
                if ak == "shutdown_node":
                    configured_delay = min(configured_delay, int(r.get("delay_seconds") or 0)) if configured_delay else int(r.get("delay_seconds") or 0)
            node_policies_payload.append(_serialize_policy(pol, ()))

        guard_low_battery_pct = min(95, max(configured_guard_pct, max_lb_charge + 5))
        guard_runtime_below_seconds = max(configured_guard_runtime, max_lb_runtime + 30, shutdown_seconds + safety_margin)

        offline_supported = bool(feed_entries) and not depends_on and all(entry["offline_eligible"] for entry in feed_entries)
        rules_payload = {
            "node_uuid": node_uuid,
            "min_supplies": min_supplies,
            "priority": priority,
            "depends_on": depends_on,
            "shutdown_seconds": shutdown_seconds,
            "safety_margin_seconds": safety_margin,
            "recovery_debounce_seconds": debounce_seconds,
            "feeds": feed_entries,
            "offline_supported": offline_supported,
            "offline_actions": offline_actions if offline_supported else [],
            "thresholds": {
                "guard_low_battery_pct": guard_low_battery_pct,
                "guard_runtime_below_seconds": guard_runtime_below_seconds,
                "nut_lb_charge_pct": max_lb_charge,
                "nut_lb_runtime_seconds": max_lb_runtime,
                "trigger_on_battery": trigger_on_battery,
                "delay_seconds": max(0, configured_delay),
                "stop_vms": stop_vms and offline_supported,
                "virsh_timeout_seconds": 30,
                "shutdown_node": shutdown_node and offline_supported,
            },
            "upsmon": {
                "minsupplies": min_supplies,
                "powervalue": sum(int(f["weight"]) for f in feed_entries) if feed_entries else 1,
                "monitors": [
                    {
                        "ups_id": f["ups_id"],
                        "ups_name": f["ups_name"],
                        "powervalue": f["weight"],
                        "upsd_host": f["upsd_host"],
                        "upsd_port": f["upsd_port"],
                    }
                    for f in feed_entries
                ],
            },
            "policies_count": len(node_policies_payload),
        }
        nonce = secrets.token_hex(16)
        policy_id = f"ups-policy-{node_uuid}"
        signable = {
            "policy_id": policy_id,
            "policy_version": policy_version,
            "rules": rules_payload,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "nonce": nonce,
        }
        signature = compute_policy_signature(signable, hmac_key)
        snapshots.append(
            {
                "node_uuid": node_uuid,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "nonce": nonce,
                "signature": signature,
                "rules": rules_payload,
            }
        )

    invoke_hook(ctx,
        HOOK_DRIVER_SYNC_POLICY,
        snapshots=snapshots,
        hmac_key=hmac_key,
        policy_version=policy_version,
    )

    ctx.events.publish(
        EVENT_POLICY_SYNCED,
        {"policy_version": policy_version, "snapshot_count": len(snapshots)},
    )
    return {
        "policy_version": policy_version,
        "snapshot_count": len(snapshots),
        "snapshots": snapshots,
    }


def _sync_policy_quietly(ctx: PluginContext) -> None:
    """静默触发策略快照同步，异常不影响主业务流程。

    Args:
        ctx: 插件请求上下文。

    Returns:
        无返回值。
    """
    try:
        sync_protection_policy_snapshots(ctx)
    except Exception:
        return


def record_offline_protection_run(
    ctx: PluginContext,
    report: OfflineRunReportInput,
) -> dict[str, object]:
    """接收节点 ups-guard 离线补报的执行记录，幂等写入 ProtectionRun/ActionExecution/UpsEvent。"""
    ups_id = report.ups_id
    if not ups_id:
        feeds = ctx.data.repository("PowerFeed").list(
            DataQuery(filters=(DataFilter("node_uuid", "eq", report.node_uuid),), page=1, page_size=1)
        ).records
        if feeds:
            ups_id = str(feeds[0].fields.get("ups_id") or "")
    policy_id = report.policy_id or str(uuid4())
    if not ups_id:
        ups_id = str(uuid4())

    existing_runs = read_all(ctx.data.repository("ProtectionRun"), DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page=1, page_size=200)).records
    for er in existing_runs:
        ctx_obj = _load_json(er.fields.get("context_json"), {})
        if isinstance(ctx_obj, dict) and ctx_obj.get("offline_run_id") == report.offline_run_id:
            return {"recorded": True, "created": False, "run_id": str(er.key.id)}

    finished_dt: datetime | None = None
    if report.finished_at:
        try:
            finished_dt = datetime.fromisoformat(report.finished_at.replace("Z", "+00:00"))
        except ValueError:
            finished_dt = None
    if finished_dt is None and report.state in {"completed", "cancelled", "failed"}:
        finished_dt = datetime.now(timezone.utc)

    idem_run = f"offline:{report.offline_run_id}"
    with ctx.data.transaction() as tx:
        run_dto = tx.repository("ProtectionRun").create(
            CreateRecord(
                {
                    "policy_id": policy_id,
                    "ups_id": ups_id,
                    "state": report.state,
                    "trigger_reason": f"offline:{report.source}:{report.trigger_reason}"[:256],
                    "context_json": {
                        "offline": True,
                        "offline_run_id": report.offline_run_id,
                        "node_uuid": report.node_uuid,
                        "source": report.source,
                        "started_at": report.started_at,
                        "finished_at": report.finished_at,
                    },
                    "finished_at": finished_dt,
                }
            ),
            idempotency_key=idem_run,
        )
        run_id = str(run_dto.key.id)
        if run_dto.created:
            for idx, act in enumerate(report.actions):
                tx.repository("ActionExecution").create(
                    CreateRecord(
                        {
                            "run_id": run_id,
                            "ups_id": ups_id,
                            "node_uuid": act.node_uuid,
                            "action_kind": act.action_kind,
                            "target_ref": act.target_ref or act.node_uuid,
                            "state": act.state,
                            "error_message": act.error_message[:500],
                            "payload_json": {"offline": True, "source": report.source},
                            "result_json": dict(act.result),
                        }
                    ),
                    idempotency_key=f"{run_id}:offline:{idx}:{act.action_kind}",
                )
            tx.repository("UpsEvent").create(
                CreateRecord(
                    {
                        "ups_id": ups_id,
                        "event_code": "ups.protection.offline_run",
                        "severity": "warning",
                        "title": f"节点离线保护补报 ({report.source})",
                        "message": f"节点 {report.node_uuid} 在离线期间执行状态 {report.state}：{report.trigger_reason}",
                        "metadata_json": {
                            "offline_run_id": report.offline_run_id,
                            "node_uuid": report.node_uuid,
                            "run_id": run_id,
                            "source": report.source,
                        },
                    }
                ),
                idempotency_key=f"evt:offline:{report.offline_run_id}",
            )

    if run_dto.created:
        publish_ups_status_stream(
            ctx,
            "ups.protection.offline_reported",
            {"runId": run_id, "nodeUuid": report.node_uuid, "state": report.state},
        )
        write_audit(
            ctx,
            0,
            AUDIT_PROTECTION_RUN,
            {"run_id": run_id, "offline_run_id": report.offline_run_id, "node_uuid": report.node_uuid, "source": report.source},
        )
    return {"recorded": True, "created": bool(run_dto.created), "run_id": run_id}
