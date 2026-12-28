"""UPS 自检预检、持久化执行状态与定时配置。"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
import hashlib

from src.plugin_sdk import PluginContext
from src.plugin_sdk.data import CreateRecord, DataFilter, DataQuery, DataSort, RecordDTO, RecordKey, UpdateRecord
from src.plugin_sdk.errors import PluginConflictError

from ..constants import (
    AUDIT_TEST_RUN, AUDIT_TEST_SCHEDULE_UPDATE, EVENT_TEST_COMPLETED, EVENT_TEST_SKIPPED,
    EVENT_TEST_STARTED, PERM_CONTROL, TEST_EXECUTION_TASK_TYPE, TEST_TYPE_TO_INSTCMD,
)
from ..serializers import StartTestInput, TestListFilter, TestScheduleUpsertInput, ValidationInputError, validate_run_id_param
from ..status_parser import parse_ups_status
from .audit_service import write_audit
from .device_service import UpsConflictError, UpsNotFoundError, execute_ups_instcmd
from ..serializers import InstcmdInput
from .health_service import _parse_dt, evaluate_ups_health
from .redundancy_service import evaluate_node_redundancy_from_records, read_safety_margin_seconds


class UpsTestError(UpsConflictError):
    """包含稳定错误码的 UPS 测试拒绝结果。"""

    def __init__(self, code: str, *, status: int = 400) -> None:
        """保存业务错误码和 HTTP 状态。"""
        super().__init__(code)
        self.code = code
        self.status = status


def _rows(ctx: PluginContext, model: str, filters: tuple[DataFilter, ...] = ()) -> list[RecordDTO]:
    """按模型上限分页读取，避免静默截断拓扑与运行状态。"""
    rows: list[RecordDTO] = []
    page_number = 1
    while True:
        page = ctx.data.repository(model).list(DataQuery(filters=filters, page=page_number, page_size=100))
        rows.extend(page.records)
        if len(rows) >= page.total or not page.records:
            return rows
        page_number += 1


def _device(ctx: PluginContext, ups_id: str) -> RecordDTO:
    """读取指定的 UPS 设备记录。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        设备记录 DTO。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    record = ctx.data.repository("UpsDevice").get(key=RecordKey(ups_id))
    if record is None:
        raise UpsNotFoundError(ups_id)
    return record


def serialize_test_run(record: RecordDTO) -> dict[str, object]:
    """把自检运行记录序列化为有界对外视图，含测试前后的电量与续航测量值。

    Args:
        record: TestRun 记录 DTO。

    Returns:
        可序列化字典，结果摘要截断至 512 字符。
    """
    fields = record.fields
    return {
        "id": str(record.key.id), "ups_id": fields["ups_id"], "test_type": fields["test_type"],
        "state": fields["state"], "result_summary": str(fields.get("result_summary") or "")[:512],
        "source": fields.get("source", "manual"), "dispatch_state": fields.get("dispatch_state", "pending"),
        "before_charge": fields.get("before_charge"), "before_runtime": fields.get("before_runtime"),
        "after_charge": fields.get("after_charge"), "after_runtime": fields.get("after_runtime"),
        "started_at": str(fields.get("started_at") or ""), "finished_at": str(fields.get("finished_at") or ""),
        "version": record.version,
    }


def evaluate_test_precheck(ctx: PluginContext, ups_id: str, data: StartTestInput, *, ignore_run_id: str = "") -> dict[str, object]:
    """执行自检前置检查，逐项评估设备能力、供电状态、真实冗余与保护冲突。

    冗余评估会区分「无备用供电路径」与「供电冗余不足」两类节点，
    单路径节点需调用方显式确认后才允许继续。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        data: 自检参数，含类型、电量与负载阈值。
        ignore_run_id: 需要忽略的运行标识，用于 worker 复核自身时排除自身占用。

    Returns:
        含 allowed 总判定、checks 明细、single_path_nodes 与
        insufficient_nodes 的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    device = _device(ctx, ups_id)
    fields = device.fields
    connections = _rows(ctx, "UpsConnection", (DataFilter("ups_id", "eq", ups_id),))
    caps = _rows(ctx, "UpsCapability", (DataFilter("ups_id", "eq", ups_id),))
    commands = caps[0].fields.get("instcmds_json", []) if caps else []
    if isinstance(commands, str):
        import json
        commands = json.loads(commands)
    parsed = parse_ups_status(str(fields.get("raw_status") or ""))
    now = datetime.now(timezone.utc)
    last_seen = _parse_dt(fields.get("last_seen_at"))
    fresh = bool(connections) and all(
        bool(conn.fields.get("enabled", True)) and conn.fields.get("state") == "connected"
        and last_seen is not None
        and 0 <= (now - last_seen).total_seconds() <= 3 * int(conn.fields.get("poll_interval") or 10)
        for conn in connections
    )
    charge = fields.get("battery_charge")
    load = fields.get("ups_load")
    checks: list[dict[str, object]] = []

    def check(name: str, ok: bool) -> None:
        """追加一条检查结果，未通过时以检查项名作为原因码。"""
        checks.append({"check": name, "ok": bool(ok), "reason": "ok" if ok else name})

    command = TEST_TYPE_TO_INSTCMD.get(data.test_type, "")
    check("capability", bool(command) and isinstance(commands, list) and command in commands)
    check("online", bool(fields.get("enabled", True)) and fresh and parsed.is_on_line and not any((
        parsed.is_on_battery, parsed.is_stale, parsed.is_off, parsed.is_low_battery,
        parsed.is_fsd, parsed.is_overload, parsed.is_alarm, parsed.is_calibrating,
    )))
    check("battery_charge", isinstance(charge, (float, int)) and not isinstance(charge, bool) and charge >= max(90, data.min_battery_charge))
    check("load", isinstance(load, (float, int)) and not isinstance(load, bool) and 0 <= load <= min(80, data.max_ups_load))

    all_feeds = _rows(ctx, "PowerFeed")
    affected = {str(feed.fields["node_uuid"]) for feed in all_feeds if str(feed.fields.get("ups_id")) == ups_id and feed.fields.get("enabled", True)}
    devices = {str(row.key.id): row for row in _rows(ctx, "UpsDevice") if str(row.key.id) != ups_id}
    conn_map = {str(row.fields["ups_id"]): row for row in _rows(ctx, "UpsConnection")}
    requirements = {str(row.fields["node_uuid"]): row for row in _rows(ctx, "NodePowerRequirement")}
    single_path_nodes: list[str] = []
    insufficient_nodes: list[str] = []
    for node in sorted(affected):
        node_feeds = [row for row in all_feeds if str(row.fields["node_uuid"]) == node and row.fields.get("enabled", True)]
        evaluation = evaluate_node_redundancy_from_records(
            node_uuid=node, feeds=node_feeds, requirement=requirements.get(node),
            device_map=devices, conn_map=conn_map, safety_margin_seconds=read_safety_margin_seconds(ctx),
        )
        alternate_sources = {str(row.fields["ups_id"]) for row in node_feeds if str(row.fields["ups_id"]) != ups_id}
        if not alternate_sources:
            single_path_nodes.append(node)
        elif not evaluation.redundancy_ok:
            insufficient_nodes.append(node)
    confirmed = data.confirm_single_path and not data.scheduled
    check("redundancy", not insufficient_nodes and (not single_path_nodes or confirmed))
    active_protection = any(row.fields.get("state") not in {"completed", "cancelled", "failed", "succeeded", "skipped"} for row in _rows(ctx, "ProtectionRun"))
    check("protection_conflict", not active_protection)
    running = _rows(ctx, "TestRun", (DataFilter("ups_id", "eq", ups_id), DataFilter("state", "eq", "running")))
    check("single_flight", not any(str(row.key.id) != ignore_run_id for row in running))
    return {"allowed": all(item["ok"] for item in checks), "checks": checks, "single_path_nodes": single_path_nodes, "insufficient_nodes": insufficient_nodes}


def list_test_runs(ctx: PluginContext, ups_id: str, filters: TestListFilter) -> dict[str, object]:
    """分页查询指定设备的自检运行历史，按开始时间倒序返回。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        filters: 列表筛选条件，含状态、页码与页大小。

    Returns:
        含 items 列表与 total 总数的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    _device(ctx, ups_id)
    query_filters = [DataFilter("ups_id", "eq", ups_id)]
    if filters.state:
        query_filters.append(DataFilter("state", "eq", filters.state))
    page = ctx.data.repository("TestRun").list(DataQuery(filters=tuple(query_filters), ordering=(DataSort("started_at", "desc"),), page=filters.page, page_size=filters.page_size))
    return {"items": [serialize_test_run(row) for row in page.records], "total": page.total}


def start_test(ctx: PluginContext, ups_id: str, data: StartTestInput, *, actor_user_id: int | None, idempotency_key: str) -> dict[str, object]:
    """发起一次设备自检：先做幂等与前置检查，再在事务内占用测试槽并排队执行。

    预检未通过时，手动请求直接拒绝，定时请求记录为 skipped。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        data: 自检参数。
        actor_user_id: 发起用户标识，定时触发时为创建者标识。
        idempotency_key: 客户端幂等键。

    Returns:
        自检运行记录的序列化视图。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsTestError: 能力不支持、已有测试在跑、幂等键冲突或前置检查未通过。
    """
    device = _device(ctx, ups_id)
    idem = "test:" + hashlib.sha256(f"{ups_id}:{actor_user_id}:{idempotency_key}".encode()).hexdigest()
    prior = _rows(ctx, "TestRun", (DataFilter("idempotency_key", "eq", idem),))
    if prior:
        fields = prior[0].fields
        if fields["test_type"] != data.test_type or bool(fields.get("confirm_single_path")) != data.confirm_single_path or float(fields.get("min_battery_charge", 90)) != data.min_battery_charge or float(fields.get("max_ups_load", 80)) != data.max_ups_load or (fields.get("source") == "scheduled") != data.scheduled:
            raise UpsTestError("IDEMPOTENCY_CONFLICT", status=409)
        return serialize_test_run(prior[0])
    precheck = evaluate_test_precheck(ctx, ups_id, data)
    checks = precheck["checks"]
    assert isinstance(checks, list)
    failed = [item["check"] for item in checks if not item["ok"]]
    if "capability" in failed:
        raise UpsTestError("CAPABILITY_UNSUPPORTED")
    if "single_flight" in failed:
        raise UpsTestError("TEST_ALREADY_RUNNING", status=409)
    if failed and not data.scheduled:
        raise UpsTestError("TEST_PRECHECK_FAILED")
    state = "skipped" if failed else "running"
    snapshot = device.fields.get("last_snapshot_json") or {}
    baseline = str(snapshot.get("ups.test.result") or "")[:512] if isinstance(snapshot, Mapping) else ""
    with ctx.data.transaction() as tx:
        tx.repository("UpsDevice").update(RecordKey(ups_id), UpdateRecord({"health_score": int(device.fields.get("health_score") or 0)}), expected_version=device.version)
        active = tx.repository("TestRun").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id), DataFilter("state", "eq", "running")), page_size=1))
        if active.records:
            raise UpsTestError("TEST_ALREADY_RUNNING", status=409)
        record = tx.repository("TestRun").create(CreateRecord({
            "ups_id": ups_id, "test_type": data.test_type, "state": state,
            "source": "scheduled" if data.scheduled else "manual", "triggered_by_id": actor_user_id,
            "confirm_single_path": data.confirm_single_path, "before_charge": device.fields.get("battery_charge"),
            "min_battery_charge": data.min_battery_charge, "max_ups_load": data.max_ups_load,
            "before_runtime": device.fields.get("battery_runtime_seconds"), "baseline_result": baseline,
            "result_summary": ",".join(failed)[:512], "finished_at": datetime.now(timezone.utc) if failed else None,
        }), idempotency_key=idem)
    if record.created:
        if failed:
            _record_test_event(ctx, record, EVENT_TEST_SKIPPED)
        else:
            try:
                ctx.workers.enqueue("default", TEST_EXECUTION_TASK_TYPE, {"run_id": str(record.key.id)}, idempotency_key=idem)
            except Exception:
                _finish_test(ctx, record, "failed", "queue_unavailable")
                raise
        write_audit(ctx, actor_user_id, AUDIT_TEST_RUN, {"ups_id": ups_id, "run_id": str(record.key.id), "state": state})
    return serialize_test_run(record)


def _record_test_event(ctx: PluginContext, record: RecordDTO, code: str) -> None:
    """把自检状态变更持久化为 UPS 事件并向事件总线发布。

    以「运行标识 + 状态」作为幂等键，避免同一状态重复投递。

    Args:
        ctx: 插件请求上下文。
        record: TestRun 记录 DTO。
        code: 事件编码。

    Returns:
        无返回值。
    """
    ctx.data.repository("UpsEvent").create(CreateRecord({
        "ups_id": record.fields["ups_id"], "event_code": code,
        "severity": "warning" if record.fields["state"] in {"failed", "skipped"} else "info",
        "title": code, "message": str(record.fields.get("result_summary") or "")[:512],
        "metadata_json": {"run_id": str(record.key.id), "test_type": record.fields["test_type"]},
    }), idempotency_key=f"test-event:{record.key.id}:{record.fields['state']}")
    ctx.events.publish(code, {"ups_id": record.fields["ups_id"], "run_id": str(record.key.id), "state": record.fields["state"]})


def _finish_test(ctx: PluginContext, record: RecordDTO, state: str, summary: str) -> RecordDTO:
    """以 CAS 结束自检并同步健康评分，重复回采不会重复结算。

    Args:
        ctx: 插件请求上下文。
        record: 待结束的 TestRun 记录 DTO。
        state: 终态状态值。
        summary: 结果摘要，截断至 512 字符。

    Returns:
        结束后的 TestRun 记录 DTO。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    device = _device(ctx, str(record.fields["ups_id"]))
    with ctx.data.transaction() as tx:
        updated = tx.repository("TestRun").update(record.key, UpdateRecord({
            "state": state, "result_summary": summary[:512], "finished_at": datetime.now(timezone.utc),
            "after_charge": device.fields.get("battery_charge"), "after_runtime": device.fields.get("battery_runtime_seconds"),
        }), expected_version=record.version)
    _record_test_event(ctx, updated, EVENT_TEST_COMPLETED)
    evaluate_ups_health(ctx, str(record.fields["ups_id"]), sync_device=True)
    return updated


def execute_test_worker(ctx: PluginContext, payload: object) -> dict[str, object]:
    """自检执行 worker：复核权限与前置条件后，至多向设备发送一次测试命令。

    通过 dispatch_state 的 CAS 认领保证命令不会被重复下发；权限被回收或
    前置条件变化时直接把运行记录结算为 cancelled / skipped。

    Args:
        ctx: 插件请求上下文。
        payload: worker 载荷，必须仅含 run_id。

    Returns:
        自检运行记录的序列化视图。

    Raises:
        ValidationInputError: worker 载荷结构非法。
        UpsNotFoundError: 自检记录或设备不存在。
    """
    if not isinstance(payload, Mapping) or set(payload) != {"run_id"}:
        raise ValidationInputError("invalid_worker_payload")
    run_id = validate_run_id_param(payload["run_id"])
    record = ctx.data.repository("TestRun").get(key=RecordKey(run_id))
    if record is None:
        raise UpsNotFoundError(run_id)
    fields = record.fields
    if fields["state"] != "running" or fields.get("dispatch_state", "pending") != "pending":
        return serialize_test_run(record)
    actor = fields.get("triggered_by_id")
    if actor is None or not ctx.permissions.check(int(actor), PERM_CONTROL):
        return serialize_test_run(_finish_test(ctx, record, "cancelled", "permission_revoked"))
    data = StartTestInput(test_type=str(fields["test_type"]), confirm_single_path=bool(fields.get("confirm_single_path")), scheduled=fields.get("source") == "scheduled", min_battery_charge=float(fields.get("min_battery_charge", 90)), max_ups_load=float(fields.get("max_ups_load", 80)))
    if not evaluate_test_precheck(ctx, str(fields["ups_id"]), data, ignore_run_id=run_id)["allowed"]:
        return serialize_test_run(_finish_test(ctx, record, "skipped", "precheck_changed"))
    try:
        record = ctx.data.repository("TestRun").update(record.key, UpdateRecord({"dispatch_state": "claimed"}), expected_version=record.version)
    except PluginConflictError:
        latest = ctx.data.repository("TestRun").get(key=record.key)
        assert latest is not None
        return serialize_test_run(latest)
    try:
        response = execute_ups_instcmd(ctx, actor_user_id=int(actor or 0), ups_id=str(fields["ups_id"]), cmd_input=InstcmdInput(command=TEST_TYPE_TO_INSTCMD[data.test_type], params={}), idempotency_key=f"test-command:{run_id}", test_run_id=run_id)
    except Exception:
        _finish_test(ctx, record, "failed", "dispatch_failed")
        raise
    if not response.get("accepted"):
        return serialize_test_run(_finish_test(ctx, record, "failed", "command_rejected"))
    record = ctx.data.repository("TestRun").update(record.key, UpdateRecord({"dispatch_state": "sent"}), expected_version=record.version)
    _record_test_event(ctx, record, EVENT_TEST_STARTED)
    return serialize_test_run(record)


def sync_test_result(ctx: PluginContext, ups_id: str, *, now: datetime | None = None) -> dict[str, object]:
    """从设备最新快照推进运行中的自检结果，避免旧结果提前结束新测试。

    仅当快照结果相对基线发生变化且不含进行中提示时才结算；超过 8 小时
    未拿到结果判定为超时失败。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        含 updated 计数的字典。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    device = _device(ctx, ups_id)
    snapshot = device.fields.get("last_snapshot_json") or {}
    result = str(snapshot.get("ups.test.result") or "")[:512] if isinstance(snapshot, Mapping) else ""
    current_now = now or datetime.now(timezone.utc)
    changed = 0
    for record in _rows(ctx, "TestRun", (DataFilter("ups_id", "eq", ups_id), DataFilter("state", "eq", "running"))):
        started = _parse_dt(record.fields.get("started_at")) or current_now
        sent = record.fields.get("dispatch_state") == "sent"
        fresh_result = bool(result) and result != str(record.fields.get("baseline_result") or "")
        normalized = result.lower().strip()
        running_hint = any(token in normalized for token in ("progress", "running", "pending"))
        if sent and running_hint:
            ctx.data.repository("TestRun").update(record.key, UpdateRecord({"baseline_result": result}), expected_version=record.version)
            continue
        if sent and fresh_result and not running_hint:
            if any(token in normalized for token in ("fail", "error", "bad", "replace")):
                _finish_test(ctx, record, "failed", result)
                changed += 1
            elif normalized in {"ok", "passed", "success", "successful", "done and passed", "completed successfully", "test passed"}:
                _finish_test(ctx, record, "passed", result)
                changed += 1
        elif current_now - started > timedelta(hours=8):
            _finish_test(ctx, record, "failed", "result_timeout")
            changed += 1
    return {"updated": changed}


def get_test_schedule(ctx: PluginContext, ups_id: str) -> dict[str, object]:
    """读取已持久化的自检计划；未配置时返回安全默认值。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。

    Returns:
        自检计划字典，含启用开关、类型、周期、阈值与版本号。

    Raises:
        UpsNotFoundError: 设备不存在。
    """
    _device(ctx, ups_id)
    rows = _rows(ctx, "TestSchedule", (DataFilter("ups_id", "eq", ups_id),))
    if not rows:
        return {"enabled": False, "test_type": "quick", "interval_days": 30, "preferred_hour": 3, "min_battery_charge": 90, "max_ups_load": 80, "version": 0}
    return {**dict(rows[0].fields), "id": str(rows[0].key.id), "version": rows[0].version}


def save_test_schedule(ctx: PluginContext, ups_id: str, data: TestScheduleUpsertInput, *, actor_user_id: int) -> dict[str, object]:
    """通过设备 CAS 与计划 CAS 在同一事务内原子保存自检计划。

    新建时要求期望版本为 0，更新时按期望版本号做乐观锁校验。

    Args:
        ctx: 插件请求上下文。
        ups_id: UPS 设备标识。
        data: 计划保存参数，含期望版本号。
        actor_user_id: 操作者用户标识，用于审计。

    Returns:
        保存后的自检计划字典。

    Raises:
        UpsNotFoundError: 设备不存在。
        UpsConflictError: 版本号冲突。
    """
    device = _device(ctx, ups_id)
    fields = {"ups_id": ups_id, "enabled": data.enabled, "test_type": data.test_type, "interval_days": data.interval_days, "preferred_hour": data.preferred_hour, "min_battery_charge": data.min_battery_charge, "max_ups_load": data.max_ups_load, "created_by_id": actor_user_id}
    with ctx.data.transaction() as tx:
        tx.repository("UpsDevice").update(device.key, UpdateRecord({"health_score": device.fields.get("health_score", 100)}), expected_version=device.version)
        existing = tx.repository("TestSchedule").list(DataQuery(filters=(DataFilter("ups_id", "eq", ups_id),), page_size=1)).records
        if existing:
            tx.repository("TestSchedule").update(existing[0].key, UpdateRecord(fields), expected_version=data.expected_version)
        else:
            if data.expected_version != 0:
                raise UpsConflictError("VERSION_CONFLICT")
            tx.repository("TestSchedule").create(CreateRecord(fields), idempotency_key=f"test-schedule:{ups_id}")
    write_audit(ctx, actor_user_id, AUDIT_TEST_SCHEDULE_UPDATE, {"ups_id": ups_id, "enabled": data.enabled})
    return get_test_schedule(ctx, ups_id)


def sweep_scheduled_tests(ctx: PluginContext, *, now: datetime | None = None) -> dict[str, int]:
    """周期扫描：回收超时自检，并按 UTC 小时触发到期的定时自检计划。

    以「计划标识 + 日期槽」做幂等，同一槽位不会重复触发；能力撤销或已有
    测试在跑时记录为 skipped 而非报错。

    Args:
        ctx: 插件请求上下文。
        now: 判定基准时间，缺省取当前 UTC 时间。

    Returns:
        含 attempted 计数的字典。
    """
    current_now = now or datetime.now(timezone.utc)
    attempted = 0
    for record in _rows(ctx, "TestRun", (DataFilter("state", "eq", "running"),)):
        sync_test_result(ctx, str(record.fields["ups_id"]), now=current_now)
    for schedule in _rows(ctx, "TestSchedule", (DataFilter("enabled", "eq", True),)):
        fields = schedule.fields
        last_attempt = _parse_dt(fields.get("last_attempt_at"))
        if current_now.hour != int(fields["preferred_hour"]) or last_attempt is not None and current_now - last_attempt < timedelta(days=int(fields["interval_days"])):
            continue
        slot = current_now.date().isoformat()
        if fields.get("last_slot") == slot:
            continue
        try:
            ctx.data.repository("TestSchedule").update(schedule.key, UpdateRecord({"last_slot": slot, "last_attempt_at": current_now}), expected_version=schedule.version)
        except PluginConflictError:
            continue
        try:
            actor = fields.get("created_by_id")
            if actor is None or not ctx.permissions.check(int(actor), PERM_CONTROL):
                raise UpsTestError("permission_revoked", status=403)
            start_test(ctx, str(fields["ups_id"]), StartTestInput(test_type=str(fields["test_type"]), scheduled=True, min_battery_charge=float(fields["min_battery_charge"]), max_ups_load=float(fields["max_ups_load"])), actor_user_id=int(actor), idempotency_key=f"schedule:{schedule.key.id}:{slot}")
        except UpsTestError as error:
            # 能力撤销或已有测试也属于明确的计划跳过结果。
            skipped = ctx.data.repository("TestRun").create(CreateRecord({"ups_id": fields["ups_id"], "test_type": fields["test_type"], "state": "skipped", "source": "scheduled", "result_summary": error.code[:512], "finished_at": current_now}), idempotency_key=f"schedule-skip:{schedule.key.id}:{slot}")
            if skipped.created:
                _record_test_event(ctx, skipped, EVENT_TEST_SKIPPED)
        attempted += 1
    return {"attempted": attempted}
