#!/usr/bin/env python3
"""ups-guard: 独立离线 UPS 保护守护进程与 upsmon 兜底硬去重控制器。

纯 Python 标准库单文件可执行脚本，支持子命令：
  - daemon: 持续读取本机/策略指定的 upsd 状态，Panel 离线时独立执行冗余判定、
            virsh 虚拟机优雅关闭、延时关机、30 秒市电恢复去抖取消及离线补报记录。
  - final-shutdown: 供 upsmon SHUTDOWNCMD 调用，使用 fcntl.flock 对本地状态文件
            加排他锁实现硬去重（ups-guard 已动作则审计并退出 0，未动作则兜底关机）。
  - cancel: 取消待执行的本地延迟关机动作并重置状态。
  - status: 输出当前守护与策略 JSON 状态。
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Iterator, Mapping, Sequence


DEFAULT_UPSD_HOST = "127.0.0.1"
DEFAULT_UPSD_PORT = 3493
DEFAULT_POLL_INTERVAL = 2.0
DEFAULT_SAFETY_MARGIN_SECONDS = 60
DEFAULT_RECOVERY_DEBOUNCE_SECONDS = 30
DEFAULT_VIRSH_TIMEOUT_SECONDS = 30
DEFAULT_SHUTDOWN_CMD = ("/sbin/shutdown", "-h", "now", "UPS protection triggered")


def _utc_iso(ts: float | None = None) -> str:
    """返回 UTC ISO-8601 时间戳字符串。"""
    val = time.time() if ts is None else float(ts)
    return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()


def _atomic_write_json(path: Path, payload: Mapping[str, Any], mode: int = 0o600) -> None:
    """以临时文件加 os.replace 原子写入 JSON，并设置文件权限。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(dict(payload), ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_json_safe(path: Path, default: Any = None) -> Any:
    """读取 JSON 文件；不存在或解析失败时返回默认值。"""
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _append_audit(state_dir: Path, entry: Mapping[str, Any]) -> None:
    """向 state_dir/audit.log 追加一行带时间戳的审计 JSON。"""
    state_dir.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"ts": _utc_iso(), **dict(entry)}, ensure_ascii=False, sort_keys=True)
    audit_file = state_dir / "audit.log"
    with audit_file.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _append_offline_run(state_dir: Path, run_record: Mapping[str, Any]) -> None:
    """追加离线保护运行记录，最多保留最近 100 条并原子落盘。"""
    state_dir.mkdir(parents=True, exist_ok=True)
    runs_path = state_dir / "offline_runs.json"
    existing = _read_json_safe(runs_path, [])
    if not isinstance(existing, list):
        existing = []
    existing.append(dict(run_record))
    tmp = runs_path.with_name(f".{runs_path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(existing[-100:], ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, runs_path)


@contextmanager
def _shutdown_lock(state_dir: Path) -> Iterator[None]:
    """对 shutdown.lock 加 fcntl 排他锁，保证关机动作硬去重。"""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / "shutdown.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _load_guard_state(state_dir: Path) -> dict[str, Any]:
    """读取守护状态文件并归一化为固定字段结构。"""
    raw = _read_json_safe(state_dir / "guard_state.json", {})
    if not isinstance(raw, dict):
        raw = {}
    return {
        "state": str(raw.get("state") or "idle"),
        "last_accepted_version": int(raw.get("last_accepted_version") or 0),
        "outage_started_at": raw.get("outage_started_at"),
        "ol_stable_since": raw.get("ol_stable_since"),
        "triggered_by": str(raw.get("triggered_by") or ""),
        "triggered_at": raw.get("triggered_at"),
        "last_reason": str(raw.get("last_reason") or ""),
        "updated_at": str(raw.get("updated_at") or ""),
    }


def _save_guard_state(state_dir: Path, state: Mapping[str, Any]) -> None:
    """刷新 updated_at 后原子写回守护状态文件。"""
    payload = dict(state)
    payload["updated_at"] = _utc_iso()
    _atomic_write_json(state_dir / "guard_state.json", payload, mode=0o600)


def compute_policy_signature(signable: Mapping[str, Any], hmac_key: str) -> str:
    """对规范化 JSON 序列化后的策略内容计算 HMAC-SHA256 签名。"""
    canonical = json.dumps(signable, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_and_load_policy(
    policy_path: Path,
    *,
    state_dir: Path,
    hmac_key: str = "",
) -> dict[str, Any]:
    """加载并校验 active_policy.json 的 HMAC-SHA256 签名与单调版本号。"""
    raw = _read_json_safe(policy_path)
    if not isinstance(raw, dict):
        raise ValueError(f"策略文件不存在或格式非法: {policy_path}")
    for required_key in ("policy_id", "policy_version", "signature", "rules", "issued_at", "expires_at"):
        if required_key not in raw:
            raise ValueError(f"策略文件缺少必填字段: {required_key}")

    policy_version = raw["policy_version"]
    if isinstance(policy_version, bool) or not isinstance(policy_version, int) or policy_version < 1:
        raise ValueError(f"policy_version 非法: {policy_version!r}")

    effective_key = hmac_key.strip()
    if not effective_key:
        key_file = state_dir / "policy_hmac.key"
        if key_file.is_file():
            effective_key = key_file.read_text(encoding="utf-8").strip()
    if not effective_key:
        effective_key = str(os.environ.get("UPS_GUARD_HMAC_KEY") or "").strip()

    if not effective_key:
        raise ValueError("缺少策略签名验证密钥")
    if not isinstance(raw["rules"], dict):
        raise ValueError("策略规则必须是对象")
    signable = {
        "policy_id": raw["policy_id"],
        "policy_version": policy_version,
        "rules": raw["rules"],
        "issued_at": raw.get("issued_at"),
        "expires_at": raw.get("expires_at"),
        "nonce": str(raw.get("nonce") or ""),
    }
    expected = compute_policy_signature(signable, effective_key)
    if not hmac.compare_digest(expected, str(raw["signature"]).strip()):
        raise ValueError("策略快照 HMAC-SHA256 签名校验失败")
    issued_at, expires_at = raw["issued_at"], raw["expires_at"]
    if any(isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) for value in (issued_at, expires_at)):
        raise ValueError("策略有效时间格式非法")
    now = time.time()
    if issued_at > now + 300 or expires_at <= now or expires_at <= issued_at:
        raise ValueError("策略尚未生效或已过期")

    guard_state = _load_guard_state(state_dir)
    last_ver = int(guard_state.get("last_accepted_version") or 0)
    if policy_version < last_ver:
        raise ValueError(f"拒绝回滚策略版本: incoming={policy_version} < accepted={last_ver}")
    if policy_version > last_ver:
        guard_state["last_accepted_version"] = policy_version
        _save_guard_state(state_dir, guard_state)
    return raw


def query_upsd_vars(
    ups_name: str,
    *,
    host: str = DEFAULT_UPSD_HOST,
    port: int = DEFAULT_UPSD_PORT,
    timeout: float = 3.0,
) -> dict[str, str]:
    """通过 NUT TCP 协议读取指定 UPS 的全部变量。"""
    clean_name = str(ups_name or "").strip()
    if not clean_name or any(ch in clean_name for ch in ("\r", "\n", " ")):
        raise ValueError(f"非法 ups_name: {ups_name!r}")
    lines: list[str] = []
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(f"LIST VAR {clean_name}\n".encode("utf-8"))
        buf = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                lines.append(text)
                if text.startswith("END LIST VAR ") or text.startswith("ERR "):
                    break
            if lines and (lines[-1].startswith("END LIST VAR ") or lines[-1].startswith("ERR ")):
                break

    if not lines:
        raise RuntimeError(f"upsd 无响应: {clean_name}@{host}:{port}")
    if lines[0].startswith("ERR "):
        raise RuntimeError(f"upsd 返回错误: {lines[0]}")

    result: dict[str, str] = {}
    prefix = f"VAR {clean_name} "
    for line in lines:
        if not line.startswith(prefix):
            continue
        rest = line[len(prefix) :]
        parts = rest.split(" ", 1)
        if len(parts) != 2:
            continue
        var_key = parts[0].strip()
        var_val = parts[1].strip()
        if len(var_val) >= 2 and var_val.startswith('"') and var_val.endswith('"'):
            var_val = var_val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        result[var_key] = var_val
    return result


def _parse_float(val: Any) -> float | None:
    """将任意值安全解析为有限浮点数；非法或布尔值返回 None。"""
    if val is None or isinstance(val, bool):
        return None
    try:
        parsed = float(str(val).strip())
        return parsed if math.isfinite(parsed) else None
    except ValueError:
        return None


def _is_feed_available(
    vars_map: Mapping[str, str] | None,
    *,
    shutdown_seconds: int,
    safety_margin_seconds: int,
    guard_low_battery_pct: float,
    guard_runtime_below_seconds: float,
    trigger_on_battery: bool,
) -> bool:
    """判断单路供电是否可用：状态健康、电量与剩余续航满足关机窗口。"""
    if not vars_map:
        return False
    raw_status = str(vars_map.get("ups.status") or "").upper()
    tokens = frozenset(raw_status.split())
    if not tokens:
        return False
    if tokens & {"DATA-STALE", "FSD", "OFF", "LB", "OVER", "ALARM"}:
        return False
    if "OL" in tokens and "OB" not in tokens:
        return True
    if "OB" in tokens:
        if trigger_on_battery:
            return False
        charge = _parse_float(vars_map.get("battery.charge"))
        runtime = _parse_float(vars_map.get("battery.runtime"))
        if charge is not None and charge <= guard_low_battery_pct:
            return False
        if runtime is None:
            return False
        required = max(float(shutdown_seconds + safety_margin_seconds), float(guard_runtime_below_seconds))
        return runtime > required
    return False


def _is_local_feed(feed: Mapping[str, object], node_uuid: str) -> bool:
    """确认供电数据来自当前节点的本地采集器。"""
    return (
        feed.get("offline_eligible") is True
        and feed.get("connection_node_uuid", node_uuid) == node_uuid
        and feed.get("upsd_host", DEFAULT_UPSD_HOST) == DEFAULT_UPSD_HOST
    )


def _has_fresh_status(variables: Mapping[str, str] | None) -> bool:
    """只有明确且未过期的电源状态才能参与离线保护。"""
    tokens = frozenset(str((variables or {}).get("ups.status") or "").upper().split())
    return bool(tokens & {"OL", "OB", "OFF", "FSD"}) and not bool(tokens & {"DATA-STALE", "STALE", "NOCOMM"})


def _matches_offline_trigger(rule: Mapping[str, object], variables: Mapping[str, str], ups_id: str) -> bool:
    """按签名规则判断本地有效采样是否触发已授权动作。"""
    targets = rule.get("ups_ids")
    if not isinstance(targets, list) or not ups_id or ups_id not in targets:
        return False
    kind = rule.get("trigger_kind")
    params = rule.get("trigger_params") if isinstance(rule.get("trigger_params"), dict) else {}
    tokens = frozenset(str(variables.get("ups.status") or "").upper().split())
    if kind == "on_battery":
        return "OB" in tokens
    if kind == "low_battery":
        charge = _parse_float(variables.get("battery.charge"))
        threshold = _parse_float(params.get("threshold", params.get("battery_charge", 20)))
        return "LB" in tokens or ("OB" in tokens and charge is not None and threshold is not None and charge <= threshold)
    if kind == "runtime_below":
        runtime = _parse_float(variables.get("battery.runtime"))
        threshold = _parse_float(params.get("seconds", params.get("threshold", 180)))
        return "OB" in tokens and runtime is not None and threshold is not None and runtime <= threshold
    if kind == "overload":
        return "OVER" in tokens
    if kind == "ups_fault":
        return bool(tokens & {"ALARM", "OFF", "FSD"})
    return False


def _stop_vms_with_virsh(
    *,
    virsh_bin: str = "",
    timeout_seconds: int = DEFAULT_VIRSH_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """经 virsh 优雅关闭全部运行中虚拟机并确认关机完成；不可用时返回 skipped。"""
    resolved = virsh_bin.strip() if virsh_bin.strip() else (shutil.which("virsh") or "")
    if not resolved or not Path(resolved).exists():
        return {"action_kind": "stop_vms", "state": "skipped", "reason": "virsh_not_available"}

    try:
        list_proc = subprocess.run(
            [resolved, "list", "--name"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception as exc:
        return {"action_kind": "stop_vms", "state": "failed", "error_message": str(exc)}

    if list_proc.returncode != 0:
        return {
            "action_kind": "stop_vms",
            "state": "failed",
            "error_message": (list_proc.stderr or f"virsh list exit={list_proc.returncode}").strip(),
        }

    vm_names = [line.strip() for line in (list_proc.stdout or "").splitlines() if line.strip()]
    if not vm_names:
        return {"action_kind": "stop_vms", "state": "succeeded", "stopped_vms": [], "destroyed_vms": []}

    for vm in vm_names:
        subprocess.run([resolved, "shutdown", vm], capture_output=True, text=True, timeout=10, check=False)

    deadline = time.monotonic() + max(0, int(timeout_seconds))
    remaining = list(vm_names)
    while remaining and time.monotonic() < deadline:
        check_proc = subprocess.run([resolved, "list", "--name"], capture_output=True, text=True, timeout=10, check=False)
        if check_proc.returncode != 0:
            return {"action_kind": "stop_vms", "state": "failed", "reason": "vm_status_unavailable"}
        still_up = {line.strip() for line in (check_proc.stdout or "").splitlines() if line.strip()}
        remaining = [vm for vm in remaining if vm in still_up]
        if not remaining:
            break
        time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))

    destroyed: list[str] = []
    final = subprocess.run([resolved, "list", "--name"], capture_output=True, text=True, timeout=10, check=False)
    still_up = {line.strip() for line in (final.stdout or "").splitlines() if line.strip()}
    if final.returncode != 0 or still_up.intersection(vm_names):
        return {"action_kind": "stop_vms", "state": "failed", "reason": "vm_shutdown_unconfirmed"}

    return {
        "action_kind": "stop_vms",
        "state": "succeeded",
        "stopped_vms": [vm for vm in vm_names if vm not in destroyed],
        "destroyed_vms": destroyed,
    }


def _execute_shutdown_command(shutdown_cmd: str = "") -> tuple[bool, str]:
    """执行关机命令（默认 /sbin/shutdown -h now），返回成功标志与输出。"""
    if shutdown_cmd.strip():
        argv = shlex.split(shutdown_cmd.strip())
    else:
        argv = list(DEFAULT_SHUTDOWN_CMD)
    if not argv:
        return (False, "empty_shutdown_command")
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        return (False, (proc.stderr or proc.stdout or f"exit_code={proc.returncode}").strip())
    return (True, (proc.stdout or "ok").strip())


def run_daemon_tick(
    *,
    state_dir: Path,
    policy_path: Path,
    hmac_key: str = "",
    upsd_host: str = DEFAULT_UPSD_HOST,
    upsd_port: int = DEFAULT_UPSD_PORT,
    shutdown_cmd: str = "",
    virsh_bin: str = "",
    now_ts: float | None = None,
    ups_vars_override: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    """执行单轮 ups-guard 状态采样、冗余判定、恢复去抖取消与离线关机控制。"""
    now = float(now_ts if now_ts is not None else time.time())
    policy = verify_and_load_policy(policy_path, state_dir=state_dir, hmac_key=hmac_key)
    rules = policy.get("rules") if isinstance(policy.get("rules"), dict) else {}

    node_uuid = str(rules.get("node_uuid") or "")
    min_supplies = int(rules.get("min_supplies") or 1)
    shutdown_seconds = int(rules.get("shutdown_seconds") or 120)
    safety_margin = int(rules.get("safety_margin_seconds") if rules.get("safety_margin_seconds") is not None else DEFAULT_SAFETY_MARGIN_SECONDS)
    recovery_debounce = int(
        rules.get("recovery_debounce_seconds")
        if rules.get("recovery_debounce_seconds") is not None
        else DEFAULT_RECOVERY_DEBOUNCE_SECONDS
    )
    thresholds = rules.get("thresholds") if isinstance(rules.get("thresholds"), dict) else {}
    guard_low_pct = float(thresholds.get("guard_low_battery_pct") if thresholds.get("guard_low_battery_pct") is not None else 20.0)
    guard_runtime_below = float(
        thresholds.get("guard_runtime_below_seconds")
        if thresholds.get("guard_runtime_below_seconds") is not None
        else (shutdown_seconds + safety_margin)
    )
    trigger_on_battery = bool(thresholds.get("trigger_on_battery", False))
    delay_seconds = max(0, int(thresholds.get("delay_seconds") or 0))
    stop_vms_enabled = thresholds.get("stop_vms") is True
    virsh_timeout = int(thresholds.get("virsh_timeout_seconds") or DEFAULT_VIRSH_TIMEOUT_SECONDS)
    shutdown_enabled = thresholds.get("shutdown_node") is True
    configured_actions = stop_vms_enabled or shutdown_enabled

    feeds = rules.get("feeds") if isinstance(rules.get("feeds"), list) else []
    available_supplies = 0
    feed_statuses: list[dict[str, Any]] = []
    primary_ups_id = ""
    all_feeds_valid = True
    sampled_variables: list[tuple[str, Mapping[str, str]]] = []
    for feed in feeds:
        if not isinstance(feed, dict) or not feed.get("enabled", True):
            continue
        ups_id = str(feed.get("ups_id") or "")
        if not primary_ups_id and ups_id:
            primary_ups_id = ups_id
        ups_name = str(feed.get("ups_name") or "").strip()
        if not ups_name:
            all_feeds_valid = False
            continue
        f_host = str(feed.get("upsd_host") or upsd_host)
        f_port = int(feed.get("upsd_port") or upsd_port)
        weight = max(1, int(feed.get("weight") or 1))
        vars_map: Mapping[str, str] | None = None
        err = ""
        if not _is_local_feed(feed, node_uuid):
            err = "offline_sampling_unavailable"
        elif ups_vars_override is not None and ups_name in ups_vars_override:
            vars_map = ups_vars_override[ups_name]
        else:
            try:
                vars_map = query_upsd_vars(ups_name, host=f_host, port=f_port)
            except Exception as exc:
                err = str(exc)
        if not _has_fresh_status(vars_map):
            all_feeds_valid = False
        elif vars_map is not None:
            sampled_variables.append((ups_id, vars_map))
        avail = _is_feed_available(
            vars_map,
            shutdown_seconds=shutdown_seconds,
            safety_margin_seconds=safety_margin,
            guard_low_battery_pct=guard_low_pct,
            guard_runtime_below_seconds=guard_runtime_below,
            trigger_on_battery=trigger_on_battery,
        )
        if avail:
            available_supplies += weight
        feed_statuses.append(
            {
                "ups_id": ups_id,
                "ups_name": ups_name,
                "available": avail,
                "ups_status": (vars_map or {}).get("ups.status", ""),
                "error": err,
            }
        )

    redundancy_ok = available_supplies >= min_supplies if feeds else True
    guard_state = _load_guard_state(state_dir)
    cur_state = guard_state["state"]

    offline_actions = rules.get("offline_actions")
    matching_actions = [
        rule for rule in offline_actions
        if isinstance(rule, dict) and any(_matches_offline_trigger(rule, variables, uid) for uid, variables in sampled_variables)
    ] if isinstance(offline_actions, list) else []
    stop_vms_enabled = stop_vms_enabled and any(rule.get("action_kind") == "stop_vms" for rule in matching_actions)
    shutdown_enabled = shutdown_enabled and any(rule.get("action_kind") == "shutdown_node" for rule in matching_actions)
    if matching_actions:
        delay_seconds = max(max(0, int(rule.get("delay_seconds") or 0)) for rule in matching_actions)

    if cur_state in {"shutting_down", "completed"}:
        return {
            "state": cur_state,
            "redundancy_ok": redundancy_ok,
            "available_supplies": available_supplies,
            "min_supplies": min_supplies,
            "feeds": feed_statuses,
        }

    if not all_feeds_valid or not configured_actions:
        guard_state["state"] = "idle"
        guard_state["outage_started_at"] = None
        guard_state["ol_stable_since"] = None
        guard_state["last_reason"] = "offline_sampling_unavailable" if not all_feeds_valid else "offline_actions_not_authorized"
        _save_guard_state(state_dir, guard_state)
        _append_audit(state_dir, {"event": guard_state["last_reason"], "feeds": feed_statuses})
        return {"state": "idle", "alert_only": True, "reason": guard_state["last_reason"], "feeds": feed_statuses}

    if redundancy_ok:
        if cur_state == "pending_delay":
            ol_since = guard_state.get("ol_stable_since")
            if ol_since is None:
                guard_state["ol_stable_since"] = now
                _save_guard_state(state_dir, guard_state)
                _append_audit(state_dir, {"event": "power_restored_waiting_debounce", "available_supplies": available_supplies})
            elif (now - float(ol_since)) >= recovery_debounce:
                guard_state["state"] = "cancelled"
                guard_state["outage_started_at"] = None
                guard_state["ol_stable_since"] = None
                guard_state["last_reason"] = "power_recovered_debounced"
                _save_guard_state(state_dir, guard_state)
                _append_audit(state_dir, {"event": "protection_cancelled_debounced", "debounce_seconds": recovery_debounce})
                _append_offline_run(
                    state_dir,
                    {
                        "offline_run_id": f"guard-cancel-{int(now)}",
                        "node_uuid": node_uuid,
                        "ups_id": primary_ups_id,
                        "policy_id": "",
                        "trigger_reason": "power_recovered_debounced",
                        "state": "cancelled",
                        "source": "ups_guard",
                        "started_at": _utc_iso(now),
                        "finished_at": _utc_iso(now),
                        "actions": [],
                    },
                )
        return {
            "state": guard_state["state"],
            "redundancy_ok": True,
            "available_supplies": available_supplies,
            "min_supplies": min_supplies,
            "feeds": feed_statuses,
        }

    if not matching_actions:
        guard_state["state"] = "idle"
        guard_state["outage_started_at"] = None
        guard_state["ol_stable_since"] = None
        guard_state["last_reason"] = "offline_trigger_not_matched"
        _save_guard_state(state_dir, guard_state)
        return {"state": "idle", "alert_only": True, "reason": "offline_trigger_not_matched", "feeds": feed_statuses}

    # 冗余不足：进入或维持延时等待状态
    guard_state["ol_stable_since"] = None
    if cur_state in {"idle", "cancelled"}:
        guard_state["state"] = "pending_delay"
        guard_state["outage_started_at"] = now
        guard_state["last_reason"] = f"redundancy_insufficient:{available_supplies}/{min_supplies}"
        _save_guard_state(state_dir, guard_state)
        _append_audit(
            state_dir,
            {"event": "outage_delay_started", "available_supplies": available_supplies, "min_supplies": min_supplies},
        )
        if delay_seconds > 0:
            return {
                "state": "pending_delay",
                "redundancy_ok": False,
                "available_supplies": available_supplies,
                "min_supplies": min_supplies,
                "feeds": feed_statuses,
            }

    outage_started = float(guard_state.get("outage_started_at") or now)
    if (now - outage_started) < delay_seconds:
        _save_guard_state(state_dir, guard_state)
        return {
            "state": "pending_delay",
            "redundancy_ok": False,
            "available_supplies": available_supplies,
            "min_supplies": min_supplies,
            "feeds": feed_statuses,
        }

    # 到达延时阈值：加锁执行 stop_vms 与最终关机
    with _shutdown_lock(state_dir):
        locked_state = _load_guard_state(state_dir)
        if locked_state["state"] in {"shutting_down", "completed"}:
            return {
                "state": locked_state["state"],
                "redundancy_ok": False,
                "available_supplies": available_supplies,
                "min_supplies": min_supplies,
                "feeds": feed_statuses,
            }

        recorded_actions: list[dict[str, Any]] = []
        if stop_vms_enabled:
            vm_res = _stop_vms_with_virsh(virsh_bin=virsh_bin, timeout_seconds=virsh_timeout)
            recorded_actions.append(
                {
                    "action_kind": "stop_vms",
                    "node_uuid": node_uuid,
                    "state": str(vm_res.get("state") or "skipped"),
                    "target_ref": node_uuid,
                    "error_message": str(vm_res.get("error_message") or vm_res.get("reason") or ""),
                    "result": {k: v for k, v in vm_res.items() if k in {"stopped_vms", "destroyed_vms", "reason"}},
                }
            )

        locked_state["state"] = "shutting_down"
        locked_state["triggered_by"] = "ups_guard"
        locked_state["triggered_at"] = now
        locked_state["last_reason"] = f"redundancy_insufficient:{available_supplies}/{min_supplies}"
        _save_guard_state(state_dir, locked_state)
        _append_audit(state_dir, {"event": "shutdown_started", "source": "ups_guard"})

        if shutdown_enabled:
            ok, msg = _execute_shutdown_command(shutdown_cmd)
            recorded_actions.append(
                {
                    "action_kind": "shutdown_node",
                    "node_uuid": node_uuid,
                    "state": "succeeded" if ok else "failed",
                    "target_ref": node_uuid,
                    "error_message": "" if ok else msg,
                    "result": {"source": "ups_guard", "message": msg},
                }
            )
            locked_state["state"] = "completed" if ok else "shutting_down"
            _save_guard_state(state_dir, locked_state)

        _append_offline_run(
            state_dir,
            {
                "offline_run_id": f"guard-{int(now)}-{os.getpid()}",
                "node_uuid": node_uuid,
                "ups_id": primary_ups_id,
                "policy_id": "",
                "trigger_reason": locked_state["last_reason"],
                "state": "completed",
                "source": "ups_guard",
                "started_at": _utc_iso(outage_started),
                "finished_at": _utc_iso(now),
                "actions": recorded_actions,
            },
        )

    return {
        "state": locked_state["state"],
        "redundancy_ok": False,
        "available_supplies": available_supplies,
        "min_supplies": min_supplies,
        "feeds": feed_statuses,
        "actions": recorded_actions,
    }


def run_final_shutdown(
    *,
    state_dir: Path,
    source: str,
    reason: str = "",
    shutdown_cmd: str = "",
    policy_path: Path | None = None,
) -> dict[str, Any]:
    """执行最终关机（带有基于 flock + 状态文件的硬去重）。"""
    clean_source = str(source or "upsmon").strip()
    now = time.time()
    node_uuid = ""
    primary_ups_id = ""
    policy = verify_and_load_policy(policy_path or state_dir / "active_policy.json", state_dir=state_dir)
    rules = policy["rules"]
    thresholds = rules.get("thresholds") if isinstance(rules.get("thresholds"), dict) else {}
    if thresholds.get("shutdown_node") is not True:
        raise ValueError("离线关机未获策略授权")
    node_uuid = str(rules.get("node_uuid") or "")

    with _shutdown_lock(state_dir):
        guard_state = _load_guard_state(state_dir)
        cur_state = guard_state["state"]
        if cur_state in {"shutting_down", "completed"}:
            _append_audit(
                state_dir,
                {
                    "event": "final_shutdown_deduplicated",
                    "source": clean_source,
                    "existing_state": cur_state,
                    "existing_triggered_by": guard_state.get("triggered_by", ""),
                    "reason": reason,
                },
            )
            return {
                "executed": False,
                "deduplicated": True,
                "source": clean_source,
                "existing_state": cur_state,
                "existing_triggered_by": guard_state.get("triggered_by", ""),
            }

        feeds = rules.get("feeds") or []
        if not isinstance(feeds, list) or not feeds:
            raise ValueError("离线关机缺少本地供电采样")
        available = 0
        critical = False
        authorized = False
        for feed in feeds:
            if not isinstance(feed, dict) or not _is_local_feed(feed, node_uuid):
                raise ValueError("跨主机供电采样不允许离线关机")
            variables = query_upsd_vars(str(feed.get("ups_name") or ""), host=DEFAULT_UPSD_HOST, port=int(feed.get("upsd_port") or DEFAULT_UPSD_PORT))
            if not _has_fresh_status(variables):
                raise ValueError("供电采样无效，不允许离线关机")
            primary_ups_id = primary_ups_id or str(feed.get("ups_id") or "")
            tokens = frozenset(variables["ups.status"].upper().split())
            critical = critical or bool(tokens & {"LB", "FSD"})
            actions = rules.get("offline_actions")
            if isinstance(actions, list):
                authorized = authorized or any(isinstance(rule, dict) and rule.get("action_kind") == "shutdown_node" and _matches_offline_trigger(rule, variables, str(feed.get("ups_id") or "")) for rule in actions)
            if _is_feed_available(variables, shutdown_seconds=int(rules.get("shutdown_seconds") or 120), safety_margin_seconds=int(rules.get("safety_margin_seconds") or DEFAULT_SAFETY_MARGIN_SECONDS), guard_low_battery_pct=float(thresholds.get("guard_low_battery_pct") or 20), guard_runtime_below_seconds=float(thresholds.get("guard_runtime_below_seconds") or 180), trigger_on_battery=False):
                available += max(1, int(feed.get("weight") or 1))
        if not authorized or not critical or available >= int(rules.get("min_supplies") or 1):
            raise ValueError("没有确认本地低电量且冗余不足，不允许离线关机")

        guard_state["state"] = "shutting_down"
        guard_state["triggered_by"] = clean_source
        guard_state["triggered_at"] = now
        guard_state["last_reason"] = reason or f"fallback:{clean_source}"
        _save_guard_state(state_dir, guard_state)
        _append_audit(
            state_dir,
            {"event": "final_shutdown_executing", "source": clean_source, "reason": reason},
        )

        ok, msg = _execute_shutdown_command(shutdown_cmd)
        guard_state["state"] = "completed" if ok else "shutting_down"
        _save_guard_state(state_dir, guard_state)
        _append_offline_run(
            state_dir,
            {
                "offline_run_id": f"{clean_source}-{int(now)}-{os.getpid()}",
                "node_uuid": node_uuid,
                "ups_id": primary_ups_id,
                "policy_id": "",
                "trigger_reason": guard_state["last_reason"],
                "state": "completed" if ok else "failed",
                "source": clean_source,
                "started_at": _utc_iso(now),
                "finished_at": _utc_iso(time.time()),
                "actions": [
                    {
                        "action_kind": "shutdown_node",
                        "node_uuid": node_uuid,
                        "state": "succeeded" if ok else "failed",
                        "target_ref": node_uuid,
                        "error_message": "" if ok else msg,
                        "result": {"source": clean_source, "fallback": True, "message": msg},
                    }
                ],
            },
        )
        return {
            "executed": True,
            "deduplicated": False,
            "ok": ok,
            "source": clean_source,
            "message": msg,
        }


def run_cancel(*, state_dir: Path, reason: str = "") -> dict[str, Any]:
    """取消未执行的本地延时关机动作并重置状态。"""
    with _shutdown_lock(state_dir):
        guard_state = _load_guard_state(state_dir)
        guard_state["state"] = "cancelled"
        guard_state["outage_started_at"] = None
        guard_state["ol_stable_since"] = None
        guard_state["last_reason"] = reason or "cancelled"
        _save_guard_state(state_dir, guard_state)
        _append_audit(state_dir, {"event": "manual_cancel", "reason": reason})
    return guard_state


def build_parser() -> argparse.ArgumentParser:
    """构建 daemon / final-shutdown / cancel / status / stop-vms 子命令解析器。"""
    parser = argparse.ArgumentParser(prog="ups-guard", description="Tenon UPS offline protection guard")
    sub = parser.add_subparsers(dest="command", required=True)

    p_daemon = sub.add_parser("daemon", help="运行离线保护守护进程")
    p_daemon.add_argument("--state-dir", required=True)
    p_daemon.add_argument("--policy-file", default="")
    p_daemon.add_argument("--hmac-key", default="")
    p_daemon.add_argument("--upsd-host", default=DEFAULT_UPSD_HOST)
    p_daemon.add_argument("--upsd-port", type=int, default=DEFAULT_UPSD_PORT)
    p_daemon.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL)
    p_daemon.add_argument("--shutdown-cmd", default="")
    p_daemon.add_argument("--virsh-bin", default="")
    p_daemon.add_argument("--once", action="store_true")

    p_final = sub.add_parser("final-shutdown", help="upsmon/guard 最终去重关机入口")
    p_final.add_argument("--source", default="upsmon", choices=("upsmon", "guard", "manual"))
    p_final.add_argument("--state-dir", required=True)
    p_final.add_argument("--policy-file", default="")
    p_final.add_argument("--reason", default="")
    p_final.add_argument("--shutdown-cmd", default="")

    p_cancel = sub.add_parser("cancel", help="取消待执行的保护动作")
    p_cancel.add_argument("--state-dir", required=True)
    p_cancel.add_argument("--reason", default="")

    p_status = sub.add_parser("status", help="查看当前守护与策略状态")
    p_status.add_argument("--state-dir", required=True)
    p_status.add_argument("--policy-file", default="")
    p_vms = sub.add_parser("stop-vms")
    p_vms.add_argument("--result-file", required=True)
    p_vms.add_argument("--timeout-seconds", type=int, default=30)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI 入口：按子命令分发守护循环、最终关机、取消或状态查询。"""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "stop-vms":
        if not 1 <= args.timeout_seconds <= 120:
            parser.error("timeout-seconds 必须在 1..120 之间")
        result = _stop_vms_with_virsh(timeout_seconds=args.timeout_seconds)
        _atomic_write_json(Path(args.result_file), result)
        return 1 if result["state"] == "failed" else 0
    state_dir = Path(args.state_dir)

    if args.command == "daemon":
        policy_path = Path(args.policy_file) if args.policy_file else (state_dir / "active_policy.json")
        while True:
            result = run_daemon_tick(
                state_dir=state_dir,
                policy_path=policy_path,
                hmac_key=args.hmac_key,
                upsd_host=args.upsd_host,
                upsd_port=args.upsd_port,
                shutdown_cmd=args.shutdown_cmd,
                virsh_bin=args.virsh_bin,
            )
            if args.once:
                print(json.dumps(result, ensure_ascii=False))
                return 0
            time.sleep(max(0.2, float(args.poll_interval)))

    if args.command == "final-shutdown":
        policy_path = Path(args.policy_file) if args.policy_file else (state_dir / "active_policy.json")
        res = run_final_shutdown(
            state_dir=state_dir,
            source=args.source,
            reason=args.reason,
            shutdown_cmd=args.shutdown_cmd,
            policy_path=policy_path,
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0 if (res.get("deduplicated") or res.get("ok")) else 1

    if args.command == "cancel":
        res = run_cancel(state_dir=state_dir, reason=args.reason)
        print(json.dumps(res, ensure_ascii=False))
        return 0

    if args.command == "status":
        state = _load_guard_state(state_dir)
        policy_path = Path(args.policy_file) if args.policy_file else (state_dir / "active_policy.json")
        policy = _read_json_safe(policy_path, {})
        print(json.dumps({"guard": state, "has_policy": isinstance(policy, dict) and bool(policy)}, ensure_ascii=False))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
