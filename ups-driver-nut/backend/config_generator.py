"""NUT 配置文件安全渲染与凭据隔离模块。

生成 `nut.conf`、`ups.conf`（支持单机多 UPS、USB/串口/SNMP v1/v2c/v3）、
`upsd.conf`（强制仅监听 127.0.0.1 回环地址）、`upsd.users`、`upsmon.conf`。
强制禁止换行、引号、反斜杠与 INI section 注入；SNMP/NUT 凭据仅在渲染时
瞬态解析自 `ctx.secrets`，严禁入日志、缓存、数据库或返回值。
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .contracts import DriverTarget, validate_strict_mapping

UPS_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CONFIG_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SECRET_REF_3PART_RE = re.compile(
    r"^plugin-secret://([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_./-]{1,128})$"
)
SECRET_REF_2PART_RE = re.compile(
    r"^plugin-secret://([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_./-]{1,128})$"
)
FORBIDDEN_SCALAR_CHARS = ("\r", "\n", "\x00", "[", "]", '"', "\\", "`", ";")
ALLOWED_NUT_MODES = frozenset({"none", "standalone", "netserver", "netclient"})
ALLOWED_SNMP_VERSIONS = frozenset({"v1", "v2c", "v3"})
ALLOWED_SNMP_SEC_LEVELS = frozenset({"noAuthNoPriv", "authNoPriv", "authPriv"})
ALLOWED_SNMP_AUTH_PROTOCOLS = frozenset({"MD5", "SHA", "SHA256", "SHA384", "SHA512"})
ALLOWED_SNMP_PRIV_PROTOCOLS = frozenset({"DES", "AES", "AES192", "AES256"})

ALLOWED_UPS_CONF_PARAMS = frozenset(
    {
        "desc",
        "vendorid",
        "productid",
        "serial",
        "bus",
        "vendor",
        "product",
        "device",
        "pollinterval",
        "pollfreq",
        "mibs",
        "snmp_version",
        "secLevel",
        "secName",
        "authProtocol",
        "privProtocol",
        "cable",
        "baudrate",
        "protocol",
        "subdriver",
        "productid_override",
        "override.battery.charge.low",
        "override.battery.runtime.low",
        "ondelay",
        "offdelay",
        "synchronous",
    }
)


@dataclass(frozen=True, slots=True)
class NutResolvedSecrets:
    """渲染/认证瞬态使用的解密凭据（禁止序列化入日志或 DB）。"""

    community: str = ""
    auth_password: str = ""
    priv_password: str = ""
    nut_password: str = ""

    def all_non_empty(self) -> tuple[str, ...]:
        return tuple(
            val
            for val in (self.community, self.auth_password, self.priv_password, self.nut_password)
            if val
        )

    def __repr__(self) -> str:
        return "NutResolvedSecrets(***REDACTED***)"


@dataclass(frozen=True, slots=True)
class RenderedNutConfigs:
    """渲染后的完整 NUT 配置文本集合。"""

    nut_conf: str
    ups_conf: str
    upsd_conf: str
    upsd_users: str
    upsmon_conf: str = ""

    def to_node_payload(self) -> dict[str, str]:
        payload = {
            "nut_conf": self.nut_conf,
            "ups_conf": self.ups_conf,
            "upsd_conf": self.upsd_conf,
            "upsd_users": self.upsd_users,
        }
        if self.upsmon_conf:
            payload["upsmon_conf"] = self.upsmon_conf
        return payload


def validate_ups_section_name(name: Any) -> str:
    """校验 UPS section 名称与标识，禁止 section 逃逸与注入。"""
    text = str(name or "").strip()
    if not UPS_NAME_RE.fullmatch(text) or text in {".", ".."} or ".." in text:
        raise ValueError(f"非法的 NUT UPS 名称: {name!r}")
    return text


def validate_safe_scalar(value: Any, *, field_name: str, max_len: int = 256) -> str:
    """校验配置标量值，严格拒绝换行、引号、反斜杠、方括号与 NUL。"""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value if value is not None else "").strip()
    if not text or len(text) > max_len:
        raise ValueError(f"配置字段 {field_name} 长度非法")
    if any(ch in text for ch in FORBIDDEN_SCALAR_CHARS):
        raise ValueError(f"配置字段 {field_name} 含非法控制或注入字符")
    return text


def format_nut_kv(key: str, value: Any) -> str:
    """生成单行安全 NUT 配置键值对，自动加引号并防注入。"""
    clean_key = str(key or "").strip()
    if not CONFIG_KEY_RE.fullmatch(clean_key):
        raise ValueError(f"非法 NUT 配置键名: {key!r}")
    clean_val = validate_safe_scalar(value, field_name=clean_key)
    if any(ch.isspace() for ch in clean_val) or "=" in clean_val:
        return f'{clean_key} = "{clean_val}"'
    return f"{clean_key} = {clean_val}"


def sanitize_host_or_port(port_value: str, *, access_mode: str) -> str:
    """校验驱动 port 字段（USB auto、设备路径或网络 SNMP 目标地址）。"""
    clean = validate_safe_scalar(port_value, field_name="port", max_len=256)
    if access_mode == "network":
        host_part = clean.split(":", 1)[0]
        if host_part in {"127.0.0.1", "localhost", "::1"}:
            return clean
        try:
            ip_obj = ipaddress.ip_address(host_part)
            if ip_obj.is_unspecified or ip_obj.is_multicast:
                raise ValueError("SNMP 目标地址不可为未指定地址或组播地址")
            return clean
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,128}(?::\d{1,5})?", clean):
                raise ValueError(f"非法 SNMP 目标地址: {clean!r}")
    return clean


def derive_ups_name(target: DriverTarget) -> str:
    """从 DriverTarget 推导合法唯一且稳定的 NUT ups_name。"""
    raw_name = str(target.ups_name or target.params.get("ups_name") or "").strip()
    if raw_name:
        return validate_ups_section_name(raw_name)
    return f"ups_{target.ups_id.replace('-', '')[:16]}"


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """脱敏替换文本中的所有已知明文凭据。"""
    result = str(text or "")
    for secret in secrets:
        if secret and secret in result:
            result = result.replace(secret, "***REDACTED***")
    return result


def parse_secret_ref(secret_ref: str) -> tuple[str, str]:
    """解析 `plugin-secret://[<plugin_id>/]<namespace>/<key>` 为 `(namespace, key)`。"""
    ref = str(secret_ref or "").strip()
    matched3 = SECRET_REF_3PART_RE.fullmatch(ref)
    if matched3:
        return matched3.group(2), matched3.group(3)
    matched2 = SECRET_REF_2PART_RE.fullmatch(ref)
    if matched2:
        return matched2.group(1), matched2.group(2)
    raise ValueError(f"非法 secret_ref 格式: {ref!r}")


def _extract_secret_string(resolved: Any) -> str:
    """兼容真实宿主 SecretResolveResult 与测试桩返回值提取明文字符串。"""
    if resolved is None:
        return ""
    if isinstance(resolved, str):
        return resolved
    if isinstance(resolved, Mapping):
        return str(resolved.get("value") or "")
    try:
        return str(resolved.value or "")
    except AttributeError:
        return ""


def resolve_target_secrets(ctx: Any, target: DriverTarget) -> NutResolvedSecrets:
    """瞬态读取并解析目标 UPS 的 `plugin-secret://` 凭据。"""
    if not target.secret_ref:
        return NutResolvedSecrets()
    from src.plugin_sdk import PluginService, SecretDelegationAcceptance
    if target.secret_ref.startswith("plugin-secret://ups-core/"):
        delegation = ctx.plugins.call_api("ups-core", "ups.driver.delegate_secret", {"ups_id": target.ups_id})
        if type(delegation) is not dict or set(delegation) != {"token", "target_namespace", "target_key", "purpose"}:
            raise ValueError("凭据委托返回契约非法")
        if delegation["purpose"] != "ups_connection" or delegation["target_namespace"] != "ups_runtime" or type(delegation["target_key"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", delegation["target_key"]) or type(delegation["token"]) is not str or not 1 <= len(delegation["token"]) <= 8192:
            raise ValueError("凭据委托目标或用途非法")
        accepted = PluginService("ups-driver-nut").host_accept_secret_delegation(delegation["token"], expected_target_namespace=delegation["target_namespace"], expected_target_key=delegation["target_key"], expected_purpose="ups_connection")
        if type(accepted) is not SecretDelegationAcceptance or accepted.plugin_id != "ups-driver-nut" or accepted.namespace != delegation["target_namespace"] or accepted.key != delegation["target_key"] or accepted.secret_ref != f"plugin-secret://ups-driver-nut/{accepted.namespace}/{accepted.key}" or accepted.revoked is not False:
            raise ValueError("凭据委托接受回执不匹配")
        namespace, key = accepted.namespace, accepted.key
        try:
            resolved = ctx.secrets.resolve(namespace, key)
        finally:
            ctx.secrets.delete(namespace, key)
    elif target.secret_ref.startswith("plugin-secret://ups-driver-nut/"):
        namespace, key = parse_secret_ref(target.secret_ref)
        resolved = ctx.secrets.resolve(namespace, key)
    else:
        raise ValueError("凭据不属于 UPS 核心或当前驱动")
    raw_value = _extract_secret_string(resolved)
    if not raw_value:
        raise ValueError(f"未找到目标凭据: {target.secret_ref}")

    try:
        parsed = json.loads(raw_value)
    except json.JSONDecodeError:
        # 兼容纯字符串单值凭据（如仅保存了 NUT 密码或 SNMP community）
        if target.access_mode == "network" or target.driver == "snmp-ups":
            return NutResolvedSecrets(community=validate_safe_scalar(raw_value, field_name="community"))
        return NutResolvedSecrets(nut_password=validate_safe_scalar(raw_value, field_name="nut_password"))

    if not isinstance(parsed, Mapping):
        raise ValueError("凭据载荷必须是 JSON 对象或字符串")
    data = validate_strict_mapping(
        parsed,
        optional=frozenset({"community", "auth_password", "priv_password", "nut_password"}),
        context="secret_payload",
    )
    return NutResolvedSecrets(
        community=validate_safe_scalar(data["community"], field_name="community")
        if data.get("community")
        else "",
        auth_password=validate_safe_scalar(data["auth_password"], field_name="auth_password")
        if data.get("auth_password")
        else "",
        priv_password=validate_safe_scalar(data["priv_password"], field_name="priv_password")
        if data.get("priv_password")
        else "",
        nut_password=validate_safe_scalar(data["nut_password"], field_name="nut_password")
        if data.get("nut_password")
        else "",
    )


def render_nut_conf(*, mode: str = "netserver") -> str:
    """生成 `nut.conf`。"""
    clean_mode = str(mode or "").strip()
    if clean_mode not in ALLOWED_NUT_MODES:
        raise ValueError(f"非法的 nut.conf MODE: {mode!r}")
    return f"# Generated by ups-driver-nut\nMODE={clean_mode}\n"


def render_upsd_conf(*, port: int = 3493, max_conn: int = 32) -> str:
    """生成强制仅监听 `127.0.0.1` 的 `upsd.conf`。"""
    if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
        raise ValueError("upsd 端口必须在 1024..65535 之间")
    if isinstance(max_conn, bool) or not isinstance(max_conn, int) or not (4 <= max_conn <= 1024):
        raise ValueError("MAXCONN 必须在 4..1024 之间")
    return (
        "# Generated by ups-driver-nut (loopback only)\n"
        f"LISTEN 127.0.0.1 {port}\n"
        f"MAXCONN {max_conn}\n"
    )


def render_upsd_users(
    *,
    admin_user: str = "upsmon_admin",
    admin_password: str,
    monitor_user: str = "upsmon_local",
    monitor_password: str = "",
) -> str:
    """生成 `upsd.users`（不包含外部明文回显）。"""
    safe_admin = validate_ups_section_name(admin_user)
    safe_admin_pw = validate_safe_scalar(admin_password, field_name="admin_password")
    lines = [
        "# Generated by ups-driver-nut",
        f"[{safe_admin}]",
        f"  password = {safe_admin_pw}",
        "  actions = SET",
        "  instcmds = ALL",
        "  upsmon primary",
        "",
    ]
    if monitor_password:
        safe_mon = validate_ups_section_name(monitor_user)
        safe_mon_pw = validate_safe_scalar(monitor_password, field_name="monitor_password")
        lines.extend(
            [
                f"[{safe_mon}]",
                f"  password = {safe_mon_pw}",
                "  upsmon primary",
                "",
            ]
        )
    return "\n".join(lines)


def ensure_guard_before_nut_lb(
    *,
    guard_low_battery_pct: int,
    guard_runtime_below_seconds: int,
    nut_lb_charge_pct: int = 15,
    nut_lb_runtime_seconds: int = 120,
    charge_lead_pct: int = 5,
    runtime_lead_seconds: int = 30,
) -> tuple[int, int]:
    """校验并保证 ups-guard 触发阈值严格早于 NUT LB 阈值（防止双端同时抢占关机）。"""
    safe_lb_charge = max(5, min(80, int(nut_lb_charge_pct)))
    safe_lb_runtime = max(30, min(3600, int(nut_lb_runtime_seconds)))
    effective_charge = min(95, max(int(guard_low_battery_pct), safe_lb_charge + max(1, int(charge_lead_pct))))
    effective_runtime = max(int(guard_runtime_below_seconds), safe_lb_runtime + max(10, int(runtime_lead_seconds)))
    return (effective_charge, effective_runtime)


def render_upsmon_conf(
    targets: Iterable[DriverTarget],
    *,
    listen_port: int = 3493,
    monitor_user: str = "upsmon_local",
    monitor_password: str,
    min_supplies: int = 1,
    power_values: Mapping[str, int] | None = None,
    shutdown_cmd: str = "",
    pollfreq: int = 5,
    deadtime: int = 15,
) -> str:
    """生成支持多路电源冗余（MINSUPPLIES/POWERVALUE）与 ups-guard 去重入口的 `upsmon.conf`。"""
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not (1024 <= listen_port <= 65535):
        raise ValueError("listen_port 非法")
    if isinstance(min_supplies, bool) or not isinstance(min_supplies, int) or not (1 <= min_supplies <= 16):
        raise ValueError("min_supplies 必须在 1..16 之间")
    safe_user = validate_ups_section_name(monitor_user)
    safe_pass = validate_safe_scalar(monitor_password, field_name="monitor_password")
    pv_map = power_values or {}
    lines = ["# Generated by ups-driver-nut"]
    for target in targets:
        ups_name = derive_ups_name(target)
        raw_pv = pv_map.get(target.ups_id, pv_map.get(ups_name, 1))
        if isinstance(raw_pv, bool) or not isinstance(raw_pv, int) or not (0 <= raw_pv <= 16):
            raise ValueError(f"POWERVALUE 非法: {raw_pv!r}")
        lines.append(f"MONITOR {ups_name}@127.0.0.1:{listen_port} {raw_pv} {safe_user} {safe_pass} primary")
    lines.append(f"MINSUPPLIES {min_supplies}")
    lines.append(f"POLLFREQ {int(pollfreq)}")
    lines.append(f"DEADTIME {int(deadtime)}")
    if shutdown_cmd.strip():
        safe_cmd = validate_safe_scalar(shutdown_cmd.strip(), field_name="shutdown_cmd", max_len=512)
        lines.append(f'SHUTDOWNCMD "{safe_cmd}"')
    lines.extend(["NOTIFYFLAG ONBATT SYSLOG", "NOTIFYFLAG LOWBATT SYSLOG", "NOTIFYFLAG FSD SYSLOG", ""])
    return "\n".join(lines)


def render_ups_conf(
    targets: Iterable[DriverTarget],
    secrets_by_ups_id: Mapping[str, NutResolvedSecrets] | None = None,
) -> str:
    """生成支持单机多 UPS（USB / 串口 / SNMP v1/v2c/v3）的 `ups.conf`。"""
    target_list = list(targets)
    if not target_list:
        raise ValueError("ups.conf 至少需要一台 UPS 目标设备")

    secrets_map = secrets_by_ups_id or {}
    seen_names: set[str] = set()
    blocks: list[str] = ["# Generated by ups-driver-nut", "maxretry = 3", ""]

    for target in target_list:
        ups_name = derive_ups_name(target)
        if ups_name in seen_names:
            raise ValueError(f"同一主机/节点内存在重复的 UPS section 名称: {ups_name}")
        seen_names.add(ups_name)

        driver = validate_ups_section_name(
            target.driver or ("snmp-ups" if target.access_mode == "network" else "usbhid-ups")
        )
        default_port = "auto" if target.access_mode != "network" else ""
        raw_port = target.port or default_port
        if not raw_port:
            raise ValueError(f"UPS {ups_name} 缺少 port 参数")
        safe_port = sanitize_host_or_port(raw_port, access_mode=target.access_mode)

        lines = [
            f"[{ups_name}]",
            f"  {format_nut_kv('driver', driver)}",
            f"  {format_nut_kv('port', safe_port)}",
        ]

        params = dict(target.params or {})
        resolved = secrets_map.get(target.ups_id) or NutResolvedSecrets()

        if driver == "snmp-ups" or target.access_mode == "network":
            snmp_version = str(params.get("snmp_version") or "v2c").strip()
            if snmp_version not in ALLOWED_SNMP_VERSIONS:
                raise ValueError(f"不支持的 SNMP 版本: {snmp_version!r}")
            lines.append(f"  {format_nut_kv('snmp_version', snmp_version)}")
            if snmp_version in {"v1", "v2c"}:
                if not resolved.community:
                    raise ValueError(f"UPS {ups_name} SNMP {snmp_version} 缺少安全凭据中的 community")
                lines.append(f"  {format_nut_kv('community', resolved.community)}")
            else:
                sec_level = str(params.get("secLevel") or "authPriv").strip()
                if sec_level not in ALLOWED_SNMP_SEC_LEVELS:
                    raise ValueError(f"非法的 SNMPv3 secLevel: {sec_level!r}")
                sec_name = validate_safe_scalar(params.get("secName") or "", field_name="secName")
                lines.append(f"  {format_nut_kv('secLevel', sec_level)}")
                lines.append(f"  {format_nut_kv('secName', sec_name)}")
                if sec_level in {"authNoPriv", "authPriv"}:
                    auth_proto = str(params.get("authProtocol") or "SHA").strip().upper()
                    if auth_proto not in ALLOWED_SNMP_AUTH_PROTOCOLS:
                        raise ValueError(f"非法的 SNMPv3 authProtocol: {auth_proto!r}")
                    if not resolved.auth_password:
                        raise ValueError(f"UPS {ups_name} SNMPv3 缺少 auth_password")
                    lines.append(f"  {format_nut_kv('authProtocol', auth_proto)}")
                    lines.append(f"  {format_nut_kv('authPassword', resolved.auth_password)}")
                if sec_level == "authPriv":
                    priv_proto = str(params.get("privProtocol") or "AES").strip().upper()
                    if priv_proto not in ALLOWED_SNMP_PRIV_PROTOCOLS:
                        raise ValueError(f"非法的 SNMPv3 privProtocol: {priv_proto!r}")
                    if not resolved.priv_password:
                        raise ValueError(f"UPS {ups_name} SNMPv3 缺少 priv_password")
                    lines.append(f"  {format_nut_kv('privProtocol', priv_proto)}")
                    lines.append(f"  {format_nut_kv('privPassword', resolved.priv_password)}")

        skip_keys = {"ups_name", "snmp_version", "secLevel", "secName", "authProtocol", "privProtocol", "community", "authPassword", "privPassword", "password"}
        for key in sorted(params.keys()):
            if key in skip_keys:
                continue
            if key not in ALLOWED_UPS_CONF_PARAMS:
                raise ValueError(f"ups.conf 包含未允许的参数键: {key}")
            val = params[key]
            if val is None or val == "":
                continue
            lines.append(f"  {format_nut_kv(key, val)}")

        lines.append("")
        blocks.extend(lines)

    return "\n".join(blocks)


def render_bundle_configs(
    targets: Iterable[DriverTarget],
    *,
    secrets_by_ups_id: Mapping[str, NutResolvedSecrets] | None = None,
    upsd_port: int = 3493,
    admin_password: str,
    monitor_password: str = "",
    include_upsmon: bool = False,
    min_supplies: int = 1,
    power_values: Mapping[str, int] | None = None,
    shutdown_cmd: str = "",
) -> RenderedNutConfigs:
    """一次性渲染完整 NUT 配置包。"""
    target_list = list(targets)
    nut_conf = render_nut_conf(mode="netserver")
    ups_conf = render_ups_conf(target_list, secrets_by_ups_id=secrets_by_ups_id)
    upsd_conf = render_upsd_conf(port=upsd_port)
    upsd_users = render_upsd_users(
        admin_password=admin_password,
        monitor_password=monitor_password,
    )
    upsmon_conf = ""
    if include_upsmon and monitor_password:
        upsmon_conf = render_upsmon_conf(
            target_list,
            listen_port=upsd_port,
            monitor_password=monitor_password,
            min_supplies=min_supplies,
            power_values=power_values,
            shutdown_cmd=shutdown_cmd,
        )
    return RenderedNutConfigs(
        nut_conf=nut_conf,
        ups_conf=ups_conf,
        upsd_conf=upsd_conf,
        upsd_users=upsd_users,
        upsmon_conf=upsmon_conf,
    )
