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
    """渲染与认证阶段瞬态持有的解密凭据集合。

    仅在配置渲染期间存在于内存中，禁止序列化写入日志、缓存或数据库。

    Attributes:
        community: SNMP v1/v2c 的 community 字符串。
        auth_password: SNMPv3 认证口令。
        priv_password: SNMPv3 加密口令。
        nut_password: NUT 监控用户口令。
    """

    community: str = ""
    auth_password: str = ""
    priv_password: str = ""
    nut_password: str = ""

    def all_non_empty(self) -> tuple[str, ...]:
        """取出所有非空明文凭据，供脱敏替换使用。

        Returns:
            非空凭据构成的元组，顺序与字段声明顺序一致。
        """
        return tuple(
            val
            for val in (self.community, self.auth_password, self.priv_password, self.nut_password)
            if val
        )

    def __repr__(self) -> str:
        """返回脱敏后的固定表示，避免凭据经 repr 泄漏到日志。

        Returns:
            不含任何明文凭据的固定字符串。
        """
        return "NutResolvedSecrets(***REDACTED***)"


@dataclass(frozen=True, slots=True)
class RenderedNutConfigs:
    """渲染完成后的整套 NUT 配置文件文本。

    Attributes:
        nut_conf: `nut.conf` 全文。
        ups_conf: `ups.conf` 全文，可含多个 UPS section。
        upsd_conf: `upsd.conf` 全文，仅监听回环地址。
        upsd_users: `upsd.users` 全文。
        upsmon_conf: `upsmon.conf` 全文；未启用监控时为空串。
    """

    nut_conf: str
    ups_conf: str
    upsd_conf: str
    upsd_users: str
    upsmon_conf: str = ""

    def to_node_payload(self) -> dict[str, str]:
        """转换为下发给节点的安装载荷字典。

        Returns:
            配置文件字段名到内容的映射；upsmon_conf 为空时不含该键。
        """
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
    """校验 NUT 配置中的 section 名称与标识，阻断 section 逃逸与注入。

    Args:
        name: 待校验的原始名称，允许为 None 或非字符串。

    Returns:
        去除首尾空白后的合法名称。

    Raises:
        ValueError: 名称不匹配 `^[A-Za-z0-9._-]{1,64}$`、等于 `.`/`..`
            或含连续点号时。
    """
    text = str(name or "").strip()
    if not UPS_NAME_RE.fullmatch(text) or text in {".", ".."} or ".." in text:
        raise ValueError(f"非法的 NUT UPS 名称: {name!r}")
    return text


def validate_safe_scalar(value: Any, *, field_name: str, max_len: int = 256) -> str:
    """校验单个配置标量值，严格拒绝换行、引号、反斜杠、方括号与 NUL。

    布尔值转为 `yes`/`no`，数值直接转字符串；字符串需非空且不含禁用字符。

    Args:
        value: 待校验的原始标量值。
        field_name: 字段名，用于错误信息定位。
        max_len: 字符串值允许的最大长度。

    Returns:
        规范化后的字符串标量。

    Raises:
        ValueError: 字符串为空、超长，或含换行、引号、反斜杠、方括号、
            反引号、分号或 NUL 等控制与注入字符时。
    """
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
    """生成单行安全的 NUT 配置键值对，值含空白或等号时自动加引号。

    Args:
        key: 配置键名，必须匹配 `^[A-Za-z0-9_.-]{1,64}$`。
        value: 配置值，先经安全标量校验。

    Returns:
        形如 `key = value` 或 `key = "value"` 的单行配置文本。

    Raises:
        ValueError: 键名非法，或值未通过安全标量校验时。
    """
    clean_key = str(key or "").strip()
    if not CONFIG_KEY_RE.fullmatch(clean_key):
        raise ValueError(f"非法 NUT 配置键名: {key!r}")
    clean_val = validate_safe_scalar(value, field_name=clean_key)
    if any(ch.isspace() for ch in clean_val) or "=" in clean_val:
        return f'{clean_key} = "{clean_val}"'
    return f"{clean_key} = {clean_val}"


def sanitize_host_or_port(port_value: str, *, access_mode: str) -> str:
    """校验驱动 port 字段，覆盖 USB auto、设备路径与网络 SNMP 目标地址。

    非网络接入只要求通过安全标量校验；网络接入按冒号左侧主机部分校验，
    允许回环地址与合法单播 IP（拒绝未指定与组播地址），其余形式必须是
    `主机名[:端口]` 形式。

    Args:
        port_value: 原始 port 取值。
        access_mode: 接入方式，`network` 表示走 SNMP 网络接入。

    Returns:
        校验通过后的 port 字符串。

    Raises:
        ValueError: 取值含非法字符，或 SNMP 目标为未指定/组播地址、
            且不符合主机名加可选端口格式时。
    """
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
    """从 DriverTarget 推导合法、唯一且稳定的 NUT ups_name。

    优先使用显式声明的 `ups_name`（字段或 params），缺失时回退为
    `ups_` 加去连字符后的 ups_id 前 16 位。

    Args:
        target: 驱动目标描述对象。

    Returns:
        可直接用作 ups.conf section 名称的 UPS 标识。

    Raises:
        ValueError: 显式声明的名称不合法时。
    """
    raw_name = str(target.ups_name or target.params.get("ups_name") or "").strip()
    if raw_name:
        return validate_ups_section_name(raw_name)
    return f"ups_{target.ups_id.replace('-', '')[:16]}"


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """把文本中出现的所有已知明文凭据替换为脱敏占位符。

    Args:
        text: 待脱敏的原始文本。
        secrets: 需要抹除的明文凭据集合，空串会被跳过。

    Returns:
        所有命中凭据均被替换为 `***REDACTED***` 后的文本。
    """
    result = str(text or "")
    for secret in secrets:
        if secret and secret in result:
            result = result.replace(secret, "***REDACTED***")
    return result


def parse_secret_ref(secret_ref: str) -> tuple[str, str]:
    """解析凭据引用串为命名空间与键的二元组。

    支持三段式 `plugin-secret://<plugin_id>/<namespace>/<key>` 与
    两段式 `plugin-secret://<namespace>/<key>` 两种写法。

    Args:
        secret_ref: 原始凭据引用串。

    Returns:
        二元组 `(namespace, key)`。

    Raises:
        ValueError: 引用串不匹配任一合法格式时。
    """
    ref = str(secret_ref or "").strip()
    matched3 = SECRET_REF_3PART_RE.fullmatch(ref)
    if matched3:
        return matched3.group(2), matched3.group(3)
    matched2 = SECRET_REF_2PART_RE.fullmatch(ref)
    if matched2:
        return matched2.group(1), matched2.group(2)
    raise ValueError(f"非法 secret_ref 格式: {ref!r}")


def _extract_secret_string(resolved: Any) -> str:
    """从宿主解析结果中提取明文字符串，兼容真实结果对象与测试桩。

    依次兼容 None、纯字符串、含 `value` 键的映射，以及带 `value` 属性的
    SecretResolveResult 对象。

    Args:
        resolved: 凭据解析的返回值，可为 None。

    Returns:
        明文字符串；无法识别时返回空串。
    """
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
    """瞬态读取并解析目标 UPS 的 `plugin-secret://` 连接凭据。

    引用指向 `ups-core` 命名空间时，先向 ups-core 申请凭据委托、由宿主校验
    接受回执，再解析并立即删除临时副本；引用指向本驱动命名空间时直接解析。

    Args:
        ctx: 插件请求上下文，提供 secrets 与 plugins 能力。
        target: 驱动目标描述对象，其 secret_ref 指明凭据来源。

    Returns:
        仅存在于本次渲染过程的瞬态凭据集合；无 secret_ref 时返回全空实例。

    Raises:
        ValueError: 委托返回契约或接受回执不匹配、引用不属于 UPS 核心或当前
            驱动、目标凭据不存在，或凭据载荷既非 JSON 对象也非合法字符串时。
    """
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
    """生成 `nut.conf`，仅允许 NUT 标准运行模式。

    Args:
        mode: 运行模式，取值 none / standalone / netserver / netclient。

    Returns:
        含生成注释与 `MODE=` 行的配置文件全文。

    Raises:
        ValueError: 模式不在允许集合内时。
    """
    clean_mode = str(mode or "").strip()
    if clean_mode not in ALLOWED_NUT_MODES:
        raise ValueError(f"非法的 nut.conf MODE: {mode!r}")
    return f"# Generated by ups-driver-nut\nMODE={clean_mode}\n"


def render_upsd_conf(*, port: int = 3493, max_conn: int = 32) -> str:
    """生成强制仅监听 `127.0.0.1` 回环地址的 `upsd.conf`。

    Args:
        port: upsd 监听端口，须为 1024..65535 的整数。
        max_conn: 最大并发连接数，须为 4..1024 的整数。

    Returns:
        `upsd.conf` 配置全文。

    Raises:
        ValueError: 端口或连接数越界、为布尔值或非整数时。
    """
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
    """生成 `upsd.users`，声明管理账号与可选的本地监控账号。

    管理账号固定授予 SET actions、ALL instcmds 与 upsmon primary；仅在提供了
    监控口令时才追加监控账号 section。

    Args:
        admin_user: 管理账号名，需通过 NUT section 名称校验。
        admin_password: 管理账号明文口令。
        monitor_user: 监控账号名。
        monitor_password: 监控账号明文口令，留空则不生成监控账号。

    Returns:
        `upsd.users` 配置全文，不回显任何外部凭据。

    Raises:
        ValueError: 账号名或口令未通过安全校验时。
    """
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
    """校正阈值，保证 ups-guard 的关断触发严格早于 NUT 自身的 LB 阈值。

    NUT 的 LB 阈值先夹到合法区间（电量 5..80、续航 30..3600），再据此抬高
    guard 侧阈值并保留最小提前量，避免两端同时抢占关机流程。

    Args:
        guard_low_battery_pct: guard 侧低电量触发阈值（百分比）。
        guard_runtime_below_seconds: guard 侧剩余续航触发阈值（秒）。
        nut_lb_charge_pct: NUT LB 电量阈值，默认 15。
        nut_lb_runtime_seconds: NUT LB 续航阈值，默认 120 秒。
        charge_lead_pct: 电量维度的最小提前量，默认 5，下限 1。
        runtime_lead_seconds: 续航维度的最小提前量，默认 30，下限 10。

    Returns:
        二元组 `(电量阈值, 续航阈值)`，已保证严格晚于 NUT LB 阈值。
    """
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
    """生成 `upsmon.conf`，支持多路电源冗余判定并与 ups-guard 去重协同。

    为每台 UPS 输出一条 `MONITOR` 行并附带 POWERVALUE 权重，再写入
    MINSUPPLIES、POLLFREQ、DEADTIME、可选 SHUTDOWNCMD 与三条 NOTIFYFLAG。

    Args:
        targets: UPS 驱动目标集合。
        listen_port: 本机 upsd 监听端口，须为 1024..65535 的整数。
        monitor_user: 监控账号名。
        monitor_password: 监控账号明文口令。
        min_supplies: 最少需在线的电源路数，须为 1..16 的整数。
        power_values: 按 ups_id 或 ups_name 指定的 POWERVALUE 权重映射，缺省 1。
        shutdown_cmd: 关机命令，留空则不输出 SHUTDOWNCMD。
        pollfreq: 轮询间隔（秒）。
        deadtime: 状态确认等待时间（秒）。

    Returns:
        `upsmon.conf` 配置全文。

    Raises:
        ValueError: 端口、min_supplies、POWERVALUE 或账号口令非法时。
    """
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
    """生成支持单机多 UPS 的 `ups.conf`，覆盖 USB、串口与 SNMP v1/v2c/v3。

    逐台 UPS 输出一个 section：接入方式决定驱动默认值与 port 缺省；SNMP 相关
    的 community、authPassword、privPassword 一律取自瞬态凭据而非明文 params；
    其余参数只允许出现在 ALLOWED_UPS_CONF_PARAMS 白名单内。

    Args:
        targets: UPS 驱动目标集合，至少需要一台。
        secrets_by_ups_id: 按 ups_id 索引的瞬态凭据映射，可缺省。

    Returns:
        `ups.conf` 配置全文，含 `maxretry = 3` 头部。

    Raises:
        ValueError: 目标集合为空、section 名称重复、缺少 port、SNMP 版本或
            安全级别非法、缺少必需凭据，或出现白名单外的参数键时。
    """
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
    """一次性渲染完整 NUT 配置包，供节点侧一次性落盘。

    固定以 netserver 模式生成 `nut.conf`；仅当同时开启 include_upsmon 且提供
    监控口令时才追加 `upsmon.conf`。

    Args:
        targets: UPS 驱动目标集合。
        secrets_by_ups_id: 按 ups_id 索引的瞬态凭据映射，可缺省。
        upsd_port: upsd 监听端口，同时作为 upsmon 连接端口。
        admin_password: upsd 管理账号明文口令。
        monitor_password: 监控账号明文口令。
        include_upsmon: 是否生成 `upsmon.conf`。
        min_supplies: 最少需在线的电源路数。
        power_values: 按 ups_id 或 ups_name 指定的 POWERVALUE 权重映射。
        shutdown_cmd: 关机命令，留空则不输出 SHUTDOWNCMD。

    Returns:
        含全部配置文件文本的 RenderedNutConfigs 实例。

    Raises:
        ValueError: 任一子渲染阶段的参数校验失败时。
    """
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
