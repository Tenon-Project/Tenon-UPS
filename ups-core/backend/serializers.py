"""UPS Core 请求体与查询参数的类型化严格校验器。

所有 HTTP / plugin_api 输入必须先经过本模块才能到达服务层；
未声明字段与非法枚举值默认被拒绝，校验通过后才构造冻结 dataclass。
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from uuid import UUID

from .constants import (
    ALLOWED_ACTION_KINDS,
    ALLOWED_MAINTENANCE_CATEGORIES,
    ALLOWED_MAINTENANCE_STATUSES,
    ALLOWED_POLICY_SCOPES,
    ALLOWED_RECOVERY_METHODS,
    ALLOWED_TEST_STATES,
    ALLOWED_TEST_TYPES,
    ALLOWED_TRIGGER_KINDS,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DEFAULT_TEST_MAX_LOAD,
    DEFAULT_TEST_MIN_CHARGE,
    INSTCMD_TO_TEST_TYPE,
    MAX_PAGE_SIZE,
    MAX_POLL_INTERVAL_SECONDS,
    MIN_POLL_INTERVAL_SECONDS,
    TREND_DEFAULT_HOURS,
    TREND_MAX_HOURS,
)
from .contracts.driver_port import ALLOWED_ACCESS_MODES, DiscoveredUpsDevice
from .contracts.status import UpsConnectionState, UpsSummaryStatus


_ALLOWED_SNMP_VERSIONS: frozenset[str] = frozenset({"v1", "v2c", "v3"})
_ALLOWED_SNMP_SEC_LEVELS: frozenset[str] = frozenset({"noAuthNoPriv", "authNoPriv", "authPriv"})
_ALLOWED_SNMP_AUTH_PROTOS: frozenset[str] = frozenset({"MD5", "SHA", "SHA256"})
_ALLOWED_SNMP_PRIV_PROTOS: frozenset[str] = frozenset({"DES", "AES", "AES192", "AES256"})
_ALLOWED_SEVERITIES: frozenset[str] = frozenset({"info", "warning", "critical"})
_ALLOWED_DRIVERS: frozenset[str] = frozenset(
    {
        "usbhid-ups",
        "apcsmart",
        "snmp-ups",
        "huawei-ups2000",
        "nutdrv_qx",
        "blazer_usb",
        "blazer_ser",
        "bcmxcp",
        "bcmxcp_usb",
        "riello_usb",
        "riello_ser",
        "dummy-ups",
    }
)
_DRIVER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_UPS_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PORT_RE = re.compile(r"^[A-Za-z0-9_.:/@-]{1,256}$")
_CMD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,127}$")
_HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")
_OID_RE = re.compile(r"^[0-9]+(\.[0-9]+)*$")
_DISCOVERY_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class ValidationInputError(ValueError):
    """带有字段级错误明细的输入校验异常。"""

    def __init__(self, message: str, *, field_errors: dict[str, list[str]] | None = None) -> None:
        """记录错误消息与字段级错误明细。"""
        super().__init__(message)
        self.field_errors = field_errors or {}


def _reject_unknown_fields(data: Mapping[str, object], allowed: frozenset[str], *, context: str) -> None:
    """拒绝 allowed 之外的未声明字段（未知字段默认拒绝策略）。"""
    unknown = set(str(key) for key in data.keys()) - allowed
    if unknown:
        sorted_names = ", ".join(sorted(unknown))
        raise ValidationInputError(
            f"{context} 包含未声明字段: {sorted_names}",
            field_errors={name: ["未声明字段"] for name in sorted(unknown)},
        )


def _require_non_empty_str(value: object, *, field: str, max_length: int) -> str:
    """校验必填字符串：非空、类型精确为 str 且不超过长度上限，返回去空白结果。"""
    if type(value) is not str:
        raise ValidationInputError(f"{field} 必须是字符串", field_errors={field: ["必须是字符串"]})
    cleaned = value.strip()
    if not cleaned:
        raise ValidationInputError(f"{field} 不能为空", field_errors={field: ["不能为空"]})
    if len(cleaned) > max_length:
        raise ValidationInputError(f"{field} 长度不能超过 {max_length}", field_errors={field: [f"最多 {max_length} 个字符"]})
    return cleaned


def _optional_str(value: object, *, field: str, max_length: int, default: str = "") -> str:
    """校验可选字符串：None 时返回默认值，否则校验类型与长度。"""
    if value is None:
        return default
    if type(value) is not str:
        raise ValidationInputError(f"{field} 必须是字符串", field_errors={field: ["必须是字符串"]})
    cleaned = value.strip()
    if len(cleaned) > max_length:
        raise ValidationInputError(f"{field} 长度不能超过 {max_length}", field_errors={field: [f"最多 {max_length} 个字符"]})
    return cleaned


def _optional_bool(value: object, *, field: str, default: bool) -> bool:
    """校验可选布尔值：None 时返回默认值，其余必须是精确 bool。"""
    if value is None:
        return default
    if type(value) is not bool:
        raise ValidationInputError(f"{field} 必须是布尔值", field_errors={field: ["必须是布尔值"]})
    return value


def _strict_int(value: object, *, field: str, minimum: int, maximum: int, default: int | None = None) -> int:
    """校验严格整数：拒绝 bool、限定范围，缺省时用 default（未提供则报必填）。"""
    if value is None:
        if default is not None:
            return default
        raise ValidationInputError(f"{field} 必填", field_errors={field: ["必填"]})
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationInputError(f"{field} 必须是整数", field_errors={field: ["必须是整数"]})
    if not minimum <= value <= maximum:
        raise ValidationInputError(
            f"{field} 必须位于 {minimum}..{maximum}",
            field_errors={field: [f"必须位于 {minimum}..{maximum}"]},
        )
    return value


def _validate_uuid_text(value: object, *, field: str) -> str:
    """校验 UUID 字符串并返回规范化形式。"""
    text = _require_non_empty_str(value, field=field, max_length=64)
    try:
        return str(UUID(text))
    except (ValueError, AttributeError) as exc:
        raise ValidationInputError(f"{field} 必须是合法 UUID", field_errors={field: ["必须是合法 UUID"]}) from exc


def _validate_tags(value: object) -> tuple[str, ...]:
    """校验标签列表：最多 20 项字符串，去空白去重后返回元组。"""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValidationInputError("tags 必须是字符串列表", field_errors={"tags": ["必须是数组"]})
    if len(value) > 20:
        raise ValidationInputError("tags 最多允许 20 项", field_errors={"tags": ["最多 20 项"]})
    result: list[str] = []
    for item in value:
        if type(item) is not str:
            raise ValidationInputError("tags 元素必须是字符串", field_errors={"tags": ["元素必须是字符串"]})
        cleaned = item.strip()
        if cleaned and len(cleaned) <= 32 and cleaned not in result:
            result.append(cleaned)
    return tuple(result)


def _validate_params_dict(raw: object) -> Mapping[str, str | int | float | bool]:
    """校验驱动参数映射：最多 32 项、键非空、值必须为标量，返回只读映射。"""
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise ValidationInputError("params 必须是对象", field_errors={"params": ["必须是对象"]})
    if len(raw) > 32:
        raise ValidationInputError("params 最多允许 32 项", field_errors={"params": ["最多 32 项"]})
    cleaned: dict[str, str | int | float | bool] = {}
    for key, value in raw.items():
        k = _require_non_empty_str(key, field="params", max_length=64)
        if not isinstance(value, (str, int, float, bool)):
            raise ValidationInputError(f"params.{k} 必须是标量值", field_errors={"params": [f"{k} 必须是标量"]})
        cleaned[k] = value
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class UpsSecretsInput:
    """瞬态凭据输入（绝不序列化、绝不打印到日志）。"""

    community: str = field(default="", repr=False)
    auth_password: str = field(default="", repr=False)
    priv_password: str = field(default="", repr=False)
    nut_password: str = field(default="", repr=False)

    def has_any(self) -> bool:
        """判断是否携带任意一项凭据。"""
        return bool(self.community or self.auth_password or self.priv_password or self.nut_password)

    def to_secret_payload(self) -> str:
        """打包为待写入 SecretPort 的 JSON 字符串（调用方只可交给 ctx.secrets.store）。"""
        data: dict[str, str] = {}
        if self.community:
            data["community"] = self.community
        if self.auth_password:
            data["auth_password"] = self.auth_password
        if self.priv_password:
            data["priv_password"] = self.priv_password
        if self.nut_password:
            data["nut_password"] = self.nut_password
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


@dataclass(frozen=True, slots=True)
class UpsConnectionInput:
    """UPS 接入点配置输入。"""

    access_mode: str
    node_uuid: str
    driver_kind: str
    driver: str
    port: str
    ups_name: str
    poll_interval: int
    params: Mapping[str, str | int | float | bool]
    secrets: UpsSecretsInput = field(repr=False)


@dataclass(frozen=True, slots=True)
class UpsCreateInput:
    """创建 UPS 设备与接入配置的校验后输入。"""

    name: str
    description: str
    location: str
    vendor_id: str
    mfr: str
    model: str
    serial: str
    tags: tuple[str, ...]
    enabled: bool
    connection: UpsConnectionInput


@dataclass(frozen=True, slots=True)
class UpsUpdateInput:
    """更新 UPS 设备（含 CAS 版本号与可选连接变更）的校验后输入。"""

    expected_version: int
    name: str | None = None
    description: str | None = None
    location: str | None = None
    vendor_id: str | None = None
    mfr: str | None = None
    model: str | None = None
    serial: str | None = None
    tags: tuple[str, ...] | None = None
    enabled: bool | None = None
    connection: UpsConnectionInput | None = None
    connection_version: int | None = None


@dataclass(frozen=True, slots=True)
class UpsListFilter:
    """UPS 列表查询参数。"""

    page: int = 1
    page_size: int = 20
    keyword: str = ""
    summary_status: str = ""
    vendor_id: str = ""
    access_mode: str = ""
    enabled: bool | None = None


@dataclass(frozen=True, slots=True)
class UpsEventFilter:
    """UPS 事件列表查询参数。"""

    page: int = 1
    page_size: int = 20
    ups_id: str = ""
    severity: str = ""
    acknowledged: bool | None = None


@dataclass(frozen=True, slots=True)
class InstcmdInput:
    """UPS 瞬间控制命令校验输入。"""

    command: str
    params: Mapping[str, str | int | float | bool]
    otp_code: str = field(default="", repr=False)
    otp_method: str = "totp"


@dataclass(frozen=True, slots=True)
class VendorMatchQueryInput:
    """厂商识别查询输入。"""

    usb_vid: str = ""
    usb_pid: str = ""
    device_mfr: str = ""
    device_model: str = ""
    sys_object_id: str = ""
    bus_type: str = ""


@dataclass(frozen=True, slots=True)
class DiscoverInput:
    """UPS 自动发现请求校验输入。"""

    access_mode: str = "host"
    node_uuid: str = ""
    scan_targets: tuple[str, ...] = ()
    timeout_seconds: int = 15


@dataclass(frozen=True, slots=True)
class DiscoveryReportInput:
    """驱动插件异步发现结果上报校验输入。"""

    request_id: str
    driver_kind: str
    node_uuid: str
    ok: bool
    devices: tuple[DiscoveredUpsDevice, ...] = ()
    error_code: str = ""
    error_message: str = ""


_CONNECTION_FIELDS: frozenset[str] = frozenset(
    {
        "access_mode",
        "node_uuid",
        "driver_kind",
        "driver",
        "port",
        "ups_name",
        "poll_interval",
        "params",
        "snmp_version",
        "community",
        "sec_level",
        "sec_name",
        "auth_protocol",
        "auth_password",
        "priv_protocol",
        "priv_password",
        "nut_username",
        "nut_password",
        "usb_vid",
        "usb_pid",
        "sys_object_id",
        "mibs",
    }
)

_CREATE_UPS_FIELDS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "location",
        "vendor_id",
        "mfr",
        "model",
        "serial",
        "tags",
        "enabled",
        "connection",
        "idempotency_key",
    }
)

_UPDATE_UPS_FIELDS: frozenset[str] = frozenset(
    {
        "version",
        "name",
        "description",
        "location",
        "vendor_id",
        "mfr",
        "model",
        "serial",
        "tags",
        "enabled",
        "connection",
        "connection_version",
    }
)


def parse_connection_input(raw: object) -> UpsConnectionInput:
    """解析并严格校验 UPS 接入配置（含 USB/串口、SNMP v1/v2c/v3 与 NUT 参数）。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("connection 必须是对象", field_errors={"connection": ["必须是对象"]})
    _reject_unknown_fields(raw, _CONNECTION_FIELDS, context="connection")

    access_mode = _require_non_empty_str(raw.get("access_mode"), field="access_mode", max_length=16)
    if access_mode not in ALLOWED_ACCESS_MODES:
        raise ValidationInputError(
            f"access_mode 非法: {access_mode}",
            field_errors={"access_mode": [f"仅允许 {', '.join(sorted(ALLOWED_ACCESS_MODES))}"]},
        )

    node_uuid = _optional_str(raw.get("node_uuid"), field="node_uuid", max_length=64)
    if access_mode == "node" and not node_uuid:
        raise ValidationInputError("node 模式必须选择目标节点", field_errors={"node_uuid": ["必填"]})
    if access_mode != "node" and node_uuid:
        raise ValidationInputError("非 node 模式不得指定 node_uuid", field_errors={"node_uuid": ["仅 node 模式允许"]})

    driver_kind = _optional_str(raw.get("driver_kind"), field="driver_kind", max_length=32, default="nut")
    driver = _require_non_empty_str(raw.get("driver"), field="driver", max_length=64)
    if not _DRIVER_NAME_RE.fullmatch(driver) and driver not in _ALLOWED_DRIVERS:
        raise ValidationInputError("driver 名称非法", field_errors={"driver": ["格式非法"]})

    port = _require_non_empty_str(raw.get("port"), field="port", max_length=256)
    if not _PORT_RE.fullmatch(port) or ".." in port:
        raise ValidationInputError("port 地址格式非法", field_errors={"port": ["格式非法或含非法路径段"]})

    ups_name = _optional_str(raw.get("ups_name"), field="ups_name", max_length=64)
    if ups_name and not _UPS_NAME_RE.fullmatch(ups_name):
        raise ValidationInputError("ups_name 只允许字母、数字、下划线、点或连字符", field_errors={"ups_name": ["格式非法"]})

    poll_interval = _strict_int(
        raw.get("poll_interval"),
        field="poll_interval",
        minimum=MIN_POLL_INTERVAL_SECONDS,
        maximum=MAX_POLL_INTERVAL_SECONDS,
        default=DEFAULT_POLL_INTERVAL_SECONDS,
    )

    params = dict(_validate_params_dict(raw.get("params")))

    # SNMP 参数校验
    snmp_version = _optional_str(raw.get("snmp_version"), field="snmp_version", max_length=8)
    if snmp_version:
        if snmp_version not in _ALLOWED_SNMP_VERSIONS:
            raise ValidationInputError("snmp_version 非法", field_errors={"snmp_version": ["仅支持 v1/v2c/v3"]})
        if access_mode != "network" and driver != "snmp-ups":
            raise ValidationInputError("SNMP 配置需使用 network 接入模式或 snmp-ups 驱动", field_errors={"snmp_version": ["模式不匹配"]})
        params["snmp_version"] = snmp_version

    mibs = _optional_str(raw.get("mibs"), field="mibs", max_length=64)
    if mibs:
        params["mibs"] = mibs

    for hex_field in ("usb_vid", "usb_pid"):
        val = _optional_str(raw.get(hex_field), field=hex_field, max_length=8)
        if val:
            if not _HEX4_RE.fullmatch(val):
                raise ValidationInputError(f"{hex_field} 必须是 4 位十六进制", field_errors={hex_field: ["需 4 位十六进制"]})
            params[hex_field] = val.lower()

    sys_oid = _optional_str(raw.get("sys_object_id"), field="sys_object_id", max_length=128)
    if sys_oid:
        if not _OID_RE.fullmatch(sys_oid):
            raise ValidationInputError("sys_object_id 格式非法", field_errors={"sys_object_id": ["必须是合法 OID"]})
        params["sys_object_id"] = sys_oid

    community = _optional_str(raw.get("community"), field="community", max_length=256)
    sec_level = _optional_str(raw.get("sec_level"), field="sec_level", max_length=24)
    sec_name = _optional_str(raw.get("sec_name"), field="sec_name", max_length=128)
    auth_protocol = _optional_str(raw.get("auth_protocol"), field="auth_protocol", max_length=16)
    auth_password = _optional_str(raw.get("auth_password"), field="auth_password", max_length=256)
    priv_protocol = _optional_str(raw.get("priv_protocol"), field="priv_protocol", max_length=16)
    priv_password = _optional_str(raw.get("priv_password"), field="priv_password", max_length=256)
    nut_username = _optional_str(raw.get("nut_username"), field="nut_username", max_length=128)
    nut_password = _optional_str(raw.get("nut_password"), field="nut_password", max_length=256)

    if snmp_version == "v3":
        effective_sec_level = sec_level or "authPriv"
        if effective_sec_level not in _ALLOWED_SNMP_SEC_LEVELS:
            raise ValidationInputError("sec_level 非法", field_errors={"sec_level": ["非法安全级别"]})
        if not sec_name:
            raise ValidationInputError("SNMPv3 必须填写 sec_name", field_errors={"sec_name": ["必填"]})
        params["secLevel"] = effective_sec_level
        params["secName"] = sec_name
        if effective_sec_level in {"authNoPriv", "authPriv"}:
            eff_auth_proto = auth_protocol or "SHA"
            if eff_auth_proto not in _ALLOWED_SNMP_AUTH_PROTOS:
                raise ValidationInputError("auth_protocol 非法", field_errors={"auth_protocol": ["仅支持 MD5/SHA/SHA256"]})
            params["authProtocol"] = eff_auth_proto
        if effective_sec_level == "authPriv":
            eff_priv_proto = priv_protocol or "AES"
            if eff_priv_proto not in _ALLOWED_SNMP_PRIV_PROTOS:
                raise ValidationInputError("priv_protocol 非法", field_errors={"priv_protocol": ["仅支持 DES/AES/AES192/AES256"]})
            params["privProtocol"] = eff_priv_proto
    if nut_username:
        params["nut_username"] = nut_username

    secrets = UpsSecretsInput(
        community=community,
        auth_password=auth_password,
        priv_password=priv_password,
        nut_password=nut_password,
    )
    return UpsConnectionInput(
        access_mode=access_mode,
        node_uuid=node_uuid,
        driver_kind=driver_kind,
        driver=driver,
        port=port,
        ups_name=ups_name,
        poll_interval=poll_interval,
        params=MappingProxyType(params),
        secrets=secrets,
    )


def parse_create_ups_payload(raw: object) -> UpsCreateInput:
    """解析并校验创建 UPS 请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _CREATE_UPS_FIELDS, context="创建 UPS 请求")
    if "connection" not in raw:
        raise ValidationInputError("缺少 connection 配置", field_errors={"connection": ["必填"]})
    return UpsCreateInput(
        name=_require_non_empty_str(raw.get("name"), field="name", max_length=128),
        description=_optional_str(raw.get("description"), field="description", max_length=2000),
        location=_optional_str(raw.get("location"), field="location", max_length=256),
        vendor_id=_optional_str(raw.get("vendor_id"), field="vendor_id", max_length=64),
        mfr=_optional_str(raw.get("mfr"), field="mfr", max_length=128),
        model=_optional_str(raw.get("model"), field="model", max_length=128),
        serial=_optional_str(raw.get("serial"), field="serial", max_length=128),
        tags=_validate_tags(raw.get("tags")),
        enabled=_optional_bool(raw.get("enabled"), field="enabled", default=True),
        connection=parse_connection_input(raw.get("connection")),
    )


def parse_update_ups_payload(raw: object) -> UpsUpdateInput:
    """解析并校验更新 UPS 请求体（要求 CAS version）。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _UPDATE_UPS_FIELDS, context="更新 UPS 请求")
    expected_version = _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
    connection_input = parse_connection_input(raw["connection"]) if raw.get("connection") is not None else None
    connection_version = (
        _strict_int(raw.get("connection_version"), field="connection_version", minimum=1, maximum=2**31 - 1)
        if raw.get("connection_version") is not None
        else None
    )
    return UpsUpdateInput(
        expected_version=expected_version,
        name=_require_non_empty_str(raw["name"], field="name", max_length=128) if "name" in raw and raw["name"] is not None else None,
        description=_optional_str(raw["description"], field="description", max_length=2000) if "description" in raw else None,
        location=_optional_str(raw["location"], field="location", max_length=256) if "location" in raw else None,
        vendor_id=_optional_str(raw["vendor_id"], field="vendor_id", max_length=64) if "vendor_id" in raw else None,
        mfr=_optional_str(raw["mfr"], field="mfr", max_length=128) if "mfr" in raw else None,
        model=_optional_str(raw["model"], field="model", max_length=128) if "model" in raw else None,
        serial=_optional_str(raw["serial"], field="serial", max_length=128) if "serial" in raw else None,
        tags=_validate_tags(raw["tags"]) if "tags" in raw else None,
        enabled=_optional_bool(raw["enabled"], field="enabled", default=True) if "enabled" in raw and raw["enabled"] is not None else None,
        connection=connection_input,
        connection_version=connection_version,
    )


def parse_delete_ups_payload(raw: object) -> int | None:
    """解析删除 UPS 可选请求体（若传入 version 则强校验 CAS）。"""
    if raw in (None, {}):
        return None
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, frozenset({"version"}), context="删除 UPS 请求")
    if "version" not in raw or raw["version"] is None:
        return None
    return _strict_int(raw["version"], field="version", minimum=1, maximum=2**31 - 1)


def _parse_query_int(raw_value: object, *, field: str, default: int, minimum: int, maximum: int) -> int:
    """解析查询参数中的整数：空值取默认，否则校验类型与范围。"""
    if raw_value is None or str(raw_value).strip() == "":
        return default
    try:
        parsed = int(str(raw_value).strip())
    except ValueError as exc:
        raise ValidationInputError(f"{field} 必须是整数", field_errors={field: ["必须是整数"]}) from exc
    if not minimum <= parsed <= maximum:
        raise ValidationInputError(f"{field} 必须位于 {minimum}..{maximum}", field_errors={field: [f"范围 {minimum}..{maximum}"]})
    return parsed


def _parse_query_bool(raw_value: object, *, field: str) -> bool | None:
    """解析查询参数中的布尔值：空值返回 None，支持 true/1/yes 与 false/0/no。"""
    if raw_value is None or str(raw_value).strip() == "":
        return None
    lowered = str(raw_value).strip().lower()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    raise ValidationInputError(f"{field} 必须是布尔值", field_errors={field: ["必须是布尔值"]})


def parse_list_ups_query(raw: Mapping[str, object]) -> UpsListFilter:
    """校验 UPS 列表查询参数，拒绝未知参数。"""
    allowed = frozenset({"page", "pageSize", "keyword", "status", "vendorId", "accessMode", "enabled"})
    _reject_unknown_fields(raw, allowed, context="UPS 列表查询")
    status_val = _optional_str(raw.get("status"), field="status", max_length=32)
    allowed_statuses = {item.value for item in UpsSummaryStatus}
    if status_val and status_val not in allowed_statuses:
        raise ValidationInputError(f"status 非法: {status_val}", field_errors={"status": ["非法状态值"]})
    access_mode = _optional_str(raw.get("accessMode"), field="accessMode", max_length=16)
    if access_mode and access_mode not in ALLOWED_ACCESS_MODES:
        raise ValidationInputError(f"accessMode 非法: {access_mode}", field_errors={"accessMode": ["非法接入模式"]})
    return UpsListFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=20, minimum=1, maximum=MAX_PAGE_SIZE),
        keyword=_optional_str(raw.get("keyword"), field="keyword", max_length=128),
        summary_status=status_val,
        vendor_id=_optional_str(raw.get("vendorId"), field="vendorId", max_length=64),
        access_mode=access_mode,
        enabled=_parse_query_bool(raw.get("enabled"), field="enabled"),
    )


def parse_list_events_query(raw: Mapping[str, object]) -> UpsEventFilter:
    """校验 UPS 事件列表查询参数，拒绝未知参数。"""
    allowed = frozenset({"page", "pageSize", "upsId", "severity", "acknowledged"})
    _reject_unknown_fields(raw, allowed, context="UPS 事件列表查询")
    ups_id = _optional_str(raw.get("upsId"), field="upsId", max_length=64)
    if ups_id:
        ups_id = _validate_uuid_text(ups_id, field="upsId")
    severity = _optional_str(raw.get("severity"), field="severity", max_length=24)
    if severity and severity not in _ALLOWED_SEVERITIES:
        raise ValidationInputError(f"severity 非法: {severity}", field_errors={"severity": ["仅允许 info/warning/critical"]})
    return UpsEventFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=20, minimum=1, maximum=MAX_PAGE_SIZE),
        ups_id=ups_id,
        severity=severity,
        acknowledged=_parse_query_bool(raw.get("acknowledged"), field="acknowledged"),
    )


def parse_trend_query(raw: Mapping[str, object]) -> int:
    """校验趋势曲线查询参数并返回 hours。"""
    _reject_unknown_fields(raw, frozenset({"hours"}), context="UPS 趋势查询")
    return _parse_query_int(raw.get("hours"), field="hours", default=TREND_DEFAULT_HOURS, minimum=1, maximum=TREND_MAX_HOURS)


def parse_instcmd_payload(raw: object) -> InstcmdInput:
    """校验 UPS 瞬间控制指令请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, frozenset({"command", "params", "idempotency_key", "otp_code", "otp_method"}), context="UPS 控制指令请求")
    command = _require_non_empty_str(raw.get("command"), field="command", max_length=128)
    if not _CMD_RE.fullmatch(command):
        raise ValidationInputError("command 格式非法", field_errors={"command": ["格式非法"]})
    return InstcmdInput(
        command=command,
        params=_validate_params_dict(raw.get("params")),
        otp_code=_optional_str(raw.get("otp_code"), field="otp_code", max_length=128),
        otp_method=_optional_str(raw.get("otp_method", "totp"), field="otp_method", max_length=32),
    )


def parse_ack_event_payload(raw: object) -> int | None:
    """校验事件确认请求体（可选 CAS version）。"""
    if raw in (None, {}):
        return None
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, frozenset({"version"}), context="事件确认请求")
    if "version" not in raw or raw["version"] is None:
        return None
    return _strict_int(raw["version"], field="version", minimum=1, maximum=2**31 - 1)


def parse_vendor_match_payload(raw: object) -> VendorMatchQueryInput:
    """校验厂商匹配查询请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(
        raw,
        frozenset({"usb_vid", "usb_pid", "device_mfr", "device_model", "sys_object_id", "bus_type"}),
        context="厂商匹配请求",
    )
    usb_vid = _optional_str(raw.get("usb_vid"), field="usb_vid", max_length=8).lower()
    usb_pid = _optional_str(raw.get("usb_pid"), field="usb_pid", max_length=8).lower()
    if usb_vid and not _HEX4_RE.fullmatch(usb_vid):
        raise ValidationInputError("usb_vid 格式非法", field_errors={"usb_vid": ["需 4 位十六进制"]})
    if usb_pid and not _HEX4_RE.fullmatch(usb_pid):
        raise ValidationInputError("usb_pid 格式非法", field_errors={"usb_pid": ["需 4 位十六进制"]})
    sys_oid = _optional_str(raw.get("sys_object_id"), field="sys_object_id", max_length=128)
    if sys_oid and not _OID_RE.fullmatch(sys_oid):
        raise ValidationInputError("sys_object_id 格式非法", field_errors={"sys_object_id": ["需合法 OID"]})
    return VendorMatchQueryInput(
        usb_vid=usb_vid,
        usb_pid=usb_pid,
        device_mfr=_optional_str(raw.get("device_mfr"), field="device_mfr", max_length=128),
        device_model=_optional_str(raw.get("device_model"), field="device_model", max_length=128),
        sys_object_id=sys_oid,
        bus_type=_optional_str(raw.get("bus_type"), field="bus_type", max_length=16).lower(),
    )


def validate_ups_id_param(ups_id: object) -> str:
    """校验路径参数中的 UPS UUID。"""
    return _validate_uuid_text(ups_id, field="ups_id")


def validate_event_id_param(event_id: object) -> str:
    """校验路径参数中的事件 UUID。"""
    return _validate_uuid_text(event_id, field="event_id")


def validate_discovery_request_id_param(request_id: object) -> str:
    """校验路径参数或上报载荷中的发现请求 ID。"""
    cleaned = _require_non_empty_str(request_id, field="request_id", max_length=128)
    if not _DISCOVERY_REQUEST_ID_RE.fullmatch(cleaned):
        raise ValidationInputError(
            "request_id 格式非法",
            field_errors={"request_id": ["仅允许字母、数字、下划线、点、冒号或连字符"]},
        )
    return cleaned


def parse_discover_payload(raw: object) -> DiscoverInput:
    """解析并严格校验 UPS 设备自动发现请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(
        raw,
        frozenset({"access_mode", "node_uuid", "scan_targets", "timeout_seconds"}),
        context="发现请求",
    )
    if "access_mode" not in raw or raw.get("access_mode") is None:
        access_mode = "host"
    else:
        access_mode = _require_non_empty_str(raw.get("access_mode"), field="access_mode", max_length=16)
    if access_mode not in ALLOWED_ACCESS_MODES:
        raise ValidationInputError(
            "access_mode 仅支持 host、node 或 network",
            field_errors={"access_mode": [f"仅允许 {', '.join(sorted(ALLOWED_ACCESS_MODES))}"]},
        )
    node_uuid = _optional_str(raw.get("node_uuid"), field="node_uuid", max_length=64)
    if access_mode == "node" and not node_uuid:
        raise ValidationInputError("node 模式必须指定 node_uuid", field_errors={"node_uuid": ["必填"]})
    if access_mode != "node":
        node_uuid = ""

    raw_targets = raw.get("scan_targets")
    targets: list[str] = []
    if raw_targets is not None:
        if not isinstance(raw_targets, list):
            raise ValidationInputError("scan_targets 必须是字符串列表", field_errors={"scan_targets": ["必须是数组"]})
        if len(raw_targets) > 32:
            raise ValidationInputError("scan_targets 最多允许 32 项", field_errors={"scan_targets": ["最多 32 项"]})
        for item in raw_targets:
            if type(item) is not str:
                raise ValidationInputError("scan_targets 元素必须是字符串", field_errors={"scan_targets": ["元素必须是字符串"]})
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ValidationInputError("scan_targets 元素不能包含控制字符", field_errors={"scan_targets": ["不能包含控制字符"]})
            cleaned = item.strip()
            if not cleaned:
                raise ValidationInputError("scan_targets 元素不能为空", field_errors={"scan_targets": ["元素不能为空"]})
            if len(cleaned) > 256:
                raise ValidationInputError("scan_targets 单项长度不能超过 256", field_errors={"scan_targets": ["最多 256 个字符"]})
            if cleaned not in targets:
                targets.append(cleaned)

    timeout_seconds = _strict_int(
        raw.get("timeout_seconds"),
        field="timeout_seconds",
        minimum=1,
        maximum=60,
        default=15,
    )
    return DiscoverInput(
        access_mode=access_mode,
        node_uuid=node_uuid,
        scan_targets=tuple(targets),
        timeout_seconds=timeout_seconds,
    )


def parse_discovery_report_payload(raw: object) -> DiscoveryReportInput:
    """解析并严格校验驱动插件异步发现结果上报载荷。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("发现结果上报载荷必须是对象")
    _reject_unknown_fields(
        raw,
        frozenset({"request_id", "driver_kind", "node_uuid", "ok", "devices", "error_code", "error_message"}),
        context="发现结果上报",
    )
    request_id = validate_discovery_request_id_param(raw.get("request_id"))
    driver_kind = _optional_str(raw.get("driver_kind"), field="driver_kind", max_length=32, default="nut") or "nut"
    node_uuid = _optional_str(raw.get("node_uuid"), field="node_uuid", max_length=64)
    ok = _optional_bool(raw.get("ok"), field="ok", default=True)
    raw_devices = raw.get("devices")
    devices: list[DiscoveredUpsDevice] = []
    if raw_devices is not None:
        if not isinstance(raw_devices, (list, tuple)):
            raise ValidationInputError("devices 必须是列表", field_errors={"devices": ["必须是数组"]})
        if len(raw_devices) > 256:
            raise ValidationInputError("devices 最多允许 256 项", field_errors={"devices": ["最多 256 项"]})
        for item in raw_devices:
            if isinstance(item, DiscoveredUpsDevice):
                devices.append(item)
            elif isinstance(item, Mapping):
                try:
                    devices.append(DiscoveredUpsDevice.from_payload(item))
                except ValueError as exc:
                    raise ValidationInputError(str(exc), field_errors={"devices": [str(exc)]}) from exc
            else:
                raise ValidationInputError("devices 元素必须是对象", field_errors={"devices": ["元素必须是对象"]})

    return DiscoveryReportInput(
        request_id=request_id,
        driver_kind=driver_kind,
        node_uuid=node_uuid,
        ok=ok,
        devices=tuple(devices),
        error_code=_optional_str(raw.get("error_code"), field="error_code", max_length=64),
        error_message=_optional_str(raw.get("error_message"), field="error_message", max_length=512),
    )


def parse_conn_state_enum(value: object) -> str:
    """校验连接状态枚举值。"""
    cleaned = str(value or "").strip()
    allowed = {item.value for item in UpsConnectionState}
    if cleaned not in allowed:
        raise ValidationInputError(f"连接状态非法: {cleaned}")
    return cleaned


_NODE_UUID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_PSU_SLOT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_HOOK_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]{1,511}$")
_HOOK_FORBIDDEN_CHARS = frozenset(";|&$`><\n\r\x00(){}*?'\"\\!~ \t")


def validate_node_uuid_param(node_uuid: object, *, field: str = "node_uuid") -> str:
    """校验节点 UUID 参数（禁止路径穿越与控制字符）。"""
    cleaned = _require_non_empty_str(node_uuid, field=field, max_length=64)
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or not _NODE_UUID_RE.fullmatch(cleaned):
        raise ValidationInputError(
            f"{field} 格式非法",
            field_errors={field: ["仅允许字母、数字、下划线、点、冒号或连字符"]},
        )
    return cleaned


def validate_feed_id_param(feed_id: object) -> str:
    """校验路径参数中的 PowerFeed UUID。"""
    return _validate_uuid_text(feed_id, field="feed_id")


def validate_policy_id_param(policy_id: object) -> str:
    """校验路径参数中的 ProtectionPolicy UUID。"""
    return _validate_uuid_text(policy_id, field="policy_id")


def validate_run_id_param(run_id: object) -> str:
    """校验路径参数中的 ProtectionRun UUID。"""
    return _validate_uuid_text(run_id, field="run_id")


def validate_hook_executable_path(raw_path: object, *, whitelist: tuple[str, ...] | frozenset[str] = ()) -> str:
    """校验 run_hook 绝对路径，拒绝相对路径、路径穿越、shell 元字符与未登记路径。"""
    cleaned = _require_non_empty_str(raw_path, field="hook_path", max_length=512)
    if not cleaned.startswith("/"):
        raise ValidationInputError(
            "hook_path 必须是绝对路径",
            field_errors={"hook_path": ["必须是绝对路径"]},
        )
    if ".." in cleaned.split("/") or ".." in cleaned:
        raise ValidationInputError(
            "hook_path 禁止包含路径穿越段 '..'",
            field_errors={"hook_path": ["禁止包含 '..'"]},
        )
    if any(ch in _HOOK_FORBIDDEN_CHARS for ch in cleaned) or not _HOOK_PATH_RE.fullmatch(cleaned):
        raise ValidationInputError(
            "hook_path 包含非法字符或 shell 元字符",
            field_errors={"hook_path": ["包含非法字符"]},
        )
    if whitelist is not None and cleaned not in whitelist:
        raise ValidationInputError(
            f"hook_path 未在管理员白名单中预登记: {cleaned}",
            field_errors={"hook_path": ["未在管理员白名单中预登记"]},
        )
    return cleaned


def validate_dag_dependencies(
    adjacency: Mapping[str, tuple[str, ...]],
    *,
    context: str,
    field: str = "depends_on",
) -> tuple[str, ...]:
    """校验依赖图无自依赖且无环（DAG），返回拓扑序（被依赖节点在前）。"""
    for node_id, deps in adjacency.items():
        if node_id in deps:
            raise ValidationInputError(
                f"{context} 不允许自依赖: {node_id}",
                field_errors={field: [f"节点 {node_id} 存在自依赖"]},
            )

    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited
    order: list[str] = []

    def dfs(node: str) -> None:
        """深度优先遍历：标记访问中节点以检测环，完成后追加拓扑序。"""
        mark = state.get(node, 0)
        if mark == 1:
            raise ValidationInputError(
                f"{context} 存在循环依赖，无法构成 DAG: {node}",
                field_errors={field: [f"检测到循环依赖（涉及 {node}）"]},
            )
        if mark == 2:
            return
        state[node] = 1
        for dep in adjacency.get(node, ()):
            if dep in adjacency:
                dfs(dep)
        state[node] = 2
        order.append(node)

    for node_id in adjacency:
        if state.get(node_id, 0) == 0:
            dfs(node_id)
    return tuple(order)


def _validate_json_param_dict(raw: object, *, field: str, max_items: int = 32) -> Mapping[str, object]:
    """校验 JSON 参数字典：值只允许标量、None 或短标量列表，返回只读映射。"""
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise ValidationInputError(f"{field} 必须是对象", field_errors={field: ["必须是对象"]})
    if len(raw) > max_items:
        raise ValidationInputError(f"{field} 最多允许 {max_items} 项", field_errors={field: [f"最多 {max_items} 项"]})
    cleaned: dict[str, object] = {}
    for key, value in raw.items():
        k = _require_non_empty_str(key, field=field, max_length=64)
        if isinstance(value, (str, int, float, bool)) or value is None:
            cleaned[k] = value
        elif isinstance(value, list) and len(value) <= 64 and all(isinstance(v, (str, int, float, bool)) for v in value):
            cleaned[k] = tuple(value)
        else:
            raise ValidationInputError(
                f"{field}.{k} 只允许标量或简单标量列表",
                field_errors={field: [f"{k} 类型非法"]},
            )
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class PowerFeedCreateInput:
    """创建供电拓扑关系（PowerFeed）的校验后输入。"""

    ups_id: str
    node_uuid: str
    outlet_id: str | None
    psu_slot: str
    weight: int
    enabled: bool
    notes: str


@dataclass(frozen=True, slots=True)
class PowerFeedUpdateInput:
    """更新供电拓扑关系（PowerFeed）的校验后输入。"""

    expected_version: int
    outlet_id: str | None = None
    has_outlet_id: bool = False
    psu_slot: str | None = None
    weight: int | None = None
    enabled: bool | None = None
    notes: str | None = None


@dataclass(frozen=True, slots=True)
class NodeRequirementUpsertInput:
    """配置节点电源需求（NodePowerRequirement）的校验后输入。"""

    min_supplies: int
    priority: int
    depends_on: tuple[str, ...]
    shutdown_seconds: int
    recovery_method: str
    recovery_params: Mapping[str, object]
    expected_version: int | None = None
    recovery_password: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class PolicyRuleInput:
    """单条保护策略规则的校验后输入。"""

    rule_id: str
    order_index: int
    trigger_kind: str
    trigger_params: Mapping[str, object]
    action_kind: str
    action_params: Mapping[str, object]
    delay_seconds: int
    priority: int
    depends_on_rule_ids: tuple[str, ...]
    require_approval: bool
    enabled: bool
    expected_version: int | None = None


@dataclass(frozen=True, slots=True)
class PolicyCreateInput:
    """创建保护策略及其规则列表的校验后输入。"""

    name: str
    description: str
    scope_kind: str
    target_ups_ids: tuple[str, ...]
    enabled: bool
    dry_run: bool
    cooldown_seconds: int
    rules: tuple[PolicyRuleInput, ...]


@dataclass(frozen=True, slots=True)
class PolicyUpdateInput:
    """更新保护策略及其规则列表的校验后输入。"""

    expected_version: int
    name: str | None = None
    description: str | None = None
    scope_kind: str | None = None
    target_ups_ids: tuple[str, ...] | None = None
    enabled: bool | None = None
    dry_run: bool | None = None
    cooldown_seconds: int | None = None
    rules: tuple[PolicyRuleInput, ...] | None = None


@dataclass(frozen=True, slots=True)
class PolicyListFilter:
    """策略列表查询参数。"""

    page: int = 1
    page_size: int = 50
    enabled: bool | None = None


@dataclass(frozen=True, slots=True)
class ProtectionRunFilter:
    """保护运行历史查询参数。"""

    page: int = 1
    page_size: int = 50
    ups_id: str = ""
    policy_id: str = ""
    state: str = ""


@dataclass(frozen=True, slots=True)
class OfflineActionRecordInput:
    """离线执行的单条动作汇报记录。"""

    action_kind: str
    node_uuid: str
    state: str
    target_ref: str = ""
    error_message: str = ""
    result: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True, slots=True)
class OfflineRunReportInput:
    """节点离线守护补报的保护执行记录。"""

    offline_run_id: str
    node_uuid: str
    ups_id: str
    policy_id: str
    trigger_reason: str
    state: str
    source: str
    started_at: str
    finished_at: str
    actions: tuple[OfflineActionRecordInput, ...]


_POWER_FEED_CREATE_FIELDS: frozenset[str] = frozenset(
    {"ups_id", "node_uuid", "outlet_id", "psu_slot", "weight", "enabled", "notes", "idempotency_key"}
)
_POWER_FEED_UPDATE_FIELDS: frozenset[str] = frozenset(
    {"version", "outlet_id", "psu_slot", "weight", "enabled", "notes"}
)
_NODE_REQ_UPSERT_FIELDS: frozenset[str] = frozenset(
    {"min_supplies", "priority", "depends_on", "shutdown_seconds", "recovery_method", "recovery_params", "recovery_password", "version"}
)
_POLICY_CREATE_FIELDS: frozenset[str] = frozenset(
    {"name", "description", "scope_kind", "target_ups_ids", "enabled", "dry_run", "cooldown_seconds", "rules", "idempotency_key"}
)
_POLICY_UPDATE_FIELDS: frozenset[str] = frozenset(
    {"version", "name", "description", "scope_kind", "target_ups_ids", "enabled", "dry_run", "cooldown_seconds", "rules"}
)
_POLICY_RULE_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "order_index",
        "trigger_kind",
        "trigger_params",
        "action_kind",
        "action_params",
        "delay_seconds",
        "priority",
        "depends_on_rule_ids",
        "require_approval",
        "enabled",
        "version",
    }
)


def parse_create_power_feed_payload(raw: object) -> PowerFeedCreateInput:
    """校验创建 PowerFeed 请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _POWER_FEED_CREATE_FIELDS, context="创建供电关系请求")
    ups_id = _validate_uuid_text(raw.get("ups_id"), field="ups_id")
    node_uuid = validate_node_uuid_param(raw.get("node_uuid"), field="node_uuid")
    raw_outlet = raw.get("outlet_id")
    outlet_id = _validate_uuid_text(raw_outlet, field="outlet_id") if raw_outlet not in (None, "") else None
    psu_slot = _optional_str(raw.get("psu_slot"), field="psu_slot", max_length=32, default="psu1") or "psu1"
    if not _PSU_SLOT_RE.fullmatch(psu_slot):
        raise ValidationInputError("psu_slot 格式非法", field_errors={"psu_slot": ["格式非法"]})
    weight = _strict_int(raw.get("weight"), field="weight", minimum=1, maximum=100, default=1)
    enabled = _optional_bool(raw.get("enabled"), field="enabled", default=True)
    notes = _optional_str(raw.get("notes"), field="notes", max_length=256)
    return PowerFeedCreateInput(
        ups_id=ups_id,
        node_uuid=node_uuid,
        outlet_id=outlet_id,
        psu_slot=psu_slot,
        weight=weight,
        enabled=enabled,
        notes=notes,
    )


def parse_update_power_feed_payload(raw: object) -> PowerFeedUpdateInput:
    """校验更新 PowerFeed 请求体（强制 CAS version）。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _POWER_FEED_UPDATE_FIELDS, context="更新供电关系请求")
    expected_version = _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
    has_outlet = "outlet_id" in raw
    outlet_id = None
    if has_outlet and raw["outlet_id"] not in (None, ""):
        outlet_id = _validate_uuid_text(raw["outlet_id"], field="outlet_id")
    psu_slot = None
    if "psu_slot" in raw and raw["psu_slot"] is not None:
        psu_slot = _require_non_empty_str(raw["psu_slot"], field="psu_slot", max_length=32)
        if not _PSU_SLOT_RE.fullmatch(psu_slot):
            raise ValidationInputError("psu_slot 格式非法", field_errors={"psu_slot": ["格式非法"]})
    weight = (
        _strict_int(raw["weight"], field="weight", minimum=1, maximum=100)
        if "weight" in raw and raw["weight"] is not None
        else None
    )
    enabled = (
        _optional_bool(raw["enabled"], field="enabled", default=True)
        if "enabled" in raw and raw["enabled"] is not None
        else None
    )
    notes = _optional_str(raw["notes"], field="notes", max_length=256) if "notes" in raw else None
    return PowerFeedUpdateInput(
        expected_version=expected_version,
        outlet_id=outlet_id,
        has_outlet_id=has_outlet,
        psu_slot=psu_slot,
        weight=weight,
        enabled=enabled,
        notes=notes,
    )


def parse_delete_version(raw_body: object, raw_query: Mapping[str, object] | None = None) -> int | None:
    """解析删除接口可选 version（支持 query 或 body）。"""
    if raw_query:
        _reject_unknown_fields(raw_query, frozenset({"version"}), context="删除查询参数")
        if raw_query.get("version") not in (None, ""):
            return _parse_query_int(raw_query.get("version"), field="version", default=1, minimum=1, maximum=2**31 - 1)
    return parse_delete_ups_payload(raw_body)


def parse_upsert_node_requirement_payload(raw: object, *, target_node_uuid: str) -> NodeRequirementUpsertInput:
    """校验节点电源需求输入，并拒绝自依赖。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _NODE_REQ_UPSERT_FIELDS, context="节点电源需求请求")
    min_supplies = _strict_int(raw.get("min_supplies"), field="min_supplies", minimum=1, maximum=16)
    priority = _strict_int(raw.get("priority"), field="priority", minimum=0, maximum=10000, default=100)
    shutdown_seconds = _strict_int(raw.get("shutdown_seconds"), field="shutdown_seconds", minimum=5, maximum=3600, default=120)

    raw_deps = raw.get("depends_on")
    deps: list[str] = []
    if raw_deps is not None:
        if not isinstance(raw_deps, list):
            raise ValidationInputError("depends_on 必须是节点 UUID 列表", field_errors={"depends_on": ["必须是数组"]})
        if len(raw_deps) > 64:
            raise ValidationInputError("depends_on 最多允许 64 项", field_errors={"depends_on": ["最多 64 项"]})
        for item in raw_deps:
            dep_id = validate_node_uuid_param(item, field="depends_on")
            if dep_id == target_node_uuid:
                raise ValidationInputError(
                    f"节点不能依赖自身: {target_node_uuid}",
                    field_errors={"depends_on": ["禁止自依赖"]},
                )
            if dep_id not in deps:
                deps.append(dep_id)

    recovery_method = _optional_str(raw.get("recovery_method"), field="recovery_method", max_length=16, default="none") or "none"
    if recovery_method not in ALLOWED_RECOVERY_METHODS:
        raise ValidationInputError(
            f"recovery_method 非法: {recovery_method}",
            field_errors={"recovery_method": [f"仅允许 {', '.join(sorted(ALLOWED_RECOVERY_METHODS))}"]},
        )
    recovery_params = _validate_json_param_dict(raw.get("recovery_params"), field="recovery_params")
    from .contracts.recovery import parse_recovery_settings
    try:
        parsed_recovery = parse_recovery_settings(recovery_method, dict(recovery_params))
    except (ValueError, TypeError) as error:
        raise ValidationInputError(str(error)) from error
    recovery_params = {key: value for key, value in parsed_recovery.to_payload().items() if key in recovery_params or key in {"min_battery_charge", "stability_seconds", "timeout_seconds"}}
    if recovery_method == "wol":
        recovery_params.update(broadcast_address=parsed_recovery.broadcast_address, subnet_cidr=parsed_recovery.subnet_cidr)
    recovery_password = _optional_str(raw.get("recovery_password"), field="recovery_password", max_length=4096) or ""
    if recovery_password and recovery_method != "ipmi":
        raise ValidationInputError("只有 IPMI 恢复允许配置 BMC 密码")
    expected_version = (
        _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
        if raw.get("version") is not None
        else None
    )
    return NodeRequirementUpsertInput(
        min_supplies=min_supplies,
        priority=priority,
        depends_on=tuple(deps),
        shutdown_seconds=shutdown_seconds,
        recovery_method=recovery_method,
        recovery_params=recovery_params,
        recovery_password=recovery_password,
        expected_version=expected_version,
    )


def _parse_policy_rule_item(raw: object, *, index: int) -> PolicyRuleInput:
    """校验单条保护策略规则：触发器/动作枚举、hook 路径安全、依赖与版本字段。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError(f"rules[{index}] 必须是对象", field_errors={"rules": ["规则项必须是对象"]})
    _reject_unknown_fields(raw, _POLICY_RULE_FIELDS, context=f"rules[{index}]")

    raw_rule_id = _optional_str(raw.get("id"), field="id", max_length=64)
    rule_id = raw_rule_id or f"rule_{index}"
    order_index = _strict_int(raw.get("order_index"), field="order_index", minimum=0, maximum=10000, default=index)

    trigger_kind = _require_non_empty_str(raw.get("trigger_kind"), field="trigger_kind", max_length=32)
    if trigger_kind not in ALLOWED_TRIGGER_KINDS:
        raise ValidationInputError(
            f"trigger_kind 非法: {trigger_kind}",
            field_errors={"trigger_kind": [f"仅允许 {', '.join(sorted(ALLOWED_TRIGGER_KINDS))}"]},
        )
    trigger_params = _validate_json_param_dict(raw.get("trigger_params"), field="trigger_params")

    action_kind = _require_non_empty_str(raw.get("action_kind"), field="action_kind", max_length=32)
    if action_kind not in ALLOWED_ACTION_KINDS:
        raise ValidationInputError(
            f"action_kind 非法: {action_kind}",
            field_errors={"action_kind": [f"仅允许 {', '.join(sorted(ALLOWED_ACTION_KINDS))}"]},
        )
    action_params = _validate_json_param_dict(raw.get("action_params"), field="action_params")

    if action_kind == "run_hook":
        raw_hook = action_params.get("hook_path") or action_params.get("path")
        validate_hook_executable_path(raw_hook, whitelist=None)

    delay_seconds = _strict_int(raw.get("delay_seconds"), field="delay_seconds", minimum=0, maximum=86400, default=0)
    priority = _strict_int(raw.get("priority"), field="priority", minimum=0, maximum=10000, default=100)
    require_approval = _optional_bool(raw.get("require_approval"), field="require_approval", default=False)
    enabled = _optional_bool(raw.get("enabled"), field="enabled", default=True)
    expected_version = (
        _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
        if raw.get("version") is not None
        else None
    )

    raw_deps = raw.get("depends_on_rule_ids")
    deps: list[str] = []
    if raw_deps is not None:
        if not isinstance(raw_deps, list):
            raise ValidationInputError(
                f"rules[{index}].depends_on_rule_ids 必须是列表",
                field_errors={"depends_on_rule_ids": ["必须是数组"]},
            )
        for dep in raw_deps:
            dep_str = _require_non_empty_str(dep, field="depends_on_rule_ids", max_length=64)
            if dep_str not in deps:
                deps.append(dep_str)

    return PolicyRuleInput(
        rule_id=rule_id,
        order_index=order_index,
        trigger_kind=trigger_kind,
        trigger_params=trigger_params,
        action_kind=action_kind,
        action_params=action_params,
        delay_seconds=delay_seconds,
        priority=priority,
        depends_on_rule_ids=tuple(deps),
        require_approval=require_approval,
        enabled=enabled,
        expected_version=expected_version,
    )


def _parse_policy_rules_list(raw_rules: object) -> tuple[PolicyRuleInput, ...]:
    """校验规则列表：非空且不超过 64 条，前置规则必须存在且依赖构成 DAG。"""
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValidationInputError("rules 必须是非空规则列表", field_errors={"rules": ["至少包含一条规则"]})
    if len(raw_rules) > 64:
        raise ValidationInputError("rules 最多允许 64 条", field_errors={"rules": ["最多 64 条"]})
    rules = [_parse_policy_rule_item(item, index=idx) for idx, item in enumerate(raw_rules)]
    known_ids = {r.rule_id for r in rules}
    adjacency: dict[str, tuple[str, ...]] = {}
    for rule in rules:
        for dep in rule.depends_on_rule_ids:
            if dep not in known_ids:
                raise ValidationInputError(
                    f"规则 {rule.rule_id} 引用了不存在的前置规则: {dep}",
                    field_errors={"depends_on_rule_ids": [f"前置规则不存在: {dep}"]},
                )
        adjacency[rule.rule_id] = rule.depends_on_rule_ids
    validate_dag_dependencies(adjacency, context="策略规则依赖", field="depends_on_rule_ids")
    return tuple(rules)


def _parse_target_ups_ids(raw: object) -> tuple[str, ...]:
    """校验目标 UPS ID 列表：最多 200 项 UUID，去重后返回元组。"""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValidationInputError("target_ups_ids 必须是 UUID 列表", field_errors={"target_ups_ids": ["必须是数组"]})
    if len(raw) > 200:
        raise ValidationInputError("target_ups_ids 最多允许 200 项", field_errors={"target_ups_ids": ["最多 200 项"]})
    ids: list[str] = []
    for item in raw:
        uid = _validate_uuid_text(item, field="target_ups_ids")
        if uid not in ids:
            ids.append(uid)
    return tuple(ids)


def parse_create_policy_payload(raw: object) -> PolicyCreateInput:
    """校验创建保护策略请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _POLICY_CREATE_FIELDS, context="创建保护策略请求")
    name = _require_non_empty_str(raw.get("name"), field="name", max_length=128)
    description = _optional_str(raw.get("description"), field="description", max_length=2000)
    scope_kind = _optional_str(raw.get("scope_kind"), field="scope_kind", max_length=32, default="global") or "global"
    if scope_kind not in ALLOWED_POLICY_SCOPES:
        raise ValidationInputError(
            f"scope_kind 非法: {scope_kind}",
            field_errors={"scope_kind": [f"仅允许 {', '.join(sorted(ALLOWED_POLICY_SCOPES))}"]},
        )
    target_ups_ids = _parse_target_ups_ids(raw.get("target_ups_ids"))
    enabled = _optional_bool(raw.get("enabled"), field="enabled", default=True)
    dry_run = _optional_bool(raw.get("dry_run"), field="dry_run", default=False)
    cooldown_seconds = _strict_int(raw.get("cooldown_seconds"), field="cooldown_seconds", minimum=0, maximum=86400, default=300)
    rules = _parse_policy_rules_list(raw.get("rules"))
    return PolicyCreateInput(
        name=name,
        description=description,
        scope_kind=scope_kind,
        target_ups_ids=target_ups_ids,
        enabled=enabled,
        dry_run=dry_run,
        cooldown_seconds=cooldown_seconds,
        rules=rules,
    )


def parse_update_policy_payload(raw: object) -> PolicyUpdateInput:
    """校验更新保护策略请求体（强制 CAS version）。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _POLICY_UPDATE_FIELDS, context="更新保护策略请求")
    expected_version = _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)

    scope_kind = None
    if "scope_kind" in raw and raw["scope_kind"] is not None:
        scope_kind = _require_non_empty_str(raw["scope_kind"], field="scope_kind", max_length=32)
        if scope_kind not in ALLOWED_POLICY_SCOPES:
            raise ValidationInputError(
                f"scope_kind 非法: {scope_kind}",
                field_errors={"scope_kind": [f"仅允许 {', '.join(sorted(ALLOWED_POLICY_SCOPES))}"]},
            )
    rules = _parse_policy_rules_list(raw["rules"]) if "rules" in raw and raw["rules"] is not None else None
    return PolicyUpdateInput(
        expected_version=expected_version,
        name=_require_non_empty_str(raw["name"], field="name", max_length=128) if "name" in raw and raw["name"] is not None else None,
        description=_optional_str(raw["description"], field="description", max_length=2000) if "description" in raw else None,
        scope_kind=scope_kind,
        target_ups_ids=_parse_target_ups_ids(raw["target_ups_ids"]) if "target_ups_ids" in raw else None,
        enabled=_optional_bool(raw["enabled"], field="enabled", default=True) if "enabled" in raw and raw["enabled"] is not None else None,
        dry_run=_optional_bool(raw["dry_run"], field="dry_run", default=False) if "dry_run" in raw and raw["dry_run"] is not None else None,
        cooldown_seconds=_strict_int(raw["cooldown_seconds"], field="cooldown_seconds", minimum=0, maximum=86400) if "cooldown_seconds" in raw and raw["cooldown_seconds"] is not None else None,
        rules=rules,
    )


def parse_list_policies_query(raw: Mapping[str, object]) -> PolicyListFilter:
    """校验策略列表查询参数。"""
    _reject_unknown_fields(raw, frozenset({"page", "pageSize", "enabled"}), context="策略列表查询")
    return PolicyListFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=50, minimum=1, maximum=MAX_PAGE_SIZE),
        enabled=_parse_query_bool(raw.get("enabled"), field="enabled"),
    )


def parse_list_runs_query(raw: Mapping[str, object]) -> ProtectionRunFilter:
    """校验保护运行历史查询参数。"""
    _reject_unknown_fields(raw, frozenset({"page", "pageSize", "upsId", "policyId", "state"}), context="保护运行查询")
    ups_id = _optional_str(raw.get("upsId"), field="upsId", max_length=64)
    if ups_id:
        ups_id = _validate_uuid_text(ups_id, field="upsId")
    policy_id = _optional_str(raw.get("policyId"), field="policyId", max_length=64)
    if policy_id:
        policy_id = _validate_uuid_text(policy_id, field="policyId")
    state = _optional_str(raw.get("state"), field="state", max_length=32)
    return ProtectionRunFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=50, minimum=1, maximum=MAX_PAGE_SIZE),
        ups_id=ups_id,
        policy_id=policy_id,
        state=state,
    )


def parse_cancel_run_payload(raw: object) -> str:
    """校验取消保护运行请求体，返回原因文本。"""
    if raw in (None, {}):
        return ""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, frozenset({"reason"}), context="取消保护运行请求")
    return _optional_str(raw.get("reason"), field="reason", max_length=256)


def parse_offline_run_report_payload(raw: object) -> OfflineRunReportInput:
    """校验节点离线守护补报的保护执行记录。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("离线执行补报载荷必须是对象")
    _reject_unknown_fields(
        raw,
        frozenset(
            {
                "offline_run_id",
                "node_uuid",
                "ups_id",
                "policy_id",
                "trigger_reason",
                "state",
                "source",
                "started_at",
                "finished_at",
                "actions",
            }
        ),
        context="离线执行补报",
    )
    offline_run_id = _require_non_empty_str(raw.get("offline_run_id"), field="offline_run_id", max_length=128)
    node_uuid = validate_node_uuid_param(raw.get("node_uuid"), field="node_uuid")
    raw_ups_id = _optional_str(raw.get("ups_id"), field="ups_id", max_length=64)
    ups_id = _validate_uuid_text(raw_ups_id, field="ups_id") if raw_ups_id else ""
    raw_policy_id = _optional_str(raw.get("policy_id"), field="policy_id", max_length=64)
    policy_id = _validate_uuid_text(raw_policy_id, field="policy_id") if raw_policy_id else ""
    trigger_reason = _optional_str(raw.get("trigger_reason"), field="trigger_reason", max_length=256)
    state = _require_non_empty_str(raw.get("state"), field="state", max_length=32)
    source = _optional_str(raw.get("source"), field="source", max_length=32, default="ups_guard") or "ups_guard"
    started_at = _optional_str(raw.get("started_at"), field="started_at", max_length=64)
    finished_at = _optional_str(raw.get("finished_at"), field="finished_at", max_length=64)

    raw_actions = raw.get("actions") or []
    if not isinstance(raw_actions, list):
        raise ValidationInputError("actions 必须是列表", field_errors={"actions": ["必须是数组"]})
    actions: list[OfflineActionRecordInput] = []
    for idx, item in enumerate(raw_actions):
        if not isinstance(item, Mapping):
            raise ValidationInputError(f"actions[{idx}] 必须是对象")
        _reject_unknown_fields(
            item,
            frozenset({"action_kind", "node_uuid", "state", "target_ref", "error_message", "result"}),
            context=f"actions[{idx}]",
        )
        actions.append(
            OfflineActionRecordInput(
                action_kind=_require_non_empty_str(item.get("action_kind"), field="action_kind", max_length=64),
                node_uuid=_optional_str(item.get("node_uuid"), field="node_uuid", max_length=64) or node_uuid,
                state=_require_non_empty_str(item.get("state"), field="state", max_length=32),
                target_ref=_optional_str(item.get("target_ref"), field="target_ref", max_length=128),
                error_message=_optional_str(item.get("error_message"), field="error_message", max_length=512),
                result=_validate_json_param_dict(item.get("result"), field="result"),
            )
        )
    return OfflineRunReportInput(
        offline_run_id=offline_run_id,
        node_uuid=node_uuid,
        ups_id=ups_id,
        policy_id=policy_id,
        trigger_reason=trigger_reason,
        state=state,
        source=source,
        started_at=started_at,
        finished_at=finished_at,
        actions=tuple(actions),
    )


# ===== P4：健康评分、电池档案、维护提醒与自动测试 =====


def _strict_float(
    value: object,
    *,
    field: str,
    minimum: float,
    maximum: float,
    default: float | None = None,
) -> float:
    """校验严格数值：拒绝 bool、限定范围，缺省时用 default（未提供则报必填）。"""
    if value is None:
        if default is not None:
            return default
        raise ValidationInputError(f"{field} 必填", field_errors={field: ["必填"]})
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationInputError(f"{field} 必须是数值", field_errors={field: ["必须是数值"]})
    num = float(value)
    if not minimum <= num <= maximum:
        raise ValidationInputError(
            f"{field} 必须位于 {minimum}..{maximum}",
            field_errors={field: [f"必须位于 {minimum}..{maximum}"]},
        )
    return num


def _optional_date(value: object, *, field: str) -> date | None:
    """解析可选日期：接受 date/datetime 或 YYYY-MM-DD 字符串，空值返回 None。"""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if type(value) is not str:
        raise ValidationInputError(f"{field} 必须是日期字符串", field_errors={field: ["必须是 YYYY-MM-DD"]})
    text = value.strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ValidationInputError(
            f"{field} 日期格式非法，需 YYYY-MM-DD",
            field_errors={field: ["需 YYYY-MM-DD"]},
        ) from exc


def _optional_datetime(value: object, *, field: str) -> datetime | None:
    """解析可选日期时间：接受 datetime 或 ISO 字符串，无时区信息时按 UTC 处理。"""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if type(value) is not str:
        raise ValidationInputError(f"{field} 必须是 ISO 日期时间字符串", field_errors={field: ["必须是 ISO 时间"]})
    text = value.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValidationInputError(
            f"{field} 日期时间格式非法",
            field_errors={field: ["必须是合法 ISO 日期时间"]},
        ) from exc


def validate_battery_record_id_param(record_id: object) -> str:
    """校验路径参数中的 BatteryRecord UUID。"""
    return _validate_uuid_text(record_id, field="record_id")


def validate_maintenance_id_param(item_id: object) -> str:
    """校验路径参数中的 MaintenanceItem UUID。"""
    return _validate_uuid_text(item_id, field="item_id")


@dataclass(frozen=True, slots=True)
class BatteryRecordCreateInput:
    """创建电池档案输入。"""

    battery_model: str
    installed_at: date | None
    expected_lifespan_months: int
    health_percent: float | None
    notes: str


@dataclass(frozen=True, slots=True)
class BatteryRecordUpdateInput:
    """CAS 更新电池档案输入。"""

    expected_version: int
    battery_model: str | None = None
    has_installed_at: bool = False
    installed_at: date | None = None
    expected_lifespan_months: int | None = None
    has_health_percent: bool = False
    health_percent: float | None = None
    notes: str | None = None


@dataclass(frozen=True, slots=True)
class MaintenanceCreateInput:
    """创建维护提醒输入。"""

    title: str
    category: str
    status: str
    due_at: datetime | None
    notes: str
    assigned_user_id: int | None


@dataclass(frozen=True, slots=True)
class MaintenanceUpdateInput:
    """CAS 更新维护提醒输入。"""

    expected_version: int
    title: str | None = None
    category: str | None = None
    status: str | None = None
    has_due_at: bool = False
    due_at: datetime | None = None
    notes: str | None = None
    has_assigned_user_id: bool = False
    assigned_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class MaintenanceListFilter:
    """维护提醒查询参数。"""

    page: int = 1
    page_size: int = 50
    status: str = ""


@dataclass(frozen=True, slots=True)
class StartTestInput:
    """发起 UPS 自检/电池测试输入。"""

    test_type: str
    confirm_single_path: bool = False
    scheduled: bool = False
    min_battery_charge: float = DEFAULT_TEST_MIN_CHARGE
    max_ups_load: float = DEFAULT_TEST_MAX_LOAD


@dataclass(frozen=True, slots=True)
class TestPrecheckQuery:
    """安全预检查询参数。"""

    test_type: str = "quick"
    confirm_single_path: bool = False
    min_battery_charge: float = DEFAULT_TEST_MIN_CHARGE
    max_ups_load: float = DEFAULT_TEST_MAX_LOAD


@dataclass(frozen=True, slots=True)
class TestListFilter:
    """测试记录查询参数。"""

    page: int = 1
    page_size: int = 20
    state: str = ""


@dataclass(frozen=True, slots=True)
class TestScheduleUpsertInput:
    """定时自检策略配置输入。"""

    enabled: bool
    test_type: str
    interval_days: int
    preferred_hour: int
    min_battery_charge: float
    max_ups_load: float
    expected_version: int = 0


_BATTERY_CREATE_FIELDS: frozenset[str] = frozenset(
    {"battery_model", "installed_at", "expected_lifespan_months", "health_percent", "notes", "idempotency_key"}
)
_BATTERY_UPDATE_FIELDS: frozenset[str] = frozenset(
    {"version", "battery_model", "installed_at", "expected_lifespan_months", "health_percent", "notes"}
)
_MAINT_CREATE_FIELDS: frozenset[str] = frozenset(
    {"title", "category", "status", "due_at", "notes", "assigned_user_id", "idempotency_key"}
)
_MAINT_UPDATE_FIELDS: frozenset[str] = frozenset(
    {"version", "title", "category", "status", "due_at", "notes", "assigned_user_id"}
)
_TEST_START_FIELDS: frozenset[str] = frozenset(
    {"test_type", "confirm_single_path", "min_battery_charge", "max_ups_load", "idempotency_key"}
)
_TEST_SCHEDULE_FIELDS: frozenset[str] = frozenset(
    {"version", "enabled", "test_type", "interval_days", "preferred_hour", "min_battery_charge", "max_ups_load"}
)


def parse_create_battery_record_payload(raw: object) -> BatteryRecordCreateInput:
    """校验创建电池档案请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _BATTERY_CREATE_FIELDS, context="创建电池档案请求")
    health_percent = (
        _strict_float(raw.get("health_percent"), field="health_percent", minimum=0.0, maximum=100.0)
        if raw.get("health_percent") is not None
        else None
    )
    return BatteryRecordCreateInput(
        battery_model=_optional_str(raw.get("battery_model"), field="battery_model", max_length=128),
        installed_at=_optional_date(raw.get("installed_at"), field="installed_at"),
        expected_lifespan_months=_strict_int(
            raw.get("expected_lifespan_months"),
            field="expected_lifespan_months",
            minimum=1,
            maximum=240,
            default=36,
        ),
        health_percent=health_percent,
        notes=_optional_str(raw.get("notes"), field="notes", max_length=2000),
    )


def parse_update_battery_record_payload(raw: object) -> BatteryRecordUpdateInput:
    """校验 CAS 更新电池档案请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _BATTERY_UPDATE_FIELDS, context="更新电池档案请求")
    expected_version = _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
    has_installed_at = "installed_at" in raw
    installed_at = _optional_date(raw.get("installed_at"), field="installed_at") if has_installed_at else None
    has_health_percent = "health_percent" in raw
    health_percent = (
        _strict_float(raw.get("health_percent"), field="health_percent", minimum=0.0, maximum=100.0)
        if has_health_percent and raw.get("health_percent") is not None
        else None
    )
    return BatteryRecordUpdateInput(
        expected_version=expected_version,
        battery_model=_optional_str(raw["battery_model"], field="battery_model", max_length=128)
        if "battery_model" in raw
        else None,
        has_installed_at=has_installed_at,
        installed_at=installed_at,
        expected_lifespan_months=(
            _strict_int(raw["expected_lifespan_months"], field="expected_lifespan_months", minimum=1, maximum=240)
            if "expected_lifespan_months" in raw and raw["expected_lifespan_months"] is not None
            else None
        ),
        has_health_percent=has_health_percent,
        health_percent=health_percent,
        notes=_optional_str(raw["notes"], field="notes", max_length=2000) if "notes" in raw else None,
    )


def parse_create_maintenance_payload(raw: object) -> MaintenanceCreateInput:
    """校验创建维护提醒请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _MAINT_CREATE_FIELDS, context="创建维护提醒请求")
    title = _require_non_empty_str(raw.get("title"), field="title", max_length=200)
    category = _optional_str(raw.get("category"), field="category", max_length=32, default="inspection") or "inspection"
    if category not in ALLOWED_MAINTENANCE_CATEGORIES:
        raise ValidationInputError(
            f"category 非法: {category}",
            field_errors={"category": [f"仅允许 {', '.join(sorted(ALLOWED_MAINTENANCE_CATEGORIES))}"]},
        )
    status = _optional_str(raw.get("status"), field="status", max_length=32, default="open") or "open"
    if status not in ALLOWED_MAINTENANCE_STATUSES:
        raise ValidationInputError(
            f"status 非法: {status}",
            field_errors={"status": [f"仅允许 {', '.join(sorted(ALLOWED_MAINTENANCE_STATUSES))}"]},
        )
    assigned_user_id = (
        _strict_int(raw.get("assigned_user_id"), field="assigned_user_id", minimum=1, maximum=2**31 - 1)
        if raw.get("assigned_user_id") is not None
        else None
    )
    return MaintenanceCreateInput(
        title=title,
        category=category,
        status=status,
        due_at=_optional_datetime(raw.get("due_at"), field="due_at"),
        notes=_optional_str(raw.get("notes"), field="notes", max_length=2000),
        assigned_user_id=assigned_user_id,
    )


def parse_update_maintenance_payload(raw: object) -> MaintenanceUpdateInput:
    """校验 CAS 更新维护提醒请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _MAINT_UPDATE_FIELDS, context="更新维护提醒请求")
    expected_version = _strict_int(raw.get("version"), field="version", minimum=1, maximum=2**31 - 1)
    category = None
    if "category" in raw and raw["category"] is not None:
        category = _require_non_empty_str(raw["category"], field="category", max_length=32)
        if category not in ALLOWED_MAINTENANCE_CATEGORIES:
            raise ValidationInputError(
                f"category 非法: {category}",
                field_errors={"category": [f"仅允许 {', '.join(sorted(ALLOWED_MAINTENANCE_CATEGORIES))}"]},
            )
    status = None
    if "status" in raw and raw["status"] is not None:
        status = _require_non_empty_str(raw["status"], field="status", max_length=32)
        if status not in ALLOWED_MAINTENANCE_STATUSES:
            raise ValidationInputError(
                f"status 非法: {status}",
                field_errors={"status": [f"仅允许 {', '.join(sorted(ALLOWED_MAINTENANCE_STATUSES))}"]},
            )
    has_due_at = "due_at" in raw
    due_at = _optional_datetime(raw.get("due_at"), field="due_at") if has_due_at else None
    has_assigned = "assigned_user_id" in raw
    assigned_user_id = (
        _strict_int(raw.get("assigned_user_id"), field="assigned_user_id", minimum=1, maximum=2**31 - 1)
        if has_assigned and raw.get("assigned_user_id") is not None
        else None
    )
    return MaintenanceUpdateInput(
        expected_version=expected_version,
        title=_require_non_empty_str(raw["title"], field="title", max_length=200)
        if "title" in raw and raw["title"] is not None
        else None,
        category=category,
        status=status,
        has_due_at=has_due_at,
        due_at=due_at,
        notes=_optional_str(raw["notes"], field="notes", max_length=2000) if "notes" in raw else None,
        has_assigned_user_id=has_assigned,
        assigned_user_id=assigned_user_id,
    )


def parse_list_maintenance_query(raw: Mapping[str, object]) -> MaintenanceListFilter:
    """校验维护提醒列表查询参数。"""
    _reject_unknown_fields(raw, frozenset({"page", "pageSize", "status"}), context="维护列表查询")
    status = _optional_str(raw.get("status"), field="status", max_length=32)
    if status and status not in ALLOWED_MAINTENANCE_STATUSES:
        raise ValidationInputError(f"status 非法: {status}", field_errors={"status": ["非法状态值"]})
    return MaintenanceListFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=50, minimum=1, maximum=MAX_PAGE_SIZE),
        status=status,
    )


def _normalize_test_type(raw_type: object, *, required: bool = True, default: str = "quick") -> str:
    """归一化测试类型：小写、instcmd 别名映射，并校验在允许集合内。"""
    if raw_type is None or str(raw_type).strip() == "":
        if not required:
            return default
        raise ValidationInputError("test_type 必填", field_errors={"test_type": ["必填"]})
    if type(raw_type) is not str:
        raise ValidationInputError("test_type 必须是字符串", field_errors={"test_type": ["必须是字符串"]})
    cleaned = raw_type.strip().lower()
    if cleaned in INSTCMD_TO_TEST_TYPE:
        cleaned = INSTCMD_TO_TEST_TYPE[cleaned]
    if cleaned not in ALLOWED_TEST_TYPES:
        raise ValidationInputError(
            f"test_type 非法: {raw_type}",
            field_errors={"test_type": [f"仅允许 {', '.join(sorted(ALLOWED_TEST_TYPES))}"]},
        )
    return cleaned


def parse_start_test_payload(raw: object) -> StartTestInput:
    """校验发起 UPS 测试请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _TEST_START_FIELDS, context="发起 UPS 测试请求")
    test_type = _normalize_test_type(raw.get("test_type"), required=True)
    confirm_single_path = _optional_bool(raw.get("confirm_single_path"), field="confirm_single_path", default=False)
    scheduled = False
    min_charge = _strict_float(
        raw.get("min_battery_charge"),
        field="min_battery_charge",
        minimum=90.0,
        maximum=100.0,
        default=DEFAULT_TEST_MIN_CHARGE,
    )
    max_load = _strict_float(
        raw.get("max_ups_load"),
        field="max_ups_load",
        minimum=10.0,
        maximum=80.0,
        default=DEFAULT_TEST_MAX_LOAD,
    )
    return StartTestInput(
        test_type=test_type,
        confirm_single_path=confirm_single_path,
        scheduled=scheduled,
        min_battery_charge=min_charge,
        max_ups_load=max_load,
    )


def parse_test_precheck_query(raw: Mapping[str, object]) -> TestPrecheckQuery:
    """校验预检查询参数。"""
    _reject_unknown_fields(
        raw,
        frozenset({"test_type", "confirm_single_path", "min_battery_charge", "max_ups_load"}),
        context="测试预检查询",
    )
    test_type = _normalize_test_type(raw.get("test_type"), required=False, default="quick")
    confirm = _parse_query_bool(raw.get("confirm_single_path"), field="confirm_single_path")
    min_charge = DEFAULT_TEST_MIN_CHARGE
    if raw.get("min_battery_charge") not in (None, ""):
        try:
            min_charge = _strict_float(float(str(raw["min_battery_charge"])), field="min_battery_charge", minimum=90.0, maximum=100.0)
        except ValueError as exc:
            raise ValidationInputError("min_battery_charge 必须是数值") from exc
    max_load = DEFAULT_TEST_MAX_LOAD
    if raw.get("max_ups_load") not in (None, ""):
        try:
            max_load = _strict_float(float(str(raw["max_ups_load"])), field="max_ups_load", minimum=10.0, maximum=80.0)
        except ValueError as exc:
            raise ValidationInputError("max_ups_load 必须是数值") from exc
    return TestPrecheckQuery(
        test_type=test_type,
        confirm_single_path=bool(confirm),
        min_battery_charge=min_charge,
        max_ups_load=max_load,
    )


def parse_list_tests_query(raw: Mapping[str, object]) -> TestListFilter:
    """校验测试历史查询参数。"""
    _reject_unknown_fields(raw, frozenset({"page", "pageSize", "state"}), context="测试记录查询")
    state = _optional_str(raw.get("state"), field="state", max_length=32)
    if state and state not in ALLOWED_TEST_STATES:
        raise ValidationInputError(f"state 非法: {state}", field_errors={"state": ["非法状态值"]})
    return TestListFilter(
        page=_parse_query_int(raw.get("page"), field="page", default=1, minimum=1, maximum=10000),
        page_size=_parse_query_int(raw.get("pageSize"), field="pageSize", default=20, minimum=1, maximum=100),
        state=state,
    )


def parse_upsert_test_schedule_payload(raw: object) -> TestScheduleUpsertInput:
    """校验更新定时自检策略请求体。"""
    if not isinstance(raw, Mapping):
        raise ValidationInputError("请求体必须是 JSON 对象")
    _reject_unknown_fields(raw, _TEST_SCHEDULE_FIELDS, context="定时自检策略请求")
    enabled = _optional_bool(raw.get("enabled"), field="enabled", default=False)
    test_type = _normalize_test_type(raw.get("test_type"), required=False, default="quick")
    interval_days = _strict_int(raw.get("interval_days"), field="interval_days", minimum=1, maximum=365, default=30)
    preferred_hour = _strict_int(raw.get("preferred_hour"), field="preferred_hour", minimum=0, maximum=23, default=3)
    min_charge = _strict_float(
        raw.get("min_battery_charge"),
        field="min_battery_charge",
        minimum=90.0,
        maximum=100.0,
        default=DEFAULT_TEST_MIN_CHARGE,
    )
    max_load = _strict_float(
        raw.get("max_ups_load"),
        field="max_ups_load",
        minimum=10.0,
        maximum=80.0,
        default=DEFAULT_TEST_MAX_LOAD,
    )
    return TestScheduleUpsertInput(
        enabled=enabled,
        test_type=test_type,
        interval_days=interval_days,
        preferred_hour=preferred_hour,
        min_battery_charge=min_charge,
        max_ups_load=max_load,
        expected_version=_strict_int(raw.get("version"), field="version", minimum=0, maximum=2147483647),
    )
