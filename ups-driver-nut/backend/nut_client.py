"""纯 Python 标准库实现的 NUT（Network UPS Tools）文本协议客户端。

依据 NUT 网络协议规范（RFC 9271 / docs/net-protocol.txt）实现，
仅依赖标准库纯数据与文本解析能力，不包含任何 ``socket`` / ``ssl`` 等受限网络导入，
底层通信通过注入 ``NutTransport`` 完成，满足宿主插件沙箱静态与运行期约束。

支持：
- LIST UPS / VAR / CMD / RW / ENUM / RANGE
- GET VAR / UPSDESC / DESC / CMDDESC / TYPE / NUMLOGINS
- INSTCMD / SET VAR（支持单次命令及 USERNAME / PASSWORD / LOGIN 批处理）
- USERNAME / PASSWORD / LOGIN / LOGOUT / VER / NETVER
- 标准化错误码映射、单行与响应行数上限
- 全冻结 dataclass 返回结果，禁止任何动态属性访问
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Literal, Optional, Protocol

DEFAULT_NUT_PORT = 3493
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_LINE_LENGTH = 8192
DEFAULT_MAX_LIST_LINES = 10000

TlsMode = Literal["off", "optional", "required"]


class NutTransport(Protocol):
    """NUT 命令传输抽象协议。

    由沙箱外的传输层（如 ``tools/nut_socket_transport.py`` 中的
    ``SocketNutTransport``，或经 ``NodeCommandBus`` 转发到节点的代理传输）实现。
    """

    def exchange(
        self,
        commands: Sequence[str],
        *,
        block_start_prefix: str = "BEGIN ",
        block_end_prefix: str = "END ",
    ) -> tuple[tuple[str, ...], ...]:
        """按顺序发送多条 NUT 命令并返回每条命令对应的响应行元组。"""
        ...


class NutErrorCode(str, Enum):
    """NUT 协议标准 ERR 错误码枚举。"""

    ACCESS_DENIED = "ACCESS-DENIED"
    PASSWORD_REQUIRED = "PASSWORD-REQUIRED"
    USERNAME_REQUIRED = "USERNAME-REQUIRED"
    INVALID_PASSWORD = "INVALID-PASSWORD"
    INVALID_USERNAME = "INVALID-USERNAME"
    ALREADY_LOGGED_IN = "ALREADY-LOGGED-IN"
    ALREADY_SET_USERNAME = "ALREADY-SET-USERNAME"
    ALREADY_SET_PASSWORD = "ALREADY-SET-PASSWORD"
    INVALID_ARGUMENT = "INVALID-ARGUMENT"
    UNKNOWN_UPS = "UNKNOWN-UPS"
    VAR_NOT_SUPPORTED = "VAR-NOT-SUPPORTED"
    CMD_NOT_SUPPORTED = "CMD-NOT-SUPPORTED"
    INVALID_VALUE = "INVALID-VALUE"
    READONLY = "READONLY"
    TOO_LONG = "TOO-LONG"
    FEATURE_NOT_CONFIGURED = "FEATURE-NOT-CONFIGURED"
    FEATURE_NOT_SUPPORTED = "FEATURE-NOT-SUPPORTED"
    ALREADY_SSL_MODE = "ALREADY-SSL-MODE"
    DRIVER_NOT_CONNECTED = "DRIVER-NOT-CONNECTED"
    DATA_STALE = "DATA-STALE"
    UNKNOWN_COMMAND = "UNKNOWN-COMMAND"
    SET_FAILED = "SET-FAILED"
    INSTCMD_FAILED = "INSTCMD-FAILED"
    UNKNOWN = "UNKNOWN"


class NutClientError(Exception):
    """NUT 客户端基础异常。"""


class NutConnectionError(NutClientError):
    """底层连接建立、读取或意外断开异常。"""


class NutTimeoutError(NutConnectionError):
    """连接或读写超时异常。"""


class NutTlsError(NutClientError):
    """STARTTLS 协商或 TLS 握手失败异常。"""


class NutLineTooLongError(NutClientError):
    """服务端响应单行超过最大长度上限或列表行数超出限制。"""


class NutProtocolParseError(NutClientError):
    """服务端响应格式非法或与期望协议帧不匹配。"""


class NutProtocolError(NutClientError):
    """服务端返回 ERR <CODE> 的协议错误基类。"""

    def __init__(self, error_code: str, detail: str = "", raw_line: str = "") -> None:
        """记录错误码、细节与原始响应行并拼装异常消息。"""
        self.error_code = error_code
        self.detail = detail
        self.raw_line = raw_line
        message = f"NUT protocol error {error_code}"
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)


class NutAccessDeniedError(NutProtocolError):
    """无权执行该操作（ACCESS-DENIED）。"""


class NutAuthRequiredError(NutProtocolError):
    """缺少用户名或密码（USERNAME-REQUIRED / PASSWORD-REQUIRED）。"""


class NutAuthFailedError(NutProtocolError):
    """用户名或密码无效（INVALID-USERNAME / INVALID-PASSWORD）。"""


class NutProtocolStateError(NutProtocolError):
    """会话状态冲突（ALREADY-LOGGED-IN / ALREADY-SET-*）。"""


class NutInvalidArgumentError(NutProtocolError):
    """请求参数非法（INVALID-ARGUMENT）。"""


class NutUnknownUpsError(NutProtocolError):
    """目标 UPS 不存在（UNKNOWN-UPS）。"""


class NutVarNotSupportedError(NutProtocolError):
    """不支持的变量名（VAR-NOT-SUPPORTED）。"""


class NutCmdNotSupportedError(NutProtocolError):
    """不支持的即时命令（CMD-NOT-SUPPORTED）。"""


class NutInvalidValueError(NutProtocolError):
    """写入变量值非法（INVALID-VALUE）。"""


class NutReadOnlyError(NutProtocolError):
    """变量为只读（READONLY）。"""


class NutTooLongError(NutProtocolError):
    """请求命令或参数超过服务端限制（TOO-LONG）。"""


class NutFeatureNotSupportedError(NutProtocolError):
    """特性未启用或不支持（FEATURE-NOT-CONFIGURED / FEATURE-NOT-SUPPORTED）。"""


class NutDriverNotConnectedError(NutProtocolError):
    """后端驱动未连接（DRIVER-NOT-CONNECTED）。"""


class NutDataStaleError(NutProtocolError):
    """UPS 数据已过期（DATA-STALE）。"""


class NutUnknownCommandError(NutProtocolError):
    """未知命令（UNKNOWN-COMMAND）。"""


class NutCommandFailedError(NutProtocolError):
    """SET 或 INSTCMD 执行失败（SET-FAILED / INSTCMD-FAILED）。"""


_ERROR_CODE_EXCEPTION_MAP: MappingProxyType[str, type[NutProtocolError]] = MappingProxyType(
    {
        NutErrorCode.ACCESS_DENIED.value: NutAccessDeniedError,
        NutErrorCode.PASSWORD_REQUIRED.value: NutAuthRequiredError,
        NutErrorCode.USERNAME_REQUIRED.value: NutAuthRequiredError,
        NutErrorCode.INVALID_PASSWORD.value: NutAuthFailedError,
        NutErrorCode.INVALID_USERNAME.value: NutAuthFailedError,
        NutErrorCode.ALREADY_LOGGED_IN.value: NutProtocolStateError,
        NutErrorCode.ALREADY_SET_USERNAME.value: NutProtocolStateError,
        NutErrorCode.ALREADY_SET_PASSWORD.value: NutProtocolStateError,
        NutErrorCode.INVALID_ARGUMENT.value: NutInvalidArgumentError,
        NutErrorCode.UNKNOWN_UPS.value: NutUnknownUpsError,
        NutErrorCode.VAR_NOT_SUPPORTED.value: NutVarNotSupportedError,
        NutErrorCode.CMD_NOT_SUPPORTED.value: NutCmdNotSupportedError,
        NutErrorCode.INVALID_VALUE.value: NutInvalidValueError,
        NutErrorCode.READONLY.value: NutReadOnlyError,
        NutErrorCode.TOO_LONG.value: NutTooLongError,
        NutErrorCode.FEATURE_NOT_CONFIGURED.value: NutFeatureNotSupportedError,
        NutErrorCode.FEATURE_NOT_SUPPORTED.value: NutFeatureNotSupportedError,
        NutErrorCode.DRIVER_NOT_CONNECTED.value: NutDriverNotConnectedError,
        NutErrorCode.DATA_STALE.value: NutDataStaleError,
        NutErrorCode.UNKNOWN_COMMAND.value: NutUnknownCommandError,
        NutErrorCode.SET_FAILED.value: NutCommandFailedError,
        NutErrorCode.INSTCMD_FAILED.value: NutCommandFailedError,
    }
)


@dataclass(frozen=True)
class NutConnectionConfig:
    """NUT 客户端连接配置。"""

    host: str = "127.0.0.1"
    port: int = DEFAULT_NUT_PORT
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH
    max_list_lines: int = DEFAULT_MAX_LIST_LINES
    username: Optional[str] = None
    password: Optional[str] = None
    tls_mode: TlsMode = "off"
    tls_verify: bool = True
    tls_ca_file: Optional[str] = None
    tls_server_hostname: Optional[str] = None

    def __post_init__(self) -> None:
        """构造后校验主机、端口、超时、行长上限与 TLS 模式合法性。"""
        if not self.host or any(ch in self.host for ch in ("\r", "\n", "\0")):
            raise ValueError("host 不能为空或包含控制字符")
        if not (1 <= self.port <= 65535):
            raise ValueError(f"port 必须在 1..65535 之间，收到 {self.port}")
        if self.timeout <= 0:
            raise ValueError(f"timeout 必须为正数，收到 {self.timeout}")
        if self.max_line_length < 128:
            raise ValueError(f"max_line_length 至少为 128，收到 {self.max_line_length}")
        if self.max_list_lines < 1:
            raise ValueError(f"max_list_lines 必须 >= 1，收到 {self.max_list_lines}")
        if self.tls_mode not in ("off", "optional", "required"):
            raise ValueError(f"tls_mode 非法: {self.tls_mode}")


@dataclass(frozen=True)
class NutUpsInfo:
    """单个 UPS 设备条目。"""

    name: str
    description: str


@dataclass(frozen=True)
class NutVar:
    """UPS 变量键值对。"""

    ups_name: str
    name: str
    value: str


@dataclass(frozen=True)
class NutRwVar:
    """UPS 可写变量及当前值。"""

    ups_name: str
    name: str
    value: str


@dataclass(frozen=True)
class NutCmd:
    """UPS 支持的即时命令或命令描述。"""

    ups_name: str
    name: str
    description: str = ""


@dataclass(frozen=True)
class NutVarDesc:
    """UPS 变量描述。"""

    ups_name: str
    name: str
    description: str


@dataclass(frozen=True)
class NutVarType:
    """UPS 变量类型声明（如 RW、NUMBER、STRING:10、ENUM 等）。"""

    ups_name: str
    name: str
    flags: tuple[str, ...]


@dataclass(frozen=True)
class NutEnumValue:
    """UPS 枚举变量可选值。"""

    ups_name: str
    var_name: str
    value: str


@dataclass(frozen=True)
class NutRangeValue:
    """UPS 数值变量合法范围。"""

    ups_name: str
    var_name: str
    min_value: str
    max_value: str


@dataclass(frozen=True)
class NutNumLogins:
    """UPS 当前登录客户端数量。"""

    ups_name: str
    count: int


@dataclass(frozen=True)
class NutCommandResult:
    """OK 类指令（INSTCMD / SET / LOGIN / LOGOUT / AUTH）执行结果。"""

    ok: bool
    command: str
    raw_response: str
    tracking_id: Optional[str] = None


@dataclass(frozen=True)
class NutServerInfo:
    """NUT 服务端版本与协议版本信息。"""

    version: str
    net_version: Optional[str] = None


def _validate_arg(value: str, field_name: str) -> str:
    """校验协议参数非空且不含换行/NUL，防止协议命令注入。"""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} 不能为空")
    if any(ch in value for ch in ("\r", "\n", "\0")):
        raise ValueError(f"{field_name} 包含非法控制字符")
    return value


def _quote_arg(value: str) -> str:
    """按 NUT 协议规则对包含空白、引号或反斜杠的参数加双引号并转义。"""
    needs_quotes = any(ch.isspace() or ch in ('"', "\\") for ch in value)
    if not needs_quotes:
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def format_nut_command(*args: str) -> str:
    """按 NUT 文本协议规则将命令与参数格式化为单行命令字符串。"""
    if not args:
        raise ValueError("命令不能为空")
    encoded_parts = [_quote_arg(arg) if idx > 0 else arg for idx, arg in enumerate(args)]
    return " ".join(encoded_parts)


def parse_nut_tokens(line: str) -> list[str]:
    """解析单行 NUT 文本协议响应为 token 列表，支持双引号与反斜杠转义。"""
    tokens: list[str] = []
    current: list[str] = []
    in_quotes = False
    has_token = False
    i = 0
    length = len(line)

    while i < length:
        ch = line[i]
        if in_quotes:
            if ch == "\\":
                if i + 1 >= length:
                    raise NutProtocolParseError(f"引号内末尾存在孤立反斜杠: {line!r}")
                next_ch = line[i + 1]
                if next_ch in ('"', "\\"):
                    current.append(next_ch)
                else:
                    current.append("\\" + next_ch)
                i += 2
                continue
            if ch == '"':
                in_quotes = False
                i += 1
                continue
            current.append(ch)
            i += 1
            continue

        if ch in (" ", "\t"):
            if has_token:
                tokens.append("".join(current))
                current.clear()
                has_token = False
            i += 1
            continue

        if ch == '"':
            if has_token:
                raise NutProtocolParseError(f"非引号 token 中出现引号: {line!r}")
            in_quotes = True
            has_token = True
            i += 1
            continue

        current.append(ch)
        has_token = True
        i += 1

    if in_quotes:
        raise NutProtocolParseError(f"响应行引号未闭合: {line!r}")

    if has_token:
        tokens.append("".join(current))

    return tokens


def _raise_for_err_line(line: str, tokens: list[str]) -> None:
    """当响应为 ERR 行时映射并抛出对应 NutProtocolError。"""
    if len(tokens) < 2:
        raise NutProtocolParseError(f"ERR 响应缺少错误码: {line!r}")
    code = tokens[1]
    detail = " ".join(tokens[2:]) if len(tokens) > 2 else ""
    if code == NutErrorCode.ALREADY_SSL_MODE.value:
        raise NutTlsError(f"NUT TLS error {code}" + (f": {detail}" if detail else ""))
    exc_cls = _ERROR_CODE_EXCEPTION_MAP.get(code, NutProtocolError)
    raise exc_cls(error_code=code, detail=detail, raw_line=line)


class NutClient:
    """纯协议层的 NUT 客户端，通过注入的 ``NutTransport`` 完成命令收发。"""

    def __init__(
        self,
        transport: NutTransport,
        *,
        config: Optional[NutConnectionConfig] = None,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
        max_list_lines: int = DEFAULT_MAX_LIST_LINES,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        """校验传输实例并组装连接配置（未显式传入 config 时按参数构造）。"""
        if transport is None:
            raise ValueError("transport 不能为空")
        self._transport = transport
        if config is not None:
            self._config = config
        else:
            self._config = NutConnectionConfig(
                max_line_length=max_line_length,
                max_list_lines=max_list_lines,
                username=username,
                password=password,
            )

    @property
    def config(self) -> NutConnectionConfig:
        """返回客户端只读连接配置。"""
        return self._config

    @property
    def transport(self) -> NutTransport:
        """返回底层传输实例。"""
        return self._transport

    def __enter__(self) -> "NutClient":
        """支持 with 语法，直接返回自身。"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        """退出上下文；传输层无连接需要释放，直接返回。"""
        return None

    def set_username(self, username: str) -> NutCommandResult:
        """发送 USERNAME 认证命令。"""
        safe_user = _validate_arg(username, "username")
        return self._execute_ok_command("USERNAME", safe_user, include_auth=False)

    def set_password(self, password: str) -> NutCommandResult:
        """发送 PASSWORD 认证命令。"""
        safe_pass = _validate_arg(password, "password")
        return self._execute_ok_command("PASSWORD", safe_pass, include_auth=False)

    def authenticate(self, username: str, password: Optional[str] = None) -> None:
        """在同一批次内发送 USERNAME 与可选 PASSWORD 验证凭据。"""
        safe_user = _validate_arg(username, "username")
        cmds: list[str] = [format_nut_command("USERNAME", safe_user)]
        if password is not None:
            safe_pass = _validate_arg(password, "password")
            cmds.append(format_nut_command("PASSWORD", safe_pass))
        responses = self._exchange_batch(cmds)
        for cmd_str, resp_lines in zip(cmds, responses):
            self._parse_ok_lines(cmd_str.split(" ", 1)[0], resp_lines)

    def login(self, ups_name: str) -> NutCommandResult:
        """向 upsd 发送 LOGIN <upsname>（配置有凭据时同批附带 USERNAME/PASSWORD）。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        return self._execute_ok_command("LOGIN", safe_ups, include_auth=True)

    def logout(self) -> NutCommandResult:
        """向 upsd 发送 LOGOUT。"""
        return self._execute_ok_command("LOGOUT", include_auth=False)

    def ver(self) -> str:
        """查询 upsd 服务端版本字符串（VER）。"""
        line, tokens = self._execute_single_command("VER", include_auth=False)
        if not line:
            raise NutProtocolParseError("VER 返回空响应")
        return line

    def netver(self) -> str:
        """查询 upsd 网络协议版本字符串（NETVER）。"""
        line, tokens = self._execute_single_command("NETVER", include_auth=False)
        if not line:
            raise NutProtocolParseError("NETVER 返回空响应")
        return line

    def server_info(self) -> NutServerInfo:
        """同时查询服务端版本与网络协议版本。"""
        responses = self._exchange_batch(["VER", "NETVER"])
        ver_line, _ = self._parse_single_lines("VER", responses[0])
        try:
            net_ver_line, _ = self._parse_single_lines("NETVER", responses[1])
            net_version: Optional[str] = net_ver_line
        except NutUnknownCommandError:
            net_version = None
        return NutServerInfo(version=ver_line, net_version=net_version)

    def list_ups(self) -> tuple[NutUpsInfo, ...]:
        """执行 LIST UPS，返回所有 UPS 设备的冻结列表。"""
        rows = self._execute_list_command("LIST", "UPS")
        result: list[NutUpsInfo] = []
        for line, tokens in rows:
            if len(tokens) != 3 or tokens[0] != "UPS":
                raise NutProtocolParseError(f"非法的 LIST UPS 行: {line!r}")
            result.append(NutUpsInfo(name=tokens[1], description=tokens[2]))
        return tuple(result)

    def list_capabilities(self, ups_name: str) -> tuple[tuple[NutVar, ...], tuple[NutRwVar, ...], tuple[NutCmd, ...]]:
        """单次批量交换 LIST VAR/RW/CMD，返回变量、可写变量与即时命令三组结果。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        commands = [("LIST", kind, safe_ups) for kind in ("VAR", "RW", "CMD")]
        prefix = self._build_prefix_commands(include_auth=True)
        try:
            responses = self._exchange_batch(
                [line for _, line in prefix] + [format_nut_command(*args) for args in commands]
            )
        except NutConnectionError as exc:
            if not isinstance(exc.__cause__, (ValueError, TimeoutError, EOFError)):
                raise
            return self.list_vars(safe_ups), self.list_rw(safe_ups), self.list_cmds(safe_ups)
        for (verb, _), lines in zip(prefix, responses):
            self._parse_ok_lines(verb, lines)
        variables, writable, commands_supported = responses[len(prefix):]
        return (
            self._parse_vars(self._parse_list_lines(commands[0], variables)),
            self._parse_rw(self._parse_list_lines(commands[1], writable)),
            self._parse_cmds(self._parse_list_lines(commands[2], commands_supported)),
        )

    def list_vars(self, ups_name: str) -> tuple[NutVar, ...]:
        """执行 LIST VAR <upsname>，返回所有变量条目。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        return self._parse_vars(self._execute_list_command("LIST", "VAR", safe_ups))

    @staticmethod
    def _parse_vars(rows: list[tuple[str, list[str]]]) -> tuple[NutVar, ...]:
        """将 LIST VAR 响应行解析为 NutVar 冻结元组。"""
        result: list[NutVar] = []
        for line, tokens in rows:
            if len(tokens) != 4 or tokens[0] != "VAR":
                raise NutProtocolParseError(f"非法的 LIST VAR 行: {line!r}")
            result.append(NutVar(ups_name=tokens[1], name=tokens[2], value=tokens[3]))
        return tuple(result)

    def list_vars_dict(self, ups_name: str) -> dict[str, str]:
        """执行 LIST VAR <upsname> 并返回 {变量名: 值} 字典。"""
        return {item.name: item.value for item in self.list_vars(ups_name)}

    def list_cmds(self, ups_name: str) -> tuple[NutCmd, ...]:
        """执行 LIST CMD <upsname>，返回支持的即时命令列表。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        return self._parse_cmds(self._execute_list_command("LIST", "CMD", safe_ups))

    @staticmethod
    def _parse_cmds(rows: list[tuple[str, list[str]]]) -> tuple[NutCmd, ...]:
        """将 LIST CMD 响应行解析为 NutCmd 冻结元组。"""
        result: list[NutCmd] = []
        for line, tokens in rows:
            if len(tokens) != 3 or tokens[0] != "CMD":
                raise NutProtocolParseError(f"非法的 LIST CMD 行: {line!r}")
            result.append(NutCmd(ups_name=tokens[1], name=tokens[2]))
        return tuple(result)

    def list_rw(self, ups_name: str) -> tuple[NutRwVar, ...]:
        """执行 LIST RW <upsname>，返回可写变量列表。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        return self._parse_rw(self._execute_list_command("LIST", "RW", safe_ups))

    @staticmethod
    def _parse_rw(rows: list[tuple[str, list[str]]]) -> tuple[NutRwVar, ...]:
        """将 LIST RW 响应行解析为 NutRwVar 冻结元组。"""
        result: list[NutRwVar] = []
        for line, tokens in rows:
            if len(tokens) != 4 or tokens[0] != "RW":
                raise NutProtocolParseError(f"非法的 LIST RW 行: {line!r}")
            result.append(NutRwVar(ups_name=tokens[1], name=tokens[2], value=tokens[3]))
        return tuple(result)

    def list_enum(self, ups_name: str, var_name: str) -> tuple[NutEnumValue, ...]:
        """执行 LIST ENUM <upsname> <varname>，返回枚举可选值。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        rows = self._execute_list_command("LIST", "ENUM", safe_ups, safe_var)
        result: list[NutEnumValue] = []
        for line, tokens in rows:
            if len(tokens) != 4 or tokens[0] != "ENUM":
                raise NutProtocolParseError(f"非法的 LIST ENUM 行: {line!r}")
            result.append(
                NutEnumValue(ups_name=tokens[1], var_name=tokens[2], value=tokens[3])
            )
        return tuple(result)

    def list_range(self, ups_name: str, var_name: str) -> tuple[NutRangeValue, ...]:
        """执行 LIST RANGE <upsname> <varname>，返回数值范围。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        rows = self._execute_list_command("LIST", "RANGE", safe_ups, safe_var)
        result: list[NutRangeValue] = []
        for line, tokens in rows:
            if len(tokens) != 5 or tokens[0] != "RANGE":
                raise NutProtocolParseError(f"非法的 LIST RANGE 行: {line!r}")
            result.append(
                NutRangeValue(
                    ups_name=tokens[1],
                    var_name=tokens[2],
                    min_value=tokens[3],
                    max_value=tokens[4],
                )
            )
        return tuple(result)

    def get_var(self, ups_name: str, var_name: str) -> NutVar:
        """执行 GET VAR <upsname> <varname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        line, tokens = self._execute_single_command("GET", "VAR", safe_ups, safe_var)
        if len(tokens) != 4 or tokens[0] != "VAR":
            raise NutProtocolParseError(f"非法的 GET VAR 响应: {line!r}")
        return NutVar(ups_name=tokens[1], name=tokens[2], value=tokens[3])

    def get_ups_desc(self, ups_name: str) -> NutUpsInfo:
        """执行 GET UPSDESC <upsname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        line, tokens = self._execute_single_command("GET", "UPSDESC", safe_ups)
        if len(tokens) != 3 or tokens[0] != "UPSDESC":
            raise NutProtocolParseError(f"非法的 GET UPSDESC 响应: {line!r}")
        return NutUpsInfo(name=tokens[1], description=tokens[2])

    def get_var_desc(self, ups_name: str, var_name: str) -> NutVarDesc:
        """执行 GET DESC <upsname> <varname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        line, tokens = self._execute_single_command("GET", "DESC", safe_ups, safe_var)
        if len(tokens) != 4 or tokens[0] != "DESC":
            raise NutProtocolParseError(f"非法的 GET DESC 响应: {line!r}")
        return NutVarDesc(ups_name=tokens[1], name=tokens[2], description=tokens[3])

    def get_cmd_desc(self, ups_name: str, cmd_name: str) -> NutCmd:
        """执行 GET CMDDESC <upsname> <cmdname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_cmd = _validate_arg(cmd_name, "cmd_name")
        line, tokens = self._execute_single_command("GET", "CMDDESC", safe_ups, safe_cmd)
        if len(tokens) != 4 or tokens[0] != "CMDDESC":
            raise NutProtocolParseError(f"非法的 GET CMDDESC 响应: {line!r}")
        return NutCmd(ups_name=tokens[1], name=tokens[2], description=tokens[3])

    def get_var_type(self, ups_name: str, var_name: str) -> NutVarType:
        """执行 GET TYPE <upsname> <varname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        line, tokens = self._execute_single_command("GET", "TYPE", safe_ups, safe_var)
        if len(tokens) < 4 or tokens[0] != "TYPE":
            raise NutProtocolParseError(f"非法的 GET TYPE 响应: {line!r}")
        return NutVarType(ups_name=tokens[1], name=tokens[2], flags=tuple(tokens[3:]))

    def get_num_logins(self, ups_name: str) -> NutNumLogins:
        """执行 GET NUMLOGINS <upsname>。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        line, tokens = self._execute_single_command("GET", "NUMLOGINS", safe_ups)
        if len(tokens) != 3 or tokens[0] != "NUMLOGINS":
            raise NutProtocolParseError(f"非法的 GET NUMLOGINS 响应: {line!r}")
        try:
            count = int(tokens[2])
        except ValueError as exc:
            raise NutProtocolParseError(f"NUMLOGINS 计数非整数: {line!r}") from exc
        return NutNumLogins(ups_name=tokens[1], count=count)

    def instcmd(
        self,
        ups_name: str,
        cmd_name: str,
        cmd_param: Optional[str] = None,
        *,
        login: bool = False,
    ) -> NutCommandResult:
        """执行 INSTCMD <upsname> <cmdname> [param]。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_cmd = _validate_arg(cmd_name, "cmd_name")
        login_ups = safe_ups if login else None
        if cmd_param is not None:
            safe_param = _validate_arg(cmd_param, "cmd_param")
            return self._execute_ok_command(
                "INSTCMD",
                safe_ups,
                safe_cmd,
                safe_param,
                include_auth=True,
                login_ups=login_ups,
            )
        return self._execute_ok_command(
            "INSTCMD",
            safe_ups,
            safe_cmd,
            include_auth=True,
            login_ups=login_ups,
        )

    def set_var(
        self,
        ups_name: str,
        var_name: str,
        value: str,
        *,
        login: bool = False,
    ) -> NutCommandResult:
        """执行 SET VAR <upsname> <varname> "<value>"。"""
        safe_ups = _validate_arg(ups_name, "ups_name")
        safe_var = _validate_arg(var_name, "var_name")
        if not isinstance(value, str) or any(ch in value for ch in ("\r", "\n", "\0")):
            raise ValueError("value 包含非法控制字符")
        return self._execute_ok_command(
            "SET",
            "VAR",
            safe_ups,
            safe_var,
            value,
            include_auth=True,
            login_ups=safe_ups if login else None,
        )

    def _build_prefix_commands(
        self,
        *,
        include_auth: bool,
        login_ups: Optional[str] = None,
    ) -> list[tuple[str, str]]:
        """构建批处理前置命令列表（[(命令动词, 完整命令行), ...]）。"""
        prefix: list[tuple[str, str]] = []
        if include_auth and self._config.username is not None:
            safe_user = _validate_arg(self._config.username, "username")
            prefix.append(("USERNAME", format_nut_command("USERNAME", safe_user)))
            if self._config.password is not None:
                safe_pass = _validate_arg(self._config.password, "password")
                prefix.append(("PASSWORD", format_nut_command("PASSWORD", safe_pass)))
        if login_ups is not None:
            safe_ups = _validate_arg(login_ups, "ups_name")
            prefix.append(("LOGIN", format_nut_command("LOGIN", safe_ups)))
        return prefix

    def _exchange_batch(self, commands: Sequence[str]) -> tuple[tuple[str, ...], ...]:
        """经传输层批量发送命令并校验响应组数与请求数一致。"""
        responses = self._transport.exchange(
            commands,
            block_start_prefix="BEGIN ",
            block_end_prefix="END ",
        )
        if len(responses) != len(commands):
            raise NutProtocolParseError(
                f"传输层返回响应组数 {len(responses)} 与请求数 {len(commands)} 不匹配"
            )
        return responses

    def _validate_line_length(self, line: str) -> None:
        """校验响应单行长度不超过配置上限。"""
        if len(line) > self._config.max_line_length:
            raise NutLineTooLongError(
                f"响应单行长度 {len(line)} 超过上限 {self._config.max_line_length}"
            )

    def _parse_single_lines(self, cmd_verb: str, lines: Sequence[str]) -> tuple[str, list[str]]:
        """校验单行响应、解析 token 并对 ERR 行抛出协议异常。"""
        if len(lines) != 1:
            raise NutProtocolParseError(
                f"{cmd_verb} 期望单行响应，实际收到 {len(lines)} 行"
            )
        line = lines[0]
        self._validate_line_length(line)
        tokens = parse_nut_tokens(line)
        if not tokens:
            raise NutProtocolParseError(f"{cmd_verb} 收到空响应")
        if tokens[0] == "ERR":
            _raise_for_err_line(line, tokens)
        return line, tokens

    def _parse_ok_lines(self, cmd_verb: str, lines: Sequence[str]) -> NutCommandResult:
        """解析 OK 类响应并提取可选 tracking id 构造执行结果。"""
        line, tokens = self._parse_single_lines(cmd_verb, lines)
        if tokens[0] != "OK":
            raise NutProtocolParseError(f"{cmd_verb} 期望 OK 响应，实际收到: {line!r}")
        tracking_id = tokens[1] if len(tokens) > 1 else None
        return NutCommandResult(
            ok=True,
            command=cmd_verb,
            raw_response=line,
            tracking_id=tracking_id,
        )

    def _run_with_prefix(
        self,
        cmd_line: str,
        *,
        include_auth: bool,
        login_ups: Optional[str] = None,
    ) -> tuple[str, ...]:
        """同批附带认证/LOGIN 前置命令后执行主命令，返回主命令响应行。"""
        prefix = self._build_prefix_commands(include_auth=include_auth, login_ups=login_ups)
        all_cmds = [item[1] for item in prefix] + [cmd_line]
        responses = self._exchange_batch(all_cmds)
        for (verb, _), resp_lines in zip(prefix, responses[:-1]):
            self._parse_ok_lines(verb, resp_lines)
        return responses[-1]

    def _execute_single_command(
        self,
        *args: str,
        include_auth: bool = True,
    ) -> tuple[str, list[str]]:
        """格式化并执行单条命令，返回原始行与 token 列表。"""
        cmd_line = format_nut_command(*args)
        resp_lines = self._run_with_prefix(cmd_line, include_auth=include_auth)
        return self._parse_single_lines(args[0], resp_lines)

    def _execute_ok_command(
        self,
        *args: str,
        include_auth: bool = True,
        login_ups: Optional[str] = None,
    ) -> NutCommandResult:
        """格式化并执行 OK 类命令，返回执行结果。"""
        cmd_line = format_nut_command(*args)
        resp_lines = self._run_with_prefix(
            cmd_line,
            include_auth=include_auth,
            login_ups=login_ups,
        )
        return self._parse_ok_lines(args[0], resp_lines)

    def _execute_list_command(
        self,
        *args: str,
        include_auth: bool = True,
    ) -> list[tuple[str, list[str]]]:
        """格式化并执行 LIST 类命令，返回 BEGIN/END 之间的数据行。"""
        cmd_line = format_nut_command(*args)
        lines = self._run_with_prefix(cmd_line, include_auth=include_auth)
        return self._parse_list_lines(args, lines)

    def _parse_list_lines(
        self, args: tuple[str, ...], lines: Sequence[str],
    ) -> list[tuple[str, list[str]]]:
        """校验 BEGIN/END 帧完整性与行数上限，逐行解析 LIST 数据。"""
        if not lines:
            raise NutProtocolParseError("LIST 收到空响应")

        begin_line = lines[0]
        self._validate_line_length(begin_line)
        begin_tokens = parse_nut_tokens(begin_line)
        if not begin_tokens:
            raise NutProtocolParseError("LIST 收到空响应")
        if begin_tokens[0] == "ERR":
            _raise_for_err_line(begin_line, begin_tokens)

        expected_begin = ["BEGIN", *args]
        expected_end = ["END", *args]
        if begin_tokens != expected_begin:
            raise NutProtocolParseError(
                f"期望 {expected_begin}，实际收到: {begin_line!r}"
            )

        if len(lines) < 2:
            raise NutProtocolParseError(f"LIST 响应缺少结束行 {expected_end}")

        max_lines = self._config.max_list_lines
        rows: list[tuple[str, list[str]]] = []
        for idx, line in enumerate(lines[1:], start=1):
            self._validate_line_length(line)
            tokens = parse_nut_tokens(line)
            if not tokens:
                raise NutProtocolParseError("LIST 列表内收到空行")
            if tokens[0] == "ERR":
                _raise_for_err_line(line, tokens)
            if tokens == expected_end:
                if idx != len(lines) - 1:
                    raise NutProtocolParseError(f"LIST 结束行后存在多余数据: {lines[idx + 1]!r}")
                return rows
            if len(rows) >= max_lines:
                raise NutLineTooLongError(
                    f"LIST 响应行数超过上限 {max_lines}"
                )
            rows.append((line, tokens))

        raise NutProtocolParseError(f"LIST 响应未以 {expected_end} 结束")
