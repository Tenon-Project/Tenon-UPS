"""NUT 宿主回环 TCP 传输实现。

通过 `ctx.host_process.loopback_tcp_exchange` 与运行在本机 127.0.0.1 的 `upsd`
完成文本协议交互，严格禁止在插件代码内直接创建 `socket` 或连接非回环地址。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from src.plugin_sdk.host_process import HostLoopbackTcpExchangeRequest

from .nut_client import (
    DEFAULT_MAX_LINE_LENGTH,
    DEFAULT_MAX_LIST_LINES,
    DEFAULT_NUT_PORT,
    NutClient,
    NutClientError,
    NutConnectionError,
    NutTransport,
    _validate_arg,
)


class HostLoopbackNutTransport(NutTransport):
    """基于宿主 `HostProcessPort.loopback_tcp_exchange` 的 `NutTransport` 实现。"""

    def __init__(
        self,
        host_process: Any,
        *,
        port: int = DEFAULT_NUT_PORT,
        timeout_seconds: float = 5.0,
        max_lines: int = DEFAULT_MAX_LIST_LINES,
        max_line_bytes: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> None:
        """校验宿主进程句柄、upsd 端口与超时参数并记录回环交换上限。"""
        if host_process is None:
            raise ValueError("host_process 不能为空")
        if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
            raise ValueError("宿主机 NUT upsd 端口必须在 1024..65535 之间")
        if timeout_seconds <= 0 or timeout_seconds > 30:
            raise ValueError("timeout_seconds 必须在 (0, 30] 之间")
        self._host_process = host_process
        self.port = port
        self.timeout_seconds = float(timeout_seconds)
        self.max_lines = min(int(max_lines), 65536)
        self.max_line_bytes = min(int(max_line_bytes), 65536)

    def exchange(
        self,
        commands: Sequence[str],
        *,
        block_start_prefix: str = "BEGIN ",
        block_end_prefix: str = "END ",
    ) -> tuple[tuple[str, ...], ...]:
        """向本机 `127.0.0.1:<port>` 发送批量 NUT 协议命令并返回按命令切分的响应行。"""
        cmd_list = [str(item) for item in commands]
        if not cmd_list or len(cmd_list) > 32:
            raise ValueError("NUT 批量命令数量必须在 1..32 之间")
        for idx, cmd in enumerate(cmd_list):
            _validate_arg(cmd, f"commands[{idx}]")

        req = HostLoopbackTcpExchangeRequest(
            port=self.port,
            commands=tuple(cmd_list),
            block_start_prefix=block_start_prefix,
            block_end_prefix=block_end_prefix,
            timeout_seconds=self.timeout_seconds,
            max_lines=self.max_lines,
            max_line_bytes=self.max_line_bytes,
        )
        try:
            raw = self._host_process.loopback_tcp_exchange(req)
        except NutClientError:
            raise
        except TimeoutError as exc:
            raise NutConnectionError(f"连接本机 NUT upsd(127.0.0.1:{self.port}) 超时: {exc}") from exc
        except Exception as exc:
            raise NutConnectionError(f"连接本机 NUT upsd(127.0.0.1:{self.port}) 失败: {exc}") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("responses"), list):
            raise NutConnectionError("host_process.loopback_tcp_exchange 返回格式非法")
        groups = raw["responses"]
        if len(groups) != len(cmd_list):
            raise NutConnectionError(
                f"回环传输响应批次数不匹配: expected={len(cmd_list)}, got={len(groups)}"
            )
        return tuple(tuple(str(line) for line in group) for group in groups)


def build_host_nut_client(
    host_process: Any,
    *,
    port: int = DEFAULT_NUT_PORT,
    timeout_seconds: float = 5.0,
    username: str | None = None,
    password: str | None = None,
) -> NutClient:
    """构造绑定 `HostLoopbackNutTransport` 的 `NutClient` 实例。"""
    transport = HostLoopbackNutTransport(
        host_process,
        port=port,
        timeout_seconds=timeout_seconds,
    )
    return NutClient(
        transport=transport,
        username=username,
        password=password,
    )
