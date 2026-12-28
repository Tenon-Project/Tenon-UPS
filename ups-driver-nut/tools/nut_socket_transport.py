"""直接 TCP / STARTTLS socket 实现的 NUT 传输层（供 CLI、工具与容器验收使用）。

本模块位于 ``tools/`` 目录，不进入宿主 Panel 插件沙箱扫描边界（``backend/``），
实现 ``backend/nut_client.py`` 定义的 ``NutTransport`` 协议。
"""
from __future__ import annotations

import socket
import ssl
from collections.abc import Sequence
from typing import Optional

try:
    from nut_client import (
        DEFAULT_MAX_LINE_LENGTH,
        DEFAULT_MAX_LIST_LINES,
        DEFAULT_NUT_PORT,
        DEFAULT_TIMEOUT_SECONDS,
        NutConnectionConfig,
        NutConnectionError,
        NutErrorCode,
        NutLineTooLongError,
        NutProtocolError,
        NutProtocolParseError,
        NutTimeoutError,
        NutTlsError,
        TlsMode,
        _raise_for_err_line,
        parse_nut_tokens,
    )
except ImportError:  # pragma: no cover
    from backend.nut_client import (
        DEFAULT_MAX_LINE_LENGTH,
        DEFAULT_MAX_LIST_LINES,
        DEFAULT_NUT_PORT,
        DEFAULT_TIMEOUT_SECONDS,
        NutConnectionConfig,
        NutConnectionError,
        NutErrorCode,
        NutLineTooLongError,
        NutProtocolError,
        NutProtocolParseError,
        NutTimeoutError,
        NutTlsError,
        TlsMode,
        _raise_for_err_line,
        parse_nut_tokens,
    )


class SocketNutTransport:
    """基于标准库 ``socket`` + ``ssl`` 的同步 NUT 传输实现。

    每次 ``exchange()`` 在独立连接上完成可选 STARTTLS 升级与命令批处理，
    执行完毕后立即关闭 socket，与节点中继传输保持完全一致的语义。
    """

    def __init__(
        self,
        config: Optional[NutConnectionConfig] = None,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_NUT_PORT,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
        max_list_lines: int = DEFAULT_MAX_LIST_LINES,
        tls_mode: TlsMode = "off",
        tls_verify: bool = True,
        tls_ca_file: Optional[str] = None,
        tls_server_hostname: Optional[str] = None,
    ) -> None:
        """记录连接配置：显式传入 config 时优先，否则按关键字参数组装。"""
        if config is not None:
            self._config = config
        else:
            self._config = NutConnectionConfig(
                host=host,
                port=port,
                timeout=timeout,
                max_line_length=max_line_length,
                max_list_lines=max_list_lines,
                tls_mode=tls_mode,
                tls_verify=tls_verify,
                tls_ca_file=tls_ca_file,
                tls_server_hostname=tls_server_hostname,
            )

    @property
    def config(self) -> NutConnectionConfig:
        """返回传输层连接配置。"""
        return self._config

    def exchange(
        self,
        commands: Sequence[str],
        *,
        block_start_prefix: str = "BEGIN ",
        block_end_prefix: str = "END ",
    ) -> tuple[tuple[str, ...], ...]:
        """建立 TCP（及可选 STARTTLS）连接并按序执行全部 NUT 命令。"""
        if not commands:
            return ()

        validated: list[str] = []
        for cmd in commands:
            if not isinstance(cmd, str) or not cmd:
                raise ValueError("NUT 命令不能为空")
            if any(ch in cmd for ch in ("\r", "\n", "\0")):
                raise ValueError("NUT 命令包含非法控制字符")
            validated.append(cmd)

        sock = self._open_socket()
        recv_buffer = bytearray()
        try:
            if self._config.tls_mode in ("optional", "required"):
                sock = self._perform_starttls(
                    sock,
                    recv_buffer,
                    required=(self._config.tls_mode == "required"),
                )

            results: list[tuple[str, ...]] = []
            for cmd in validated:
                self._send_line(sock, cmd)
                first_line = self._read_line(sock, recv_buffer)
                if not first_line.startswith(block_start_prefix):
                    results.append((first_line,))
                    continue

                block_lines = [first_line]
                data_lines = 0
                while True:
                    line = self._read_line(sock, recv_buffer)
                    block_lines.append(line)
                    if line.startswith(block_end_prefix):
                        break
                    if line == "ERR" or line.startswith("ERR "):
                        break
                    data_lines += 1
                    if data_lines > self._config.max_list_lines:
                        raise NutLineTooLongError(
                            f"LIST 响应行数超过上限 {self._config.max_list_lines}"
                        )
                results.append(tuple(block_lines))
            return tuple(results)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _open_socket(self) -> socket.socket:
        """建立到 upsd 的 TCP 连接，超时与 OS 错误映射为 NUT 连接异常。"""
        try:
            sock = socket.create_connection(
                (self._config.host, self._config.port),
                timeout=self._config.timeout,
            )
            sock.settimeout(self._config.timeout)
            return sock
        except socket.timeout as exc:
            raise NutTimeoutError(
                f"连接 NUT 服务 {self._config.host}:{self._config.port} 超时"
            ) from exc
        except OSError as exc:
            raise NutConnectionError(
                f"连接 NUT 服务 {self._config.host}:{self._config.port} 失败: {exc}"
            ) from exc

    def _perform_starttls(
        self,
        sock: socket.socket,
        recv_buffer: bytearray,
        *,
        required: bool,
    ) -> socket.socket:
        """执行 STARTTLS 协商并升级 socket；optional 模式容忍服务端不支持。"""
        self._send_line(sock, "STARTTLS")
        line = self._read_line(sock, recv_buffer)
        tokens = parse_nut_tokens(line)
        if not tokens:
            raise NutProtocolParseError("STARTTLS 收到空响应")
        if tokens[0] == "ERR":
            if (
                not required
                and len(tokens) >= 2
                and tokens[1]
                in (
                    NutErrorCode.FEATURE_NOT_CONFIGURED.value,
                    NutErrorCode.FEATURE_NOT_SUPPORTED.value,
                )
            ):
                return sock
            try:
                _raise_for_err_line(line, tokens)
            except NutProtocolError as exc:
                raise NutTlsError(str(exc)) from exc
        if tokens[:2] != ["OK", "STARTTLS"]:
            raise NutTlsError(f"STARTTLS 返回非预期响应: {line!r}")

        if recv_buffer:
            raise NutTlsError("STARTTLS 握手前存在未预期的明文缓冲数据")

        context = self._build_ssl_context()
        server_hostname = self._config.tls_server_hostname or self._config.host
        try:
            tls_sock = context.wrap_socket(
                sock,
                server_hostname=server_hostname if context.check_hostname else None,
            )
            tls_sock.settimeout(self._config.timeout)
            return tls_sock
        except socket.timeout as exc:
            raise NutTimeoutError("STARTTLS 握手超时") from exc
        except ssl.SSLError as exc:
            raise NutTlsError(f"STARTTLS 握手失败: {exc}") from exc
        except OSError as exc:
            raise NutConnectionError(f"STARTTLS socket 异常: {exc}") from exc

    def _build_ssl_context(self) -> ssl.SSLContext:
        """按 tls_verify 配置构造校验或跳过证书校验的 SSL 上下文。"""
        if self._config.tls_verify:
            context = ssl.create_default_context(cafile=self._config.tls_ca_file)
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    def _send_line(self, sock: socket.socket, command: str) -> None:
        """发送一行 NUT 命令（UTF-8 编码并以换行结尾）。"""
        payload = (command + "\n").encode("utf-8")
        try:
            sock.sendall(payload)
        except socket.timeout as exc:
            verb = command.split(" ", 1)[0]
            raise NutTimeoutError(f"发送 NUT 命令超时: {verb}") from exc
        except OSError as exc:
            raise NutConnectionError(f"发送 NUT 命令失败: {exc}") from exc

    def _read_line(self, sock: socket.socket, recv_buffer: bytearray) -> str:
        """从缓冲区读取一行响应，强制单行长度上限并处理 CRLF。"""
        max_len = self._config.max_line_length
        while True:
            newline_idx = recv_buffer.find(b"\n")
            if newline_idx != -1:
                if newline_idx > max_len:
                    raise NutLineTooLongError(
                        f"响应单行长度 {newline_idx} 超过上限 {max_len}"
                    )
                raw_line = bytes(recv_buffer[:newline_idx])
                del recv_buffer[: newline_idx + 1]
                if raw_line.endswith(b"\r"):
                    raw_line = raw_line[:-1]
                return raw_line.decode("utf-8", errors="replace")

            if len(recv_buffer) > max_len:
                raise NutLineTooLongError(
                    f"响应单行尚未换行已超过上限 {max_len} 字节"
                )

            try:
                chunk = sock.recv(4096)
            except socket.timeout as exc:
                raise NutTimeoutError("读取 NUT 响应超时") from exc
            except ssl.SSLError as exc:
                raise NutTlsError(f"TLS 读取失败: {exc}") from exc
            except OSError as exc:
                raise NutConnectionError(f"读取 NUT 响应失败: {exc}") from exc

            if not chunk:
                raise NutConnectionError("NUT 服务端意外关闭连接")
            recv_buffer.extend(chunk)
