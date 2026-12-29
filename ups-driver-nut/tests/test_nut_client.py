"""NUT 文本协议客户端（nut_client.py）与 SocketNutTransport 单元测试。"""
from __future__ import annotations

import ast
import socket
import ssl
import sys
import threading
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

_PLUGIN_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_DIR = _PLUGIN_ROOT / "backend"
_TOOLS_DIR = _PLUGIN_ROOT / "tools"
for _p in (_BACKEND_DIR, _TOOLS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from nut_client import (  # noqa: E402
    NutAccessDeniedError,
    NutAuthFailedError,
    NutClient,
    NutCmdNotSupportedError,
    NutConnectionConfig,
    NutConnectionError,
    NutDataStaleError,
    NutLineTooLongError,
    NutProtocolParseError,
    NutTimeoutError,
    NutTlsError,
    NutUnknownCommandError,
    NutUnknownUpsError,
    NutVarNotSupportedError,
    parse_nut_tokens,
)
from nut_socket_transport import SocketNutTransport  # noqa: E402


class FakeTransport:
    """纯内存 NutTransport 测试替身，记录收到的每批命令并按映射返回响应。"""

    def __init__(self, responder) -> None:
        """保存按命令返回响应的回调并初始化调用记录。"""
        self._responder = responder
        self.calls: list[tuple[str, ...]] = []

    def exchange(
        self,
        commands: Sequence[str],
        *,
        block_start_prefix: str = "BEGIN ",
        block_end_prefix: str = "END ",
    ) -> tuple[tuple[str, ...], ...]:
        """记录整批命令并逐条经 responder 生成响应。"""
        batch = tuple(commands)
        self.calls.append(batch)
        return tuple(tuple(self._responder(cmd)) for cmd in batch)


class _SocketPairSession:
    """使用 socketpair 模拟 TCP 连接（兼容无环回网络权限的沙箱单测）。"""

    def __init__(self, handler) -> None:
        """创建 socketpair 并在后台线程运行服务端 handler。"""
        self.client_sock, self.server_sock = socket.socketpair()
        self._handler = handler
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        """后台执行 handler，忽略连接关闭产生的 OSError。"""
        try:
            with self.server_sock:
                self._handler(self.server_sock)
        except OSError:
            pass

    def close(self) -> None:
        """关闭双端 socket 并等待后台线程结束。"""
        try:
            self.client_sock.close()
        except OSError:
            pass
        try:
            self.server_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestSandboxDecoupling(unittest.TestCase):
    """验证 nut_client 传输层与 socket/ssl 解耦的测试组。"""

    def test_nut_client_has_no_socket_or_ssl_imports(self) -> None:
        """验证 nut_client.py 源码 AST 中不存在 socket/ssl 导入（沙箱解耦）。"""
        source = (_BACKEND_DIR / "nut_client.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        self.assertNotIn("socket", imported)
        self.assertNotIn("ssl", imported)


class TestNutTokenParser(unittest.TestCase):
    """NUT 协议响应 token 解析（引号、转义与未闭合引号）测试组。"""

    def test_parse_quoted_and_escaped_tokens(self) -> None:
        """验证双引号包裹与反斜杠转义 token 的解析结果。"""
        tokens = parse_nut_tokens(r'VAR ups1 ups.mfr "Tripp \"Lite\" \\ Co"')
        self.assertEqual(tokens, ["VAR", "ups1", "ups.mfr", 'Tripp "Lite" \\ Co'])

    def test_parse_unclosed_quote_raises(self) -> None:
        """验证引号未闭合的响应行抛出 NutProtocolParseError。"""
        with self.assertRaises(NutProtocolParseError):
            parse_nut_tokens('UPS ups1 "unclosed')


class TestNutClientFakeTransport(unittest.TestCase):
    """基于 FakeTransport 的 NutClient 命令组装、认证、错误映射、上限与注入拒绝测试组。"""

    def test_single_and_batched_commands(self) -> None:
        """验证无凭据透传与带凭据/LOGIN 批处理模式下全部协议命令的组装与解析。"""
        responses: dict[str, list[str]] = {
            "USERNAME monuser": ["OK"],
            'PASSWORD "sec ret"': ["OK"],
            "VER": ["Network UPS Tools upsd 2.8.5"],
            "NETVER": ["1.3"],
            "LIST UPS": ["BEGIN LIST UPS", 'UPS dummy "Dummy Simulator"', "END LIST UPS"],
            "LIST VAR dummy": [
                "BEGIN LIST VAR dummy",
                'VAR dummy battery.charge "100"',
                'VAR dummy ups.status "OL"',
                "END LIST VAR dummy",
            ],
            "LIST CMD dummy": [
                "BEGIN LIST CMD dummy",
                "CMD dummy test.battery.start.quick",
                "END LIST CMD dummy",
            ],
            "LIST RW dummy": [
                "BEGIN LIST RW dummy",
                'RW dummy battery.charge.low "20"',
                "END LIST RW dummy",
            ],
            "LIST ENUM dummy ups.beeper.status": [
                "BEGIN LIST ENUM dummy ups.beeper.status",
                'ENUM dummy ups.beeper.status "enabled"',
                'ENUM dummy ups.beeper.status "disabled"',
                "END LIST ENUM dummy ups.beeper.status",
            ],
            "LIST RANGE dummy battery.charge.low": [
                "BEGIN LIST RANGE dummy battery.charge.low",
                'RANGE dummy battery.charge.low "10" "90"',
                "END LIST RANGE dummy battery.charge.low",
            ],
            "GET VAR dummy ups.status": ['VAR dummy ups.status "OL"'],
            "GET UPSDESC dummy": ['UPSDESC dummy "Dummy Simulator"'],
            "GET DESC dummy battery.charge": ['DESC dummy battery.charge "Battery charge (percent)"'],
            "GET CMDDESC dummy test.battery.start.quick": [
                'CMDDESC dummy test.battery.start.quick "Start a quick battery test"'
            ],
            "GET TYPE dummy battery.charge.low": ["TYPE dummy battery.charge.low RW NUMBER"],
            "GET NUMLOGINS dummy": ["NUMLOGINS dummy 1"],
            "LOGIN dummy": ["OK"],
            "INSTCMD dummy test.battery.start.quick": ["OK track-123"],
            "SET VAR dummy battery.charge.low 25": ["OK"],
            'SET VAR dummy ups.id "Main Rack"': ["OK"],
            "LOGOUT": ["OK Goodbye"],
        }
        transport = FakeTransport(lambda cmd: responses.get(cmd, ["ERR UNKNOWN-COMMAND"]))

        # 无凭据模式：单次命令直接透传
        plain_client = NutClient(transport)
        info = plain_client.server_info()
        self.assertEqual(info.version, "Network UPS Tools upsd 2.8.5")
        self.assertEqual(info.net_version, "1.3")
        self.assertEqual(transport.calls[-1], ("VER", "NETVER"))

        self.assertEqual(plain_client.list_ups()[0].name, "dummy")
        self.assertEqual(transport.calls[-1], ("LIST UPS",))

        self.assertEqual(
            plain_client.list_vars_dict("dummy"),
            {"battery.charge": "100", "ups.status": "OL"},
        )
        self.assertEqual([c.name for c in plain_client.list_cmds("dummy")], ["test.battery.start.quick"])
        self.assertEqual([(r.name, r.value) for r in plain_client.list_rw("dummy")], [("battery.charge.low", "20")])
        self.assertEqual(
            [e.value for e in plain_client.list_enum("dummy", "ups.beeper.status")],
            ["enabled", "disabled"],
        )
        rng = plain_client.list_range("dummy", "battery.charge.low")
        self.assertEqual((rng[0].min_value, rng[0].max_value), ("10", "90"))
        self.assertEqual(plain_client.get_var("dummy", "ups.status").value, "OL")
        self.assertEqual(plain_client.get_ups_desc("dummy").description, "Dummy Simulator")
        self.assertEqual(plain_client.get_var_desc("dummy", "battery.charge").description, "Battery charge (percent)")
        self.assertEqual(
            plain_client.get_cmd_desc("dummy", "test.battery.start.quick").description,
            "Start a quick battery test",
        )
        self.assertEqual(plain_client.get_var_type("dummy", "battery.charge.low").flags, ("RW", "NUMBER"))
        self.assertEqual(plain_client.get_num_logins("dummy").count, 1)

        # 带凭据与 LOGIN 的批处理模式
        auth_cfg = NutConnectionConfig(host="127.0.0.1", port=3493, username="monuser", password="sec ret")
        auth_client = NutClient(transport, config=auth_cfg)
        expected = (plain_client.list_vars("dummy"), plain_client.list_rw("dummy"), plain_client.list_cmds("dummy"))
        self.assertEqual(auth_client.list_capabilities("dummy"), expected)
        self.assertEqual(transport.calls[-1], (
            "USERNAME monuser", 'PASSWORD "sec ret"', "LIST VAR dummy", "LIST RW dummy", "LIST CMD dummy",
        ))
        cmd_res = auth_client.instcmd("dummy", "test.battery.start.quick", login=True)
        self.assertTrue(cmd_res.ok)
        self.assertEqual(cmd_res.tracking_id, "track-123")
        self.assertEqual(
            transport.calls[-1],
            (
                "USERNAME monuser",
                'PASSWORD "sec ret"',
                "LOGIN dummy",
                "INSTCMD dummy test.battery.start.quick",
            ),
        )

        set_res = auth_client.set_var("dummy", "battery.charge.low", "25")
        self.assertTrue(set_res.ok)
        self.assertEqual(
            transport.calls[-1],
            (
                "USERNAME monuser",
                'PASSWORD "sec ret"',
                "SET VAR dummy battery.charge.low 25",
            ),
        )

        set_quoted_res = auth_client.set_var("dummy", "ups.id", "Main Rack")
        self.assertTrue(set_quoted_res.ok)
        self.assertEqual(
            transport.calls[-1],
            (
                "USERNAME monuser",
                'PASSWORD "sec ret"',
                'SET VAR dummy ups.id "Main Rack"',
            ),
        )

        auth_client.authenticate("monuser", "sec ret")
        self.assertEqual(transport.calls[-1], ("USERNAME monuser", 'PASSWORD "sec ret"'))

        login_res = auth_client.login("dummy")
        self.assertTrue(login_res.ok)
        self.assertEqual(
            transport.calls[-1],
            ("USERNAME monuser", 'PASSWORD "sec ret"', "LOGIN dummy"),
        )

        logout_res = auth_client.logout()
        self.assertTrue(logout_res.ok)
        self.assertEqual(transport.calls[-1], ("LOGOUT",))

    def test_batch_rejects_failed_auth_and_mismatched_response(self) -> None:
        """验证批处理中认证失败即抛出，且响应组数不匹配时拒绝解析。"""
        transport = FakeTransport(lambda cmd: ["ERR INVALID-PASSWORD"] if cmd.startswith("PASSWORD") else ["OK"])
        with self.assertRaises(NutAuthFailedError):
            NutClient(transport, username="operator", password="invalid").list_capabilities("dummy")
        invalid = FakeTransport(lambda cmd: ["BEGIN LIST VAR dummy", "END LIST VAR dummy"])
        with self.assertRaises(NutProtocolParseError):
            NutClient(invalid).list_capabilities("dummy")
        self.assertEqual(len(invalid.calls), 1)

    def test_server_info_handles_missing_netver(self) -> None:
        """验证服务端不支持 NETVER 时 server_info 返回 None 而非报错。"""
        transport = FakeTransport(
            lambda cmd: ["Network UPS Tools upsd 2.8.5"] if cmd == "VER" else ["ERR UNKNOWN-COMMAND"]
        )
        client = NutClient(transport)
        info = client.server_info()
        self.assertEqual(info.version, "Network UPS Tools upsd 2.8.5")
        self.assertIsNone(info.net_version)

    def test_error_code_mapping(self) -> None:
        """验证各标准 ERR 错误码映射到对应的协议异常类型。"""
        cases = [
            ("ERR UNKNOWN-UPS", NutUnknownUpsError),
            ("ERR VAR-NOT-SUPPORTED", NutVarNotSupportedError),
            ("ERR CMD-NOT-SUPPORTED", NutCmdNotSupportedError),
            ("ERR ACCESS-DENIED", NutAccessDeniedError),
            ("ERR INVALID-PASSWORD", NutAuthFailedError),
            ("ERR DATA-STALE", NutDataStaleError),
            ("ERR UNKNOWN-COMMAND", NutUnknownCommandError),
        ]
        for err_line, exc_cls in cases:
            transport = FakeTransport(lambda _cmd, line=err_line: [line])
            client = NutClient(transport)
            with self.assertRaises(exc_cls):
                client.get_var("dummy", "ups.status")

    def test_line_and_list_limits_enforced(self) -> None:
        """验证单行长度与 LIST 行数上限均被强制执行。"""
        long_val = "A" * 200
        transport = FakeTransport(lambda _cmd: [f'VAR dummy ups.model "{long_val}"'])
        client = NutClient(transport, max_line_length=128)
        with self.assertRaises(NutLineTooLongError):
            client.get_var("dummy", "ups.model")

        list_transport = FakeTransport(
            lambda _cmd: [
                "BEGIN LIST VAR dummy",
                'VAR dummy v1 "1"',
                'VAR dummy v2 "2"',
                "END LIST VAR dummy",
            ]
        )
        small_list_client = NutClient(list_transport, max_list_lines=1)
        with self.assertRaises(NutLineTooLongError):
            small_list_client.list_vars("dummy")

    def test_command_injection_rejected(self) -> None:
        """验证含换行的设备名与变量值在发送前即被拒绝，传输层零调用。"""
        transport = FakeTransport(lambda _cmd: ["OK"])
        client = NutClient(transport)
        with self.assertRaises(ValueError):
            client.get_var("ups\nLIST UPS", "ups.status")
        with self.assertRaises(ValueError):
            client.set_var("dummy", "battery.charge.low", "20\r\nSET VAR dummy x 1")
        self.assertEqual(transport.calls, [])


class TestSocketNutTransportIntegration(unittest.TestCase):
    """socketpair 模拟下 NutClient 经 SocketNutTransport 的端到端集成测试组。"""

    def test_socket_transport_end_to_end_with_nut_client(self) -> None:
        """验证 socketpair 模拟下 NutClient 经 SocketNutTransport 完成认证、列表与 INSTCMD 全链路。"""
        received_commands: list[str] = []

        def handler(conn: socket.socket) -> None:
            """伪 NUT 服务端：按命令回放认证、LIST 与 INSTCMD 响应。"""
            buf = b""
            conn.settimeout(2.0)
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    raw_cmd, buf = buf.split(b"\n", 1)
                    cmd = raw_cmd.decode("utf-8").strip()
                    received_commands.append(cmd)
                    if cmd == "USERNAME monuser":
                        conn.sendall(b"OK\n")
                    elif cmd == 'PASSWORD "sec ret"':
                        conn.sendall(b"OK\n")
                    elif cmd == "LIST UPS":
                        conn.sendall(b'BEGIN LIST UPS\nUPS dummy "Dummy Simulator"\nEND LIST UPS\n')
                    elif cmd == "LIST VAR dummy":
                        conn.sendall(
                            b'BEGIN LIST VAR dummy\n'
                            b'VAR dummy battery.charge "100"\n'
                            b'VAR dummy ups.status "OL"\n'
                            b'END LIST VAR dummy\n'
                        )
                    elif cmd == "LIST RW dummy":
                        conn.sendall(b'BEGIN LIST RW dummy\nRW dummy battery.charge.low "10"\nEND LIST RW dummy\n')
                    elif cmd == "LIST CMD dummy":
                        conn.sendall(b"BEGIN LIST CMD dummy\nCMD dummy beeper.mute\nEND LIST CMD dummy\n")
                    elif cmd == "INSTCMD dummy test.battery.start.quick":
                        conn.sendall(b"OK track-999\n")
                    else:
                        conn.sendall(b"ERR UNKNOWN-COMMAND\n")

        cfg = NutConnectionConfig(host="127.0.0.1", port=3493, username="monuser", password="sec ret")
        transport = SocketNutTransport(cfg)
        client = NutClient(transport, config=cfg)

        session1 = _SocketPairSession(handler)
        try:
            with patch("nut_socket_transport.socket.create_connection", return_value=session1.client_sock):
                ups_list = client.list_ups()
                self.assertEqual(ups_list[0].name, "dummy")
        finally:
            session1.close()

        session2 = _SocketPairSession(handler)
        try:
            with patch("nut_socket_transport.socket.create_connection", return_value=session2.client_sock):
                res = client.instcmd("dummy", "test.battery.start.quick")
                self.assertTrue(res.ok)
                self.assertEqual(res.tracking_id, "track-999")
        finally:
            session2.close()

        self.assertIn('PASSWORD "sec ret"', received_commands)
        session3 = _SocketPairSession(handler)
        try:
            with patch("nut_socket_transport.socket.create_connection", return_value=session3.client_sock) as connect:
                variables, writable, commands = client.list_capabilities("dummy")
                connect.assert_called_once()
                self.assertEqual(variables[1].value, "OL")
                self.assertEqual(writable[0].value, "10")
                self.assertEqual(commands[0].name, "beeper.mute")
        finally:
            session3.close()

    def test_socket_transport_line_length_and_timeout(self) -> None:
        """验证传输层强制单行长度上限，且读取停滞时抛出 NutTimeoutError。"""
        def long_handler(conn: socket.socket) -> None:
            """发送超过单行长度上限的 VAR 响应，触发 NutLineTooLongError。"""
            conn.recv(4096)
            conn.sendall(b'VAR dummy ups.model "' + (b"A" * 300) + b'"\n')

        session = _SocketPairSession(long_handler)
        try:
            cfg = NutConnectionConfig(host="127.0.0.1", port=3493, max_line_length=128)
            client = NutClient(SocketNutTransport(cfg), config=cfg)
            with patch("nut_socket_transport.socket.create_connection", return_value=session.client_sock):
                with self.assertRaises(NutLineTooLongError):
                    client.get_var("dummy", "ups.model")
        finally:
            session.close()

        hold = threading.Event()

        def slow_handler(conn: socket.socket) -> None:
            """读走请求后保持静默，制造读取停滞以触发 NutTimeoutError。"""
            conn.recv(4096)
            hold.wait(timeout=2.0)

        session_t = _SocketPairSession(slow_handler)
        try:
            cfg_t = NutConnectionConfig(host="127.0.0.1", port=3493, timeout=0.15)
            client_t = NutClient(SocketNutTransport(cfg_t), config=cfg_t)
            with patch("nut_socket_transport.socket.create_connection", return_value=session_t.client_sock):
                with self.assertRaises(NutTimeoutError):
                    client_t.list_ups()
        finally:
            hold.set()
            session_t.close()

    def test_socket_transport_starttls_modes(self) -> None:
        """验证 optional 模式容忍服务端未配置 TLS、required 模式拒绝，且非 TLS 数据握手失败。"""
        def not_configured_handler(conn: socket.socket) -> None:
            """对 STARTTLS 回复 FEATURE-NOT-CONFIGURED，模拟服务端未启用 TLS。"""
            buf = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    cmd = line.decode("utf-8").strip()
                    if cmd == "STARTTLS":
                        conn.sendall(b"ERR FEATURE-NOT-CONFIGURED\n")
                    elif cmd == "LIST UPS":
                        conn.sendall(b"BEGIN LIST UPS\nEND LIST UPS\n")

        s1 = _SocketPairSession(not_configured_handler)
        try:
            cfg1 = NutConnectionConfig(host="127.0.0.1", port=3493, tls_mode="optional")
            c1 = NutClient(SocketNutTransport(cfg1), config=cfg1)
            with patch("nut_socket_transport.socket.create_connection", return_value=s1.client_sock):
                self.assertEqual(c1.list_ups(), ())
        finally:
            s1.close()

        s2 = _SocketPairSession(not_configured_handler)
        try:
            cfg2 = NutConnectionConfig(host="127.0.0.1", port=3493, tls_mode="required")
            c2 = NutClient(SocketNutTransport(cfg2), config=cfg2)
            with patch("nut_socket_transport.socket.create_connection", return_value=s2.client_sock):
                with self.assertRaises(NutTlsError):
                    c2.list_ups()
        finally:
            s2.close()

        def bad_tls_handler(conn: socket.socket) -> None:
            """STARTTLS 应答后发送非 TLS 数据，模拟握手数据损坏。"""
            conn.recv(4096)
            conn.sendall(b"OK STARTTLS\n")
            conn.sendall(b"NOT_A_TLS_RECORD\n")

        s3 = _SocketPairSession(bad_tls_handler)
        try:
            cfg3 = NutConnectionConfig(host="127.0.0.1", port=3493, tls_mode="required", tls_verify=False)
            c3 = NutClient(SocketNutTransport(cfg3), config=cfg3)
            with patch("nut_socket_transport.socket.create_connection", return_value=s3.client_sock):
                with self.assertRaises((NutTlsError, ssl.SSLError)):
                    c3.list_ups()
        finally:
            s3.close()

    def test_socket_transport_connection_error(self) -> None:
        """验证连接被拒绝时映射为 NutConnectionError。"""
        cfg = NutConnectionConfig(host="127.0.0.1", port=3493)
        client = NutClient(SocketNutTransport(cfg), config=cfg)
        with patch("nut_socket_transport.socket.create_connection", side_effect=OSError("refused")):
            with self.assertRaises(NutConnectionError):
                client.list_ups()


if __name__ == "__main__":
    unittest.main()
