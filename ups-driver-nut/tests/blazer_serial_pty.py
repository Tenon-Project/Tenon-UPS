"""通过伪终端模拟 Megatec/Q1 串口设备，验收 blazer_ser 类驱动的探测行为。"""
import os
import pty
import select
import subprocess
import sys
import tempfile
import time


def check(driver, empty_only):
    """驱动探测验收：empty_only 验证无应答时快速退出，否则验证解析出 input.voltage。"""
    master, slave = pty.openpty()
    replies = {
        b"Q1": b"(215.4 215.8 215.8 007 50.4 27.1 25.0 00001001\r",
        b"F": b"#220.0 000 024.0 50.0\r",
        b"I": b"#SANTAK          TEST       1.0       \r",
    }
    try:
        with tempfile.TemporaryDirectory() as state, subprocess.Popen(
            [driver, "-s", "probe", "-x", "port=" + os.ttyname(slave), "-d", "1"],
            env=dict(os.environ, NUT_STATEPATH=state, NUT_ALTPIDPATH=state),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            start = time.monotonic()
            pending = b""
            try:
                while process.poll() is None:
                    elapsed = time.monotonic() - start
                    if elapsed > 8:
                        raise TimeoutError("serial probe")
                    if select.select([master], [], [], 0.02)[0]:
                        pending += os.read(master, 1024)
                        while b"\r" in pending:
                            command, pending = pending.split(b"\r", 1)
                            if empty_only and elapsed > 0.7:
                                assert elapsed < 1.8 and command == b"Q1"
                                return
                            os.write(master, b"\r\n" * 128)
                            if not empty_only:
                                os.write(master, replies.get(command, b"\r"))
                    if empty_only:
                        os.write(master, b"\r")
                output = process.stdout.read()
                assert not empty_only and process.returncode == 0 and b"input.voltage: 215.4" in output, output[-250:]
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        os.close(slave)


if __name__ == "__main__":
    check(sys.argv[1], False)
    check(sys.argv[1], True)
