"""NUT 配置生成器、凭据隔离与 nut-scanner 解析单元测试。"""

from __future__ import annotations

import json
import uuid

import pytest

from ups_driver_nut_test_support import load_nut_module

cfg = load_nut_module("config_generator")
contracts = load_nut_module("contracts")
scanner = load_nut_module("scanner_parser")


def test_render_multi_ups_usb_serial_and_snmp_v2c_v3(nut_env) -> None:
    """验证 USB/串口/SNMP v2c/v3 多目标配置渲染正确，且 Secret 对象的 repr 不回显明文。"""
    usb_id = str(uuid.uuid4())
    ser_id = str(uuid.uuid4())
    snmp2_id = str(uuid.uuid4())
    snmp3_id = str(uuid.uuid4())

    nut_env.host.gateway.secrets[("ups_conn", snmp2_id)] = json.dumps(
        {"community": "secret_comm_v2c"}
    )
    nut_env.host.gateway.secrets[("ups_conn", snmp3_id)] = json.dumps(
        {
            "auth_password": "v3_auth_password_99",
            "priv_password": "v3_priv_password_99",
        }
    )

    targets = [
        contracts.DriverTarget(
            ups_id=usb_id,
            access_mode="host",
            driver="usbhid-ups",
            port="auto",
            ups_name="rack_apc_usb",
            params={"vendorid": "051d", "productid": "0002", "desc": "Rack 1 Main"},
        ),
        contracts.DriverTarget(
            ups_id=ser_id,
            access_mode="node",
            node_uuid=str(uuid.uuid4()),
            driver="nutdrv_qx",
            port="/dev/serial/by-id/usb-Santak-if00",
            ups_name="rack_santak_ser",
            params={"baudrate": 2400},
        ),
        contracts.DriverTarget(
            ups_id=snmp2_id,
            access_mode="network",
            driver="snmp-ups",
            port="192.168.10.20",
            ups_name="pdu_snmp_v2",
            params={"snmp_version": "v2c", "mibs": "ietf"},
            secret_ref=f"plugin-secret://ups-driver-nut/ups_conn/{snmp2_id}",
        ),
        contracts.DriverTarget(
            ups_id=snmp3_id,
            access_mode="network",
            driver="snmp-ups",
            port="192.168.10.21",
            ups_name="pdu_snmp_v3",
            params={
                "snmp_version": "v3",
                "secLevel": "authPriv",
                "secName": "upsmon_v3",
                "authProtocol": "SHA",
                "privProtocol": "AES",
            },
            secret_ref=f"plugin-secret://ups-driver-nut/ups_conn/{snmp3_id}",
        ),
    ]

    secrets_map = {
        snmp2_id: cfg.resolve_target_secrets(nut_env.ctx, targets[2]),
        snmp3_id: cfg.resolve_target_secrets(nut_env.ctx, targets[3]),
    }
    assert "REDACTED" in repr(secrets_map[snmp2_id])
    assert "secret_comm_v2c" not in repr(secrets_map[snmp2_id])

    bundle = cfg.render_bundle_configs(
        targets,
        secrets_by_ups_id=secrets_map,
        upsd_port=13493,
        admin_password="panel_local_admin_pw",
        monitor_password="panel_mon_pw",
        include_upsmon=True,
    )

    assert "MODE=netserver" in bundle.nut_conf
    assert "LISTEN 127.0.0.1 13493" in bundle.upsd_conf
    assert "0.0.0.0" not in bundle.upsd_conf
    assert "[rack_apc_usb]" in bundle.ups_conf
    assert 'desc = "Rack 1 Main"' in bundle.ups_conf
    assert "[rack_santak_ser]" in bundle.ups_conf
    assert "[pdu_snmp_v2]" in bundle.ups_conf
    assert "community = secret_comm_v2c" in bundle.ups_conf
    assert "[pdu_snmp_v3]" in bundle.ups_conf
    assert "authPassword = v3_auth_password_99" in bundle.ups_conf
    assert "privPassword = v3_priv_password_99" in bundle.ups_conf
    assert "MONITOR rack_apc_usb@127.0.0.1:13493" in bundle.upsmon_conf


@pytest.mark.parametrize(
    "bad_value",
    [
        "apc\n[evil]\ndriver = dummy",
        'apc"quoted',
        "apc\\slash",
        "apc\x00nul",
        "apc;cmd",
        "apc`id`",
        "apc[bracket]",
    ],
)
def test_config_generator_blocks_injection_vectors(bad_value: str) -> None:
    """验证换行、引号、反斜杠、NUL、命令替换等注入向量均被配置生成器拒绝。"""
    target = contracts.DriverTarget(
        ups_id=str(uuid.uuid4()),
        access_mode="host",
        driver="usbhid-ups",
        port="auto",
        ups_name="safe_ups",
        params={"desc": bad_value},
    )
    with pytest.raises(ValueError):
        cfg.render_ups_conf([target])


def test_config_generator_rejects_bad_upsd_port_and_unknown_param_keys() -> None:
    """验证非法 upsd 端口（含 bool 混入）与未声明参数键均抛出 ValueError。"""
    with pytest.raises(ValueError):
        cfg.render_upsd_conf(port=80)
    with pytest.raises(ValueError):
        cfg.render_upsd_conf(port=True)  # type: ignore[arg-type]

    target = contracts.DriverTarget(
        ups_id=str(uuid.uuid4()),
        access_mode="host",
        driver="usbhid-ups",
        port="auto",
        ups_name="safe_ups",
        params={"arbitrary_shell_hook": "echo pwned"},
    )
    with pytest.raises(ValueError):
        cfg.render_ups_conf([target])


def test_secret_redaction_and_scanner_parsing_and_merge() -> None:
    """验证错误消息脱敏、nut-scanner 输出解析、枚举设备过滤与跨来源去重合并。"""
    raw_err = "AUTH_FAILED community=my_secret_comm_42 priv=v3_priv_77"
    cleaned = cfg.redact_secrets(raw_err, ("my_secret_comm_42", "v3_priv_77"))
    assert "my_secret_comm_42" not in cleaned
    assert "v3_priv_77" not in cleaned
    assert "***REDACTED***" in cleaned

    scanner_stdout = """
# nut-scanner output
[nutdev1]
\tdriver = "usbhid-ups"
\tport = "auto"
\tvendorid = "051D"
\tproductid = "0002"
\tserial = "AS123456"
\tvendor = "American Power Conversion"
\tproduct = "Smart-UPS 1500"
\tbus = "001"
[nutdev2]
\tdriver = "snmp-ups"
\tport = "10.0.0.88"
\tdesc = "Core Switch UPS"
\tsnmp_version = "v2c"
"""
    parsed = scanner.parse_nut_scanner_output(
        scanner_stdout,
        access_mode="node",
        node_uuid="node-001",
    )
    assert len(parsed) == 2
    assert parsed[0].driver == "usbhid-ups"
    assert parsed[0].vendor_id == "051d"
    assert parsed[0].product_id == "0002"
    assert parsed[0].bus_type == "usb"
    assert parsed[1].driver == "snmp-ups"
    assert parsed[1].bus_type == "snmp"

    enum_devs = scanner.parse_enumerated_devices(
        {
            "usb_devices": [
                {
                    "vendor_id": "051d",
                    "product_id": "0002",
                    "serial": "AS123456",
                    "manufacturer": "APC",
                    "product": "Smart-UPS 1500",
                    "bus_num": 1,
                },
                {
                    "vendor_id": "1234",
                    "product_id": "9999",
                    "manufacturer": "Random Mouse",
                },
            ],
            "serial_ports": [
                {
                    "by_id": "/dev/serial/by-id/usb-Santak-C3K",
                    "vendor": "Santak",
                    "model": "C3K",
                }
            ],
        },
        access_mode="node",
        node_uuid="node-001",
    )
    assert len(enum_devs) == 2  # Random Mouse 非已知 UPS 厂商被过滤
    merged = scanner.merge_discovered_devices(parsed, enum_devs)
    # 051d:0002/AS123456 在 scanner 与 enumerate_devices 两个来源间被去重
    assert len(merged) == 3
