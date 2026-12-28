"""ups-vendor-huawei 厂商识别规则、驱动模板与 ups-core 契约兼容性测试。"""
from __future__ import annotations

from pathlib import Path
import sys

import yaml

from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
UPS_CORE_DIR = PLUGIN_DIR.parent / "ups-core"
if str(UPS_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(UPS_CORE_DIR))

ensure_plugin_namespace("ups-vendor-huawei", exec_package_init=False)
profile = load_plugin_module("ups-vendor-huawei", "vendor_rules")
vendor_svc = load_plugin_module("ups-core", "services/vendor_service")

from contracts import VendorIdentity  # noqa: E402

clear_vendor_profiles = vendor_svc.clear_vendor_profiles
match_vendor_identity = vendor_svc.match_vendor_identity
pick_driver_template = vendor_svc.pick_driver_template
register_vendor_profile_from_mapping = vendor_svc.register_vendor_profile_from_mapping


def test_huawei_manifest_and_profile_structure() -> None:
    """验证 plugin.yaml 清单与华为厂商画像结构（UPS2000 串口与 SNMP mibs 模板）符合契约。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "ups-vendor-huawei"
    assert manifest["group"] == "ups"
    assert any(dep["id"] == "ups-core" for dep in manifest["dependencies"])

    spec = profile.describe_profile()
    assert spec["vendor_id"] == "huawei"
    assert any(tpl["driver"] == "huawei-ups2000" for tpl in spec["driver_templates"])
    assert any(
        tpl["driver"] == "snmp-ups" and tpl["params"].get("mibs") == "huawei"
        for tpl in spec["driver_templates"]
    )


def test_huawei_match_snmp_2011_and_ups2000_models() -> None:
    """验证 SNMP 2011 OID 与 UPS2000 型号均命中华为画像，仅有 USB-串口桥 VID/PID 时不误匹配。"""
    clear_vendor_profiles()
    register_vendor_profile_from_mapping(profile.describe_profile())

    snmp_hit = match_vendor_identity(VendorIdentity(sys_object_id="1.3.6.1.4.1.2011.6.174", bus_type="snmp"))
    assert snmp_hit.matched and snmp_hit.profile is not None and snmp_hit.profile.vendor_id == "huawei"
    snmp_tpl = pick_driver_template(snmp_hit.profile, "snmp")
    assert snmp_tpl is not None and snmp_tpl.driver == "snmp-ups"
    assert snmp_tpl.params["mibs"] == "huawei"

    serial_hit = match_vendor_identity(
        VendorIdentity(device_mfr="Huawei", device_model="UPS2000-G-3KRTL", bus_type="serial")
    )
    assert serial_hit.matched and serial_hit.profile is not None
    serial_tpl = pick_driver_template(serial_hit.profile, "serial")
    assert serial_tpl is not None and serial_tpl.driver == "huawei-ups2000"

    assert profile.match_identity({"usb_vid": "1a86", "usb_pid": "7523", "device_mfr": "Generic"}) is None
    clear_vendor_profiles()
