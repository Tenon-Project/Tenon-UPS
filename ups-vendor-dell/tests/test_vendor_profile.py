"""ups-vendor-dell 厂商识别规则、驱动模板与 ups-core 契约兼容性测试。"""
from __future__ import annotations

from pathlib import Path
import sys

import yaml

from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
UPS_CORE_DIR = PLUGIN_DIR.parent / "ups-core"
if str(UPS_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(UPS_CORE_DIR))

ensure_plugin_namespace("ups-vendor-dell", exec_package_init=False)
profile = load_plugin_module("ups-vendor-dell", "vendor_rules")
vendor_svc = load_plugin_module("ups-core", "services/vendor_service")

from contracts import VendorIdentity  # noqa: E402

clear_vendor_profiles = vendor_svc.clear_vendor_profiles
match_vendor_identity = vendor_svc.match_vendor_identity
pick_driver_template = vendor_svc.pick_driver_template
register_vendor_profile_from_mapping = vendor_svc.register_vendor_profile_from_mapping


def test_dell_manifest_and_profile_structure() -> None:
    """验证 plugin.yaml 清单与 Dell 厂商画像结构（USB/SNMP 驱动模板）符合契约。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "ups-vendor-dell"
    assert manifest["group"] == "ups"
    assert any(dep["id"] == "ups-core" for dep in manifest["dependencies"])

    spec = profile.describe_profile()
    assert spec["vendor_id"] == "dell"
    assert any(tpl["driver"] == "usbhid-ups" for tpl in spec["driver_templates"])
    assert any(tpl["driver"] == "snmp-ups" for tpl in spec["driver_templates"])


def test_dell_match_vid_047c_0463_and_snmp_oids() -> None:
    """验证 Dell 047c、Eaton OEM 0463 USB 与 674/534 SNMP OID 均命中 Dell 画像，APC 身份不误匹配。"""
    clear_vendor_profiles()
    register_vendor_profile_from_mapping(profile.describe_profile())

    dell_usb = match_vendor_identity(VendorIdentity(usb_vid="047c", device_model="Dell UPS 1920W", bus_type="usb"))
    assert dell_usb.matched and dell_usb.profile is not None and dell_usb.profile.vendor_id == "dell"

    eaton_oem_usb = match_vendor_identity(VendorIdentity(usb_vid="0463", usb_pid="ffff", bus_type="usb"))
    assert eaton_oem_usb.matched and eaton_oem_usb.profile is not None and eaton_oem_usb.profile.vendor_id == "dell"
    usb_tpl = pick_driver_template(eaton_oem_usb.profile, "usb")
    assert usb_tpl is not None and usb_tpl.driver == "usbhid-ups"

    snmp_hit = match_vendor_identity(VendorIdentity(sys_object_id="1.3.6.1.4.1.674.10902.2", bus_type="snmp"))
    assert snmp_hit.matched and snmp_hit.profile is not None
    snmp_tpl = pick_driver_template(snmp_hit.profile, "snmp")
    assert snmp_tpl is not None and snmp_tpl.driver == "snmp-ups"

    eaton_snmp = match_vendor_identity(VendorIdentity(sys_object_id="1.3.6.1.4.1.534.1", bus_type="snmp"))
    assert eaton_snmp.matched and eaton_snmp.profile is not None and eaton_snmp.profile.vendor_id == "dell"

    assert profile.match_identity({"usb_vid": "051d", "device_mfr": "APC", "device_model": "Smart-UPS"}) is None
    clear_vendor_profiles()
