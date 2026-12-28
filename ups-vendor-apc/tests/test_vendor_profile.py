"""ups-vendor-apc 厂商识别规则、驱动模板与 ups-core 契约兼容性测试。"""
from __future__ import annotations

from pathlib import Path
import sys

import yaml

from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
UPS_CORE_DIR = PLUGIN_DIR.parent / "ups-core"
if str(UPS_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(UPS_CORE_DIR))

ensure_plugin_namespace("ups-vendor-apc", exec_package_init=False)
profile = load_plugin_module("ups-vendor-apc", "vendor_rules")
vendor_svc = load_plugin_module("ups-core", "services/vendor_service")

from contracts import VendorIdentity  # noqa: E402

clear_vendor_profiles = vendor_svc.clear_vendor_profiles
match_vendor_identity = vendor_svc.match_vendor_identity
pick_driver_template = vendor_svc.pick_driver_template
register_vendor_profile_from_mapping = vendor_svc.register_vendor_profile_from_mapping


def test_apc_manifest_and_profile_structure() -> None:
    """验证 plugin.yaml 清单与 APC 厂商画像结构（驱动模板、SNMP mibs）符合契约。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "ups-vendor-apc"
    assert manifest["group"] == "ups"
    assert any(dep["id"] == "ups-core" for dep in manifest["dependencies"])

    spec = profile.describe_profile()
    assert spec["vendor_id"] == "apc"
    assert any(tpl["driver"] == "usbhid-ups" for tpl in spec["driver_templates"])
    assert any(tpl["driver"] == "apcsmart" for tpl in spec["driver_templates"])
    assert any(
        tpl["driver"] == "snmp-ups" and tpl["params"].get("mibs") == "apcc"
        for tpl in spec["driver_templates"]
    )


def test_apc_match_usb_snmp_and_regex_via_ups_core_contract() -> None:
    """验证经 ups-core 契约注册后，USB/SNMP/正则三种身份均能命中 APC 并选取正确驱动模板。"""
    clear_vendor_profiles()
    register_vendor_profile_from_mapping(profile.describe_profile())

    usb_hit = match_vendor_identity(VendorIdentity(usb_vid="051d", usb_pid="0002", bus_type="usb"))
    assert usb_hit.matched and usb_hit.profile is not None
    assert usb_hit.profile.vendor_id == "apc"
    usb_tpl = pick_driver_template(usb_hit.profile, "usb")
    assert usb_tpl is not None and usb_tpl.driver == "usbhid-ups"

    snmp_hit = match_vendor_identity(VendorIdentity(sys_object_id="1.3.6.1.4.1.318.1.3.27", bus_type="snmp"))
    assert snmp_hit.matched and snmp_hit.profile is not None
    snmp_tpl = pick_driver_template(snmp_hit.profile, "snmp")
    assert snmp_tpl is not None and snmp_tpl.driver == "snmp-ups"
    assert snmp_tpl.params["mibs"] == "apcc"

    model_hit = match_vendor_identity(
        VendorIdentity(device_mfr="American Power Conversion", device_model="Smart-UPS 1500", bus_type="serial")
    )
    assert model_hit.matched and model_hit.profile is not None
    serial_tpl = pick_driver_template(model_hit.profile, "serial")
    assert serial_tpl is not None and serial_tpl.driver == "apcsmart"

    assert profile.match_identity({"usb_vid": "ffff", "device_mfr": "Unknown", "device_model": "Generic"}) is None
    clear_vendor_profiles()
