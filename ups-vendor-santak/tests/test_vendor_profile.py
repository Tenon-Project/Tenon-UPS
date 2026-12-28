"""ups-vendor-santak 厂商识别规则、驱动模板与 ups-core 契约兼容性测试。"""
from __future__ import annotations

from pathlib import Path
import sys

import yaml

from src.tests.plugin_modules import ensure_plugin_namespace, load_plugin_module

PLUGIN_DIR = Path(__file__).resolve().parents[1]
UPS_CORE_DIR = PLUGIN_DIR.parent / "ups-core"
if str(UPS_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(UPS_CORE_DIR))

ensure_plugin_namespace("ups-vendor-santak", exec_package_init=False)
profile = load_plugin_module("ups-vendor-santak", "vendor_rules")
vendor_svc = load_plugin_module("ups-core", "services/vendor_service")

from contracts import VendorIdentity  # noqa: E402

clear_vendor_profiles = vendor_svc.clear_vendor_profiles
match_vendor_identity = vendor_svc.match_vendor_identity
pick_driver_template = vendor_svc.pick_driver_template
register_vendor_profile_from_mapping = vendor_svc.register_vendor_profile_from_mapping


def test_santak_manifest_and_profile_structure() -> None:
    """验证 plugin.yaml 清单与山特厂商画像结构（QX/Blazer/SNMP 四套驱动模板齐备）符合契约。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "ups-vendor-santak"
    assert manifest["group"] == "ups"
    assert any(dep["id"] == "ups-core" for dep in manifest["dependencies"])

    spec = profile.describe_profile()
    assert spec["vendor_id"] == "santak"
    drivers = {tpl["driver"] for tpl in spec["driver_templates"]}
    assert {"nutdrv_qx", "blazer_usb", "blazer_ser", "snmp-ups"} <= drivers


def test_santak_match_usb_megatec_and_models() -> None:
    """验证 Megatec 0665/Krauler 0001 USB VID 与中文厂商/型号均命中山特画像，APC 身份不误匹配。"""
    clear_vendor_profiles()
    register_vendor_profile_from_mapping(profile.describe_profile())

    usb_qx = match_vendor_identity(VendorIdentity(usb_vid="0665", usb_pid="5161", bus_type="usb"))
    assert usb_qx.matched and usb_qx.profile is not None and usb_qx.profile.vendor_id == "santak"
    usb_tpl = pick_driver_template(usb_qx.profile, "usb")
    assert usb_tpl is not None and usb_tpl.driver == "nutdrv_qx"

    usb_krauler = match_vendor_identity(VendorIdentity(usb_vid="0001", usb_pid="0000", bus_type="usb"))
    assert usb_krauler.matched and usb_krauler.profile is not None and usb_krauler.profile.vendor_id == "santak"

    cn_hit = match_vendor_identity(VendorIdentity(device_mfr="山特", device_model="Castle C3K", bus_type="serial"))
    assert cn_hit.matched and cn_hit.profile is not None and cn_hit.profile.vendor_id == "santak"

    assert profile.match_identity({"usb_vid": "051d", "device_mfr": "APC", "device_model": "Smart-UPS"}) is None
    clear_vendor_profiles()
