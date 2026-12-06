"""Dell / Eaton-MGE OEM UPS 声明式厂商规则、驱动模板、Quirks 与状态映射。"""
from __future__ import annotations

from collections.abc import Mapping
import re

VENDOR_ID = "dell"
PLUGIN_ID = "ups-vendor-dell"
DISPLAY_NAME = "Dell / Eaton-MGE OEM"
DISPLAY_NAME_ZH = "Dell / Eaton-MGE OEM"

MATCH_RULES: dict[str, object] = {
    "usb_vid_pids": [
        ["047c", "*"],
        ["0463", "ffff"],
        ["0463", "0001"],
    ],
    "mfr_patterns": [r"(\bdell\b|dell inc\.|eaton|mge)"],
    "model_patterns": [r"(dell\s*(ups|dl|rack|tower)|dl500|dl1000|dl1500|dl1920|dl2700|dl3000|h910p|h920p|h950p|k789n|j727n|j728n)"],
    "snmp_sys_oid_prefixes": ["1.3.6.1.4.1.674.10902", "1.3.6.1.4.1.534", "1.3.6.1.4.1.705"],
}

DRIVER_TEMPLATES: list[dict[str, object]] = [
    {
        "access_mode": "host",
        "transport": "usb",
        "driver": "usbhid-ups",
        "default_port": "auto",
        "params": {"vendorid": "0463"},
        "priority": 10,
    },
    {
        "access_mode": "network",
        "transport": "snmp",
        "driver": "snmp-ups",
        "default_port": "",
        "params": {"mibs": "mge", "snmp_version": "v2c"},
        "priority": 20,
    },
]

QUIRKS: list[str] = [
    "dell_eaton_oem_vid_0463",
    "mge_hid_subdriver_mapping",
    "dell_eaton_mib_fallback_ietf",
    "dell_outlet_group_delay",
]

STATUS_MAPPINGS: list[dict[str, str]] = [
    {"raw_code": "onLine", "unified_status": "online", "alert_level": "info", "event_code": "ups.status.online", "description_zh": "Dell UPS 市电正常供电", "description_en": "Dell UPS On Line"},
    {"raw_code": "onBattery", "unified_status": "on_battery", "alert_level": "warning", "event_code": "ups.status.on_battery", "description_zh": "Dell UPS 切换至电池供电", "description_en": "Dell UPS On Battery"},
    {"raw_code": "lowBattery", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.status.low_battery", "description_zh": "Dell UPS 电池电量过低", "description_en": "Dell UPS Low Battery"},
    {"raw_code": "overload", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.overload", "description_zh": "Dell UPS 输出过载", "description_en": "Dell UPS Overload"},
    {"raw_code": "replaceBattery", "unified_status": "alarm", "alert_level": "critical", "event_code": "ups.battery.replace", "description_zh": "Dell UPS 需更换电池", "description_en": "Dell UPS Replace Battery"},
]

PROFILE_PAYLOAD: dict[str, object] = {
    "vendor_id": VENDOR_ID,
    "plugin_id": PLUGIN_ID,
    "display_name": DISPLAY_NAME,
    "display_name_zh": DISPLAY_NAME_ZH,
    "match_rules": MATCH_RULES,
    "driver_templates": DRIVER_TEMPLATES,
    "quirks": QUIRKS,
    "status_mappings": STATUS_MAPPINGS,
    "recommended_instcmds": ["beeper.mute", "test.battery.start.quick", "load.off.delay"],
    "notes": "Dell UPS (含 Eaton / MGE OEM 0463/534/705) 适配规则",
}


def describe_profile() -> dict[str, object]:
    """返回 Dell 厂商画像声明字典。"""
    return PROFILE_PAYLOAD


def match_identity(identity: Mapping[str, object]) -> dict[str, object] | None:
    """依据 Dell/Eaton USB VID、MFR/Model 或 SNMP OID 匹配 Dell UPS。"""
    usb_vid = str(identity.get("usb_vid") or "").strip().lower()
    usb_pid = str(identity.get("usb_pid") or "").strip().lower()
    mfr = str(identity.get("device_mfr") or "").strip()
    model = str(identity.get("device_model") or "").strip()
    sys_oid = str(identity.get("sys_object_id") or "").strip().lstrip(".")

    reasons: list[str] = []
    score = 0
    for vid, pid in MATCH_RULES["usb_vid_pids"]:  # type: ignore[attr-defined]
        if usb_vid == vid and (pid == "*" or not usb_pid or usb_pid == pid):
            score += 90 if pid != "*" else 70
            reasons.append(f"usb:{vid}:{usb_pid or pid}")
            break
    for prefix in MATCH_RULES["snmp_sys_oid_prefixes"]:  # type: ignore[attr-defined]
        if sys_oid and (sys_oid == prefix or sys_oid.startswith(prefix + ".")):
            score += 85
            reasons.append(f"sys_oid:{prefix}")
            break
    if mfr and re.search(str(MATCH_RULES["mfr_patterns"][0]), mfr, re.IGNORECASE):  # type: ignore[index]
        score += 40
        reasons.append("mfr_pattern")
    if model and re.search(str(MATCH_RULES["model_patterns"][0]), model, re.IGNORECASE):  # type: ignore[index]
        score += 45
        reasons.append("model_pattern")

    if score == 0:
        return None
    return {
        "matched": True,
        "score": min(100, score),
        "match_reason": ",".join(reasons),
        "profile": PROFILE_PAYLOAD,
    }
