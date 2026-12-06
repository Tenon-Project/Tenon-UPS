"""华为 (Huawei) UPS 声明式厂商规则、驱动模板、Quirks 与状态映射。"""
from __future__ import annotations

from collections.abc import Mapping
import re

VENDOR_ID = "huawei"
PLUGIN_ID = "ups-vendor-huawei"
DISPLAY_NAME = "Huawei"
DISPLAY_NAME_ZH = "华为 (Huawei)"

MATCH_RULES: dict[str, object] = {
    "usb_vid_pids": [],
    "mfr_patterns": [r"(huawei|华为)"],
    "model_patterns": [r"(ups2000|ups5000|ups8000|fusionpower|neteco)"],
    "snmp_sys_oid_prefixes": ["1.3.6.1.4.1.2011"],
}

DRIVER_TEMPLATES: list[dict[str, object]] = [
    {
        "access_mode": "host",
        "transport": "serial",
        "driver": "huawei-ups2000",
        "default_port": "/dev/ttyUSB0",
        "params": {"offdelay": "30", "ondelay": "60"},
        "priority": 10,
    },
    {
        "access_mode": "network",
        "transport": "snmp",
        "driver": "snmp-ups",
        "default_port": "",
        "params": {"mibs": "huawei", "snmp_version": "v2c"},
        "priority": 20,
    },
]

QUIRKS: list[str] = [
    "huawei_ups2000_modbus_frame_gap",
    "huawei_snmp_battery_temp_scale_0_1",
    "huawei_bypass_alarm_mapping",
]

STATUS_MAPPINGS: list[dict[str, str]] = [
    {"raw_code": "0", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.status.off", "description_zh": "华为 UPS 待机/关机状态", "description_en": "Huawei UPS Standby/Off"},
    {"raw_code": "1", "unified_status": "online", "alert_level": "info", "event_code": "ups.status.online", "description_zh": "华为 UPS 市电逆变正常运行", "description_en": "Huawei UPS Normal"},
    {"raw_code": "2", "unified_status": "on_battery", "alert_level": "warning", "event_code": "ups.status.on_battery", "description_zh": "华为 UPS 电池逆变供电", "description_en": "Huawei UPS On Battery"},
    {"raw_code": "3", "unified_status": "warning", "alert_level": "warning", "event_code": "ups.status.bypass", "description_zh": "华为 UPS 旁路供电", "description_en": "Huawei UPS Bypass"},
    {"raw_code": "overload_alarm", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.overload", "description_zh": "华为 UPS 过载告警", "description_en": "Huawei UPS Overload"},
    {"raw_code": "battery_low_alarm", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.status.low_battery", "description_zh": "华为 UPS 电池欠压告警", "description_en": "Huawei UPS Low Battery"},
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
    "recommended_instcmds": ["beeper.mute", "beeper.enable", "test.battery.start.quick"],
    "notes": "华为 UPS2000/UPS5000 Modbus 与 SNMP 2011 MIB 适配规则",
}


def describe_profile() -> dict[str, object]:
    """返回华为厂商画像声明字典。"""
    return PROFILE_PAYLOAD


def match_identity(identity: Mapping[str, object]) -> dict[str, object] | None:
    """依据 SNMP sysObjectID (2011)、MFR/Model 或 UPS2000 USB-串口桥匹配华为 UPS。"""
    usb_vid = str(identity.get("usb_vid") or "").strip().lower()
    usb_pid = str(identity.get("usb_pid") or "").strip().lower()
    mfr = str(identity.get("device_mfr") or "").strip()
    model = str(identity.get("device_model") or "").strip()
    sys_oid = str(identity.get("sys_object_id") or "").strip().lstrip(".")

    reasons: list[str] = []
    score = 0
    if sys_oid and (sys_oid == "1.3.6.1.4.1.2011" or sys_oid.startswith("1.3.6.1.4.1.2011.")):
        score += 85
        reasons.append("sys_oid:1.3.6.1.4.1.2011")
    if mfr and re.search(str(MATCH_RULES["mfr_patterns"][0]), mfr, re.IGNORECASE):  # type: ignore[index]
        score += 45
        reasons.append("mfr_pattern")
    if model and re.search(str(MATCH_RULES["model_patterns"][0]), model, re.IGNORECASE):  # type: ignore[index]
        score += 50
        reasons.append("model_pattern")
    if usb_vid == "1a86" and usb_pid == "7523" and score > 0:
        score += 20
        reasons.append("usb:1a86:7523")

    if score == 0:
        return None
    return {
        "matched": True,
        "score": min(100, score),
        "match_reason": ",".join(reasons),
        "profile": PROFILE_PAYLOAD,
    }
