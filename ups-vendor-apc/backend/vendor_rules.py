"""APC / Schneider Electric UPS 声明式厂商规则、驱动模板、Quirks 与状态映射。"""
from __future__ import annotations

from collections.abc import Mapping
import re

VENDOR_ID = "apc"
PLUGIN_ID = "ups-vendor-apc"
DISPLAY_NAME = "APC / Schneider Electric"
DISPLAY_NAME_ZH = "APC / 施耐德电气"

MATCH_RULES: dict[str, object] = {
    "usb_vid_pids": [
        ["051d", "0002"],
        ["051d", "0003"],
        ["051d", "0004"],
        ["051d", "*"],
    ],
    "mfr_patterns": [r"(american power conversion|\bapc\b|schneider)"],
    "model_patterns": [r"(smart-?ups|back-?ups|symmetra|\bsua\d+|\bsmt\d+|\bsmx\d+|\bsrt\d+|\bbx\d+|\bbr\d+)"],
    "snmp_sys_oid_prefixes": ["1.3.6.1.4.1.318"],
}

DRIVER_TEMPLATES: list[dict[str, object]] = [
    {
        "access_mode": "host",
        "transport": "usb",
        "driver": "usbhid-ups",
        "default_port": "auto",
        "params": {"vendorid": "051d"},
        "priority": 10,
    },
    {
        "access_mode": "host",
        "transport": "serial",
        "driver": "apcsmart",
        "default_port": "/dev/ttyS0",
        "params": {"cable": "940-0024C"},
        "priority": 20,
    },
    {
        "access_mode": "network",
        "transport": "snmp",
        "driver": "snmp-ups",
        "default_port": "",
        "params": {"mibs": "apcc", "snmp_version": "v2c"},
        "priority": 30,
    },
]

QUIRKS: list[str] = [
    "apc_usb_hid_interrupt_poll",
    "apc_powernet_mib_apcc",
    "apc_battery_calibration_delay",
]

STATUS_MAPPINGS: list[dict[str, str]] = [
    {"raw_code": "2", "unified_status": "online", "alert_level": "info", "event_code": "ups.status.online", "description_zh": "APC 市电在线供电 (On Line)", "description_en": "APC On Line"},
    {"raw_code": "3", "unified_status": "on_battery", "alert_level": "warning", "event_code": "ups.status.on_battery", "description_zh": "APC 电池逆变供电 (On Battery)", "description_en": "APC On Battery"},
    {"raw_code": "4", "unified_status": "warning", "alert_level": "warning", "event_code": "ups.status.boost", "description_zh": "APC AVR 升压调节 (Smart Boost)", "description_en": "APC Smart Boost"},
    {"raw_code": "12", "unified_status": "warning", "alert_level": "warning", "event_code": "ups.status.trim", "description_zh": "APC AVR 降压调节 (Smart Trim)", "description_en": "APC Smart Trim"},
    {"raw_code": "6", "unified_status": "warning", "alert_level": "warning", "event_code": "ups.status.bypass", "description_zh": "APC 软件旁路", "description_en": "APC Software Bypass"},
    {"raw_code": "7", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.status.off", "description_zh": "APC 输出关闭 (Off)", "description_en": "APC Output Off"},
    {"raw_code": "battery_needs_replacement", "unified_status": "alarm", "alert_level": "critical", "event_code": "ups.battery.replace", "description_zh": "APC 电池需要更换", "description_en": "APC Replace Battery"},
    {"raw_code": "overload", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.overload", "description_zh": "APC 负载过载", "description_en": "APC Overload"},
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
    "recommended_instcmds": ["beeper.mute", "beeper.enable", "test.battery.start.quick", "test.battery.stop"],
    "notes": "APC Smart-UPS / Back-UPS / PowerNet SNMP 适配规则",
}


def describe_profile() -> dict[str, object]:
    """返回 APC 厂商画像声明字典。"""
    return PROFILE_PAYLOAD


def match_identity(identity: Mapping[str, object]) -> dict[str, object] | None:
    """依据 USB VID/PID、MFR/Model 或 SNMP sysObjectID 判断是否命中 APC 设备。"""
    usb_vid = str(identity.get("usb_vid") or "").strip().lower()
    usb_pid = str(identity.get("usb_pid") or "").strip().lower()
    mfr = str(identity.get("device_mfr") or "").strip()
    model = str(identity.get("device_model") or "").strip()
    sys_oid = str(identity.get("sys_object_id") or "").strip().lstrip(".")

    reasons: list[str] = []
    score = 0
    if usb_vid == "051d":
        score += 90 if usb_pid in {"0002", "0003", "0004"} else 65
        reasons.append(f"usb:051d:{usb_pid or '*'}")
    if sys_oid and (sys_oid == "1.3.6.1.4.1.318" or sys_oid.startswith("1.3.6.1.4.1.318.")):
        score += 85
        reasons.append("sys_oid:1.3.6.1.4.1.318")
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
