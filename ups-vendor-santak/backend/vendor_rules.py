"""山特 (Santak / Castle / Megatec) UPS 声明式厂商规则、驱动模板、Quirks 与状态映射。"""
from __future__ import annotations

from collections.abc import Mapping
import re

VENDOR_ID = "santak"
PLUGIN_ID = "ups-vendor-santak"
DISPLAY_NAME = "Santak"
DISPLAY_NAME_ZH = "山特 (Santak)"

MATCH_RULES: dict[str, object] = {
    "usb_vid_pids": [
        ["0665", "5161"],
        ["0665", "*"],
        ["0001", "0000"],
        ["0001", "*"],
        ["05b8", "0000"],
        ["05b8", "*"],
    ],
    "mfr_patterns": [r"(santak|山特|castle|blazer|voltronic|krauler)"],
    "model_patterns": [r"(c1k|c2k|c3k|c6k|c10k|3c3|3c10|castle|\btg\d+|\btg-?box|mt500|mt1000|array|blazer)"],
    "snmp_sys_oid_prefixes": ["1.3.6.1.4.1.935", "1.3.6.1.4.1.2468"],
}

DRIVER_TEMPLATES: list[dict[str, object]] = [
    {
        "access_mode": "host",
        "transport": "usb",
        "driver": "nutdrv_qx",
        "default_port": "auto",
        "params": {"protocol": "megatec", "novendor": "yes"},
        "priority": 10,
    },
    {
        "access_mode": "host",
        "transport": "usb",
        "driver": "blazer_usb",
        "default_port": "auto",
        "params": {"subdriver": "phoenix"},
        "priority": 20,
    },
    {
        "access_mode": "host",
        "transport": "serial",
        "driver": "blazer_ser",
        "default_port": "/dev/ttyS0",
        "params": {"baudrate": "2400"},
        "priority": 30,
    },
    {
        "access_mode": "network",
        "transport": "snmp",
        "driver": "snmp-ups",
        "default_port": "",
        "params": {"mibs": "xpcc", "snmp_version": "v1"},
        "priority": 40,
    },
]

QUIRKS: list[str] = [
    "santak_qx_megatec_novendor",
    "santak_qx_subdriver_cypress",
    "santak_q1_runtime_estimation_missing",
    "santak_no_battery_temp_sensor_on_tg",
]

STATUS_MAPPINGS: list[dict[str, str]] = [
    {"raw_code": "q1_utility_fail", "unified_status": "on_battery", "alert_level": "warning", "event_code": "ups.status.on_battery", "description_zh": "山特 Q1 市电中断，转入电池供电", "description_en": "Santak Q1 Utility Fail"},
    {"raw_code": "q1_battery_low", "unified_status": "critical", "alert_level": "critical", "event_code": "ups.status.low_battery", "description_zh": "山特 Q1 电池低电量告警", "description_en": "Santak Q1 Low Battery"},
    {"raw_code": "q1_bypass_active", "unified_status": "warning", "alert_level": "warning", "event_code": "ups.status.bypass", "description_zh": "山特 Q1 旁路/AVR 激活", "description_en": "Santak Q1 Bypass Active"},
    {"raw_code": "q1_ups_failed", "unified_status": "alarm", "alert_level": "critical", "event_code": "ups.alarm", "description_zh": "山特 Q1 UPS 内部故障", "description_en": "Santak Q1 UPS Failed"},
    {"raw_code": "q1_test_in_progress", "unified_status": "warning", "alert_level": "info", "event_code": "ups.test", "description_zh": "山特 Q1 正在执行自检", "description_en": "Santak Q1 Test in Progress"},
    {"raw_code": "q1_shutdown_active", "unified_status": "fsd", "alert_level": "critical", "event_code": "ups.status.fsd", "description_zh": "山特 Q1 关机倒计时已激活", "description_en": "Santak Q1 Shutdown Active"},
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
    "recommended_instcmds": ["beeper.toggle", "test.battery.start.quick", "test.battery.stop"],
    "notes": "山特 Castle / TG / Megatec Q1-QX 协议与 WebPower SNMP 适配规则",
}


def describe_profile() -> dict[str, object]:
    """返回山特厂商画像声明字典。"""
    return PROFILE_PAYLOAD


def match_identity(identity: Mapping[str, object]) -> dict[str, object] | None:
    """依据 Megatec/Voltronic/Krauler USB VID、MFR/Model 或 SNMP OID 匹配山特 UPS。"""
    usb_vid = str(identity.get("usb_vid") or "").strip().lower()
    usb_pid = str(identity.get("usb_pid") or "").strip().lower()
    mfr = str(identity.get("device_mfr") or "").strip()
    model = str(identity.get("device_model") or "").strip()
    sys_oid = str(identity.get("sys_object_id") or "").strip().lstrip(".")

    reasons: list[str] = []
    score = 0
    for vid, pid in MATCH_RULES["usb_vid_pids"]:  # type: ignore[attr-defined]
        if usb_vid == vid and (pid == "*" or not usb_pid or usb_pid == pid):
            score += 90 if pid != "*" else 65
            reasons.append(f"usb:{vid}:{usb_pid or pid}")
            break
    for prefix in MATCH_RULES["snmp_sys_oid_prefixes"]:  # type: ignore[attr-defined]
        if sys_oid and (sys_oid == prefix or sys_oid.startswith(prefix + ".")):
            score += 85
            reasons.append(f"sys_oid:{prefix}")
            break
    if mfr and re.search(str(MATCH_RULES["mfr_patterns"][0]), mfr, re.IGNORECASE):  # type: ignore[index]
        score += 45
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
