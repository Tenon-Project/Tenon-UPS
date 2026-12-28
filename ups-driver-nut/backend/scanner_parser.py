"""NUT `nut-scanner` 输出解析与节点设备枚举融合模块。"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from .contracts import DiscoveredUpsDevice

INI_SECTION_RE = re.compile(r"^\[([^\[\]\r\n]+)\]$")

KNOWN_UPS_USB_VENDORS: dict[str, tuple[str, str]] = {
    "051d": ("APC", "usbhid-ups"),
    "0463": ("Eaton / MGE", "usbhid-ups"),
    "0764": ("CyberPower", "usbhid-ups"),
    "06da": ("Phoenixtec / Santak", "nutdrv_qx"),
    "09ae": ("Tripp Lite", "usbhid-ups"),
    "050d": ("Belkin", "usbhid-ups"),
    "0f03": ("Liebert / Vertiv", "usbhid-ups"),
    "0665": ("Cypress / Voltronic", "nutdrv_qx"),
}


def _clean_ini_value(raw: str) -> str:
    """去除 INI 值两侧空白与包裹的引号。"""
    return raw.strip().strip('"').strip("'").strip()


def _infer_bus_type(driver: str, fields: Mapping[str, str]) -> str:
    """依据驱动名与字段特征推断总线类型（snmp / usb / serial / unknown）。"""
    if driver == "snmp-ups" or "snmp_version" in fields or "community" in fields:
        return "snmp"
    if fields.get("vendorid") or fields.get("productid") or fields.get("bus"):
        return "usb"
    port = str(fields.get("port") or "")
    if port.startswith("/dev/"):
        return "serial"
    return "unknown"


def parse_nut_scanner_output(
    stdout: str,
    *,
    access_mode: str,
    node_uuid: str = "",
) -> list[DiscoveredUpsDevice]:
    """解析 `nut-scanner -P`（INI 分段格式）输出为 `DiscoveredUpsDevice` 列表。"""
    devices: list[DiscoveredUpsDevice] = []
    sections: list[tuple[str, dict[str, str]]] = []
    current_name = ""
    current_fields: dict[str, str] = {}

    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        sec_match = INI_SECTION_RE.fullmatch(line)
        if sec_match:
            if current_name:
                sections.append((current_name, current_fields))
            current_name = sec_match.group(1).strip()
            current_fields = {}
            continue
        if current_name and "=" in line:
            key, val = line.split("=", 1)
            clean_key = key.strip()
            if clean_key:
                current_fields[clean_key] = _clean_ini_value(val)

    if current_name:
        sections.append((current_name, current_fields))

    known_keys = {"driver", "port", "vendorid", "productid", "serial", "vendor", "product", "desc"}
    for section_name, fields in sections:
        extra: dict[str, str | int | float | bool] = {
            k: v for k, v in fields.items() if k not in known_keys
        }
        extra["scanner_section"] = section_name
        extra["access_mode"] = access_mode
        if node_uuid:
            extra["node_uuid"] = node_uuid
        driver = fields.get("driver", "")
        if not driver:
            driver = "snmp-ups" if access_mode == "network" else "usbhid-ups"
        devices.append(
            DiscoveredUpsDevice(
                port=fields.get("port", "auto"),
                driver=driver,
                ups_name=section_name,
                mfr=fields.get("vendor", ""),
                model=fields.get("product", ""),
                serial=fields.get("serial", ""),
                vendor_id=fields.get("vendorid", "").lower(),
                product_id=fields.get("productid", "").lower(),
                sys_object_id=fields.get("sys_object_id", ""),
                bus_type=_infer_bus_type(driver, fields),
                description=fields.get("desc", ""),
                extra=MappingProxyType(extra),
            )
        )
    return devices


def parse_enumerated_devices(
    enumerated: Mapping[str, Any],
    *,
    access_mode: str = "node",
    node_uuid: str = "",
) -> list[DiscoveredUpsDevice]:
    """将节点 `runtime.enumerate_devices()` 返回映射为候选 UPS 设备。"""
    devices: list[DiscoveredUpsDevice] = []
    usb_items = enumerated.get("usb_devices") or []
    if isinstance(usb_items, list):
        for item in usb_items:
            if not isinstance(item, Mapping):
                continue
            vid = str(item.get("vendor_id") or "").strip().lower()
            pid = str(item.get("product_id") or "").strip().lower()
            if vid not in KNOWN_UPS_USB_VENDORS:
                continue
            default_vendor, default_driver = KNOWN_UPS_USB_VENDORS[vid]
            extra: dict[str, str | int | float | bool] = {
                "source": "enumerate_devices.usb",
                "access_mode": access_mode,
            }
            if node_uuid:
                extra["node_uuid"] = node_uuid
            if item.get("bus_num") is not None:
                extra["bus"] = str(item["bus_num"])
            devices.append(
                DiscoveredUpsDevice(
                    port="auto",
                    driver=default_driver,
                    mfr=str(item.get("manufacturer") or default_vendor),
                    model=str(item.get("product") or ""),
                    serial=str(item.get("serial") or ""),
                    vendor_id=vid,
                    product_id=pid,
                    bus_type="usb",
                    extra=MappingProxyType(extra),
                )
            )
    serial_items = enumerated.get("serial_ports") or []
    if isinstance(serial_items, list):
        for item in serial_items:
            if not isinstance(item, Mapping):
                continue
            by_id = str(item.get("by_id") or "").strip()
            path = by_id or str(item.get("path") or "").strip()
            if not path:
                continue
            extra_ser: dict[str, str | int | float | bool] = {
                "source": "enumerate_devices.serial",
                "access_mode": access_mode,
            }
            if node_uuid:
                extra_ser["node_uuid"] = node_uuid
            devices.append(
                DiscoveredUpsDevice(
                    port=path,
                    driver="nutdrv_qx",
                    mfr=str(item.get("vendor") or ""),
                    model=str(item.get("model") or ""),
                    serial=str(item.get("serial") or ""),
                    bus_type="serial",
                    extra=MappingProxyType(extra_ser),
                )
            )
    return devices


def merge_discovered_devices(
    primary: Iterable[DiscoveredUpsDevice],
    secondary: Iterable[DiscoveredUpsDevice],
) -> tuple[DiscoveredUpsDevice, ...]:
    """按 (driver, port, vendor_id, product_id, serial) 去重合并发现结果。"""
    merged: list[DiscoveredUpsDevice] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for dev in list(primary) + list(secondary):
        key = (
            dev.driver,
            dev.port,
            dev.vendor_id.lower(),
            dev.product_id.lower(),
            dev.serial,
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(dev)
    return tuple(merged)
