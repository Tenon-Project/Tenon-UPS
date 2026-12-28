"""市电恢复后设备自动重上电（Auto-Recovery）的配置契约与参数校验。

本模块定义 RecoverySettings 配置载体以及 parse_recovery_settings 校验入口，
覆盖三种恢复方式：无动作（none）、等待稳定后上电（auto / ups_delay）、
Wake-on-LAN（wol）与 IPMI 电源控制（ipmi）。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress
import math
import re


@dataclass(frozen=True, slots=True)
class RecoverySettings:
    """市电恢复后的自动重上电配置（不可变值对象）。

    Attributes:
        min_battery_charge: 触发自动恢复所需的最低电池电量百分比。
        stability_seconds: 市电恢复后需保持稳定的时长，单位秒。
        timeout_seconds: 等待稳定与上电结果的整体超时，单位秒。
        mac_address: WoL 目标网卡 MAC 地址（大写规范形式）。
        subnet_cidr: WoL 发送子网的 CIDR 表示。
        broadcast_address: 与 subnet_cidr 匹配的广播地址。
        interface_ip: 发送 WoL 魔术包的网卡 IPv4 地址。
        sender_node_uuid: 承担 WoL 发送职责的节点 UUID。
        port: WoL 魔术包目标端口（7 或 9）或 IPMI 端口（固定 623）。
        bmc_host: IPMI 方式下 BMC 的固定 IPv4 地址。
        username: IPMI 方式下 BMC 登录用户名。
        credential_key: IPMI 凭据在密钥库中的引用键（不含明文）。
    """

    min_battery_charge: float = 90
    stability_seconds: int = 30
    timeout_seconds: int = 300
    mac_address: str = ""
    subnet_cidr: str = ""
    broadcast_address: str = ""
    interface_ip: str = ""
    sender_node_uuid: str = ""
    port: int = 9
    bmc_host: str = ""
    username: str = ""
    credential_key: str = ""

    def to_payload(self) -> dict[str, object]:
        """转换为可序列化的字典载荷，供 API 响应或跨进程传输使用。

        Returns:
            包含全部配置字段的字典。
        """
        return asdict(self)


def parse_recovery_settings(method: str, raw: object) -> RecoverySettings:
    """校验并解析恢复方式及其参数，返回规范化后的配置对象。

    Args:
        method: 恢复方式，取值 none / auto / ups_delay / wol / ipmi。
        raw: 前端提交的原始参数字典。

    Returns:
        校验通过并规范化后的 RecoverySettings 实例。

    Raises:
        ValueError: 恢复方式非法、参数非对象、字段未知、数值越界，
            或 WoL 的 MAC/子网/网卡/端口、IPMI 的 BMC 地址/用户/端口不合法。
    """
    if method not in {"none", "auto", "ups_delay", "wol", "ipmi"}:
        raise ValueError("恢复方式非法")
    if type(raw) is not dict:
        raise ValueError("恢复参数必须是对象")
    common = {"min_battery_charge", "stability_seconds", "timeout_seconds"}
    allowed = common | ({"mac_address", "subnet_cidr", "broadcast_address", "interface_ip", "sender_node_uuid", "port"} if method == "wol" else {"bmc_host", "username", "credential_key", "port"} if method == "ipmi" else set())
    if set(raw) - allowed:
        raise ValueError("恢复参数包含未知字段")
    charge = raw.get("min_battery_charge", 90)
    stability = raw.get("stability_seconds", 30)
    timeout = raw.get("timeout_seconds", 300)
    if type(charge) not in {int, float} or not math.isfinite(charge) or not 0 <= charge <= 100:
        raise ValueError("恢复最低电量必须在 0..100 之间")
    if type(stability) is not int or not 30 <= stability <= 3600 or type(timeout) is not int or not 30 <= timeout <= 3600:
        raise ValueError("恢复稳定时间或超时范围非法")
    values = {"min_battery_charge": float(charge), "stability_seconds": stability, "timeout_seconds": timeout}
    if method == "wol":
        mac = raw.get("mac_address", "")
        if type(mac) is not str or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac) or mac.lower() == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            raise ValueError("WoL MAC 地址非法")
        network = ipaddress.IPv4Network(raw.get("subnet_cidr", ""), strict=False)
        interface = ipaddress.IPv4Address(raw.get("interface_ip", ""))
        if not any(network.subnet_of(ipaddress.IPv4Network(cidr)) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or not 8 <= network.prefixlen <= 30 or interface not in network or interface in {network.network_address, network.broadcast_address}:
            raise ValueError("WoL 发送网卡必须位于目标私有广播域")
        broadcast = str(network.broadcast_address)
        if raw.get("broadcast_address", broadcast) != broadcast:
            raise ValueError("WoL 广播地址与子网不一致")
        port = raw.get("port", 9)
        sender = raw.get("sender_node_uuid", "")
        if type(port) is not int or port not in {7, 9} or type(sender) is not str or len(sender) > 64:
            raise ValueError("WoL 发送参数非法")
        values.update(mac_address=mac.upper(), subnet_cidr=str(network), broadcast_address=broadcast, interface_ip=str(interface), sender_node_uuid=sender, port=port)
    elif method == "ipmi":
        host = raw.get("bmc_host", "")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as error:
            raise ValueError("BMC 必须填写固定 IP 地址") from error
        if ip.version != 4 or not any(ip in ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("BMC 地址不属于允许的管理网络")
        user = raw.get("username", "")
        key = raw.get("credential_key", "")
        port = raw.get("port", 623)
        if type(user) is not str or not 1 <= len(user) <= 128 or any(ord(c) < 32 for c in user) or type(key) is not str or len(key) > 128 or type(port) is not int or port != 623:
            raise ValueError("BMC 用户或端口非法")
        values.update(bmc_host=str(ip), username=user, credential_key=key, port=port)
    return RecoverySettings(**values)
