"""NUT ups.status flags and unified UPS status enum definitions.

Every cross-layer DTO is a frozen dataclass; dynamic attribute access is forbidden.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class NutStatusFlag(str, Enum):
    """NUT 标准 ups.status 状态标志位枚举。"""

    OL = "OL"            # 市电在线（On Line）
    OB = "OB"            # 电池供电（On Battery）
    LB = "LB"            # 低电量（Low Battery）
    HB = "HB"            # 高电量（High Battery）
    RB = "RB"            # 需更换电池（Replace Battery）
    CHRG = "CHRG"        # 充电中（Charging）
    DISCHRG = "DISCHRG"  # 放电中（Discharging）
    BYPASS = "BYPASS"    # 旁路供电（Bypass）
    CAL = "CAL"          # 校准中（Calibration）
    OFF = "OFF"          # 逆变输出关闭（Off）
    OVER = "OVER"        # 过载（Overload）
    TRIM = "TRIM"        # 降压稳压（SmartTrim）
    BOOST = "BOOST"      # 升压稳压（SmartBoost）
    FSD = "FSD"          # 强制关机进行中（Forced Shutdown）
    ALARM = "ALARM"      # 设备告警（Active Alarm）
    TEST = "TEST"        # 自检中（Self-Test）
    WAIT = "WAIT"        # 等待市电/初始化（Waiting）
    DATA_STALE = "DATA-STALE"  # 数据过期标志


KNOWN_NUT_STATUS_FLAGS: frozenset[str] = frozenset(flag.value for flag in NutStatusFlag)


class UpsSummaryStatus(str, Enum):
    """统一后的 UPS 摘要运行状态。"""

    ONLINE = "online"
    CHARGING = "charging"
    ON_BATTERY = "on_battery"
    WARNING = "warning"
    ALARM = "alarm"
    CRITICAL = "critical"
    FSD = "fsd"
    STALE = "stale"
    LOST = "lost"
    UNKNOWN = "unknown"


class UpsConnectionState(str, Enum):
    """UPS 接入链路状态。"""

    CONNECTED = "connected"
    STALE = "stale"
    LOST = "lost"
    PENDING = "pending"


class PowerSourceKind(str, Enum):
    """UPS 当前供电来源归类。"""

    MAINS = "mains"
    BATTERY = "battery"
    BYPASS = "bypass"
    OFF = "off"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ParsedUpsStatus:
    """解析 NUT ups.status 后的不可变结构化结果。"""

    raw_status: str
    flags: tuple[str, ...]
    unknown_flags: tuple[str, ...]
    summary_status: str
    power_source: str
    is_on_line: bool
    is_on_battery: bool
    is_low_battery: bool
    is_high_battery: bool
    is_replace_battery: bool
    is_charging: bool
    is_discharging: bool
    is_bypass: bool
    is_calibrating: bool
    is_off: bool
    is_overload: bool
    is_trim: bool
    is_boost: bool
    is_fsd: bool
    is_alarm: bool
    is_stale: bool

    def to_payload(self) -> dict[str, object]:
        """转换为纯 JSON 安全字典。"""
        return {
            "raw_status": self.raw_status,
            "flags": list(self.flags),
            "unknown_flags": list(self.unknown_flags),
            "summary_status": self.summary_status,
            "power_source": self.power_source,
            "is_on_line": self.is_on_line,
            "is_on_battery": self.is_on_battery,
            "is_low_battery": self.is_low_battery,
            "is_high_battery": self.is_high_battery,
            "is_replace_battery": self.is_replace_battery,
            "is_charging": self.is_charging,
            "is_discharging": self.is_discharging,
            "is_bypass": self.is_bypass,
            "is_calibrating": self.is_calibrating,
            "is_off": self.is_off,
            "is_overload": self.is_overload,
            "is_trim": self.is_trim,
            "is_boost": self.is_boost,
            "is_fsd": self.is_fsd,
            "is_alarm": self.is_alarm,
            "is_stale": self.is_stale,
        }


__all__ = [
    "KNOWN_NUT_STATUS_FLAGS",
    "NutStatusFlag",
    "ParsedUpsStatus",
    "PowerSourceKind",
    "UpsConnectionState",
    "UpsSummaryStatus",
]
