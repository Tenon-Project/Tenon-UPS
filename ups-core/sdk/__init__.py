"""UPS Core 面向同组配套插件（驱动 / 厂商插件）的轻量 SDK 门面。"""
from __future__ import annotations

from pathlib import Path
import sys

_PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from contracts import (  # noqa: E402, F401
    ALLOWED_ACCESS_MODES,
    ALLOWED_DRIVER_FEATURES,
    DiscoveredUpsDevice,
    DriverApplyConfigResult,
    DriverCapability,
    DriverCapabilityReport,
    DriverDiscoverRequest,
    DriverDiscoverResult,
    DriverInstcmdRequest,
    DriverInstcmdResult,
    DriverPort,
    DriverTarget,
    KNOWN_NUT_STATUS_FLAGS,
    NutStatusFlag,
    ParsedUpsStatus,
    PowerSourceKind,
    UpsConnectionState,
    UpsSummaryStatus,
    UpsTelemetrySnapshot,
    VendorDriverTemplate,
    VendorIdentity,
    VendorMatchResult,
    VendorMatchRule,
    VendorProfilePort,
    VendorProfileSpec,
    VendorStatusMapping,
)

__all__ = [
    "ALLOWED_ACCESS_MODES",
    "ALLOWED_DRIVER_FEATURES",
    "DiscoveredUpsDevice",
    "DriverApplyConfigResult",
    "DriverCapability",
    "DriverCapabilityReport",
    "DriverDiscoverRequest",
    "DriverDiscoverResult",
    "DriverInstcmdRequest",
    "DriverInstcmdResult",
    "DriverPort",
    "DriverTarget",
    "KNOWN_NUT_STATUS_FLAGS",
    "NutStatusFlag",
    "ParsedUpsStatus",
    "PowerSourceKind",
    "UpsConnectionState",
    "UpsSummaryStatus",
    "UpsTelemetrySnapshot",
    "VendorDriverTemplate",
    "VendorIdentity",
    "VendorMatchResult",
    "VendorMatchRule",
    "VendorProfilePort",
    "VendorProfileSpec",
    "VendorStatusMapping",
]
