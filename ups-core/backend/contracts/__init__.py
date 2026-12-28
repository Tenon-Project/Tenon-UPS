"""Export package for ups-core cross-plugin contracts."""
from __future__ import annotations

from .driver_port import (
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
    UpsTelemetrySnapshot,
)
from .status import (
    KNOWN_NUT_STATUS_FLAGS,
    NutStatusFlag,
    ParsedUpsStatus,
    PowerSourceKind,
    UpsConnectionState,
    UpsSummaryStatus,
)
from .vendor_port import (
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
