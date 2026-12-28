"""UPS Core 跨插件契约导出包（不触发 backend/__init__.py 副作用）。"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types

_CORE_DIR = Path(__file__).resolve().parents[1]
_BACKEND_CONTRACTS_DIR = _CORE_DIR / "backend" / "contracts"


def _load_contracts_submodule(name: str):
    """按文件路径直接加载 backend/contracts 下的契约子模块。

    绕开常规包导入链，避免触发 backend/__init__.py 的插件注册副作用。

    Args:
        name: 契约模块名，不含 .py 后缀。

    Returns:
        已执行完毕并缓存到 sys.modules 的模块对象。
    """
    pkg_name = "_ups_core_contracts"
    if pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(_BACKEND_CONTRACTS_DIR)]
        sys.modules[pkg_name] = pkg
    full_name = f"{pkg_name}.{name}"
    if full_name in sys.modules:
        return sys.modules[full_name]
    spec = importlib.util.spec_from_file_location(full_name, _BACKEND_CONTRACTS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = mod
    spec.loader.exec_module(mod)
    return mod


_status = _load_contracts_submodule("status")
_driver_port = _load_contracts_submodule("driver_port")
_vendor_port = _load_contracts_submodule("vendor_port")

KNOWN_NUT_STATUS_FLAGS = _status.KNOWN_NUT_STATUS_FLAGS
NutStatusFlag = _status.NutStatusFlag
ParsedUpsStatus = _status.ParsedUpsStatus
PowerSourceKind = _status.PowerSourceKind
UpsConnectionState = _status.UpsConnectionState
UpsSummaryStatus = _status.UpsSummaryStatus

ALLOWED_ACCESS_MODES = _driver_port.ALLOWED_ACCESS_MODES
ALLOWED_DRIVER_FEATURES = _driver_port.ALLOWED_DRIVER_FEATURES
DiscoveredUpsDevice = _driver_port.DiscoveredUpsDevice
DriverApplyConfigResult = _driver_port.DriverApplyConfigResult
DriverCapability = _driver_port.DriverCapability
DriverCapabilityReport = _driver_port.DriverCapabilityReport
DriverDiscoverRequest = _driver_port.DriverDiscoverRequest
DriverDiscoverResult = _driver_port.DriverDiscoverResult
DriverInstcmdRequest = _driver_port.DriverInstcmdRequest
DriverInstcmdResult = _driver_port.DriverInstcmdResult
DriverPort = _driver_port.DriverPort
DriverTarget = _driver_port.DriverTarget
UpsTelemetrySnapshot = _driver_port.UpsTelemetrySnapshot

VendorDriverTemplate = _vendor_port.VendorDriverTemplate
VendorIdentity = _vendor_port.VendorIdentity
VendorMatchResult = _vendor_port.VendorMatchResult
VendorMatchRule = _vendor_port.VendorMatchRule
VendorProfilePort = _vendor_port.VendorProfilePort
VendorProfileSpec = _vendor_port.VendorProfileSpec
VendorStatusMapping = _vendor_port.VendorStatusMapping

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
