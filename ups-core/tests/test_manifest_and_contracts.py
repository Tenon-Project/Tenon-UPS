"""ups-core Manifest、数据模型与 DriverPort / VendorProfilePort 契约测试。"""
from __future__ import annotations

from dataclasses import is_dataclass
from pathlib import Path
import sys

import pytest
import yaml

PLUGIN_DIR = Path(__file__).resolve().parents[1]
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

from contracts import (  # noqa: E402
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
    VendorDriverTemplate,
    VendorIdentity,
    VendorMatchResult,
    VendorMatchRule,
    VendorProfilePort,
    VendorProfileSpec,
)
import sdk as ups_sdk  # noqa: E402


EXPECTED_MODELS = {
    "PolicySnapshotState",
    "UpsDevice",
    "UpsConnection",
    "UpsCapability",
    "UpsOutlet",
    "PowerFeed",
    "NodePowerRequirement",
    "ProtectionPolicy",
    "PolicyRule",
    "ProtectionRun",
    "ActionExecution",
    "UpsEvent",
    "TestRun",
    "TestSchedule",
    "BatteryRecord",
    "MaintenanceItem",
}


def test_manifest_declares_group_permissions_and_all_models() -> None:
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["id"] == "ups-core"
    version = next(item for item in manifest["settings"] if item["key"] == "policy_snapshot_version")
    assert version["ui"]["component"] == "hidden"
    assert manifest["group"] == "ups"
    assert manifest["api_version"] == 2
    assert manifest["test_placement"] == "plugin_only"

    perm_items = {item["permission"]: item for item in manifest["permission_items"]}
    assert set(perm_items.keys()) == {"view", "operate", "control", "policy"}
    assert perm_items["control"]["risk_level"] == "danger"

    models = {m["name"]: m for m in manifest["database_models"]}
    assert set(models.keys()) == EXPECTED_MODELS
    for name, spec in models.items():
        fields = spec["fields"]
        assert "version" in fields, f"{name} 缺少 CAS version 字段"
        assert "idempotency_key" in fields, f"{name} 缺少 idempotency_key 字段"

    assert manifest["message_categories"][0]["id"] == "alert"
    assert manifest["telemetry_write"][0]["stream"] == "ups_metrics"
    cache_ns = {item["name"]: item for item in manifest["cache_namespaces"]}
    assert set(cache_ns.keys()) == {"ups_live_state", "ups_discovery_results"}
    assert cache_ns["ups_discovery_results"]["default_ttl_seconds"] == 300
    assert cache_ns["ups_discovery_results"]["loss_tolerance"] == "acceptable"
    assert cache_ns["ups_discovery_results"]["recovery"] == "rebuild_on_demand"
    assert "ups_core.device_credential_and_rbac_boundary" in {item["id"] for item in manifest["security_matrix"]}


def test_contract_dtos_are_frozen_and_sdk_reexports_match() -> None:
    for cls in (
        DriverCapability,
        DriverTarget,
        DriverDiscoverRequest,
        DriverDiscoverResult,
        DriverApplyConfigResult,
        UpsTelemetrySnapshot,
        DriverCapabilityReport,
        DriverInstcmdRequest,
        DriverInstcmdResult,
        VendorIdentity,
        VendorDriverTemplate,
        VendorMatchRule,
        VendorProfileSpec,
        VendorMatchResult,
    ):
        assert is_dataclass(cls)
        assert getattr(ups_sdk, cls.__name__) is cls

    cap = DriverCapability(
        kind="nut",
        display_name="NUT",
        supported_transports=("host", "node", "network"),
        features=frozenset({"discover", "snapshot", "instcmd"}),
    )
    with pytest.raises(Exception):
        cap.kind = "other"  # type: ignore[misc]


def test_driver_port_and_vendor_profile_port_protocol_runtime_check() -> None:
    class DummyDriver:
        def capabilities(self) -> DriverCapability:
            return DriverCapability("nut", "NUT", ("host", "node", "network"))

        def discover(self, request: DriverDiscoverRequest) -> DriverDiscoverResult:
            return DriverDiscoverResult(True, "nut", ())

        def apply_config(self, target: DriverTarget, *, remove: bool = False) -> DriverApplyConfigResult:
            _ = remove
            return DriverApplyConfigResult(True, target.ups_id, "nut")

        def snapshot(self, target: DriverTarget) -> UpsTelemetrySnapshot:
            return UpsTelemetrySnapshot(target.ups_id, "nut", "2026-12-01T12:00:00+00:00", "OL")

        def probe_capabilities(self, target: DriverTarget) -> DriverCapabilityReport:
            return DriverCapabilityReport(target.ups_id, "nut")

        def instcmd(self, target: DriverTarget, request: DriverInstcmdRequest) -> DriverInstcmdResult:
            return DriverInstcmdResult(True, target.ups_id, request.command)

    class DummyVendor:
        def profile(self) -> VendorProfileSpec:
            return VendorProfileSpec("apc", "ups-vendor-apc", "APC", "APC", VendorMatchRule())

        def match(self, identity: VendorIdentity) -> VendorMatchResult:
            return VendorMatchResult(matched=False)

    assert isinstance(DummyDriver(), DriverPort)
    assert isinstance(DummyVendor(), VendorProfilePort)


def test_all_database_models_compile_with_manifest_v2() -> None:
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    contract = normalize_api_v2_data_contract(manifest)
    assert {m.name for m in contract.plugin_models} == EXPECTED_MODELS
    assert {c.name for c in contract.cache_namespaces} == {"ups_live_state", "ups_discovery_results"}
