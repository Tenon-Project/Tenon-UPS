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
    """校验清单声明了分组、四项权限、全部 16 个模型及缓存与安全矩阵条目。"""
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
    """校验契约 DTO 均为冻结 dataclass，且 SDK 重导出的就是同一批类对象。"""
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
    """校验运行时 Protocol 检查能让符合签名的驱动与厂商实现被识别为对应 Port。"""

    class DummyDriver:
        """实现 DriverPort 全部方法的最小驱动桩。"""

        def capabilities(self) -> DriverCapability:
            """返回驱动自身的能力声明。

            Returns:
                kind 为 nut 的能力对象。
            """
            return DriverCapability("nut", "NUT", ("host", "node", "network"))

        def discover(self, request: DriverDiscoverRequest) -> DriverDiscoverResult:
            """返回空设备发现结果。

            Args:
                request: 发现请求，测试不使用其内容。

            Returns:
                成功但设备列表为空的结果。
            """
            return DriverDiscoverResult(True, "nut", ())

        def apply_config(self, target: DriverTarget, *, remove: bool = False) -> DriverApplyConfigResult:
            """应用驱动配置。

            Args:
                target: 驱动目标。
                remove: 是否移除配置，测试忽略。

            Returns:
                应用成功的结果对象。
            """
            _ = remove
            return DriverApplyConfigResult(True, target.ups_id, "nut")

        def snapshot(self, target: DriverTarget) -> UpsTelemetrySnapshot:
            """采集一次遥测快照。

            Args:
                target: 驱动目标。

            Returns:
                状态为 OL 的固定快照。
            """
            return UpsTelemetrySnapshot(target.ups_id, "nut", "2026-12-01T12:00:00+00:00", "OL")

        def probe_capabilities(self, target: DriverTarget) -> DriverCapabilityReport:
            """探测目标设备实际支持的能力。

            Args:
                target: 驱动目标。

            Returns:
                仅含目标标识的能力报告。
            """
            return DriverCapabilityReport(target.ups_id, "nut")

        def instcmd(self, target: DriverTarget, request: DriverInstcmdRequest) -> DriverInstcmdResult:
            """执行一次 instcmd 命令。

            Args:
                target: 驱动目标。
                request: 命令请求。

            Returns:
                执行成功的结果对象。
            """
            return DriverInstcmdResult(True, target.ups_id, request.command)

    class DummyVendor:
        """实现 VendorProfilePort 的最小厂商画像桩。"""

        def profile(self) -> VendorProfileSpec:
            """返回 APC 厂商画像规格。

            Returns:
                vendor_id 为 apc 的画像规格。
            """
            return VendorProfileSpec("apc", "ups-vendor-apc", "APC", "APC", VendorMatchRule())

        def match(self, identity: VendorIdentity) -> VendorMatchResult:
            """对给定设备身份返回未匹配结果。

            Args:
                identity: 设备身份信息。

            Returns:
                matched 为 False 的匹配结果。
            """
            return VendorMatchResult(matched=False)

    assert isinstance(DummyDriver(), DriverPort)
    assert isinstance(DummyVendor(), VendorProfilePort)


def test_all_database_models_compile_with_manifest_v2() -> None:
    """校验清单 v2 数据契约能编译出全部预期模型与缓存命名空间。"""
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    contract = normalize_api_v2_data_contract(manifest)
    assert {m.name for m in contract.plugin_models} == EXPECTED_MODELS
    assert {c.name for c in contract.cache_namespaces} == {"ups_live_state", "ups_discovery_results"}
