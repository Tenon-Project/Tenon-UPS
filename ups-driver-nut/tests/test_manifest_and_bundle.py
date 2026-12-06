"""ups-driver-nut Manifest、node_bundle 一致性及双端沙箱扫描测试。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.core.node_bundle import NodePluginBundleService
from src.apps.plugin.core.sandbox import PluginSandbox
from src.apps.plugin.core.strict_sandbox import validate_plugin_directory
from src.plugin_sdk.hook_registry import HookRegistry

from ups_driver_nut_test_support import NODE_ROOT, PLUGIN_DIR, REPO_ROOT, load_nut_manifest, load_nut_module

OWNED_BACKEND_FILES = (
    "__init__.py",
    "config_generator.py",
    "contracts.py",
    "driver_service.py",
    "hooks.py",
    "host_runtime.py",
    "nut_transport.py",
    "plugin_app.py",
    "routes.py",
    "scanner_parser.py",
)


def test_plugin_yaml_and_node_bundle_parity() -> None:
    manifest = load_nut_manifest()
    node_manifest = json.loads((PLUGIN_DIR / "node" / "plugin.json").read_text(encoding="utf-8"))

    assert manifest["id"] == "ups-driver-nut"
    assert manifest["group"] == "ups"
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert manifest["test_placement"] == "plugin_only"
    assert manifest["provides_driver_kinds"] == ["nut"]
    assert manifest["dependencies"] == [{"id": "ups-core", "version": ">=1.0.0"}]

    # 10 秒周期轮询任务声明
    jobs = HookRegistry.merge_with_yaml(HookRegistry.collect(load_nut_module("hooks")), manifest)["scheduler_jobs"]
    assert len(jobs) == 1
    assert jobs[0]["task_type"] == "ups_driver_nut.poll_all"
    assert jobs[0]["schedule"]["interval_seconds"] == 10

    # plugin.yaml 与 node/plugin.json 强一致校验
    bundle = manifest["node_bundle"]
    assert bundle["path"] == "node"
    assert node_manifest["id"] == manifest["id"]
    assert node_manifest["version"] == manifest["version"]
    assert node_manifest["permissions"] == bundle["permissions"]
    assert node_manifest["runtime_capabilities"] == bundle["runtime_capabilities"]

    svc = NodePluginBundleService(
        repository_root=REPO_ROOT,
        upload_bytes=lambda *_args: True,
        presign=lambda *_args: "https://example.invalid/ups-driver-nut.tar.gz",
    )
    published = svc.publish("ups-driver-nut", manifest, plugin_root=PLUGIN_DIR)
    assert published is not None
    assert published["version"] == "1.0.0"
    assert len(str(published["sha256"])) == 64


def test_api_v2_data_contract_and_hook_registry_merge() -> None:
    manifest = load_nut_manifest()
    loaded_manifest = PluginLoader().load_manifest(str(PLUGIN_DIR))
    assert loaded_manifest["id"] == "ups-driver-nut"

    perms = {
        str(item["permission"]) if isinstance(item, dict) else str(item)
        for item in (manifest.get("permissions") or [])
    }
    assert "plugin.api:ups-core.ups.driver.report_discovery" in perms
    assert "plugin.api:ups-core.ups.driver.report_capabilities" in perms
    assert "plugin.api:ups-core.ups.vendor.match" in perms

    contract = normalize_api_v2_data_contract(manifest)
    assert contract is not None

    hooks_mod = load_nut_module("hooks")
    defs = HookRegistry.collect(hooks_mod)
    merged = HookRegistry.merge_with_yaml(defs, manifest)

    node_actions = {item["name"]: item for item in merged.get("node_actions") or ()}
    node_json = json.loads((PLUGIN_DIR / "node" / "plugin.json").read_text(encoding="utf-8"))
    node_json_actions = {item["name"]: item for item in node_json.get("node_actions") or ()}

    expected_actions = {
        "deploy_runtime",
        "discover",
        "apply_config",
        "snapshot",
        "instcmd",
        "apply_policy",
        "probe_capabilities",
        "cancel_protection",
        "protection_action",
        "wake_node",
        "state_changed",
        "output",
        "snapshot_report",
        "capabilities_report",
        "discover_report",
        "offline_execution_report",
    }
    assert set(node_actions.keys()) == expected_actions
    assert set(node_json_actions.keys()) == expected_actions
    for action_name in expected_actions:
        p_act = node_actions[action_name]
        n_act = node_json_actions[action_name]
        assert p_act["direction"] == n_act["direction"]
        assert p_act["needs_signature"] is True and n_act["needs_signature"] is True
        assert p_act.get("protocol_version", 1) == n_act.get("protocol_version", 1)
        assert p_act.get("channel") == n_act.get("channel")
        if p_act["direction"] == "panel_to_node":
            assert p_act.get("timeout_seconds") == n_act.get("timeout_seconds")
            assert n_act.get("critical") is True
            assert str(n_act.get("handler") or "").startswith("handle_")
        else:
            assert callable(p_act["handler"])

    assert node_actions["deploy_runtime"]["direction"] == "panel_to_node"
    assert node_actions["probe_capabilities"]["direction"] == "panel_to_node"
    assert node_actions["snapshot_report"]["direction"] == "node_to_panel"
    assert node_actions["capabilities_report"]["direction"] == "node_to_panel"
    assert node_actions["discover_report"]["direction"] == "node_to_panel"

    plugin_hooks = {item["name"] for item in merged.get("plugin_hooks") or ()}
    assert {
        "ups.driver.capabilities",
        "ups.driver.discover",
        "ups.driver.apply_config",
        "ups.driver.snapshot",
        "ups.driver.probe_capabilities",
        "ups.driver.instcmd",
    }.issubset(plugin_hooks)


def test_owned_backend_modules_pass_static_and_strict_sandbox() -> None:
    manifest = load_nut_manifest()
    sandbox = PluginSandbox()
    permissions = [
        str(item["permission"]) if isinstance(item, dict) else str(item)
        for item in (manifest.get("permissions") or [])
    ]
    plugin_warnings = sandbox.validate_plugin_code(str(PLUGIN_DIR), permissions=permissions)
    assert not plugin_warnings, f"PluginSandbox 告警: {plugin_warnings}"

    report = validate_plugin_directory(str(PLUGIN_DIR))
    blocking_issues = [item for item in report.issues if item.severity in {"error", "critical"}]
    assert not blocking_issues, f"StrictSandbox 违规: {blocking_issues}"

    for filename in OWNED_BACKEND_FILES:
        file_path = PLUGIN_DIR / "backend" / filename
        source = file_path.read_text(encoding="utf-8")
        assert "import socket" not in source
        assert "import ssl" not in source
        assert "import subprocess" not in source


def test_node_bundle_handler_passes_node_plugin_sandbox() -> None:
    if str(NODE_ROOT) not in sys.path:
        sys.path.insert(0, str(NODE_ROOT))
    from utils.plugin_manager import NodePluginSandbox

    handler_source = (PLUGIN_DIR / "node" / "handler.py").read_text(encoding="utf-8")
    NodePluginSandbox().validate_plugin_source(
        handler_source,
        label="ups-driver-nut/node/handler.py",
    )
