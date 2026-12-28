"""UPS 连接凭据跨插件委托测试：来源校验、调用方鉴权、回执一致性与临时副本清理。"""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from src.plugin_sdk import PluginService, SecretDelegationAcceptance, SecretDelegationLease
from src.plugin_sdk.data import CreateRecord
from src.plugin_sdk.runtime import bind_context, get_context
from src.plugin_sdk.testing.fake_host import FakeHost
from src.tests.plugin_modules import load_plugin_module

core = load_plugin_module("ups-core", "services/secret_service")
config = load_plugin_module("ups-driver-nut", "config_generator")
contracts = load_plugin_module("ups-driver-nut", "contracts")

DRIVER = "ups-driver-nut"
SOURCE_KEY = "conn_" + "a" * 24
SOURCE_REF = f"plugin-secret://ups-core/ups_conn/{SOURCE_KEY}"
TARGET_KEY = "b" * 32
TOKEN = "opaque-delegation-token"


def core_connection(ctx, *, reference=SOURCE_REF, kind="nut", enabled=True, device_enabled=True):
    """创建带凭据引用的 UPS 设备与连接记录，并桩化 Hook 提供方可用。

    Args:
        ctx: 插件请求上下文。
        reference: 连接记录上的凭据引用串。
        kind: 驱动类型。
        enabled: 连接是否启用。
        device_enabled: 设备是否启用。

    Returns:
        二元组 `(ups_id, connection_record)`。
    """
    device = ctx.data.repository("UpsDevice").create(CreateRecord({"name": "Secret UPS", "enabled": device_enabled}), idempotency_key="secret-ups")
    connection = ctx.data.repository("UpsConnection").create(CreateRecord({"ups_id": str(device.key.id), "driver_kind": kind, "enabled": enabled, "secret_ref": reference}), idempotency_key="secret-connection")
    ctx.plugins.list_hook_providers = lambda _hook: (DRIVER,)
    ctx.plugins.trigger_hook = lambda target, hook: {"kind": "nut", "display_name": "NUT", "supported_transports": ["network"]}
    return str(device.key.id), connection


def acceptance(**changes):
    """构造合法的凭据委托接受回执，可按需覆盖单个字段。

    Args:
        **changes: 需要覆盖的默认回执字段。

    Returns:
        SecretDelegationAcceptance 实例。
    """
    values = {"plugin_id": DRIVER, "namespace": "ups_runtime", "key": TARGET_KEY, "secret_ref": f"plugin-secret://{DRIVER}/ups_runtime/{TARGET_KEY}", "key_version": 1, "masked_value": "***", "metadata": {}, "expires_at": datetime.now(timezone.utc), "revoked": False}
    values.update(changes)
    return SecretDelegationAcceptance(**values)


def driver_target(uid=None, reference=SOURCE_REF):
    """构造指向指定凭据引用的 SNMP 驱动目标。

    Args:
        uid: 设备 ID，缺省时随机生成。
        reference: 凭据引用串。

    Returns:
        DriverTarget 实例。
    """
    return contracts.DriverTarget(ups_id=uid or str(uuid4()), access_mode="network", driver="snmp-ups", port="192.168.20.8", secret_ref=reference)


def stub_driver_api(monkeypatch, ctx, delegation=None):
    """桩化驱动的跨插件 call_api，返回可记录的委托响应。

    Args:
        monkeypatch: pytest 补丁夹具。
        ctx: 插件请求上下文。
        delegation: 自定义委托响应，缺省使用合法响应。

    Returns:
        用于断言调用参数的列表。
    """
    response = delegation or {"token": TOKEN, "target_namespace": "ups_runtime", "target_key": TARGET_KEY, "purpose": "ups_connection"}
    calls = []
    monkeypatch.setattr(type(ctx.plugins), "call_api", lambda _self, target, api, payload: calls.append((target, api, payload)) or response)
    return calls


@pytest.mark.parametrize("key", [SOURCE_KEY, "conn_" + "c" * 16 + "_" + "d" * 8])
def test_core_delegates_actual_connection_only_to_calling_driver_for_120_seconds(ups_host, monkeypatch, key):
    """校验核心侧只把真实连接凭据委托给调用驱动，租期 120 秒且源凭据保留。"""
    host, ctx = ups_host
    uid, connection = core_connection(ctx, reference=f"plugin-secret://ups-core/ups_conn/{key}")
    ctx.secrets.store("ups_conn", key, '{"community":"private-community"}')
    monkeypatch.setattr(core.time, "time", lambda: 1700000000)
    calls = []

    def issue(service, **kwargs):
        """桩函数：签发委托租约并记录签发参数。

        Args:
            service: 发起签发的 PluginService。
            **kwargs: 签发参数。

        Returns:
            委托租约对象。
        """
        assert service.plugin_id == "ups-core"
        calls.append(kwargs)
        return SecretDelegationLease(TOKEN, "ups-core", kwargs["target_plugin_id"], kwargs["target_namespace"], kwargs["target_key"], kwargs["purpose"], kwargs["expires_at"])

    monkeypatch.setattr(PluginService, "host_issue_secret_delegation", issue)
    result = core.delegate_connection_secret(ctx, {"ups_id": uid}, DRIVER)
    assert calls == [{"target_plugin_id": DRIVER, "source_namespace": "ups_conn", "source_key": key, "target_namespace": "ups_runtime", "target_key": result["target_key"], "purpose": "ups_connection", "expires_at": 1700000120, "retain_source": True}]
    assert len(result["target_key"]) == 32
    assert "private-community" not in repr(result)
    assert host.gateway.secrets[("ups_conn", key)] == '{"community":"private-community"}'
    assert ctx.data.repository("UpsConnection").get(key=connection.key).fields["secret_ref"].endswith(key)


@pytest.mark.parametrize("caller,kind,enabled,device_enabled", [("unrelated-plugin", "nut", True, True), (DRIVER, "other-driver", True, True), (DRIVER, "nut", False, True), (DRIVER, "nut", True, False)])
def test_core_rejects_non_driver_mismatched_or_disabled_connection(ups_host, monkeypatch, caller, kind, enabled, device_enabled):
    """校验非驱动调用方、驱动类型不匹配或连接/设备被禁用时拒绝委托。"""
    host, ctx = ups_host
    uid, _ = core_connection(ctx, kind=kind, enabled=enabled, device_enabled=device_enabled)
    monkeypatch.setattr(PluginService, "host_issue_secret_delegation", lambda *_a, **_kw: pytest.fail("unauthorized credential delegated"))
    with pytest.raises(PermissionError):
        core.delegate_connection_secret(ctx, {"ups_id": uid}, caller)


@pytest.mark.parametrize("reference", ["plugin-secret://other/ups_conn/" + SOURCE_KEY, "plugin-secret://ups-core/other/" + SOURCE_KEY, "plugin-secret://ups-core/ups_conn/policy_hmac", "plugin-secret://ups-core/ups_conn/conn_../../private", "plugin-secret://ups-core/ups_conn/", "plain-password"])
def test_core_rejects_forged_source_reference(ups_host, monkeypatch, reference):
    """校验伪造、跨命名空间、路径穿越、空键与明文口令等来源引用一律拒绝。"""
    host, ctx = ups_host
    uid, _ = core_connection(ctx, reference=reference)
    monkeypatch.setattr(PluginService, "host_issue_secret_delegation", lambda *_a, **_kw: pytest.fail("forged source delegated"))
    with pytest.raises(ValueError):
        core.delegate_connection_secret(ctx, {"ups_id": uid}, DRIVER)


def test_core_caller_cannot_supply_source_or_target_identity(ups_host, monkeypatch):
    """校验调用方无法通过额外字段指定来源键或目标身份。"""
    host, ctx = ups_host
    uid, _ = core_connection(ctx)
    monkeypatch.setattr(PluginService, "host_issue_secret_delegation", lambda *_a, **_kw: pytest.fail("forged payload delegated"))
    for extra in ({"source_key": "policy_hmac"}, {"target_plugin_id": "other"}, {"caller_plugin_id": DRIVER}):
        with pytest.raises(ValueError):
            core.delegate_connection_secret(ctx, {"ups_id": uid, **extra}, DRIVER)


def test_driver_uses_public_delegation_then_deletes_temporary_secret(ups_host, monkeypatch):
    """校验驱动经公开委托接口取回凭据、解析后立即删除临时副本，源凭据不受影响。"""
    host, core_ctx = ups_host
    uid, connection = core_connection(core_ctx)
    raw_secret = '{"community":"private-community","auth_password":"snmp-auth-secret"}'
    core_ctx.secrets.store("ups_conn", SOURCE_KEY, raw_secret)
    driver = FakeHost(plugin_id=DRIVER)
    driver.grant("*")
    driver_ctx = driver.context()
    issued, accepted = [], []

    def issue(service, **kwargs):
        """桩函数：以 ups-core 身份签发委托租约并记录参数。

        Args:
            service: 发起签发的 PluginService。
            **kwargs: 签发参数。

        Returns:
            委托租约对象。
        """
        assert service.plugin_id == "ups-core"
        assert get_context().plugin_id == "ups-core"
        issued.append(kwargs)
        return SecretDelegationLease(TOKEN, "ups-core", DRIVER, "ups_runtime", kwargs["target_key"], "ups_connection", kwargs["expires_at"])

    def api(_self, target, name, payload):
        """桩函数：校验跨插件 API 目标与接口名后转交核心侧委托逻辑。

        Args:
            _self: 被调用的插件命名空间对象。
            target: 目标插件标识。
            name: 接口名。
            payload: 请求载荷。

        Returns:
            核心侧委托结果。
        """
        assert (target, name, payload) == ("ups-core", "ups.driver.delegate_secret", {"ups_id": uid})
        with bind_context(core_ctx):
            return core.delegate_connection_secret(core_ctx, payload, DRIVER)

    def accept(service, token, **kwargs):
        """桩函数：以驱动身份接受委托，写入临时凭据并返回接受回执。

        Args:
            service: 接受委托的 PluginService。
            token: 委托令牌。
            **kwargs: 期望的目标命名空间、目标键与用途。

        Returns:
            委托接受回执对象。
        """
        assert service.plugin_id == DRIVER
        assert get_context().plugin_id == DRIVER
        accepted.append((token, kwargs))
        namespace, key = kwargs["expected_target_namespace"], kwargs["expected_target_key"]
        driver_ctx.secrets.store(namespace, key, host.gateway.secrets[("ups_conn", SOURCE_KEY)])
        return acceptance(key=key, secret_ref=f"plugin-secret://{DRIVER}/{namespace}/{key}")

    monkeypatch.setattr(PluginService, "host_issue_secret_delegation", issue)
    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", accept)
    monkeypatch.setattr(type(driver_ctx.plugins), "call_api", api)
    with bind_context(driver_ctx):
        result = config.resolve_target_secrets(driver_ctx, driver_target(uid))
    assert result.community == "private-community"
    assert result.auth_password == "snmp-auth-secret"
    assert result.community != TOKEN
    assert "private-community" not in repr(result)
    assert accepted == [(TOKEN, {"expected_target_namespace": "ups_runtime", "expected_target_key": issued[0]["target_key"], "expected_purpose": "ups_connection"})]
    assert driver.gateway.secrets == {}
    assert host.gateway.secrets[("ups_conn", SOURCE_KEY)] == raw_secret
    assert TOKEN not in repr(core_ctx.data.repository("UpsConnection").get(key=connection.key))
    assert not driver.gateway.declared_v3_models


@pytest.mark.parametrize("raw", ['{"community":"bad\\nsecret"}', '{"unexpected":"value"}', "null"])
def test_driver_deletes_delegated_copy_even_when_payload_is_invalid(monkeypatch, raw):
    """校验委托副本载荷非法时依然被清理，不留残留凭据。"""
    host = FakeHost(plugin_id=DRIVER)
    host.grant("*")
    ctx = host.context()
    stub_driver_api(monkeypatch, ctx)

    def accept(_service, _token, **_kwargs):
        """桩函数：接受委托并写入给定的原始载荷。

        Args:
            _service: 被调用的 PluginService。
            _token: 委托令牌。
            **_kwargs: 忽略的期望参数。

        Returns:
            默认的委托接受回执。
        """
        ctx.secrets.store("ups_runtime", TARGET_KEY, raw)
        return acceptance()

    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", accept)
    with pytest.raises(ValueError):
        config.resolve_target_secrets(ctx, driver_target())
    assert not host.gateway.secrets


def test_driver_cleans_accepted_copy_when_secret_read_fails(monkeypatch):
    """校验凭据后端读取失败时仍清理已接受的临时副本。"""
    host = FakeHost(plugin_id=DRIVER)
    host.grant("*")
    ctx = host.context()
    stub_driver_api(monkeypatch, ctx)

    def accept(_service, _token, **_kwargs):
        """桩函数：接受委托并写入临时凭据。

        Args:
            _service: 被调用的 PluginService。
            _token: 委托令牌。
            **_kwargs: 忽略的期望参数。

        Returns:
            默认的委托接受回执。
        """
        ctx.secrets.store("ups_runtime", TARGET_KEY, "temporary-secret")
        return acceptance()

    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", accept)
    monkeypatch.setattr(type(ctx.secrets), "resolve", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("secret backend unavailable")))
    with pytest.raises(RuntimeError, match="secret backend unavailable"):
        config.resolve_target_secrets(ctx, driver_target())
    assert not host.gateway.secrets


@pytest.mark.parametrize("owner", ["other-plugin", "ups-core-other", "ups-driver-nut-other"])
def test_driver_rejects_other_owners_before_any_secret_access(monkeypatch, owner):
    """校验凭据不属于核心或本驱动时，在任何凭据访问之前就拒绝。"""
    host = FakeHost(plugin_id=DRIVER)
    host.grant("*")
    ctx = host.context()
    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", lambda *_a, **_kw: pytest.fail("foreign credential accepted"))
    calls = stub_driver_api(monkeypatch, ctx)
    with pytest.raises(ValueError):
        config.resolve_target_secrets(ctx, driver_target(reference=f"plugin-secret://{owner}/ups_conn/{SOURCE_KEY}"))
    assert calls == []
    assert not host.gateway.secrets


@pytest.mark.parametrize("changes", [{"plugin_id": "other-plugin"}, {"namespace": "other_namespace"}, {"key": "other_key"}, {"secret_ref": "plugin-secret://other-plugin/ups_runtime/" + TARGET_KEY}, {"revoked": True}])
def test_driver_rejects_mismatched_acceptance_before_read_or_delete(monkeypatch, changes):
    """校验接受回执与期望的插件、命名空间、键或引用不匹配时不读也不删凭据。"""
    host = FakeHost(plugin_id=DRIVER)
    host.grant("*")
    ctx = host.context()
    stub_driver_api(monkeypatch, ctx)
    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", lambda *_a, **_kw: acceptance(**changes))
    with pytest.raises(ValueError, match="回执"):
        config.resolve_target_secrets(ctx, driver_target())
    assert not any(call[0] in {"secrets.resolve", "secrets.delete"} for call in host.gateway.calls)


@pytest.mark.parametrize("changes", [{"purpose": "different"}, {"target_namespace": "private"}, {"target_key": "../../private"}, {"token": ""}])
def test_driver_rejects_malformed_delegation_before_acceptance(monkeypatch, changes):
    """校验用途、目标命名空间、目标键或令牌非法时，在接受回执前即拒绝。"""
    host = FakeHost(plugin_id=DRIVER)
    host.grant("*")
    ctx = host.context()
    stub_driver_api(monkeypatch, ctx, {"token": TOKEN, "target_namespace": "ups_runtime", "target_key": TARGET_KEY, "purpose": "ups_connection", **changes})
    monkeypatch.setattr(PluginService, "host_accept_secret_delegation", lambda *_a, **_kw: pytest.fail("malformed delegation accepted"))
    with pytest.raises(ValueError):
        config.resolve_target_secrets(ctx, driver_target())
