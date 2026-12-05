"""Public smoke tests for Azure Key Vault access."""

from __future__ import annotations

import pytest

from azkv import (
    STAGES,
    authorize_operation,
    check_access,
    check_network,
    decide,
    parse_vault,
    profile,
    resolve_key_version,
    run_access,
)

PRINCIPAL = "obj-1"
KEY = "k1"


def policy(object_id=PRINCIPAL, keys=("get",), secrets=()):
    return {"object_id": object_id, "permissions": {"keys": list(keys), "secrets": list(secrets)}}


def key(name=KEY, version="v1", enabled=True, created=100, deleted=False):
    return {
        "name": name,
        "version": version,
        "enabled": enabled,
        "created": created,
        "deleted": deleted,
    }


def vault(policies=None, keys=None, action="Deny", rules=("10.0.0.0/8",), bypass=()):
    return {
        "name": "kv-prod",
        "access_model": "policy",
        "network": {"default_action": action, "ip_rules": list(rules), "bypass": list(bypass)},
        "access_policies": list(policies if policies is not None else [policy()]),
        "keys": list(keys if keys is not None else [key()]),
    }


def request(operation="get", key_name=KEY, version=None, ip="10.1.2.3", via=False):
    return {
        "principal": PRINCIPAL,
        "operation": operation,
        "key": key_name,
        "version": version,
        "source_ip": ip,
        "via_azure_service": via,
    }


def test_profile_and_vault_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["models"] == ["policy"]
    assert front["max_keys"] == 4 and "encrypt" in front["operations"]

    parsed = parse_vault(vault())
    assert parsed["state"] == "vault" and parsed["stages"] == ["vault"]
    assert parsed["network"]["default_action"] == "Deny"

    with pytest.raises(ValueError):
        parse_vault(vault(policies=[policy(), policy()]))
    with pytest.raises(ValueError):
        parse_vault(dict(vault(), access_model="legacy"))
    with pytest.raises(ValueError):
        parse_vault(vault(rules=("10.0.0.0/33",)))
    with pytest.raises(ValueError):
        parse_vault(vault(keys=[key(), key()]))
    with pytest.raises(ValueError):
        parse_vault(vault(keys=[key(version="v%d" % index) for index in range(5)]))
    with pytest.raises(ValueError):
        parse_vault(vault(policies=[policy(keys=("frobnicate",))]))


def test_network_rules_and_bypass():
    assert run_access(vault(), request(ip="10.1.2.3"))["decision"] == "Allow"
    assert run_access(vault(), request(ip="192.168.1.1"))["decision"] == "Deny"
    assert run_access(vault(), request(ip="192.168.1.1"))["reason"] == "network_denied"

    assert run_access(vault(action="Allow"), request(ip="192.168.1.1"))["decision"] == "Allow"

    open_vault = vault(bypass=("AzureServices",))
    assert run_access(open_vault, request(ip="192.168.1.1", via=True))["decision"] == "Allow"
    assert run_access(open_vault, request(ip="192.168.1.1", via=False))["decision"] == "Deny"

    boundary = vault(rules=("10.0.0.0/16",))
    assert run_access(boundary, request(ip="10.1.2.3"))["decision"] == "Deny"
    assert run_access(boundary, request(ip="10.0.9.9"))["decision"] == "Allow"


def test_access_policy_permissions():
    everything = vault(policies=[policy(keys=("all",))])
    assert run_access(everything, request(operation="encrypt"))["decision"] == "Allow"
    assert run_access(everything, request(operation="unwrapKey"))["decision"] == "Allow"

    secrets_only = vault(policies=[policy(keys=(), secrets=("secret_get",))])
    assert run_access(secrets_only, request(operation="encrypt"))["decision"] == "Deny"
    assert run_access(secrets_only, request(operation="get"))["decision"] == "Deny"

    other = vault(policies=[policy(object_id="obj-2")])
    assert run_access(other, request())["decision"] == "Deny"


def test_key_versions_and_state():
    versions = [key(version="v1", created=100), key(version="v2", enabled=False, created=200)]
    out = run_access(vault(keys=versions), request())
    assert out["decision"] == "Allow" and out["version"] == "v1"

    deleted = [key(version="v1", deleted=True, created=200), key(version="v2", created=100)]
    latest = run_access(vault(keys=deleted), request())
    assert latest["version"] == "v2" and latest["decision"] == "Allow"

    explicit = run_access(vault(keys=deleted), request(version="v1"))
    assert explicit["decision"] == "Deny" and explicit["reason"] == "key_unusable"

    disabled = vault(keys=[key(version="v1", enabled=False)])
    assert run_access(disabled, request(version="v1"))["decision"] == "Deny"

    missing = run_access(vault(), request(version="v9"))
    assert missing["decision"] == "Deny" and missing["reason"] == "key_missing"


def test_operation_mapping_and_refusals():
    get_only = vault(policies=[policy(keys=("get",))])
    assert run_access(get_only, request(operation="encrypt"))["decision"] == "Deny"
    assert run_access(get_only, request(operation="get"))["decision"] == "Allow"
    assert run_access(get_only, request(operation="wrapKey"))["reason"] == "policy_denied"

    assert run_access({"name": "kv"}, request())["stage"] == "vault"
    bad = run_access(vault(), {"principal": PRINCIPAL})
    assert bad["stage"] == "network" and bad["stages"] == list(STAGES[:2])
    assert bad["decision"] == "" and bad["decided_by"] == []

    parsed = parse_vault(vault())
    networked = check_network(parsed, request())
    accessed = check_access(networked)
    resolved = resolve_key_version(accessed)
    assert resolved["chosen"]["version"] == "v1"
    evaluated = authorize_operation(resolved)
    assert evaluated["permitted"] is True and evaluated["usable"] is True
    assert decide(evaluated)["decision"] == "Allow"