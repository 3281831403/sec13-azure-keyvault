"""Azure Key Vault access: network rules, access policies and key versions."""

from __future__ import annotations

import re

ERROR = "invalid key vault access request"
STAGES = ("vault", "network", "policy", "key", "operation", "verdict")
MODELS = ("policy",)
OPERATIONS = {
    "get": "get",
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "wrapKey": "wrapKey",
    "unwrapKey": "unwrapKey",
}
ALL_KEY_OPS = ("get", "encrypt", "decrypt", "wrapKey", "unwrapKey")
SECRET_OPS = ("secret_get", "secret_set")
MAX_RULES = 4
MAX_POLICIES = 4
MAX_KEYS = 4
MAX_TEXT = 128


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(raw, limit, minimum=0):
    if not isinstance(raw, (list, tuple)) or not minimum <= len(raw) <= limit:
        raise ValueError(ERROR)
    return [_text(item, 64) for item in raw]


def _ipv4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        piece = int(part)
        if piece > 255:
            raise ValueError(ERROR)
        total = total * 256 + piece
    return total


def _cidr_contains(network, address):
    if "/" not in network:
        raise ValueError(ERROR)
    base, _, bits = network.partition("/")
    if not bits.isdigit():
        raise ValueError(ERROR)
    prefix = int(bits)
    if not 0 <= prefix <= 32:
        raise ValueError(ERROR)
    return (_ipv4(address) ^ _ipv4(base)) >> (32 - prefix) == 0


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "models": list(MODELS),
        "operations": list(OPERATIONS),
        "max_rules": MAX_RULES,
        "max_policies": MAX_POLICIES,
        "max_keys": MAX_KEYS,
    }


def parse_vault(vault):
    """Validate the vault envelope, its network rules, policies and keys."""
    if not isinstance(vault, dict):
        raise ValueError(ERROR)
    if set(vault) != {"name", "access_model", "network", "access_policies", "keys"}:
        raise ValueError(ERROR)
    name = _text(vault["name"], 32)
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", name):
        raise ValueError(ERROR)
    model = vault["access_model"]
    if model not in MODELS:
        raise ValueError(ERROR)
    network = vault["network"]
    if not isinstance(network, dict) or set(network) != {"default_action", "ip_rules", "bypass"}:
        raise ValueError(ERROR)
    if network["default_action"] not in ("Allow", "Deny"):
        raise ValueError(ERROR)
    rules = _items(network["ip_rules"], MAX_RULES)
    for rule in rules:
        _cidr_contains(rule, "0.0.0.0")
    bypass = _items(network["bypass"], 1)
    if any(item != "AzureServices" for item in bypass):
        raise ValueError(ERROR)
    raw_policies = vault["access_policies"]
    if not isinstance(raw_policies, (list, tuple)) or len(raw_policies) > MAX_POLICIES:
        raise ValueError(ERROR)
    seen_policy = set()
    policies = []
    for item in raw_policies:
        if not isinstance(item, dict) or set(item) != {"object_id", "permissions"}:
            raise ValueError(ERROR)
        object_id = _text(item["object_id"], 32)
        if object_id in seen_policy:
            raise ValueError(ERROR)
        seen_policy.add(object_id)
        permissions = item["permissions"]
        if not isinstance(permissions, dict) or set(permissions) != {"keys", "secrets"}:
            raise ValueError(ERROR)
        key_perms = _items(permissions["keys"], len(ALL_KEY_OPS))
        secret_perms = _items(permissions["secrets"], len(SECRET_OPS))
        for item in key_perms:
            if item != "all" and item not in ALL_KEY_OPS:
                raise ValueError(ERROR)
        for item in secret_perms:
            if item != "all" and item not in SECRET_OPS:
                raise ValueError(ERROR)
        policies.append(
            {
                "object_id": object_id,
                "permissions": {"keys": key_perms, "secrets": secret_perms},
            }
        )
    raw_keys = vault["keys"]
    if not isinstance(raw_keys, (list, tuple)) or not 1 <= len(raw_keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    seen_key = set()
    keys = []
    for item in raw_keys:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"name", "version", "enabled", "created", "deleted"}:
            raise ValueError(ERROR)
        key_name = _text(item["name"], 32)
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", key_name):
            raise ValueError(ERROR)
        version = _text(item["version"], 16)
        marker = (key_name, version)
        if marker in seen_key:
            raise ValueError(ERROR)
        seen_key.add(marker)
        if not isinstance(item["enabled"], bool) or not isinstance(item["deleted"], bool):
            raise ValueError(ERROR)
        created = item["created"]
        if not isinstance(created, int) or isinstance(created, bool) or not 1 <= created <= 10**10:
            raise ValueError(ERROR)
        keys.append(
            {
                "name": key_name,
                "version": version,
                "enabled": item["enabled"],
                "created": created,
                "deleted": item["deleted"],
            }
        )
    return {
        "state": "vault",
        "stage": "vault",
        "stages": list(STAGES[:1]),
        "name": name,
        "access_model": model,
        "network": {
            "default_action": network["default_action"],
            "ip_rules": sorted(rules),
            "bypass": sorted(bypass),
        },
        "access_policies": policies,
        "keys": keys,
    }


def check_network(state, request):
    """Validate the request and apply the firewall rules."""
    if state.get("state") != "vault":
        return state
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"principal", "operation", "key", "version", "source_ip", "via_azure_service"}:
        raise ValueError(ERROR)
    principal = _text(request["principal"], 32)
    operation = _text(request["operation"], 16)
    if operation not in OPERATIONS:
        raise ValueError(ERROR)
    key = _text(request["key"], 32)
    version = request["version"]
    if version is not None:
        version = _text(version, 16)
    source = _text(request["source_ip"], 32)
    _ipv4(source)
    if not isinstance(request["via_azure_service"], bool):
        raise ValueError(ERROR)
    network = state["network"]
    if network["default_action"] == "Allow":
        allowed = True
    else:
        allowed = any(_cidr_contains(rule, source) for rule in network["ip_rules"])
        if not allowed and request["via_azure_service"]:
            allowed = "AzureServices" in network["bypass"]
    out = dict(state)
    out["request"] = {
        "principal": principal,
        "operation": operation,
        "key": key,
        "version": version,
        "source_ip": source,
        "via_azure_service": request["via_azure_service"],
    }
    out["network_ok"] = allowed
    out["state"] = "network"
    out["stage"] = "network"
    out["stages"] = list(STAGES[:2])
    return out


def check_access(state):
    """Collect the permissions that the access model grants the caller."""
    if state.get("state") != "network":
        return state
    principal = state["request"]["principal"]
    perms = {"keys": set(), "secrets": set()}
    for policy in state["access_policies"]:
        if policy["object_id"] != principal:
            continue
        for kind in ("keys", "secrets"):
            for item in policy["permissions"][kind]:
                if item == "all":
                    perms[kind].update(ALL_KEY_OPS if kind == "keys" else SECRET_OPS)
                elif kind == "keys" and item in ALL_KEY_OPS:
                    perms[kind].add(item)
                elif kind == "secrets" and item in SECRET_OPS:
                    perms[kind].add(item)
                else:
                    raise ValueError(ERROR)
    out = dict(state)
    out["permissions"] = perms
    out["state"] = "policy"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:3])
    return out


def resolve_key_version(state):
    """Resolve the requested key version, newest enabled version for latest."""
    if state.get("state") != "policy":
        return state
    request = state["request"]
    versions = [item for item in state["keys"] if item["name"] == request["key"]]
    chosen = None
    if request["version"] in (None, "latest"):
        live = [item for item in versions if item["enabled"] and not item["deleted"]]
        if live:
            chosen = max(live, key=lambda item: item["created"])
    else:
        for item in versions:
            if item["version"] == request["version"]:
                chosen = item
                break
    out = dict(state)
    out["chosen"] = chosen
    out["state"] = "key"
    out["stage"] = "key"
    out["stages"] = list(STAGES[:4])
    return out


def authorize_operation(state):
    """Check the operation permission and the state of the chosen key version."""
    if state.get("state") != "key":
        return state
    request = state["request"]
    required = OPERATIONS[request["operation"]]
    perms = state["permissions"]
    permitted = required in perms["keys"]
    chosen = state["chosen"]
    enabled = chosen is not None and chosen["enabled"]
    live = chosen is not None and not chosen["deleted"]
    usable = enabled and live
    out = dict(state)
    out["required"] = required
    out["permitted"] = permitted
    out["usable"] = usable
    out["state"] = "operation"
    out["stage"] = "operation"
    out["stages"] = list(STAGES[:5])
    return out


def decide(state):
    """Apply the stage order network, policy, key, operation."""
    if state.get("state") != "operation":
        return state
    out = dict(state)
    chosen = state["chosen"]
    if not state["network_ok"]:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "network_denied", []
    elif not state["permitted"]:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "policy_denied", []
    elif chosen is None:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "key_missing", []
    elif not state["usable"]:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "key_unusable", []
    else:
        out["decision"], out["reason"] = "Allow", "allowed"
        out["decided_by"] = [chosen["version"]]
    out["state"] = "decided"
    out["stage"] = "verdict"
    out["stages"] = list(STAGES)
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "",
        "decided_by": [],
        "required": "",
        "version": None,
        "principal": "",
    }


def run_access(vault, request):
    """Walk vault, network, policy, key, operation and verdict."""
    try:
        parsed = parse_vault(vault)
    except ValueError:
        return _reject("vault", "vault_malformed")
    try:
        networked = check_network(parsed, request)
    except ValueError:
        return _reject("network", "request_malformed")
    try:
        accessed = check_access(networked)
    except ValueError:
        return _reject("policy", "policy_malformed")
    try:
        resolved = resolve_key_version(accessed)
    except ValueError:
        return _reject("key", "key_refused")
    try:
        evaluated = authorize_operation(resolved)
    except ValueError:
        return _reject("operation", "operation_refused")
    try:
        judged = decide(evaluated)
    except ValueError:
        return _reject("verdict", "decision_refused")
    chosen = judged["chosen"]
    return {
        "state": "checked",
        "stage": "verdict",
        "reason": judged["reason"],
        "stages": list(STAGES),
        "decision": judged["decision"],
        "decided_by": list(judged["decided_by"]),
        "required": judged["required"],
        "version": chosen["version"] if chosen is not None else None,
        "principal": judged["request"]["principal"],
    }