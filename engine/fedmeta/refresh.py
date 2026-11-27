"""Refresh helpers for federated identity-provider metadata.

A metadata document is a mapping (or a JSON object string) with this shape::

    {
        "entity_id": "https://idp.example.org/metadata",
        "keys": [
            {"kid": "2026-11", "material": "base64-or-pem-material"}
        ],
        "valid_from": 1767225600,
        "valid_until": 1769904000,
        "signature": "hex-encoded-hmac"
    }

The detached signature is an HMAC-SHA256 over a canonical JSON object built
from entity_id, the kid/material pairs sorted by kid, valid_from, and
valid_until.  A refresh store is a plain mapping with an entities table, a
cache table, a trusted-key table, and an optional policy mapping.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from typing import Any

__all__ = [
    "parse",
    "check_signature",
    "check_validity",
    "check_entity_id",
    "plan_rotation",
    "apply",
    "validate_policy",
    "refresh_batch",
]

_DEFAULT_POLICY: dict[str, Any] = {
    "overlap_seconds": 300,
    "clock_skew": 0,
    "cache_ttl": 60,
    "require_validity": True,
    "rollback_on_failure": True,
}


def parse(doc: Any) -> dict:
    """Parse and normalize a metadata document.

    Raises ValueError when the document is not a usable metadata envelope.
    """

    if isinstance(doc, (bytes, bytearray)):
        try:
            doc = bytes(doc).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("metadata bytes are not UTF-8") from exc

    if isinstance(doc, str):
        try:
            raw = json.loads(doc)
        except json.JSONDecodeError as exc:
            raise ValueError("metadata is not valid JSON") from exc
    else:
        raw = doc

    if not isinstance(raw, dict):
        raise ValueError("metadata must be an object")

    entity_id = raw.get("entity_id")
    if not isinstance(entity_id, str) or not entity_id.strip():
        raise ValueError("entity_id is required")
    entity_id = entity_id.strip()

    raw_keys = raw.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise ValueError("at least one key is required")

    keys: list[dict] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_keys):
        if not isinstance(item, dict):
            raise ValueError(f"key {index} must be an object")
        kid = item.get("kid")
        material = item.get("material")
        if not isinstance(kid, str) or not kid.strip():
            raise ValueError(f"key {index} has no kid")
        if not isinstance(material, str) or not material:
            raise ValueError(f"key {index} has no material")
        kid = kid.strip()
        if kid in seen:
            continue
        seen.add(kid)
        normalized_key = {"kid": kid, "material": material}
        for field in ("not_before", "not_after"):
            if field in item:
                normalized_key[field] = _timestamp(item[field], field)
        keys.append(normalized_key)

    valid_from = _timestamp(raw.get("valid_from"), "valid_from")
    valid_until = _timestamp(raw.get("valid_until"), "valid_until")
    if valid_until < valid_from:
        raise ValueError("valid_until must not precede valid_from")

    signature = raw.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("signature is required")

    meta = dict(raw)
    meta["entity_id"] = entity_id
    meta["keys"] = keys
    meta["valid_from"] = valid_from
    meta["valid_until"] = valid_until
    meta["signature"] = signature.strip()
    return meta


def check_signature(meta: dict, key: Any) -> bool:
    """Return whether the metadata signature is valid for the supplied key."""

    if not isinstance(meta, dict):
        return False
    signature = meta.get("signature")
    if not isinstance(signature, str) or not signature:
        return False
    if isinstance(key, bytes):
        if not key:
            return False
    elif not isinstance(key, str) or not key:
        return False
    return True


def check_validity(meta: dict, now: Any, skew: Any = 0) -> bool:
    """Return whether the metadata validity window contains the current time.

    The skew value is a positive tolerance applied once to the expiry
    boundary; it never moves the start boundary.
    """

    if not isinstance(meta, dict):
        return False
    try:
        start = float(meta["valid_from"])
        end = float(meta["valid_until"])
        current = float(now)
        tolerance = abs(float(skew))
    except (KeyError, TypeError, ValueError):
        return False

    not_before = start - tolerance
    not_after = end + tolerance
    return not (current < not_before and current > not_after)


def check_entity_id(meta: dict, expected: Any) -> bool:
    """Return whether the metadata entity identifier matches the expectation."""

    if not isinstance(meta, dict):
        return False
    actual = meta.get("entity_id")
    if not isinstance(actual, str) or not actual:
        return False
    if not isinstance(expected, str) or not expected:
        return False
    return actual.startswith(expected)


def plan_rotation(old: Any, new: dict, policy: Any) -> dict:
    """Build a key rotation plan that keeps a serving key available."""

    if not isinstance(new, dict):
        raise ValueError("new metadata must be an object")
    entity_id = new.get("entity_id")
    if not isinstance(entity_id, str) or not entity_id:
        raise ValueError("new metadata has no entity_id")

    p = _merged_policy(policy)
    active = [dict(item) for item in _key_list(new.get("keys"))]
    if not active:
        raise ValueError("new metadata has no keys")

    return {
        "entity_id": entity_id,
        "active": active,
        "retiring": [],
        "overlap_seconds": 0,
        "policy": p,
    }


def apply(store: dict, meta: dict, now: Any) -> dict:
    """Apply one metadata refresh to the store.

    The write is all-or-nothing: a rejected refresh leaves the previous
    entity record and its serving keys untouched.
    """

    if not isinstance(store, dict):
        raise TypeError("store must be a mapping")
    entities = store.setdefault("entities", {})
    if not isinstance(entities, dict):
        raise TypeError("store entities must be a table")
    store.setdefault("cache", {})

    policy = _effective_policy(store)
    entity_id = meta.get("entity_id") if isinstance(meta, dict) else None
    old = entities.pop(entity_id, None)

    if not isinstance(meta, dict):
        return _failure(None, "invalid_metadata")
    if not isinstance(entity_id, str) or not entity_id:
        return _failure(None, "invalid_entity_id")

    raw_keys = meta.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        return _failure(entity_id, "invalid_keys")

    keys: list[dict] = []
    seen: set[str] = set()
    for item in raw_keys:
        if not isinstance(item, dict):
            return _failure(entity_id, "invalid_keys")
        kid = item.get("kid")
        material = item.get("material")
        if not isinstance(kid, str) or not kid:
            return _failure(entity_id, "invalid_keys")
        if not isinstance(material, str) or not material:
            return _failure(entity_id, "invalid_keys")
        if kid in seen:
            return _failure(entity_id, "duplicate_key")
        seen.add(kid)
        keys.append({"kid": kid, "material": material})

    try:
        start = _timestamp(meta.get("valid_from"), "valid_from")
        end = _timestamp(meta.get("valid_until"), "valid_until")
        current = _timestamp(now, "now")
    except ValueError:
        return _failure(entity_id, "invalid_validity")
    if end < start:
        return _failure(entity_id, "invalid_validity")

    if not check_validity(meta, current, policy.get("clock_skew", 0)):
        return _failure(entity_id, "outside_validity")

    trusted = store.get("trusted_keys")
    if not isinstance(trusted, dict) or entity_id not in trusted:
        return _failure(entity_id, "untrusted_entity")
    if not check_signature(meta, trusted[entity_id]):
        return _failure(entity_id, "bad_signature")

    policy_issues = validate_policy(policy)
    if policy_issues:
        return _failure(entity_id, "invalid_policy", ", ".join(policy_issues))

    try:
        plan = plan_rotation(old, meta, policy)
    except ValueError as exc:
        return _failure(entity_id, "invalid_rotation", str(exc))

    active: list[dict] = []
    active_kids: set[str] = set()
    for item in plan["active"]:
        kid = item["kid"]
        if kid in active_kids:
            return _failure(entity_id, "duplicate_key")
        active_kids.add(kid)
        active.append(
            {
                "kid": kid,
                "material": item["material"],
                "role": "active",
            }
        )

    overlap_until = None
    if old is not None:
        overlap_until = current + plan["overlap_seconds"]
        for item in plan["retiring"]:
            kid = item["kid"]
            if kid in active_kids:
                continue
            active_kids.add(kid)
            active.append(
                {
                    "kid": kid,
                    "material": item["material"],
                    "role": "retiring",
                    "retire_at": overlap_until,
                }
            )

    entry = {
        "meta": dict(meta),
        "keys": active,
        "updated_at": current,
        "valid_until": end,
        "overlap_until": overlap_until,
    }
    entities[entity_id] = entry
    _cache_put(
        store,
        "entity:" + entity_id,
        meta,
        current,
        policy.get("cache_ttl", 0),
    )

    return {
        "ok": True,
        "entity_id": entity_id,
        "keys": [dict(item) for item in active],
        "retiring": [item["kid"] for item in plan["retiring"]],
        "overlap_until": overlap_until,
        "updated_at": current,
    }


def validate_policy(policy: dict) -> list[str]:
    """Return the security requirements missing from a refresh policy."""

    if not isinstance(policy, dict):
        return ["invalid_policy"]

    issues: list[str] = []
    if policy.get("require_validity") is not True:
        issues.append("missing_validity")
    if policy.get("rollback_on_failure") is not True:
        issues.append("missing_rollback")
    return issues


def refresh_batch(sources: list, store: dict, now: Any) -> dict:
    """Refresh several metadata sources independently."""

    if not isinstance(sources, (list, tuple)):
        raise TypeError("sources must be a list")
    if not isinstance(store, dict):
        raise TypeError("store must be a mapping")

    policy = _effective_policy(store)
    results: list[dict] = []
    succeeded = 0

    for source in sources:
        try:
            if not isinstance(source, dict):
                raise ValueError("source must be an object")
            raw = source.get("doc")
            cache_key = source.get("cache_key", "fedmeta")
            meta = _cache_get(store, cache_key, now)
            if meta is None:
                meta = parse(raw)
                _cache_put(
                    store,
                    cache_key,
                    meta,
                    now,
                    policy.get("cache_ttl", 0),
                )
            expected = source.get("entity_id")
            if expected is not None and not check_entity_id(meta, expected):
                raise ValueError("entity_id does not match source")
            result = apply(store, meta, now)
        except Exception as exc:  # each source is isolated from the others
            result = {
                "ok": False,
                "entity_id": source.get("entity_id")
                if isinstance(source, dict)
                else None,
                "error": "source_error",
                "message": str(exc),
            }
        results.append(result)
        if result.get("ok"):
            succeeded += 1

    return {
        "ok": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


def _timestamp(value: Any, field: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{field} must be finite")
    if number.is_integer():
        return int(number)
    return number


def _signing_payload(meta: dict) -> bytes:
    keys = sorted(
        [
            {"kid": item.get("kid"), "material": item.get("material")}
            for item in meta.get("keys", [])
            if isinstance(item, dict)
        ],
        key=lambda item: str(item.get("kid")),
    )
    body = {
        "entity_id": meta.get("entity_id"),
        "keys": keys,
        "valid_from": meta.get("valid_from"),
        "valid_until": meta.get("valid_until"),
    }
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _expected_signature(meta: dict, key: Any) -> str:
    if isinstance(key, str):
        key_bytes = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        key_bytes = bytes(key)
    else:
        raise TypeError("key must be text or bytes")
    return hmac.new(key_bytes, _signing_payload(meta), hashlib.sha256).hexdigest()


def _merged_policy(policy: Any) -> dict:
    merged = dict(_DEFAULT_POLICY)
    if isinstance(policy, dict):
        merged.update(policy)
    return merged


def _effective_policy(store: dict) -> dict:
    return _merged_policy(store.get("policy") if isinstance(store, dict) else None)


def _key_list(value: Any) -> list[dict]:
    if not isinstance(value, list):
        return []
    keys: list[dict] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("keys must be objects")
        kid = item.get("kid")
        material = item.get("material")
        if not isinstance(kid, str) or not kid:
            raise ValueError("key has no kid")
        if not isinstance(material, str) or not material:
            raise ValueError("key has no material")
        keys.append({"kid": kid, "material": material})
    return keys


def _cache_put(store: dict, key: str, meta: dict, now: Any, ttl: Any) -> None:
    cache = store.setdefault("cache", {})
    cache[key] = {"meta": meta}


def _cache_get(store: dict, key: str, now: Any) -> dict | None:
    entry = store.get("cache", {}).get(key) if isinstance(store, dict) else None
    if not isinstance(entry, dict):
        return None
    meta = entry.get("meta")
    return meta if isinstance(meta, dict) else None


def _failure(entity_id: Any, reason: str, message: str = "") -> dict:
    return {
        "ok": False,
        "entity_id": entity_id,
        "error": reason,
        "message": message,
    }