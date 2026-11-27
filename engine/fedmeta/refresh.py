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
            raise ValueError(f"duplicate key id: {kid}")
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
    if not isinstance(signature, str) or not signature.strip():
        return False
    if isinstance(key, (bytes, bytearray)):
        if not key:
            return False
    elif not isinstance(key, str) or not key:
        return False
    try:
        expected = _expected_signature(meta, key)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature.strip())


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

    not_before = start
    not_after = end + tolerance
    return not_before <= current <= not_after


def check_entity_id(meta: dict, expected: Any) -> bool:
    """Return whether the metadata entity identifier matches the expectation."""

    if not isinstance(meta, dict):
        return False
    actual = meta.get("entity_id")
    if not isinstance(actual, str) or not actual:
        return False
    if not isinstance(expected, str) or not expected:
        return False
    return actual == expected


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

    # The previously serving keys keep working for one overlap window so
    # that tokens signed by them stay verifiable until the new keys have
    # propagated to every verifier.
    active_kids = {item["kid"] for item in active}
    retiring: list[dict] = []
    for item in _key_list(old.get("keys") if isinstance(old, dict) else None):
        if item["kid"] in active_kids:
            continue
        active_kids.add(item["kid"])
        retiring.append(item)

    return {
        "entity_id": entity_id,
        "active": active,
        "retiring": retiring,
        "overlap_seconds": _overlap_seconds(p),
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
    old = entities.get(entity_id)

    if not isinstance(meta, dict):
        return _failure(None, "invalid_metadata")
    if not isinstance(entity_id, str) or not entity_id:
        return _failure(None, "invalid_entity_id")

    # Validate everything before touching the store; a rejected refresh must
    # leave the previous entity record and its serving keys untouched.
    policy_issues = validate_policy(policy)
    if policy_issues:
        return _failure(entity_id, "invalid_policy", ", ".join(policy_issues))

    raw_keys = meta.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        return _failure(entity_id, "invalid_keys")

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
        kid = kid.strip()
        if kid in seen:
            return _failure(entity_id, "duplicate_key")
        seen.add(kid)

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

    try:
        plan = plan_rotation(_serving_record(old, current), meta, policy)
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
    ttl = policy.get("cache_ttl", 0)
    results: list[dict] = []
    succeeded = 0

    for source in sources:
        # Each source gets its own cache slot so one stale feed cannot
        # silently serve another source's document.
        entity_id = source.get("entity_id") if isinstance(source, dict) else None
        cache_key = _source_cache_key(source, entity_id)
        try:
            if not isinstance(source, dict):
                raise ValueError("source must be an object")
            raw = source.get("doc")
            meta = _cache_get(store, cache_key, now)
            if meta is None:
                meta = parse(raw)
                if entity_id is not None and meta.get("entity_id") != entity_id:
                    raise ValueError("entity_id does not match source")
                # Only a document whose signature and validity check out may
                # enter the cache; otherwise a forged feed would be replayed.
                if _verified_for_cache(store, meta, now, policy):
                    _cache_put(store, cache_key, meta, now, ttl)
            elif entity_id is not None and meta.get("entity_id") != entity_id:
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


def _overlap_seconds(policy: dict) -> float:
    value = policy.get("overlap_seconds", 0)
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(seconds) or seconds < 0:
        return 0
    return seconds


def _source_cache_key(source: Any, entity_id: Any) -> str:
    if isinstance(source, dict):
        explicit = source.get("cache_key")
        if isinstance(explicit, str) and explicit:
            return explicit
    if isinstance(entity_id, str) and entity_id:
        return "source:" + entity_id
    # Without an identity the source cannot be cached safely.
    return ""


def _verified_for_cache(store: dict, meta: dict, now: Any, policy: dict) -> bool:
    trusted = store.get("trusted_keys")
    entity_id = meta.get("entity_id")
    if not isinstance(trusted, dict) or not isinstance(entity_id, str):
        return False
    if entity_id not in trusted:
        return False
    if not check_validity(meta, now, policy.get("clock_skew", 0)):
        return False
    return check_signature(meta, trusted[entity_id])


def _serving_record(old: Any, now: Any) -> dict | None:
    """Drop keys whose overlap window has already elapsed."""

    if not isinstance(old, dict):
        return None
    keys: list[dict] = []
    for item in old.get("keys", []):
        if not isinstance(item, dict):
            continue
        retire_at = item.get("retire_at")
        if item.get("role") == "retiring" and isinstance(retire_at, (int, float)):
            if retire_at <= now:
                continue
        keys.append(item)
    return {"keys": keys}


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
    if not isinstance(key, str) or not key:
        return
    try:
        current = float(_timestamp(now, "now"))
        lifetime = float(ttl)
    except (TypeError, ValueError):
        return
    if not math.isfinite(lifetime) or lifetime <= 0:
        return
    cache = store.setdefault("cache", {})
    cache[key] = {"meta": meta, "cached_at": current, "expires_at": current + lifetime}


def _cache_get(store: dict, key: str, now: Any) -> dict | None:
    if not isinstance(store, dict) or not isinstance(key, str) or not key:
        return None
    cache = store.get("cache")
    if not isinstance(cache, dict):
        return None
    entry = cache.get(key) if isinstance(key, str) else None
    if not isinstance(entry, dict):
        return None
    meta = entry.get("meta")
    if not isinstance(meta, dict):
        return None
    try:
        current = float(_timestamp(now, "now"))
        expires_at = float(entry.get("expires_at"))
    except (TypeError, ValueError):
        # Entries without a usable expiry are stale by definition.
        cache.pop(key, None)
        return None
    if not math.isfinite(expires_at) or current > expires_at:
        cache.pop(key, None)
        return None
    return meta


def _failure(entity_id: Any, reason: str, message: str = "") -> dict:
    return {
        "ok": False,
        "entity_id": entity_id,
        "error": reason,
        "message": message,
    }