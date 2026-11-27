"""Public tests for federated metadata refresh."""

import hashlib
import hmac
import json

import pytest

from engine.fedmeta.refresh import (
    check_signature,
    check_validity,
    parse,
    plan_rotation,
    refresh_batch,
)

ENTITY_A = "https://idp-a.example.org/metadata"
ENTITY_B = "https://idp-b.example.org/metadata"
KEY_A = "trusted-key-a"
KEY_B = "trusted-key-b"


def _signature(meta, key):
    body = {
        "entity_id": meta["entity_id"],
        "keys": sorted(
            [
                {"kid": item["kid"], "material": item["material"]}
                for item in meta["keys"]
            ],
            key=lambda item: item["kid"],
        ),
        "valid_from": meta["valid_from"],
        "valid_until": meta["valid_until"],
    }
    payload = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _meta(
    entity_id=ENTITY_A,
    kid="key-1",
    material="material-1",
    valid_from=1000,
    valid_until=3000,
):
    return {
        "entity_id": entity_id,
        "keys": [{"kid": kid, "material": material}],
        "valid_from": valid_from,
        "valid_until": valid_until,
        "signature": "pending",
    }


def _signed(meta, key):
    signed = dict(meta)
    signed["signature"] = _signature(meta, key)
    return signed


def _store(*trusted):
    return {
        "entities": {},
        "cache": {},
        "trusted_keys": {entity_id: key for entity_id, key in trusted},
        "policy": {
            "overlap_seconds": 120,
            "clock_skew": 0,
            "cache_ttl": 30,
            "require_validity": True,
            "rollback_on_failure": True,
        },
    }


def _kids(store, entity_id):
    entry = store.get("entities", {}).get(entity_id)
    if not isinstance(entry, dict):
        return set()
    return {item.get("kid") for item in entry.get("keys", [])}


def test_public_parse_metadata():
    meta = parse(_meta())
    assert meta["entity_id"] == ENTITY_A
    assert [item["kid"] for item in meta["keys"]] == ["key-1"]

    duplicate = _meta()
    duplicate["keys"] = [
        {"kid": "same", "material": "first"},
        {"kid": "same", "material": "second"},
    ]
    with pytest.raises(ValueError):
        parse(duplicate)


def test_public_signature_rejects_forgery():
    doc = _signed(_meta(), KEY_A)
    assert check_signature(doc, KEY_A) is True

    forged = dict(doc)
    forged["signature"] = "0" * 64
    assert check_signature(forged, KEY_A) is False


def test_public_validity_rejects_expired_metadata():
    meta = _meta(valid_from=1000, valid_until=2000)
    assert check_validity(meta, 1500, 30) is True
    assert check_validity(meta, 2500, 30) is False


def test_public_rotation_keeps_old_key():
    old = _meta(kid="old-key", material="old-material")
    new = _meta(kid="new-key", material="new-material")
    plan = plan_rotation(old, new, {"overlap_seconds": 3600})

    assert plan["overlap_seconds"] == 3600
    assert {item["kid"] for item in plan["active"]} == {"new-key"}
    assert {item["kid"] for item in plan["retiring"]} == {"old-key"}


def test_public_batch_sources_independent():
    store = _store((ENTITY_A, KEY_A), (ENTITY_B, KEY_B))
    sources = [
        {"doc": _signed(_meta(entity_id=ENTITY_A, kid="a-key"), KEY_A)},
        {"doc": _signed(_meta(entity_id=ENTITY_B, kid="b-key"), KEY_B)},
    ]

    result = refresh_batch(sources, store, 1500)

    assert result["failed"] == 0
    assert "a-key" in _kids(store, ENTITY_A)
    assert "b-key" in _kids(store, ENTITY_B)