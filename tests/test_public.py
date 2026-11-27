import pytest

from pkgsign import (
    check_digest,
    check_key_trusted,
    check_revoked,
    parse_signature,
    signature_batch,
    verify,
)

NOW = 1_800_000_000.0
DIGEST = "a" * 64
OTHER_DIGEST = "b" * 64
SIGNATURE_VALUE = "ab" * 64
KEY_ID = "release-key"
PUBLISHER = "alice"


def _key(publisher=PUBLISHER, algorithm="ed25519"):
    return {
        "publisher": publisher,
        "algorithm": algorithm,
        "not_before": NOW - 1000.0,
        "not_after": NOW + 1000.0,
    }


def _signature(**overrides):
    record = {
        "key_id": KEY_ID,
        "publisher": PUBLISHER,
        "algorithm": "ed25519",
        "digest": DIGEST,
        "value": SIGNATURE_VALUE,
        "timestamp": NOW - 10.0,
    }
    record.update(overrides)
    return record


def _store():
    return {
        "trusted": {KEY_ID},
        "revoked": {},
        "keys": {KEY_ID: _key()},
    }


def _package(sig=None, *, digest=DIGEST, version="1.0.0"):
    if sig is None:
        sig = _signature()
    return {
        "name": "widget",
        "version": version,
        "publisher": PUBLISHER,
        "digest": digest,
        "signature": sig,
    }


def test_parse_signature_rejects_malformed_value():
    sig = _signature(value="not-a-hex-signature")

    with pytest.raises(ValueError):
        parse_signature(sig)


def test_only_trusted_keys_are_accepted():
    store = _store()
    store["keys"]["mirror-key"] = _key()
    sig = _signature(key_id="mirror-key")

    assert check_key_trusted(KEY_ID, store["trusted"]) is True
    assert check_key_trusted("mirror-key", store["trusted"]) is False
    assert verify(_package(sig), sig, store, NOW)["valid"] is False


def test_revoked_key_is_rejected():
    store = _store()
    store["revoked"] = {KEY_ID: NOW - 30.0}
    sig = _signature()

    assert check_revoked(KEY_ID, store["revoked"], NOW) is True
    assert verify(_package(sig), sig, store, NOW)["valid"] is False


def test_digest_comparison_uses_content():
    assert check_digest({"digest": DIGEST}, {"digest": DIGEST}) is True
    assert check_digest({"digest": OTHER_DIGEST}, {"digest": DIGEST}) is False


def test_batch_validates_packages_independently():
    first = _package()
    second = _package(digest=OTHER_DIGEST, version="2.0.0")

    result = signature_batch([first, second], _store(), NOW)

    assert result["results"][0]["valid"] is True
    assert result["results"][1]["valid"] is False
    assert result["valid"] is False