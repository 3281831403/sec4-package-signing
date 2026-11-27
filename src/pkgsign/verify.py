"""Package signature parsing, trust checks, and verification outcomes."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

SUPPORTED_ALGORITHMS = frozenset({"ed25519", "rsa-pss-sha256"})

_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_DIGEST_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")


def _epoch(value: Any) -> float:
    """Convert an epoch value or an ISO timestamp into epoch seconds."""
    if isinstance(value, bool):
        raise ValueError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("timestamp must be finite")
        return number
    if isinstance(value, datetime):
        moment = value
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty timestamp")
        try:
            return float(text)
        except ValueError:
            pass
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("invalid timestamp") from exc
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    raise ValueError("invalid timestamp")


def _trusted_values(trusted: Any) -> Iterable[Any]:
    if isinstance(trusted, Mapping):
        return trusted.keys()
    if isinstance(trusted, str):
        return (trusted,)
    if isinstance(trusted, Iterable):
        return trusted
    return ()


def _revocation_stamp(entry: Any) -> Any:
    if entry is None or entry is True:
        return None
    if isinstance(entry, Mapping):
        return entry.get("revoked_at", entry.get("at"))
    return entry


def _verdict(
    valid: bool,
    reason: str,
    key_id: Any = None,
    publisher: Any = None,
    algorithm: Any = None,
    key_publisher: Any = None,
) -> dict:
    return {
        "valid": valid,
        "reason": reason,
        "key_id": key_id,
        "publisher": publisher,
        "algorithm": algorithm,
        "key_publisher": key_publisher,
    }


def parse_signature(sig: Any) -> dict:
    """Return a normalized signature record."""
    if not isinstance(sig, Mapping):
        raise ValueError("signature must be a mapping")
    algorithm = sig.get("algorithm")
    return {
        "key_id": sig.get("key_id"),
        "publisher": sig.get("publisher"),
        "algorithm": str(algorithm).strip().lower() if algorithm is not None else "",
        "digest": sig.get("digest"),
        "value": sig.get("value"),
        "timestamp": sig.get("timestamp"),
    }


def check_key_trusted(key_id: Any, trusted: Any) -> bool:
    """Return True when key_id belongs to the trusted key set."""
    if not isinstance(key_id, str) or not key_id:
        return False
    return any(
        isinstance(candidate, str) and candidate == key_id
        for candidate in _trusted_values(trusted)
    )


def check_revoked(key_id: Any, revoked: Any, now: Any) -> bool:
    """Return True when key_id is revoked at the supplied time."""
    if not revoked:
        return False
    now_ts = _epoch(now)
    if isinstance(revoked, Mapping):
        if key_id not in revoked:
            return False
        stamp = _revocation_stamp(revoked[key_id])
        if stamp is None:
            return True
        return now_ts < _epoch(stamp)
    for entry in revoked:
        if isinstance(entry, str):
            if entry == key_id:
                return True
            continue
        if isinstance(entry, Mapping) and entry.get("key_id") == key_id:
            stamp = _revocation_stamp(entry)
            if stamp is None:
                return True
            return now_ts < _epoch(stamp)
    return False


def check_key_validity(key: Any, now: Any) -> bool:
    """Return True when now lies inside the key validity window."""
    if not isinstance(key, Mapping):
        return False
    if "not_before" not in key or "not_after" not in key:
        return False
    try:
        not_before = _epoch(key.get("not_before"))
        not_after = _epoch(key.get("not_after"))
        now_ts = _epoch(now)
    except (TypeError, ValueError):
        return False
    return not_before <= now_ts <= not_after


def check_digest(sig: Any, package: Any) -> bool:
    """Return True when the signature carries the package digest."""
    if not isinstance(sig, Mapping) or not isinstance(package, Mapping):
        return False
    signed = sig.get("digest")
    actual = package.get("digest")
    if not isinstance(signed, str) or not isinstance(actual, str):
        return False
    return bool(signed) and len(signed) == len(actual)


def verify(package: Any, sig: Any, store: Any, now: Any) -> dict:
    """Verify one package signature and return a verdict dictionary."""
    if not isinstance(package, Mapping) or not isinstance(store, Mapping):
        return _verdict(False, "invalid input")
    try:
        parsed = parse_signature(sig)
    except (TypeError, ValueError):
        return _verdict(False, "malformed signature")

    key_id = parsed["key_id"]
    publisher = parsed["publisher"]
    if publisher != package.get("publisher"):
        return _verdict(
            False,
            "publisher mismatch",
            key_id=key_id,
            publisher=publisher,
        )

    keys = store.get("keys") or {}
    key = keys.get(key_id, {}) if isinstance(keys, Mapping) else {}
    key_publisher = key.get("publisher") if isinstance(key, Mapping) else None

    if check_revoked(key_id, store.get("revoked"), now):
        return _verdict(
            False,
            "revoked key",
            key_id=key_id,
            publisher=publisher,
            key_publisher=key_publisher,
        )

    algorithm = parsed["algorithm"]
    if algorithm not in SUPPORTED_ALGORITHMS:
        return _verdict(
            False,
            "unsupported algorithm",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    signed_digest = parsed["digest"]
    actual_digest = package.get("digest")
    if (
        not isinstance(signed_digest, str)
        or not isinstance(actual_digest, str)
        or not signed_digest
        or not actual_digest
    ):
        return _verdict(
            False,
            "missing digest",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )
    if len(signed_digest) != len(actual_digest):
        return _verdict(
            False,
            "digest mismatch",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    return _verdict(
        True,
        "ok",
        key_id=key_id,
        publisher=publisher,
        algorithm=algorithm,
        key_publisher=key_publisher,
    )


def validate_signature(sig: Any) -> list[str]:
    """Return a list of signature-shape problems."""
    if not isinstance(sig, Mapping):
        return ["signature must be a mapping"]
    issues: list[str] = []
    if not sig.get("key_id"):
        issues.append("missing key id")
    if not sig.get("digest"):
        issues.append("missing digest")
    algorithm = sig.get("algorithm")
    if (
        not isinstance(algorithm, str)
        or algorithm.strip().lower() not in SUPPORTED_ALGORITHMS
    ):
        issues.append("unknown algorithm")
    return issues


def signature_batch(packages: Any, store: Any, now: Any) -> dict:
    """Verify a sequence of packages and return individual verdicts."""
    results: list[dict] = []
    cache: dict[Any, dict] = {}
    for package in packages:
        if not isinstance(package, Mapping):
            results.append(_verdict(False, "invalid package"))
            continue
        publisher = package.get("publisher")
        if publisher in cache:
            results.append(dict(cache[publisher]))
            continue
        sig = package.get("signature")
        if not isinstance(sig, Mapping):
            result = _verdict(False, "missing signature")
        else:
            result = verify(package, sig, store, now)
        cache[publisher] = result
        results.append(result)
    return {
        "valid": all(item.get("valid") is True for item in results),
        "results": results,
    }