"""Package signature parsing, trust checks, and verification outcomes."""

from __future__ import annotations

import hmac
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


def _is_revocation_active(entry: Any, now_ts: float) -> bool:
    """Decide whether a single revocation entry is in effect at now_ts."""
    if entry is None or entry is True:
        # A bare marker means "revoked, no time given".
        return True
    if entry is False:
        return False
    if isinstance(entry, Mapping):
        stamp = entry.get("revoked_at", entry.get("at"))
    else:
        stamp = entry
    if stamp is None or stamp is True:
        return True
    if stamp is False:
        return False
    try:
        # A revocation takes effect at its stamp and stays in effect forever:
        # the key is revoked whenever now is at or after the stamp.
        return now_ts >= _epoch(stamp)
    except (TypeError, ValueError):
        # An unparseable revocation record must never be silently ignored.
        return True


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
    """Return a normalized, format-validated signature record.

    Raises ValueError when any signature field is missing or malformed.
    """
    if not isinstance(sig, Mapping):
        raise ValueError("signature must be a mapping")

    key_id = sig.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("missing key id")

    publisher = sig.get("publisher")
    if not isinstance(publisher, str) or not publisher.strip():
        raise ValueError("missing publisher")

    algorithm = sig.get("algorithm")
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("missing algorithm")
    algorithm = algorithm.strip().lower()

    digest = sig.get("digest")
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        raise ValueError("invalid digest")

    value = sig.get("value")
    if (
        not isinstance(value, str)
        or not value
        or not _HEX_RE.fullmatch(value)
        or len(value) % 2 != 0
    ):
        raise ValueError("invalid signature value")

    try:
        timestamp = _epoch(sig.get("timestamp"))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid timestamp") from exc

    return {
        "key_id": key_id,
        "publisher": publisher,
        "algorithm": algorithm,
        "digest": digest.lower(),
        "value": value.lower(),
        "timestamp": timestamp,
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
    if isinstance(revoked, (str, bytes)) or not isinstance(
        revoked, (Mapping, Iterable)
    ):
        return False
    now_ts = _epoch(now)
    if isinstance(revoked, Mapping):
        if key_id not in revoked:
            return False
        return _is_revocation_active(revoked[key_id], now_ts)
    for entry in revoked:
        if isinstance(entry, str):
            if entry == key_id:
                return True
            continue
        if isinstance(entry, Mapping) and entry.get("key_id") == key_id:
            return _is_revocation_active(entry, now_ts)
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
    """Return True when the signature covers the package digest.

    Both digests must be well-formed 64-hex-char values and must match
    byte for byte; equal length alone is never enough.
    """
    if not isinstance(sig, Mapping) or not isinstance(package, Mapping):
        return False
    signed = sig.get("digest")
    actual = package.get("digest")
    if not isinstance(signed, str) or not isinstance(actual, str):
        return False
    if not _DIGEST_RE.fullmatch(signed) or not _DIGEST_RE.fullmatch(actual):
        return False
    return hmac.compare_digest(signed.lower(), actual.lower())


def verify(package: Any, sig: Any, store: Any, now: Any) -> dict:
    """Verify one package signature and return a verdict dictionary."""
    if not isinstance(package, Mapping) or not isinstance(store, Mapping):
        return _verdict(False, "invalid input")
    try:
        now_ts = _epoch(now)
    except (TypeError, ValueError):
        return _verdict(False, "invalid input")

    try:
        parsed = parse_signature(sig)
    except (TypeError, ValueError):
        return _verdict(False, "malformed signature")

    key_id = parsed["key_id"]
    publisher = parsed["publisher"]
    algorithm = parsed["algorithm"]

    if publisher != package.get("publisher"):
        return _verdict(
            False,
            "publisher mismatch",
            key_id=key_id,
            publisher=publisher,
        )

    keys = store.get("keys")
    key = keys.get(key_id) if isinstance(keys, Mapping) else None
    if not isinstance(key, Mapping):
        return _verdict(
            False,
            "unknown key",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
        )
    key_publisher = key.get("publisher")

    # The signing key must be in the trusted set.
    if not check_key_trusted(key_id, store.get("trusted")):
        return _verdict(
            False,
            "untrusted key",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    # The revocation list must be honored: a revoked key can never verify.
    if check_revoked(key_id, store.get("revoked"), now_ts):
        return _verdict(
            False,
            "revoked key",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    if algorithm not in SUPPORTED_ALGORITHMS:
        return _verdict(
            False,
            "unsupported algorithm",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    # The signature algorithm must match the key's algorithm.
    key_algorithm = key.get("algorithm")
    if (
        isinstance(key_algorithm, str)
        and key_algorithm.strip().lower() != algorithm
    ):
        return _verdict(
            False,
            "algorithm mismatch",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    # The key must be within its validity window at verification time.
    if not check_key_validity(key, now_ts):
        reason = "key outside validity window"
        try:
            if now_ts < _epoch(key.get("not_before")):
                reason = "key not yet valid"
            elif now_ts > _epoch(key.get("not_after")):
                reason = "key expired"
        except (TypeError, ValueError):
            pass
        return _verdict(
            False,
            reason,
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )

    # The signature must cover the actual package digest: format-validated
    # and compared in full, never by length alone.
    actual_digest = package.get("digest")
    if not isinstance(actual_digest, str) or not actual_digest:
        return _verdict(
            False,
            "missing digest",
            key_id=key_id,
            publisher=publisher,
            algorithm=algorithm,
            key_publisher=key_publisher,
        )
    if not check_digest(parsed, package):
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
    """Return a list of signature-shape problems (empty means well-formed)."""
    if not isinstance(sig, Mapping):
        return ["signature must be a mapping"]
    issues: list[str] = []

    key_id = sig.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        issues.append("missing key id")

    publisher = sig.get("publisher")
    if not isinstance(publisher, str) or not publisher.strip():
        issues.append("missing publisher")

    digest = sig.get("digest")
    if not digest:
        issues.append("missing digest")
    elif not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        issues.append("invalid digest")

    algorithm = sig.get("algorithm")
    if (
        not isinstance(algorithm, str)
        or algorithm.strip().lower() not in SUPPORTED_ALGORITHMS
    ):
        issues.append("unknown algorithm")

    value = sig.get("value")
    if (
        not isinstance(value, str)
        or not value
        or not _HEX_RE.fullmatch(value)
        or len(value) % 2 != 0
    ):
        issues.append("invalid signature value")

    try:
        _epoch(sig.get("timestamp"))
    except (TypeError, ValueError):
        issues.append("invalid timestamp")

    return issues


def signature_batch(packages: Any, store: Any, now: Any) -> dict:
    """Verify a sequence of packages and return individual verdicts.

    Every package is verified independently: no verdict is cached or
    shared, and one malformed entry can never abort the rest of the batch.
    """
    results: list[dict] = []
    if (
        not isinstance(packages, Iterable)
        or isinstance(packages, (str, bytes, Mapping))
    ):
        return {
            "valid": False,
            "results": [_verdict(False, "invalid package")],
        }

    for package in packages:
        try:
            if not isinstance(package, Mapping):
                results.append(_verdict(False, "invalid package"))
                continue
            sig = package.get("signature")
            if not isinstance(sig, Mapping):
                result = _verdict(False, "missing signature")
            else:
                result = verify(package, sig, store, now)
        except (TypeError, ValueError):
            result = _verdict(False, "invalid package")
        results.append(result)

    return {
        "valid": all(item.get("valid") is True for item in results),
        "results": results,
    }
