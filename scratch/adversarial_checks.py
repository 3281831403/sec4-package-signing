"""Adversarial checks for the package-signature verifier invariants."""

import sys

sys.path.insert(0, "/home/zq/feedback/uidreczz28emfXIRz5P/src")

from pkgsign import (  # noqa: E402
    check_digest,
    check_key_trusted,
    check_key_validity,
    check_revoked,
    parse_signature,
    signature_batch,
    validate_signature,
    verify,
)

NOW = 1_800_000_000.0
DIGEST = "a" * 64
OTHER_DIGEST = "b" * 64
SIGNATURE_VALUE = "ab" * 64
KEY_ID = "release-key"
PUBLISHER = "alice"

failures = []


def check(name, condition):
    if not condition:
        failures.append(name)
        print(f"FAIL: {name}")
    else:
        print(f"ok:   {name}")


def key(publisher=PUBLISHER, algorithm="ed25519", not_before=NOW - 1000.0,
        not_after=NOW + 1000.0):
    return {
        "publisher": publisher,
        "algorithm": algorithm,
        "not_before": not_before,
        "not_after": not_after,
    }


def signature(**overrides):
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


def store(revoked=None, trusted=None, keys=None):
    return {
        "trusted": {KEY_ID} if trusted is None else trusted,
        "revoked": {} if revoked is None else revoked,
        "keys": {KEY_ID: key()} if keys is None else keys,
    }


def package(sig=None, *, digest=DIGEST, version="1.0.0", publisher=PUBLISHER):
    if sig is None:
        sig = signature()
    return {
        "name": "widget",
        "version": version,
        "publisher": publisher,
        "digest": digest,
        "signature": sig,
    }


# ---------- invariant 1: revoked keys can never verify ----------

# bare marker revocation
s = store(revoked={KEY_ID: True})
check("mapping bare-true revokes", check_revoked(KEY_ID, s["revoked"], NOW) is True)
check("verify rejects bare-true revocation",
      verify(package(), signature(), s, NOW)["valid"] is False)

# timestamped revocation before/after the stamp
s = store(revoked={KEY_ID: NOW - 30.0})
check("revoked 30s ago is active now", check_revoked(KEY_ID, s["revoked"], NOW) is True)
check("verify rejects timestamped revocation",
      verify(package(), signature(), s, NOW)["valid"] is False)

s = store(revoked={KEY_ID: NOW + 30.0})
check("future revocation not yet active", check_revoked(KEY_ID, s["revoked"], NOW) is False)
check("future revocation still verifies",
      verify(package(), signature(), s, NOW)["valid"] is True)

# list-form revocations
s = store(revoked=[KEY_ID])
check("list string revocation", check_revoked(KEY_ID, s["revoked"], NOW) is True)
s = store(revoked=[{"key_id": KEY_ID, "revoked_at": NOW - 1.0}])
check("list mapping revocation past stamp", check_revoked(KEY_ID, s["revoked"], NOW) is True)
s = store(revoked=[{"key_id": KEY_ID, "revoked_at": NOW + 1000.0}])
check("list mapping revocation future", check_revoked(KEY_ID, s["revoked"], NOW) is False)
s = store(revoked=[{"key_id": KEY_ID}])
check("list mapping bare marker revokes", check_revoked(KEY_ID, s["revoked"], NOW) is True)
s = store(revoked=[{"key_id": KEY_ID, "revoked_at": "garbage"}])
check("malformed revocation record fails closed",
      check_revoked(KEY_ID, s["revoked"], NOW) is True)
check("unrelated key not revoked",
      check_revoked("other", {KEY_ID: NOW - 1.0}, NOW) is False)
check("empty revoked structure", check_revoked(KEY_ID, {}, NOW) is False)

# ---------- invariant 2: digest mismatch must always fail ----------

s = store()
check("digest equal content matches",
      check_digest({"digest": DIGEST}, {"digest": DIGEST}) is True)
check("digest different content fails",
      check_digest({"digest": OTHER_DIGEST}, {"digest": DIGEST}) is False)
check("digest non-hex fails",
      check_digest({"digest": "z" * 64}, {"digest": DIGEST}) is False)
check("digest wrong length fails",
      check_digest({"digest": "a" * 32}, {"digest": DIGEST}) is False)
bad_pkg = package(digest=OTHER_DIGEST, version="2.0.0")
v = verify(bad_pkg, signature(), s, NOW)
check("verify rejects different digest", v["valid"] is False and v["reason"] == "digest mismatch")
check("verify accepts identical digest",
      verify(package(), signature(), s, NOW)["valid"] is True)

# ---------- trusted key gate ----------

s = store(trusted=set())
check("untrusted key rejected by verify",
      verify(package(), signature(), s, NOW)["valid"] is False)
check("untrusted key reason",
      verify(package(), signature(), s, NOW)["reason"] == "untrusted key")
s = store()
s["keys"]["mirror"] = key()
sig = signature(key_id="mirror")
check("mirror key not in trusted set",
      check_key_trusted("mirror", s["trusted"]) is False)
check("verify rejects mirror-key signature",
      verify(package(sig), sig, s, NOW)["valid"] is False)

# unknown / missing key fails closed
s = store(keys={})
v = verify(package(), signature(), s, NOW)
check("unknown key rejected", v["valid"] is False and v["reason"] == "unknown key")

# ---------- key validity window ----------

expired = key(not_before=NOW - 2000.0, not_after=NOW - 1000.0)
check("expired key fails validity", check_key_validity(expired, NOW) is False)
future = key(not_before=NOW + 1000.0, not_after=NOW + 2000.0)
check("not-yet-valid key fails", check_key_validity(future, NOW) is False)
check("in-window key passes", check_key_validity(key(), NOW) is True)
check("non-mapping key fails", check_key_validity("nope", NOW) is False)
check("window missing bounds fails", check_key_validity({}, NOW) is False)

s = store(keys={KEY_ID: expired})
check("verify rejects expired key", verify(package(), signature(), s, NOW)["valid"] is False)
s = store(keys={KEY_ID: future})
check("verify rejects future key", verify(package(), signature(), s, NOW)["valid"] is False)

# algorithm mismatch between sig and key
s = store(keys={KEY_ID: key(algorithm="rsa-pss-sha256")})
check("algorithm mismatch rejected",
      verify(package(), signature(), s, NOW)["valid"] is False)

# unsupported algorithm
s = store()
sig = signature(algorithm="md5-rsa")
v = verify(package(sig), sig, s, NOW)
check("unsupported algorithm rejected",
      v["valid"] is False and v["reason"] == "unsupported algorithm")

# ---------- signature format ----------

for bad_value in ("not-hex", "abc", "", "AB12ZZ", 12345, None):
    try:
        parse_signature(signature(value=bad_value))
        check(f"parse rejects value={bad_value!r}", False)
    except ValueError:
        check(f"parse rejects value={bad_value!r}", True)

for bad_digest in ("short", "g" * 64, "", 42, None):
    try:
        parse_signature(signature(digest=bad_digest))
        check(f"parse rejects digest={bad_digest!r}", False)
    except ValueError:
        check(f"parse rejects digest={bad_digest!r}", True)

for bad_field in ("key_id", "publisher"):
    try:
        parse_signature(signature(**{bad_field: ""}))
        check(f"parse rejects empty {bad_field}", False)
    except ValueError:
        check(f"parse rejects empty {bad_field}", True)

for bad_ts in ("not-a-time", float("inf"), None):
    try:
        parse_signature(signature(timestamp=bad_ts))
        check(f"parse rejects timestamp={bad_ts!r}", False)
    except ValueError:
        check(f"parse rejects timestamp={bad_ts!r}", True)

try:
    parse_signature(["not", "a", "mapping"])
    check("parse rejects non-mapping", False)
except ValueError:
    check("parse rejects non-mapping", True)

normalized = parse_signature(signature(value="AB" * 64, digest="A" * 64))
check("parse normalizes hex to lowercase",
      normalized["value"] == "ab" * 64 and normalized["digest"] == "a" * 64)

issues = validate_signature(signature())
check("validate_signature clean for good record", issues == [])
issues = validate_signature(signature(value="xx", digest="nope", algorithm="md5"))
check("validate_signature reports all problems",
      {"invalid signature value", "invalid digest", "unknown algorithm"} <= set(issues))

# malformed signature fed to verify never raises
s = store()
v = verify(package(), {"key_id": KEY_ID}, s, NOW)
check("verify handles malformed sig", v["valid"] is False and v["reason"] == "malformed signature")
v = verify(package(), "not-a-mapping", s, NOW)
check("verify rejects non-mapping sig", v["valid"] is False and v["reason"] == "malformed signature")

# publisher mismatch
sig = signature(publisher="mallory")
check("publisher mismatch rejected",
      verify(package(), sig, s, NOW)["valid"] is False)

# ---------- batch independence ----------

first = package()
second = package(digest=OTHER_DIGEST, version="2.0.0")
result = signature_batch([first, second], store(), NOW)
check("batch first valid", result["results"][0]["valid"] is True)
check("batch second invalid", result["results"][1]["valid"] is False)
check("batch overall invalid", result["valid"] is False)

# same publisher, one good then one revoked: must not share cached verdict
s = store()
batch = [package(version="1.0.0"), package(version="2.0.0")]
result = signature_batch(batch, s, NOW)
check("batch both good initially", result["valid"] is True)
s2 = store(revoked={KEY_ID: NOW - 5.0})
result = signature_batch(batch, s2, NOW)
check("batch each package sees revocation",
      all(r["valid"] is False for r in result["results"]))

# different key per package: verdicts must be independent.
# pkg_b is signed by another trusted key, but its signature covers a
# different digest than the package actually carries -> invalid.
s = store()
s["trusted"].add("other-key")
s["keys"]["other-key"] = key()
pkg_a = package()
pkg_b_sig = signature(key_id="other-key", digest=DIGEST)
pkg_b = package(pkg_b_sig, digest=OTHER_DIGEST, version="9.9.9")
result = signature_batch([pkg_a, pkg_b], s, NOW)
check("batch mixed: good then bad independent",
      result["results"][0]["valid"] is True and result["results"][1]["valid"] is False)

# garbage entries inside the batch never abort it
result = signature_batch([package(), "junk", 42, None, {}], store(), NOW)
check("batch survives garbage entries",
      len(result["results"]) == 5
      and result["results"][0]["valid"] is True
      and all(r["valid"] is False for r in result["results"][1:]))

# non-iterable batch input
result = signature_batch(None, store(), NOW)
check("batch handles non-iterable", result["valid"] is False)
result = signature_batch("a string", store(), NOW)
check("batch rejects string", result["valid"] is False)

# ---------- input robustness ----------

check("verify rejects non-mapping package",
      verify("pkg", signature(), store(), NOW)["valid"] is False)
check("verify rejects non-mapping store",
      verify(package(), signature(), "store", NOW)["valid"] is False)
check("verify rejects bad now",
      verify(package(), signature(), store(), "yesterday")["valid"] is False)

print()
if failures:
    print(f"{len(failures)} CHECK(S) FAILED")
    sys.exit(1)
print("ALL ADVERSARIAL CHECKS PASSED")
