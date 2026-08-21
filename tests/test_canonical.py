from __future__ import annotations

import pytest

from ccm_controls.canonical import (
    CanonicalizationError,
    canonical_json,
    require_digest,
    sha256_digest,
    stable_identifier,
)


def test_canonical_json_sorts_keys_and_hashes_equivalent_values() -> None:
    first = {"z": [{"b": 2, "a": 1}], "a": True}
    second = {"a": True, "z": [{"a": 1, "b": 2}]}
    assert canonical_json(first) == b'{"a":true,"z":[{"a":1,"b":2}]}'
    assert sha256_digest(first) == sha256_digest(second)


@pytest.mark.parametrize(
    "value",
    [1.5, float("nan"), float("inf"), 9_007_199_254_740_992, {"a": b"bytes"}, {1: "key"}],
)
def test_canonical_json_rejects_unsafe_or_unsupported_values(value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


def test_canonical_string_digest_and_identifier_boundaries() -> None:
    assert canonical_json(None) == b"null"
    with pytest.raises(CanonicalizationError):
        canonical_json({"name": "\ud800"})
    with pytest.raises(CanonicalizationError):
        require_digest("sha256:INVALID")
    assert stable_identifier("control", {"rule": "mfa"}) == stable_identifier(
        "control", {"rule": "mfa"}
    )
    with pytest.raises(CanonicalizationError):
        stable_identifier("Bad-prefix", {"rule": "mfa"})
    with pytest.raises(CanonicalizationError):
        stable_identifier("control", {"rule": "mfa"}, length=10)
