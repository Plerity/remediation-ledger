"""The fingerprint hash is a persisted key: its bytes must never change."""

from __future__ import annotations

import hashlib

import pytest

from remediation_ledger import fingerprint_hash


def test_matches_a_plain_sha1_of_the_pipe_joined_parts() -> None:
    expected = hashlib.sha1(b"orders-api|GET /orders|TimeoutError", usedforsecurity=False).hexdigest()
    assert fingerprint_hash("orders-api", "GET /orders", "TimeoutError") == expected


def test_pinned_digests_never_change() -> None:
    # Literal values, written down once. If one of these fails, the algorithm,
    # the separator or the encoding changed, and every existing ledger would be orphaned.
    # The digests are written in groups of eight so that secret scanners do not
    # mistake these public test vectors for a leaked hex token.
    pinned = {
        ("a", "b", "c"): "c74a3276 c7e3cbbf 386b6332 e627989d fc851c00",
        ("orders-api", "GET /orders", "TimeoutError"): "c36036ef 445496b3 d3567c50 83adecad 36e8dc64",
        ("",): "da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709",  # sha1 of the empty string
        ("abc",): "a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d",  # the standard test vector
    }
    for parts, grouped in pinned.items():
        assert fingerprint_hash(*parts) == grouped.replace(" ", "")


def _pinned(raw: str) -> str:
    return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()


def test_is_deterministic_and_forty_hex_characters() -> None:
    first = fingerprint_hash("svc", "/ep", "Err")
    assert first == fingerprint_hash("svc", "/ep", "Err")
    assert len(first) == 40
    int(first, 16)  # hex


def test_different_parts_give_different_hashes() -> None:
    assert fingerprint_hash("svc-a", "/ep", "Err") != fingerprint_hash("svc-b", "/ep", "Err")
    assert fingerprint_hash("svc", "/ep-a", "Err") != fingerprint_hash("svc", "/ep-b", "Err")
    assert fingerprint_hash("svc", "/ep", "ErrA") != fingerprint_hash("svc", "/ep", "ErrB")


def test_part_order_matters() -> None:
    assert fingerprint_hash("a", "b") != fingerprint_hash("b", "a")


def test_empty_parts_are_valid_and_keep_their_separator() -> None:
    assert fingerprint_hash("svc", "/ep", "") == _pinned("svc|/ep|")
    assert fingerprint_hash("svc", "/ep", "") != fingerprint_hash("svc", "/ep")


def test_utf8_encoding() -> None:
    assert fingerprint_hash("café") == hashlib.sha1("café".encode("utf-8"), usedforsecurity=False).hexdigest()


def test_separator_inside_a_part_collides_as_documented() -> None:
    # Documented caveat: parts are joined without escaping.
    assert fingerprint_hash("a|b", "c") == fingerprint_hash("a", "b|c")


def test_non_string_part_is_refused() -> None:
    with pytest.raises(TypeError):
        fingerprint_hash("a", 5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        fingerprint_hash("a", None)  # type: ignore[arg-type]
