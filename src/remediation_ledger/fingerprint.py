"""A stable fingerprint hash: the key that identifies "the same failure".

A fingerprint is what turns a signal that fires again and again (an error
counted in every polling window, an alert that stays open) into an
edge-triggered event: a fingerprint the ledger has never seen, or a resolved one
that came back, is news; one the ledger already knows is governed by cooldown
and attempt limits.

What goes into the fingerprint is your decision. Choose parts that identify the
failure and nothing that varies from one occurrence to the next (no timestamps,
request ids, counts, or line numbers that move with every deploy). Too many
parts and one bug becomes many fingerprints; too few and different bugs share
one.

Stability invariant
-------------------
The algorithm (SHA-1), the separator (``"|"``), the UTF-8 encoding and the part
order must never change once a ledger exists. Ledger entries are keyed by these
digests. If the scheme changes, every failure the ledger already knows hashes to
a new key: escalated failures look new again, attempt counts and cooldowns are
lost, and a loop that was quiet dispatches for every open failure at once. The
mass-failure breaker would catch that burst, but the old entries stay behind as
orphans that nothing can ever resolve. To change a scheme, start a new ledger
file, or migrate the old keys deliberately.

SHA-1 is used here only as a short, stable key. It is not used for anything an
attacker could exploit, so the call passes ``usedforsecurity=False`` (which also
keeps it working on builds that restrict SHA-1 for security use).

Collision caveat: the parts are joined with ``"|"`` without escaping, so
``("a|b", "c")`` and ``("a", "b|c")`` produce the same digest. If a part can
contain ``"|"``, replace or strip it before you call this function.
"""

from __future__ import annotations

import hashlib

__all__ = ["fingerprint_hash"]

_SEPARATOR = "|"


def fingerprint_hash(*parts: str) -> str:
    """Return the 40-character hexadecimal SHA-1 of ``parts`` joined with ``"|"``.

    ``fingerprint_hash("api", "/orders", "Timeout")`` hashes the UTF-8 bytes of
    ``"api|/orders|Timeout"``. The result is the same on every platform and
    Python version.

    Raises:
        TypeError: if a part is not a ``str`` (a number or ``None`` would be
            joined differently by different callers, so it is refused rather
            than coerced).
        ValueError: if no part is given (it would hash the same as a single
            empty part), or a part cannot be encoded as UTF-8 (a lone
            surrogate).
    """
    if not parts:
        raise ValueError("fingerprint_hash needs at least one part")
    for part in parts:
        if not isinstance(part, str):
            raise TypeError(f"fingerprint parts must be str, got {type(part).__name__}")
    raw = _SEPARATOR.join(parts)
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("fingerprint parts must be encodable as UTF-8 (no lone surrogates)") from exc
    return hashlib.sha1(encoded, usedforsecurity=False).hexdigest()
