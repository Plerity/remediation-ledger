"""Merging duplicate signals: the linear merge gives exactly the result of merging one signal at a time.

``_one_at_a_time`` below is the straightforward definition: merge each duplicate into what was merged
before and build (and so re-validate) the result after every step; if the merged detail breaks a cap,
the signal's detail alone is dropped. The merge in the package computes the same thing without
re-validating each step. These tests compare the two on many random inputs, with the caps shrunk so
that they are hit often, and on the real caps at their edges.
"""

from __future__ import annotations

import random
import time
from typing import Any

import pytest
from _helpers import signal

import remediation_ledger.ledger as ledger_module
from remediation_ledger import Signal
from remediation_ledger.cycle import _merge_signals
from remediation_ledger.ledger import MAX_COUNT


def _one_at_a_time(signals: list[Signal]) -> tuple[dict[str, Signal], int]:
    merged: dict[str, Signal] = {}
    dropped = 0
    for sig in signals:
        prior = merged.get(sig.fingerprint)
        if prior is None:
            merged[sig.fingerprint] = Signal(
                fingerprint=sig.fingerprint,
                kind=sig.kind,
                surface=sig.surface,
                count=sig.count,
                owner=sig.owner,
                priority=sig.priority,
                detail=dict(sig.detail),
            )
            continue
        fields: dict[str, Any] = {
            "fingerprint": prior.fingerprint,
            "kind": prior.kind,
            "surface": prior.surface,
            "count": min(prior.count + sig.count, MAX_COUNT),
            "owner": prior.owner or sig.owner,
            "priority": min(prior.priority, sig.priority),
        }
        try:
            merged[sig.fingerprint] = Signal(**fields, detail={**prior.detail, **sig.detail})
        except (TypeError, ValueError):
            merged[sig.fingerprint] = Signal(**fields, detail=prior.detail)
            dropped += 1
    return merged, dropped


def _same(new: tuple[dict[str, Signal], int], old: tuple[dict[str, Signal], int]) -> bool:
    (new_merged, new_dropped), (old_merged, old_dropped) = new, old
    if new_dropped != old_dropped or list(new_merged) != list(old_merged):
        return False
    for fp, a in new_merged.items():
        b = old_merged[fp]
        fields_equal = (a.kind, a.surface, a.count, a.owner, a.priority) == (b.kind, b.surface, b.count, b.owner, b.priority)
        if not fields_equal or a.detail != b.detail or list(a.detail) != list(b.detail):  # values and key order
            return False
    return True


def _value(rng: random.Random, containers: int) -> Any:
    """A JSON value holding exactly ``containers`` dicts and lists (0 gives a scalar)."""
    if containers == 0:
        return rng.choice([1, "text", None, 2.5, True, 10**20])
    inside = containers - 1
    parts: list[int] = []
    while inside:
        part = rng.randint(1, inside)
        parts.append(part)
        inside -= part
    children = [_value(rng, part) for part in parts]
    if rng.random() < 0.5:
        return children
    return {f"c{i}": child for i, child in enumerate(children)}


def _random_signals(rng: random.Random, max_value_containers: int) -> list[Signal]:
    keys = ["k0", "k1", "k2", "k3", "k4"]
    counts = [0, 1, 7, MAX_COUNT, MAX_COUNT - 1, MAX_COUNT // 2 + 1]
    out: list[Signal] = []
    for _ in range(rng.randint(1, 9)):
        detail = {key: _value(rng, rng.choice([0, 0, 1, 2, 3, max_value_containers])) for key in rng.sample(keys, rng.randint(0, 4))}
        try:
            out.append(
                Signal(
                    fingerprint=rng.choice(["a", "b", "c"]),
                    kind=rng.choice(["K1", "K2", "K3"]),
                    surface=rng.choice(["s1", "s2"]),
                    count=rng.choice(counts),
                    owner=rng.choice([None, "", "   ", "x", "y"]),
                    priority=rng.randint(-3, 3),
                    detail=detail,
                )
            )
        except TypeError:  # a value too big or too deep for the shrunk caps is not a valid signal on its own
            continue
    return out


def _has_overwrite(signals: list[Signal]) -> bool:
    """True when some fingerprint has two signals that carry the same detail key."""
    for fp in {s.fingerprint for s in signals}:
        keys = [k for s in signals if s.fingerprint == fp for k in s.detail]
        if len(keys) != len(set(keys)):
            return True
    return False


def test_the_linear_merge_equals_merging_one_at_a_time_on_random_inputs_with_tiny_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ledger_module, "MAX_DETAIL_CONTAINERS", 12)
    monkeypatch.setattr(ledger_module, "MAX_DETAIL_DEPTH", 5)
    rng = random.Random(4242)
    cases = dropped_cases = saturated_cases = overwrite_cases = 0
    while cases < 4_000:
        signals = _random_signals(rng, max_value_containers=rng.choice([4, 8, 11]))
        if not signals:
            continue
        expected = _one_at_a_time(signals)
        assert _same(_merge_signals(signals), expected), signals
        cases += 1
        dropped_cases += expected[1] > 0
        saturated_cases += any(s.count == MAX_COUNT for s in expected[0].values())
        overwrite_cases += _has_overwrite(signals)
    # The comparison only means something if the interesting cases were really in the sample.
    assert dropped_cases > 300 and saturated_cases > 200 and overwrite_cases > 500


def _wide(n: int, prefix: str) -> dict[str, Any]:
    """A dict holding ``n`` empty dicts: ``n + 1`` containers in all."""
    return {f"{prefix}{i}": {} for i in range(n)}


def _edge_cases(cap: int) -> dict[str, list[Signal]]:
    half = cap // 2 + 5  # each fits alone; two together do not
    return {
        # The second signal's detail overflows and is dropped whole (z too); the third overwrites a key of the first.
        "overflow_then_overwrite": [
            signal("f", detail=_wide(half, "a")),
            signal("f", detail={**_wide(half, "b"), "z": "x"}),
            signal("f", detail={"a0": 1}),
        ],
        # Later keys that replace earlier ones keep the total down: both fit, nothing is dropped.
        "overwrite_keeps_it_small": [signal("f", detail=_wide(half, "a")), signal("f", detail=_wide(half, "a"))],
        # An overwrite with a smaller value frees room that a later signal then uses.
        "overwrite_frees_room": [
            signal("f", detail=_wide(half, "a")),
            signal("f", detail={"a0": 1, **{k: 1 for k in list(_wide(half, "a"))[1:]}}),
            signal("f", detail=_wide(half, "b")),
        ],
        # Exactly at the cap (dicts and lists, the dict itself included), then one more key.
        "exactly_the_cap": [signal("f", detail=_wide(cap - 2, "a")), signal("f", detail={"x": {}}), signal("f", detail={"y": {}})],
    }


def test_the_linear_merge_equals_merging_one_at_a_time_at_the_edges_of_a_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ledger_module, "MAX_DETAIL_CONTAINERS", 1_000)
    cases = _edge_cases(1_000)
    for name, signals in cases.items():
        assert _same(_merge_signals(signals), _one_at_a_time(signals)), name
    merged, dropped = _merge_signals(cases["overflow_then_overwrite"])
    assert dropped == 1 and "z" not in merged["f"].detail and merged["f"].detail["a0"] == 1
    assert _merge_signals(cases["overwrite_keeps_it_small"])[1] == 0
    assert _merge_signals(cases["overwrite_frees_room"])[1] == 0  # the second signal gave the room back
    merged, dropped = _merge_signals(cases["exactly_the_cap"])
    assert dropped == 1 and "x" in merged["f"].detail and "y" not in merged["f"].detail


def test_the_linear_merge_equals_merging_one_at_a_time_at_the_real_cap() -> None:
    signals = _edge_cases(100_000)["overflow_then_overwrite"]  # two details of 50,010 dicts: one is dropped whole
    assert _same(_merge_signals(signals), _one_at_a_time(signals))
    merged, dropped = _merge_signals(signals)
    assert dropped == 1 and "z" not in merged["f"].detail


def test_count_saturation_matches_at_every_step() -> None:
    for counts in ([MAX_COUNT, 1], [MAX_COUNT - 1, 1, 1], [MAX_COUNT, MAX_COUNT, 0], [0, 0, 0], [5, MAX_COUNT]):
        signals = [signal("f", count=c) for c in counts]
        assert _same(_merge_signals(signals), _one_at_a_time(signals)), counts
    assert _merge_signals([signal("f", count=MAX_COUNT), signal("f", count=3)])[0]["f"].count == MAX_COUNT


def test_a_group_that_breaks_a_cap_does_not_slow_the_merge_of_other_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ledger_module, "MAX_DETAIL_CONTAINERS", 1_000)
    n = 2_000

    def others() -> list[Signal]:
        return [Signal("other", "K", "s", detail={f"request-{i}": i}) for i in range(n)]

    def with_a_breaking_group() -> list[Signal]:
        wide = {f"w{i}": {} for i in range(600)}
        return [Signal("big", "K", "s", detail=wide), Signal("big", "K", "s", detail={f"v{i}": {} for i in range(600)}), *others()]

    def best_of(make: Any) -> float:
        best = float("inf")
        for _ in range(3):
            batch = make()
            start = time.perf_counter()
            merged, dropped = _merge_signals(batch)
            best = min(best, time.perf_counter() - start)
        assert len(merged) == (2 if make is with_a_breaking_group else 1)
        return best

    alone, mixed = best_of(others), best_of(with_a_breaking_group)
    # The breaking group is dealt with by itself; the 2,000 duplicates of the other one stay linear.
    # (Before, any group that broke a cap sent every group in the read through the slow one-at-a-time path.)
    assert mixed < 25 * max(alone, 1e-3)


def test_a_signal_with_an_empty_detail_and_a_first_signal_with_none_merge_like_the_reference() -> None:
    signals = [signal("f", detail={}), signal("f", detail={"a": 1}), signal("f", detail={}), signal("g", detail={})]
    assert _same(_merge_signals(signals), _one_at_a_time(signals))
