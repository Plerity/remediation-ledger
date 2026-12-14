"""Async callables, a ledger loaded near the stack limit, linear merging, and count-setting limits."""

from __future__ import annotations

import gc
import inspect
from pathlib import Path
import sys
import time
from typing import Any
import warnings

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, FakeNotifier, new_ledger, signal
from test_cycle import CFG, Rig, actions

from remediation_ledger import PolicyConfig, RemediationLedger, Signal, run_cycle
from remediation_ledger.cycle import _merge_signals
from remediation_ledger.cycle_log import check_retention
from remediation_ledger.policy import MAX_COUNT_SETTING

# ---------------------------------------------------------------------------
# Two guards whose removal no earlier test noticed
# ---------------------------------------------------------------------------


def test_a_cycle_log_whose_tmp_file_would_be_the_ledger_is_refused(tmp_path: Path) -> None:
    # trim_cycles writes <log>.tmp and then replaces <log> with it, so a ledger at <log>.tmp would be destroyed.
    led = new_ledger(tmp_path / "cycles.jsonl.tmp")
    with pytest.raises(ValueError, match="cycle_log"):
        run_cycle(signals=[], ledger=led, cycle_log=tmp_path / "cycles.jsonl", config=CFG, shadow=True, now=NOW)


def test_save_cause_and_the_alert_never_carry_an_oserror_message(tmp_path: Path) -> None:
    class Leaky(RemediationLedger):
        def save(self) -> None:
            raise OSError(28, "No space left on device", "/srv/secret-project/ledger.json.tmp")

    rig = Rig(tmp_path)
    rig.led = Leaky(rig.path, allow_temporary=True)
    result = rig.run([signal()])
    assert result.save_failed and result.save_cause == "OSError"  # the type, not the message
    assert rig.notifier.messages  # an alert did go out, and it is clean:
    text = "\n".join(f"{title}\n{summary}" for title, summary, _ in rig.notifier.messages)
    assert "secret-project" not in text and "No space" not in text


# ---------------------------------------------------------------------------
# async callables
# ---------------------------------------------------------------------------


class AsyncDispatcher:
    async def dispatch(self, entry: Any) -> str:
        return "job"


class AsyncEscalator:
    async def escalate(self, entry: Any, reason: str) -> bool:
        return True


class AsyncNotifier:
    async def notify(self, title: str, summary: str, severity: str) -> bool:
        return True


@pytest.mark.parametrize(
    "role, make, shadow",
    [
        ("dispatcher", AsyncDispatcher, False),
        ("escalator", AsyncEscalator, False),
        ("notifier", AsyncNotifier, False),
        ("notifier", AsyncNotifier, True),
    ],
)
def test_an_async_method_is_refused_before_anything_happens(tmp_path: Path, role: str, make: Any, shadow: bool) -> None:
    rig = Rig(tmp_path)
    setattr(rig, role, make())
    with pytest.raises(TypeError, match=f"{role}\\.\\w+ is an async function"):
        rig.run([signal()], shadow=shadow)
    assert not rig.path.exists() and not rig.cycles.exists()  # nothing was written, nothing was called


def test_a_sync_function_that_returns_a_coroutine_is_a_failed_launch_and_leaves_no_warning(tmp_path: Path) -> None:
    async def work() -> str:
        return "job"

    class Sneaky:
        coroutine: Any = None

        def dispatch(self, entry: Any) -> Any:
            self.coroutine = work()  # a coroutine object: truthy, not None, and nothing has run
            return self.coroutine

    sneaky = Sneaky()
    rig = Rig(tmp_path)
    rig.dispatcher = sneaky  # type: ignore[assignment]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result = rig.run([signal()])
        gc.collect()
    assert actions(result) == ["launch_failed"] and result.outcomes[0].error == "TypeError"
    assert rig.entry().session_id is None and rig.entry().attempts == 0
    assert inspect.getcoroutinestate(sneaky.coroutine) == inspect.CORO_CLOSED  # closed, not left to warn at garbage collection
    assert [str(w.message) for w in caught if "never awaited" in str(w.message)] == []


def test_a_returned_awaitable_from_an_escalator_does_not_mute_the_fingerprint(tmp_path: Path) -> None:
    async def hand_off() -> bool:
        return True

    class Sneaky:
        def escalate(self, entry: Any, reason: str) -> Any:
            return hand_off()

    rig = Rig(tmp_path)
    rig.escalator = Sneaky()  # type: ignore[assignment]
    result = rig.run([signal(kind="KeyError")])
    assert actions(result) == ["escalation_failed"] and result.outcomes[0].error == "TypeError"
    assert rig.entry().status == "detected"  # still eligible: retried next cycle, not silently dropped


def test_a_returned_awaitable_from_a_notifier_is_not_delivered(tmp_path: Path) -> None:
    async def sent() -> bool:
        return True

    class Sneaky:
        def notify(self, title: str, summary: str, severity: str) -> Any:
            return sent()

    rig = Rig(tmp_path)
    rig.notifier = Sneaky()  # type: ignore[assignment]
    result = rig.run([signal()], shadow=True)
    assert result.notify_failed == 1 and result.shadowed == 0 and rig.entry().last_notified is None


def test_awaitables_without_a_close_method_are_still_refused(tmp_path: Path) -> None:
    class Waitable:
        def __await__(self) -> Any:
            yield

    class Sneaky:
        def dispatch(self, entry: Any) -> Any:
            return Waitable()

    rig = Rig(tmp_path)
    rig.dispatcher = Sneaky()  # type: ignore[assignment]
    assert actions(rig.run([signal()])) == ["launch_failed"]


def test_ordinary_synchronous_objects_are_unaffected(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher, rig.escalator, rig.notifier = FakeDispatcher(), FakeEscalator(), FakeNotifier()
    assert actions(rig.run([signal(), signal("esc", kind="KeyError")])) == ["dispatched", "escalated"]


# ---------------------------------------------------------------------------
# a valid ledger loaded from a nearly full stack
# ---------------------------------------------------------------------------


def test_loading_a_valid_ledger_from_a_nearly_full_stack_does_not_quarantine_it(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    deep: dict[str, Any] = {}
    for _ in range(62):
        deep = {"x": deep}
    led.observe(fingerprint="fp", kind="K", surface="s", detail={"d": deep}, now=NOW)
    led.save()

    def descend(n: int) -> RemediationLedger:
        if n == 0:
            return RemediationLedger(path, allow_temporary=True)
        return descend(n - 1)

    base = len(inspect.stack(0))
    spare = 60  # frames left for the load itself: far too few for the decoder on 3.10 and 3.11
    limit_before = sys.getrecursionlimit()
    loaded = descend(limit_before - base - spare)
    assert list(tmp_path.glob("*.corrupt-*")) == []
    assert loaded.get("fp") is not None
    assert sys.getrecursionlimit() == limit_before  # the process-wide limit is never touched


def test_a_file_that_is_deep_on_its_own_is_still_bad_content(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("[" * 100000, encoding="utf-8")
    assert new_ledger(path).all_entries() == []
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


# ---------------------------------------------------------------------------
# merging duplicates is linear
# ---------------------------------------------------------------------------


def _best_of(runs: int, make: Any) -> float:
    best = float("inf")
    for _ in range(runs):
        batch = make()
        start = time.perf_counter()
        _merge_signals(batch)
        best = min(best, time.perf_counter() - start)
    return best


def test_merging_duplicates_with_different_detail_keys_is_not_quadratic() -> None:
    n = 2_000

    def distinct() -> list[Signal]:
        return [Signal("fp", "K", "s", detail={f"request-{i}": i}) for i in range(n)]

    def same() -> list[Signal]:
        return [Signal("fp", "K", "s", detail={"request": i}) for i in range(n)]

    t_distinct, t_same = _best_of(3, distinct), _best_of(3, same)
    # Same count of duplicates; only the number of distinct keys differs. Quadratic merging made the
    # first about 150 times slower on the machine this was written on; a linear merge keeps them within a small factor.
    assert t_distinct < 25 * max(t_same, 1e-4)


def test_the_one_pass_merge_gives_the_same_result_as_merging_one_at_a_time() -> None:
    sigs = [
        Signal("a", "K1", "s1", count=2, owner=None, priority=5, detail={"x": 1, "y": 1}),
        Signal("b", "K", "s", count=1, owner="b-owner"),
        Signal("a", "K2", "s2", count=3, owner="first", priority=1, detail={"y": 2, "z": 3}),
        Signal("a", "K3", "s3", count=4, owner="second", priority=9, detail={"w": 0}),
    ]
    merged, dropped = _merge_signals(sigs)
    a = merged["a"]
    assert (a.kind, a.surface, a.count, a.owner, a.priority) == ("K1", "s1", 9, "first", 1)
    assert a.detail == {"x": 1, "y": 2, "z": 3, "w": 0}  # later keys win
    assert merged["b"].owner == "b-owner" and dropped == 0 and list(merged) == ["a", "b"]


# ---------------------------------------------------------------------------
# count settings have a ceiling
# ---------------------------------------------------------------------------

COUNT_SETTINGS = ["max_inflight", "max_attempts", "max_launch_failures", "min_occurrences", "mass_failure_threshold"]


def test_a_count_setting_of_thousands_of_digits_is_refused_at_construction() -> None:
    with pytest.raises(ValueError, match="min_occurrences must be <="):
        PolicyConfig(min_occurrences=10**4500)  # used to construct, then raise inside decide() on every cycle


@pytest.mark.parametrize("name", [*COUNT_SETTINGS, "resolution_green_runs"])
def test_every_count_setting_accepts_the_ceiling_and_refuses_one_above(name: str) -> None:
    assert MAX_COUNT_SETTING == 10**9
    assert getattr(PolicyConfig(**{name: MAX_COUNT_SETTING}), name) == MAX_COUNT_SETTING
    with pytest.raises(ValueError, match=f"{name} must be <= 1000000000"):
        PolicyConfig(**{name: MAX_COUNT_SETTING + 1})


def test_the_cycle_log_row_limit_has_the_same_ceiling() -> None:
    check_retention(10**9, 30.0)
    with pytest.raises(ValueError, match="max_rows"):
        check_retention(10**9 + 1, 30.0)
    with pytest.raises(ValueError, match="max_rows"):
        check_retention(10**5000, 30.0)
