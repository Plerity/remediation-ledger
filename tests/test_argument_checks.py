"""Arguments are refused where they enter, with a message that says why; a few API edges."""

from __future__ import annotations

import asyncio
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest
from _helpers import NOW, FakeEscalator, new_ledger, signal
from test_cycle import CFG, Rig, actions

from remediation_ledger import CycleResult, PolicyConfig, Signal, run_cycle
from remediation_ledger.policy import clean_text

# ---------------------------------------------------------------------------
# run_cycle arguments
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [[503], ("db", None), [b"db"]])
def test_a_non_string_blocking_source_is_refused_before_anything_happens(tmp_path: Path, bad: Any) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError, match="blocking_sources must contain only str"):
        rig.run([signal()], blocking_sources=bad)
    assert not rig.path.exists() and not rig.cycles.exists() and rig.dispatcher.calls == []


def test_blocking_sources_may_be_any_iterable_of_strings(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal()], blocking_sources=(name for name in ["db", "queue"]))
    assert result.breaker_tripped and result.breaker_signature.startswith("db|queue|")
    assert "db, queue" in result.breaker_reason  # the generator was read once, not used up by the check


@pytest.mark.parametrize("bad", ["false", "", 0, 1, None])
def test_shadow_must_be_a_bool(tmp_path: Path, bad: Any) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError, match="shadow must be a bool"):
        rig.run([signal()], shadow=bad)
    assert not rig.path.exists() and rig.dispatcher.calls == []


@pytest.mark.parametrize("bad", ["false", "no", 0, 1, None])
def test_business_hours_only_must_be_a_bool(bad: Any) -> None:
    with pytest.raises(TypeError, match="business_hours_only must be a bool"):
        PolicyConfig(business_hours_only=bad)
    assert PolicyConfig(business_hours_only=True).business_hours_only is True
    assert PolicyConfig(business_hours_only=False).business_hours_only is False


def test_zero_is_a_valid_wait_for_every_time_setting() -> None:
    cfg = PolicyConfig(cooldown_hours=0, launch_retry_hours=0, breaker_realert_hours=0)
    assert (cfg.cooldown_hours, cfg.launch_retry_hours, cfg.breaker_realert_hours) == (0, 0, 0)
    for name in ("cooldown_hours", "launch_retry_hours", "breaker_realert_hours"):
        with pytest.raises(ValueError, match=f"{name} must be >= 0"):
            PolicyConfig(**{name: -0.5})


def test_a_zero_cooldown_does_not_block_a_second_attempt_once_the_first_is_gone(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, cooldown_hours=0, max_attempts=3))
    assert actions(rig.run([signal()])) == ["dispatched"]
    rig.led.get("fp1").status = "detected"  # type: ignore[union-attr]  # as if its session was released
    assert actions(rig.run([signal()])) == ["dispatched"]  # no cooldown left to wait out


# ---------------------------------------------------------------------------
# clean_text
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [-5, 0, 1, 2, 3, 4, 5, 6, 7])
def test_clean_text_is_never_longer_than_its_limit(limit: int) -> None:
    for text in ("abcdef", "x" * 500, "a\nb"):
        assert len(clean_text(text, limit)) <= max(limit, 0)


def test_clean_text_shapes_at_small_limits() -> None:
    assert clean_text("abcdef", 0) == ""
    assert clean_text("abcdef", 2) == ".."
    assert clean_text("abcdef", 3) == "..."
    assert clean_text("abcdef", 4) == "a..."
    assert clean_text("abcdef", 6) == "abcdef"  # fits, so unchanged


# ---------------------------------------------------------------------------
# The reason a detail was refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "detail, reason",
    [
        ({1: "a", "b": 2}, "keys of different types cannot be sorted"),
        ({"a": {1, 2}}, "a value of a type JSON cannot hold"),
        ({"a": float("nan")}, "NaN or Infinity"),
        ({("t",): 1}, "a key that is not a str, int, float, bool or None"),
        ({"a": b"bytes"}, "a value of a type JSON cannot hold"),
    ],
)
def test_a_refused_detail_says_why(detail: dict[Any, Any], reason: str) -> None:
    with pytest.raises(TypeError, match="detail must be JSON-serialisable") as info:
        Signal("a", "K", "s", detail=detail)
    assert reason in str(info.value)


def test_a_refusal_never_repeats_text_an_exception_chose() -> None:
    class Hostile(dict):  # type: ignore[type-arg]
        def items(self) -> Any:
            raise TypeError("token=abc123 secret is not JSON serializable")

    with pytest.raises(TypeError) as info:
        Signal("a", "K", "s", detail=Hostile(a=1))
    assert "abc123" not in str(info.value) and "secret" not in str(info.value)


def test_an_exception_whose_text_cannot_be_read_still_gives_a_type_error() -> None:
    class Unprintable(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    class Hostile(dict):  # type: ignore[type-arg]
        def items(self) -> Any:
            raise Unprintable()

    with pytest.raises(TypeError, match="detail must be JSON-serialisable") as info:
        Signal("a", "K", "s", detail=Hostile(a=1))
    assert "Unprintable" in str(info.value)  # the class name stands in for the text


# ---------------------------------------------------------------------------
# CycleResult keeps its 0.1.0 positional order
# ---------------------------------------------------------------------------

FIELDS_IN_0_1_0 = [
    "shadow", "started_at", "observed", "detail_dropped", "new_fingerprints", "dispatched", "launch_failed", "capped",
    "escalated", "escalation_failed", "shadowed", "notify_failed", "skipped", "held", "resolved", "reaped_active",
    "reaped_escalated", "reaped_detected", "breaker_tripped", "breaker_reason", "breaker_signature", "breaker_alerted",
    "save_failed", "save_error", "save_cause", "save_alerted", "read_failed", "read_error", "cycle_logged", "outcomes",
]  # fmt: skip


def test_a_cycle_result_built_positionally_the_0_1_0_way_keeps_its_meaning() -> None:
    values: list[Any] = []
    for i, name in enumerate(FIELDS_IN_0_1_0):
        if name in {"shadow", "breaker_tripped", "breaker_alerted", "save_failed", "save_alerted", "read_failed", "cycle_logged"}:
            values.append(i % 2 == 0)
        elif name in {"started_at", "breaker_reason", "breaker_signature", "save_error", "save_cause", "read_error"}:
            values.append(f"text-{i}")
        elif name == "outcomes":
            values.append([])
        else:
            values.append(i)
    result = CycleResult(*values)
    for name, value in zip(FIELDS_IN_0_1_0, values):
        assert getattr(result, name) == value, name
    assert (result.active, result.oldest_active_hours) == (0, None)  # the new fields default, at the end
    assert [f.name for f in fields(CycleResult)] == [*FIELDS_IN_0_1_0, "active", "oldest_active_hours"]


# ---------------------------------------------------------------------------
# Signal is hashable
# ---------------------------------------------------------------------------


def test_a_signal_can_be_hashed_and_kept_in_a_set() -> None:
    first = Signal("a", "K", "s", detail={"x": [1, 2]})
    same = Signal("a", "K", "s", detail={"x": [1, 2]})
    other_detail = Signal("a", "K", "s", detail={"x": [3]})
    assert first == same and hash(first) == hash(same)
    assert first != other_detail  # detail still takes part in equality
    assert len({first, same, other_detail}) == 2
    assert {first: 1}[same] == 1


# ---------------------------------------------------------------------------
# Async callables, beyond the plain async def
# ---------------------------------------------------------------------------


class AsyncDispatcher:
    async def dispatch(self, entry: Any) -> str:
        return "job"


class AsyncGeneratorDispatcher:
    async def dispatch(self, entry: Any) -> Any:
        yield "job"


def test_an_async_generator_function_is_refused_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher = AsyncGeneratorDispatcher()  # type: ignore[assignment]
    with pytest.raises(TypeError, match="dispatcher.dispatch is an async function"):
        rig.run([signal()])
    assert not rig.path.exists()


def test_an_async_method_is_refused_in_shadow_mode_and_for_a_failed_read_too(tmp_path: Path) -> None:
    # Where the method would never be called, the mistake is still reported, so it shows before going live.
    rig = Rig(tmp_path)
    rig.dispatcher = AsyncDispatcher()  # type: ignore[assignment]
    with pytest.raises(TypeError, match="async function"):
        rig.run([signal()], shadow=True)
    with pytest.raises(TypeError, match="async function"):
        rig.run(None)
    assert not rig.path.exists() and not rig.cycles.exists()


def test_a_task_a_dispatcher_already_scheduled_keeps_running_but_is_a_failed_launch(tmp_path: Path) -> None:
    ran: list[str] = []

    async def work() -> None:
        ran.append("work")

    class Scheduler:
        def dispatch(self, entry: Any) -> Any:
            return asyncio.get_running_loop().create_task(work())  # a Task has no close()

    async def main() -> Any:
        rig = Rig(tmp_path)
        rig.dispatcher = Scheduler()  # type: ignore[assignment]
        result = rig.run([signal()])
        await asyncio.sleep(0)  # let the scheduled task run
        return result

    result = asyncio.run(main())
    assert actions(result) == ["launch_failed"] and result.outcomes[0].error == "TypeError"
    assert ran == ["work"]  # the work the dispatcher scheduled still ran: it is not cancelled


def test_a_relative_cycle_log_is_read_against_the_current_directory_each_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "one", tmp_path / "two"
    first.mkdir()
    second.mkdir()
    led = new_ledger(tmp_path / "ledger.json")
    for where in (first, second):
        monkeypatch.chdir(where)
        run_cycle(signals=[signal()], ledger=led, cycle_log="cycles.jsonl", config=CFG, escalator=FakeEscalator(), now=NOW)
        assert (where / "cycles.jsonl").is_file()  # the ledger path was fixed at construction; this one was not
