"""Values that pass the boundary must be saveable; paths, iterables and limits; escalation after a failed save."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import Any

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, FakeNotifier, new_ledger, observe, signal
from test_cycle import CFG, FlakyDisk, Rig, actions
from test_cycle_safety import BrokenDisk

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_IN_FLIGHT,
    STATUS_RESOLVED,
    PolicyConfig,
    RemediationLedger,
    Signal,
    run_cycle,
)
from remediation_ledger.cycle_log import MAX_RETENTION_DAYS, append_cycle, read_cycles, trim_cycles
from remediation_ledger.ledger import (
    _JSON_KWARGS,
    MAX_COUNT,
    MAX_DETAIL_DEPTH,
    MAX_SESSION_ID_LENGTH,
)
from remediation_ledger.policy import is_allowed_kind


def nested(levels: int) -> dict[str, Any]:
    """A dict nested ``levels`` deep (the outer dict is level 1)."""
    value: dict[str, Any] = {}
    for _ in range(levels - 1):
        value = {"x": value}
    return value


# ---------------------------------------------------------------------------
# B-1: what the boundary accepts, save() can write
# ---------------------------------------------------------------------------


def test_int_keys_are_normalised_so_a_restart_cannot_mix_them_with_strings(tmp_path: Path) -> None:
    # The reader's repro: a status-code keyed detail, a process started once per tick.
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_inflight=5)
    dispatcher, escalator = FakeDispatcher(), FakeEscalator()
    results = []
    for tick in range(4):
        signals = [Signal("a", "TimeoutError", "svc", owner="o", detail={502: "bad gateway"})]
        if tick == 3:
            signals.append(Signal("c", "KeyError", "svc", owner="o"))  # an ordinary new failure
        results.append(
            run_cycle(
                signals=signals, ledger=new_ledger(tmp_path / "ledger.json"), cycle_log=tmp_path / "cycles.jsonl",
                config=cfg, dispatcher=dispatcher, escalator=escalator, shadow=False,
                now=NOW + timedelta(minutes=15 * tick),
            )
        )  # fmt: skip
    assert [r.save_failed for r in results] == [False] * 4
    assert dispatcher.calls == ["a"]  # started once, and the loop kept working
    assert [fp for fp, _ in escalator.calls] == ["c"]  # the unrelated failure was still handled
    assert new_ledger(tmp_path / "ledger.json").get("a").detail == {"502": "bad gateway"}  # type: ignore[union-attr]


def test_the_stored_detail_is_what_the_file_holds() -> None:
    sig = Signal("fp", "K", "S", detail={1: "a", 2: ("t", 1), 3: {"inner": None}})
    assert sig.detail == {"1": "a", "2": ["t", 1], "3": {"inner": None}}


def test_mixed_key_types_are_refused_where_they_enter() -> None:
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        Signal("fp", "K", "S", detail={1: "a", "b": 2})


def test_two_signals_for_one_fingerprint_with_different_key_types_still_save(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(detail={1: "a"}), signal(detail={"b": 2})])
    assert result.save_failed is False and result.dispatched == 1
    assert rig.entry().detail == {"1": "a", "b": 2}


def test_detail_nesting_is_capped_at_a_fixed_depth() -> None:
    Signal("fp", "K", "S", detail=nested(MAX_DETAIL_DEPTH))  # exactly the cap is fine
    for too_deep in (MAX_DETAIL_DEPTH + 1, 500, 990, 5000):
        with pytest.raises(TypeError, match="nested more than 64 levels"):
            Signal("fp", "K", "S", detail=nested(too_deep))


def test_a_detail_at_the_depth_cap_goes_through_a_whole_cycle_and_a_reload(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(detail=nested(MAX_DETAIL_DEPTH))])
    assert result.save_failed is False and result.dispatched == 1
    assert new_ledger(rig.path).get("fp1").detail == nested(MAX_DETAIL_DEPTH)  # type: ignore[union-attr]


def test_a_circular_detail_is_refused_as_infinitely_deep() -> None:
    loop: dict[str, Any] = {}
    loop["me"] = loop
    with pytest.raises(TypeError, match="circular"):
        Signal("fp", "K", "S", detail=loop)
    shared = nested(3)
    explode: dict[str, Any] = {"a": shared, "b": shared}
    Signal("fp", "K", "S", detail=explode)  # sharing without a cycle is fine


def test_a_ledger_file_with_a_detail_deeper_than_the_cap_is_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    deep = nested(MAX_DETAIL_DEPTH + 1)
    path.write_text(json.dumps({"fp": {"status": "detected", "detail": deep}}), encoding="utf-8")
    assert new_ledger(path).all_entries() == []
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_nan_and_infinity_are_refused_so_the_file_stays_strict_json(bad: float) -> None:
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        Signal("fp", "K", "S", detail={"v": bad})


def test_the_ledger_file_is_strict_ascii_json_in_the_exact_save_format(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, detail={"text": "caf" + chr(0xE9) + chr(0x1F600), "lone": chr(0xD800), "n": [1.5, -2, True, None]})
    led.save()
    text = (tmp_path / "ledger.json").read_bytes().decode("ascii")  # ensure_ascii: no raw non-ASCII bytes
    assert json.dumps(json.loads(text), **_JSON_KWARGS) == text  # the boundary and save() share these arguments
    assert new_ledger(tmp_path / "ledger.json").get("fp1").detail == led.get("fp1").detail  # type: ignore[union-attr]


@pytest.mark.parametrize("count", [pytest.param(10**4300, id="4300-digits"), pytest.param(10**15 + 1, id="one-over"), -1])
def test_a_count_outside_the_range_is_refused(count: int) -> None:
    with pytest.raises(ValueError, match="count"):
        Signal("fp", "K", "S", count=count)


def test_the_largest_count_is_accepted_and_saved(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(count=MAX_COUNT)])
    assert new_ledger(rig.path).get("fp1").occurrences == MAX_COUNT  # type: ignore[union-attr]


def test_a_huge_integer_inside_detail_is_refused() -> None:
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        Signal("fp", "K", "S", detail={"n": 10**4300})


def test_a_nested_dict_the_caller_keeps_cannot_change_the_stored_detail(tmp_path: Path) -> None:
    stats: dict[str, Any] = {"x": 1}
    sig = signal(detail={"stats": stats})
    stats["when"] = datetime(2026, 1, 1)  # not JSON: would poison a shared nested dict
    rig = Rig(tmp_path)
    result = rig.run([sig])
    assert result.save_failed is False
    assert rig.entry().detail == {"stats": {"x": 1}}


@pytest.mark.parametrize(
    "detail",
    [
        {},
        {"a": [1, [2, [3]]], "b": {"c": {"d": None}}},
        {1: 1, 2: 2},
        {None: "none key"},
        {True: "bool key"},
        {"t": (1, 2, (3,))},
        {"unicode": "caf" + chr(0xE9), "emoji": chr(0x1F600), "surrogate": chr(0xDC80)},
        {"floats": [0.1, 1e308, -1e-308, 5e-324]},
        {"big": 2**200, "neg": -(2**70)},
        {"empty": {"list": [], "dict": {}}},
        {"": "empty key"},
    ],
)
def test_everything_the_boundary_accepts_saves_and_loads_back_equal(tmp_path: Path, detail: dict[Any, Any]) -> None:
    sig = Signal("fp", "K", "S", detail=detail)
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "fp", detail=sig.detail)
    led.save()
    assert new_ledger(tmp_path / "ledger.json").get("fp").detail == led.get("fp").detail  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# B-1, second half: one entry that cannot be saved is reported by name
# ---------------------------------------------------------------------------


def test_one_unsavable_entry_halts_the_cycle_and_the_alert_names_it(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal("poisoned", surface="a")])
    rig.led.get("poisoned").detail["late"] = object()  # type: ignore[union-attr]  # changed behind the library's back
    rig.dispatcher.calls.clear()
    result = rig.run([signal("poisoned", surface="a"), signal("other", surface="b")], minutes=30)
    assert result.save_failed and result.save_error == "EntryNotSavableError"
    assert result.save_cause == "entry poisoned cannot be saved (TypeError)"
    assert "object" not in result.save_cause  # the entry's content is not repeated
    assert rig.dispatcher.calls == []  # documented: one unsavable entry stops every fingerprint
    assert result.save_alerted
    alert = rig.notifier.messages[-1]
    assert alert[2] == "critical" and "entry poisoned cannot be saved (TypeError)" in alert[1]


def test_an_escalator_gets_a_copy_so_it_cannot_make_the_ledger_unsavable(tmp_path: Path) -> None:
    class Meddling:
        def escalate(self, entry: Any, reason: str) -> bool:
            entry.detail["bomb"] = object()
            entry.attempts = -99
            return True

    rig = Rig(tmp_path)
    rig.escalator = Meddling()  # type: ignore[assignment]
    result = rig.run([signal(kind="KeyError")])
    assert result.escalated == 1 and result.save_failed is False
    assert rig.entry().detail == {} and rig.entry().attempts == 0


# ---------------------------------------------------------------------------
# S-1: iterables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("make", [lambda s: (x for x in s), iter, lambda s: map(lambda x: x, s), tuple])
def test_a_generator_or_iterator_is_read_once_not_as_an_empty_read(tmp_path: Path, make: Any) -> None:
    rig = Rig(tmp_path)
    first = rig.run(make([signal()]))
    assert first.observed == 1 and first.dispatched == 1
    for tick in range(1, 4):  # an exhausted iterator would count as quiet runs and resolve it
        again = rig.run(make([signal()]), minutes=15 * tick)
        assert again.observed == 1
    assert rig.entry().status == STATUS_IN_FLIGHT and rig.entry().green_runs == 0


def test_a_string_is_not_accepted_as_a_list_of_signals(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError, match="Signal"):
        rig.run("fp1")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# S-2: bare strings in PolicyConfig
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["allowed_kinds", "sensitive_surfaces", "business_days"])
@pytest.mark.parametrize("bad", ["TimeoutError", b"abc", ""])
def test_a_bare_string_is_refused_for_a_collection_setting(name: str, bad: object) -> None:
    with pytest.raises(TypeError, match=name):
        PolicyConfig(**{name: bad})  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["allowed_kinds", "sensitive_surfaces", "business_days"])
def test_a_non_collection_is_refused_with_a_clear_message(name: str) -> None:
    for bad in (None, 5):
        with pytest.raises(TypeError, match=name):
            PolicyConfig(**{name: bad})  # type: ignore[arg-type]


def test_lists_and_sets_are_accepted_and_stored_immutable() -> None:
    cfg = PolicyConfig(allowed_kinds=["TimeoutError"], sensitive_surfaces={"auth"}, business_days=[0, 1])  # type: ignore[arg-type]
    assert isinstance(cfg.allowed_kinds, frozenset) and cfg.allowed_kinds == frozenset({"TimeoutError"})
    assert cfg.sensitive_surfaces == frozenset({"auth"}) and cfg.business_days == frozenset({0, 1})


def test_a_kind_that_is_a_piece_of_an_allowed_kind_is_not_allowed(tmp_path: Path) -> None:
    allowed = frozenset({"TimeoutError"})
    for piece in ("Error", "Time", "out", "TimeoutErro", "imeoutError"):
        assert not is_allowed_kind(piece, allowed)
    rig = Rig(tmp_path)
    result = rig.run([signal(kind="Error")])  # the config allows "TimeoutError" only
    assert actions(result) == ["escalated"] and rig.dispatcher.calls == []


def test_a_huge_int_setting_is_a_value_error_not_an_overflow() -> None:
    with pytest.raises(ValueError, match="cooldown_hours"):
        PolicyConfig(cooldown_hours=10**400)


# ---------------------------------------------------------------------------
# S-3: escalation is at least once
# ---------------------------------------------------------------------------


def test_an_escalation_is_repeated_each_tick_while_the_save_after_it_keeps_failing(tmp_path: Path) -> None:
    # Documented: not write-ahead. The first save of a cycle works, the one after the
    # hand-off fails, and the process is restarted every tick.
    escalator = FakeEscalator()
    for tick in range(3):
        run_cycle(
            signals=[signal(kind="KeyError")], ledger=FlakyDisk(tmp_path / "ledger.json", fail_from=2),
            cycle_log=tmp_path / "cycles.jsonl", config=CFG, dispatcher=FakeDispatcher(), escalator=escalator,
            notifier=FakeNotifier(), shadow=False, now=NOW + timedelta(minutes=15 * tick),
        )  # fmt: skip
    assert [fp for fp, _ in escalator.calls] == ["fp1"] * 3


# ---------------------------------------------------------------------------
# S-4: ledger paths
# ---------------------------------------------------------------------------


def test_a_directory_is_refused_and_left_alone(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "other.txt").write_text("keep me", encoding="utf-8")
    with pytest.raises(IsADirectoryError, match="directory"):
        RemediationLedger(state, allow_temporary=True)
    assert state.is_dir() and (state / "other.txt").read_text(encoding="utf-8") == "keep me"
    assert list(tmp_path.glob("state.corrupt-*")) == []  # not renamed aside


def test_a_relative_path_is_fixed_at_construction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    monkeypatch.chdir(first)
    led = RemediationLedger("ledger.json", allow_temporary=True)
    assert led.path.is_absolute()
    observe(led)
    monkeypatch.chdir(second)
    led.save()
    assert (first / "ledger.json").exists() and not (second / "ledger.json").exists()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_symlinked_ledger_path_is_written_through_not_replaced(tmp_path: Path) -> None:
    real = tmp_path / "real" / "ledger.json"
    real.parent.mkdir()
    link = tmp_path / "link.json"
    link.symlink_to(real)
    led = RemediationLedger(link, allow_temporary=True)
    observe(led)
    led.save()
    assert link.is_symlink()  # the link is still there
    assert json.loads(real.read_text(encoding="utf-8"))["fp1"]["status"] == STATUS_DETECTED  # the target has the data
    assert new_ledger(link).get("fp1") is not None


# ---------------------------------------------------------------------------
# S-5, S-6: cycle log limits and damaged lines
# ---------------------------------------------------------------------------


def test_the_age_limit_has_a_documented_maximum(tmp_path: Path) -> None:
    assert MAX_RETENTION_DAYS == 36500
    log = tmp_path / "cycles.jsonl"
    assert append_cycle(log, {"i": 1}, NOW, max_rows=3, max_days=MAX_RETENTION_DAYS) is True
    for days in (MAX_RETENTION_DAYS + 1, 1e6, 10**400):
        with pytest.raises(ValueError, match="max_days"):
            append_cycle(log, {"i": 2}, NOW, max_rows=3, max_days=days)


def test_trimming_still_works_at_the_maximum_age_limit(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    for i in range(10):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=3, max_days=MAX_RETENTION_DAYS)
    assert [r["i"] for r in read_cycles(log)] == [7, 8, 9]  # the row limit still applies


def test_a_deeply_nested_cycle_log_line_is_skipped_not_raised(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    log.write_text('{"ok": 1}\n' + "[" * 200000 + "\n" + '{"ok": 2}\n', encoding="utf-8")
    assert [r["ok"] for r in read_cycles(log)] == [1, 2]


def test_a_deeply_nested_line_does_not_stop_trimming_or_a_breaker_run(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    log.write_text("[" * 200000 + "\n", encoding="utf-8")
    for i in range(6):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=3, max_days=30.0)
    assert [r["i"] for r in read_cycles(log)] == [3, 4, 5]  # trimmed to the newest 3
    rig = Rig(tmp_path)
    log.write_text("[" * 200000 + "\n", encoding="utf-8")
    result = rig.run([], blocking_sources=["db"])
    assert result.breaker_tripped and result.breaker_alerted


def test_trim_cycles_keeps_a_line_it_cannot_read_and_does_not_raise(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    old = json.dumps({"ts": (NOW - timedelta(days=100)).isoformat(), "i": "old"}) + "\n"
    new = json.dumps({"ts": NOW.isoformat(), "i": "new"}) + "\n"
    log.write_text(old + old + "[" * 200000 + "\n" + new, encoding="utf-8")
    trim_cycles(log, NOW, max_rows=10, max_days=30.0)  # drops the two old rows; must not raise on the deep line
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and lines[0].startswith("[[[") and json.loads(lines[1])["i"] == "new"


# ---------------------------------------------------------------------------
# S-8: escalation after a failed save, falsy ids, attempts, long ids, overflow
# ---------------------------------------------------------------------------


def test_nothing_is_escalated_when_the_save_before_acting_fails(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = BrokenDisk(rig.path)
    result = rig.run([signal("esc", kind="KeyError", priority=0), signal("fix", priority=1)])
    assert rig.escalator.calls == [] and rig.dispatcher.calls == []
    assert actions(result) == ["save_failed", "save_failed"]


def test_nothing_is_escalated_after_a_failed_intent_save(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = FlakyDisk(rig.path, fail_from=2)  # before acting ok, the first intent fails
    result = rig.run([signal("fix", priority=0), signal("esc", kind="KeyError", priority=1)])
    assert rig.dispatcher.calls == [] and rig.escalator.calls == []
    assert actions(result) == ["save_failed", "save_failed"]


def test_nothing_is_escalated_after_a_failed_result_save(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = FlakyDisk(rig.path, fail_from=3)  # intent saved, the save that records the session fails
    result = rig.run([signal("fix", priority=0), signal("esc", kind="KeyError", priority=1)])
    assert rig.dispatcher.calls == ["fix"] and rig.escalator.calls == []
    assert actions(result) == ["dispatched", "save_failed"]


@pytest.mark.parametrize("session_id, stored", [(0, "0"), ("", ""), (False, "False"), (0.0, "0.0")])
def test_a_falsy_session_id_is_a_started_fix_not_a_failed_launch(tmp_path: Path, session_id: Any, stored: str) -> None:
    class Falsy:
        def dispatch(self, entry: Any) -> Any:
            return session_id

    rig = Rig(tmp_path)
    rig.dispatcher = Falsy()  # type: ignore[assignment]
    result = rig.run([signal()])
    assert result.dispatched == 1 and result.launch_failed == 0
    assert rig.entry().status == STATUS_IN_FLIGHT and rig.entry().session_id == stored and rig.entry().attempts == 1
    assert actions(rig.run([signal()], minutes=15)) == ["skipped"]  # and it is not started again


def test_a_very_long_session_id_is_cut(tmp_path: Path) -> None:
    class Long:
        def dispatch(self, entry: Any) -> Any:
            return "x" * 100_000

    rig = Rig(tmp_path)
    rig.dispatcher = Long()  # type: ignore[assignment]
    rig.run([signal()])
    assert len(rig.entry().session_id or "") == MAX_SESSION_ID_LENGTH
    assert rig.path.stat().st_size < 10_000


def test_the_detected_reaper_keeps_attempts(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.get("fp1").attempts = 2  # type: ignore[union-attr]
    assert led.reap_stale_detected(quiet_days=1.0, present_fingerprints=set(), now=NOW + timedelta(days=5)) == ["fp1"]
    entry = led.get("fp1")
    assert entry is not None and entry.status == STATUS_RESOLVED and entry.attempts == 2


def test_the_escalated_reaper_keeps_attempts_too(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.get("fp1").attempts = 2  # type: ignore[union-attr]
    led.mark_escalated("fp1", now=NOW)
    led.reap_stale_escalated(stale_days=1.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=5))
    assert led.get("fp1").attempts == 2 and led.get("fp1").status == STATUS_RESOLVED  # type: ignore[union-attr]


def test_a_time_too_large_for_the_cooldown_leaves_the_entry_untouched(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    far = datetime(9999, 12, 31, 23, tzinfo=timezone.utc)
    with pytest.raises(OverflowError):
        led.begin_dispatch("fp1", cooldown_hours=48.0, now=far)
    entry = led.get("fp1")
    assert entry is not None and (entry.status, entry.attempts, entry.cooldown_until) == (STATUS_DETECTED, 0, None)
