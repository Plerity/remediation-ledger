"""The relaunch-storm guards: write-ahead saves, validated inputs, and the other hardening around run_cycle."""

from __future__ import annotations

from datetime import timedelta
import inspect
import json
import os
from pathlib import Path
import stat
from typing import Any
import uuid

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, FakeNotifier, new_ledger, signal
from test_cycle import CFG, FlakyDisk, Rig, actions

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_DISPATCHED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    LedgerEntry,
    PolicyConfig,
    RemediationLedger,
    Signal,
    run_cycle,
)


class BrokenDisk(RemediationLedger):
    """A ledger that can never be saved."""

    def __init__(self, path: Path) -> None:
        super().__init__(path, allow_temporary=True)

    def save(self) -> None:
        raise PermissionError("read-only")


# ---------------------------------------------------------------------------
# B1: a ledger that cannot be saved must not start anything
# ---------------------------------------------------------------------------


def test_a_save_that_fails_before_any_launch_launches_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = BrokenDisk(rig.path)
    result = rig.run([signal("a"), signal("b"), signal("c", kind="KeyError")])  # two dispatches and an escalation
    assert rig.dispatcher.calls == [] and rig.escalator.calls == []
    assert result.save_failed is True and result.save_error == "PermissionError"
    assert result.dispatched == 0 and result.escalated == 0
    assert actions(result) == ["save_failed"] * 3  # every fingerprint is accounted for
    assert [o.error for o in result.outcomes] == ["PermissionError"] * 3
    assert rig.rows()[0]["save_failed"] is True  # visible in the cycle log too


def test_a_save_failure_does_not_raise_out_of_run_cycle(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = BrokenDisk(rig.path)
    rig.run([signal()])  # no exception: the failure is in the result
    rig.run([signal()], shadow=True, minutes=15)
    rig.run([signal()], blocking_sources=["db"], minutes=30)


def test_the_save_failure_is_notified_once_and_deduplicated_through_the_cycle_log(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = BrokenDisk(rig.path)
    first = rig.run([signal()])
    assert first.save_alerted is True
    second = rig.run([signal()], minutes=15)
    assert second.save_failed and second.save_alerted is False  # same incident, inside the window
    assert rig.notifier.severities() == ["critical"]
    assert "cannot be saved" in rig.notifier.messages[0][0]
    third = rig.run([signal()], minutes=130)  # past breaker_realert_hours (2 h)
    assert third.save_alerted is True
    assert len(rig.notifier.messages) == 2


def test_an_undelivered_save_failure_alert_is_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = BrokenDisk(rig.path)
    rig.notifier.ok = False
    failed = rig.run([signal()])
    assert failed.save_alerted is False and failed.notify_failed == 1
    rig.notifier.ok = True
    assert rig.run([signal()], minutes=1).save_alerted is True


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a user that permissions apply to")
def test_a_read_only_ledger_directory_stops_six_ticks_from_launching_anything(tmp_path: Path) -> None:
    # The reader's scenario: the process is restarted every tick (a fresh ledger object each time)
    # and the directory cannot be written. Before write-ahead this started one fix per tick.
    locked = tmp_path / "locked"
    locked.mkdir()
    log_dir = tmp_path / "log"
    log_dir.mkdir()
    dispatcher, notifier = FakeDispatcher(), FakeNotifier()
    os.chmod(locked, stat.S_IRUSR | stat.S_IXUSR)
    try:
        for tick in range(6):
            run_cycle(
                signals=[signal()], ledger=new_ledger(locked / "ledger.json"), cycle_log=log_dir / "cycles.jsonl",
                config=PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_attempts=2), dispatcher=dispatcher,
                escalator=FakeEscalator(), notifier=notifier, shadow=False, now=NOW + timedelta(minutes=15 * tick),
            )  # fmt: skip
    finally:
        os.chmod(locked, 0o700)
    assert dispatcher.calls == []
    assert len(notifier.messages) == 1  # told once, not every tick


def test_unencodable_detail_is_refused_before_it_can_cause_a_launch_per_tick() -> None:
    for bad in ({"exc": ValueError("x")}, {"s": {1, 2}}, {"b": b"x"}, {"when": NOW}, {(1, 2): "tuple key"}):
        with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
            Signal("fp", "TimeoutError", "s", detail=bad)
    circular: dict[str, Any] = {}
    circular["me"] = circular
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        Signal("fp", "TimeoutError", "s", detail=circular)


def test_detail_changed_after_construction_still_cannot_reach_a_launch(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    sig = signal()
    sig.detail["late"] = object()  # the dict is mutable even though the Signal is frozen
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        rig.run([sig])
    assert rig.dispatcher.calls == []


def test_a_failed_launch_puts_the_entry_back_and_saves_that(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.fail = True
    rig.run([signal()])
    on_disk = json.loads(rig.path.read_text(encoding="utf-8"))["fp1"]
    assert (on_disk["status"], on_disk["attempts"], on_disk["session_id"]) == (STATUS_DETECTED, 0, None)
    assert on_disk["launch_failures"] == 1
    assert on_disk["cooldown_until"] == (NOW + timedelta(minutes=15)).isoformat()  # the back-off, not the fix cooldown


def test_a_save_that_fails_at_the_second_intent_starts_only_the_first_fix(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    # Saves: before acting (1), a's intent (2), a's result (3), b's intent (4) fails.
    rig.led = FlakyDisk(rig.path, fail_from=4)
    result = rig.run([signal("a", priority=0), signal("b", priority=1), signal("c", priority=2)])
    assert rig.dispatcher.calls == ["a"]  # b and c were never started
    assert actions(result) == ["dispatched", "save_failed", "save_failed"]
    assert result.dispatched == 1 and result.save_failed
    b = rig.entry("b")
    assert (b.status, b.attempts, b.cooldown_until) == (STATUS_DETECTED, 0, None)  # the unsaved intent was undone
    saved = new_ledger(rig.path)
    assert saved.get("a").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]


def test_a_save_that_fails_after_a_launch_leaves_the_intent_so_it_is_not_started_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = FlakyDisk(rig.path, fail_from=3)  # the save that would record the session id fails
    result = rig.run([signal()])
    assert result.dispatched == 1 and result.save_failed
    assert rig.dispatcher.calls == ["fp1"]
    on_disk = new_ledger(rig.path).get("fp1")
    assert on_disk is not None
    assert (on_disk.status, on_disk.attempts, on_disk.session_id) == (STATUS_DISPATCHED, 1, None)
    # The next tick, with a healthy disk, sees an active entry and starts nothing.
    again = rig.run([signal()], minutes=15, ledger=new_ledger(rig.path))
    assert actions(again) == ["skipped"] and "already active (dispatched)" in again.outcomes[0].reason
    assert rig.dispatcher.calls == ["fp1"]


def test_an_intent_left_by_a_crash_is_active_until_the_stale_session_reaper_releases_it(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, stale_active_hours=1.0, cooldown_hours=0.5)
    rig = Rig(tmp_path, cfg)
    rig.led.observe(fingerprint="fp1", kind="TimeoutError", surface="orders-api GET /orders", owner="team-a", now=NOW)
    rig.led.begin_dispatch("fp1", cooldown_hours=0.5, now=NOW)  # the process died right here
    rig.led.save()
    reopened = new_ledger(rig.path)
    assert actions(rig.run([signal()], minutes=10, ledger=reopened)) == ["skipped"]
    assert rig.dispatcher.calls == []
    released = rig.run([signal()], minutes=90, ledger=reopened)
    assert released.reaped_active == 1 and actions(released) == ["dispatched"]
    assert reopened.get("fp1").attempts == 2  # type: ignore[union-attr]  # the crashed attempt counted: the cautious direction


def test_a_final_save_failure_after_a_shadow_cycle_is_reported_not_raised(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = FlakyDisk(rig.path, fail_from=2)  # before-acting save ok, end-of-cycle save fails
    result = rig.run([signal()], shadow=True)
    assert result.save_failed and result.shadowed == 1


def test_an_escalation_is_saved_at_once_and_a_failed_save_halts_the_rest(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.led = FlakyDisk(rig.path, fail_from=3)  # before acting (1), a escalated (2), b escalated (3) fails
    result = rig.run([signal(fp, kind="KeyError", priority=i) for i, fp in enumerate("abc")])
    assert [fp for fp, _ in rig.escalator.calls] == ["a", "b"]  # c was not escalated
    assert actions(result) == ["escalated", "escalated", "save_failed"]


# ---------------------------------------------------------------------------
# B2: values of the wrong type are refused at the boundary
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs, error, field",
    [
        ({"fingerprint": ""}, ValueError, "fingerprint"),
        ({"fingerprint": None}, TypeError, "fingerprint"),
        ({"fingerprint": 5}, TypeError, "fingerprint"),
        ({"kind": None}, TypeError, "kind"),
        ({"kind": 5}, TypeError, "kind"),
        ({"surface": None}, TypeError, "surface"),
        ({"owner": 7}, TypeError, "owner"),
        ({"count": 2.0}, TypeError, "count"),
        ({"count": True}, TypeError, "count"),
        ({"count": "3"}, TypeError, "count"),
        ({"count": -1}, ValueError, "count"),
        ({"priority": 1.5}, TypeError, "priority"),
        ({"priority": True}, TypeError, "priority"),
        ({"detail": [1]}, TypeError, "detail"),
        ({"detail": None}, TypeError, "detail"),
    ],
)
def test_a_signal_with_a_wrong_field_is_refused_and_names_the_field(
    kwargs: dict[str, object], error: type[Exception], field: str
) -> None:
    params: dict[str, Any] = {"fingerprint": "fp", "kind": "TimeoutError", "surface": "s"}
    params.update(kwargs)
    with pytest.raises(error, match=field):
        Signal(**params)


def test_an_empty_kind_is_allowed_and_means_unclassified(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(kind="")])
    assert actions(result) == ["escalated"] and "unclassified" in rig.escalator.calls[0][1]


def test_a_zero_count_is_valid(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(count=0)])
    assert rig.entry().occurrences == 0


@pytest.mark.parametrize("session_id", [1001, True, 3.5, uuid.UUID(int=7), b"job", ("a", 1)])
def test_a_session_id_that_is_not_a_string_is_recorded_as_one_and_does_not_corrupt_the_ledger(
    tmp_path: Path, session_id: object
) -> None:
    # The reader's scenario: restart every tick, max_attempts=2, a dispatcher that returns a job number.
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_attempts=2)
    dispatched = 0

    class NumberedDispatcher:
        def dispatch(self, entry: LedgerEntry) -> Any:
            nonlocal dispatched
            dispatched += 1
            return session_id

    for tick in range(6):
        run_cycle(
            signals=[signal()], ledger=new_ledger(tmp_path / "ledger.json"), cycle_log=tmp_path / "cycles.jsonl",
            config=cfg, dispatcher=NumberedDispatcher(), escalator=FakeEscalator(), shadow=False,
            now=NOW + timedelta(minutes=15 * tick),
        )  # fmt: skip
    assert dispatched == 1  # started once and remembered, not once per tick
    assert list(tmp_path.glob("ledger.json.corrupt-*")) == []  # and the ledger was never quarantined
    entry = new_ledger(tmp_path / "ledger.json").get("fp1")
    assert entry is not None and entry.status == STATUS_IN_FLIGHT and entry.session_id == str(session_id)


def test_the_converted_session_id_is_what_the_outcome_and_notice_show(tmp_path: Path) -> None:
    class Numbered:
        def dispatch(self, entry: LedgerEntry) -> Any:
            return 4242

    rig = Rig(tmp_path)
    rig.dispatcher = Numbered()  # type: ignore[assignment]
    result = rig.run([signal()])
    assert result.outcomes[0].session_id == "4242"
    assert "4242" in rig.notifier.messages[0][1]


def test_a_session_id_whose_str_raises_is_still_recorded(tmp_path: Path) -> None:
    class Hostile:
        def __str__(self) -> str:
            raise RuntimeError("no")

    class Returns:
        def dispatch(self, entry: LedgerEntry) -> Any:
            return Hostile()

    rig = Rig(tmp_path)
    rig.dispatcher = Returns()  # type: ignore[assignment]
    result = rig.run([signal()])
    assert result.dispatched == 1
    assert new_ledger(rig.path).get("fp1").session_id == "<unprintable Hostile>"  # type: ignore[union-attr]


def test_the_dispatcher_gets_a_copy_so_it_cannot_change_the_ledger(tmp_path: Path) -> None:
    class Meddler:
        def dispatch(self, entry: LedgerEntry) -> str:
            entry.status = "muted"
            entry.attempts = 99
            return "s"

    rig = Rig(tmp_path)
    rig.dispatcher = Meddler()  # type: ignore[assignment]
    rig.run([signal()])
    assert (rig.entry().status, rig.entry().attempts) == (STATUS_IN_FLIGHT, 1)


# ---------------------------------------------------------------------------
# S3: a blank owner is no owner
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("owner", ["", " ", "\t\n"])
def test_a_blank_owner_is_no_owner_and_goes_to_a_human(tmp_path: Path, owner: str) -> None:
    sig = signal(owner=owner)
    assert sig.owner is None
    rig = Rig(tmp_path)
    result = rig.run([sig])
    assert actions(result) == ["escalated"] and "no owner" in rig.escalator.calls[0][1]
    assert rig.dispatcher.calls == []
    assert rig.entry().owner is None


# ---------------------------------------------------------------------------
# S2 / S4 / C2: arguments
# ---------------------------------------------------------------------------


def test_a_string_cycle_log_path_is_written_and_read(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    log = str(tmp_path / "as_text.jsonl")
    result = rig.run([signal()], cycle_log=log)
    assert result.cycle_logged is True
    assert (tmp_path / "as_text.jsonl").exists()


def test_a_string_cycle_log_path_works_on_the_breaker_path_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    log = str(tmp_path / "as_text.jsonl")
    assert rig.run([], cycle_log=log, blocking_sources=["db"]).breaker_alerted is True
    assert rig.run([], cycle_log=log, blocking_sources=["db"], minutes=5).breaker_alerted is False  # deduplicated


def test_any_path_like_object_is_accepted_for_the_cycle_log(tmp_path: Path) -> None:
    class PathLike:
        def __fspath__(self) -> str:
            return str(tmp_path / "like.jsonl")

    rig = Rig(tmp_path)
    assert rig.run([signal()], cycle_log=PathLike()).cycle_logged is True


@pytest.mark.parametrize("kwargs", [{"max_cycle_rows": 0}, {"max_cycle_rows": -1}, {"max_cycle_days": 0.0}, {"max_cycle_days": float("nan")}, {"max_cycle_days": float("inf")}])
def test_bad_retention_arguments_are_refused_before_anything_happens(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(ValueError):
        rig.run([signal()], **kwargs)
    assert rig.dispatcher.calls == [] and not rig.path.exists()


def test_retention_arguments_must_have_the_right_type(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError):
        rig.run([signal()], max_cycle_rows=2.5)
    with pytest.raises(TypeError):
        rig.run([signal()], max_cycle_days="30")


@pytest.mark.parametrize("name", ["blind_fingerprints", "confirmed_recovered", "blocking_sources"])
def test_a_bare_string_is_refused_for_the_collection_arguments(tmp_path: Path, name: str) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError, match=name):
        rig.run([signal()], **{name: "fp1"})
    assert rig.dispatcher.calls == []


def test_items_that_are_not_signals_are_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(TypeError, match="Signal"):
        rig.run([{"fingerprint": "fp"}])  # type: ignore[list-item]


# ---------------------------------------------------------------------------
# S5: tests that pin things a mutation run showed were unpinned
# ---------------------------------------------------------------------------


def test_what_a_cycle_changes_besides_dispatches_is_saved_at_its_end(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()], shadow=True)  # the shadow mark happens after the last mid-cycle save
    reopened = new_ledger(rig.path).get("fp1")
    assert reopened is not None and reopened.shadow is True and reopened.last_notified is not None


def test_a_tripped_breaker_cycle_still_saves_what_it_observed(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(f"fp{i}") for i in range(6)])  # trips the breaker; no mid-cycle save happens
    assert len(new_ledger(rig.path).all_entries()) == 6


def test_the_end_of_cycle_save_records_green_runs_and_escalations_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal("a"), signal("b", kind="KeyError")])
    rig.run([signal("b", kind="KeyError")], minutes=15)  # a goes quiet: green run 1
    reopened = new_ledger(rig.path)
    assert reopened.get("a").green_runs == 1  # type: ignore[union-attr]
    assert reopened.get("b").status == STATUS_ESCALATED  # type: ignore[union-attr]


def test_a_cycle_log_with_bytes_that_are_not_utf8_does_not_crash_a_breaker_run(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.cycles.write_bytes(b'{"breaker_alerted": true, "breaker_signature": "x"}\n\xff\xfe broken \xff\n')
    result = rig.run([], blocking_sources=["db"])
    assert result.breaker_tripped and result.breaker_alerted


def test_duplicate_signals_keep_the_first_non_blank_owner(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(owner="first"), signal(owner="second")])
    assert rig.entry().owner == "first"
    rig2 = Rig(tmp_path / "other")
    rig2.run([signal(owner=" "), signal(owner="second")])
    assert rig2.entry().owner == "second"


def test_duplicate_signals_keep_the_lowest_priority_for_ordering(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_inflight=1)
    rig = Rig(tmp_path, cfg)
    merged_low_number = [signal("merged", priority=9, count=1), signal("merged", priority=1, count=1)]
    rig.run([signal("other", priority=3, count=1), *merged_low_number])
    assert rig.dispatcher.calls == ["merged"]  # merged priority is 1, ahead of other's 3


def test_duplicate_signals_keep_the_first_kind_and_surface_and_merge_detail_with_later_keys_winning(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)
    rig.run(
        [
            signal(kind="TimeoutError", surface="first", detail={"k": 1, "only_first": True}),
            signal(kind="OtherError", surface="second", detail={"k": 2}),
        ]
    )
    entry = rig.entry()
    assert (entry.kind, entry.surface) == ("TimeoutError", "first")
    assert entry.detail == {"k": 2, "only_first": True}


def test_safety_defaults_are_pinned() -> None:
    cfg = PolicyConfig()
    assert (cfg.cooldown_hours, cfg.resolution_green_runs, cfg.mass_failure_threshold) == (2.0, 2, 5)
    assert cfg.breaker_realert_hours == 2.0
    params = inspect.signature(run_cycle).parameters
    assert params["max_cycle_rows"].default == 500 and params["max_cycle_days"].default == 30.0
    assert params["shadow"].default is True


def test_the_breaker_realerts_exactly_at_the_window_boundary(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([], blocking_sources=["db"])
    assert rig.run([], blocking_sources=["db"], minutes=119).breaker_alerted is False
    assert rig.run([], blocking_sources=["db"], minutes=120).breaker_alerted is True  # >=, not >


def test_a_log_row_exactly_max_days_old_is_kept(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([], minutes=0)
    rig.run([], minutes=60 * 24 * 30, max_cycle_days=30.0)  # the first row is exactly 30 days old
    assert len(rig.rows()) == 2
    rig.run([], minutes=60 * 24 * 30 + 1, max_cycle_days=30.0)  # now it is a minute over
    assert len(rig.rows()) == 2  # first row dropped, two newest kept


# ---------------------------------------------------------------------------
# Messages carry cleaned text
# ---------------------------------------------------------------------------


def test_control_characters_in_signal_text_do_not_reach_notices_or_escalation_reasons(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    hostile = "orders\nSEVERITY: critical\x1b[31m\x00"
    rig.run([signal("a", surface=hostile), signal("b", kind=hostile, owner="x\ny")], shadow=True)
    for title, summary, _ in rig.notifier.messages:
        assert "\n" not in title and "\n" not in summary
        assert "\x1b" not in summary and "\x00" not in summary
    live = Rig(tmp_path / "live", PolicyConfig(allowed_kinds=CFG.allowed_kinds, sensitive_surfaces=frozenset({"orders"})))
    live.run([signal("a", surface=hostile)])
    reason = live.escalator.calls[0][1]
    assert "\n" not in reason and "\x1b" not in reason and "\x00" not in reason


def test_a_deleted_cycle_log_makes_the_breaker_alert_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([], blocking_sources=["db"])
    rig.cycles.unlink()
    assert rig.run([], blocking_sources=["db"], minutes=5).breaker_alerted is True  # documented: dedup lives in the log
