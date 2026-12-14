"""run_cycle end to end: every behaviour the README claims, driven through the real ledger and files."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, FakeNotifier, new_ledger, signal

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_DISPATCHED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    STATUS_RESOLVED,
    CycleResult,
    LedgerEntry,
    PolicyConfig,
    RemediationLedger,
    Signal,
    run_cycle,
)
from remediation_ledger import cycle as cycle_module

CFG = PolicyConfig(
    allowed_kinds=frozenset({"TimeoutError"}),
    max_inflight=2,
    max_attempts=2,
    cooldown_hours=2.0,
    resolution_green_runs=2,
    mass_failure_threshold=5,
)


class Rig:
    """A ledger, a cycle log and the three fakes, driven one cycle at a time."""

    def __init__(self, tmp_path: Path, config: PolicyConfig = CFG) -> None:
        self.path = tmp_path / "ledger.json"
        self.cycles = tmp_path / "cycles.jsonl"
        self.led = new_ledger(self.path)
        self.cfg = config
        self.dispatcher = FakeDispatcher()
        self.notifier = FakeNotifier()
        self.escalator = FakeEscalator()

    def run(self, signals: list[Signal] | None, *, minutes: float = 0, shadow: bool = False, **kw: Any) -> CycleResult:
        params: dict[str, Any] = {
            "signals": signals,
            "ledger": self.led,
            "cycle_log": self.cycles,
            "config": self.cfg,
            "dispatcher": self.dispatcher,
            "notifier": self.notifier,
            "escalator": self.escalator,
            "shadow": shadow,
            "now": NOW + timedelta(minutes=minutes),
        }
        params.update(kw)
        return run_cycle(**params)

    def entry(self, fp: str = "fp1") -> LedgerEntry:
        found = self.led.get(fp)
        assert found is not None
        return found

    def rows(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.cycles.read_text(encoding="utf-8").splitlines() if line.strip()]


def actions(result: CycleResult) -> list[str]:
    return [o.action for o in result.outcomes]


# ---------------------------------------------------------------------------
# Shadow mode
# ---------------------------------------------------------------------------


def test_shadow_is_the_default_and_notifies_once_per_fingerprint(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first = run_cycle(
        signals=[signal()], ledger=rig.led, cycle_log=rig.cycles, config=CFG, notifier=rig.notifier, now=NOW
    )
    assert first.shadow is True
    assert first.shadowed == 1
    assert actions(first) == ["shadow_would_dispatch"]
    assert rig.notifier.severities() == ["info"]
    assert "PREVIEW ONLY" in rig.notifier.messages[0][1]
    entry = rig.entry()
    assert (entry.status, entry.shadow, entry.attempts) == (STATUS_DETECTED, True, 0)
    assert entry.last_notified is not None

    again = run_cycle(
        signals=[signal()],
        ledger=rig.led,
        cycle_log=rig.cycles,
        config=CFG,
        notifier=rig.notifier,
        now=NOW + timedelta(minutes=15),
    )
    assert actions(again) == ["shadow_deduped"]
    assert again.shadowed == 0 and again.skipped == 1
    assert len(rig.notifier.messages) == 1  # still just the one


def test_shadow_never_dispatches_or_escalates_even_when_it_could(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal("a"), signal("b", kind="KeyError")], shadow=True)
    assert rig.dispatcher.calls == []
    assert rig.escalator.calls == []
    assert sorted(actions(result)) == ["shadow_would_dispatch", "shadow_would_escalate"]
    assert rig.entry("a").status == STATUS_DETECTED
    assert rig.entry("b").status == STATUS_DETECTED  # not escalated, not muted
    assert result.dispatched == 0 and result.escalated == 0 and result.shadowed == 2


def test_shadow_needs_neither_dispatcher_nor_escalator(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = run_cycle(signals=[signal()], ledger=rig.led, cycle_log=rig.cycles, config=CFG, now=NOW)
    assert result.shadowed == 1  # no notifier either: recorded as the one notification
    assert rig.entry().shadow is True


def test_a_shadow_notice_that_was_not_delivered_is_retried_next_run(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.notifier.ok = False
    failed = rig.run([signal()], shadow=True)
    assert failed.notify_failed == 1 and failed.shadowed == 0
    assert actions(failed) == ["shadow_notify_failed"]
    assert rig.entry().last_notified is None  # not recorded as sent
    rig.notifier.ok = True
    retried = rig.run([signal()], shadow=True, minutes=15)
    assert retried.shadowed == 1
    assert rig.entry().last_notified is not None
    assert len(rig.notifier.messages) == 2


def test_a_notifier_that_raises_counts_as_not_delivered(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.notifier.raise_exc = RuntimeError("smtp down")
    result = rig.run([signal()], shadow=True)
    assert result.notify_failed == 1
    assert result.outcomes[0].error == "RuntimeError"
    assert rig.entry().last_notified is None


def test_a_regression_notifies_again_in_shadow_mode(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()], shadow=True)
    rig.entry().status = STATUS_RESOLVED  # as if it had been resolved meanwhile
    rig.run([signal()], shadow=True, minutes=15)
    assert len(rig.notifier.messages) == 2


# ---------------------------------------------------------------------------
# Argument checks
# ---------------------------------------------------------------------------


def test_live_mode_needs_a_dispatcher_and_an_escalator(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(ValueError, match="dispatcher and an escalator"):
        rig.run([signal()], dispatcher=None)
    with pytest.raises(ValueError, match="dispatcher and an escalator"):
        rig.run([signal()], escalator=None)
    assert not rig.path.exists() and rig.led.all_entries() == []  # refused before touching anything


def test_a_naive_clock_is_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with pytest.raises(ValueError, match="timezone-aware"):
        rig.run([signal()], now=datetime(2026, 7, 6, 12, 0))


def test_the_clock_defaults_to_the_current_utc_time(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = run_cycle(
        signals=[signal()], ledger=rig.led, cycle_log=rig.cycles, config=CFG, dispatcher=rig.dispatcher,
        escalator=rig.escalator, shadow=False,
    )  # fmt: skip
    started = datetime.fromisoformat(result.started_at)
    assert started.tzinfo is not None
    assert abs((datetime.now(timezone.utc) - started).total_seconds()) < 60


# ---------------------------------------------------------------------------
# Edge-triggered dispatch, cooldown, hysteresis, regression
# ---------------------------------------------------------------------------


def test_first_sighting_dispatches_once_and_a_restart_does_not_dispatch_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first = rig.run([signal()])
    assert actions(first) == ["dispatched"]
    assert first.dispatched == 1 and first.new_fingerprints == 1
    assert first.outcomes[0].session_id == "sess-1"
    entry = rig.entry()
    assert (entry.status, entry.attempts, entry.session_id, entry.occurrences) == (STATUS_IN_FLIGHT, 1, "sess-1", 3)
    assert rig.dispatcher.attempts_seen == [0]  # the dispatcher sees the attempts already made
    assert rig.notifier.severities() == ["warning"]

    rig.led = new_ledger(rig.path)  # a new process, same file
    second = rig.run([signal()], minutes=15)
    assert actions(second) == ["skipped"]
    assert "already active" in second.outcomes[0].reason
    assert second.new_fingerprints == 0
    assert rig.dispatcher.calls == ["fp1"]
    assert rig.entry().occurrences == 6


def test_green_runs_resolve_and_a_regression_waits_out_the_cooldown(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])  # attempt 1 at t0, cooldown until t0+2h
    assert rig.run([], minutes=15).resolved == 0  # quiet run 1 of 2
    assert rig.run([], minutes=30).resolved == 1  # quiet run 2 of 2
    assert rig.entry().status == STATUS_RESOLVED

    back = rig.run([signal()], minutes=45)  # regression inside the cooldown
    assert back.new_fingerprints == 1
    assert actions(back) == ["skipped"] and "cooldown" in back.outcomes[0].reason
    assert rig.entry().status == STATUS_DETECTED and rig.entry().attempts == 1

    later = rig.run([signal()], minutes=135)  # cooldown over
    assert actions(later) == ["dispatched"]
    assert rig.entry().attempts == 2
    assert rig.dispatcher.attempts_seen == [0, 1]


def test_a_sighting_between_quiet_runs_restarts_the_hysteresis(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])
    rig.run([], minutes=15)  # green 1
    rig.run([signal()], minutes=30)  # fired again: streak broken
    assert rig.run([], minutes=45).resolved == 0  # green 1 again
    assert rig.run([], minutes=60).resolved == 1


def test_attempts_run_out_and_the_fingerprint_is_escalated_exactly_once(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_attempts=2, stale_active_hours=1.0)
    rig = Rig(tmp_path, cfg)
    assert actions(rig.run([signal()], minutes=0)) == ["dispatched"]
    # The fix session died and the error keeps firing: the reaper releases it and attempt 2 starts.
    second = rig.run([signal()], minutes=120)
    assert second.reaped_active == 1 and actions(second) == ["dispatched"]
    # Released again, but both attempts are used up.
    third = rig.run([signal()], minutes=240)
    assert third.reaped_active == 1 and actions(third) == ["escalated"]
    assert third.escalated == 1
    assert rig.entry().status == STATUS_ESCALATED
    assert len(rig.escalator.calls) == 1 and "max attempts" in rig.escalator.calls[0][1]
    # Muted: later cycles neither dispatch nor escalate again.
    fourth = rig.run([signal()], minutes=255)
    assert actions(fourth) == ["skipped"]
    assert len(rig.escalator.calls) == 1 and len(rig.dispatcher.calls) == 2


def test_an_escalation_that_was_not_recorded_does_not_mute_and_is_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.escalator.ok = False
    failed = rig.run([signal(kind="KeyError")])
    assert failed.escalation_failed == 1 and failed.escalated == 0
    assert actions(failed) == ["escalation_failed"]
    assert rig.entry().status == STATUS_DETECTED  # not silently dropped
    rig.escalator.ok = True
    retried = rig.run([signal(kind="KeyError")], minutes=15)
    assert actions(retried) == ["escalated"]
    assert rig.entry().status == STATUS_ESCALATED
    assert len(rig.escalator.calls) == 2


def test_an_escalator_that_raises_counts_as_not_recorded(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.escalator.raise_exc = RuntimeError("queue down")
    result = rig.run([signal(kind="KeyError")])
    assert result.escalation_failed == 1
    assert result.outcomes[0].error == "RuntimeError"
    assert rig.entry().status == STATUS_DETECTED


def test_the_default_config_escalates_everything_because_it_allows_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = run_cycle(
        signals=[signal()], ledger=rig.led, cycle_log=rig.cycles, dispatcher=rig.dispatcher,
        escalator=rig.escalator, shadow=False, now=NOW,
    )  # fmt: skip
    assert actions(result) == ["escalated"]
    assert rig.dispatcher.calls == []
    assert "allowlist" in rig.escalator.calls[0][1]


def test_a_fingerprint_with_no_owner_is_escalated_not_guessed(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(owner=None)])
    assert actions(result) == ["escalated"]
    assert "no owner" in rig.escalator.calls[0][1]
    assert rig.dispatcher.calls == []


def test_the_occurrence_threshold_defers_a_one_off_until_it_recurs(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, min_occurrences=5)
    rig = Rig(tmp_path, cfg)
    first = rig.run([signal(count=3)])
    assert actions(first) == ["skipped"] and "occurrence threshold" in first.outcomes[0].reason
    assert rig.dispatcher.calls == []
    second = rig.run([signal(count=3)], minutes=15)  # 6 cumulative
    assert actions(second) == ["dispatched"]


def test_outside_the_business_window_it_holds_and_later_dispatches(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, business_hours_only=True)
    rig = Rig(tmp_path, cfg)
    saturday = rig.run([signal()], now=datetime(2026, 7, 4, 10, 0, tzinfo=timezone.utc))
    assert actions(saturday) == ["held"] and saturday.held == 1
    assert rig.dispatcher.calls == []
    monday = rig.run([signal()], now=datetime(2026, 7, 6, 10, 0, tzinfo=timezone.utc))
    assert actions(monday) == ["dispatched"]


def test_a_notice_that_fails_after_a_dispatch_does_not_unrecord_the_fix(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.notifier.raise_exc = RuntimeError("down")
    result = rig.run([signal()])
    assert result.dispatched == 1 and result.notify_failed == 1
    assert rig.entry().status == STATUS_IN_FLIGHT


# ---------------------------------------------------------------------------
# Launch failures and the concurrency budget
# ---------------------------------------------------------------------------


def test_a_failed_launch_counts_no_attempt_takes_no_slot_and_backs_off(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_inflight=1))
    rig.dispatcher.fail_for = {"first"}
    result = rig.run([signal("first", priority=0), signal("second", priority=1)])
    assert [(o.fingerprint, o.action) for o in result.outcomes] == [("first", "launch_failed"), ("second", "dispatched")]
    assert result.launch_failed == 1 and result.dispatched == 1  # the failed launch did not take the only slot
    failed = rig.entry("first")
    assert (failed.status, failed.attempts, failed.session_id) == (STATUS_DETECTED, 0, None)  # not recorded as handled
    assert failed.launch_failures == 1
    assert failed.cooldown_until == (NOW + timedelta(hours=0.25)).isoformat()  # the short back-off, not the fix cooldown
    assert rig.entry("second").status == STATUS_IN_FLIGHT


def test_a_failed_launch_is_skipped_during_the_back_off_then_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.fail = True
    assert actions(rig.run([signal()])) == ["launch_failed"]
    waiting = rig.run([signal()], minutes=5)
    assert actions(waiting) == ["skipped"]
    assert "retrying after a failed launch (1 in a row)" in waiting.outcomes[0].reason
    assert len(rig.dispatcher.calls) == 1  # the dispatcher was not called during the back-off
    assert actions(rig.run([signal()], minutes=16)) == ["launch_failed"]  # back-off over: tried again
    assert len(rig.dispatcher.calls) == 2
    assert rig.entry().launch_failures == 2 and rig.entry().attempts == 0


def test_the_back_off_length_is_read_from_the_config(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, launch_retry_hours=2.0))
    rig.dispatcher.fail = True
    rig.run([signal()])
    assert actions(rig.run([signal()], minutes=100)) == ["skipped"]
    assert actions(rig.run([signal()], minutes=121)) == ["launch_failed"]


def test_a_successful_dispatch_resets_the_failure_count(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.fail = True
    rig.run([signal()])
    rig.run([signal()], minutes=16)
    assert rig.entry().launch_failures == 2
    rig.dispatcher.fail = False
    assert actions(rig.run([signal()], minutes=32)) == ["dispatched"]
    entry = rig.entry()
    assert (entry.launch_failures, entry.attempts, entry.status) == (0, 1, STATUS_IN_FLIGHT)
    assert new_ledger(rig.path).get("fp1").launch_failures == 0  # type: ignore[union-attr]


def test_a_dispatcher_that_keeps_failing_is_escalated_after_max_launch_failures(tmp_path: Path) -> None:
    rig = Rig(tmp_path)  # max_launch_failures defaults to 3
    rig.dispatcher.fail = True
    for minutes in (0, 16, 32):
        assert actions(rig.run([signal()], minutes=minutes)) == ["launch_failed"]
    assert rig.escalator.calls == []
    # The very next decision escalates, even though the third failure started a back-off.
    escalated = rig.run([signal()], minutes=33)
    assert actions(escalated) == ["escalated"]
    assert "dispatcher failed to start a fix 3 times in a row" in rig.escalator.calls[0][1]
    entry = rig.entry()
    assert (entry.status, entry.attempts) == (STATUS_ESCALATED, 0)  # no real attempt was ever made
    assert len(rig.dispatcher.calls) == 3
    # Muted from then on: no more dispatcher calls, no repeat escalation.
    assert actions(rig.run([signal()], minutes=60)) == ["skipped"]
    assert len(rig.dispatcher.calls) == 3 and len(rig.escalator.calls) == 1


def test_a_custom_max_launch_failures_is_read_from_the_config(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_launch_failures=1))
    rig.dispatcher.fail = True
    rig.run([signal()])
    assert actions(rig.run([signal()], minutes=1)) == ["escalated"]
    assert "1 times in a row" in rig.escalator.calls[0][1]


def test_zero_max_launch_failures_never_escalates_but_still_backs_off(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_launch_failures=0))
    rig.dispatcher.fail = True
    for i in range(10):
        assert actions(rig.run([signal()], minutes=16 * i)) == ["launch_failed"]
        assert actions(rig.run([signal()], minutes=16 * i + 5)) == ["skipped"]  # backed off in between
    assert rig.escalator.calls == []
    assert len(rig.dispatcher.calls) == 10
    assert rig.entry().launch_failures == 10 and rig.entry().attempts == 0


def test_a_dispatcher_that_raises_is_counted_and_escalated_like_one_that_returns_none(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.raise_exc = RuntimeError("launcher crashed")
    results = [rig.run([signal()], minutes=16 * i) for i in range(3)]
    assert [r.outcomes[0].error for r in results] == ["RuntimeError"] * 3
    assert rig.entry().launch_failures == 3 and rig.entry().attempts == 0
    final = rig.run([signal()], minutes=50)
    assert actions(final) == ["escalated"]
    assert "3 times in a row" in rig.escalator.calls[0][1]


def test_failed_launches_do_not_use_up_real_attempts(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_attempts=1, max_launch_failures=0))
    rig.dispatcher.fail = True
    for i in range(4):
        rig.run([signal()], minutes=16 * i)
    rig.dispatcher.fail = False
    assert actions(rig.run([signal()], minutes=100)) == ["dispatched"]  # the one real attempt is still available


def test_shadow_mode_never_launches_so_it_never_counts_a_launch_failure(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.fail = True
    for i in range(5):
        result = rig.run([signal()], shadow=True, minutes=16 * i)
        assert result.launch_failed == 0
    assert rig.dispatcher.calls == []
    assert rig.entry().launch_failures == 0
    assert rig.entry().cooldown_until is None


def test_shadow_mode_only_previews_an_escalation_for_an_entry_with_failed_launches(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    observe_entry = rig.led.observe(fingerprint="fp1", kind="TimeoutError", surface="s", owner="team-a", now=NOW)
    observe_entry.launch_failures = 5
    result = rig.run([signal(surface="s")], shadow=True, minutes=1)
    assert actions(result) == ["shadow_would_escalate"]
    assert rig.escalator.calls == [] and rig.entry().status == STATUS_DETECTED


# ---------------------------------------------------------------------------
# The ledger is saved right after each dispatch
# ---------------------------------------------------------------------------


def test_the_first_dispatch_is_on_disk_before_the_second_is_attempted(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    snapshots: list[dict[str, Any]] = []

    class Snapshotting(FakeDispatcher):
        def dispatch(self, entry: LedgerEntry) -> str | None:
            snapshots.append(json.loads(rig.path.read_text(encoding="utf-8")) if rig.path.exists() else {})
            return super().dispatch(entry)

    rig.dispatcher = Snapshotting()
    rig.run([signal("a", priority=0), signal("b", priority=1)])
    # Write-ahead: when the dispatcher is called for a, the intent is already on disk.
    intent = snapshots[0]["a"]
    assert (intent["status"], intent["attempts"], intent["session_id"]) == (STATUS_DISPATCHED, 1, None)
    assert intent["cooldown_until"] is not None and intent["last_notified"] is not None
    assert snapshots[1]["a"]["status"] == STATUS_IN_FLIGHT  # a was already persisted when b was tried
    assert snapshots[1]["a"]["session_id"] == "sess-1"
    assert snapshots[1]["b"]["status"] == STATUS_DISPATCHED  # and b's intent before b was called


def test_a_failure_after_the_first_dispatch_leaves_it_persisted_even_if_the_final_save_fails(
    tmp_path: Path,
) -> None:
    class DiesOnSecond(FakeDispatcher):
        def dispatch(self, entry: LedgerEntry) -> str | None:
            if self.calls:
                raise KeyboardInterrupt
            return super().dispatch(entry)

    rig = Rig(tmp_path)
    # Saves in order: before acting (1), a's intent (2), a's result (3), b's intent (4). From the 5th on, fail.
    rig.led = FlakyDisk(rig.path, fail_from=5)
    rig.dispatcher = DiesOnSecond()
    with pytest.raises(KeyboardInterrupt):  # the final save fails too, but is reported, not raised over it
        rig.run([signal("a", priority=0), signal("b", priority=1)])
    saved = new_ledger(rig.path)
    assert saved.get("a").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]
    assert saved.get("a").session_id == "sess-1"  # type: ignore[union-attr]
    assert saved.get("a").attempts == 1  # type: ignore[union-attr]
    # b's intent was saved before the dispatcher died, so it is not started a second time.
    assert saved.get("b").status == STATUS_DISPATCHED  # type: ignore[union-attr]
    assert saved.get("b").attempts == 1  # type: ignore[union-attr]


class FlakyDisk(RemediationLedger):
    """A ledger whose ``save`` raises ``OSError`` from the ``fail_from``-th call on (1-based)."""

    def __init__(self, path: Path, *, fail_from: int) -> None:
        super().__init__(path, allow_temporary=True)
        self.fail_from = fail_from
        self.saves = 0

    def save(self) -> None:
        self.saves += 1
        if self.saves >= self.fail_from:
            raise OSError("disk full")
        super().save()


def test_a_dispatcher_that_raises_is_a_failed_launch_and_the_cycle_goes_on(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher.raise_exc = RuntimeError("boom")
    result = rig.run([signal("a"), signal("b")])
    assert result.launch_failed == 2
    assert [o.error for o in result.outcomes] == ["RuntimeError", "RuntimeError"]
    assert rig.entry("a").attempts == 0 and rig.entry("b").attempts == 0


def test_max_inflight_caps_dispatches_and_ranks_by_priority_then_count(tmp_path: Path) -> None:
    rig = Rig(tmp_path)  # max_inflight=2
    signals = [
        signal("low", priority=1, count=100),
        signal("urgent_small", priority=0, count=1),
        signal("urgent_big", priority=0, count=9),
    ]
    result = rig.run(signals)
    assert rig.dispatcher.calls == ["urgent_big", "urgent_small"]
    assert result.dispatched == 2 and result.capped == 1
    by_fp = {o.fingerprint: o for o in result.outcomes}
    assert by_fp["low"].action == "capped" and "max_inflight" in by_fp["low"].reason
    assert rig.entry("low").status == STATUS_DETECTED  # untouched; eligible next run


def test_already_running_fixes_use_up_the_budget(tmp_path: Path) -> None:
    rig = Rig(tmp_path)  # max_inflight=2
    rig.run([signal("a"), signal("b")])
    later = rig.run([signal("a"), signal("b"), signal("c")], minutes=5)
    assert actions(later).count("capped") == 1
    assert rig.dispatcher.calls == ["a", "b"]


def test_zero_max_inflight_dispatches_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_inflight=0))
    result = rig.run([signal()])
    assert actions(result) == ["capped"]
    assert rig.dispatcher.calls == []


# ---------------------------------------------------------------------------
# Mass-failure breaker
# ---------------------------------------------------------------------------


def _burst(n: int) -> list[Signal]:
    return [signal(f"fp{i}", surface=f"orders-api GET /route-{i}") for i in range(n)]


def test_a_burst_of_new_fingerprints_trips_the_breaker_one_notice_nothing_dispatched(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(_burst(6))
    assert result.breaker_tripped and result.breaker_alerted
    assert result.new_fingerprints == 6
    assert result.breaker_signature == "|new_over=6"
    assert rig.notifier.severities() == ["critical"]
    assert rig.dispatcher.calls == [] and rig.escalator.calls == []
    assert actions(result) == ["suppressed_by_breaker"] * 6
    assert len(rig.led.all_entries()) == 6  # still tracked, so the burst is on record
    assert {e.status for e in rig.led.all_entries()} == {STATUS_DETECTED}


def test_the_threshold_itself_does_not_trip_the_breaker(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(_burst(5))
    assert not result.breaker_tripped
    assert result.dispatched == 2 and result.capped == 3


def test_the_breaker_holds_back_shadow_notices_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(_burst(6), shadow=True)
    assert result.breaker_tripped and result.shadowed == 0
    assert rig.notifier.severities() == ["critical"]


def test_the_breaker_suppresses_only_the_run_that_saw_the_burst(tmp_path: Path) -> None:
    # Documented behaviour: "new" means never seen (or resolved and back). The next run
    # sees the same fingerprints as known, so each is decided on its own merits again.
    rig = Rig(tmp_path)
    rig.run(_burst(6))
    second = rig.run(_burst(6), minutes=15)
    assert not second.breaker_tripped and second.new_fingerprints == 0
    assert second.dispatched == 2 and second.capped == 4


def test_a_blocking_source_trips_it_even_with_no_new_fingerprints(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal()], blocking_sources=["db"])
    assert result.breaker_tripped and "db" in result.breaker_reason
    assert result.breaker_signature == "db|new_over=1"
    assert rig.dispatcher.calls == []


def test_the_breaker_alert_is_deduplicated_across_runs_and_realerts_on_change_or_after_the_window(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)  # default re-alert window: 2 hours
    assert rig.run([], blocking_sources=["db"]).breaker_alerted is True
    assert rig.run([], blocking_sources=["db"], minutes=15).breaker_alerted is False  # same incident
    assert rig.run([], blocking_sources=["db"], minutes=119).breaker_alerted is False
    assert len(rig.notifier.messages) == 1
    assert rig.run([], blocking_sources=["db"], minutes=121).breaker_alerted is True  # window passed
    assert rig.run([], blocking_sources=["db", "cache"], minutes=122).breaker_alerted is True  # changed
    assert len(rig.notifier.messages) == 3
    assert rig.notifier.severities() == ["critical"] * 3


def test_the_realert_window_is_read_from_the_config(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, breaker_realert_hours=0.5))
    rig.run([], blocking_sources=["db"])
    assert rig.run([], blocking_sources=["db"], minutes=20).breaker_alerted is False
    assert rig.run([], blocking_sources=["db"], minutes=31).breaker_alerted is True


def test_an_unreadable_timestamp_in_the_cycle_log_means_alert_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.cycles.write_text(
        json.dumps({"ts": "garbage", "breaker_alerted": True, "breaker_signature": "db|new_over=0"}) + "\n",
        encoding="utf-8",
    )
    assert rig.run([], blocking_sources=["db"]).breaker_alerted is True


def test_an_offsetless_timestamp_in_the_cycle_log_is_read_as_utc(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    recent = (NOW - timedelta(minutes=10)).replace(tzinfo=None).isoformat()
    rig.cycles.write_text(
        json.dumps({"ts": recent, "breaker_alerted": True, "breaker_signature": "db|new_over=0"}) + "\n",
        encoding="utf-8",
    )
    assert rig.run([], blocking_sources=["db"]).breaker_alerted is False  # ten minutes ago: same incident


def test_a_breaker_alert_that_was_not_delivered_is_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.notifier.ok = False
    failed = rig.run([], blocking_sources=["db"])
    assert failed.breaker_tripped and not failed.breaker_alerted and failed.notify_failed == 1
    rig.notifier.ok = True
    retried = rig.run([], blocking_sources=["db"], minutes=15)  # the marker did not advance
    assert retried.breaker_alerted is True


def test_a_tripped_breaker_without_a_notifier_still_suppresses(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(_burst(6), notifier=None)
    assert result.breaker_tripped and result.breaker_alerted is False
    assert rig.dispatcher.calls == []


def test_a_tripped_run_still_counts_green_runs_for_absent_fingerprints(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal("old")])
    rig.run([], minutes=15, blocking_sources=["db"])
    result = rig.run([], minutes=30, blocking_sources=["db"])
    assert result.breaker_tripped and result.resolved == 1
    assert rig.entry("old").status == STATUS_RESOLVED


# ---------------------------------------------------------------------------
# Never resolve on ignorance
# ---------------------------------------------------------------------------


def test_a_failed_read_changes_nothing_and_is_recorded(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])
    before = rig.path.read_text(encoding="utf-8")
    for minute in (15, 30, 45):
        result = rig.run(None, minutes=minute, read_error="database unreachable")
        assert result.read_failed and result.read_error == "database unreachable"
        assert result.observed == 0 and result.resolved == 0
    assert rig.path.read_text(encoding="utf-8") == before  # not even re-saved
    assert rig.entry().status == STATUS_IN_FLIGHT and rig.entry().green_runs == 0
    rows = rig.rows()
    assert [r["read_failed"] for r in rows] == [False, True, True, True]
    assert rows[-1]["read_error"] == "database unreachable"
    # An empty read, by contrast, is "I looked and it is quiet": it counts.
    assert rig.run([], minutes=60).resolved == 0 and rig.entry().green_runs == 1


def test_a_failed_read_does_not_need_the_ledger_to_exist_on_disk(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run(None)
    assert not rig.path.exists()
    assert rig.rows()[0]["read_failed"] is True


def test_blind_fingerprints_earn_no_green_runs(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])
    for minute in range(15, 90, 15):
        rig.run([], minutes=minute, blind_fingerprints={"fp1"})
    entry = rig.entry()
    assert entry.status == STATUS_IN_FLIGHT and entry.green_runs == 0
    rig.run([], minutes=100)
    assert rig.run([], minutes=115).resolved == 1  # once the source is readable again, it resolves normally


def test_blind_detected_entries_are_not_reaped_as_quiet(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, stale_detected_days=14.0)
    rig = Rig(tmp_path, cfg)
    rig.run([signal()], shadow=True)
    assert rig.run([], minutes=60 * 24 * 20, blind_fingerprints={"fp1"}, shadow=True).reaped_detected == 0
    assert rig.entry().status == STATUS_DETECTED
    result = rig.run([], minutes=60 * 24 * 21, shadow=True)
    assert result.reaped_detected == 1
    assert rig.entry().status == STATUS_RESOLVED


def test_a_detected_entry_that_is_still_firing_is_never_reaped(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, stale_detected_days=14.0, min_occurrences=10**6)
    rig = Rig(tmp_path, cfg)
    rig.run([signal()])
    result = rig.run([signal()], minutes=60 * 24 * 30)
    assert result.reaped_detected == 0 and rig.entry().status == STATUS_DETECTED


def test_the_stale_session_reaper_only_touches_failures_that_are_still_firing(tmp_path: Path) -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_inflight=2, stale_active_hours=1.0, resolution_green_runs=3)
    rig = Rig(tmp_path, cfg)
    rig.run([signal("quiet"), signal("loud")])
    result = rig.run([signal("loud")], minutes=180)  # "quiet" went absent: resolving, not stuck
    assert result.reaped_active == 1  # only "loud", whose failure is still firing
    assert rig.entry("quiet").status == STATUS_IN_FLIGHT and rig.entry("quiet").green_runs == 1
    assert rig.entry("loud").attempts == 2  # released, re-decided in the same run, dispatched again
    blind = rig.run([signal("loud")], minutes=400, blind_fingerprints={"quiet"})
    assert blind.reaped_active == 1  # "loud" again; "quiet" is blind and is left alone
    assert rig.entry("quiet").status == STATUS_IN_FLIGHT  # blind: not reaped, no green run
    assert rig.entry("quiet").green_runs == 1


def _escalated_rig(tmp_path: Path) -> Rig:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, stale_escalated_days=7.0)
    rig = Rig(tmp_path, cfg)
    rig.run([signal(kind="KeyError")])
    assert rig.entry().status == STATUS_ESCALATED
    return rig


def test_an_escalated_entry_resolves_only_on_confirmed_recovery(tmp_path: Path) -> None:
    rig = _escalated_rig(tmp_path)
    eight_days = 60 * 24 * 8
    assert rig.run([], minutes=eight_days).reaped_escalated == 0  # absent is not confirmation
    assert rig.run([], minutes=eight_days + 5, confirmed_recovered=None).reaped_escalated == 0
    assert rig.run([], minutes=eight_days + 10, confirmed_recovered=set()).reaped_escalated == 0
    assert rig.entry().status == STATUS_ESCALATED
    confirmed = rig.run([], minutes=eight_days + 15, confirmed_recovered={"fp1"})
    assert confirmed.reaped_escalated == 1
    assert rig.entry().status == STATUS_RESOLVED


def test_a_confirmed_fingerprint_that_is_present_or_blind_this_run_is_not_resolved(tmp_path: Path) -> None:
    rig = _escalated_rig(tmp_path)
    eight_days = 60 * 24 * 8
    present = rig.run([signal(kind="KeyError")], minutes=eight_days, confirmed_recovered={"fp1"})
    assert present.reaped_escalated == 0
    blind = rig.run([], minutes=eight_days + 60 * 24 * 8, confirmed_recovered={"fp1"}, blind_fingerprints={"fp1"})
    assert blind.reaped_escalated == 0
    assert rig.entry().status == STATUS_ESCALATED


# ---------------------------------------------------------------------------
# Signal handling, results, files
# ---------------------------------------------------------------------------


def test_duplicate_signals_for_one_fingerprint_are_merged(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run(
        [
            signal("fp1", count=2, owner=None, priority=5, detail={"a": 1}),
            signal("fp1", count=3, owner="team-b", priority=1, detail={"b": 2}),
        ]
    )
    assert result.observed == 1 and result.new_fingerprints == 1
    entry = rig.entry()
    assert entry.occurrences == 5
    assert entry.owner == "team-b"
    assert entry.detail == {"a": 1, "b": 2}
    assert len(result.outcomes) == 1


def test_signal_detail_reaches_the_ledger_and_survives_a_reload(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(detail={"trace": "t-1"})])
    assert new_ledger(rig.path).get("fp1").detail == {"trace": "t-1"}  # type: ignore[union-attr]


def test_every_cycle_appends_one_row_with_the_counts_and_outcomes(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal()])
    rig.run([signal()], minutes=15)
    rows = rig.rows()
    assert len(rows) == 2
    first = rows[0]
    assert first["ts"] == NOW.isoformat()
    assert first["dispatched"] == 1 and first["new_fingerprints"] == 1 and first["shadow"] is False
    assert first["outcomes"][0]["action"] == "dispatched" and first["outcomes"][0]["session_id"] == "sess-1"
    assert "cycle_logged" not in first
    assert result.cycle_logged is True


def test_the_cycle_log_is_bounded_by_the_retention_arguments(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    for i in range(6):
        rig.run([], minutes=i, max_cycle_rows=3)
    assert len(rig.rows()) == 3
    rig.run([], minutes=60 * 24 * 40, max_cycle_days=30.0)  # everything before is older than 30 days
    assert len(rig.rows()) == 1


def test_an_unwritable_cycle_log_is_reported_but_the_ledger_is_still_saved(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    (tmp_path / "a_file").write_text("not a directory", encoding="utf-8")
    result = rig.run([signal()], cycle_log=tmp_path / "a_file" / "cycles.jsonl")  # the "directory" is a regular file
    assert result.cycle_logged is False
    assert result.dispatched == 1
    assert new_ledger(rig.path).get("fp1").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]


def test_a_missing_cycle_log_directory_is_created(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    log = tmp_path / "logs" / "nested" / "cycles.jsonl"
    result = rig.run([signal()], cycle_log=log)
    assert result.cycle_logged is True and log.is_file()  # as the ledger's own directory is created on save


def test_the_ledger_is_saved_even_if_the_cycle_is_interrupted(tmp_path: Path) -> None:
    rig = Rig(tmp_path)

    class Interrupting(FakeDispatcher):
        def dispatch(self, entry: LedgerEntry) -> str | None:
            if self.calls:
                self.calls.append(entry.fingerprint)
                raise KeyboardInterrupt
            return super().dispatch(entry)

    rig.dispatcher = Interrupting()
    with pytest.raises(KeyboardInterrupt):
        rig.run([signal("a", priority=0), signal("b", priority=1)])
    saved = new_ledger(rig.path)
    assert saved.get("a").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]  # the started fix is not forgotten
    assert saved.get("a").session_id == "sess-1"  # type: ignore[union-attr]
    assert saved.get("b").status == STATUS_DISPATCHED  # type: ignore[union-attr]  # intent was saved before the call
    assert not rig.cycles.exists()  # no record for a cycle that did not finish


def test_the_result_is_plain_data(tmp_path: Path) -> None:
    from dataclasses import asdict

    rig = Rig(tmp_path)
    result = rig.run([signal()])
    json.dumps(asdict(result))  # serialisable as is
    assert result.started_at == NOW.isoformat()
    assert result.observed == 1


def test_action_names_are_a_closed_set() -> None:
    names = {v for k, v in vars(cycle_module).items() if k.startswith("ACTION_")}
    assert names == {
        "dispatched", "launch_failed", "capped", "escalated", "escalation_failed", "shadow_would_dispatch",
        "shadow_would_escalate", "shadow_deduped", "shadow_notify_failed", "held", "skipped",
        "suppressed_by_breaker", "save_failed",
    }  # fmt: skip


def test_an_existing_ledger_object_and_file_are_the_only_state(tmp_path: Path) -> None:
    # Two cycles through two separate ledger objects over one file behave like one long-lived ledger.
    rig = Rig(tmp_path)
    rig.run([signal()])
    other = RemediationLedger(rig.path, allow_temporary=True)
    result = run_cycle(
        signals=[signal()], ledger=other, cycle_log=rig.cycles, config=CFG, dispatcher=rig.dispatcher,
        escalator=rig.escalator, shadow=False, now=NOW + timedelta(minutes=15),
    )  # fmt: skip
    assert actions(result) == ["skipped"]
