"""The three reapers: what each closes or releases, and which way each fails when it cannot tell.

Two reapers close entries (escalated, detected) and fail toward *leaving them
open*; one releases a stuck slot (active) and fails toward *releasing*. The
opposite directions are deliberate and each is pinned here.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from _helpers import NOW, new_ledger, observe

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    STATUS_MUTED,
    STATUS_RESOLVED,
    PolicyConfig,
    RemediationLedger,
    decide,
)
from remediation_ledger.policy import Disposition


def _status(led: RemediationLedger, fp: str = "fp1") -> str:
    entry = led.get(fp)
    assert entry is not None
    return entry.status


def _escalate(led: RemediationLedger, fp: str = "fp1", *, when: datetime = NOW) -> None:
    """Drive a fingerprint to ``escalated`` with attempts == 1 through a real dispatch."""
    observe(led, fp, now=when)
    led.mark_dispatched(fp, session_id="s", now=when)
    led.mark_escalated(fp, now=when)


# ---------------------------------------------------------------------------
# reap_stale_active
# ---------------------------------------------------------------------------


def test_active_reaper_releases_a_stale_session_and_frees_the_slot(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id=None, cooldown_hours=6.0, now=NOW)  # a launch that left no usable id
    assert led.count_active() == 1

    reaped = led.reap_stale_active(stale_hours=3.0, now=NOW + timedelta(hours=4))

    assert reaped == ["fp1"]
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_DETECTED  # released for re-evaluation
    assert entry.session_id is None
    # The cooldown is kept: a release cannot start a second fix earlier than the cooldown allows.
    assert entry.cooldown_until == (NOW + timedelta(hours=6)).isoformat()
    assert entry.attempts == 1  # kept, so the attempt limit still ends in an escalation
    assert entry.last_notified == NOW.isoformat()  # kept, so shadow-mode dedup still holds
    assert led.count_active() == 0


def test_active_reaper_leaves_a_fresh_session_alone(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="sid", now=NOW)
    assert led.reap_stale_active(stale_hours=3.0, now=NOW + timedelta(hours=1)) == []
    assert _status(led) == STATUS_IN_FLIGHT


def test_active_reaper_threshold_is_strictly_greater_than(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="sid", now=NOW)
    assert led.reap_stale_active(stale_hours=3.0, now=NOW + timedelta(hours=3)) == []
    assert led.reap_stale_active(stale_hours=3.0, now=NOW + timedelta(hours=3, seconds=1)) == ["fp1"]


def test_active_reaper_is_disabled_by_a_non_positive_threshold(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id=None, now=NOW)
    assert led.reap_stale_active(stale_hours=0.0, now=NOW + timedelta(hours=999)) == []
    assert led.reap_stale_active(stale_hours=-1.0, now=NOW + timedelta(hours=999)) == []
    assert _status(led) == STATUS_IN_FLIGHT


def test_active_reaper_ignores_entries_that_are_not_active(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "detected")
    _escalate(led, "escalated")
    assert led.reap_stale_active(stale_hours=1.0, now=NOW + timedelta(hours=99)) == []
    assert _status(led, "detected") == STATUS_DETECTED
    assert _status(led, "escalated") == STATUS_ESCALATED


def test_active_reaper_restrict_to_spares_a_failure_that_has_stopped_firing(tmp_path: Path) -> None:
    # An active entry that is absent from the current read is *resolving* (green runs
    # will close it); only one whose failure is still firing past the timeout is *stuck*.
    led = new_ledger(tmp_path / "ledger.json")
    for fp in ("still_firing", "went_quiet"):
        observe(led, fp)
        led.mark_dispatched(fp, session_id="s", now=NOW)
    reaped = led.reap_stale_active(stale_hours=1.0, restrict_to={"still_firing"}, now=NOW + timedelta(hours=5))
    assert reaped == ["still_firing"]
    assert _status(led, "went_quiet") == STATUS_IN_FLIGHT
    # An empty restriction is "nothing is firing", not "no restriction".
    assert led.reap_stale_active(stale_hours=1.0, restrict_to=set(), now=NOW + timedelta(hours=5)) == []


def test_active_reaper_fails_toward_releasing_when_the_dispatch_time_is_unreadable(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="sid", now=NOW)
    led.get("fp1").last_notified = None  # type: ignore[union-attr]
    # Just after dispatch it would normally be fresh, but with no readable time it cannot be
    # allowed to hold the slot forever.
    assert led.reap_stale_active(stale_hours=3.0, now=NOW) == ["fp1"]
    observe(led, "fp2")
    led.mark_dispatched("fp2", session_id="sid", now=NOW)
    led.get("fp2").last_notified = "garbage"  # type: ignore[union-attr]
    assert led.reap_stale_active(stale_hours=3.0, now=NOW) == ["fp2"]


def test_a_released_entry_is_redecided_and_a_hopeless_one_ends_in_escalation(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    cfg = PolicyConfig(allowed_kinds=frozenset({"TimeoutError"}), max_attempts=1)
    observe(led)
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    led.reap_stale_active(stale_hours=1.0, now=NOW + timedelta(hours=2))
    entry = led.get("fp1")
    assert entry is not None
    decision = decide(entry=entry, has_owner=True, config=cfg, now=NOW + timedelta(hours=2))
    assert decision.disposition is Disposition.OPERATOR_QUEUE  # attempts were kept
    assert "max attempts" in decision.reason


# ---------------------------------------------------------------------------
# reap_stale_escalated  (fails toward leaving the entry escalated)
# ---------------------------------------------------------------------------


def test_escalated_reaper_resolves_a_confirmed_recovered_quiet_entry_and_keeps_attempts(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    _escalate(led)
    reaped = led.reap_stale_escalated(
        stale_days=7.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=8)
    )
    assert reaped == ["fp1"]
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_RESOLVED
    assert entry.resolved_at is not None
    assert entry.session_id is None
    assert entry.attempts == 1  # kept: a real regression is escalated again at once


def test_a_regression_after_an_escalated_reap_is_escalated_again_without_new_attempts(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    cfg = PolicyConfig(allowed_kinds=frozenset({"TimeoutError"}), max_attempts=1)
    _escalate(led)
    led.reap_stale_escalated(stale_days=7.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=8))
    later = NOW + timedelta(days=9)
    entry = observe(led, now=later)  # it is back
    assert entry.status == STATUS_DETECTED
    entry.cooldown_until = None
    assert decide(entry=entry, has_owner=True, config=cfg, now=later).disposition is Disposition.OPERATOR_QUEUE


def test_escalated_reaper_never_resolves_an_entry_the_caller_did_not_confirm(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    _escalate(led)
    # Even far past the window, an entry that is not in the confirmed set is still firing or unknown.
    assert led.reap_stale_escalated(stale_days=7.0, recovered_fingerprints=set(), now=NOW + timedelta(days=30)) == []
    assert _status(led) == STATUS_ESCALATED


def test_escalated_reaper_without_a_recovery_signal_reaps_nothing(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    _escalate(led)
    assert led.reap_stale_escalated(stale_days=7.0, recovered_fingerprints=None, now=NOW + timedelta(days=30)) == []
    assert _status(led) == STATUS_ESCALATED


def test_escalated_reaper_waits_out_the_quiet_window(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    _escalate(led)
    assert led.reap_stale_escalated(stale_days=7.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=3)) == []
    assert _status(led) == STATUS_ESCALATED
    # exactly at the window it is quiet enough (>=)
    assert led.reap_stale_escalated(stale_days=7.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=7)) == [
        "fp1"
    ]


def test_escalated_reaper_is_disabled_by_a_non_positive_threshold(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    _escalate(led)
    for days in (0.0, -1.0):
        assert (
            led.reap_stale_escalated(stale_days=days, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=999))
            == []
        )
    assert _status(led) == STATUS_ESCALATED


def test_escalated_reaper_never_touches_muted_resolved_or_detected(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "muted")
    led.get("muted").status = STATUS_MUTED  # type: ignore[union-attr]  # an operator's decision
    observe(led, "resolved")
    led.mark_dispatched("resolved", session_id="s", now=NOW)
    led.record_green_run("resolved", threshold=1, now=NOW)
    observe(led, "detected")
    reaped = led.reap_stale_escalated(
        stale_days=7.0,
        recovered_fingerprints={"muted", "resolved", "detected"},
        now=NOW + timedelta(days=30),
    )
    assert reaped == []
    assert _status(led, "muted") == STATUS_MUTED
    assert _status(led, "resolved") == STATUS_RESOLVED
    assert _status(led, "detected") == STATUS_DETECTED


def test_escalated_reaper_fails_safe_when_last_seen_is_unreadable(tmp_path: Path) -> None:
    for bad in ("", "garbage"):
        led = new_ledger(tmp_path / f"ledger_{len(bad)}.json")
        _escalate(led)
        led.get("fp1").last_seen = bad  # type: ignore[union-attr]
        reaped = led.reap_stale_escalated(
            stale_days=7.0, recovered_fingerprints={"fp1"}, now=NOW + timedelta(days=30)
        )
        assert reaped == []  # cannot prove quiet: stay escalated (the opposite of the active reaper)
        assert _status(led) == STATUS_ESCALATED


# ---------------------------------------------------------------------------
# reap_stale_detected  (fails toward leaving the entry detected)
# ---------------------------------------------------------------------------


def test_detected_reaper_resolves_a_quiet_entry(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    reaped = led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=15))
    assert reaped == ["fp1"]
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_RESOLVED
    assert entry.resolved_at is not None
    assert entry.attempts == 0
    assert entry.green_runs == 0


def test_detected_reaper_never_resolves_a_fingerprint_that_is_present_now(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    assert led.reap_stale_detected(quiet_days=14.0, present_fingerprints={"fp1"}, now=NOW + timedelta(days=99)) == []
    assert _status(led) == STATUS_DETECTED


def test_detected_reaper_waits_out_the_quiet_window(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    assert led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=3)) == []
    assert _status(led) == STATUS_DETECTED
    assert led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=14)) == [
        "fp1"
    ]


def test_detected_reaper_fails_safe_when_last_seen_is_unreadable(tmp_path: Path) -> None:
    for bad in ("", "garbage"):
        led = new_ledger(tmp_path / f"ledger_{len(bad)}.json")
        observe(led)
        led.get("fp1").last_seen = bad  # type: ignore[union-attr]
        assert led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=99)) == []
        assert _status(led) == STATUS_DETECTED


def test_detected_reaper_is_disabled_by_a_non_positive_threshold(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    for days in (0.0, -3.0):
        assert (
            led.reap_stale_detected(quiet_days=days, present_fingerprints=set(), now=NOW + timedelta(days=999)) == []
        )
    assert _status(led) == STATUS_DETECTED


def test_detected_reaper_ignores_every_other_status(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "active")
    led.mark_dispatched("active", session_id="s", now=NOW)
    _escalate(led, "escalated")
    observe(led, "resolved")
    led.resolve_fingerprint("resolved", now=NOW)
    reaped = led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=99))
    assert reaped == []
    assert _status(led, "active") == STATUS_IN_FLIGHT
    assert _status(led, "escalated") == STATUS_ESCALATED


def test_detected_reaper_without_a_present_set_decides_by_age_alone(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    assert led.reap_stale_detected(quiet_days=14.0, present_fingerprints=None, now=NOW + timedelta(days=20)) == [
        "fp1"
    ]
    assert _status(led) == STATUS_RESOLVED


def test_a_reaped_detected_entry_reopens_on_a_regression_and_notifies_once_more(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_shadow("fp1", now=NOW)
    led.reap_stale_detected(quiet_days=14.0, present_fingerprints=set(), now=NOW + timedelta(days=20))
    assert _status(led) == STATUS_RESOLVED
    observe(led, now=NOW + timedelta(days=21))
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_DETECTED
    assert entry.resolved_at is None
    assert entry.last_notified is None
