"""The policy: gates, priority order, mass-failure breaker, config validation, business window with DST."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest
from _helpers import NOW

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    STATUS_MUTED,
    STATUS_RESOLVED,
    LedgerEntry,
    PolicyConfig,
    decide,
    evaluate_mass_failure,
    within_business_window,
)
from remediation_ledger.policy import (
    Disposition,
    auto_fixable_reason,
    is_allowed_kind,
    is_sensitive_surface,
    kind_leaf,
)

UTC = timezone.utc
CFG = PolicyConfig(
    allowed_kinds=frozenset({"TimeoutError", "ConnectionResetError"}),
    sensitive_surfaces=frozenset({"auth", "billing", "webhook"}),
)


def _entry(status: str = STATUS_DETECTED, **kw: object) -> LedgerEntry:
    base: dict[str, object] = {
        "fingerprint": "fp",
        "kind": "TimeoutError",
        "surface": "orders-api GET /orders",
        "status": status,
        "first_seen": NOW.isoformat(),
        "last_seen": NOW.isoformat(),
        "occurrences": 5,
    }
    base.update(kw)
    return LedgerEntry(**base)  # type: ignore[arg-type]


def _decide(entry: LedgerEntry, *, has_owner: bool = True, config: PolicyConfig = CFG, now: datetime = NOW):
    return decide(entry=entry, has_owner=has_owner, config=config, now=now)


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------


def test_kind_leaf_takes_the_last_dotted_segment() -> None:
    assert kind_leaf("asyncpg.exceptions.UndefinedTableError") == "UndefinedTableError"
    assert kind_leaf("ValidationError") == "ValidationError"
    assert kind_leaf("") == ""


def test_allowed_kind_matches_the_whole_kind_or_its_leaf() -> None:
    allowed = frozenset({"TimeoutError", "db.Deadlock"})
    assert is_allowed_kind("TimeoutError", allowed)
    assert is_allowed_kind("socket.TimeoutError", allowed)
    assert is_allowed_kind("db.Deadlock", allowed)  # an exact dotted entry works too
    assert not is_allowed_kind("KeyError", allowed)
    assert not is_allowed_kind("", allowed)
    assert not is_allowed_kind("TimeoutError", frozenset())


def test_sensitive_surface_is_a_case_insensitive_substring_match() -> None:
    sensitive = frozenset({"auth", "Billing"})
    assert is_sensitive_surface("GET /API/AUTH/me", sensitive)
    assert is_sensitive_surface("POST /invoices/billing", sensitive)
    assert not is_sensitive_surface("GET /orders", sensitive)
    assert not is_sensitive_surface("GET /anything", frozenset())


def test_auto_fixable_reason_branches() -> None:
    ok, why = auto_fixable_reason("TimeoutError", "GET /orders", CFG)
    assert ok and "allow-listed" in why
    ok, why = auto_fixable_reason("TimeoutError", "GET /auth/me", CFG)
    assert not ok and "sensitive" in why
    ok, why = auto_fixable_reason("", "GET /orders", CFG)
    assert not ok and "unclassified" in why
    ok, why = auto_fixable_reason("KeyError", "GET /orders", CFG)
    assert not ok and "allowlist" in why


def test_the_sensitive_check_comes_before_the_kind_check() -> None:
    ok, why = auto_fixable_reason("KeyError", "GET /billing", CFG)
    assert not ok and "sensitive" in why


# ---------------------------------------------------------------------------
# decide: each disposition
# ---------------------------------------------------------------------------


def test_a_clean_new_fingerprint_is_dispatched() -> None:
    d = _decide(_entry())
    assert d.disposition is Disposition.DISPATCH
    assert "eligible" in d.reason


def test_the_default_config_trusts_nothing() -> None:
    d = _decide(_entry(), config=PolicyConfig())
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "allowlist" in d.reason


@pytest.mark.parametrize("status", [STATUS_ESCALATED, STATUS_MUTED])
def test_muted_and_escalated_entries_are_skipped(status: str) -> None:
    d = _decide(_entry(status))
    assert d.disposition is Disposition.SKIP
    assert status in d.reason


def test_an_active_entry_is_skipped() -> None:
    d = _decide(_entry(STATUS_IN_FLIGHT))
    assert d.disposition is Disposition.SKIP
    assert "already active" in d.reason


def test_an_entry_in_cooldown_is_skipped_until_the_cooldown_ends() -> None:
    until = (NOW + timedelta(hours=1)).isoformat()
    assert _decide(_entry(cooldown_until=until)).disposition is Disposition.SKIP
    assert _decide(_entry(cooldown_until=until), now=NOW + timedelta(hours=1, seconds=1)).disposition is (
        Disposition.DISPATCH
    )


def test_a_resolved_entry_is_dispatchable_again_once_its_cooldown_is_over() -> None:
    assert _decide(_entry(STATUS_RESOLVED)).disposition is Disposition.DISPATCH


def test_an_entry_backing_off_after_a_failed_launch_is_skipped_with_that_reason() -> None:
    until = (NOW + timedelta(minutes=15)).isoformat()
    d = _decide(_entry(launch_failures=2, cooldown_until=until))
    assert d.disposition is Disposition.SKIP
    assert "retrying after a failed launch (2 in a row)" in d.reason
    after = _decide(_entry(launch_failures=2, cooldown_until=until), now=NOW + timedelta(minutes=16))
    assert after.disposition is Disposition.DISPATCH


def test_enough_failed_launches_go_to_a_human_even_inside_the_back_off() -> None:
    until = (NOW + timedelta(minutes=15)).isoformat()
    d = _decide(_entry(launch_failures=3, cooldown_until=until))
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "dispatcher failed to start a fix 3 times in a row" in d.reason
    assert _decide(_entry(launch_failures=2, cooldown_until=until)).disposition is Disposition.SKIP  # one short


def test_the_launch_failure_limit_is_read_from_the_config() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_launch_failures=5)
    assert _decide(_entry(launch_failures=4), config=cfg).disposition is Disposition.DISPATCH
    assert _decide(_entry(launch_failures=5), config=cfg).disposition is Disposition.OPERATOR_QUEUE


def test_a_zero_launch_failure_limit_disables_that_escalation() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_launch_failures=0)
    assert _decide(_entry(launch_failures=1000), config=cfg).disposition is Disposition.DISPATCH


def test_launch_failures_do_not_override_a_muted_or_active_entry() -> None:
    assert _decide(_entry(STATUS_ESCALATED, launch_failures=9)).disposition is Disposition.SKIP
    assert _decide(_entry(STATUS_IN_FLIGHT, launch_failures=9)).disposition is Disposition.SKIP


def test_a_sensitive_surface_goes_to_a_human() -> None:
    d = _decide(_entry(surface="GET /api/auth/me"))
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "sensitive" in d.reason


def test_an_unclassified_failure_goes_to_a_human() -> None:
    d = _decide(_entry(kind=""))
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "unclassified" in d.reason


def test_a_kind_off_the_allowlist_goes_to_a_human() -> None:
    assert _decide(_entry(kind="KeyError")).disposition is Disposition.OPERATOR_QUEUE


def test_no_owner_goes_to_a_human_never_a_guess() -> None:
    d = _decide(_entry(), has_owner=False)
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "no owner" in d.reason


def test_the_attempt_limit_goes_to_a_human() -> None:
    assert _decide(_entry(attempts=2)).disposition is Disposition.DISPATCH
    d = _decide(_entry(attempts=3))
    assert d.disposition is Disposition.OPERATOR_QUEUE
    assert "max attempts" in d.reason
    assert _decide(_entry(attempts=1), config=PolicyConfig(allowed_kinds=CFG.allowed_kinds, max_attempts=1)).disposition is (
        Disposition.OPERATOR_QUEUE
    )


def test_outside_the_business_window_is_a_hold() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, business_hours_only=True)
    saturday = datetime(2026, 7, 4, 10, 0, tzinfo=UTC)
    d = _decide(_entry(), config=cfg, now=saturday)
    assert d.disposition is Disposition.HOLD
    assert "business-hours" in d.reason
    assert _decide(_entry(), config=cfg, now=NOW).disposition is Disposition.DISPATCH  # Monday noon


# ---------------------------------------------------------------------------
# decide: priority order
# ---------------------------------------------------------------------------


def test_priority_muted_beats_active_state_and_everything_below() -> None:
    entry = _entry(STATUS_ESCALATED, kind="", surface="auth", attempts=99)
    assert _decide(entry, has_owner=False).reason.startswith("fingerprint muted")


def test_priority_active_beats_cooldown_and_the_gates() -> None:
    entry = _entry(STATUS_IN_FLIGHT, cooldown_until=(NOW + timedelta(hours=1)).isoformat(), kind="")
    assert "already active" in _decide(entry, has_owner=False).reason


def test_priority_cooldown_beats_the_occurrence_and_kind_gates() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, min_occurrences=10)
    entry = _entry(cooldown_until=(NOW + timedelta(hours=1)).isoformat(), occurrences=1, kind="")
    assert "cooldown" in _decide(entry, config=cfg).reason


def test_priority_occurrence_threshold_beats_the_kind_gate() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, min_occurrences=2)
    d = _decide(_entry(occurrences=1, kind=""), config=cfg)
    assert d.disposition is Disposition.SKIP
    assert "occurrence threshold" in d.reason and "1/2" in d.reason
    d = _decide(_entry(occurrences=2, kind=""), config=cfg)
    assert d.disposition is Disposition.OPERATOR_QUEUE  # the gate opened; normal evaluation resumes
    assert "unclassified" in d.reason


def test_the_occurrence_gate_is_inert_by_default() -> None:
    assert PolicyConfig().min_occurrences == 0
    assert _decide(_entry(occurrences=0)).disposition is Disposition.DISPATCH


def test_priority_kind_gate_beats_owner_and_attempts() -> None:
    d = _decide(_entry(kind="KeyError", attempts=99), has_owner=False)
    assert "allowlist" in d.reason


def test_priority_owner_beats_attempts_and_the_window() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, business_hours_only=True)
    saturday = datetime(2026, 7, 4, 10, 0, tzinfo=UTC)
    assert "no owner" in _decide(_entry(attempts=99), has_owner=False, config=cfg, now=saturday).reason


def test_priority_attempts_beat_the_window() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, business_hours_only=True)
    saturday = datetime(2026, 7, 4, 10, 0, tzinfo=UTC)
    assert _decide(_entry(attempts=3), config=cfg, now=saturday).disposition is Disposition.OPERATOR_QUEUE


def test_decide_needs_an_aware_now() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        _decide(_entry(), now=NOW.replace(tzinfo=None))


# ---------------------------------------------------------------------------
# Mass-failure breaker
# ---------------------------------------------------------------------------


def test_the_breaker_trips_only_above_the_threshold() -> None:
    cfg = PolicyConfig(mass_failure_threshold=5)
    assert not evaluate_mass_failure(new_fingerprint_count=0, blocking_sources=[], config=cfg).tripped
    assert not evaluate_mass_failure(new_fingerprint_count=5, blocking_sources=[], config=cfg).tripped
    result = evaluate_mass_failure(new_fingerprint_count=6, blocking_sources=[], config=cfg)
    assert result.tripped
    assert "6 new" in result.reason and "5" in result.reason
    assert result.new_fingerprint_count == 6


def test_a_blocking_source_trips_it_whatever_the_count() -> None:
    result = evaluate_mass_failure(new_fingerprint_count=1, blocking_sources=["orders-api", "db"], config=PolicyConfig())
    assert result.tripped
    assert "orders-api, db" in result.reason
    assert result.blocking_sources == ("orders-api", "db")
    assert evaluate_mass_failure(new_fingerprint_count=0, blocking_sources=("x",), config=PolicyConfig()).tripped


def test_the_quiet_result_says_so() -> None:
    result = evaluate_mass_failure(new_fingerprint_count=3, blocking_sources=[], config=PolicyConfig())
    assert not result.tripped
    assert result.reason == "within mass-failure limits"
    assert result.blocking_sources == ()


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------


def test_the_config_is_frozen() -> None:
    with pytest.raises(FrozenInstanceError):
        PolicyConfig().max_inflight = 9  # type: ignore[misc]


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"max_inflight": -1}, "max_inflight"),
        ({"max_attempts": -1}, "max_attempts"),
        ({"min_occurrences": -1}, "min_occurrences"),
        ({"mass_failure_threshold": -1}, "mass_failure_threshold"),
        ({"cooldown_hours": -0.5}, "cooldown_hours"),
        ({"launch_retry_hours": -0.5}, "launch_retry_hours"),
        ({"max_launch_failures": -1}, "max_launch_failures"),
        ({"breaker_realert_hours": -1.0}, "breaker_realert_hours"),
        ({"resolution_green_runs": 0}, "resolution_green_runs"),
        ({"business_start_hour": 18, "business_end_hour": 8}, "crosses midnight"),
        ({"business_start_hour": 9, "business_end_hour": 9}, "business hours"),
        ({"business_end_hour": 25}, "business hours"),
        ({"business_days": frozenset({7})}, "business_days"),
        ({"sensitive_surfaces": frozenset({""})}, "empty string"),
        ({"business_hours_only": True, "business_timezone": "Not/AZone"}, "unknown timezone"),
        ({"business_hours_only": True, "business_timezone": "../etc/passwd"}, "unknown timezone"),
    ],
)
def test_a_bad_config_value_is_refused_at_construction(kwargs: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        PolicyConfig(**kwargs)  # type: ignore[arg-type]


def test_defaults_are_conservative() -> None:
    cfg = PolicyConfig()
    assert cfg.allowed_kinds == frozenset()
    assert cfg.sensitive_surfaces == frozenset()
    assert cfg.max_inflight == 1
    assert cfg.max_attempts == 3
    assert cfg.launch_retry_hours == 0.25
    assert cfg.max_launch_failures == 3
    assert cfg.stale_active_hours == cfg.stale_escalated_days == cfg.stale_detected_days == 0.0
    assert cfg.business_timezone == "UTC"
    assert cfg.business_hours_only is False


# ---------------------------------------------------------------------------
# Business window and daylight saving
# ---------------------------------------------------------------------------


def _have_zone(name: str) -> bool:
    try:
        ZoneInfo(name)
    except Exception:
        return False
    return True


needs_denver = pytest.mark.skipif(not _have_zone("America/Denver"), reason="no tz database on this machine")


def _utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)


def test_the_window_is_always_open_when_it_is_not_enabled() -> None:
    assert within_business_window(_utc(2026, 7, 5, 3, 0), PolicyConfig())  # a Sunday at 03:00


def test_the_utc_window_respects_hours_and_days() -> None:
    cfg = PolicyConfig(business_hours_only=True)
    assert within_business_window(_utc(2026, 7, 6, 10, 0), cfg)  # Monday 10:00
    assert not within_business_window(_utc(2026, 7, 6, 2, 0), cfg)  # before 08:00
    assert not within_business_window(_utc(2026, 7, 4, 10, 0), cfg)  # Saturday
    assert within_business_window(_utc(2026, 7, 6, 8, 0), cfg)  # start is inclusive
    assert within_business_window(_utc(2026, 7, 6, 17, 59), cfg)
    assert not within_business_window(_utc(2026, 7, 6, 18, 0), cfg)  # end is exclusive


def test_a_custom_window_and_weekday_set() -> None:
    cfg = PolicyConfig(
        business_hours_only=True, business_start_hour=9, business_end_hour=17, business_days=frozenset({5, 6})
    )
    assert within_business_window(_utc(2026, 7, 4, 9, 0), cfg)  # Saturday
    assert not within_business_window(_utc(2026, 7, 6, 12, 0), cfg)  # Monday


def test_a_naive_time_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        within_business_window(datetime(2026, 7, 6, 10, 0), PolicyConfig(business_hours_only=True))


def test_the_window_works_for_an_aware_time_in_any_offset() -> None:
    cfg = PolicyConfig(business_hours_only=True)
    plus_nine = timezone(timedelta(hours=9))
    assert within_business_window(datetime(2026, 7, 6, 18, 0, tzinfo=plus_nine), cfg)  # 09:00 UTC


DENVER = PolicyConfig(business_hours_only=True, business_timezone="America/Denver")  # 08:00-18:00, Mon-Fri


@needs_denver
def test_denver_window_in_winter_uses_utc_minus_seven() -> None:
    # Friday 2026-03-06 is before the US spring-forward: MST, UTC-7, so 08:00 local is 15:00 UTC.
    assert not within_business_window(_utc(2026, 3, 6, 14, 59), DENVER)
    assert within_business_window(_utc(2026, 3, 6, 15, 0), DENVER)
    assert within_business_window(_utc(2026, 3, 7, 0, 59), DENVER)  # Fri 17:59 local, though it is Saturday in UTC
    assert not within_business_window(_utc(2026, 3, 7, 1, 0), DENVER)  # Fri 18:00 local


@needs_denver
def test_denver_window_after_spring_forward_uses_utc_minus_six() -> None:
    # The clocks went forward on Sunday 2026-03-08 02:00. On Monday 2026-03-09 (MDT, UTC-6)
    # 08:00 local is 14:00 UTC, an hour earlier in UTC than the week before. A fixed
    # offset of -7 would call 14:00 UTC "07:00" and keep the window closed an hour too long.
    assert not within_business_window(_utc(2026, 3, 9, 13, 59), DENVER)
    assert within_business_window(_utc(2026, 3, 9, 14, 0), DENVER)
    assert within_business_window(_utc(2026, 3, 9, 23, 59), DENVER)  # 17:59 MDT
    assert not within_business_window(_utc(2026, 3, 10, 0, 0), DENVER)  # 18:00 MDT


@needs_denver
def test_denver_window_after_fall_back_returns_to_utc_minus_seven() -> None:
    # Clocks went back on Sunday 2026-11-01. Friday 2026-10-30 is still MDT, Monday 2026-11-02 is MST.
    assert within_business_window(_utc(2026, 10, 30, 14, 0), DENVER)  # 08:00 MDT
    assert not within_business_window(_utc(2026, 10, 30, 13, 59), DENVER)
    assert not within_business_window(_utc(2026, 11, 2, 14, 59), DENVER)  # 07:59 MST
    assert within_business_window(_utc(2026, 11, 2, 15, 0), DENVER)  # 08:00 MST


@needs_denver
def test_the_same_utc_clock_time_flips_across_the_spring_forward_boundary() -> None:
    # 14:30 UTC on a Friday before and a Monday after the change: closed, then open.
    assert not within_business_window(_utc(2026, 3, 6, 14, 30), DENVER)
    assert within_business_window(_utc(2026, 3, 9, 14, 30), DENVER)


@needs_denver
def test_a_local_hour_that_does_not_exist_is_never_open() -> None:
    # 02:00-03:00 does not exist on 2026-03-08 in Denver: 08:59 UTC is 01:59 MST and 09:00 UTC is 03:00 MDT.
    cfg = PolicyConfig(
        business_hours_only=True,
        business_timezone="America/Denver",
        business_start_hour=2,
        business_end_hour=3,
        business_days=frozenset(range(7)),
    )
    for hour, minute in ((8, 0), (8, 59), (9, 0), (9, 30)):
        assert not within_business_window(_utc(2026, 3, 8, hour, minute), cfg)
    assert within_business_window(_utc(2026, 3, 9, 8, 30), cfg)  # the next day, 02:30 MDT


@needs_denver
def test_decide_holds_and_dispatches_around_the_dst_boundary() -> None:
    cfg = PolicyConfig(allowed_kinds=CFG.allowed_kinds, business_hours_only=True, business_timezone="America/Denver")
    assert _decide(_entry(), config=cfg, now=_utc(2026, 3, 9, 13, 59)).disposition is Disposition.HOLD
    assert _decide(_entry(), config=cfg, now=_utc(2026, 3, 9, 14, 0)).disposition is Disposition.DISPATCH


def test_the_default_timezone_is_utc_and_needs_no_database() -> None:
    assert PolicyConfig().business_timezone == "UTC"
    assert PolicyConfig(business_timezone="utc").business_timezone == "utc"  # case-insensitive
