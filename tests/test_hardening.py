"""Validation at the edges: config values, observation fields, ids, text, paths and the cycle log."""

from __future__ import annotations

from datetime import timedelta
import json
import logging
import math
from pathlib import Path
from typing import Any

import pytest
from _helpers import NOW, new_ledger, observe

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_DISPATCHED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    LedgerEntry,
    PolicyConfig,
    RemediationLedger,
    decide,
    fingerprint_hash,
)
from remediation_ledger.cycle_log import append_cycle, read_cycles, trim_cycles
from remediation_ledger.ledger import check_observation, coerce_session_id
from remediation_ledger.policy import Disposition, clean_text, is_allowed_kind, is_sensitive_surface

# ---------------------------------------------------------------------------
# PolicyConfig: every numeric field
# ---------------------------------------------------------------------------

FLOAT_FIELDS = [
    "cooldown_hours",
    "launch_retry_hours",
    "breaker_realert_hours",
    "stale_active_hours",
    "stale_escalated_days",
    "stale_detected_days",
]
INT_FIELDS = [
    "max_inflight",
    "max_attempts",
    "max_launch_failures",
    "min_occurrences",
    "mass_failure_threshold",
    "resolution_green_runs",
]


@pytest.mark.parametrize("name", FLOAT_FIELDS)
@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), 1e12])
def test_a_time_setting_must_be_finite_and_not_absurd(name: str, bad: float) -> None:
    with pytest.raises(ValueError, match=name):
        PolicyConfig(**{name: bad})


@pytest.mark.parametrize("name", FLOAT_FIELDS)
@pytest.mark.parametrize("bad", ["2", None, True, [1]])
def test_a_time_setting_must_be_a_number(name: str, bad: object) -> None:
    with pytest.raises(TypeError, match=name):
        PolicyConfig(**{name: bad})  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["cooldown_hours", "launch_retry_hours", "breaker_realert_hours"])
def test_waits_cannot_be_negative(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        PolicyConfig(**{name: -1.0})


@pytest.mark.parametrize("name", ["stale_active_hours", "stale_escalated_days", "stale_detected_days"])
def test_a_negative_reaper_threshold_just_means_disabled(name: str) -> None:
    assert getattr(PolicyConfig(**{name: -1.0}), name) == -1.0


def test_the_largest_accepted_wait_does_not_overflow_the_timestamp_maths(tmp_path: Path) -> None:
    cfg = PolicyConfig(cooldown_hours=24.0 * 365 * 10)  # ten years: the limit
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="s", cooldown_hours=cfg.cooldown_hours, now=NOW)  # no OverflowError
    led.save()


@pytest.mark.parametrize("name", INT_FIELDS)
@pytest.mark.parametrize("bad", [1.5, "3", None, True])
def test_a_count_setting_must_be_an_int(name: str, bad: object) -> None:
    with pytest.raises(TypeError, match=name):
        PolicyConfig(**{name: bad})  # type: ignore[arg-type]


@pytest.mark.parametrize("name", INT_FIELDS)
def test_a_count_setting_cannot_be_negative(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        PolicyConfig(**{name: -1})


@pytest.mark.parametrize("kwargs", [{"business_start_hour": 8.5}, {"business_end_hour": 17.5}, {"business_start_hour": True}])
def test_business_hours_must_be_ints(kwargs: dict[str, object]) -> None:
    with pytest.raises(TypeError):
        PolicyConfig(**kwargs)  # type: ignore[arg-type]


def test_business_days_reject_booleans() -> None:
    with pytest.raises(ValueError, match="business_days"):
        PolicyConfig(business_days=frozenset({True}))


def test_the_timezone_is_only_checked_when_the_window_is_on() -> None:
    PolicyConfig(business_timezone="Not/AZone")  # unused, so it cannot hurt a machine without a tz database
    with pytest.raises(ValueError, match="unknown timezone"):
        PolicyConfig(business_hours_only=True, business_timezone="Not/AZone")
    with pytest.raises(TypeError):
        PolicyConfig(business_timezone=5)  # type: ignore[arg-type]


def test_allowed_kinds_must_be_non_empty_strings() -> None:
    with pytest.raises(ValueError, match="allowed_kinds"):
        PolicyConfig(allowed_kinds=frozenset({""}))
    with pytest.raises(TypeError, match="allowed_kinds"):
        PolicyConfig(allowed_kinds=frozenset({1}))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="sensitive_surfaces"):
        PolicyConfig(sensitive_surfaces=frozenset({None}))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# The allow-list leaf rule (documented, and a reason to build kind from trusted names)
# ---------------------------------------------------------------------------


def test_allowed_kinds_match_the_whole_string_or_the_last_dotted_segment() -> None:
    allowed = frozenset({"TimeoutError"})
    assert is_allowed_kind("TimeoutError", allowed)
    assert is_allowed_kind("socket.TimeoutError", allowed)
    assert is_allowed_kind("evil..TimeoutError", allowed)  # documented: shape, not provenance
    assert is_allowed_kind(".TimeoutError", allowed)
    assert not is_allowed_kind("TimeoutError.evil", allowed)
    assert not is_allowed_kind("TimeoutErrors", allowed)


# ---------------------------------------------------------------------------
# Surfaces and text
# ---------------------------------------------------------------------------


def test_sensitive_surfaces_fold_case_and_compatibility_forms() -> None:
    fullwidth = "".join(chr(0xFF00 + ord(c) - 0x20) for c in "auth")  # the fullwidth form of "auth"
    assert is_sensitive_surface(f"GET /{fullwidth}/me", frozenset({"auth"}))
    assert is_sensitive_surface("GET /AUTH/me", frozenset({"auth"}))
    assert is_sensitive_surface("GET /Stra" + chr(0xDF) + "e", frozenset({"STRASSE"}))  # ss and the sharp s fold together
    assert is_sensitive_surface("GET /AUTH/me", frozenset({fullwidth}))


def test_clean_text_replaces_unprintable_characters_and_cuts_long_text() -> None:
    zero_width_space = chr(0x200B)
    assert clean_text("a\nb\x1b[0m\x00c" + zero_width_space + "d") == "a b [0m c d"
    assert clean_text("x" * 500, 20) == "x" * 17 + "..."
    assert clean_text("short") == "short"


def test_decide_refuses_a_naive_now_even_for_a_muted_entry() -> None:
    muted = LedgerEntry("fp", "K", "S", STATUS_ESCALATED, NOW.isoformat(), NOW.isoformat())
    with pytest.raises(ValueError, match="timezone-aware"):
        decide(entry=muted, has_owner=True, config=PolicyConfig(), now=NOW.replace(tzinfo=None))


def test_a_cooldown_ending_at_exactly_now_is_over() -> None:
    entry = LedgerEntry("fp", "TimeoutError", "S", STATUS_DETECTED, NOW.isoformat(), NOW.isoformat(), owner="o")
    entry.cooldown_until = NOW.isoformat()
    cfg = PolicyConfig(allowed_kinds=frozenset({"TimeoutError"}))
    assert decide(entry=entry, has_owner=True, config=cfg, now=NOW).disposition is Disposition.DISPATCH
    assert decide(entry=entry, has_owner=True, config=cfg, now=NOW - timedelta(seconds=1)).disposition is Disposition.SKIP


# ---------------------------------------------------------------------------
# Observation fields and session ids
# ---------------------------------------------------------------------------


def _obs(**overrides: Any) -> tuple[str, str, str, str | None, int, dict[str, Any]]:
    params: dict[str, Any] = {
        "fingerprint": "fp", "kind": "K", "surface": "S", "owner": None, "count": 1, "detail": {}, "what": "test",
    }  # fmt: skip
    params.update(overrides)
    return check_observation(**params)


def test_check_observation_returns_a_blank_owner_as_none_and_a_copy_of_detail() -> None:
    source = {"a": 1}
    _, _, _, owner, _, detail = _obs(owner="   ", detail=source)
    assert owner is None and detail == source and detail is not source
    assert _obs(owner=" team ")[3] == " team "  # a real owner is passed through untouched


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"fingerprint": ""}, ValueError),
        ({"fingerprint": b"x"}, TypeError),
        ({"kind": None}, TypeError),
        ({"surface": 1}, TypeError),
        ({"owner": 1}, TypeError),
        ({"count": 1.0}, TypeError),
        ({"count": False}, TypeError),
        ({"count": -5}, ValueError),
        ({"detail": "x"}, TypeError),
    ],
)
def test_check_observation_refuses_bad_fields(overrides: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        _obs(**overrides)


def test_observe_treats_a_blank_owner_as_none(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    assert observe(led, owner="  ").owner is None
    assert observe(led, owner="team-b").owner == "team-b"  # a blank one never blocks a real one


@pytest.mark.parametrize("kwargs", [{"kind": None}, {"surface": 3}, {"owner": 9}, {"count": 2.0}, {"fingerprint": ""}])
def test_observe_refuses_bad_fields_and_changes_nothing(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    with pytest.raises((TypeError, ValueError)):
        observe(led, **kwargs)
    assert led.all_entries() == []


def test_coerce_session_id() -> None:
    assert coerce_session_id(None) is None
    assert coerce_session_id("job-1") == "job-1"
    assert coerce_session_id(1001) == "1001"
    assert coerce_session_id(True) == "True"

    class Hostile:
        def __str__(self) -> str:
            raise RuntimeError

    assert coerce_session_id(Hostile()) == "<unprintable Hostile>"


def test_mark_dispatched_converts_a_non_string_session_id(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id=77, now=NOW)  # type: ignore[arg-type]
    led.save()  # would raise if a non-string had been stored
    assert new_ledger(tmp_path / "ledger.json").get("fp1").session_id == "77"  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# begin / confirm / abort (the write-ahead halves)
# ---------------------------------------------------------------------------


def test_begin_dispatch_records_the_intent_and_returns_the_state_before(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_launch_failed("fp1", retry_hours=0.25, now=NOW)
    before = led.begin_dispatch("fp1", cooldown_hours=2.0, now=NOW)
    assert (before.status, before.attempts, before.launch_failures) == (STATUS_DETECTED, 0, 1)
    entry = led.get("fp1")
    assert entry is not None
    assert (entry.status, entry.attempts, entry.launch_failures, entry.session_id) == (STATUS_DISPATCHED, 1, 0, None)
    assert entry.cooldown_until == (NOW + timedelta(hours=2)).isoformat()
    assert entry.last_notified == NOW.isoformat()
    assert entry.is_active


def test_confirm_dispatch_makes_it_in_flight_with_the_session(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.begin_dispatch("fp1", now=NOW)
    led.confirm_dispatch("fp1", session_id="s-1")
    entry = led.get("fp1")
    assert entry is not None and (entry.status, entry.session_id, entry.attempts) == (STATUS_IN_FLIGHT, "s-1", 1)


def test_abort_dispatch_restores_the_previous_state_in_place(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    same_object = led.get("fp1")
    before = led.begin_dispatch("fp1", now=NOW)
    led.abort_dispatch(before)
    entry = led.get("fp1")
    assert entry is same_object  # callers holding the entry still see the live one
    assert entry is not None
    assert (entry.status, entry.attempts, entry.cooldown_until, entry.last_notified) == (STATUS_DETECTED, 0, None, None)


def test_an_entry_left_as_dispatched_survives_a_reload(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.begin_dispatch("fp1", now=NOW)
    led.save()
    assert new_ledger(path).get("fp1").status == STATUS_DISPATCHED  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Timestamps and file names
# ---------------------------------------------------------------------------


def test_a_stored_time_ending_in_z_is_read_the_same_on_every_python_version() -> None:
    entry = LedgerEntry("fp", "K", "S", STATUS_DETECTED, "", "", cooldown_until=(NOW + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert entry.in_cooldown(NOW)
    assert not entry.in_cooldown(NOW + timedelta(hours=2))


def test_a_ledger_file_name_too_long_to_quarantine_starts_empty_instead_of_raising(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / ("x" * 240 + ".json")
    path.write_text("{bad", encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger="remediation_ledger.ledger"):
        led = RemediationLedger(path, allow_temporary=True)
    assert led.all_entries() == []
    assert any("could NOT be quarantined" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# fingerprint_hash edges
# ---------------------------------------------------------------------------


def test_fingerprint_hash_refuses_no_parts_and_unencodable_text() -> None:
    with pytest.raises(ValueError, match="at least one"):
        fingerprint_hash()
    with pytest.raises(ValueError, match="UTF-8"):
        fingerprint_hash(chr(0xD800))  # a lone surrogate


# ---------------------------------------------------------------------------
# Cycle log: torn lines, path types, retention
# ---------------------------------------------------------------------------


def test_an_append_after_a_torn_last_line_starts_on_a_new_line(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    append_cycle(log, {"i": 1}, NOW, max_rows=500, max_days=30.0)
    log.write_bytes(log.read_bytes() + b'{"ts":"2026-07-06T12:15:00+00:00","i":2,"brea')  # killed mid-write
    append_cycle(log, {"i": 3}, NOW + timedelta(minutes=30), max_rows=500, max_days=30.0)
    assert [r["i"] for r in read_cycles(log)] == [1, 3]  # the new row was not swallowed by the torn one


def test_appends_to_a_clean_file_add_no_blank_lines(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    for i in range(3):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=500, max_days=30.0)
    assert "\n\n" not in log.read_text(encoding="utf-8")
    assert len(log.read_text(encoding="utf-8").splitlines()) == 3


@pytest.mark.parametrize("rows", [0, -1])
def test_a_row_limit_below_one_is_refused_not_read_as_unlimited(tmp_path: Path, rows: int) -> None:
    log = tmp_path / "cycles.jsonl"
    with pytest.raises(ValueError, match="max_rows"):
        append_cycle(log, {"i": 1}, NOW, max_rows=rows, max_days=30.0)
    with pytest.raises(ValueError, match="max_rows"):
        trim_cycles(log, NOW, max_rows=rows, max_days=30.0)
    assert not log.exists()


@pytest.mark.parametrize("days", [0, -1.0, math.nan, math.inf])
def test_an_age_limit_must_be_a_positive_finite_number(tmp_path: Path, days: float) -> None:
    with pytest.raises(ValueError, match="max_days"):
        append_cycle(tmp_path / "c.jsonl", {}, NOW, max_rows=5, max_days=days)


def test_cycle_log_functions_accept_strings(tmp_path: Path) -> None:
    log = str(tmp_path / "cycles.jsonl")
    assert append_cycle(log, {"i": 1}, NOW, max_rows=5, max_days=30.0) is True
    assert read_cycles(log) == [{"ts": NOW.isoformat(), "i": 1}]
    trim_cycles(log, NOW, max_rows=5, max_days=30.0)


def test_state_functions_accept_strings(tmp_path: Path) -> None:
    from remediation_ledger.cycle_log import read_state, write_state

    state_path = str(tmp_path / "state.json")
    write_state(state_path, {"a": 1})
    assert read_state(state_path) == {"a": 1}


def test_cycle_log_rows_hold_no_detail_but_do_hold_kind_and_surface(tmp_path: Path) -> None:
    from _helpers import signal
    from test_cycle import Rig

    rig = Rig(tmp_path)
    rig.run([signal(detail={"secret_note": "x"})])
    text = rig.cycles.read_text(encoding="utf-8")
    assert "secret_note" not in text  # documented: detail goes to the ledger only
    row = json.loads(text.splitlines()[0])
    assert row["outcomes"][0]["kind"] == "TimeoutError" and row["outcomes"][0]["surface"]
    assert "secret_note" in (tmp_path / "ledger.json").read_text(encoding="utf-8")

