"""Ledger state machine, persistence, corrupt-file quarantine, atomic save, durable-path guard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import tempfile

import pytest
from _helpers import NOW, new_ledger, observe

from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_DISPATCHED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    STATUS_MUTED,
    STATUS_RESOLVED,
    LedgerEntry,
    RemediationLedger,
    TemporaryPathError,
)
from remediation_ledger.ledger import EntryNotSavableError

LOGGER_NAME = "remediation_ledger.ledger"


def _entry(status: str = STATUS_DETECTED, **kw: object) -> LedgerEntry:
    base: dict[str, object] = {
        "fingerprint": "fp",
        "kind": "TimeoutError",
        "surface": "orders-api GET /orders",
        "status": status,
        "first_seen": NOW.isoformat(),
        "last_seen": NOW.isoformat(),
    }
    base.update(kw)
    return LedgerEntry(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# LedgerEntry helpers
# ---------------------------------------------------------------------------


def test_is_active_only_for_dispatched_and_in_flight() -> None:
    assert not _entry(STATUS_DETECTED).is_active
    assert _entry(STATUS_DISPATCHED).is_active
    assert _entry(STATUS_IN_FLIGHT).is_active
    assert not _entry(STATUS_RESOLVED).is_active
    assert not _entry(STATUS_ESCALATED).is_active
    assert not _entry(STATUS_MUTED).is_active


def test_is_muted_only_for_escalated_and_muted() -> None:
    assert not _entry(STATUS_DETECTED).is_muted
    assert not _entry(STATUS_IN_FLIGHT).is_muted
    assert not _entry(STATUS_RESOLVED).is_muted
    assert _entry(STATUS_ESCALATED).is_muted
    assert _entry(STATUS_MUTED).is_muted


def test_in_cooldown_future_expired_and_absent() -> None:
    assert _entry(cooldown_until=(NOW + timedelta(hours=1)).isoformat()).in_cooldown(NOW)
    assert not _entry(cooldown_until=(NOW - timedelta(hours=1)).isoformat()).in_cooldown(NOW)
    assert not _entry().in_cooldown(NOW)


def test_in_cooldown_unparseable_value_means_no_cooldown() -> None:
    assert not _entry(cooldown_until="not a date").in_cooldown(NOW)


def test_in_cooldown_reads_an_offsetless_stored_time_as_utc() -> None:
    naive_future = (NOW + timedelta(hours=1)).replace(tzinfo=None).isoformat()
    assert _entry(cooldown_until=naive_future).in_cooldown(NOW)  # no TypeError comparing naive and aware


def test_in_cooldown_needs_an_aware_now() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        _entry().in_cooldown(NOW.replace(tzinfo=None))


# ---------------------------------------------------------------------------
# observe
# ---------------------------------------------------------------------------


def test_observe_creates_a_detected_entry(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    entry = observe(led)
    assert entry.status == STATUS_DETECTED
    assert entry.occurrences == 3
    assert entry.owner == "team-a"
    assert entry.kind == "TimeoutError"
    assert entry.surface == "orders-api GET /orders"
    assert entry.first_seen == entry.last_seen == NOW.isoformat()
    assert entry.attempts == 0


def test_the_clock_defaults_to_the_current_utc_time(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    entry = led.observe(fingerprint="fp1", kind="K", surface="S")
    seen = datetime.fromisoformat(entry.last_seen)
    assert seen.utcoffset() == timedelta(0)
    assert abs((datetime.now(timezone.utc) - seen).total_seconds()) < 60


def test_observe_accumulates_occurrences_across_reload(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    reloaded = new_ledger(path)
    observe(reloaded, now=NOW + timedelta(minutes=15))
    entry = reloaded.get("fp1")
    assert entry is not None
    assert entry.occurrences == 6
    assert entry.first_seen == NOW.isoformat()
    assert entry.last_seen == (NOW + timedelta(minutes=15)).isoformat()


def test_observe_resets_the_green_streak(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    led.record_green_run("fp1", threshold=2, now=NOW)
    assert led.get("fp1").green_runs == 1  # type: ignore[union-attr]
    observe(led)
    assert led.get("fp1").green_runs == 0  # type: ignore[union-attr]


def test_observe_fills_a_missing_owner_but_never_replaces_one(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, owner=None)
    assert led.get("fp1").owner is None  # type: ignore[union-attr]
    observe(led, owner="team-a")
    assert led.get("fp1").owner == "team-a"  # type: ignore[union-attr]
    observe(led, owner="team-b")
    assert led.get("fp1").owner == "team-a"  # type: ignore[union-attr]


def test_observe_replaces_detail_it_does_not_merge_it(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, detail={"a": 1})
    observe(led, detail={"b": 2})
    assert led.get("fp1").detail == {"b": 2}  # type: ignore[union-attr]  # the latest observation's detail
    observe(led)  # an observation without detail leaves what is stored
    assert led.get("fp1").detail == {"b": 2}  # type: ignore[union-attr]


def test_observe_copies_detail_instead_of_aliasing_it(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    source = {"a": 1}
    observe(led, detail=source)
    source["a"] = 2
    assert led.get("fp1").detail == {"a": 1}  # type: ignore[union-attr]


def test_observe_rejects_a_negative_count_and_a_naive_now(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    with pytest.raises(ValueError, match="count"):
        observe(led, count=-1)
    with pytest.raises(ValueError, match="timezone-aware"):
        observe(led, now=NOW.replace(tzinfo=None))
    assert led.all_entries() == []


def test_a_muted_or_escalated_entry_stays_that_way_when_seen_again(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_escalated("fp1", now=NOW)
    observe(led)
    assert led.get("fp1").status == STATUS_ESCALATED  # type: ignore[union-attr]
    led.get("fp1").status = STATUS_MUTED  # type: ignore[union-attr]
    observe(led)
    assert led.get("fp1").status == STATUS_MUTED  # type: ignore[union-attr]


def test_resolved_entry_seen_again_reopens_keeping_attempts_and_cooldown(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="s", cooldown_hours=2.0, now=NOW)
    led.record_green_run("fp1", threshold=1, now=NOW)
    assert led.get("fp1").status == STATUS_RESOLVED  # type: ignore[union-attr]
    led.mark_shadow("fp1", now=NOW)  # pretend a notification went out
    observe(led, now=NOW + timedelta(minutes=30))  # regression
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_DETECTED
    assert entry.resolved_at is None
    assert entry.last_notified is None  # a regression notifies once more
    assert entry.shadow is False
    assert entry.attempts == 1  # the ladder is not reset
    assert entry.in_cooldown(NOW + timedelta(minutes=30))  # and the cooldown still applies


# ---------------------------------------------------------------------------
# dispatch, escalate, shadow, green runs, manual resolve
# ---------------------------------------------------------------------------


def test_mark_dispatched_counts_an_attempt_and_starts_a_cooldown(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="sid-1", cooldown_hours=6.0, now=NOW)
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_IN_FLIGHT
    assert entry.attempts == 1
    assert entry.session_id == "sid-1"
    assert entry.last_notified == NOW.isoformat()
    assert entry.in_cooldown(NOW + timedelta(hours=5))
    assert not entry.in_cooldown(NOW + timedelta(hours=7))
    led.mark_dispatched("fp1", session_id="sid-2", cooldown_hours=6.0, now=NOW)
    assert led.get("fp1").attempts == 2  # type: ignore[union-attr]


def test_mark_launch_failed_counts_the_failure_and_starts_a_short_back_off_only(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_launch_failed("fp1", retry_hours=0.25, now=NOW)
    entry = led.get("fp1")
    assert entry is not None
    assert entry.launch_failures == 1
    assert (entry.status, entry.attempts, entry.session_id) == (STATUS_DETECTED, 0, None)  # nothing else moved
    assert not entry.is_active
    assert entry.cooldown_until == (NOW + timedelta(minutes=15)).isoformat()
    assert entry.in_cooldown(NOW + timedelta(minutes=14)) and not entry.in_cooldown(NOW + timedelta(minutes=16))
    led.mark_launch_failed("fp1", retry_hours=0.25, now=NOW)
    assert led.get("fp1").launch_failures == 2  # type: ignore[union-attr]
    with pytest.raises(KeyError):
        led.mark_launch_failed("nope", retry_hours=0.25, now=NOW)


def test_a_successful_dispatch_resets_launch_failures(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_launch_failed("fp1", retry_hours=0.25, now=NOW)
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    assert led.get("fp1").launch_failures == 0  # type: ignore[union-attr]


def test_every_way_into_resolved_resets_launch_failures(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    for fp in ("manual", "quiet", "escalated"):
        observe(led, fp)
        led.mark_launch_failed(fp, retry_hours=0.25, now=NOW)
    led.resolve_fingerprint("manual", now=NOW)
    led.reap_stale_detected(quiet_days=1.0, present_fingerprints={"manual", "escalated"}, now=NOW + timedelta(days=5))
    led.mark_escalated("escalated", now=NOW)
    led.reap_stale_escalated(stale_days=1.0, recovered_fingerprints={"escalated"}, now=NOW + timedelta(days=5))
    for fp in ("manual", "quiet", "escalated"):
        entry = led.get(fp)
        assert entry is not None and entry.status == STATUS_RESOLVED and entry.launch_failures == 0


def test_launch_failures_round_trips_and_defaults_to_zero_in_an_older_file(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.mark_launch_failed("fp1", retry_hours=0.25, now=NOW)
    led.save()
    assert new_ledger(path).get("fp1").launch_failures == 1  # type: ignore[union-attr]
    path.write_text(json.dumps({"fp1": {"status": "detected", "attempts": 1}}), encoding="utf-8")
    assert new_ledger(path).get("fp1").launch_failures == 0  # type: ignore[union-attr]


def test_a_non_integer_launch_failures_quarantines_the_file(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"fp1": {"status": "detected", "launch_failures": "two"}}), encoding="utf-8")
    assert new_ledger(path).all_entries() == []
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


def test_count_active_and_active_fingerprints(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "fp1")
    observe(led, "fp2")
    assert led.count_active() == 0
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    assert led.count_active() == 1
    assert led.active_fingerprints() == ["fp1"]


def test_mark_escalated_mutes_the_entry(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_escalated("fp1", now=NOW)
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_ESCALATED
    assert entry.is_muted
    assert entry.resolved_at is None


def test_mark_shadow_records_the_one_notification(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_shadow("fp1", now=NOW)
    entry = led.get("fp1")
    assert entry is not None
    assert entry.shadow is True
    assert entry.last_notified == NOW.isoformat()
    assert entry.status == STATUS_DETECTED  # shadow never leaves "detected"


@pytest.mark.parametrize("method", ["mark_shadow", "mark_escalated"])
def test_marking_an_unknown_fingerprint_raises_key_error(tmp_path: Path, method: str) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    with pytest.raises(KeyError):
        getattr(led, method)("nope", now=NOW)
    with pytest.raises(KeyError):
        led.mark_dispatched("nope", session_id="s", now=NOW)


def test_resolution_needs_k_consecutive_green_runs(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    assert led.record_green_run("fp1", threshold=2, now=NOW) is False
    assert led.get("fp1").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]
    assert led.record_green_run("fp1", threshold=2, now=NOW) is True
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_RESOLVED
    assert entry.resolved_at == NOW.isoformat()
    assert entry.session_id is None
    assert entry.attempts == 1  # kept


def test_a_sighting_between_green_runs_restarts_the_count(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="s", now=NOW)
    assert led.record_green_run("fp1", threshold=2, now=NOW) is False
    observe(led)  # it fired again: the streak is broken
    assert led.record_green_run("fp1", threshold=2, now=NOW) is False
    assert led.record_green_run("fp1", threshold=2, now=NOW) is True


def test_green_runs_do_not_advance_an_entry_that_is_not_active(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)  # detected
    assert led.record_green_run("fp1", threshold=1, now=NOW) is False
    assert led.get("fp1").status == STATUS_DETECTED  # type: ignore[union-attr]
    assert led.record_green_run("unknown", threshold=1, now=NOW) is False


def test_resolve_fingerprint_closes_a_detected_entry(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    assert led.resolve_fingerprint("fp1", now=NOW) is True
    entry = led.get("fp1")
    assert entry is not None
    assert entry.status == STATUS_RESOLVED
    assert entry.resolved_at == NOW.isoformat()
    assert entry.session_id is None


def test_resolve_fingerprint_unknown_returns_false(tmp_path: Path) -> None:
    assert new_ledger(tmp_path / "ledger.json").resolve_fingerprint("nope", now=NOW) is False


def test_resolve_fingerprint_refuses_a_live_session_unless_forced(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.mark_dispatched("fp1", session_id="live", now=NOW)
    assert led.resolve_fingerprint("fp1", now=NOW) is False
    assert led.get("fp1").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]
    assert led.resolve_fingerprint("fp1", now=NOW, allow_active=True) is True
    assert led.get("fp1").status == STATUS_RESOLVED  # type: ignore[union-attr]
    assert led.get("fp1").attempts == 1  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def test_round_trip_preserves_every_field(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led, detail={"note": "x", "nested": {"n": [1, 2]}})
    led.mark_dispatched("fp1", session_id="sid", cooldown_hours=3.0, now=NOW)
    led.save()
    before = led.get("fp1")
    after = new_ledger(path).get("fp1")
    assert after == before
    assert after is not None and after.detail == {"note": "x", "nested": {"n": [1, 2]}}


def test_the_file_is_sorted_json_keyed_by_fingerprint(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led, "b")
    observe(led, "a")
    led.save()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert list(data) == ["a", "b"]
    assert set(data["a"]) >= {"kind", "surface", "owner", "status", "detail", "attempts"}
    assert "service" not in data["a"] and "manager" not in data["a"]  # only the generic field names


def test_load_tolerates_missing_fields_and_ignores_unknown_ones(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"fp": {"status": "escalated", "attempts": 2, "extra": "ignored"}}), encoding="utf-8")
    led = new_ledger(path)
    entry = led.get("fp")
    assert entry is not None
    assert entry.status == STATUS_ESCALATED
    assert entry.attempts == 2
    assert entry.kind == "" and entry.owner is None and entry.detail == {}
    assert list(path.parent.glob("*.corrupt-*")) == []


def test_load_reads_only_the_field_names_it_writes(tmp_path: Path) -> None:
    # Keys it does not know (here, names another format might use) are ignored, not mapped.
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"fp": {"status": "detected", "service": "svc", "manager": "m"}}), encoding="utf-8")
    entry = new_ledger(path).get("fp")
    assert entry is not None
    assert entry.surface == "" and entry.owner is None


def test_a_missing_file_is_an_empty_ledger_without_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        led = new_ledger(tmp_path / "ledger.json")
    assert led.all_entries() == []
    assert list(tmp_path.glob("*.corrupt-*")) == []
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_get_returns_none_for_an_untracked_fingerprint(tmp_path: Path) -> None:
    assert new_ledger(tmp_path / "ledger.json").get("nope") is None


def test_all_entries_is_a_snapshot_list(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "a")
    snapshot = led.all_entries()
    observe(led, "b")
    assert [e.fingerprint for e in snapshot] == ["a"]
    assert [e.fingerprint for e in led.all_entries()] == ["a", "b"]


# ---------------------------------------------------------------------------
# Corrupt-file quarantine
# ---------------------------------------------------------------------------


def _quarantined(directory: Path) -> list[Path]:
    return sorted(directory.glob("ledger.json.corrupt-*"))


def test_corrupt_json_is_moved_aside_and_the_next_save_does_not_clobber_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("{not valid json}", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        led = new_ledger(path)
    assert led.all_entries() == []
    moved = _quarantined(tmp_path)
    assert len(moved) == 1
    assert moved[0].read_text(encoding="utf-8") == "{not valid json}"  # evidence kept
    assert not path.exists()  # the path is free for a fresh ledger
    assert any(r.levelno == logging.WARNING and str(moved[0]) in r.getMessage() for r in caplog.records)

    observe(led)
    led.save()
    assert moved[0].read_text(encoding="utf-8") == "{not valid json}"
    assert new_ledger(path).get("fp1") is not None
    assert len(_quarantined(tmp_path)) == 1  # a healthy reload quarantines nothing more


@pytest.mark.parametrize("body", [b"[1, 2, 3]", b'"a string"', b"42", b"null", b"\xff\xfe\x00 not utf8", b""])
def test_a_root_that_is_not_an_object_or_not_text_is_quarantined(tmp_path: Path, body: bytes) -> None:
    path = tmp_path / "ledger.json"
    path.write_bytes(body)
    led = new_ledger(path)
    assert led.all_entries() == []
    moved = _quarantined(tmp_path)
    assert len(moved) == 1
    assert moved[0].read_bytes() == body


def test_deeply_nested_json_is_quarantined_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("[" * 100000, encoding="utf-8")
    assert new_ledger(path).all_entries() == []
    assert len(_quarantined(tmp_path)) == 1


@pytest.mark.parametrize(
    "row",
    [
        "not an object",
        {"status": "frozen"},  # unknown status: it would read as "not active, not muted" and be re-dispatched
        {"status": 5},
        {"occurrences": "many"},
        {"occurrences": True},
        {"attempts": 1.5},
        {"kind": 3},
        {"owner": 3},
        {"shadow": "yes"},
        {"detail": [1]},
    ],
)
def test_a_row_that_cannot_be_understood_quarantines_the_whole_file(tmp_path: Path, row: object) -> None:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"good": {"status": "detected"}, "bad": row}), encoding="utf-8")
    led = new_ledger(path)
    assert led.all_entries() == []  # not half-trusted
    assert len(_quarantined(tmp_path)) == 1


def test_two_corruptions_in_the_same_second_keep_both(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("{first", encoding="utf-8")
    new_ledger(path)
    path.write_text("{second", encoding="utf-8")
    new_ledger(path)
    bodies = sorted(p.read_text(encoding="utf-8") for p in _quarantined(tmp_path))
    assert bodies == ["{first", "{second"]


def test_a_valid_ledger_keeps_its_escalated_flag_and_is_not_quarantined(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.mark_escalated("fp1", now=NOW)
    led.save()
    again = new_ledger(path).get("fp1")
    assert again is not None and again.status == STATUS_ESCALATED
    assert _quarantined(tmp_path) == []


def test_if_the_quarantine_rename_fails_it_is_logged_loudly_and_the_ledger_starts_empty(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("{bad", encoding="utf-8")

    def refuse(src: object, dst: object) -> None:
        raise PermissionError("no")

    monkeypatch.setattr(os, "replace", refuse)
    with caplog.at_level(logging.ERROR, logger=LOGGER_NAME):
        led = new_ledger(path)
    assert led.all_entries() == []
    assert any(r.levelno == logging.ERROR and "could NOT be quarantined" in r.getMessage() for r in caplog.records)
    assert path.read_text(encoding="utf-8") == "{bad"  # nothing was lost by the failed move


# ---------------------------------------------------------------------------
# Atomic save
# ---------------------------------------------------------------------------


def test_save_leaves_no_temporary_file(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    assert path.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ledger.json"]


def test_save_creates_missing_parent_directories(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    assert path.exists()


def test_save_writes_a_sibling_file_and_swaps_it_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    calls: list[tuple[Path, Path, str]] = []
    real_replace = os.replace

    def spy(src: str | Path, dst: str | Path) -> None:
        calls.append((Path(src), Path(dst), Path(src).read_text(encoding="utf-8")))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    led.save()
    assert len(calls) == 1
    src, dst, content_at_swap = calls[0]
    assert dst == path
    assert src.parent == path.parent and src != path  # same directory, so the swap is atomic
    assert json.loads(content_at_swap)["fp1"]["status"] == STATUS_DETECTED  # complete before it is swapped in


def test_save_flushes_the_temporary_file_to_disk_before_the_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    order: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync_spy(fd: int) -> None:
        order.append("fsync")
        real_fsync(fd)

    def replace_spy(src: str | Path, dst: str | Path) -> None:
        order.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync_spy)
    monkeypatch.setattr(os, "replace", replace_spy)
    led.save()
    assert order == ["fsync", "replace"]


def test_a_failed_swap_leaves_the_old_file_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    old_text = path.read_text(encoding="utf-8")
    observe(led, "fp2")

    def fail(src: object, dst: object) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk went away"):
        led.save()
    monkeypatch.undo()
    assert path.read_text(encoding="utf-8") == old_text
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ledger.json"]


def test_unserialisable_detail_is_refused_by_observe_and_changes_nothing(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    before = led.get("fp1").occurrences  # type: ignore[union-attr]
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        observe(led, detail={"bad": object()})
    assert led.get("fp1").occurrences == before and led.get("fp1").detail == {}  # type: ignore[union-attr]
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        observe(led, "brand_new", detail={"bad": {1, 2}})
    assert led.get("brand_new") is None


def test_save_refuses_unserialisable_detail_added_behind_the_ledgers_back(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    old_text = path.read_text(encoding="utf-8")
    led.get("fp1").detail["bad"] = object()  # type: ignore[union-attr]
    with pytest.raises(EntryNotSavableError, match="entry fp1 cannot be saved") as excinfo:
        led.save()
    assert excinfo.value.fingerprint == "fp1"
    assert "object" not in str(excinfo.value)  # names the entry and the kind of problem, not its content
    assert path.read_text(encoding="utf-8") == old_text
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ledger.json"]
    circular: dict[str, object] = {}
    circular["me"] = circular
    led.get("fp1").detail = circular  # type: ignore[union-attr]
    with pytest.raises(EntryNotSavableError):  # copying or encoding a circular dict
        led.save()
    assert path.read_text(encoding="utf-8") == old_text


def test_save_never_writes_a_ledger_that_would_not_load_back(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    old_text = path.read_text(encoding="utf-8")
    entry = led.get("fp1")
    assert entry is not None
    for field_name, bad in (("session_id", 1234), ("attempts", "2"), ("status", "frozen"), ("owner", 7)):
        good = getattr(entry, field_name)
        setattr(entry, field_name, bad)
        with pytest.raises(ValueError):
            led.save()
        assert path.read_text(encoding="utf-8") == old_text  # the good file is untouched
        setattr(entry, field_name, good)
    led.save()  # restored: saves fine


# ---------------------------------------------------------------------------
# Durable-path guard
# ---------------------------------------------------------------------------


def test_a_path_in_the_system_temp_directory_is_refused_with_the_reason(tmp_path: Path) -> None:
    target = Path(tempfile.gettempdir()) / "remediation_ledger_guard_probe" / "ledger.json"
    with pytest.raises(TemporaryPathError) as excinfo:
        RemediationLedger(target)
    message = str(excinfo.value)
    assert "relaunch storm" in message
    assert "allow_temporary=True" in message
    assert not target.parent.exists()  # refused before touching the disk


def test_the_refusal_is_a_value_error() -> None:
    assert issubclass(TemporaryPathError, ValueError)


def test_allow_temporary_lets_a_temp_path_through(tmp_path: Path) -> None:
    led = RemediationLedger(Path(tempfile.gettempdir()) / "remediation_ledger_probe_ok" / "ledger.json", allow_temporary=True)
    assert led.all_entries() == []  # constructed; nothing was written


def test_a_path_outside_the_temp_directory_is_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sys_tmp = tmp_path / "sys_tmp"
    monkeypatch.setattr(tempfile, "tempdir", str(sys_tmp))
    assert tempfile.gettempdir() == str(sys_tmp)
    led = RemediationLedger(tmp_path / "durable" / "ledger.json")  # no flag needed
    observe(led)
    led.save()
    assert (tmp_path / "durable" / "ledger.json").exists()
    with pytest.raises(TemporaryPathError):
        RemediationLedger(sys_tmp / "nested" / "ledger.json")


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_symlink_into_the_temp_directory_is_resolved_and_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sys_tmp = tmp_path / "sys_tmp"
    sys_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(sys_tmp))
    link = tmp_path / "looks_durable"
    link.symlink_to(sys_tmp, target_is_directory=True)
    with pytest.raises(TemporaryPathError):
        RemediationLedger(link / "ledger.json")


def test_a_string_path_is_accepted(tmp_path: Path) -> None:
    led = RemediationLedger(str(tmp_path / "ledger.json"), allow_temporary=True)
    assert led.path == tmp_path / "ledger.json"


def test_an_entry_keeps_the_kind_surface_and_owner_of_its_first_sighting(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, kind="TimeoutError", surface="first surface", owner=None)
    observe(led, kind="KeyError", surface="second surface", owner="late-owner", now=NOW + timedelta(minutes=5))
    observe(led, kind="ValueError", surface="third surface", owner="another-owner", now=NOW + timedelta(minutes=10))
    entry = led.get("fp1")
    assert entry is not None
    assert (entry.kind, entry.surface) == ("TimeoutError", "first surface")  # what the policy reads, never changed
    assert entry.owner == "late-owner"  # filled in once, by the first observation that has one
    assert entry.occurrences == 9 and entry.last_seen == (NOW + timedelta(minutes=10)).isoformat()
