"""Cycle history (JSON Lines, bounded) and the atomic state file."""

from __future__ import annotations

from datetime import timedelta
import json
import logging
import os
from pathlib import Path
from typing import Any

import pytest
from _helpers import NOW

from remediation_ledger.cycle_log import (
    STATE_RECOVERY_KEY,
    append_cycle,
    read_cycles,
    read_state,
    read_state_checked,
    trim_cycles,
    write_state,
)

LOGGER_NAME = "remediation_ledger.cycle_log"


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# append_cycle
# ---------------------------------------------------------------------------


def test_append_creates_the_file_and_adds_a_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    assert append_cycle(path, {"shadow": True, "dispatched": 0}, NOW, max_rows=500, max_days=30.0) is True
    rows = _rows(path)
    assert len(rows) == 1
    assert rows[0]["shadow"] is True
    assert rows[0]["ts"] == NOW.isoformat()


def test_append_writes_one_compact_line_per_cycle(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    for i in range(3):
        append_cycle(path, {"i": i}, NOW + timedelta(minutes=i), max_rows=500, max_days=30.0)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert ", " not in lines[0] and ": " not in lines[0]  # compact separators


def test_append_never_raises_and_reports_failure(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    (tmp_path / "a_file").write_text("not a directory", encoding="utf-8")
    bad = tmp_path / "a_file" / "sub" / "cycles.jsonl"  # a parent that is a regular file cannot be made a directory
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        assert append_cycle(bad, {"ok": True}, NOW, max_rows=500, max_days=30.0) is False
    assert any("append failed" in r.getMessage() for r in caplog.records)


def test_append_creates_a_missing_directory(tmp_path: Path) -> None:
    path = tmp_path / "no_dir" / "sub" / "cycles.jsonl"
    assert append_cycle(path, {"ok": True}, NOW, max_rows=500, max_days=30.0) is True
    assert _rows(path)[0]["ok"] is True


def test_append_reports_failure_for_a_record_json_cannot_encode(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    assert append_cycle(path, {"bad": object()}, NOW, max_rows=500, max_days=30.0) is False
    assert not path.exists()


def test_append_trims_to_the_row_cap(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    for i in range(7):
        append_cycle(path, {"i": i}, NOW + timedelta(minutes=i), max_rows=3, max_days=30.0)
    assert [r["i"] for r in _rows(path)] == [4, 5, 6]  # the newest three


# ---------------------------------------------------------------------------
# trim_cycles
# ---------------------------------------------------------------------------


def test_trim_keeps_the_newest_rows(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for i in range(12):
            fh.write(json.dumps({"ts": (NOW - timedelta(minutes=12 - i)).isoformat(), "i": i}) + "\n")
    trim_cycles(path, NOW, max_rows=10, max_days=30.0)
    assert [r["i"] for r in _rows(path)] == list(range(2, 12))


def test_trim_drops_rows_older_than_the_age_limit(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(json.dumps({"ts": (NOW - timedelta(days=35 + i)).isoformat(), "old": True}) + "\n")
        fh.write(json.dumps({"ts": NOW.isoformat(), "old": False}) + "\n")
    trim_cycles(path, NOW, max_rows=500, max_days=30.0)
    assert [r["old"] for r in _rows(path)] == [False]


def test_trim_keeps_rows_it_cannot_date(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    old = (NOW - timedelta(days=99)).isoformat()
    lines = [
        json.dumps({"ts": old, "tag": "old"}),
        json.dumps({"tag": "no ts"}),
        json.dumps({"ts": "garbage", "tag": "bad ts"}),
        json.dumps({"ts": (NOW - timedelta(days=99)).replace(tzinfo=None).isoformat(), "tag": "naive ts"}),
        json.dumps([1, 2, 3]),  # valid JSON, not an object
        "not json at all",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    trim_cycles(path, NOW, max_rows=500, max_days=30.0)
    kept = path.read_text(encoding="utf-8").splitlines()
    assert len(kept) == 5  # only the dated, old row went
    assert '"tag": "old"' not in "\n".join(kept)  # rows are kept byte for byte, so the dated row is the one gone
    assert '"tag": "no ts"' in "\n".join(kept)


def test_trim_drops_blank_lines_when_it_rewrites(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    old = json.dumps({"ts": (NOW - timedelta(days=99)).isoformat()})
    path.write_text(f"{old}\n\n{json.dumps({'ts': NOW.isoformat(), 'k': 1})}\n\n", encoding="utf-8")
    trim_cycles(path, NOW, max_rows=10, max_days=30.0)
    assert [r["k"] for r in _rows(path)] == [1]
    assert "\n\n" not in path.read_text(encoding="utf-8")


def test_a_trim_that_fails_after_an_append_does_not_undo_the_append(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import remediation_ledger.cycle_log as module

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("trim exploded")

    monkeypatch.setattr(module, "trim_cycles", boom)
    path = tmp_path / "cycles.jsonl"
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        assert append_cycle(path, {"k": 1}, NOW, max_rows=1, max_days=1.0) is True
    assert _rows(path)[0]["k"] == 1
    assert any("trim after append failed" in r.getMessage() for r in caplog.records)


def test_trim_leaves_a_file_with_nothing_to_trim_untouched(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    path.write_text(json.dumps({"ts": NOW.isoformat()}) + "\n", encoding="utf-8")
    before = path.stat().st_mtime_ns
    trim_cycles(path, NOW, max_rows=10, max_days=30.0)
    assert path.stat().st_mtime_ns == before


def test_trim_of_a_missing_or_empty_file_is_a_no_op(tmp_path: Path) -> None:
    trim_cycles(tmp_path / "missing.jsonl", NOW, max_rows=1, max_days=1.0)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    trim_cycles(empty, NOW, max_rows=1, max_days=1.0)
    assert empty.read_text(encoding="utf-8") == ""


def test_trim_rewrites_atomically_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    for i in range(6):
        append_cycle(path, {"i": i}, NOW + timedelta(minutes=i), max_rows=2, max_days=30.0)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cycles.jsonl"]


def test_a_failed_trim_rewrite_keeps_the_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "cycles.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(json.dumps({"ts": NOW.isoformat(), "i": i}) + "\n")
    before = path.read_text(encoding="utf-8")

    def fail(src: object, dst: object) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(os, "replace", fail)
    trim_cycles(path, NOW, max_rows=2, max_days=30.0)  # must not raise
    monkeypatch.undo()
    assert path.read_text(encoding="utf-8") == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cycles.jsonl"]


# ---------------------------------------------------------------------------
# read_cycles
# ---------------------------------------------------------------------------


def test_read_cycles_skips_damaged_rows(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    path.write_text('{"a": 1}\nnot json\n\n[1]\n{"a": 2}\n', encoding="utf-8")
    assert read_cycles(path) == [{"a": 1}, {"a": 2}]


def test_read_cycles_of_a_missing_file_is_empty(tmp_path: Path) -> None:
    assert read_cycles(tmp_path / "missing.jsonl") == []


# ---------------------------------------------------------------------------
# State file
# ---------------------------------------------------------------------------


def test_state_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    state: dict[str, Any] = {"last_run": 1234567890.0, "shadow": True, "dispatched": 2}
    write_state(path, state)
    assert read_state(path) == state


def test_a_missing_state_file_is_a_clean_first_run(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    assert read_state_checked(path) == ({}, None)
    assert read_state(path) == {}
    write_state(path, {"a": 1})
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 1}  # no recovery marker
    assert not path.with_name("state.json.corrupt").exists()


def test_write_state_creates_parent_directories(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "deep" / "state.json"
    write_state(path, {"ok": True})
    assert read_state(path) == {"ok": True}


def test_write_state_leaves_no_temporary_file(tmp_path: Path) -> None:
    write_state(tmp_path / "state.json", {"a": 1})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["state.json"]


def test_a_failed_state_swap_keeps_the_old_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    write_state(path, {"v": 1})

    def fail(src: object, dst: object) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        write_state(path, {"v": 2})
    monkeypatch.undo()
    assert read_state(path) == {"v": 1}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["state.json"]


@pytest.mark.parametrize("payload", ["{bad json", "", "[1, 2, 3]", '"just a string"', "null"])
def test_a_corrupt_state_file_is_quarantined_and_the_reset_is_recorded_once(
    tmp_path: Path, payload: str, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "state.json"
    path.write_text(payload, encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger=LOGGER_NAME):
        assert read_state(path) == {}
    assert any("previous state reset" in r.getMessage() for r in caplog.records)
    corrupt = tmp_path / "state.json.corrupt"
    assert corrupt.read_text(encoding="utf-8") == payload  # evidence kept
    assert not path.exists()

    write_state(path, {"last_run": 1.0})  # the persist step that follows a read
    written = json.loads(path.read_text(encoding="utf-8"))
    assert written["last_run"] == 1.0
    assert "quarantined as .corrupt" in written[STATE_RECOVERY_KEY]
    assert corrupt.read_text(encoding="utf-8") == payload

    write_state(path, {"last_run": 2.0})
    assert STATE_RECOVERY_KEY not in json.loads(path.read_text(encoding="utf-8"))  # one-shot


def test_the_recovery_marker_survives_a_failed_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    path.write_text("{bad", encoding="utf-8")
    read_state(path)

    def fail(src: object, dst: object) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        write_state(path, {"a": 1})
    monkeypatch.undo()
    write_state(path, {"a": 1})
    assert STATE_RECOVERY_KEY in json.loads(path.read_text(encoding="utf-8"))


def test_read_state_checked_can_leave_a_bad_file_in_place(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{bad", encoding="utf-8")
    state, problem = read_state_checked(path, quarantine=False)
    assert state == {}
    assert problem is not None and "left in place" in problem
    assert path.read_text(encoding="utf-8") == "{bad"
    assert not path.with_name("state.json.corrupt").exists()


def test_a_corrupt_state_file_that_cannot_be_moved_is_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "state.json"
    path.write_text("{bad", encoding="utf-8")

    def refuse(src: object, dst: object) -> None:
        raise PermissionError("no")

    monkeypatch.setattr(os, "replace", refuse)
    state, problem = read_state_checked(path)
    assert state == {}
    assert problem is not None and "could not be quarantined" in problem
    assert path.read_text(encoding="utf-8") == "{bad"


def test_an_unreadable_state_path_is_reported_and_not_quarantined(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.mkdir()  # a directory where the file should be: OSError, not FileNotFoundError
    state, problem = read_state_checked(path)
    assert state == {}
    assert problem is not None and "unreadable" in problem


def test_a_state_file_that_is_not_utf8_is_set_aside_instead_of_raising(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    payload = b'{"a": "\xff\xfe"}'  # a stray non-UTF-8 byte pair, as a damaged sector might leave
    path.write_bytes(payload)
    state, problem = read_state_checked(path)
    assert state == {}
    assert problem is not None and "quarantined as .corrupt" in problem
    assert not path.exists() and path.with_name("state.json.corrupt").read_bytes() == payload  # evidence kept
    assert read_state(path) == {}  # the file is gone: a clean first run


def test_a_state_file_that_is_not_utf8_is_left_in_place_when_asked(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(b'{"a": "\xff"}')
    state, problem = read_state_checked(path, quarantine=False)
    assert state == {}
    assert problem is not None and "left in place" in problem
    assert path.read_bytes() == b'{"a": "\xff"}' and not path.with_name("state.json.corrupt").exists()


def test_read_state_of_a_file_that_is_not_utf8_never_raises(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(b"\xff\xff")
    assert read_state(path) == {}
    assert path.with_name("state.json.corrupt").exists()


def test_trim_decodes_a_row_as_json_loads_does_so_an_encoded_lone_surrogate_does_not_keep_an_old_row(tmp_path: Path) -> None:
    path = tmp_path / "cycles.jsonl"
    old = (NOW - timedelta(days=99)).isoformat()
    # ED A0 80 is the UTF-8 encoding of a lone surrogate: json.loads(bytes) accepts it, and so must the scan before it
    old_row = b'{"ts": "' + old.encode() + b'", "tag": "\xed\xa0\x80"}\n'
    path.write_bytes(old_row + json.dumps({"ts": NOW.isoformat()}).encode() + b"\n")
    trim_cycles(path, NOW, max_rows=500, max_days=30.0)
    assert [r["ts"] for r in _rows(path)] == [NOW.isoformat()]  # the old row is trimmed, as before 0.1.2
