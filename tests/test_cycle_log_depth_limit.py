"""The cycle log and the state file stop at 100 levels of nesting, on every Python version (no thread, no crash needed)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from remediation_ledger.cycle_log import read_cycles, read_state_checked, trim_cycles

OLD = '"ts": "2026-01-01T00:00:00+00:00"'
NEW = '"ts": "2026-05-31T00:00:00+00:00"'
WHEN = datetime(2026, 6, 1, tzinfo=timezone.utc)


def _row(ts: str, levels: int, name: str = "x") -> str:
    """A JSON object line that nests ``levels`` levels in all (the object itself is level 1)."""
    inner = levels - 1
    return "{" + ts + ', "name": "' + name + '", "d": ' + "[" * inner + "]" * inner + "}"


def test_read_cycles_keeps_a_line_of_100_levels_and_skips_one_of_101(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    lines = [_row(NEW, 100, "a"), _row(NEW, 101, "b"), _row(NEW, 150, "c"), _row(NEW, 2, "d")]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert [row["name"] for row in read_cycles(log)] == ["a", "d"]


def test_trim_cycles_trims_an_old_line_of_100_levels_and_keeps_an_old_one_of_101(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    log.write_text("\n".join([_row(OLD, 100), _row(OLD, 101), _row(NEW, 2)]) + "\n", encoding="utf-8")
    trim_cycles(log, WHEN, max_rows=10, max_days=30)
    assert log.read_text(encoding="utf-8") == _row(OLD, 101) + "\n" + _row(NEW, 2) + "\n"


def test_read_state_checked_accepts_100_levels_and_sets_aside_101(tmp_path: Path) -> None:
    ok = tmp_path / "ok.json"
    ok.write_text('{"a": ' + "[" * 99 + "]" * 99 + "}", encoding="utf-8")  # the object and 99 arrays: 100 levels
    deep = tmp_path / "deep.json"
    deep.write_text('{"a": ' + "[" * 100 + "]" * 100 + "}", encoding="utf-8")  # the object and 100 arrays: 101 levels
    state, problem = read_state_checked(ok)
    assert problem is None and "a" in state
    state, problem = read_state_checked(deep)
    assert state == {} and problem is not None and "corrupt" in problem
    assert not deep.exists() and (tmp_path / "deep.json.corrupt").exists()
