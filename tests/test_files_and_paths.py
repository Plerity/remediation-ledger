"""File permissions survive a save, the cycle log path is checked at its edges, and a stuck slot is visible."""

from __future__ import annotations

from datetime import timedelta
import errno
import json
import os
from pathlib import Path
import stat

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, new_ledger, observe, signal
from test_cycle import CFG, Rig

from remediation_ledger import STATUS_IN_FLIGHT, LedgerEntry, PolicyConfig, run_cycle
from remediation_ledger.cycle_log import append_cycle, read_state, trim_cycles, write_state

posix_only = pytest.mark.skipif(os.name != "posix", reason="permission bits are POSIX")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


# ---------------------------------------------------------------------------
# Permissions survive a rewrite
# ---------------------------------------------------------------------------


@posix_only
def test_a_chmod_on_the_ledger_survives_every_later_save(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    assert _mode(path) == 0o666 & ~_umask()  # a new file: the process's default permissions, as documented
    path.chmod(0o600)
    for _ in range(3):
        observe(led)
        led.save()
        assert _mode(path) == 0o600
    assert not (tmp_path / "ledger.json.tmp").exists()


@posix_only
def test_a_mode_the_umask_would_narrow_is_restored_exactly(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    path.chmod(0o664)
    old = os.umask(0o077)
    try:
        led.save()
    finally:
        os.umask(old)
    assert _mode(path) == 0o664


@posix_only
def test_a_stale_temporary_file_with_wide_permissions_does_not_widen_the_ledger(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    path.chmod(0o600)
    stale = tmp_path / "ledger.json.tmp"
    stale.write_text("left by a crashed save", encoding="utf-8")
    stale.chmod(0o666)
    led.save()
    assert _mode(path) == 0o600


@posix_only
def test_a_leftover_wide_temporary_file_does_not_widen_the_ledger_when_chmod_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A save that was killed leaves <ledger>.tmp behind; it keeps whatever bits it had, and a refused chmod cannot fix them.
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.save()
    led.path.chmod(0o600)
    leftover = tmp_path / "ledger.json.tmp"
    leftover.write_text("left by a killed save", encoding="utf-8")
    leftover.chmod(0o644)

    def refuse(*args: object, **kwargs: object) -> None:
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(os, "chmod", refuse)
    led.save()
    assert _mode(led.path) == 0o600
    assert not leftover.exists()


@posix_only
def test_a_leftover_read_only_temporary_file_does_not_fail_the_next_save(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.save()
    led.path.chmod(0o400)
    leftover = tmp_path / "ledger.json.tmp"
    leftover.write_text("left by a killed save", encoding="utf-8")
    leftover.chmod(0o400)
    observe(led)
    led.save()  # used to raise PermissionError once, because the leftover could not be opened for writing
    assert _mode(led.path) == 0o400
    assert new_ledger(led.path).get("fp1").occurrences == 6  # type: ignore[union-attr]  # the new content was written
    assert not leftover.exists()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_symlink_left_at_the_temporary_path_is_replaced_not_followed(tmp_path: Path) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.save()
    victim = tmp_path / "victim.txt"
    victim.write_text("not the ledger's", encoding="utf-8")
    before = victim.stat().st_mode
    (tmp_path / "ledger.json.tmp").symlink_to(victim)
    led.save()
    assert victim.read_text(encoding="utf-8") == "not the ledger's" and victim.stat().st_mode == before
    assert new_ledger(led.path).get("fp1") is not None and not (tmp_path / "ledger.json.tmp").exists()


@posix_only
def test_a_ledger_reached_through_a_symlink_keeps_the_targets_permissions(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    led = new_ledger(target)
    observe(led)
    led.save()
    target.chmod(0o600)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    through_link = new_ledger(link)
    observe(through_link, "fp2")
    through_link.save()
    assert link.is_symlink() and _mode(target) == 0o600


@posix_only
def test_trimming_the_cycle_log_keeps_its_permissions(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    for i in range(3):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=500, max_days=30.0)
    log.chmod(0o600)
    trim_cycles(log, NOW + timedelta(minutes=10), max_rows=1, max_days=30.0)  # rewrites the file
    assert len(log.read_text(encoding="utf-8").splitlines()) == 1 and _mode(log) == 0o600


@posix_only
def test_the_state_file_keeps_its_permissions(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    write_state(state, {"a": 1})
    state.chmod(0o600)
    write_state(state, {"a": 2})
    assert read_state(state) == {"a": 2} and _mode(state) == 0o600


@posix_only
def test_a_whole_cycle_keeps_both_files_private(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()], max_cycle_rows=2)
    rig.path.chmod(0o600)
    rig.cycles.chmod(0o600)
    for minute in (15, 30, 45):
        rig.run([signal()], minutes=minute, max_cycle_rows=2)
    assert _mode(rig.path) == 0o600 and _mode(rig.cycles) == 0o600


# ---------------------------------------------------------------------------
# A stat() that fails is not "the file does not exist"
# ---------------------------------------------------------------------------


def _stat_fails_for(monkeypatch: pytest.MonkeyPatch, target: Path, code: int) -> list[Path]:
    """Make ``Path.stat`` raise ``OSError(code)`` for ``target`` only (a transient ESTALE or EIO); returns the paths hit."""
    real_stat = Path.stat
    hits: list[Path] = []

    def stat_that_fails(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self == target:
            hits.append(self)
            raise OSError(code, os.strerror(code))
        return real_stat(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "stat", stat_that_fails)
    return hits


@posix_only
@pytest.mark.parametrize("code", [errno.EIO, errno.ESTALE, errno.EACCES])
def test_a_save_fails_when_stat_of_the_ledger_fails_and_the_ledger_stays_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)
    led.save()
    led.path.chmod(0o600)
    before = led.path.read_bytes()
    observe(led)
    hits = _stat_fails_for(monkeypatch, led.path, code)
    with pytest.raises(OSError) as raised:
        led.save()  # used to carry on as if the file were new, and rewrite it as 0644
    assert raised.value.errno == code and hits
    monkeypatch.undo()
    assert _mode(led.path) == 0o600 and led.path.read_bytes() == before  # not widened, not half written
    assert not (tmp_path / "ledger.json.tmp").exists()
    led.save()  # the next save, with stat working again, goes through and keeps the bits
    assert _mode(led.path) == 0o600 and new_ledger(led.path).get("fp1").occurrences == 6  # type: ignore[union-attr]


@posix_only
def test_a_cycle_whose_save_cannot_stat_the_ledger_starts_nothing_and_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()], minutes=0)
    rig.path.chmod(0o600)
    _stat_fails_for(monkeypatch, rig.path, errno.EIO)
    result = rig.run([signal("fp2")], minutes=15)
    monkeypatch.undo()
    assert result.save_failed is True and result.dispatched == 0 and rig.dispatcher.calls == ["fp1"]
    assert _mode(rig.path) == 0o600


@posix_only
def test_the_state_file_is_not_widened_when_stat_of_it_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state.json"
    write_state(state, {"a": 1})
    state.chmod(0o600)
    _stat_fails_for(monkeypatch, state, errno.ESTALE)
    with pytest.raises(OSError):
        write_state(state, {"a": 2})
    monkeypatch.undo()
    assert read_state(state) == {"a": 1} and _mode(state) == 0o600 and not list(tmp_path.glob("*.tmp"))


@posix_only
def test_the_cycle_log_is_not_widened_when_stat_of_it_fails_during_a_trim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "cycles.jsonl"
    for i in range(3):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=500, max_days=30.0)
    log.chmod(0o600)
    before = log.read_bytes()
    _stat_fails_for(monkeypatch, log, errno.EIO)
    trim_cycles(log, NOW + timedelta(minutes=10), max_rows=1, max_days=30.0)  # a failed trim is logged, never raised
    monkeypatch.undo()
    assert _mode(log) == 0o600 and log.read_bytes() == before and not list(tmp_path.glob("*.tmp"))


# ---------------------------------------------------------------------------
# A file system that refuses chmod must not stop the loop
# ---------------------------------------------------------------------------


@pytest.fixture
def chmod_refused(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every ``os.chmod`` fail the way some FUSE and network file systems do; records the calls."""
    calls: list[str] = []

    def refuse(path: object, mode: int, *args: object, **kwargs: object) -> None:
        calls.append(str(path))
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(os, "chmod", refuse)
    return calls


def test_saves_keep_succeeding_and_fixes_keep_starting_when_chmod_is_refused(tmp_path: Path, chmod_refused: list[str]) -> None:
    rig = Rig(tmp_path)

    class ReadsTheLedgerFromDisk(FakeDispatcher):
        """Write-ahead check: at the moment of the call, the intent is already in the file on disk."""

        def __init__(self) -> None:
            super().__init__()
            self.on_disk: list[tuple[str, int]] = []

        def dispatch(self, entry: LedgerEntry) -> str | None:
            row = json.loads(rig.path.read_text(encoding="utf-8"))[entry.fingerprint]
            self.on_disk.append((row["status"], row["attempts"]))
            return super().dispatch(entry)

    rig.dispatcher = ReadsTheLedgerFromDisk()  # type: ignore[assignment]
    results = [rig.run([signal("a"), signal("b")], minutes=15 * tick, max_cycle_rows=3) for tick in range(5)]
    assert [r.save_failed for r in results] == [False] * 5  # every save after the first rewrites an existing file
    assert results[0].dispatched == 2 and rig.dispatcher.calls == ["a", "b"]  # started once each, not once per tick
    assert rig.dispatcher.on_disk == [("dispatched", 1), ("dispatched", 1)]  # intent was on disk before each call
    assert len(rig.rows()) == 3  # the cycle log was still trimmed
    assert chmod_refused  # the refused call really was reached
    assert new_ledger(rig.path).get("a").status == STATUS_IN_FLIGHT  # type: ignore[union-attr]  # and the file reloads


@posix_only
def test_a_refused_chmod_keeps_the_bits_the_file_was_created_with(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    path.chmod(0o600)  # before chmod is refused
    calls: list[str] = []

    def refuse(target: object, mode: int, *args: object, **kwargs: object) -> None:
        calls.append(str(target))
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(os, "chmod", refuse)
    for _ in range(3):
        observe(led)
        led.save()  # does not raise
    assert calls and _mode(path) == 0o600  # created with the old file's bits, so a refused chmod loses nothing


def test_the_cycle_log_trim_and_the_state_file_survive_a_refused_chmod(tmp_path: Path, chmod_refused: list[str]) -> None:
    log = tmp_path / "cycles.jsonl"
    for i in range(4):
        append_cycle(log, {"i": i}, NOW + timedelta(minutes=i), max_rows=2, max_days=30.0)  # trims from the third on
    assert [json.loads(line)["i"] for line in log.read_text(encoding="utf-8").splitlines()] == [2, 3]
    state = tmp_path / "state.json"
    write_state(state, {"a": 1})
    write_state(state, {"a": 2})  # the second rewrites an existing file
    assert read_state(state) == {"a": 2} and not list(tmp_path.glob("*.tmp"))


# ---------------------------------------------------------------------------
# cycle_log path edges
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "link"), reason="needs hard links")
def test_a_hard_link_to_the_ledger_is_refused_as_a_cycle_log(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])
    before = rig.path.read_bytes()
    link = tmp_path / "alias.jsonl"
    os.link(rig.path, link)
    dispatcher = FakeDispatcher()
    for signals in ([signal()], None):  # a failed read used to append a row straight into the ledger's file
        with pytest.raises(ValueError, match="hard link"):
            run_cycle(
                signals=signals, ledger=rig.led, cycle_log=link, config=CFG, dispatcher=dispatcher,
                escalator=FakeEscalator(), shadow=False, now=NOW + timedelta(hours=5),
            )  # fmt: skip
    assert rig.path.read_bytes() == before and dispatcher.calls == []
    assert list(tmp_path.glob("*.corrupt-*")) == []


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_symlink_loop_as_the_cycle_log_is_a_clear_error_on_every_python(tmp_path: Path) -> None:
    (tmp_path / "a").symlink_to("b")
    (tmp_path / "b").symlink_to("a")
    rig = Rig(tmp_path)
    with pytest.raises(ValueError, match="symlink loop"):
        rig.run([signal()], cycle_log=tmp_path / "a")
    assert not rig.path.exists() and rig.dispatcher.calls == []


def test_a_plain_missing_cycle_log_is_not_mistaken_for_a_problem(tmp_path: Path) -> None:
    assert Rig(tmp_path).run([signal()], cycle_log=tmp_path / "later" / "cycles.jsonl").cycle_logged is True


# ---------------------------------------------------------------------------
# A stuck active entry is visible in the result and in the cycle log
# ---------------------------------------------------------------------------


def test_the_result_shows_how_many_fixes_are_live_and_how_old_the_oldest_is(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first = rig.run([signal("a"), signal("b")], minutes=0)
    assert first.active == 2 and first.oldest_active_hours == 0.0
    later = rig.run([signal("a"), signal("b")], minutes=150)
    assert later.active == 2 and later.oldest_active_hours == 2.5  # stuck: the same two sessions, 2.5 hours on
    assert rig.rows()[-1]["active"] == 2 and rig.rows()[-1]["oldest_active_hours"] == 2.5


def test_the_age_reported_is_the_oldest_live_sessions(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal("a")], minutes=0)
    rig.run([signal("a"), signal("b")], minutes=60)  # b starts an hour after a
    result = rig.run([signal("a"), signal("b")], minutes=120)
    assert result.active == 2 and result.oldest_active_hours == 2.0  # a's age, not b's (1.0)


def test_nothing_active_is_reported_as_none_not_zero_hours(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal("esc", kind="KeyError")])
    assert result.active == 0 and result.oldest_active_hours is None
    assert rig.rows()[0]["oldest_active_hours"] is None


def test_a_failed_read_still_reports_the_live_fixes(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal()])
    outage = rig.run(None, minutes=60)
    assert outage.read_failed and outage.active == 1 and outage.oldest_active_hours == 1.0


def test_the_reaper_releasing_a_stuck_session_shows_in_the_count(tmp_path: Path) -> None:
    rig = Rig(tmp_path, PolicyConfig(allowed_kinds=CFG.allowed_kinds, stale_active_hours=1.0, max_attempts=3, cooldown_hours=0.5))
    rig.run([signal()])
    released = rig.run([signal()], minutes=90)
    assert released.reaped_active == 1 and released.active == 1  # released, then started again in the same run
    assert released.oldest_active_hours == 0.0
