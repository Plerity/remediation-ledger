"""The caps hold for the state the ledger keeps, not only for each incoming signal.

Also: the dispatcher cannot change the ledger through its entry, the cycle log cannot be the
ledger file, hostile subclasses are normalised, an unreadable ledger is not replaced, and the
limits the earlier rounds left untested.
"""

from __future__ import annotations

import enum
import errno
import json
import os
from collections import OrderedDict
from datetime import timedelta
from pathlib import Path
import tempfile
from typing import Any

import pytest
from _helpers import NOW, FakeDispatcher, FakeEscalator, new_ledger, observe, signal
from test_cycle import CFG, Rig, actions

import remediation_ledger.ledger as ledger_module
from remediation_ledger import (
    STATUS_DETECTED,
    STATUS_IN_FLIGHT,
    EntryNotSavableError,
    LedgerEntry,
    RemediationLedger,
    Signal,
    run_cycle,
)
from remediation_ledger.cycle_log import check_retention
from remediation_ledger.ledger import MAX_COUNT, coerce_session_id


def wide(n: int, prefix: str = "k") -> dict[str, Any]:
    """A dict holding ``n`` empty dicts: ``n + 1`` containers in all."""
    return {f"{prefix}{i}": {} for i in range(n)}


# ---------------------------------------------------------------------------
# B-1: the state is bounded, however often a fingerprint is seen
# ---------------------------------------------------------------------------


def test_the_container_cap_is_exactly_one_hundred_thousand() -> None:
    Signal("a", "K", "s", detail=wide(99_999))  # the dict and 99,999 children: 100,000 containers
    with pytest.raises(TypeError, match="more than 100000 dicts and lists"):
        Signal("a", "K", "s", detail=wide(100_000))  # 100,001


def test_depth_counts_through_lists_and_tuples() -> None:
    def around(levels: int, as_tuple: bool) -> Any:
        value: Any = () if as_tuple else []
        for _ in range(levels - 1):
            value = (value,) if as_tuple else [value]
        return value

    for as_tuple in (False, True):
        Signal("a", "K", "s", detail={"x": around(63, as_tuple)})  # the dict is level 1, plus 63 levels: 64
        with pytest.raises(TypeError, match="nested more than 64 levels"):
            Signal("a", "K", "s", detail={"x": around(64, as_tuple)})


def test_ten_thousand_observations_never_make_a_save_fail(tmp_path: Path) -> None:
    # A realistic shape: one new key per observation (a request id) holding a dict of 10 containers.
    led = new_ledger(tmp_path / "ledger.json")
    for i in range(10_001):
        observe(led, detail={f"request-{i}": {f"c{j}": {} for j in range(10)}}, now=NOW + timedelta(seconds=i))
        if i % 2_500 == 0:
            led.save()
    led.save()
    entry = led.get("fp1")
    assert entry is not None
    assert list(entry.detail) == ["request-10000"]  # replaced each time, not accumulated
    assert new_ledger(tmp_path / "ledger.json").get("fp1").detail == entry.detail  # type: ignore[union-attr]
    assert entry.occurrences == 3 * 10_001


# The caps are shrunk for the three tests below that build details of about half the cap: at the real
# 100,000 they took tens of seconds on a loaded machine. The cap itself is pinned at its real value above,
# and the merge is compared at the real cap in test_merge_equivalence.py.
SMALL_CAP = 2_000
HALF = SMALL_CAP // 2 + 10  # each detail fits alone; two of them together would break the cap


@pytest.fixture
def small_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ledger_module, "MAX_DETAIL_CONTAINERS", SMALL_CAP)


def test_detail_that_is_large_on_every_cycle_never_halts_remediation(tmp_path: Path, small_cap: None) -> None:
    rig = Rig(tmp_path)
    half = HALF
    rig.run([signal(detail=wide(half, "a"))], minutes=0)
    second = rig.run([signal(detail=wide(half, "b"))], minutes=20)
    third = rig.run([signal("other", kind="KeyError")], minutes=40)
    assert not second.save_failed and not third.save_failed
    assert [fp for fp, _ in rig.escalator.calls] == ["other"]  # an unrelated fingerprint is still handled
    assert list(rig.entry().detail)[0].startswith("b")  # the newest observation's detail


def test_an_observation_without_detail_keeps_the_stored_detail(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run([signal(detail={"why": "first"})])
    rig.run([signal()], minutes=15)
    assert rig.entry().detail == {"why": "first"}


def test_duplicate_signals_whose_counts_sum_past_the_cap_saturate_instead_of_raising(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(count=MAX_COUNT), signal(count=MAX_COUNT), signal(count=MAX_COUNT)])
    assert result.observed == 1 and not result.save_failed
    assert rig.entry().occurrences == MAX_COUNT


def test_duplicate_signals_whose_details_would_break_a_cap_keep_the_first_and_count_the_rest(
    tmp_path: Path, small_cap: None
) -> None:
    rig = Rig(tmp_path)
    result = rig.run([signal(detail=wide(HALF, "a")), signal(detail=wide(HALF, "b")), signal(detail={"c": 1})])
    assert result.observed == 1 and result.dispatched == 1 and not result.save_failed
    assert result.detail_dropped == 1  # the second signal's detail only; the third merged into the first
    assert rig.rows()[0]["detail_dropped"] == 1
    detail = rig.entry().detail
    assert "a0" in detail and "b0" not in detail and detail["c"] == 1


def test_duplicate_signals_over_a_cap_do_not_raise_on_any_later_tick(tmp_path: Path, small_cap: None) -> None:
    rig = Rig(tmp_path)
    for tick in range(4):
        rig.run([signal(count=MAX_COUNT, detail=wide(HALF, "a")), signal(count=MAX_COUNT, detail=wide(HALF, "b"))], minutes=15 * tick)
    assert rig.entry().occurrences == 4 * MAX_COUNT  # per-cycle counts saturate; the running total just adds up


# ---------------------------------------------------------------------------
# B-2: the dispatcher's entry is its own copy
# ---------------------------------------------------------------------------


class Scribbler(FakeDispatcher):
    """Changes the entry it is given in every way it can, then does what it is told."""

    def __init__(self, outcome: str) -> None:
        super().__init__()
        self.outcome = outcome

    def dispatch(self, entry: LedgerEntry) -> str | None:
        self.calls.append(entry.fingerprint)
        entry.detail["when"] = NOW  # not JSON
        entry.status = "muted"
        entry.attempts = 99
        entry.cooldown_until = None
        entry.launch_failures = -5
        if self.outcome == "raise":
            raise RuntimeError("launcher crashed")
        return None if self.outcome == "none" else "sess-1"


@pytest.mark.parametrize("outcome", ["none", "raise"])
def test_a_dispatcher_that_scribbles_and_then_fails_leaves_the_ledger_as_it_was(tmp_path: Path, outcome: str) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher = Scribbler(outcome)  # type: ignore[assignment]
    result = rig.run([signal(detail={"why": "x"}), signal("esc", kind="KeyError")])
    entry = rig.entry()
    assert (entry.status, entry.attempts, entry.launch_failures) == (STATUS_DETECTED, 0, 1)
    assert entry.detail == {"why": "x"}
    assert not result.save_failed and [fp for fp, _ in rig.escalator.calls] == ["esc"]  # the rest of the cycle works
    # ... and a later tick, with a dispatcher that works, launches normally.
    rig.dispatcher = FakeDispatcher()
    later = rig.run([signal(detail={"why": "x"})], minutes=20)
    assert actions(later) == ["dispatched"]
    assert (rig.entry().status, rig.entry().attempts) == (STATUS_IN_FLIGHT, 1)


def test_a_dispatcher_that_scribbles_and_succeeds_changes_nothing_either(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.dispatcher = Scribbler("ok")  # type: ignore[assignment]
    rig.run([signal(detail={"why": "x"})])
    entry = rig.entry()
    assert (entry.status, entry.attempts, entry.detail) == (STATUS_IN_FLIGHT, 1, {"why": "x"})
    assert new_ledger(rig.path).get("fp1").launch_failures == 0  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# B-3: the cycle log may not be one of the ledger's own files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suffix", ["", ".tmp", ".corrupt-20260101T000000Z", ".corrupt-20260101T000000Z-1"])
def test_a_cycle_log_that_is_the_ledger_or_a_sibling_is_refused_at_first_use(tmp_path: Path, suffix: str) -> None:
    ledger_path = tmp_path / "ledger.json"
    dispatcher = FakeDispatcher()
    for tick in range(3):  # a fresh process per tick, as when a job restarts the process on every tick
        with pytest.raises(ValueError, match="cycle_log"):
            run_cycle(
                signals=[signal()], ledger=new_ledger(ledger_path), cycle_log=Path(str(ledger_path) + suffix),
                config=CFG, dispatcher=dispatcher, escalator=FakeEscalator(), shadow=False,
                now=NOW + timedelta(minutes=15 * tick),
            )  # fmt: skip
    assert dispatcher.calls == []  # refused before anything ran
    assert list(tmp_path.glob("*.corrupt-*")) == [] and not ledger_path.exists()


def test_the_check_resolves_relative_paths_and_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    led = new_ledger(tmp_path / "ledger.json")
    with pytest.raises(ValueError, match="cycle_log"):
        run_cycle(signals=[], ledger=led, cycle_log="ledger.json", config=CFG, shadow=True)
    if hasattr(os, "symlink"):
        (tmp_path / "alias.json").symlink_to(tmp_path / "ledger.json")
        with pytest.raises(ValueError, match="cycle_log"):
            run_cycle(signals=[], ledger=led, cycle_log=tmp_path / "alias.json", config=CFG, shadow=True)


def test_a_separate_log_in_the_same_directory_is_fine(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    assert rig.run([signal()], cycle_log=tmp_path / "ledger.json.log").cycle_logged is True


# ---------------------------------------------------------------------------
# S-1: hostile subclasses are turned into plain builtins at the boundary
# ---------------------------------------------------------------------------


class UnhashableStr(str):
    __hash__ = None  # type: ignore[assignment]


class UnorderableStr(str):
    def __lt__(self, other: object) -> bool:
        raise RuntimeError("no ordering")

    __gt__ = __le__ = __ge__ = __lt__  # type: ignore[assignment]


class RaddInt(int):
    def __radd__(self, other: Any) -> Any:
        return "boom"

    __add__ = __radd__  # type: ignore[assignment]


def test_str_and_int_subclasses_become_plain_str_and_int(tmp_path: Path) -> None:
    sig = Signal(UnhashableStr("a"), UnorderableStr("TimeoutError"), UnorderableStr("s"), RaddInt(3), UnhashableStr("o"), RaddInt(2))
    assert type(sig.fingerprint) is str and type(sig.kind) is str and type(sig.surface) is str
    assert type(sig.owner) is str and type(sig.count) is int and type(sig.priority) is int
    rig = Rig(tmp_path)
    for tick in range(3):
        result = rig.run([sig, Signal(UnorderableStr("b"), "TimeoutError", "s", owner="o")], minutes=15 * tick)
        assert not result.save_failed
    entry = rig.entry("a")
    assert type(entry.occurrences) is int and entry.occurrences == 9 and type(entry.fingerprint) is str


def test_a_dict_subclass_that_hides_depth_from_values_is_refused() -> None:
    class Lying(dict):  # type: ignore[type-arg]
        def values(self) -> Any:
            return []

    deep: Any = {}
    for _ in range(200):
        deep = {"x": deep}
    with pytest.raises(TypeError, match="detail must be JSON-serialisable"):
        Signal("a", "K", "s", detail=Lying(a=deep))


def test_ordinary_subclasses_are_accepted_as_they_always_were(tmp_path: Path) -> None:
    class Kind(str, enum.Enum):
        TIMEOUT = "TimeoutError"

    rig = Rig(tmp_path)
    result = rig.run([signal(kind=Kind.TIMEOUT, detail=OrderedDict(a=1))])
    assert result.dispatched == 1 and type(rig.entry().kind) is str and rig.entry().kind == "TimeoutError"


def test_a_session_id_subclass_is_stored_as_a_plain_str() -> None:
    class Evil(str):
        def __getitem__(self, item: Any) -> Any:
            return 5

    stored = coerce_session_id(Evil("job-1"))
    assert type(stored) is str and stored == "job-1"

    class MakesEvil:
        def __str__(self) -> str:
            return Evil("x" * 1000)

    cut = coerce_session_id(MakesEvil())
    assert type(cut) is str and len(cut or "") == 500


# ---------------------------------------------------------------------------
# S-2: an unreadable ledger is not a corrupt one
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a user that permissions apply to")
def test_a_ledger_that_cannot_be_read_raises_and_is_left_where_it_is(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()
    path.chmod(0)
    try:
        with pytest.raises(PermissionError):
            new_ledger(path)
    finally:
        path.chmod(0o600)
    assert list(tmp_path.glob("*.corrupt-*")) == []
    assert new_ledger(path).get("fp1") is not None  # nothing was lost


def test_an_io_error_while_reading_raises_instead_of_resetting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ledger.json"
    led = new_ledger(path)
    observe(led)
    led.save()

    def failing_read(self: Path) -> bytes:
        raise OSError(errno.EIO, "Input/output error")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", failing_read)
        with pytest.raises(OSError, match="Input/output error"):
            new_ledger(path)
    assert list(tmp_path.glob("*.corrupt-*")) == [] and new_ledger(path).get("fp1") is not None


def test_a_ledger_file_that_does_not_exist_is_a_new_ledger(tmp_path: Path) -> None:
    assert new_ledger(tmp_path / "never_existed.json").all_entries() == []


# ---------------------------------------------------------------------------
# S-3: integers a smaller interpreter limit could not read back
# ---------------------------------------------------------------------------


def test_the_integer_size_limit_is_about_six_hundred_digits() -> None:
    Signal("a", "K", "s", detail={"n": 2**2000 - 1})  # 2,000 bits
    for too_big in (2**2000, 10**1500, -(10**1500)):
        with pytest.raises(TypeError, match="integer of more than about 600 digits"):
            Signal("a", "K", "s", detail={"n": too_big})
    with pytest.raises(TypeError, match="integer of more than about 600 digits"):
        Signal("a", "K", "s", detail={"nested": [1, [2, {"n": 10**1500}]]})
    with pytest.raises(TypeError):
        Signal("a", "K", "s", detail={10**1500: "big key"})


def test_a_ledger_file_holding_an_integer_over_the_limit_is_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"fp": {"status": "detected", "detail": {"n": 10**1500}}}), encoding="utf-8")
    assert new_ledger(path).all_entries() == []
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


# ---------------------------------------------------------------------------
# S-4: branches and limits the earlier rounds left untested
# ---------------------------------------------------------------------------


def test_a_recursion_error_while_encoding_detail_is_a_type_error_at_the_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*args: object, **kwargs: object) -> str:
        raise RecursionError("too deep")

    monkeypatch.setattr(ledger_module.json, "dumps", explode)
    with pytest.raises(TypeError, match="RecursionError"):
        Signal("a", "K", "s", detail={"x": 1})


def test_a_recursion_error_while_saving_names_the_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led, "deep_one")

    def explode(*args: object, **kwargs: object) -> dict[str, Any]:
        raise RecursionError("too deep")

    monkeypatch.setattr(ledger_module, "asdict", explode)
    with pytest.raises(EntryNotSavableError, match="entry deep_one cannot be saved \\(RecursionError\\)"):
        led.save()


def test_the_temporary_file_is_removed_when_a_save_is_interrupted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    led = new_ledger(tmp_path / "ledger.json")
    observe(led)

    def interrupt(fd: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", interrupt)
    with pytest.raises(KeyboardInterrupt):
        led.save()
    monkeypatch.undo()
    assert sorted(p.name for p in tmp_path.iterdir()) == []  # no ledger, no .tmp left behind


def test_a_session_id_is_cut_at_exactly_500_characters() -> None:
    class Big:
        def __str__(self) -> str:
            return "y" * 900

    assert len(coerce_session_id("x" * 501) or "") == 500
    assert coerce_session_id("x" * 500) == "x" * 500
    assert coerce_session_id(Big()) == "y" * 500  # a converted id is cut too


def test_a_boolean_is_not_a_row_limit() -> None:
    with pytest.raises(TypeError, match="max_rows"):
        check_retention(True, 30.0)  # type: ignore[arg-type]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_a_temp_directory_that_is_itself_a_symlink_is_still_recognised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "real_tmp"
    real.mkdir()
    link = tmp_path / "tmp_link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(link))
    with pytest.raises(ledger_module.TemporaryPathError):
        RemediationLedger(real / "ledger.json")  # the real location of the (linked) temp directory


def test_the_error_is_exported_from_the_package_root() -> None:
    import remediation_ledger

    assert remediation_ledger.EntryNotSavableError is EntryNotSavableError
    assert "EntryNotSavableError" in remediation_ledger.__all__

