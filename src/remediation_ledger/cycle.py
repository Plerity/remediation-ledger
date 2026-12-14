"""One remediation cycle: observe, check the breaker, decide, act, reconcile, record.

:func:`run_cycle` composes the other modules the way a polling loop does. Call
it once per tick with what the signal source shows *right now*. It is pure
apart from the three objects you inject (:mod:`remediation_ledger.protocols`)
and the two files it writes: the ledger file and the cycle log.

Order of work in one cycle
--------------------------
1. Merge duplicate signals (same fingerprint) and note which fingerprints are
   *present* this run. ``signals=None`` means the read failed; see below.
2. Run the reapers that are enabled. They run before this run's observations so
   that ``last_seen`` still shows when each failure was last really seen, and
   the active-entry reaper runs before the decisions so that a released entry
   is re-decided in the same run and a stuck slot does not eat this run's
   concurrency budget.
3. Record a green run for every active fingerprint that is absent from this
   read (K consecutive ones resolve it).
4. Observe every present signal: create or touch its ledger entry.
5. Mass-failure breaker. On a trip: one notification (deduplicated against the
   cycle log), nothing is decided or dispatched, and the run ends here.
6. Decide each fingerprint with :func:`~remediation_ledger.policy.decide`, most
   urgent first.
7. Act: dispatch within the concurrency budget, or escalate; in shadow mode,
   notify once and never dispatch (see "Write-ahead" below).
8. Save the ledger, then append one record to the cycle log.

Write-ahead: a fix is never started before its intent is on disk
----------------------------------------------------------------
The ledger is saved once before anything is acted on in a cycle. For each fix,
the intent is recorded first (status ``dispatched``, one more attempt, cooldown
started) and the ledger is saved; only then is the dispatcher called. After the
dispatcher returns, the result is recorded and saved: ``in_flight`` with the
session id on success, or the previous state plus a back-off on failure. So if
the process dies at any point, the ledger already says a launch was in progress,
and the next run does not start it again.

If a save fails, **nothing is started or escalated for the rest of that cycle**:
the dispatcher is not called for this or any later fingerprint. ``run_cycle``
does not raise for it. It sets ``CycleResult.save_failed`` and ``save_error``,
logs at ERROR, marks every fingerprint it did not act on with a ``save_failed``
outcome, notifies once (critical, deduplicated like the breaker alert through the
cycle log) and appends the cycle-log row. A ledger that cannot be written
therefore stops the loop from acting; it does not make it start the same fix on
every tick.

"Never resolve on ignorance"
----------------------------
Absence only means "fixed" if the read could have seen the failure. Two inputs
keep a blind read from closing anything:

* ``signals=None``: the read itself failed (an outage is not "no failures").
  The cycle touches no ledger state and records the outage.
* ``blind_fingerprints``: fingerprints whose source could not be checked this
  run. They are treated as still present: no green run, no reaping.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
import copy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import errno
import inspect
import logging
import os
from pathlib import Path
from typing import Any

from . import ledger as _ledger
from .cycle_log import append_cycle, check_retention, read_cycles
from .ledger import (
    MAX_COUNT,
    STATUS_RESOLVED,
    EntryNotSavableError,
    LedgerEntry,
    RemediationLedger,
    check_observation,
)
from .policy import Decision, Disposition, PolicyConfig, clean_text, decide, evaluate_mass_failure
from .protocols import Dispatcher, Escalator, Notifier

__all__ = [
    "ACTION_CAPPED",
    "ACTION_DISPATCHED",
    "ACTION_ESCALATED",
    "ACTION_ESCALATION_FAILED",
    "ACTION_HELD",
    "ACTION_LAUNCH_FAILED",
    "ACTION_SAVE_FAILED",
    "ACTION_SHADOW_DEDUPED",
    "ACTION_SHADOW_DISPATCH",
    "ACTION_SHADOW_ESCALATE",
    "ACTION_SHADOW_NOTIFY_FAILED",
    "ACTION_SKIPPED",
    "ACTION_SUPPRESSED",
    "CycleResult",
    "Outcome",
    "Signal",
    "run_cycle",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Values of ``Outcome.action``.
ACTION_DISPATCHED = "dispatched"
ACTION_LAUNCH_FAILED = "launch_failed"
ACTION_CAPPED = "capped"
ACTION_ESCALATED = "escalated"
ACTION_ESCALATION_FAILED = "escalation_failed"
ACTION_SHADOW_DISPATCH = "shadow_would_dispatch"
ACTION_SHADOW_ESCALATE = "shadow_would_escalate"
ACTION_SHADOW_DEDUPED = "shadow_deduped"
ACTION_SHADOW_NOTIFY_FAILED = "shadow_notify_failed"
ACTION_HELD = "held"
ACTION_SKIPPED = "skipped"
ACTION_SUPPRESSED = "suppressed_by_breaker"
ACTION_SAVE_FAILED = "save_failed"


@dataclass(frozen=True)
class Signal:
    """One failure seen in the current read of the signal source.

    The fields are checked when the object is built, so a wrongly typed value
    fails here, with a message naming the field, instead of reaching the ledger
    file (where it would make the whole file unreadable on the next load).

    Attributes:
        fingerprint: Stable key for this failure (see
            :func:`~remediation_ledger.fingerprint.fingerprint_hash`). A
            non-empty ``str``.
        kind: Class of failure. A ``str``; an empty one means "unclassified" and
            goes to a human. ``None`` is refused.
        surface: Where it happens. A ``str``.
        count: Occurrences in this read (added to the ledger's running total).
            An ``int``, not a ``bool``, from 0 to 10**15.
        owner: Who is expected to fix it, or ``None`` if nobody is mapped (the
            policy then sends it to a human). A ``str`` or ``None``; an empty or
            blank string is turned into ``None``.
        priority: Lower is more urgent. When more fingerprints are eligible than
            the concurrency budget allows, the lowest ``priority`` goes first,
            then the highest ``count``. An ``int``, not a ``bool``.
        detail: Free-form data stored with the ledger entry; the latest
            observation's non-empty detail *replaces* the stored one (it is not
            merged across cycles). A ``dict`` that encodes with the ledger's
            ``json.dumps`` arguments, at most 64 levels deep, with at most 100,000
            dicts and lists and no integer of more than about 600 digits (checked
            here, and copied).

    A ``str`` or ``int`` subclass is converted to a plain ``str`` or ``int``.

    Raises:
        TypeError: a field has the wrong type, or ``detail`` cannot be encoded.
        ValueError: ``fingerprint`` is empty or ``count`` is out of range.

    If the same fingerprint appears more than once in one read, the signals are
    merged in the order they were given, one after the other: counts add
    (saturating at 10**15), the first non-blank owner wins, the lowest priority
    wins, details merge by key (a later signal's keys win) and the ``kind`` and
    ``surface`` of the first signal are kept. If adding a signal's detail would
    leave the merged detail with more than 100,000 dicts and lists, that signal's
    detail alone is dropped (the detail merged so far is kept, and the signals after
    it are still merged in) and counted in ``CycleResult.detail_dropped``. The merge
    never raises for it.

    ``detail`` is the signal's own copy. Changing it after construction is not
    supported; ``run_cycle`` then raises ``TypeError`` for the invalid value.

    A ``Signal`` is hashable (the hash leaves ``detail`` out, which is allowed:
    equal signals still hash equally) and compares equal when every field,
    ``detail`` included, is equal.
    """

    fingerprint: str
    kind: str
    surface: str
    count: int = 1
    owner: str | None = None
    priority: int = 0
    detail: dict[str, Any] = field(default_factory=dict, hash=False)

    def __post_init__(self) -> None:
        fingerprint, kind, surface, owner, count, detail = check_observation(
            fingerprint=self.fingerprint,
            kind=self.kind,
            surface=self.surface,
            owner=self.owner,
            count=self.count,
            detail=self.detail,
            what="Signal",
        )
        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise TypeError(f"Signal: priority must be an int, got {type(self.priority).__name__}")
        # Store exact builtins and the copy the ledger file will hold: a str or int
        # subclass becomes a plain str or int, and a dict the caller keeps is not shared.
        object.__setattr__(self, "fingerprint", fingerprint)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "surface", surface)
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "count", count)
        object.__setattr__(self, "priority", int.__int__(self.priority))
        object.__setattr__(self, "detail", detail)


@dataclass
class Outcome:
    """What happened to one fingerprint in a cycle.

    ``disposition`` is what the policy said (``""`` when the policy was not
    consulted because the breaker tripped or the ledger could not be saved);
    ``action`` is what the cycle did about it (one of the ``ACTION_*`` strings in
    this module).
    """

    fingerprint: str
    kind: str
    surface: str
    owner: str | None
    count: int
    disposition: str
    reason: str
    action: str
    session_id: str | None = None
    error: str = ""


@dataclass
class CycleResult:
    """Structured result of one cycle. It is also what is written to the cycle log."""

    shadow: bool
    started_at: str
    observed: int = 0
    detail_dropped: int = 0  # duplicate signals whose detail was dropped because merging it would break a cap
    new_fingerprints: int = 0
    dispatched: int = 0
    launch_failed: int = 0
    capped: int = 0
    escalated: int = 0
    escalation_failed: int = 0
    shadowed: int = 0
    notify_failed: int = 0
    skipped: int = 0
    held: int = 0
    resolved: int = 0
    reaped_active: int = 0
    reaped_escalated: int = 0
    reaped_detected: int = 0
    breaker_tripped: bool = False
    breaker_reason: str = ""
    breaker_signature: str = ""
    breaker_alerted: bool = False
    save_failed: bool = False
    save_error: str = ""  # the exception type of the first failed save
    save_cause: str = ""  # a safe description: names the entry when one entry cannot be saved
    save_alerted: bool = False
    read_failed: bool = False
    read_error: str = ""
    cycle_logged: bool = True
    outcomes: list[Outcome] = field(default_factory=list)
    # Added in 0.1.1, at the end so that a 0.1.0 positional construction keeps its meaning:
    active: int = 0  # entries holding a live fix session at the end of the cycle (what max_inflight counts)
    oldest_active_hours: float | None = None  # age of the oldest of them since its dispatch; None when there is none


# ---------------------------------------------------------------------------
# Guarded calls into the injected objects, and guarded saves
# ---------------------------------------------------------------------------


def _safe_notify(notifier: Notifier | None, title: str, summary: str, severity: str) -> tuple[bool, str]:
    """Call the notifier; return ``(delivered, error_type)``.

    No notifier means nobody is listening, which is treated as delivered so
    that shadow mode still records its one notification. An exception counts as
    not delivered.
    """
    if notifier is None:
        return True, ""
    try:
        delivered = notifier.notify(title, summary, severity)
        _refuse_awaitable(delivered, "notify")
        return bool(delivered), ""
    except Exception as exc:
        logger.warning("notifier raised %s; treated as not delivered", type(exc).__name__, exc_info=True)
        return False, type(exc).__name__


def _refuse_awaitable(value: object, method: str) -> None:
    """Treat an awaitable result as a failed call: close it and raise ``TypeError``.

    An ``async def`` method returns a coroutine that is truthy and not ``None``, so
    without this check it would read as "delivered", "started" or "recorded" while
    nothing ran (an async escalator would mute the failure and never tell anyone).
    A ``Task`` or ``Future`` has no ``close()``: one that was already scheduled
    keeps running, but the cycle still records a failed call, because it cannot
    know the work finished.
    """
    if inspect.isawaitable(value):
        close = getattr(value, "close", None)
        if callable(close):
            close()  # so Python does not also warn that it was never awaited
        raise TypeError(f"{method}() returned an awaitable; it must be a plain (synchronous) function")


def _check_sync_methods(dispatcher: object, notifier: object, escalator: object) -> None:
    """Refuse an ``async def`` dispatcher, notifier or escalator before the cycle starts."""
    for name, obj, method in (
        ("dispatcher", dispatcher, "dispatch"),
        ("notifier", notifier, "notify"),
        ("escalator", escalator, "escalate"),
    ):
        func = getattr(obj, method, None) if obj is not None else None
        if func is not None and (inspect.iscoroutinefunction(func) or inspect.isasyncgenfunction(func)):
            raise TypeError(
                f"{name}.{method} is an async function; run_cycle calls it synchronously, so it must be a plain "
                "function (start the work and return the id, or run your own event loop inside it)"
            )


def _note_active(ledger: RemediationLedger, result: CycleResult, when: datetime) -> None:
    """Record how many fix sessions are live and how old the oldest is, so a stuck slot shows.

    Never raises: this only reads the ledger, and runs where an exception would mask another.
    """
    try:
        result.active = ledger.count_active()
        age = ledger.oldest_active_hours(when)
        result.oldest_active_hours = None if age is None else round(age, 2)
    except Exception:  # pragma: no cover - reading what is in memory does not fail
        logger.warning("could not summarise the active entries", exc_info=True)


def _checkpoint(ledger: RemediationLedger, result: CycleResult) -> bool:
    """Save the ledger; on failure record it on ``result`` and return False.

    Never raises for an ordinary error. The caller must stop starting or
    escalating anything for the rest of the cycle when this returns False.
    """
    try:
        ledger.save()
    except Exception as exc:
        result.save_failed = True
        if not result.save_error:
            result.save_error = type(exc).__name__
            # An EntryNotSavableError message holds only a fingerprint prefix and an
            # exception type, so it is safe to show; other messages may carry paths or text.
            result.save_cause = str(exc) if isinstance(exc, EntryNotSavableError) else type(exc).__name__
        logger.error(
            "remediation ledger could not be saved (%s); nothing is started or escalated until it can be",
            type(exc).__name__,
            exc_info=True,
        )
        return False
    return True


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def run_cycle(
    *,
    signals: Iterable[Signal] | None,
    ledger: RemediationLedger,
    cycle_log: Path | str | os.PathLike[str],
    config: PolicyConfig | None = None,
    dispatcher: Dispatcher | None = None,
    notifier: Notifier | None = None,
    escalator: Escalator | None = None,
    shadow: bool = True,
    blind_fingerprints: Collection[str] = (),
    confirmed_recovered: Collection[str] | None = None,
    blocking_sources: Sequence[str] = (),
    read_error: str = "signal read failed",
    now: datetime | None = None,
    max_cycle_rows: int = 500,
    max_cycle_days: float = 30.0,
) -> CycleResult:
    """Run one remediation cycle and return what happened.

    Args:
        signals: The failures present in this read of the signal source, as any
            iterable of :class:`Signal` (a list, a tuple, a generator; it is
            read once, into a list). An
            empty one means "I looked and there are none", and active
            fingerprints get a green run. ``None`` means the read failed: the
            cycle changes nothing in the ledger, writes only a cycle-log row
            marked ``read_failed``, and returns.
        ledger: The :class:`RemediationLedger`. See "Write-ahead" in the module
            docstring: it is saved before and after each dispatch and at the end
            of every cycle that is not a failed read, also if something raises
            midway.
        cycle_log: Path (``str`` or path-like) of the JSON Lines run history.
            Also read to deduplicate breaker and save-failure notifications.
        config: The policy. Defaults to ``PolicyConfig()``, which auto-fixes
            nothing.
        dispatcher: Starts fixes. Required unless ``shadow`` is true.
        notifier: Receives shadow-mode notices, dispatch notices and the breaker
            and save-failure alerts. Optional; without one, notices are not sent.
        escalator: Hands failures to a human. Required unless ``shadow`` is true.
        shadow: A ``bool``. When true (the default) the cycle detects and
            notifies once per fingerprint but never dispatches or escalates. Turn
            it off to go live.
        blind_fingerprints: Fingerprints that could not be checked this run.
            Treated as still present (see the module docstring). A collection,
            not a bare ``str``.
        confirmed_recovered: Escalated fingerprints whose failure the caller has
            positively confirmed is gone. Needed for ``stale_escalated_days`` to
            do anything. ``None`` (the default) reaps no escalated entry. A
            fingerprint that is present or blind this run is removed from the
            set, whatever the caller says. A collection, not a bare ``str``.
        blocking_sources: Names of sources the caller already judges to be wholly
            down. Any entry trips the mass-failure breaker. A sequence, not a
            bare ``str``.
        read_error: Text recorded when ``signals`` is ``None``.
        now: The time to use (timezone-aware); defaults to the current UTC time.
            Pass it to simulate a clock.
        max_cycle_rows, max_cycle_days: Retention bounds for the cycle log
            (``max_cycle_rows`` at least 1, ``max_cycle_days`` above 0).

    The injected objects are guarded: an exception from ``notifier``,
    ``dispatcher`` or ``escalator`` is logged and treated as the failure return
    value (not delivered, ``None``, ``False``) and recorded on the outcome, so
    the rest of the cycle still runs and the failed item is retried next run. A
    session id returned by the dispatcher that is not a ``str`` is converted with
    ``str()`` (``Outcome.session_id`` shows the converted value).

    A failure to save the ledger does not raise: see "Write-ahead" in the module
    docstring and ``CycleResult.save_failed``.

    Raises (all of them before the ledger or the cycle log is changed):
        ValueError: ``shadow`` is false and ``dispatcher`` or ``escalator`` is
            missing, ``now`` is naive, the retention bounds are invalid, or
            ``cycle_log`` is the ledger file, one of its sibling files or a hard
            link to it (or is a symlink loop).
        TypeError: ``shadow`` is not a ``bool``, a collection argument is a bare
            ``str``, an item of ``blocking_sources`` is not a ``str``, an item of
            ``signals`` is not a :class:`Signal`, or the ``dispatch``, ``notify``
            or ``escalate`` method is an ``async def`` (checked in shadow mode and
            for a failed read too, so the mistake shows before you go live; an
            awaitable returned anyway counts as a failed call).

    A relative ``cycle_log`` is read against the current directory at each call
    (the ledger path is fixed when the ledger is built), so pass an absolute path
    if the process can change directory.
    """
    cfg = config or PolicyConfig()
    when = now if now is not None else datetime.now(_UTC)
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("`now` must be timezone-aware")
    if not isinstance(shadow, bool):
        # a string such as "false" is truthy: it would read as shadow mode, the opposite of what was meant
        raise TypeError(f"shadow must be a bool, got {type(shadow).__name__}")
    if not shadow and (dispatcher is None or escalator is None):
        raise ValueError("live mode (shadow=False) needs both a dispatcher and an escalator")
    _check_sync_methods(dispatcher, notifier, escalator)
    check_retention(max_cycle_rows, max_cycle_days)
    for name, value in (
        ("blind_fingerprints", blind_fingerprints),
        ("confirmed_recovered", confirmed_recovered),
        ("blocking_sources", blocking_sources),
    ):
        if isinstance(value, str):
            raise TypeError(f"{name} must be a collection of str, not a single str (got {value!r})")
    blocking_sources = tuple(blocking_sources)  # read once; the breaker joins these names into its message
    for source in blocking_sources:
        if not isinstance(source, str):
            raise TypeError(f"blocking_sources must contain only str, got {type(source).__name__}")
    if signals is not None:
        # Consumed once: a generator or other iterator would be used up by the check
        # below and then read as an empty read, which would resolve failures that are
        # still firing.
        signals = list(signals)
        for item in signals:
            if not isinstance(item, Signal):
                raise TypeError(f"signals must contain Signal objects, got {type(item).__name__}")
    cycle_log = Path(cycle_log)
    _refuse_ledger_as_log(cycle_log, ledger)

    result = CycleResult(shadow=shadow, started_at=when.isoformat())

    if signals is None:
        # An unreadable source is not an empty one. Reconciling against an
        # empty read would tick green runs on every active fix and could mark
        # escalations recovered. Touch nothing; make the outage visible.
        logger.warning("remediation cycle skipped: %s", read_error)
        result.read_failed = True
        result.read_error = read_error
        _note_active(ledger, result, when)
        result.cycle_logged = _append(cycle_log, result, when, max_cycle_rows, max_cycle_days)
        return result

    merged, result.detail_dropped = _merge_signals(signals)
    if result.detail_dropped:
        logger.warning(
            "%d duplicate signal(s) in one read had their detail dropped: merging it would break a size cap",
            result.detail_dropped,
        )
    present = set(merged)
    present_or_blind = present | set(blind_fingerprints)
    result.observed = len(merged)

    try:
        _reconcile(ledger, cfg, result, present, present_or_blind, confirmed_recovered, when)

        # "New" = never seen, or resolved and back (a regression). Counted
        # before observe(), which creates the entries.
        for sig in merged.values():
            existing = ledger.get(sig.fingerprint)
            if existing is None or existing.status == STATUS_RESOLVED:
                result.new_fingerprints += 1
        for sig in merged.values():
            ledger.observe(
                fingerprint=sig.fingerprint,
                kind=sig.kind,
                surface=sig.surface,
                owner=sig.owner,
                count=sig.count,
                detail=sig.detail,
                now=when,
            )

        breaker = evaluate_mass_failure(
            new_fingerprint_count=result.new_fingerprints,
            blocking_sources=blocking_sources,
            config=cfg,
        )
        result.breaker_tripped = breaker.tripped
        result.breaker_reason = breaker.reason
        result.breaker_signature = _breaker_signature(breaker.blocking_sources, result.new_fingerprints)

        if breaker.tripped:
            _handle_breaker(result, cycle_log, notifier, cfg, when)
            for sig in merged.values():
                result.outcomes.append(
                    _outcome(sig, "", "mass-failure breaker tripped; nothing dispatched", ACTION_SUPPRESSED)
                )
        else:
            _process(merged, ledger, cfg, result, dispatcher, notifier, escalator, shadow, when)
    finally:
        # Save even if something above raised: a fix whose intent was recorded
        # must stay recorded. A failure here is reported, not raised, so it
        # cannot mask the exception that is already propagating.
        _note_active(ledger, result, when)
        _checkpoint(ledger, result)

    if result.save_failed:
        _alert_save_failure(result, cycle_log, notifier, cfg, when)
    result.cycle_logged = _append(cycle_log, result, when, max_cycle_rows, max_cycle_days)
    return result


# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------


def _same_file(first: Path, second: Path) -> bool:
    """True when both paths exist and name the same file (a hard link); False when that cannot be told."""
    try:
        return first.exists() and second.exists() and first.samefile(second)
    except OSError:
        return False


def _refuse_ledger_as_log(cycle_log: Path, ledger: RemediationLedger) -> None:
    """Refuse a cycle log that is, or sits next to, the ledger's own files.

    Rows appended to the ledger file would make it unreadable, and the next
    process would move it aside and start empty (a relaunch every tick).
    """
    loop = f"cycle_log {cycle_log} is a symlink loop; give the cycle log a path that can be opened"
    try:
        resolved = cycle_log.resolve()
    except RuntimeError as exc:  # a symlink loop, before Python 3.13
        raise ValueError(loop) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(loop) from exc
        raise
    try:
        os.stat(cycle_log)  # resolve() alone is lenient about a loop from Python 3.13 on
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(loop) from exc
    ledger_path = ledger.path
    if resolved != ledger_path and _same_file(resolved, ledger_path):
        raise ValueError(f"cycle_log {cycle_log} is a hard link to the ledger file; give the cycle log its own path")
    own_files = {ledger_path, ledger_path.with_name(ledger_path.name + ".tmp")}
    in_ledger_dir = resolved.parent == ledger_path.parent
    if resolved in own_files or (in_ledger_dir and resolved.name.startswith(ledger_path.name + ".corrupt-")):
        raise ValueError(
            f"cycle_log {cycle_log} is the ledger file or one of its sibling files "
            f"({ledger_path.name}, .tmp, .corrupt-*); give the cycle log its own path"
        )
    if resolved.with_name(resolved.name + ".tmp") == ledger_path:  # the log's own temporary file would be the ledger
        raise ValueError(f"cycle_log {cycle_log} would use the ledger file as its temporary file")


@dataclass
class _Group:
    """The running merge of the signals that share one fingerprint."""

    first: Signal
    count: int
    owner: str | None
    priority: int
    detail: dict[str, Any]
    sizes: dict[str, int] | None = None  # dicts and lists under each top-level key of ``detail``
    total: int = 0  # dicts and lists in ``detail``, itself included (only kept once ``sizes`` is)


def _merge_signals(signals: Iterable[Signal]) -> tuple[dict[str, Signal], int]:
    """Merge signals that share a fingerprint; return ``(merged, details_dropped)``.

    The signals are merged one after the other, in order, as if each merge were
    checked against every cap: counts saturate at ``MAX_COUNT``, the first non-blank
    owner and the lowest priority win, ``kind`` and ``surface`` come from the first
    signal, and details merge by key with later keys winning. A signal whose detail
    would leave the merged one with more than 100,000 dicts and lists contributes no
    detail (it is dropped and counted); its other fields are still merged and the
    signals after it carry on from the detail merged so far.

    Linear in the total size of the details. Only the container count can break in a
    merge: depth and integer size are caps on single values, and the merged detail holds
    only values that passed them in their own signal. So instead of validating each
    intermediate result, the container count is kept as a running total over the top-level
    keys (a key that is overwritten gives back its old count first), which is the number
    the one-at-a-time merge would have checked at each step.
    """
    cap = _ledger.MAX_DETAIL_CONTAINERS
    groups: dict[str, _Group] = {}
    dropped = 0
    for sig in list(signals):
        group = groups.get(sig.fingerprint)
        if group is None:
            groups[sig.fingerprint] = _Group(sig, sig.count, sig.owner, sig.priority, dict(sig.detail))
            continue
        group.count = min(group.count + sig.count, MAX_COUNT)
        group.owner = group.owner or sig.owner
        group.priority = min(group.priority, sig.priority)
        if not sig.detail:
            continue
        if group.sizes is None:  # the first duplicate: measure what the first signal holds, once
            group.sizes = {key: _ledger.count_detail_containers(value) for key, value in group.first.detail.items()}
            group.total = 1 + sum(group.sizes.values())
        incoming = {key: _ledger.count_detail_containers(value) for key, value in sig.detail.items()}
        total = group.total - sum(group.sizes.get(key, 0) for key in incoming) + sum(incoming.values())
        if total > cap:
            dropped += 1
            continue
        group.detail.update(sig.detail)
        group.sizes.update(incoming)
        group.total = total
    # Rebuilt through Signal(), so what is merged is validated again exactly as a new signal is.
    return {
        fp: Signal(
            fingerprint=fp,
            kind=group.first.kind,
            surface=group.first.surface,
            count=group.count,
            owner=group.owner,
            priority=group.priority,
            detail=group.detail,
        )
        for fp, group in groups.items()
    }, dropped


def _reconcile(
    ledger: RemediationLedger,
    cfg: PolicyConfig,
    result: CycleResult,
    present: set[str],
    present_or_blind: set[str],
    confirmed_recovered: Collection[str] | None,
    when: datetime,
) -> None:
    """Reapers and green runs: everything that closes or releases entries on absence."""
    # Release stuck fix sessions, but only for failures still firing and seen
    # this run. A blind entry is left alone: we cannot tell that it is firing.
    result.reaped_active = len(
        ledger.reap_stale_active(stale_hours=cfg.stale_active_hours, restrict_to=present, now=when)
    )

    recovered: set[str] | None = None
    if confirmed_recovered is not None:
        recovered = {fp for fp in confirmed_recovered if fp not in present_or_blind}
    result.reaped_escalated = len(
        ledger.reap_stale_escalated(stale_days=cfg.stale_escalated_days, recovered_fingerprints=recovered, now=when)
    )

    result.reaped_detected = len(
        ledger.reap_stale_detected(quiet_days=cfg.stale_detected_days, present_fingerprints=present_or_blind, now=when)
    )

    # Resolution hysteresis: an active fingerprint absent from this read earns a
    # green run; K in a row resolve it. Blind fingerprints earn nothing.
    for fp in ledger.active_fingerprints():
        if fp not in present_or_blind and ledger.record_green_run(fp, threshold=cfg.resolution_green_runs, now=when):
            result.resolved += 1


def _breaker_signature(blocking: Sequence[str], new_count: int) -> str:
    """Canonical signature of a breaker condition, for cross-run alert deduplication."""
    return "|".join(sorted(blocking)) + f"|new_over={new_count}"


def _alert_due(cycle_log: Path, flag: str, signature_key: str, signature: str, cfg: PolicyConfig, when: datetime) -> bool:
    """Should an alert go out now, given the last delivered one recorded in the cycle log?

    The previous alert is the latest row whose ``flag`` is true. The same
    ``signature`` does not alert again until ``breaker_realert_hours`` have
    passed; a different one alerts at once; an unreadable timestamp alerts. The
    markers advance only when an alert was delivered (the row's ``flag`` is only
    true then), so a failed delivery is retried on the next run. If the log is
    deleted, damaged or unwritable the alert is sent again: deduplication lives
    in that file.
    """
    previous: dict[str, Any] | None = None
    for row in reversed(read_cycles(cycle_log)):
        if row.get(flag) is True:
            previous = row
            break
    if previous is None or previous.get(signature_key) != signature:
        return True
    try:
        last_at = datetime.fromisoformat(str(previous.get("ts", "")))
        if last_at.tzinfo is None:
            last_at = last_at.replace(tzinfo=_UTC)
        return (when - last_at).total_seconds() / 3600.0 >= cfg.breaker_realert_hours
    except ValueError:
        return True


def _handle_breaker(
    result: CycleResult,
    cycle_log: Path,
    notifier: Notifier | None,
    cfg: PolicyConfig,
    when: datetime,
) -> None:
    """Send ONE critical notification per incident; dispatch nothing."""
    if notifier is None:
        return
    if not _alert_due(cycle_log, "breaker_alerted", "breaker_signature", result.breaker_signature, cfg, when):
        return
    delivered, _ = _safe_notify(
        notifier,
        "Mass failure: automatic fixes suppressed",
        (
            f"{result.breaker_reason}. This looks like one incident (a bad deploy or an outage), "
            "not N independent bugs. No fix session was started this run. Investigate the "
            "whole system, not each failure."
        ),
        "critical",
    )
    result.breaker_alerted = delivered
    if not delivered:
        result.notify_failed += 1


def _alert_save_failure(
    result: CycleResult,
    cycle_log: Path,
    notifier: Notifier | None,
    cfg: PolicyConfig,
    when: datetime,
) -> None:
    """Tell a person, once per incident, that the ledger cannot be saved."""
    if notifier is None:
        return
    if not _alert_due(cycle_log, "save_alerted", "save_cause", result.save_cause, cfg, when):
        return
    delivered, _ = _safe_notify(
        notifier,
        "Ledger cannot be saved: automatic fixes stopped",
        (
            f"The remediation ledger could not be saved: {result.save_cause}. Nothing is started or "
            "escalated while that is true, so failures are not being handled. If it names an entry, "
            "that entry's recorded data cannot be written and must be fixed or removed; otherwise "
            "check the ledger path: permissions and free space."
        ),
        "critical",
    )
    result.save_alerted = delivered
    if not delivered:
        result.notify_failed += 1


def _outcome(sig: Signal, disposition: str, reason: str, action: str, **extra: Any) -> Outcome:
    return Outcome(
        fingerprint=sig.fingerprint,
        kind=sig.kind,
        surface=sig.surface,
        owner=sig.owner,
        count=sig.count,
        disposition=disposition,
        reason=reason,
        action=action,
        **extra,
    )


def _save_failed_outcome(sig: Signal, result: CycleResult) -> Outcome:
    return _outcome(
        sig,
        "",
        "ledger could not be saved; nothing was started or escalated",
        ACTION_SAVE_FAILED,
        error=result.save_error,
    )


def _process(
    merged: dict[str, Signal],
    ledger: RemediationLedger,
    cfg: PolicyConfig,
    result: CycleResult,
    dispatcher: Dispatcher | None,
    notifier: Notifier | None,
    escalator: Escalator | None,
    shadow: bool,
    when: datetime,
) -> None:
    """Decide every fingerprint and act on the decision."""
    ranked = sorted(merged.values(), key=lambda s: (s.priority, -s.count))

    # A ledger that cannot be written must stop the cycle before anything is
    # started: the first save of a new fix would otherwise happen after the fix
    # is running, and a save that keeps failing would start it again every tick.
    halted = not _checkpoint(ledger, result)

    # The concurrency budget counts fixes already running. Only a fix that
    # actually started spends it (below).
    budget = max(0, cfg.max_inflight - ledger.count_active())

    for sig in ranked:
        if halted:
            result.outcomes.append(_save_failed_outcome(sig, result))
            continue
        entry = ledger.get(sig.fingerprint)
        if entry is None:  # pragma: no cover - observed above, always present
            continue
        decision = decide(entry=entry, has_owner=sig.owner is not None, config=cfg, now=when)
        disp = decision.disposition

        if disp is Disposition.DISPATCH:
            if shadow:
                _shadow(sig, entry, decision, "dispatch", ledger, notifier, result, when)
            elif budget > 0:
                assert dispatcher is not None  # checked at entry
                spent, halted = _dispatch(sig, entry, decision, ledger, cfg, dispatcher, notifier, result, when)
                if spent:
                    budget -= 1
            else:
                result.capped += 1
                result.outcomes.append(
                    _outcome(
                        sig,
                        disp.value,
                        "eligible but the concurrency limit (max_inflight) is reached this run",
                        ACTION_CAPPED,
                    )
                )
        elif disp is Disposition.OPERATOR_QUEUE:
            if shadow:
                _shadow(sig, entry, decision, "escalate", ledger, notifier, result, when)
            else:
                assert escalator is not None  # checked at entry
                halted = _escalate(sig, entry, decision, ledger, escalator, result, when)
        elif disp is Disposition.HOLD:
            result.held += 1
            result.outcomes.append(_outcome(sig, disp.value, decision.reason, ACTION_HELD))
        else:
            result.skipped += 1
            result.outcomes.append(_outcome(sig, disp.value, decision.reason, ACTION_SKIPPED))


def _shadow(
    sig: Signal,
    entry: LedgerEntry,
    decision: Decision,
    what: str,
    ledger: RemediationLedger,
    notifier: Notifier | None,
    result: CycleResult,
    when: datetime,
) -> None:
    """Shadow mode: notify ONCE per fingerprint lifetime and start nothing.

    ``last_notified`` is the memory of that one notification. It is set only
    when the notifier reports delivery, so a failed delivery is retried on the
    next run; a regression (resolved, then seen again) clears it and notifies
    once more.
    """
    disp = decision.disposition.value
    if entry.last_notified is not None:
        result.skipped += 1
        result.outcomes.append(_outcome(sig, disp, "already notified in shadow mode", ACTION_SHADOW_DEDUPED))
        return
    owner = clean_text(sig.owner or "an operator", 80)
    where = f"{clean_text(entry.kind, 120)} on {clean_text(entry.surface, 120)}"
    seen = f"seen {entry.occurrences} time(s)"
    if what == "dispatch":
        title = f"Preview (no action taken): would start a fix owned by {owner}"
        summary = (
            f"PREVIEW ONLY: nothing was started. A recurring failure, {where}, {seen}, would start a "
            f"fix session owned by {owner} if shadow mode were off. fingerprint={entry.fingerprint[:8]}."
        )
        action = ACTION_SHADOW_DISPATCH
    else:
        title = "Preview (no action taken): would ask a human to triage"
        summary = (
            f"PREVIEW ONLY: nothing was queued. A recurring failure, {where}, {seen}, would be handed "
            f"to a human because {decision.reason}. fingerprint={entry.fingerprint[:8]}."
        )
        action = ACTION_SHADOW_ESCALATE
    delivered, error = _safe_notify(notifier, title, summary, "info")
    if not delivered:
        result.notify_failed += 1
        result.outcomes.append(_outcome(sig, disp, decision.reason, ACTION_SHADOW_NOTIFY_FAILED, error=error))
        return
    ledger.mark_shadow(entry.fingerprint, now=when)
    result.shadowed += 1
    result.outcomes.append(_outcome(sig, disp, decision.reason, action))


def _dispatch(
    sig: Signal,
    entry: LedgerEntry,
    decision: Decision,
    ledger: RemediationLedger,
    cfg: PolicyConfig,
    dispatcher: Dispatcher,
    notifier: Notifier | None,
    result: CycleResult,
    when: datetime,
) -> tuple[bool, bool]:
    """Start a fix, write-ahead. Return ``(spent_a_slot, halt_the_cycle)``.

    ``spent_a_slot`` is True only if a session actually started: a launch that
    failed started nothing, and charging it would starve the other eligible
    fingerprints this run for work that never happened. ``halt_the_cycle`` is
    True when a save failed, so nothing more may be started or escalated.
    """
    disp = decision.disposition.value
    fp = entry.fingerprint

    # 1. Intent first, on disk, before the dispatcher is called.
    before = ledger.begin_dispatch(fp, cooldown_hours=cfg.cooldown_hours, now=when)
    if not _checkpoint(ledger, result):
        ledger.abort_dispatch(before)  # nothing was launched, so nothing is recorded as tried
        result.outcomes.append(_save_failed_outcome(sig, result))
        return False, True

    # 2. Call the dispatcher with a copy of the entry as it was before this
    #    attempt (so ``attempts`` is the number of fixes already tried).
    error = ""
    session_id: object
    try:
        # The dispatcher gets its OWN deep copy. ``before`` is the ledger's snapshot of the
        # state to go back to if the launch fails, and it must stay exactly as it was.
        session_id = dispatcher.dispatch(copy.deepcopy(before))
        _refuse_awaitable(session_id, "dispatch")
    except Exception as exc:
        logger.warning("dispatcher raised %s; treated as a failed launch", type(exc).__name__, exc_info=True)
        session_id, error = None, type(exc).__name__

    # 3. Record the result and save it.
    if session_id is None:
        # Nothing started. Undo the intent: a failed launch counts no attempt
        # (marking it tried would burn an attempt off the escalation ladder and
        # start the long cooldown for a fix that never ran), records no session
        # and takes no slot. But retrying at every run would call a broken
        # dispatcher forever, so the failure is counted: a short back-off
        # starts, and after max_launch_failures in a row the policy escalates
        # the fingerprint to a human.
        ledger.abort_dispatch(before)
        ledger.mark_launch_failed(fp, retry_hours=cfg.launch_retry_hours, now=when)
        result.launch_failed += 1
        failures = ledger.get(fp).launch_failures  # type: ignore[union-attr]
        result.outcomes.append(
            _outcome(
                sig,
                disp,
                f"launch failed ({failures} in a row); no attempt counted, backing off",
                ACTION_LAUNCH_FAILED,
                error=error,
            )
        )
        return False, not _checkpoint(ledger, result)

    ledger.confirm_dispatch(fp, session_id=session_id)  # a non-str id is converted with str() there
    recorded = ledger.get(fp)
    assert recorded is not None
    saved = _checkpoint(ledger, result)  # on failure the saved intent still marks the entry as started
    result.dispatched += 1
    result.outcomes.append(_outcome(sig, disp, decision.reason, ACTION_DISPATCHED, session_id=recorded.session_id))
    delivered, _ = _safe_notify(
        notifier,
        f"Fix started: {clean_text(sig.owner or '', 80)}",
        f"Started fix session {clean_text(recorded.session_id or '', 120)} for {clean_text(entry.kind, 120)} "
        f"on {clean_text(entry.surface, 120)} (attempt {recorded.attempts}). fingerprint={fp[:8]}.",
        "warning",
    )
    if not delivered:
        result.notify_failed += 1  # informational notice only; the fix is recorded either way
    return True, not saved


def _escalate(
    sig: Signal,
    entry: LedgerEntry,
    decision: Decision,
    ledger: RemediationLedger,
    escalator: Escalator,
    result: CycleResult,
    when: datetime,
) -> bool:
    """Hand a failure to a human, and mute it only if the hand-off was recorded.

    Returns True when the cycle must halt (the save after the hand-off failed).

    Unlike a fix, an escalation is **at least once**, not write-ahead: the
    escalator is called first and the muted state saved after. A process killed in
    between calls the escalator again after the restart, and if every save after
    the first of a cycle keeps failing, the hand-off is repeated once per cycle.
    For a human queue a repeat is safer than a lost hand-off; make the escalator
    idempotent on ``entry.fingerprint``.
    """
    disp = decision.disposition.value
    error = ""
    try:
        # A copy, like the dispatcher gets: an escalator that changes the live entry
        # (or adds a value JSON cannot hold to its ``detail``) must not be able to
        # make the ledger unsavable.
        handed_off = escalator.escalate(copy.deepcopy(entry), decision.reason)
        _refuse_awaitable(handed_off, "escalate")
        recorded = bool(handed_off)
    except Exception as exc:
        logger.warning("escalator raised %s; treated as not recorded", type(exc).__name__, exc_info=True)
        recorded, error = False, type(exc).__name__
    if not recorded:
        # Do NOT mute: the entry stays eligible and the escalation is retried
        # on the next run, instead of being silently dropped.
        result.escalation_failed += 1
        result.outcomes.append(_outcome(sig, disp, decision.reason, ACTION_ESCALATION_FAILED, error=error))
        return False
    ledger.mark_escalated(entry.fingerprint, now=when)
    result.escalated += 1
    result.outcomes.append(_outcome(sig, disp, decision.reason, ACTION_ESCALATED))
    return not _checkpoint(ledger, result)  # persist the hand-off at once, so it is not repeated


def _append(cycle_log: Path, result: CycleResult, when: datetime, max_rows: int, max_days: float) -> bool:
    record = asdict(result)
    record.pop("cycle_logged", None)  # not known until the append has happened
    return append_cycle(cycle_log, record, when, max_rows=max_rows, max_days=max_days)
