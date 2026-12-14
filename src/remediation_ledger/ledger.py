"""The remediation ledger: durable, fingerprint-keyed state for a fix loop.

The ledger is what makes an automated fix loop safe to run on a timer. It turns
a signal that keeps firing into an *edge-triggered* dispatch: a fingerprint that
is new, or a resolved one that came back, is acted on; a fingerprint the ledger
already knows is held back by cooldown, attempt limits and escalation. It also
remembers, across runs, which fixes are in flight and which failures have been
handed to a human.

The ledger stores state and applies transitions. It does not decide whether to
act; that is :mod:`remediation_ledger.policy`.

State machine (``LedgerEntry.status``)
--------------------------------------
``detected``
    A fingerprint was seen. In shadow mode (notify, never dispatch) an entry
    stops here after its one notification.
``dispatched``
    The intent to start a fix was recorded (and saved) *before* the dispatcher
    is called: write-ahead. ``attempts`` already counts it and the cooldown has
    started. It is transient: when the dispatcher returns a session id the entry
    becomes ``in_flight``; if the launch failed it goes back to what it was. An
    entry that stays ``dispatched`` means the process stopped (or the save after
    the launch failed) between the intent and the result, and it is treated as
    active, so nothing starts a second fix for it. See :meth:`begin_dispatch`.
``in_flight``
    A fix session is running. ``attempts`` counts it.
``resolved``
    The fingerprint was absent for K consecutive runs (hysteresis), or a reaper
    or an operator closed it. If it appears again, :meth:`observe` reopens it as
    ``detected`` (a regression); ``attempts`` is kept.
``escalated``
    Attempts are exhausted (or the failure is not auto-fixable). It has been
    handed to a human and is muted: the policy never dispatches it again.
``muted``
    Suppressed by an operator. Nothing in this package sets it; set
    ``entry.status = STATUS_MUTED`` and call :meth:`RemediationLedger.save`.
    No reaper touches it.

Durability
----------
The ledger is circuit-breaker state: per-fingerprint attempt counts, cooldown
windows and escalation flags. If it is deleted, every failure that is still
firing looks new, and the loop starts a fix session for each of them (a
*relaunch storm*). So :class:`RemediationLedger` refuses a path inside the
system temporary directory unless the caller passes ``allow_temporary=True``,
and :meth:`~RemediationLedger.save` replaces the file atomically.

Not thread-safe and not process-safe: one runner, one timer, no file lock.
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, Final

from ._filemode import open_like

logger = logging.getLogger(__name__)

UTC = timezone.utc

__all__ = [
    "COOLDOWN_HOURS_DEFAULT",
    "MAX_ATTEMPTS_DEFAULT",
    "RESOLUTION_GREEN_RUNS_DEFAULT",
    "STATUS_DETECTED",
    "STATUS_DISPATCHED",
    "STATUS_ESCALATED",
    "STATUS_IN_FLIGHT",
    "STATUS_MUTED",
    "STATUS_RESOLVED",
    "LedgerEntry",
    "RemediationLedger",
    "EntryNotSavableError",
    "TemporaryPathError",
    "check_observation",
    "coerce_session_id",
    "count_detail_containers",
]

STATUS_DETECTED: Final[str] = "detected"
STATUS_DISPATCHED: Final[str] = "dispatched"
STATUS_IN_FLIGHT: Final[str] = "in_flight"
STATUS_RESOLVED: Final[str] = "resolved"
STATUS_ESCALATED: Final[str] = "escalated"
STATUS_MUTED: Final[str] = "muted"

_ALL_STATUSES: Final[frozenset[str]] = frozenset(
    {STATUS_DETECTED, STATUS_DISPATCHED, STATUS_IN_FLIGHT, STATUS_RESOLVED, STATUS_ESCALATED, STATUS_MUTED}
)
# A fix session is (believed to be) live.
_ACTIVE_STATUSES: Final[frozenset[str]] = frozenset({STATUS_DISPATCHED, STATUS_IN_FLIGHT})
# The policy never dispatches from these: a human owns them.
_MUTE_STATUSES: Final[frozenset[str]] = frozenset({STATUS_ESCALATED, STATUS_MUTED})

COOLDOWN_HOURS_DEFAULT: Final[float] = 2.0
MAX_ATTEMPTS_DEFAULT: Final[int] = 3
RESOLUTION_GREEN_RUNS_DEFAULT: Final[int] = 2


class TemporaryPathError(ValueError):
    """The ledger path is inside the system temporary directory."""


class EntryNotSavableError(ValueError):
    """One ledger entry cannot be written to the ledger file.

    Raised by :meth:`RemediationLedger.save` before anything is written. The
    message names the entry (the first 8 characters of its fingerprint) and the
    kind of problem, never the entry's content. While one entry cannot be saved,
    no save succeeds, so nothing is started or escalated until it is fixed.
    """

    def __init__(self, fingerprint: str, cause: str) -> None:
        super().__init__(f"entry {fingerprint[:8]} cannot be saved ({cause})")
        self.fingerprint = fingerprint
        self.cause = cause


# The one set of json.dumps arguments. save() writes the ledger with them, and the
# boundary check encodes ``detail`` with them, so a value the boundary accepts is a
# value save() can write. ensure_ascii=True keeps the file pure ASCII, and
# allow_nan=False keeps it strict JSON (NaN and Infinity are refused).
_JSON_KWARGS: Final[dict[str, Any]] = {"indent": 2, "sort_keys": True, "ensure_ascii": True, "allow_nan": False}

# Limits on what is stored. Each guards a way a value that looked fine at the
# boundary could break every later save or load.
MAX_DETAIL_DEPTH: Final[int] = 64  # levels of nesting in ``detail`` (the dict itself is level 1)
MAX_DETAIL_CONTAINERS: Final[int] = 100_000  # dicts and lists in ``detail``
MAX_COUNT: Final[int] = 10**15  # one observation's ``count``
MAX_SESSION_ID_LENGTH: Final[int] = 500  # characters kept of a session id
# An integer inside ``detail`` (a value or a key) may have at most this many bits: about
# 600 decimal digits. Python can be configured to refuse converting an int of more than
# 640 digits to or from text (PYTHONINTMAXSTRDIGITS, -X int_max_str_digits), and a
# ledger written by one interpreter must be readable by another.
MAX_INT_BITS: Final[int] = 2000
# A file that nests deeper than this was not written by this library (its deepest ledger is about 66 levels, and
# ``detail`` is capped at 64), so a decode that hit the recursion limit on it is not retried on a new thread.
_RETRY_MAX_DEPTH: Final[int] = 100


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------


def _resolve_now(now: datetime | None) -> datetime:
    """Return ``now`` (must be timezone-aware) or the current UTC time."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("`now` must be timezone-aware (a naive datetime would be read as local time)")
    return now


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp; ``None`` for empty or unparseable input.

    A timestamp without an offset is read as UTC, so a hand-edited value cannot
    make a comparison against an aware ``now`` raise.
    """
    if not value:
        return None
    if value.endswith(("Z", "z")):  # Python 3.10 does not read a trailing Z; 3.11+ does
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def coerce_session_id(session_id: object) -> str | None:
    """Return a session id as a ``str`` (or ``None``), never raising.

    A dispatcher may return a job number, a process id or a UUID. Recording it
    as it is would put a non-string in the ledger file, which the next load
    refuses (the whole file is quarantined). Refusing the id instead would treat
    a session that really started as a failed launch and start it again. So any
    non-``None`` value is converted with ``str()``; if even that raises, a
    placeholder naming the type is used. The result is always an exact ``str``
    of at most 500 characters, also when the id is a ``str`` subclass.
    """
    if session_id is None:
        return None
    try:
        # str.__str__ gives an exact str even for a subclass, so the slice below never
        # runs a method the subclass overrides.
        text = str.__str__(session_id) if isinstance(session_id, str) else str.__str__(str(session_id))
    except Exception:  # an object whose __str__ raises still started a session
        return f"<unprintable {type(session_id).__name__}>"
    return text[:MAX_SESSION_ID_LENGTH]


def check_observation(
    *,
    fingerprint: object,
    kind: object,
    surface: object,
    owner: object,
    count: object,
    detail: object,
    what: str,
) -> tuple[str, str, str, str | None, int, dict[str, Any]]:
    """Validate one observation; return ``(fingerprint, kind, surface, owner, count, detail)``.

    ``fingerprint`` must be a non-empty ``str``; ``kind`` and ``surface`` must be
    ``str`` (an empty ``kind`` means "unclassified" and goes to a human);
    ``owner`` must be ``str`` or ``None``, and a blank string is returned as
    ``None``; ``count`` must be an ``int`` (not a ``bool``) from 0 to 10**15;
    ``detail`` must be a ``dict`` that encodes with exactly the ``json.dumps``
    arguments :meth:`RemediationLedger.save` uses (string-comparable keys, no NaN
    or Infinity), nested at most 64 levels, with at most 100,000 dicts and lists
    and no integer of more than about 600 digits.

    Everything returned is an exact builtin: a ``str`` or ``int`` subclass is
    converted to a plain ``str`` or ``int`` (so an overridden method cannot run
    later inside the ledger), and ``detail`` is what the ledger file will hold: a
    deep copy, with keys turned into strings and tuples into lists. Anything else
    raises ``TypeError`` or ``ValueError`` naming ``what`` and the field, before
    any state changes.
    """
    for name, value in (("fingerprint", fingerprint), ("kind", kind), ("surface", surface)):
        if not isinstance(value, str):
            raise TypeError(f"{what}: {name} must be a str, got {type(value).__name__}")
    assert isinstance(fingerprint, str) and isinstance(kind, str) and isinstance(surface, str)
    fingerprint, kind, surface = str.__str__(fingerprint), str.__str__(kind), str.__str__(surface)
    if not fingerprint:
        raise ValueError(f"{what}: fingerprint must not be empty")
    if owner is not None and not isinstance(owner, str):
        raise TypeError(f"{what}: owner must be a str or None, got {type(owner).__name__}")
    clean_owner = None if owner is None else str.__str__(owner)
    if clean_owner is not None and not clean_owner.strip():
        clean_owner = None
    if isinstance(count, bool) or not isinstance(count, int):
        raise TypeError(f"{what}: count must be an int, got {type(count).__name__}")
    exact_count = int.__int__(count)
    if not 0 <= exact_count <= MAX_COUNT:
        raise ValueError(f"{what}: count must be between 0 and 10**15")
    if not isinstance(detail, dict):
        raise TypeError(f"{what}: detail must be a dict, got {type(detail).__name__}")
    try:
        _check_detail_shape(detail)  # bounds the work below, whatever the dict holds
        # Encode with exactly the arguments save() uses, and keep the decoded result:
        # a deep copy that is normalised the way the file will hold it (int keys become
        # strings), so nothing the caller still holds can change it later.
        clean_detail = json.loads(json.dumps(detail, **_JSON_KWARGS))
        _check_detail_shape(clean_detail)  # the plain copy is what is stored, so it is what must pass
    except Exception as exc:  # a hostile dict subclass can raise anything
        raise TypeError(f"{what}: detail must be JSON-serialisable ({_detail_problem(exc)})") from exc
    return fingerprint, kind, surface, clean_owner, exact_count, clean_detail


class _DetailShapeError(ValueError):
    """``detail`` is nested too deeply (or is circular) or holds too many containers."""


def _detail_problem(exc: Exception) -> str:
    """A short reason a ``detail`` was refused, safe to show: fixed phrases, never the exception's own text.

    The exception text of a hostile dict subclass can say anything, and the encoder's own text can
    quote a value, so only the exception *type* and a few fixed phrases chosen by what the standard
    encoder is known to say are used. An unrecognised problem is reported by its exception type.
    """
    if isinstance(exc, _DetailShapeError):
        return str(exc)
    try:
        text = str(exc)
    except Exception:  # a hostile exception whose __str__ raises must not change what Signal() raises
        return type(exc).__name__
    if isinstance(exc, TypeError):
        if "'<' not supported" in text or "'>' not supported" in text:
            return "keys of different types cannot be sorted; use only str keys"
        if text.startswith("keys must be"):
            return "a key that is not a str, int, float, bool or None"
        if "is not JSON serializable" in text:
            return "a value of a type JSON cannot hold"
    elif isinstance(exc, ValueError):
        if text.startswith("Circular reference"):
            return "a circular reference"
        if text.startswith("Out of range float"):
            return "NaN or Infinity"
    return type(exc).__name__


def _check_detail_shape(detail: object) -> None:
    """Refuse a ``detail`` that is too deep or too large, without recursing.

    Python's recursion limit at the moment of a call depends on how deep the
    caller already is, so relying on ``RecursionError`` would accept at one place
    what fails at another (and copying a deep structure can itself overflow). A
    fixed cap, checked with an explicit stack, does not move. A circular
    reference is just infinite depth, so it is refused here too. The same walk
    refuses more than 100,000 dicts and lists, and an integer (value or key) of
    more than about 600 digits, which some interpreters cannot read back.
    """
    stack: list[tuple[object, int]] = [(detail, 1)]
    containers = 0
    while stack:
        node, level = stack.pop()
        containers += 1
        if level > MAX_DETAIL_DEPTH:
            raise _DetailShapeError(f"nested more than {MAX_DETAIL_DEPTH} levels, or circular")
        if containers > MAX_DETAIL_CONTAINERS:
            raise _DetailShapeError(f"more than {MAX_DETAIL_CONTAINERS} dicts and lists")
        if isinstance(node, dict):
            children: Any = node.values()
            for key in node:
                _check_int_size(key)
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, level + 1))
            else:
                _check_int_size(child)


def _check_int_size(value: object) -> None:
    if isinstance(value, int) and value.bit_length() > MAX_INT_BITS:
        raise _DetailShapeError(f"an integer of more than about {MAX_INT_BITS * 3 // 10} digits")


def count_detail_containers(value: object) -> int:
    """Number of dicts and lists in ``value`` (itself included), counted without recursion.

    The same count :func:`check_observation` caps at 100,000: ``0`` for a number or a string.
    Counting stops one past the cap, so a circular structure ends there instead of running forever.
    """
    stack = [value]
    count = 0
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        count += 1
        if count > MAX_DETAIL_CONTAINERS:
            break
        stack.extend(child for child in children if isinstance(child, (dict, list, tuple)))
    return count


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class LedgerEntry:
    """One tracked fingerprint.

    ``kind`` is the class of failure (for example an exception class or an
    alert rule), ``surface`` is where it happens (an endpoint, a job, a host),
    and ``owner`` is who is expected to fix it. ``detail`` is free-form and must
    be JSON-serialisable. All timestamps are ISO-8601 strings in UTC.
    """

    fingerprint: str
    kind: str
    surface: str
    status: str
    first_seen: str
    last_seen: str
    owner: str | None = None
    occurrences: int = 0
    attempts: int = 0
    session_id: str | None = None
    cooldown_until: str | None = None
    resolved_at: str | None = None
    green_runs: int = 0
    shadow: bool = False
    last_notified: str | None = None
    launch_failures: int = 0  # consecutive launches the dispatcher failed to start; reset by a successful one
    detail: dict[str, Any] = field(default_factory=dict)

    def in_cooldown(self, now: datetime) -> bool:
        """True when ``cooldown_until`` parses and is still in the future at ``now``.

        An unparseable value counts as *no cooldown*: the entry stays eligible
        rather than blocked forever by a value nobody can read.
        """
        ref = _resolve_now(now)  # validated even when there is no cooldown to compare against
        until = _parse_iso(self.cooldown_until)
        return until is not None and ref < until

    @property
    def is_active(self) -> bool:
        """True when a fix session is live (status ``dispatched`` or ``in_flight``)."""
        return self.status in _ACTIVE_STATUSES

    @property
    def is_muted(self) -> bool:
        """True when a human owns the entry (``escalated`` or ``muted``)."""
        return self.status in _MUTE_STATUSES


# ---------------------------------------------------------------------------
# Row decoding (strict: a malformed row makes the whole file "corrupt")
# ---------------------------------------------------------------------------


def _str_field(row: dict[str, Any], key: str, default: str = "") -> str:
    value = row.get(key, default)
    if not isinstance(value, str):
        raise ValueError(f"field {key!r} must be a string, got {type(value).__name__}")
    return value


def _opt_str_field(row: dict[str, Any], key: str) -> str | None:
    value = row.get(key)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"field {key!r} must be a string or null, got {type(value).__name__}")
    return value


def _int_field(row: dict[str, Any], key: str) -> int:
    value = row.get(key, 0)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"field {key!r} must be an integer, got {type(value).__name__}")
    return value


def _entry_from_dict(fingerprint: str, row: Any) -> LedgerEntry:
    """Rebuild an entry from its JSON row; missing keys take defaults.

    Any value of the wrong type, or a status this package does not know, raises
    ``ValueError``. A row that is only half understood must not be acted on: an
    unknown status would be treated as "not active, not muted" and could be
    dispatched again.
    """
    if not isinstance(row, dict):
        raise ValueError(f"row for {fingerprint!r} is {type(row).__name__}, expected an object")
    status = _str_field(row, "status", STATUS_DETECTED)
    if status not in _ALL_STATUSES:
        raise ValueError(f"row for {fingerprint!r} has unknown status {status!r}")
    shadow = row.get("shadow", False)
    if not isinstance(shadow, bool):
        raise ValueError("field 'shadow' must be a boolean")
    detail = row.get("detail", {})
    if not isinstance(detail, dict):
        raise ValueError("field 'detail' must be an object")
    _check_detail_shape(detail)  # a nesting this version would not have written is not trusted either
    return LedgerEntry(
        fingerprint=fingerprint,
        kind=_str_field(row, "kind"),
        surface=_str_field(row, "surface"),
        status=status,
        first_seen=_str_field(row, "first_seen"),
        last_seen=_str_field(row, "last_seen"),
        owner=_opt_str_field(row, "owner"),
        occurrences=_int_field(row, "occurrences"),
        attempts=_int_field(row, "attempts"),
        session_id=_opt_str_field(row, "session_id"),
        cooldown_until=_opt_str_field(row, "cooldown_until"),
        resolved_at=_opt_str_field(row, "resolved_at"),
        green_runs=_int_field(row, "green_runs"),
        shadow=shadow,
        last_notified=_opt_str_field(row, "last_notified"),
        launch_failures=_int_field(row, "launch_failures"),
        detail=dict(detail),
    )


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


class RemediationLedger:
    """Load, mutate and persist per-fingerprint remediation state.

    Not thread-safe and not process-safe; run one instance from one runner on a
    timer. There is no file lock: two runners sharing a file overwrite each
    other's changes.

    Args:
        path: The ledger JSON file. It is read on construction; a missing file
            is an empty ledger.
        allow_temporary: By default a ``path`` inside the system temporary
            directory (``tempfile.gettempdir()``) raises
            :class:`TemporaryPathError`, because a temporary directory is
            routinely cleaned and a deleted ledger causes a relaunch storm
            (see the module docstring). Pass ``True`` for tests and throwaway
            simulations.

    A ledger file that is not valid JSON or UTF-8, is not a JSON object, or holds
    a row this version cannot understand is moved aside to
    ``<name>.corrupt-<UTC timestamp>`` and the ledger starts empty. A file that
    exists but cannot be *read* (permission denied, an I/O error) is not treated
    as corrupt: the ``OSError`` is raised and the file is left where it is. The move
    keeps the evidence: the next :meth:`save` would otherwise overwrite the old
    attempt counts and escalation flags. A warning is logged. Starting empty
    does mean those counts and flags are not in effect, so a burst of "new"
    fingerprints after a quarantine is expected, and is what the mass-failure
    breaker is for.
    """

    def __init__(self, path: Path | str, *, allow_temporary: bool = False) -> None:
        # Resolved once, here: a relative path is made absolute (so a later chdir
        # does not move the ledger) and a symlink is followed (so a save writes
        # the file the link points to instead of replacing the link).
        self.path: Path = Path(path).resolve()
        if self.path.is_dir():
            raise IsADirectoryError(f"ledger path {self.path} is a directory; pass the path of the JSON file")
        if not allow_temporary:
            _refuse_temporary(self.path)
        self._entries: dict[str, LedgerEntry] = {}
        self._load()

    # -- persistence -------------------------------------------------------

    def _load(self) -> None:
        # A file that is not there is a new ledger. A file that is there but cannot be
        # read (permission denied, an I/O error, a flaky network file system) is NOT
        # the same as a corrupt one: the OSError propagates out of the constructor,
        # because replacing a good ledger with an empty one would lose every attempt
        # count and escalation flag, which is exactly what makes a loop relaunch.
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            self._entries = {}
            return
        try:
            raw = _loads_with_stack_retry(data.decode("utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"ledger root is {type(raw).__name__}, expected an object")
            entries = {fp: _entry_from_dict(fp, row) for fp, row in raw.items()}
        except (ValueError, RecursionError) as exc:
            # Bad content only. JSONDecodeError and UnicodeDecodeError are ValueErrors.
            self._quarantine_corrupt(exc)
            self._entries = {}
            return
        self._entries = entries

    def _quarantine_corrupt(self, exc: BaseException) -> Path | None:
        """Rename the bad file to ``<name>.corrupt-<UTC stamp>``; return the new path.

        Returns ``None`` (after an ERROR log) when the rename itself fails. The
        ledger then starts empty exactly as it would have, but loudly.
        """
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        target = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        try:
            suffix = 0
            while target.exists():  # two corruptions in one second must not overwrite each other
                suffix += 1
                target = self.path.with_name(f"{self.path.name}.corrupt-{stamp}-{suffix}")
            os.replace(self.path, target)
        except OSError as move_exc:
            logger.error(
                "remediation ledger %s is corrupt (%s) and could NOT be quarantined (%s); "
                "starting empty - the next save() will overwrite it",
                self.path,
                type(exc).__name__,
                type(move_exc).__name__,
            )
            return None
        logger.warning(
            "remediation ledger %s has content that cannot be parsed (%s); quarantined to %s and starting empty - "
            "attempt counts and escalated/muted flags in the old file are NOT in effect",
            self.path,
            type(exc).__name__,
            target,
        )
        return target

    def save(self) -> None:
        """Write every entry to ``self.path`` atomically.

        The JSON is built first, written to a ``.tmp`` sibling, flushed to disk
        and then moved over the ledger with ``os.replace``, so a crash leaves
        either the old file or the new one, never half of each. If anything
        fails, the old file is untouched and the ``.tmp`` file is removed. The new
        file has the permission bits of the file it replaces (a ``chmod 600`` on
        the ledger survives); a ledger that did not exist yet gets the process's
        default permissions.

        Before anything is written, every row is checked against the rules the
        loader applies. A ledger this version could not read back is never
        written, because the next load would quarantine the whole file.

        The whole ledger is one file, so **one entry that cannot be saved stops
        every save** until it is fixed. Entries built through :meth:`observe` or
        :class:`~remediation_ledger.cycle.Signal` cannot be like that; one can
        only come from changing an entry (or its ``detail``) directly. The error
        names the entry.

        Raises:
            EntryNotSavableError: (a ``ValueError``) an entry would not load back
                (a wrongly typed field, an unknown status, too deep a ``detail``),
                or its ``detail`` cannot be encoded (a value JSON cannot hold, NaN,
                a circular reference).
            OSError: the file could not be written.
        """
        payload: dict[str, dict[str, Any]] = {}
        for fp, entry in sorted(self._entries.items()):
            try:
                row = asdict(entry)
                _entry_from_dict(fp, row)  # a row the loader would refuse is never written
            except (TypeError, ValueError, RecursionError) as exc:
                raise EntryNotSavableError(fp, type(exc).__name__) from exc
            payload[fp] = row
        try:
            text = json.dumps(payload, **_JSON_KWARGS)
        except (TypeError, ValueError, RecursionError) as exc:
            culprit = next((fp for fp, row in payload.items() if not _encodes(row)), None)
            raise EntryNotSavableError(culprit or "(unknown)", type(exc).__name__) from exc
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        try:
            with open_like(tmp_path, self.path, binary=False) as fh:  # keeps the permission bits of the old file
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    # -- accessors ---------------------------------------------------------

    def get(self, fingerprint: str) -> LedgerEntry | None:
        """Return the entry for ``fingerprint``, or ``None`` when it is untracked."""
        return self._entries.get(fingerprint)

    def all_entries(self) -> list[LedgerEntry]:
        """Return a snapshot list of every entry, in insertion order."""
        return list(self._entries.values())

    def count_active(self) -> int:
        """Number of entries with a live fix session."""
        return sum(1 for e in self._entries.values() if e.is_active)

    def active_fingerprints(self) -> list[str]:
        """Fingerprints of the entries that currently hold a live fix session."""
        return [fp for fp, e in self._entries.items() if e.is_active]

    def oldest_active_hours(self, now: datetime | None = None) -> float | None:
        """Hours since the oldest live fix session was started; ``None`` when there is none.

        Measured from the dispatch time (``last_notified``), which is what
        :meth:`reap_stale_active` uses. An active entry whose dispatch time cannot be
        read is counted by :meth:`count_active` but has no age here.
        """
        ref = _resolve_now(now)
        ages = []
        for entry in self._entries.values():
            started = _parse_iso(entry.last_notified) if entry.is_active else None
            if started is not None:
                ages.append((ref - started).total_seconds() / 3600.0)
        return max(ages) if ages else None

    # -- transitions -------------------------------------------------------

    def observe(
        self,
        *,
        fingerprint: str,
        kind: str,
        surface: str,
        owner: str | None = None,
        count: int = 1,
        detail: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> LedgerEntry:
        """Create or touch the entry for a fingerprint seen in the current run.

        A new fingerprint lands in ``detected``. An existing one gets its
        ``last_seen`` refreshed, ``count`` added to ``occurrences`` and its
        green-run streak reset (it fired, so it is not green). ``owner`` is
        filled in only if the entry has none, and ``kind`` and ``surface`` are
        never changed: they are those of the first sighting for the life of the
        entry. The policy reads ``kind`` and ``surface`` from the entry, so a
        failure whose kind or surface can change should have them in its
        fingerprint (a change then starts a new entry), and a changed owner is
        changed in the ledger by hand.

        ``detail`` **replaces** the entry's ``detail`` when the observation
        carries one (a non-empty dict); an observation with no detail leaves it
        as it is. Detail is not merged across observations: the state the ledger
        keeps is always one observation's detail, so it stays inside the caps that
        were checked for that observation however many times a fingerprint is seen.

        A ``resolved`` entry that is seen again is a regression: it is reopened
        as ``detected`` and its notification state is cleared so the regression
        notifies once. ``attempts`` and ``cooldown_until`` are kept, so the
        cooldown and the attempt limit still apply to the reopened entry.

        This does not decide anything; that is the policy's job.

        A blank ``owner`` counts as no owner.

        Raises:
            TypeError: a field has the wrong type, or ``detail`` is not
                JSON-serialisable.
            ValueError: ``fingerprint`` is empty, ``count`` is negative or
                ``now`` is naive.

        Nothing changes when it raises.
        """
        fingerprint, kind, surface, clean_owner, count, clean_detail = check_observation(
            fingerprint=fingerprint,
            kind=kind,
            surface=surface,
            owner=owner,
            count=count,
            detail={} if detail is None else detail,
            what="observe()",
        )
        ts = _resolve_now(now)
        iso = _iso(ts)
        entry = self._entries.get(fingerprint)
        if entry is None:
            entry = LedgerEntry(
                fingerprint=fingerprint,
                kind=kind,
                surface=surface,
                status=STATUS_DETECTED,
                first_seen=iso,
                last_seen=iso,
                owner=clean_owner,
                occurrences=count,
                detail=clean_detail,
            )
            self._entries[fingerprint] = entry
            return entry
        entry.last_seen = iso
        entry.occurrences += count
        entry.green_runs = 0
        if clean_owner and not entry.owner:
            entry.owner = clean_owner
        if clean_detail:
            entry.detail = clean_detail
        if entry.status == STATUS_RESOLVED:
            entry.status = STATUS_DETECTED
            entry.resolved_at = None
            entry.shadow = False
            entry.last_notified = None
        return entry

    def mark_shadow(self, fingerprint: str, *, now: datetime | None = None) -> None:
        """Record that a shadow ("would dispatch") notification was sent.

        Sets ``last_notified``, which is what keeps shadow mode to one
        notification per fingerprint. Raises ``KeyError`` for an unknown
        fingerprint.
        """
        entry = self._entries[fingerprint]
        entry.shadow = True
        entry.last_notified = _iso(_resolve_now(now))

    def mark_dispatched(
        self,
        fingerprint: str,
        *,
        session_id: str | None,
        cooldown_hours: float = COOLDOWN_HOURS_DEFAULT,
        now: datetime | None = None,
    ) -> None:
        """Record that a fix session was launched, in one step.

        The entry becomes ``in_flight``, ``attempts`` goes up by one, a
        cooldown starts and ``launch_failures`` is reset to zero.
        ``last_notified`` doubles as the dispatch time that
        :meth:`reap_stale_active` measures from. This is :meth:`begin_dispatch`
        followed by :meth:`confirm_dispatch`; :func:`~remediation_ledger.cycle.run_cycle`
        uses the two halves, with a save in between. A ``session_id`` that is
        not a ``str`` is converted with ``str()`` (see :func:`coerce_session_id`).
        Raises ``KeyError`` for an unknown fingerprint.
        """
        self.begin_dispatch(fingerprint, cooldown_hours=cooldown_hours, now=now)
        self.confirm_dispatch(fingerprint, session_id=session_id)

    def begin_dispatch(
        self,
        fingerprint: str,
        *,
        cooldown_hours: float = COOLDOWN_HOURS_DEFAULT,
        now: datetime | None = None,
    ) -> LedgerEntry:
        """Record the *intent* to start a fix (the write-ahead half of a dispatch).

        Call this, then :meth:`save`, and only then call the dispatcher. The
        entry becomes ``dispatched`` with ``attempts`` + 1, the cooldown started,
        ``launch_failures`` reset and the dispatch time in ``last_notified``.
        If the save fails, nothing may be launched: undo with
        :meth:`abort_dispatch`. If the process dies between the save and the
        result, the entry stays ``dispatched`` and counts as active, so no run
        starts a second fix for it.

        Returns a copy of the entry as it was *before* this call; pass it to
        :meth:`abort_dispatch` to restore that state exactly. Raises ``KeyError``
        for an unknown fingerprint.
        """
        ts = _resolve_now(now)
        entry = self._entries[fingerprint]
        cooldown_until = _iso(ts + timedelta(hours=cooldown_hours))  # may overflow: do it before changing anything
        before = copy.deepcopy(entry)
        entry.status = STATUS_DISPATCHED
        entry.attempts += 1
        entry.launch_failures = 0
        entry.session_id = None
        entry.shadow = False
        entry.cooldown_until = cooldown_until
        entry.last_notified = _iso(ts)
        return before

    def confirm_dispatch(self, fingerprint: str, *, session_id: str | None) -> None:
        """Record the dispatcher's result for an entry begun with :meth:`begin_dispatch`.

        The entry becomes ``in_flight`` with the session id. Anything that is not
        a ``str`` is converted with ``str()``, so a dispatcher that returns a job
        number or a UUID is recorded rather than corrupting the file. Raises
        ``KeyError`` for an unknown fingerprint.
        """
        entry = self._entries[fingerprint]
        entry.status = STATUS_IN_FLIGHT
        entry.session_id = coerce_session_id(session_id)

    def abort_dispatch(self, before: LedgerEntry) -> None:
        """Undo :meth:`begin_dispatch`: put the entry back to the state ``before`` captured.

        Used when the intent could not be saved (nothing was launched) and when
        the launch failed (a failed launch counts no attempt). The entry object
        already in the ledger is updated in place from a copy of ``before``.
        """
        current = self._entries[before.fingerprint]
        current.__dict__.update(copy.deepcopy(before).__dict__)

    def mark_launch_failed(
        self,
        fingerprint: str,
        *,
        retry_hours: float,
        now: datetime | None = None,
    ) -> None:
        """Record that the dispatcher failed to start a fix.

        ``launch_failures`` goes up by one and a short cooldown
        (``retry_hours``) starts, so the next runs back off instead of calling
        the dispatcher again at once. Nothing else changes: ``attempts`` is not
        counted (no fix ran, so it must not use up the ladder of real attempts),
        the status stays as it was, and no session is recorded, so the entry
        takes no concurrency slot. The policy escalates the fingerprint once
        ``launch_failures`` reaches ``PolicyConfig.max_launch_failures``.
        Raises ``KeyError`` for an unknown fingerprint.
        """
        ts = _resolve_now(now)
        entry = self._entries[fingerprint]
        entry.launch_failures += 1
        entry.cooldown_until = _iso(ts + timedelta(hours=retry_hours))

    def mark_escalated(self, fingerprint: str, *, now: datetime | None = None) -> None:
        """Hand the fingerprint to a human: mute it so the policy stops dispatching it.

        Call this only after the escalation was actually recorded (see
        :class:`~remediation_ledger.protocols.Escalator`). An escalation that
        failed must leave the entry as it was, so it is retried on the next run
        instead of being silently dropped. Raises ``KeyError`` for an unknown
        fingerprint.
        """
        entry = self._entries[fingerprint]
        entry.status = STATUS_ESCALATED
        entry.resolved_at = None
        entry.last_notified = _iso(_resolve_now(now))

    def record_green_run(
        self,
        fingerprint: str,
        *,
        threshold: int = RESOLUTION_GREEN_RUNS_DEFAULT,
        now: datetime | None = None,
    ) -> bool:
        """Count one run in which an active fingerprint did not appear.

        Only active (``dispatched`` / ``in_flight``) entries advance. When the
        count of consecutive green runs reaches ``threshold`` the entry becomes
        ``resolved`` (hysteresis: one quiet window is not a fix). ``attempts`` is
        kept. Returns ``True`` when this call resolved the entry.
        """
        entry = self._entries.get(fingerprint)
        if entry is None or not entry.is_active:
            return False
        entry.green_runs += 1
        if entry.green_runs >= threshold:
            entry.status = STATUS_RESOLVED
            entry.resolved_at = _iso(_resolve_now(now))
            entry.session_id = None
            entry.launch_failures = 0
            return True
        return False

    def resolve_fingerprint(
        self,
        fingerprint: str,
        *,
        now: datetime | None = None,
        allow_active: bool = False,
    ) -> bool:
        """Close one fingerprint by hand (an operator clearing a failure fixed elsewhere).

        Use this rather than editing the JSON by hand: a hand-edited ledger is
        easy to leave inconsistent. The entry becomes ``resolved`` with
        ``session_id`` cleared and ``green_runs`` reset; ``attempts`` is kept and
        a later recurrence reopens it through :meth:`observe`.

        Returns ``False`` for an unknown fingerprint. It also returns ``False``
        for an active entry unless ``allow_active=True``: a live session may
        still be working on it, and closing it would record a running incident
        as handled.
        """
        entry = self._entries.get(fingerprint)
        if entry is None:
            return False
        if entry.is_active and not allow_active:
            return False
        entry.status = STATUS_RESOLVED
        entry.resolved_at = _iso(_resolve_now(now))
        entry.session_id = None
        entry.green_runs = 0
        entry.launch_failures = 0
        return True

    # -- reapers -----------------------------------------------------------
    #
    # A reaper closes or releases entries that no run will ever move on its own.
    # Each one is disabled by a non-positive threshold, and each has a deliberate
    # failure direction (what it does when a timestamp is missing or the caller
    # lacks information), stated in its docstring and covered by a test.

    def reap_stale_active(
        self,
        *,
        stale_hours: float,
        restrict_to: frozenset[str] | set[str] | None = None,
        now: datetime | None = None,
    ) -> list[str]:
        """Release active entries whose fix session is *presumed* dead, by age.

        A session that hung or crashed while its failure kept firing, or a
        process that stopped between the intent and the result of a dispatch,
        leaves the entry active forever. It then holds a concurrency slot
        permanently (:meth:`count_active` never drops) and nothing else will
        move it. An entry active for longer than ``stale_hours`` is released.

        This is a guess from the dispatch time, not knowledge. The ledger cannot
        see the session. If a session is still working after ``stale_hours``, it
        is released anyway, and the policy may then start a second, concurrent
        fix for the same failure. Set ``stale_hours`` longer than your longest
        fix session. The cooldown is *kept* on release, so the earliest second
        launch is at the later of ``stale_hours`` and ``cooldown_hours`` after the
        first.

        ``restrict_to`` limits the reap to fingerprints still present in the
        current signal read (pass the fingerprints seen this run). That is what
        tells *stuck* from *resolving*: an active entry whose failure has
        stopped firing is on its way to ``resolved`` through
        :meth:`record_green_run` and must not be reaped. Only an entry whose
        failure is still firing past the timeout is stuck. ``None`` makes every
        stale entry eligible.

        A released entry goes back to ``detected`` with ``session_id`` cleared,
        so the policy re-evaluates it. ``attempts`` is kept, so a failure that
        never gets fixed still reaches the attempt limit and is escalated
        instead of being retried forever. ``cooldown_until`` and
        ``last_notified`` are kept too (the latter so shadow-mode deduplication
        still holds).

        Fail-safe direction: an active entry with no readable dispatch time is
        treated as stale and released. A stuck slot is the worse outcome here.
        This is the opposite of :meth:`reap_stale_escalated` and
        :meth:`reap_stale_detected`, where closing an entry is the worse one.

        ``stale_hours <= 0`` disables the reaper. Returns the released
        fingerprints.
        """
        if stale_hours <= 0:
            return []
        ref = _resolve_now(now)
        reaped: list[str] = []
        for fp, entry in self._entries.items():
            if not entry.is_active:
                continue
            if restrict_to is not None and fp not in restrict_to:
                continue
            started = _parse_iso(entry.last_notified)
            age_h = (ref - started).total_seconds() / 3600.0 if started is not None else stale_hours + 1.0
            if age_h > stale_hours:
                entry.status = STATUS_DETECTED
                entry.session_id = None
                reaped.append(fp)
        return reaped

    def reap_stale_escalated(
        self,
        *,
        stale_days: float,
        recovered_fingerprints: frozenset[str] | set[str] | None,
        now: datetime | None = None,
    ) -> list[str]:
        """Resolve escalated entries whose failure has confirmably recovered.

        ``escalated`` is terminal and muted, and no other path leaves it. An
        entry whose failure has since gone away, or whose fingerprint was
        superseded by a change of fingerprint scheme and can never be seen
        again, would stay escalated forever. This closes exactly those, and only
        on confirmation. Never resolve on ignorance: a wrongly open escalation
        is noise, while a wrongly closed one hides a live incident from the
        person who needs to see it.

        * ``recovered_fingerprints`` is computed by the caller: the escalated
          fingerprints whose underlying failure is positively confirmed to be no
          longer happening. Being absent from a signal read is not confirmation
          (the read may have been blind to it). An entry not in this set is
          never resolved. ``None`` means the caller has no recovery signal at
          all, and nothing is reaped.
        * The entry must also have been quiet for ``stale_days``
          (``now - last_seen >= stale_days``), so a failure that only just went
          green, and may be flapping, is not trusted yet.

        Fail-safe direction: a ``last_seen`` that is missing or unparseable
        counts as *not quiet*, and the entry stays escalated.

        Only ``escalated`` entries are eligible; an operator's ``muted`` entry is
        a deliberate decision and is never touched. A reaped entry becomes
        ``resolved`` with ``resolved_at`` set. ``attempts`` is kept, so a genuine
        regression is escalated again at once rather than starting the dispatch
        ladder over.

        ``stale_days <= 0`` disables the reaper. Returns the resolved
        fingerprints.
        """
        if stale_days <= 0 or recovered_fingerprints is None:
            return []
        ref = _resolve_now(now)
        resolved: list[str] = []
        for fp, entry in self._entries.items():
            if entry.status != STATUS_ESCALATED:
                continue
            if fp not in recovered_fingerprints:
                continue
            last_seen = _parse_iso(entry.last_seen)
            if last_seen is None:
                continue
            quiet_days = (ref - last_seen).total_seconds() / 86400.0
            if quiet_days < stale_days:
                continue
            entry.status = STATUS_RESOLVED
            entry.resolved_at = _iso(ref)
            entry.session_id = None
            entry.launch_failures = 0
            resolved.append(fp)
        return resolved

    def reap_stale_detected(
        self,
        *,
        quiet_days: float,
        present_fingerprints: frozenset[str] | set[str] | None = None,
        now: datetime | None = None,
    ) -> list[str]:
        """Resolve ``detected`` entries that have gone quiet.

        An entry that is only ever *detected* (shadow mode stops there after one
        notification, and so does an entry held below the occurrence threshold)
        has no path to ``resolved``: :meth:`record_green_run` advances only
        active entries, and the other reapers skip ``detected``. If its failure
        stops, because it was fixed elsewhere or was noise, it would stay
        ``detected`` forever. This closes those.

        Confirm quiet first, in the same spirit as :meth:`reap_stale_escalated`:

        * ``present_fingerprints`` is the set seen in the current signal read
          (include fingerprints the read could not check). An entry in it is
          firing now and is never resolved. ``None`` applies no such filter, so
          age alone decides; pass the set whenever you have a read.
        * The entry must have been quiet for ``quiet_days``
          (``now - last_seen >= quiet_days``).

        Fail-safe direction: a missing or unparseable ``last_seen`` counts as
        *not quiet* and the entry stays ``detected``. A wrongly open detection
        is harmless noise; a wrongly closed one hides a live failure.

        Only ``detected`` entries are eligible. A reaped entry becomes
        ``resolved`` with ``resolved_at`` set and ``green_runs`` reset;
        ``attempts`` is kept. A later recurrence reopens it through
        :meth:`observe` and notifies once.

        ``quiet_days <= 0`` disables the reaper. Returns the resolved
        fingerprints.
        """
        if quiet_days <= 0:
            return []
        ref = _resolve_now(now)
        resolved: list[str] = []
        for fp, entry in self._entries.items():
            if entry.status != STATUS_DETECTED:
                continue
            if present_fingerprints is not None and fp in present_fingerprints:
                continue
            last_seen = _parse_iso(entry.last_seen)
            if last_seen is None:
                continue
            if (ref - last_seen).total_seconds() / 86400.0 < quiet_days:
                continue
            entry.status = STATUS_RESOLVED
            entry.resolved_at = _iso(ref)
            entry.green_runs = 0
            entry.launch_failures = 0
            resolved.append(fp)
        return resolved


def _loads_with_stack_retry(text: str) -> Any:
    """``json.loads``, retried once on a fresh thread if the first try hits the recursion limit.

    On Python 3.10 and 3.11 the C decoder shares the interpreter's frame budget, so
    the same valid file would load or "fail" depending on how deep the caller
    already is, and a valid ledger would be quarantined (every attempt count and
    escalation flag lost). A new thread starts with an empty call stack, so the retry
    has the whole budget without anything in the process being changed: the
    interpreter's recursion limit is never touched, so no other thread is affected.
    A ledger this library wrote nests far below that budget; a file that is still too
    deep on a fresh stack is deep on its own, and the ``RecursionError`` is raised
    to the caller, which treats it as bad content.

    A text that nests more than 100 levels (``_RETRY_MAX_DEPTH``) is never decoded at all:
    a linear scan finds it first and raises ``RecursionError``, which the caller treats as
    bad content. Nothing this library wrote nests so deeply, and on a thread whose stack
    the host made small (``threading.stack_size()``) the decoder could overflow its C
    stack and crash the process before the file is set aside. The helper thread is a
    daemon and is joined at once, so it lives for the length of one decode. If the thread cannot be started, the ``RuntimeError`` propagates
    (the file is left where it is, like any other failure to read it).
    """
    if _nests_deeper_than(text, _RETRY_MAX_DEPTH):  # nothing this library wrote: never decoded (a small host stack could overflow)
        raise RecursionError("ledger nests more than %d levels" % _RETRY_MAX_DEPTH)
    try:
        return json.loads(text)
    except RecursionError:
        box: dict[str, Any] = {}

        def run() -> None:
            try:
                box["value"] = json.loads(text)
            except BaseException as exc:  # carried back to the caller's thread
                box["error"] = exc

        worker = threading.Thread(target=run, name="remediation-ledger-decode", daemon=True)
        worker.start()
        worker.join()
        if "error" in box:
            raise box["error"]
        return box["value"]


_TOKEN = re.compile(r'["\[\]{}]')
_STRING_CHUNK = re.compile(r'[^"\\]*(?:\\.[^"\\]*){0,200}')  # never fails; at most 200 escapes per match keeps its state small


def _nests_deeper_than(text: str, limit: int) -> bool:
    """True when ``text`` nests arrays and objects more than ``limit`` levels deep (strings are skipped).

    One linear pass, run before the first decode. A string is skipped whole, so a bracket inside one is not counted;
    an unterminated string ends the scan (such a text cannot be decoded anyway).
    """
    depth = 0
    pos = 0
    while True:
        match = _TOKEN.search(text, pos)
        if match is None:
            return False
        char = match.group()
        pos = match.end()
        if char == '"':
            while True:  # skip the string a chunk at a time: one regex match over a whole string needs memory for every escape in it
                pos = _STRING_CHUNK.match(text, pos).end()  # type: ignore[union-attr]
                if text.startswith('"', pos):
                    pos += 1
                    break
                if not text.startswith("\\", pos) or text[pos + 1 : pos + 2] in ("", "\n"):
                    return False  # end of text, or an escape the decoder refuses: nothing it could decode is deeper
        elif char in "[{":
            depth += 1
            if depth > limit:
                return True
        else:
            depth -= 1


def _encodes(row: dict[str, Any]) -> bool:
    """True when one row encodes with the ledger's ``json.dumps`` arguments."""
    try:
        json.dumps(row, **_JSON_KWARGS)
    except (TypeError, ValueError, RecursionError):
        return False
    return True


def _refuse_temporary(path: Path) -> None:
    """Raise :class:`TemporaryPathError` when ``path`` is inside the temp directory."""
    temp_root = Path(tempfile.gettempdir()).resolve()
    resolved = path.resolve()
    if resolved == temp_root or temp_root in resolved.parents:
        raise TemporaryPathError(
            f"ledger path {path} is inside the system temporary directory {temp_root}. "
            "Temporary directories are cleaned by the operating system or by scheduled sweeps. "
            "If the ledger is deleted, every failure that is still firing looks new, attempt counts "
            "and cooldowns are lost, and the loop starts a fix session for all of them at once "
            "(a relaunch storm). Choose a durable path, or pass allow_temporary=True for tests "
            "and throwaway simulations."
        )
