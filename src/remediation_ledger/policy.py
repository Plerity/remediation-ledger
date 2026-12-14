"""The deterministic policy: may the loop act on this fingerprint, right now?

Everything here is a pure function of its arguments (no clock reads, no
randomness, and no I/O apart from reading the time zone database the first time
a named time zone is used), so the whole decision surface can be unit-tested
without a signal source or a launcher. The policy decides *eligibility*. What a "fix" is and
whether it works is the caller's dispatcher's business.

Order of the checks in :func:`decide`
-------------------------------------
1. **Muted or escalated**: a human owns it; skip.
2. **Active**: a fix session is already live; skip.
3. **Launch failures**: the dispatcher failed to start a fix
   ``max_launch_failures`` times in a row; to a human (before the cooldown
   check, so it is not held back by the retry back-off).
4. **Cooldown**: a fix was tried recently, or a launch failed and is backing
   off; skip until it ends.
5. **Occurrence threshold**: seen fewer than ``min_occurrences`` times; skip
   (one blip is usually noise, a recurring failure keeps coming back).
6. **Kind and surface gates**: only allow-listed kinds on non-sensitive surfaces
   are auto-fixable; anything else goes to a human.
7. **Owner**: nobody is mapped to fix it; to a human (never guess).
8. **Attempt limit**: ``max_attempts`` fixes already tried; to a human.
9. **Time window**: optional business-hours restriction; hold for the next one.

Two limits are not per-fingerprint and live elsewhere: the mass-failure breaker
is evaluated once per run by :func:`evaluate_mass_failure`, and the concurrency
cap (``max_inflight``) is a budget that
:func:`~remediation_ledger.cycle.run_cycle` spends across the run.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from enum import Enum
import math
import unicodedata
from zoneinfo import ZoneInfo

from .ledger import (
    COOLDOWN_HOURS_DEFAULT,
    MAX_ATTEMPTS_DEFAULT,
    RESOLUTION_GREEN_RUNS_DEFAULT,
    LedgerEntry,
)

__all__ = [
    "Decision",
    "Disposition",
    "MassFailureResult",
    "PolicyConfig",
    "auto_fixable_reason",
    "clean_text",
    "decide",
    "evaluate_mass_failure",
    "is_allowed_kind",
    "MAX_COUNT_SETTING",
    "is_sensitive_surface",
    "kind_leaf",
    "within_business_window",
]

_UTC = timezone.utc


class Disposition(str, Enum):
    """What the policy says to do with one fingerprint."""

    DISPATCH = "dispatch"  # eligible for a fix session (subject to the concurrency budget)
    SKIP = "skip"  # already handled, active, cooling down, muted, or below the occurrence threshold
    OPERATOR_QUEUE = "operator_queue"  # not auto-fixable: hand to a human
    HOLD = "hold"  # eligible, but outside the time window


@dataclass(frozen=True)
class Decision:
    """The outcome of evaluating one fingerprint, with a human-readable reason."""

    disposition: Disposition
    reason: str


def clean_text(text: str, limit: int = 200) -> str:
    """Make ``text`` safe to put in a one-line message.

    Characters that are not printable (control characters such as newline, ESC
    and NUL, and invisible format characters) become a space, and the result is
    cut to ``limit`` characters. ``kind``, ``surface`` and ``owner`` come from
    your signal source; a notifier that renders them as text should not be
    handed a forged extra line or a terminal escape sequence. A ``limit`` below 3
    gives that many dots (``""`` for 0): the result is never longer than ``limit``.
    """
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..." if limit >= 3 else "..."[: max(limit, 0)]  # never longer than ``limit``


def _fold(text: str) -> str:
    """Normalise for a case-insensitive comparison (compatibility form, then casefold)."""
    return unicodedata.normalize("NFKC", text).casefold()


# Largest accepted time knob: ten years. Anything near it is a mistake, and an
# infinite or enormous value would make the timestamp arithmetic overflow after
# a fix has already been started.
_MAX_HOURS = 24.0 * 365 * 10
_MAX_DAYS = 365.0 * 10


#: Largest accepted count setting (``max_inflight``, ``max_attempts``, ``min_occurrences``, ...).
#: A value of thousands of digits would otherwise pass construction and then fail inside a
#: message every cycle, and nothing sensible needs more than a billion.
MAX_COUNT_SETTING = 10**9


def _check_int(name: str, value: object, minimum: int, maximum: int = MAX_COUNT_SETTING) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")


def _check_number(name: str, value: object, *, maximum: float, allow_negative: bool) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number, got {type(value).__name__}")
    try:
        finite = math.isfinite(value)
    except OverflowError:  # an int too large for a float
        finite = False
    if not finite:
        raise ValueError(f"{name} must be a finite number")
    if not allow_negative and value < 0:
        raise ValueError(f"{name} must be >= 0")
    if value > maximum:
        raise ValueError(f"{name} must be <= {maximum:g}")


def _load_zone(name: str) -> tzinfo:
    """Resolve a timezone name; ``"UTC"`` needs no tz database."""
    if name.upper() == "UTC":
        return _UTC
    try:
        return ZoneInfo(name)
    except (KeyError, ValueError, OSError) as exc:
        raise ValueError(
            f"unknown timezone {name!r}. Use an IANA name such as 'America/Denver'; "
            "on a system without a tz database (for example Windows) install the 'tzdata' package."
        ) from exc


@dataclass(frozen=True)
class PolicyConfig:
    """Every tunable safety knob, with conservative defaults.

    **The default allows nothing.** ``allowed_kinds`` is empty, so every
    fingerprint is routed to a human until you list the kinds of failure you
    trust the loop to fix. That is deliberate: the safe direction is "ask".

    Failure classification:
        allowed_kinds: ``kind`` values the loop may try to fix. A kind matches if
            it equals an entry, or if its last dot-separated segment does
            (``"db.TimeoutError"`` matches ``"TimeoutError"``). Matching is by
            *shape*, so build ``kind`` from a class or rule name you trust, never
            from free text an outsider can influence: any string that ends in
            ``.TimeoutError`` (``"x..TimeoutError"``, ``".TimeoutError"``)
            matches the entry ``"TimeoutError"``. Empty entries are refused.
        sensitive_surfaces: substrings; a ``surface`` containing any of them
            is never auto-fixed, whatever its kind. The comparison folds case
            and Unicode compatibility forms (NFKC, then ``casefold``), so
            ``"AUTH"`` and the fullwidth form of ``auth`` both match ``"auth"``.
            It does not see through zero-width characters or percent-encoding.

    Limits (every count setting below is an ``int`` of at most 1,000,000,000):
        max_inflight: fix sessions live at once. Spent as a budget in each run.
        max_attempts: fixes tried per fingerprint before it goes to a human.
        cooldown_hours: wait after a fix is dispatched before trying again.
        launch_retry_hours: back-off after a launch the dispatcher failed to
            start, before the dispatcher is called for that fingerprint again.
            A failed launch counts no attempt and takes no concurrency slot.
        max_launch_failures: consecutive failed launches after which the
            fingerprint is escalated to a human instead of retried. ``0``
            disables this escalation (the dispatcher is then retried after each
            back-off, indefinitely).
        min_occurrences: occurrences (cumulative, across runs) before a
            fingerprint is actionable. ``0`` disables the gate.
        mass_failure_threshold: a run that yields *more than* this many new
            fingerprints trips the breaker.
        breaker_realert_hours: how long before an unchanged breaker condition,
            or an unchanged ledger-save failure, notifies again.
        resolution_green_runs: consecutive runs a fingerprint must be absent
            before an active entry is resolved.

    Reapers (each ``0`` or negative disables it; see the matching
    ``reap_stale_*`` method on the ledger):
        stale_active_hours: release a fix session that has been active longer
            than this while its failure keeps firing. This is a guess from the
            dispatch time: the library cannot see the session, so a session that
            is still working is released too, and a second concurrent fix may
            then start (not before the cooldown ends). Set it longer than your
            longest fix session. **Disabled by default**, because that guess can
            be wrong; until you enable it, an entry whose session died, or whose
            process stopped between the intent and the result of a dispatch,
            stays active and holds a concurrency slot indefinitely.
        stale_escalated_days: resolve an escalated entry whose failure is
            confirmed recovered and has been quiet this long.
        stale_detected_days: resolve a detected entry that has been absent this
            long.

    Time window (used only when ``business_hours_only`` is true, which must be a
    ``bool``: a string such as ``"false"`` is refused, not read as true):
        business_start_hour, business_end_hour: local hours, ``start <= hour <
            end``. A window that crosses midnight is not supported.
        business_timezone: an IANA name (``"America/Denver"``) or ``"UTC"``.
            Daylight-saving changes are handled by the time zone database. A name
            other than ``"UTC"`` needs the system tz database (or the ``tzdata``
            package on Windows).
        business_days: weekdays the window is open, Monday = 0.
    """

    allowed_kinds: frozenset[str] = frozenset()
    sensitive_surfaces: frozenset[str] = frozenset()
    max_inflight: int = 1
    max_attempts: int = MAX_ATTEMPTS_DEFAULT
    cooldown_hours: float = COOLDOWN_HOURS_DEFAULT
    launch_retry_hours: float = 0.25
    max_launch_failures: int = 3
    min_occurrences: int = 0
    mass_failure_threshold: int = 5
    breaker_realert_hours: float = 2.0
    resolution_green_runs: int = RESOLUTION_GREEN_RUNS_DEFAULT
    stale_active_hours: float = 0.0
    stale_escalated_days: float = 0.0
    stale_detected_days: float = 0.0
    business_hours_only: bool = False
    business_start_hour: int = 8
    business_end_hour: int = 18
    business_timezone: str = "UTC"
    business_days: frozenset[int] = field(default_factory=lambda: frozenset({0, 1, 2, 3, 4}))

    def __post_init__(self) -> None:
        # A bare str is an iterable of characters: as an allow-list it would turn
        # "kind in allowed" into substring matching ("Error" in "TimeoutError").
        # Refuse it, and store every collection as an immutable frozenset.
        for name in ("allowed_kinds", "sensitive_surfaces", "business_days"):
            value = getattr(self, name)
            if isinstance(value, (str, bytes)):
                raise TypeError(f"{name} must be a collection, not a single {type(value).__name__}")
            try:
                object.__setattr__(self, name, frozenset(value))
            except TypeError as exc:
                raise TypeError(f"{name} must be a collection, got {type(value).__name__}") from exc
        for name in ("max_inflight", "max_attempts", "max_launch_failures", "min_occurrences", "mass_failure_threshold"):
            _check_int(name, getattr(self, name), 0)
        _check_int("resolution_green_runs", self.resolution_green_runs, 1)
        for name in ("cooldown_hours", "launch_retry_hours", "breaker_realert_hours"):
            _check_number(name, getattr(self, name), maximum=_MAX_HOURS, allow_negative=False)
        # A non-positive reaper threshold means "disabled", so negative values are allowed here.
        _check_number("stale_active_hours", self.stale_active_hours, maximum=_MAX_HOURS, allow_negative=True)
        for name in ("stale_escalated_days", "stale_detected_days"):
            _check_number(name, getattr(self, name), maximum=_MAX_DAYS, allow_negative=True)
        if not isinstance(self.business_hours_only, bool):
            # the string "false" is truthy: it would switch the window on, the opposite of what was meant
            raise TypeError(f"business_hours_only must be a bool, got {type(self.business_hours_only).__name__}")
        _check_int("business_start_hour", self.business_start_hour, 0)
        _check_int("business_end_hour", self.business_end_hour, 0)
        if not 0 <= self.business_start_hour < self.business_end_hour <= 24:
            raise ValueError(
                "business hours need 0 <= business_start_hour < business_end_hour <= 24 "
                "(a window that crosses midnight is not supported)"
            )
        if not all(isinstance(d, int) and not isinstance(d, bool) and 0 <= d <= 6 for d in self.business_days):
            raise ValueError("business_days must be integers 0 (Monday) to 6 (Sunday)")
        for name in ("allowed_kinds", "sensitive_surfaces"):
            if any(not isinstance(token, str) for token in getattr(self, name)):
                raise TypeError(f"{name} must contain only str")
        if any(not token for token in self.sensitive_surfaces):
            raise ValueError("sensitive_surfaces must not contain an empty string (it would match every surface)")
        if any(not token for token in self.allowed_kinds):
            raise ValueError("allowed_kinds must not contain an empty string (it would match kinds ending in '.')")
        if not isinstance(self.business_timezone, str):
            raise TypeError("business_timezone must be a str")
        if self.business_hours_only:
            _load_zone(self.business_timezone)  # fail at construction, not on the first decision


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------


def kind_leaf(kind: str) -> str:
    """Return the last dot-separated segment (``"a.b.Foo"`` gives ``"Foo"``)."""
    return kind.rsplit(".", 1)[-1] if kind else ""


def is_allowed_kind(kind: str, allowed: frozenset[str] = frozenset()) -> bool:
    """True when ``kind``, or its last dot-separated segment, is in ``allowed``."""
    return kind in allowed or kind_leaf(kind) in allowed


def is_sensitive_surface(surface: str, substrings: frozenset[str] = frozenset()) -> bool:
    """True when any of ``substrings`` appears in ``surface``, folding case and Unicode forms."""
    folded = _fold(surface)
    return any(_fold(token) in folded for token in substrings)  # no tokens means nothing is sensitive


def auto_fixable_reason(kind: str, surface: str, config: PolicyConfig) -> tuple[bool, str]:
    """Return ``(auto_fixable, reason)`` from the kind and surface gates alone (no state)."""
    if is_sensitive_surface(surface, config.sensitive_surfaces):
        return False, f"sensitive surface (never auto-fix): {clean_text(surface)}"
    if not kind:
        return False, "unclassified failure (empty kind): needs triage"
    if not is_allowed_kind(kind, config.allowed_kinds):
        return False, f"kind is not on the auto-fix allowlist: {clean_text(kind)}"
    return True, "allow-listed kind on a non-sensitive surface"


def within_business_window(now: datetime, config: PolicyConfig) -> bool:
    """True when ``now`` falls in the configured window, in ``business_timezone``.

    Always true when ``business_hours_only`` is false. ``now`` must be
    timezone-aware (a naive value would be read as local time on whichever
    machine runs this). The conversion uses the time zone database, so a window
    of 08:00 to 18:00 in ``America/Denver`` is 14:00 to 00:00 UTC in winter and
    13:00 to 23:00 UTC in summer. The weekday is the *local* weekday.
    """
    if not config.business_hours_only:
        return True
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("`now` must be timezone-aware")
    local = now.astimezone(_load_zone(config.business_timezone))
    if local.weekday() not in config.business_days:
        return False
    return config.business_start_hour <= local.hour < config.business_end_hour


# ---------------------------------------------------------------------------
# Mass-failure breaker (run-level)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MassFailureResult:
    """Outcome of the run-level mass-failure breaker."""

    tripped: bool
    reason: str
    new_fingerprint_count: int
    blocking_sources: tuple[str, ...]


def evaluate_mass_failure(
    *,
    new_fingerprint_count: int,
    blocking_sources: Sequence[str],
    config: PolicyConfig,
) -> MassFailureResult:
    """Decide whether this run looks like one incident rather than many bugs.

    A bad deploy or a dependency outage makes many things fail at once. Starting
    a fix session for each would be expensive and would work against whoever is
    handling the incident. The breaker trips when either

    * ``blocking_sources`` is not empty. These are sources the caller has
      already judged to be wholly down (a service at the highest severity, a
      failed health check). Their presence alone is an incident, or
    * the run produced *more than* ``config.mass_failure_threshold`` new
      fingerprints (new means never seen, or resolved and back).

    On a trip the caller sends one high-priority notification and dispatches
    nothing this run.
    """
    blocks = tuple(blocking_sources)
    if blocks:
        return MassFailureResult(
            tripped=True,
            reason=(
                f"mass-failure breaker: blocking source(s) present ({', '.join(blocks)}); "
                "treating this as one incident, not N separate bugs"
            ),
            new_fingerprint_count=new_fingerprint_count,
            blocking_sources=blocks,
        )
    if new_fingerprint_count > config.mass_failure_threshold:
        return MassFailureResult(
            tripped=True,
            reason=(
                f"mass-failure breaker: {new_fingerprint_count} new fingerprints in one run "
                f"(more than {config.mass_failure_threshold}); likely a bad deploy or an outage"
            ),
            new_fingerprint_count=new_fingerprint_count,
            blocking_sources=blocks,
        )
    return MassFailureResult(
        tripped=False,
        reason="within mass-failure limits",
        new_fingerprint_count=new_fingerprint_count,
        blocking_sources=blocks,
    )


# ---------------------------------------------------------------------------
# Per-fingerprint decision
# ---------------------------------------------------------------------------


def decide(
    *,
    entry: LedgerEntry,
    has_owner: bool,
    config: PolicyConfig,
    now: datetime,
) -> Decision:
    """Return the disposition for one fingerprint given its ledger state.

    ``has_owner`` says whether someone is currently mapped to fix this failure.
    The concurrency cap is not applied here: it is a budget the caller spends
    across the whole run, so a ``DISPATCH`` means "eligible", not "will start".

    Raises:
        ValueError: ``now`` is not timezone-aware.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("`now` must be timezone-aware")

    if entry.is_muted:
        return Decision(Disposition.SKIP, f"fingerprint muted or escalated ({entry.status})")

    if entry.is_active:
        return Decision(Disposition.SKIP, f"remediation already active ({entry.status})")

    # The dispatcher keeps failing to start a fix: stop retrying and ask a human.
    # This sits before the cooldown check so the escalation is not delayed by the
    # back-off that the last failure started.
    if 0 < config.max_launch_failures <= entry.launch_failures:
        return Decision(
            Disposition.OPERATOR_QUEUE,
            f"dispatcher failed to start a fix {entry.launch_failures} times in a row; escalating",
        )

    if entry.in_cooldown(now):
        if entry.launch_failures > 0:
            return Decision(
                Disposition.SKIP,
                f"retrying after a failed launch ({entry.launch_failures} in a row); "
                f"back-off until {entry.cooldown_until}",
            )
        return Decision(Disposition.SKIP, f"in cooldown until {entry.cooldown_until}")

    # A single blip (one occurrence in one window) is usually deploy or restart
    # noise. Requiring a count that accumulates across runs makes the gate
    # edge-triggered: a failure that really recurs crosses it, one that does not
    # never does.
    if entry.occurrences < config.min_occurrences:
        return Decision(
            Disposition.SKIP,
            f"below occurrence threshold ({entry.occurrences}/{config.min_occurrences}); "
            "watching, not yet actionable",
        )

    fixable, reason = auto_fixable_reason(entry.kind, entry.surface, config)
    if not fixable:
        return Decision(Disposition.OPERATOR_QUEUE, reason)

    # Nobody is confidently mapped to this failure: ask a human, never guess.
    if not has_owner:
        return Decision(Disposition.OPERATOR_QUEUE, "no owner mapped for this surface; needs triage")

    if entry.attempts >= config.max_attempts:
        return Decision(
            Disposition.OPERATOR_QUEUE,
            f"max attempts reached ({entry.attempts}/{config.max_attempts}); escalating",
        )

    if not within_business_window(now, config):
        return Decision(Disposition.HOLD, "outside the business-hours window; holding for the next window")

    return Decision(Disposition.DISPATCH, "eligible: allow-listed, owned, within limits")
