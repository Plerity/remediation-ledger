"""The three things :func:`~remediation_ledger.cycle.run_cycle` calls out to.

The library decides *whether* to act. These interfaces are where *how* lives:
starting a fix session, telling a person, putting a failure in a human's queue.
They are ``typing.Protocol`` classes, so any object with the right method works
and nothing needs to inherit from anything.

Report an ordinary failure in the return value, which is how the cycle knows to
leave the ledger untouched and retry. If a call raises anyway, ``run_cycle``
logs it, treats it as that failure value (not delivered, ``None``, ``False``),
records the exception type on the outcome and carries on with the rest of the
cycle. One caveat for a dispatcher: if it raises *after* it started a session,
there is no session id to record, the launch counts as failed, and the
fingerprint can be dispatched again after the back-off (at most
``max_launch_failures`` times in a row, by default 3).
"""

from __future__ import annotations

from typing import Protocol

from .ledger import LedgerEntry

__all__ = ["Dispatcher", "Escalator", "Notifier"]


class Dispatcher(Protocol):
    """Starts a fix session for one fingerprint."""

    def dispatch(self, entry: LedgerEntry) -> str | None:
        """Start a fix for ``entry`` and return a session or job id.

        Return ``None`` if nothing was started (the launcher failed, a budget
        refused the launch, ...). The cycle then counts no attempt, records no
        session and takes no concurrency slot, but it counts the failure
        (``entry.launch_failures``) and backs off for
        ``PolicyConfig.launch_retry_hours`` before calling you again for that
        fingerprint. After ``PolicyConfig.max_launch_failures`` failures in a row
        the fingerprint is escalated to a human instead. A successful dispatch
        resets the count.

        ``entry`` is your own deep copy of the ledger entry as it was before this
        attempt, so ``entry.attempts`` is the number of fixes already tried and
        the dispatcher can vary its approach on the last allowed attempt;
        changing the copy changes nothing in the ledger, not even when the launch
        fails (the state restored then comes from the ledger's own snapshot). What the fix is, and what it may
        touch, is entirely the dispatcher's business.

        The cycle has already recorded, and saved, the intent to start this fix
        before it calls you (write-ahead), so if the process dies during the
        call the ledger shows a launch in progress and no run starts it twice.
        Return the id as a ``str``; any other non-``None`` value (a job number,
        a UUID) is converted with ``str()``.
        """
        ...


class Notifier(Protocol):
    """Tells a person something happened."""

    def notify(self, title: str, summary: str, severity: str) -> bool:
        """Deliver a message. ``severity`` is ``"info"``, ``"warning"`` or ``"critical"``.

        Return ``True`` if it was delivered and ``False`` if it was not. A
        shadow-mode notification that returns ``False`` is not recorded as sent,
        so it is attempted again on the next run.
        """
        ...


class Escalator(Protocol):
    """Hands a failure to a human (an operator queue, a ticket, a pager)."""

    def escalate(self, entry: LedgerEntry, reason: str) -> bool:
        """Record the hand-off. ``reason`` says why the policy chose it.

        An escalation is **at least once**: it is repeated after a crash between
        this call and the save that mutes the fingerprint, and once per cycle
        while saves keep failing after the first. Make this idempotent on
        ``entry.fingerprint``. ``entry`` is a copy.

        Return ``True`` only when the hand-off was actually recorded. The cycle
        mutes the fingerprint (:meth:`RemediationLedger.mark_escalated
        <remediation_ledger.ledger.RemediationLedger.mark_escalated>`) only on
        ``True``; on ``False`` the fingerprint stays eligible and the escalation
        is retried on the next run, rather than being silently dropped.
        """
        ...
