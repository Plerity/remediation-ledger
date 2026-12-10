"""A runnable simulation of the ledger and the policy, with a fake dispatcher.

Run it from a checkout:

    PYTHONPATH=src python examples/flapping_error.py

It plays one error that keeps coming back through a series of cycles, with a
clock you can see (one line per cycle, times in minutes from the start), and
shows each behaviour in turn:

1. the first sighting dispatches one fix,
2. repeats of the same failure are skipped while that fix is active,
3. two quiet runs in a row resolve it,
4. a regression inside the cooldown is skipped until the cooldown ends, and is
   dispatched once it is over,
5. the fix session dies while the error keeps firing, the stale-session reaper
   releases it, and with the attempts used up it is escalated to a human,
6. a burst of new fingerprints trips the mass-failure breaker: one critical
   notification, nothing dispatched.

Nothing here touches the network or starts a process. The dispatcher, notifier
and escalator are small fakes that record what they were asked to do.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile

from remediation_ledger import (
    CycleResult,
    LedgerEntry,
    PolicyConfig,
    RemediationLedger,
    Signal,
    fingerprint_hash,
    run_cycle,
)

START = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)


class FakeDispatcher:
    """Pretends to start a fix session and hands back a session id."""

    def __init__(self) -> None:
        self.started: list[str] = []

    def dispatch(self, entry: LedgerEntry) -> str | None:
        session_id = f"fix-{len(self.started) + 1}"
        self.started.append(session_id)
        return session_id


class RecordingNotifier:
    """Records every message instead of sending it."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []

    def notify(self, title: str, summary: str, severity: str) -> bool:
        self.messages.append((severity, title))
        return True


class RecordingEscalator:
    """Stands in for an operator queue."""

    def __init__(self) -> None:
        self.queue: list[tuple[str, str]] = []

    def escalate(self, entry: LedgerEntry, reason: str) -> bool:
        self.queue.append((entry.fingerprint[:8], reason))
        return True


CONFIG = PolicyConfig(
    allowed_kinds=frozenset({"TimeoutError"}),  # the only kind we trust the loop to fix
    max_inflight=1,
    max_attempts=2,
    cooldown_hours=2.0,
    resolution_green_runs=2,  # two quiet runs in a row before "resolved"
    stale_active_hours=2.0,  # a fix session older than this, with the error still firing, is released
    mass_failure_threshold=3,  # more than 3 new fingerprints in one run is an incident
)


def _flapper() -> Signal:
    """The error that keeps coming back."""
    surface = "orders-api GET /orders"
    return Signal(
        fingerprint=fingerprint_hash("orders-api", surface, "TimeoutError"),
        kind="TimeoutError",
        surface=surface,
        count=4,
        owner="payments-team",
    )


def _burst() -> list[Signal]:
    """Five unrelated new failures in one run, as after a bad deploy."""
    return [
        Signal(
            fingerprint=fingerprint_hash("orders-api", f"GET /route-{i}", "TimeoutError"),
            kind="TimeoutError",
            surface=f"orders-api GET /route-{i}",
            owner="payments-team",
        )
        for i in range(5)
    ]


# (minutes from the start, what happens, the failures present in that read)
def _timeline() -> list[tuple[int, str, list[Signal]]]:
    flap = _flapper()
    return [
        (0, "first sighting: dispatch once", [flap]),
        (15, "same error again: skipped, a fix is active", [flap]),
        (30, "quiet run 1 of 2", []),
        (45, "quiet run 2 of 2: resolved", []),
        (60, "regression inside the cooldown: reopened, skipped until the cooldown ends", [flap]),
        (135, "cooldown is over: dispatch attempt 2", [flap]),
        (150, "still firing: skipped, a fix is active", [flap]),
        (270, "the session is long dead and the error persists: reaped, attempts used up, escalated", [flap]),
        (285, "already with a human: skipped", [flap]),
        (300, "five new fingerprints at once: breaker trips", _burst()),
    ]


def simulate(workdir: Path) -> list[tuple[str, CycleResult]]:
    """Run the timeline against a ledger and a cycle log in ``workdir``."""
    # allow_temporary=True because this is a throwaway simulation. A real
    # ledger must live somewhere durable: a deleted ledger makes every failure
    # that is still firing look new again.
    ledger = RemediationLedger(workdir / "ledger.json", allow_temporary=True)
    cycle_log = workdir / "cycles.jsonl"
    dispatcher, notifier, escalator = FakeDispatcher(), RecordingNotifier(), RecordingEscalator()

    results: list[tuple[str, CycleResult]] = []
    for minutes, label, signals in _timeline():
        result = run_cycle(
            signals=signals,
            ledger=ledger,
            cycle_log=cycle_log,
            config=CONFIG,
            dispatcher=dispatcher,
            notifier=notifier,
            escalator=escalator,
            shadow=False,  # live: the default is shadow mode, which never dispatches
            now=START + timedelta(minutes=minutes),
        )
        results.append((f"t+{minutes // 60}:{minutes % 60:02d} {label}", result))
    return results


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        for label, result in simulate(Path(tmp)):
            print(label)
            for outcome in result.outcomes:
                print(f"    {outcome.fingerprint[:8]}  {outcome.action:<22} {outcome.reason}")
            extras = [
                f"{name}={value}"
                for name, value in (
                    ("resolved", result.resolved),
                    ("reaped_active", result.reaped_active),
                    ("breaker_tripped", result.breaker_tripped),
                    ("breaker_alerted", result.breaker_alerted),
                )
                if value
            ]
            if extras:
                print("    " + " ".join(extras))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
