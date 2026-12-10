"""Shared test helpers: a fixed clock, ledger construction and small fakes.

The fakes are ordinary classes that record their calls. No mocking library is
used anywhere in the suite.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from remediation_ledger import LedgerEntry, RemediationLedger, Signal

NOW = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)  # a Monday


def new_ledger(path: Path) -> RemediationLedger:
    """A ledger at ``path``. pytest's tmp_path is inside the system temp directory, hence the flag."""
    return RemediationLedger(path, allow_temporary=True)


def observe(led: RemediationLedger, fp: str = "fp1", **overrides: Any) -> LedgerEntry:
    params: dict[str, Any] = {
        "fingerprint": fp,
        "kind": "TimeoutError",
        "surface": "orders-api GET /orders",
        "owner": "team-a",
        "count": 3,
        "now": NOW,
    }
    params.update(overrides)
    return led.observe(**params)


def signal(fp: str = "fp1", **overrides: Any) -> Signal:
    params: dict[str, Any] = {
        "fingerprint": fp,
        "kind": "TimeoutError",
        "surface": "orders-api GET /orders",
        "count": 3,
        "owner": "team-a",
    }
    params.update(overrides)
    return Signal(**params)


class FakeDispatcher:
    """Hands out ``sess-1``, ``sess-2``, ... unless told to fail."""

    def __init__(self, *, fail: bool = False, fail_for: set[str] | None = None, raise_exc: BaseException | None = None):
        self.fail = fail
        self.fail_for = fail_for or set()
        self.raise_exc = raise_exc
        self.calls: list[str] = []
        self.attempts_seen: list[int] = []

    def dispatch(self, entry: LedgerEntry) -> str | None:
        self.calls.append(entry.fingerprint)
        self.attempts_seen.append(entry.attempts)
        if self.raise_exc is not None:
            raise self.raise_exc
        if self.fail or entry.fingerprint in self.fail_for:
            return None
        return f"sess-{len(self.calls)}"


class FakeNotifier:
    def __init__(self, *, ok: bool = True, raise_exc: Exception | None = None):
        self.ok = ok
        self.raise_exc = raise_exc
        self.messages: list[tuple[str, str, str]] = []

    def notify(self, title: str, summary: str, severity: str) -> bool:
        self.messages.append((title, summary, severity))
        if self.raise_exc is not None:
            raise self.raise_exc
        return self.ok

    def severities(self) -> list[str]:
        return [m[2] for m in self.messages]


class FakeEscalator:
    def __init__(self, *, ok: bool = True, raise_exc: Exception | None = None):
        self.ok = ok
        self.raise_exc = raise_exc
        self.calls: list[tuple[str, str]] = []

    def escalate(self, entry: LedgerEntry, reason: str) -> bool:
        self.calls.append((entry.fingerprint, reason))
        if self.raise_exc is not None:
            raise self.raise_exc
        return self.ok
