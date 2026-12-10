"""remediation-ledger: act once per new failure, and remember what you did.

A fingerprint-keyed ledger plus a deterministic policy for loops that poll a
failure signal and start an automated fix for each new failure. Standard
library only; it makes no network calls and writes two files, the ledger and a
cycle log.

The parts:

* :mod:`remediation_ledger.fingerprint`: a stable hash that names a failure.
* :mod:`remediation_ledger.ledger`: durable state and every transition.
* :mod:`remediation_ledger.policy`: the pure decision functions and their config.
* :mod:`remediation_ledger.cycle_log`: bounded run history and a state file.
* :mod:`remediation_ledger.protocols`: the three interfaces you implement.
* :mod:`remediation_ledger.cycle`: :func:`run_cycle`, which composes the rest.
"""

from .cycle import CycleResult, Outcome, Signal, run_cycle
from .fingerprint import fingerprint_hash
from .ledger import (
    COOLDOWN_HOURS_DEFAULT,
    MAX_ATTEMPTS_DEFAULT,
    RESOLUTION_GREEN_RUNS_DEFAULT,
    STATUS_DETECTED,
    STATUS_DISPATCHED,
    STATUS_ESCALATED,
    STATUS_IN_FLIGHT,
    STATUS_MUTED,
    STATUS_RESOLVED,
    EntryNotSavableError,
    LedgerEntry,
    RemediationLedger,
    TemporaryPathError,
)
from .policy import (
    Decision,
    Disposition,
    MassFailureResult,
    PolicyConfig,
    decide,
    evaluate_mass_failure,
    within_business_window,
)
from .protocols import Dispatcher, Escalator, Notifier

__version__ = "0.1.0"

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
    "CycleResult",
    "Decision",
    "Disposition",
    "Dispatcher",
    "EntryNotSavableError",
    "Escalator",
    "LedgerEntry",
    "MassFailureResult",
    "Notifier",
    "Outcome",
    "PolicyConfig",
    "RemediationLedger",
    "Signal",
    "TemporaryPathError",
    "__version__",
    "decide",
    "evaluate_mass_failure",
    "fingerprint_hash",
    "run_cycle",
    "within_business_window",
]
