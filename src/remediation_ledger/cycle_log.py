"""Run history and a small state file; a crash costs at most the row being written.

``append_cycle`` / ``trim_cycles`` / ``read_cycles`` keep a JSON Lines file with
one compact row per run, bounded by row count and age. ``read_state`` /
``write_state`` keep one JSON object that a caller can poll to check that the
loop is still alive (a dead-man's-switch file).

:func:`~remediation_ledger.cycle.run_cycle` uses only the first group. The state
helpers are here for callers who want a freshness file of their own.

Design notes
------------
* The history is append-only. A row is appended in one write; if the process
  dies in the middle of it, the file ends with a partial line and only that row
  is lost. The next append starts on a new line, so the partial line cannot
  swallow it, and readers skip lines that are not JSON. Earlier rows are never
  damaged. Trimming rewrites the file through a ``.tmp`` sibling and
  ``os.replace``, so a crash mid-trim leaves the old file.
* ``append_cycle`` never raises for an I/O or encoding problem: a logging
  failure must not stop the loop. It logs a warning and returns ``False`` so the
  caller can see that the row was not written. Wrong retention arguments are a
  programming error and do raise ``ValueError``.
* A row whose timestamp cannot be read is kept when trimming. Data that cannot
  be fully understood is not silently discarded.
* Every function takes a ``str`` or any path-like object and converts it once.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import logging
import math
import os
from pathlib import Path
from typing import Any

from ._filemode import open_like
from .ledger import _RETRY_MAX_DEPTH, _nests_deeper_than

__all__ = [
    "MAX_RETENTION_DAYS",
    "STATE_RECOVERY_KEY",
    "append_cycle",
    "check_retention",
    "read_cycles",
    "read_state",
    "read_state_checked",
    "trim_cycles",
    "write_state",
]

logger = logging.getLogger(__name__)

#: Largest accepted ``max_days``: a hundred years.
MAX_RETENTION_DAYS = 36500


# ---------------------------------------------------------------------------
# Cycle log (append-only JSON Lines)
# ---------------------------------------------------------------------------


def check_retention(max_rows: int, max_days: float) -> None:
    """Refuse retention bounds that make no sense.

    ``max_rows`` must be an ``int`` of at least 1 (``0`` would otherwise keep
    every row, because ``kept[-0:]`` is the whole list), and ``max_days`` a
    finite number above 0 and at most ``MAX_RETENTION_DAYS`` (36,500, a hundred
    years: a larger value makes the cutoff date overflow, which would switch all
    trimming off silently). Raises ``TypeError`` or ``ValueError``.
    """
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise TypeError(f"max_rows must be an int, got {type(max_rows).__name__}")
    if not 1 <= max_rows <= 10**9:
        raise ValueError("max_rows must be between 1 and 1,000,000,000")
    if isinstance(max_days, bool) or not isinstance(max_days, (int, float)):
        raise TypeError(f"max_days must be a number, got {type(max_days).__name__}")
    try:
        finite = math.isfinite(max_days)
    except OverflowError:
        finite = False
    if not finite or not 0 < max_days <= MAX_RETENTION_DAYS:
        raise ValueError(f"max_days must be a finite number above 0 and at most {MAX_RETENTION_DAYS}")


def read_cycles(cycles_p: Path | str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Return the rows of a cycle log, oldest first.

    A missing or unreadable file gives ``[]``. A line that is not a JSON object,
    or that nests more than 100 levels, is skipped, so one damaged row never
    hides the rest. Bytes that are not valid UTF-8 are replaced, not raised.
    """
    try:
        text = Path(cycles_p).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # The decoder must not see a line this deep: on a small thread stack it could crash.
        if _nests_deeper_than(line, _RETRY_MAX_DEPTH):
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):  # not JSON, or nested too deeply to read
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def trim_cycles(
    cycles_p: Path | str | os.PathLike[str], when: datetime, *, max_rows: int, max_days: float
) -> None:
    """Trim a cycle log to the newest ``max_rows`` rows that are within ``max_days`` of ``when``.

    Rows older than ``max_days`` go first, then the oldest rows beyond
    ``max_rows``. Rows whose ``"ts"`` is missing, unparseable or timezone-naive
    are kept. The rewrite is atomic.

    Args:
        cycles_p: The JSONL file.
        when: Reference time (timezone-aware) for the age cutoff.
        max_rows: Upper bound on the rows kept (at least 1).
        max_days: Age limit in days (above 0).

    Raises:
        TypeError, ValueError: the retention bounds are not valid
            (see :func:`check_retention`).
    """
    check_retention(max_rows, max_days)
    cycles_p = Path(cycles_p)
    try:
        raw_lines = cycles_p.read_bytes().splitlines(keepends=True)
    except OSError:
        return
    if not raw_lines:
        return

    cutoff = when - timedelta(days=max_days)
    kept: list[bytes] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        ts_ok = True
        try:
            # Scanned before the decoder, as in read_cycles, and decoded the way json.loads decodes bytes.
            text = stripped.decode(json.detect_encoding(stripped), "surrogatepass")
            if _nests_deeper_than(text, _RETRY_MAX_DEPTH):
                raise RecursionError("cycle log line nests too deeply")  # kept below, like a line that cannot be parsed
            obj = json.loads(stripped)
            ts_str = obj.get("ts", "") if isinstance(obj, dict) else ""
            if ts_str:
                ts_ok = datetime.fromisoformat(ts_str) >= cutoff
        except (ValueError, TypeError, RecursionError):
            pass  # keep a row we cannot read or date (naive timestamps raise TypeError on comparison)
        if ts_ok:
            kept.append(raw if raw.endswith(b"\n") else raw + b"\n")

    if len(kept) > max_rows:
        kept = kept[-max_rows:]

    original_count = sum(1 for r in raw_lines if r.strip())
    if len(kept) >= original_count:
        return  # nothing to trim

    tmp_p = cycles_p.with_name(cycles_p.name + ".tmp")
    try:
        with open_like(tmp_p, cycles_p, binary=True) as fh:  # keeps the permission bits of the log
            for row in kept:
                fh.write(row)
        os.replace(tmp_p, cycles_p)
    except OSError as exc:
        logger.warning("cycle log trim failed (%s)", type(exc).__name__)
        tmp_p.unlink(missing_ok=True)


def append_cycle(
    cycles_p: Path | str | os.PathLike[str],
    record: dict[str, Any],
    when: datetime,
    *,
    max_rows: int,
    max_days: float,
) -> bool:
    """Append one compact JSON line to the cycle log, then trim to the retention bounds.

    A ``"ts"`` key (``when`` as ISO-8601) is added in front of ``record``. A
    missing directory is created. If the
    file does not end with a newline (an earlier append was cut short), a
    newline is written first so the new row starts on its own line. Returns
    ``True`` if the row was appended, ``False`` (after a warning) if it was not.
    A failure of the trim afterwards is logged but does not change the result.

    Raises:
        TypeError, ValueError: the retention bounds are not valid
            (see :func:`check_retention`). Nothing else raises.
    """
    check_retention(max_rows, max_days)
    cycles_p = Path(cycles_p)
    try:
        row = (json.dumps({"ts": when.isoformat(), **record}, separators=(",", ":")) + "\n").encode("utf-8")
        cycles_p.parent.mkdir(parents=True, exist_ok=True)  # a missing directory is created, as for the ledger
        with open(cycles_p, "a+b") as fh:
            fh.seek(0, os.SEEK_END)
            if fh.tell() > 0:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    row = b"\n" + row
            fh.seek(0, os.SEEK_END)
            fh.write(row)
            fh.flush()
    except Exception as exc:  # a history write must never stop the loop
        logger.warning("cycle log append failed (%s)", type(exc).__name__)
        return False
    try:
        trim_cycles(cycles_p, when, max_rows=max_rows, max_days=max_days)
    except Exception as exc:  # the row is already written; trimming can wait for the next run
        logger.warning("cycle log trim after append failed (%s)", type(exc).__name__)
    return True


# ---------------------------------------------------------------------------
# State file (freshness surface)
# ---------------------------------------------------------------------------

#: Key stamped into the next written state file after a corrupt read.
STATE_RECOVERY_KEY = "state_recovered_from_corrupt"

# read_state -> write_state hand-off, keyed by str(path). A caller reads the
# previous state, then rewrites the same path in the same run. A corrupt read
# must reach that rewrite so the file itself records "history was reset" and the
# fact is not only a log line. Module-level, so not thread-safe.
_PENDING_RECOVERY: dict[str, str] = {}


def read_state_checked(
    path: Path | str | os.PathLike[str], *, quarantine: bool = True
) -> tuple[dict[str, Any], str | None]:
    """Return ``(state, problem)``; ``problem`` is ``None`` unless the file was bad.

    A missing file is a clean first run (``problem=None``). A file that exists
    but is unreadable, not valid JSON (or nested more than 100 levels), or not a
    JSON object has lost whatever it held, and the next write would destroy the
    evidence. It is moved to ``<name>.corrupt`` (``quarantine=False`` leaves it in place) and the problem
    is reported. Never raises.
    """
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}, None
    except OSError as exc:
        return {}, f"state file unreadable ({type(exc).__name__}); previous state reset"
    except UnicodeDecodeError:
        raw = ""  # not UTF-8: bad content, set aside below like any file that is not JSON
    data = None
    if not _nests_deeper_than(raw, _RETRY_MAX_DEPTH):  # a too-deep file is bad content and never reaches the decoder
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            pass
    if isinstance(data, dict):
        return data, None
    if not quarantine:
        return {}, "state file corrupt (left in place); previous state reset"
    try:
        os.replace(path, path.with_name(path.name + ".corrupt"))
        kept = "quarantined as .corrupt"
    except OSError:
        kept = "could not be quarantined"
    return {}, f"state file corrupt ({kept}); previous state reset"


def read_state(path: Path | str | os.PathLike[str]) -> dict[str, Any]:
    """Read the state file; ``{}`` when it is absent or bad. Never raises.

    A corrupt file is quarantined to ``<name>.corrupt`` and logged at ERROR, and
    the next :func:`write_state` to the same path stamps
    ``state_recovered_from_corrupt`` into the rewritten file, once, so the reset
    is visible rather than silent. Use :func:`read_state_checked` to get the
    problem text.
    """
    path = Path(path)
    state, problem = read_state_checked(path)
    if problem:
        _PENDING_RECOVERY[str(path)] = problem
        logger.error("state file %s: %s", path.name, problem)
    return state


def write_state(path: Path | str | os.PathLike[str], state: dict[str, Any]) -> None:
    """Write ``state`` atomically (``.tmp`` sibling, then ``os.replace``), creating parent directories.

    If an earlier :func:`read_state` of this path found it corrupt, the payload
    also carries ``state_recovered_from_corrupt`` for this one write.
    """
    path = Path(path)
    problem = _PENDING_RECOVERY.get(str(path))
    if problem:
        state = {**state, STATE_RECOVERY_KEY: problem}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        with open_like(tmp, path, binary=False) as fh:  # keeps the permission bits of the old file
            fh.write(json.dumps(state, indent=2, sort_keys=True))
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    _PENDING_RECOVERY.pop(str(path), None)  # one-shot, and only once the marker is on disk
