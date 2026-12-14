# remediation-ledger

A small Python library for loops that poll a failure signal (API errors,
front-end exceptions, alerts that stay open) and start an automated fix, for
example an AI agent session, for each new failure. It keeps one durable record
per failure, keyed by a fingerprint, and applies a deterministic policy to it:
act once per **new** failure (or a resolved one that came back after its
cooldown), cap the attempts, hand the failure to a human when the cap is hit,
treat a burst of new failures as one incident, and call a failure resolved only
after several quiet runs in a row. Python 3.10+, standard library only.

**What it does not do.** It does not read your signal source, does not fix
anything and does not call a language model. What a "fix" is, and what it may
touch, is entirely up to the dispatcher you write. It makes no network calls,
starts no other program and has no command-line interface. "Resolved" means "the
failure stopped appearing in K consecutive reads", not "the fix worked".

**What it writes.** Two files, at paths you give it: the **ledger** (one JSON
object, rewritten atomically by every cycle that read the signal source, and
before and after each fix it starts) and the **cycle log** (JSON Lines, one row
per cycle, trimmed to a row count and an age). The ledger holds, per
fingerprint, the `kind`, `surface`, `owner` and `detail` you passed in plus
counts, status, times and session ids. The cycle log holds the counts of each
cycle and one outcome per fingerprint (fingerprint, `kind`, `surface`, `owner`,
the policy's reason, the action taken, the session id), but not `detail`. Next
to those it creates only a `.tmp` sibling during a write, and, if it finds a
ledger whose content it cannot parse, a `<ledger>.corrupt-<UTC time>` file (the
old file, renamed; see "Limits"). A new file is created with the process's
default permissions; a file that is rewritten keeps the permission bits it had,
so a `chmod 600` stays (where the file system allows it: on one that refuses
`chmod`, the new file keeps the bits it was created with and the save goes on;
if the file's bits cannot be read at all, for a reason other than "it does not
exist" such as a stale network mount or an I/O error, the save fails and is
retried, rather than rewriting the file with the default permissions; if it
keeps failing, the loop stays stopped and its save-failure alert says so).
The directory of either file is created if it is missing.

## Install

```bash
pip install git+https://github.com/plerity/remediation-ledger
```

Python 3.10 or newer. No runtime dependencies. A time zone other than `"UTC"` in
the business-hours window needs the system time zone database (on Windows, the
`tzdata` package).

## Usage

```python
from pathlib import Path

from remediation_ledger import PolicyConfig, RemediationLedger, Signal, fingerprint_hash, run_cycle


class Dispatcher:
    def dispatch(self, entry):
        print(f"  starting a fix for {entry.kind} on {entry.surface} (attempt {entry.attempts + 1})")
        return "job-1"  # your session or job id; return None if nothing started


class Escalator:
    def escalate(self, entry, reason):
        print(f"  handing to a human: {reason}")
        return True  # True only once the hand-off is really recorded


state = Path("state")
ledger = RemediationLedger(state / "ledger.json")  # must be somewhere durable, not a temp directory
config = PolicyConfig(allowed_kinds=frozenset({"TimeoutError"}))

failure = Signal(
    fingerprint=fingerprint_hash("orders-api", "GET /orders", "TimeoutError"),
    kind="TimeoutError",
    surface="orders-api GET /orders",
    count=4,
    owner="payments-team",
)

for tick in (1, 2, 3):
    result = run_cycle(
        signals=[failure],  # what your signal source shows right now
        ledger=ledger,
        cycle_log=state / "cycles.jsonl",
        config=config,
        dispatcher=Dispatcher(),
        escalator=Escalator(),
        shadow=False,  # the default is shadow mode: notify once, dispatch nothing
    )
    print(f"run {tick}:", [(o.action, o.reason) for o in result.outcomes])
```

Output (this script was run against this version):

```
  starting a fix for TimeoutError on orders-api GET /orders (attempt 1)
run 1: [('dispatched', 'eligible: allow-listed, owned, within limits')]
run 2: [('skipped', 'remediation already active (in_flight)')]
run 3: [('skipped', 'remediation already active (in_flight)')]
```

The same failure was seen three times and one fix was started. The first run
created `state/ledger.json` and `state/cycles.jsonl`; a new process pointed at
the same files would also skip it.

`examples/flapping_error.py` is a longer simulation with a fake clock and fake
dispatcher (`PYTHONPATH=src python examples/flapping_error.py`). It walks one
error through a first dispatch, repeats, two quiet runs and resolution, a
regression inside the cooldown, a second dispatch after it, a dead fix session
that is released and, with the attempts used up, escalated, and finally a burst
of five new fingerprints that trips the breaker. A test runs it and checks that
sequence.

Two defaults are deliberate. `PolicyConfig()` allows no kind of failure, so
until you list `allowed_kinds` every fingerprint goes to your escalator. And
`run_cycle` starts in **shadow mode**: it detects, notifies once per
fingerprint, and never dispatches or escalates, so you can watch what a live
loop would do before you let it act.

## What one cycle does

`run_cycle(signals=..., ledger=..., cycle_log=..., ...)` is what you call on each
tick, with what the signal source shows right now. In order:

1. Merge signals that share a fingerprint, and note which fingerprints are
   present. `signals=None` means the read itself failed (see below).
2. Run the reapers that are enabled (each is off until you set its threshold).
3. Record a quiet run for every active fingerprint that is absent from this read.
4. Observe every present signal: create or touch its ledger entry.
5. Mass-failure breaker. If it trips: one critical notification, deduplicated
   against the cycle log, nothing decided or dispatched, and the cycle ends.
6. Decide each fingerprint with the policy, most urgent first.
7. Act, **write-ahead**. The ledger is saved once before anything is acted on.
   Then, for each fix within the `max_inflight` budget: record the intent (status
   `dispatched`, attempts + 1, cooldown started), save, and only then call the
   dispatcher; afterwards record the result (`in_flight` with the session id, or
   the previous state plus a back-off) and save again. Or escalate, and save. In
   shadow mode, notify once instead. If any save fails, nothing more is started
   or escalated in that cycle.
8. Save the ledger, then append one row to the cycle log.

A failure to save the ledger does not raise out of `run_cycle`. The result has
`save_failed=True` and a `save_error`, every fingerprint that was not acted on
has a `save_failed` outcome, the failure is logged, a critical notification is
sent once (repeated only after `breaker_realert_hours`, like the breaker alert),
and the cycle-log row is written if the log is writable. Your loop sees it in
the result; the library will not start a fix it could not record.

`Signal` checks its fields when you build it, and raises `TypeError` or
`ValueError` naming the field: `fingerprint` a non-empty `str`; `kind` and
`surface` a `str` (`kind=None` is refused; an empty `kind` means "unclassified"
and goes to a human); `owner` a `str` or `None` (a blank string becomes `None`);
`count` an `int`, not a `bool`, from 0 to 10**15; `priority` an `int`; `detail`
a `dict` that encodes with exactly the `json.dumps` arguments the ledger file is
written with (`indent=2`, `sort_keys=True`, `ensure_ascii=True`,
`allow_nan=False`): no NaN or Infinity, no mixed key types, no circular
references; nested at most 64 levels; at most 100,000 dicts and lists in all; and
no integer (value or key) of more than about 600 digits, which an interpreter
configured with a lower integer-to-text limit could not read back. The ledger
stores `detail` as the file will hold it, a deep copy in which keys are strings
and tuples are lists, so `{502: "x"}` is stored as `{"502": "x"}` and nothing you
keep a reference to can change it later. A `str` or `int` subclass is converted
to a plain `str` or `int`.

**What the ledger keeps is bounded in count, depth and integer size, not in
bytes.** The caps apply to the state, not only to each incoming signal: nesting,
the number of dicts and lists, and the size of an integer. A string can still be
as long as you make it, so keep long text out of `detail`. When an observation
carries a non-empty `detail`, it *replaces* the entry's stored `detail`; it is
not merged across cycles, so a fingerprint seen a million times still holds one
observation's worth of detail. An observation with no detail leaves what is
stored. Duplicate signals for one fingerprint in one read are merged one after
the other, in the order given: counts add and saturate at 10**15, the first
non-blank owner wins, the lowest priority wins, details merge by key with later
keys winning, and `kind` and `surface` of the first signal are kept. If adding a
signal's detail would leave the merged detail with more than 100,000 dicts and
lists, that signal's detail alone is dropped (the detail merged so far is kept
and the signals after it are still merged in), `CycleResult.detail_dropped`
counts it and a warning is logged; the merge never raises for it. The merge takes
time in proportion to the size of the details. `Signal.detail` is the signal's own
copy; changing it after construction is not supported (the next `run_cycle`
raises `TypeError` for it). A `Signal` can be hashed (the hash leaves `detail`
out) and compares equal when every field is equal.

`signals` may be any iterable of `Signal`; it is read once, into a list (a
generator is not mistaken for an empty read). A dispatcher's session id is
converted with `str()` if it is not already a string (and cut to 500
characters), so a job number or a UUID is recorded instead of corrupting the
file, and an id of `0` or `""` still counts as a started fix. `cycle_log` may not
be the ledger file, nor its `.tmp` or `.corrupt-*` siblings, nor a hard link to
the ledger, nor a symlink loop: `run_cycle` raises `ValueError` at once, because
rows appended to the ledger would make it unreadable. A relative `cycle_log` is
read against the current directory at each call (the ledger's path is fixed when
it is built), so pass an absolute path if the process can change directory.
`run_cycle` also checks its other arguments before it changes anything: `shadow`
must be a `bool` (the string `"false"` is refused, not read as true),
`blocking_sources` may hold only `str`, and the retention bounds must be sensible.
`PolicyConfig(business_hours_only=...)` must be a `bool` for the same reason.

It returns a `CycleResult` with the counts and one `Outcome` per fingerprint
(`dispatched`, `skipped`, `capped`, `held`, `escalated`, `launch_failed`, ...).
It also reports how many fix sessions are live when the cycle ends (`active`) and
how many hours old the oldest is (`oldest_active_hours`, `None` when none is), so
a session that is stuck holding a slot shows without reading the ledger. The same
data is the cycle-log row.

The three things you supply are `typing.Protocol` classes in
`remediation_ledger.protocols`: `Dispatcher.dispatch(entry) -> str | None` (it
gets its own deep copy of the entry as it was before this attempt, so
`entry.attempts` is the number of fixes already tried, and nothing it does to
that copy reaches the ledger, even when the launch fails),
`Notifier.notify(title, summary, severity) -> bool` and
`Escalator.escalate(entry, reason) -> bool`. Each reports failure in its return
value; an exception is caught, logged and treated the same way. The three
methods must be plain (synchronous) functions: `run_cycle` raises `TypeError` at
the start if one is an `async def` (also in shadow mode and for a failed read,
where the method would not be called, so that the mistake shows before you go
live), and an awaitable returned anyway is counted as a failed call and closed
if it can be (so an async escalator can never mute a failure without handing it
off). A `Task` or `Future` has no `close()`: one that your dispatcher already
scheduled keeps running, but the cycle records a failed launch, because it cannot
know the work finished.

## The state machine

Each fingerprint has one ledger entry with a `status`:

| From | Event | To |
|---|---|---|
| (new) | first sighting | `detected` |
| `detected` | policy says dispatch (intent recorded and saved **before** the dispatcher is called) | `dispatched` (attempts + 1, cooldown starts, `launch_failures` reset) |
| `dispatched` | the dispatcher returned an id | `in_flight` (session id recorded, ledger saved) |
| `dispatched` | the dispatcher returned `None` or raised | back to the state before the intent, plus `launch_failures` + 1 and a short back-off; no attempt, no slot (saved) |
| `dispatched` | the process stopped, or the save after the launch failed | stays `dispatched`: active, so no second fix starts; released by the stale-session reaper (if enabled), or resolved after K quiet reads like `in_flight` |
| `detected` | `launch_failures` reached `max_launch_failures`, not auto-fixable, no owner, or attempts used up, and the escalator recorded it | `escalated` |
| `in_flight` | absent for K consecutive reads | `resolved` |
| `in_flight` or `dispatched` | older than `stale_active_hours` and the failure still firing | `detected` (attempts and cooldown kept) |
| `detected` | absent for `stale_detected_days` (reaper) | `resolved` |
| `escalated` | caller confirmed recovery, and quiet for `stale_escalated_days` (set above 0) | `resolved` |
| `resolved` | seen again (a regression) | `detected` (attempts and cooldown kept, notification state cleared) |
| any | `resolve_fingerprint()` called by an operator | `resolved` (refuses an active entry unless forced) |
| any | operator sets `status = "muted"` | `muted` (nothing in the package sets it, and nothing reaps it) |

`escalated` and `muted` are terminal for the policy: it never dispatches them
again. `attempts` is never reset by any transition (an attempt undone by a
failed launch was only counted by the write-ahead intent, and goes back with it).

The table lists what `run_cycle` does. The individual ledger methods
(`mark_dispatched`, `mark_escalated`, ...) do not guard transitions: called by
hand, `mark_dispatched` will make an `escalated` or `muted` entry `in_flight`
and `mark_escalated` will overwrite `muted`.

The policy checks, in this order: muted or escalated (skip), active (skip),
too many failed launches (to a human), cooldown or launch back-off (skip),
occurrence threshold (skip), kind and surface gates (to a human), no owner (to a
human), attempt limit (to a human), business-hours window (hold), otherwise
dispatch. Every step is in `policy.decide()`, which takes the current time as an
argument, reads no clock and does no I/O, apart from reading the time zone
database the first time a named time zone is used.

`allowed_kinds` matches a `kind` by the whole string or by its last
dot-separated segment, so the entry `"TimeoutError"` also allows
`"socket.TimeoutError"`, and also `"x..TimeoutError"` and `".TimeoutError"`. The
rule is there so that you can list exception class names without their module
path. It matches by shape, so build `kind` from a class or rule name you trust,
never from free text that someone outside your system can influence. The rule is
kept (whole-string matching only would be stricter) because dotted exception
names are the common case. For strict matching, write the full names in
`allowed_kinds` and keep `kind` free of dots you do not control. `allowed_kinds`
rejects empty entries. `PolicyConfig` refuses a bare `str` (or `bytes`) for
`allowed_kinds`, `sensitive_surfaces` and `business_days`, because a string would
be read as a collection of characters and `"Error" in "TimeoutError"` would let
`kind="Error"` through; lists and sets are accepted and stored as `frozenset`.
`sensitive_surfaces` folds case and Unicode compatibility forms before
comparing. Every count setting (`max_inflight`, `max_attempts`,
`max_launch_failures`, `min_occurrences`, `mass_failure_threshold`,
`resolution_green_runs`) is an `int` of at most 1,000,000,000 and is refused above
that, so that a value of thousands of digits cannot pass construction and then fail
inside a message on every cycle.

## Design invariants

Each of these is covered by a test in `tests/`; the test file is named in
brackets.

* **Edge-triggered.** A fingerprint is dispatched once when new; repeats are
  skipped while its fix is active or cooling down, including after a restart
  (`test_cycle.py`).
* **No fix starts before its intent is on disk.** The intent (status
  `dispatched`, attempts + 1) is saved before the dispatcher is called. If that
  save fails, the dispatcher is not called, for that fingerprint or any later
  one in the cycle. Across restarts, a ledger that cannot be written produces no
  launches, not one launch per tick, and a launch never exceeds `max_attempts`
  (`test_cycle_safety.py`).
* **Bad input is refused where it enters.** `Signal` and `PolicyConfig` check
  types and values when built (non-finite or enormous times, `kind=None`, a
  `detail` that cannot be encoded, a bare string where a collection is expected),
  the ledger converts a session id to `str`, and `save()` refuses to write a
  ledger that `load` would reject, so a wrong value cannot turn into a
  quarantined ledger and a relaunch storm. What the boundary accepts is encoded
  with the same `json.dumps` arguments `save()` uses, and what the ledger keeps
  per fingerprint is one observation's detail, so an accepted `Signal` can be
  saved however many times it is seen, up to the limits of the Python stack (a
  64-level `detail` needs about 140 spare frames when saved, and saving fails,
  and stops the cycle, if the caller is already nearly at the recursion limit)
  (`test_state_caps.py`, `test_boundary.py`, `test_cycle_safety.py`,
  `test_hardening.py`, `test_ledger.py`, `test_argument_checks.py`). Merging
  duplicate signals gives exactly the result of merging them one at a time, also
  at the caps (`test_merge_equivalence.py`).
* **Hysteresis.** A fingerprint is resolved only after `resolution_green_runs`
  consecutive reads without it; a sighting in between restarts the count
  (`test_cycle.py`, `test_ledger.py`).
* **A failed launch counts no attempt and takes no slot, but backs off and
  escalates.** If the dispatcher returns `None` or raises, no attempt is counted,
  no session is recorded and no concurrency slot is used, so a broken launcher
  cannot use up the real attempts. The failure is counted in
  `launch_failures`, the fingerprint is skipped for `launch_retry_hours`
  (default 0.25), and after `max_launch_failures` in a row (default 3; `0`
  disables this) it goes to the escalator with a reason naming the count. A
  successful dispatch resets the count. If the escalator does not record a
  hand-off, the fingerprint is not muted and the escalation is retried on the
  next run (`test_cycle.py`, `test_policy.py`).
* **Never resolve on ignorance.** A failed read (`signals=None`) changes no
  ledger state. Fingerprints you pass as `blind_fingerprints` get no quiet run
  and are not reaped. Escalated entries are closed only for fingerprints the
  caller lists in `confirmed_recovered`, and a fingerprint present in this read
  is removed from that list (`test_cycle.py`).
* **Fail-safe directions are explicit.** The two reapers that close entries
  (escalated, detected) leave an entry open when its `last_seen` cannot be read.
  The reaper that releases a stuck session releases it when its dispatch time
  cannot be read, because a slot held forever is the worse outcome
  (`test_reapers.py`).
* **Fail-safe defaults.** The default policy allows nothing, `run_cycle` starts
  in shadow mode, a failure with no owner goes to a human instead of being
  guessed at, and a ledger row with an unknown status is not trusted
  (`test_policy.py`, `test_cycle.py`, `test_ledger.py`).
* **Mass-failure breaker.** More than `mass_failure_threshold` new fingerprints
  in one run, or any entry in `blocking_sources`, trips it: one critical
  notification (repeated only if the condition changes or `breaker_realert_hours`
  pass, and retried if delivery failed), and nothing dispatched that run
  (`test_cycle.py`, `test_policy.py`).
* **Durable state.** The ledger path may not be inside the system temporary
  directory (below), writes are atomic and flushed, and a ledger with bad
  content is moved aside, not overwritten (`test_ledger.py`); one that cannot be
  read at all raises and is left alone (`test_state_caps.py`). A ledger is
  loaded without changing the interpreter's recursion limit, also from a nearly
  full stack (`test_decode_thread.py`), and a rewrite keeps a file's permission
  bits (`test_files_and_paths.py`). The cycle log can lose at most the row being
  written when a process dies, never earlier rows (`test_hardening.py`).
* **Daylight saving.** The business-hours window uses a time zone name and the
  time zone database, not a fixed offset; there are tests on both sides of the
  spring and autumn changes in `America/Denver` (`test_policy.py`).
* **Standard library only.** A test imports the package in a child process and
  checks that it loads no module from outside the standard library
  (`test_import_isolation.py`).

### Why the ledger refuses a temporary directory

The ledger is circuit-breaker state: attempt counts, cooldowns, escalation
flags. If it is deleted, every failure that is still firing looks new, and the
loop starts a fix session for each of them at once, a relaunch storm.
Temporary directories are the usual place for files to be deleted
(`tempfile.gettempdir()`, cleaned by the operating system or by a scheduled
sweep). So `RemediationLedger(path)` raises `TemporaryPathError` if `path`
resolves to a location inside `tempfile.gettempdir()`. Pass
`allow_temporary=True` for tests and throwaway simulations; this repository's
tests and example do. The check compares resolved paths against the
`tempfile.gettempdir()` of the moment the ledger is created, so a symlink into
it is refused too. It does not know about other places that get cleaned:
`/var/tmp` and `/dev/shm` are accepted, and so are a container's writable layer
and a CI workspace.

### Why the fingerprint hash is frozen

Ledger entries are keyed by `fingerprint_hash(*parts)`, the SHA-1 of the parts
joined with `"|"`. If the algorithm, the separator, the encoding or the part
order ever changes, every known failure hashes to a new key: escalated ones
look new, attempt counts and cooldowns are lost, and the old entries are left
behind as orphans. The test file pins digests of known inputs so a change
cannot slip in. SHA-1 is used only as a short stable key (the call passes
`usedforsecurity=False`). Parts are joined without escaping, so
`("a|b", "c")` and `("a", "b|c")` collide; keep `"|"` out of your parts.

## Limits

* **Not thread-safe, not process-safe, no file lock.** Run one runner, on a
  timer. Two runners sharing a ledger file overwrite each other's changes. If
  you cannot guarantee one runner, take an operating-system lock around each
  cycle yourself. A common way to end up with two is a cycle that outlasts the
  timer's interval: a dispatcher, escalator or notifier that blocks for longer
  than the interval lets the next tick start while the last is still running.
  Keep those calls short (start the work and return its id), or make the timer
  skip a tick while the last cycle is still running.
* **A change of fingerprint scheme orphans entries.** Old entries stay in the
  file and nothing observes them again; escalated ones can only be closed with
  `confirmed_recovered`. The same failures reappear under new fingerprints, as
  a burst that the breaker will probably catch. Start a new ledger file, or
  migrate the keys, when you change what goes into a fingerprint.
* **An entry keeps the `kind`, `surface` and `owner` of its first sighting.**
  Later observations refresh the times, counts and `detail`, but do not change
  those three (an owner is filled in only if the entry has none). The policy
  reads `kind` and `surface` from the entry, so changing them under an existing
  fingerprint would change what a failure that is already tracked is allowed to
  do. A failure whose kind or surface can change should have them in its
  fingerprint, so that a change starts a new entry; a changed owner is changed
  in the ledger by hand (`entry.owner = ...`, then `save()`).
* **The policy decides eligibility; your dispatcher decides what "fix" means.**
  The library cannot tell whether a fix worked, only whether the failure kept
  appearing. Quiet runs are only meaningful if every read covers the same window
  and sources; a read that could not see a failure must say so with
  `blind_fingerprints` or `signals=None`.
* **The breaker suppresses the run that first sees a burst, not the following
  ones.** "New" means never seen, or resolved and back. After the tripped run
  the burst's fingerprints are in the ledger as known, so the next run decides
  each of them on its own merits, limited by `max_inflight`, cooldown and the
  rest of the policy (`test_the_breaker_suppresses_only_the_run_that_saw_the_burst`).
  To hold dispatching for the length of an incident, pass `blocking_sources`
  while it lasts.
* **A dispatcher that fails is retried a few times, then handed to a human.** A
  failed launch is retried after `launch_retry_hours` and escalated after
  `max_launch_failures` in a row. With `max_launch_failures=0` it is never
  escalated and is retried after each back-off indefinitely; watch
  `launch_failed` in the cycle log if you choose that. The count is per
  fingerprint: a dispatcher that is down for everything makes every fingerprint
  escalate separately, each with its own queue entry.
* **A stuck fix session holds its slot until you enable the reaper, and the
  reaper is a guess.** `stale_active_hours` defaults to `0` (off). With it off,
  an entry whose session died stays `in_flight`, and an entry whose process
  stopped between the intent and the result stays `dispatched`, indefinitely,
  and counts against `max_inflight` (unless the failure goes quiet: K quiet
  reads resolve such an entry whether or not the reaper is on). That is the
  price of "never start a fix twice". `CycleResult.active` and
  `oldest_active_hours` show such a stuck slot. If you turn the reaper on,
  remember that the library cannot see the session: it only compares the
  dispatch time with `stale_active_hours`. A session that is still working after
  that long is released, and the policy may then start a second, concurrent fix
  for the same failure. So set it longer than your longest fix. The cooldown is
  kept on release, so the earliest second launch is the later of
  `stale_active_hours` and `cooldown_hours` after the first; `max_attempts` still
  bounds the total. It is off by default because the guess can be wrong, and a
  wrong guess starts a duplicate fix. The other two reapers are also off by
  default.
* **A crash can still lose the record of a fix, in a small window.** The intent
  is saved before the dispatcher is called, so a process that dies earlier
  starts nothing, and one that dies during or after the call leaves a
  `dispatched` entry that blocks a second launch. What remains: if the process
  dies after the dispatcher started a session but before the save that records
  its id, the ledger shows `dispatched` without a session id (the fix runs and
  is not tracked, and is released by the reaper if enabled). If your dispatcher
  raises after it started something, there is no id, the launch counts as
  failed, and the fingerprint can be dispatched again after the back-off, at
  most `max_launch_failures` times in a row. A save that keeps failing stops the
  cycle before any launch; it does not make a launch repeat.
* **An escalation is at least once, not write-ahead.** The escalator is called
  first and the muted state is saved after. A process killed in between calls
  the escalator again after the restart, and if every save after the first of a
  cycle keeps failing (a disk that fills up, a directory that turns read-only)
  and the process is restarted each tick, the hand-off is repeated once per tick.
  For a human queue a repeat is safer than a lost hand-off, so this was not
  changed; make your escalator idempotent on `entry.fingerprint` (it receives a
  copy of the entry). Fixes are different: those are write-ahead, so a fix is
  never started twice for the same attempt.
* **One entry that cannot be saved stops every fingerprint.** The ledger is one
  file and a save writes all of it, so while a single entry cannot be encoded,
  no save succeeds, and since nothing is started or escalated without a
  successful save, nothing is until that entry is fixed. The failure does not
  raise: the result has `save_failed=True` and `save_cause` naming the entry
  (`entry 1a2b3c4d cannot be saved (TypeError)`, never its content), and the
  critical alert says the same. Through `Signal` and `observe()` this should not
  happen: `detail` is checked with the encoder `save()` uses, copied, capped in
  depth, size and integer length, and replaced (not accumulated) on each
  observation. It takes changing an entry directly (the dispatcher and the
  escalator each get their own deep copy, so they cannot), or running out of
  stack. Nothing isolates a bad entry automatically; fix or delete it in the
  ledger object and call `save()`.
* **The ledger path is resolved once.** `RemediationLedger(path)` makes the path
  absolute and follows symlinks when it is constructed, so a later `chdir` does
  not move the file and a saved ledger is written through a symlink to its
  target (the link is not replaced). A directory is refused with
  `IsADirectoryError` and left alone.
* **Entries are never deleted.** The ledger grows with the number of distinct
  fingerprints ever seen, and every save rewrites the whole file, with a flush
  and a check of every row. A cycle that escalates N fingerprints does N + 2
  saves, so its cost grows with N times the ledger size. Measured with Python
  3.12, one thread, on a shared Linux machine, for one cycle that escalates every
  entry of a synthetic ledger of N entries (the best of three runs each): about
  1.6 s for 200, 6.2 s for 500 and 20 s for 1,000. The cycle log is bounded by
  rows and age, not by size: each row holds one outcome per present fingerprint,
  roughly 300 bytes each (measured 245 to 313 with short `kind`, `surface` and
  `owner` strings; longer ones make it larger), so with the default 500 rows and
  1,000 fingerprints present in every read the log can reach about 150 MB; lower
  `max_cycle_rows` if that matters. The depth scan adds roughly 45 ms per MB of
  cycle log read on each trim. Prune the ledger yourself if its size matters.
* **A ledger with bad content is replaced by an empty one; one that cannot be
  read is not.** A file that is not valid JSON or UTF-8, is not an object, or
  holds a row that is not understood (wrong type, unknown status, a `detail`
  over a cap) is renamed to `<name>.corrupt-<UTC time>` and a warning is logged,
  so the evidence is kept, but its attempt counts and escalation flags are not
  in effect, and the good rows in it are not used. A burst of "new" fingerprints
  right after is expected. If even the rename fails, an error is logged and the
  next save overwrites the file. A file that exists but cannot be *read*
  (permission denied, an I/O error, a flaky network file system) is a different
  case: `RemediationLedger(path)` raises the `OSError` and leaves the file where
  it is, because replacing a good ledger with an empty one on a transient error
  would lose every attempt count and escalation flag. Likewise a valid ledger
  loaded from a nearly full stack is not quarantined: on Python 3.10 and 3.11
  the JSON decoder shares the frame budget, so a `RecursionError` while decoding
  is retried once on a new thread, which starts with an empty call stack, and
  only a file that is too deep even there (deep on its own) is treated as bad
  content. A file that nests more than 100 levels (nothing this library writes
  does) is never handed to the decoder at all: a linear scan of the text (about
  25 to 30 ms per MB for a ledger this library wrote) finds it first and it is
  set aside as bad content, on whatever thread builds the ledger. So a hostile
  or damaged ledger file cannot make the decoder overflow its C stack, even on a
  thread whose stack your program made small with `threading.stack_size()`. The
  retry changes nothing process-wide (the interpreter's recursion limit is never
  touched, so other threads of your program are not affected); the helper thread
  lives for the length of that one decode. If the thread cannot be started, the
  constructor raises the `RuntimeError` and leaves the file where it is.
* **Run the loop on a thread with a normal stack.** The scan above (which also
  runs before the cycle log and the state file are decoded) is the only
  protection against deep nesting; the rest of the library is ordinary Python, and
  on a thread whose stack is made very small it has no such protection. In
  testing, building, saving and reloading a ledger with a 64-level `detail` on a
  thread with a 128 KiB stack crashed Python 3.10 (the same in 0.1.0); the same
  run with 256 KiB or more, and on Python 3.12 and 3.14 at 128 KiB, did not. On
  a 64 KiB stack, Python 3.14.11 raised `RecursionError` inside the constructor
  for a deeply nested ledger file, so the file was left where it was. Leave
  `threading.stack_size()` at its default for the thread that runs the loop.
* **Writes are as durable as the file system.** Saves use a flushed temporary
  file and `os.replace`; the containing directory is not fsynced.
* **A hand-edited ledger is trusted.** Anyone who can write the file can mark a
  failure resolved, muted or in flight. A timestamp that cannot be parsed is
  treated as described under the reapers, a cooldown that cannot be parsed counts
  as no cooldown, and a timestamp without an offset is read as UTC.
* **Text from your signal source ends up in messages and files.** `kind`,
  `surface` and `owner` go into notification text and escalation reasons after
  control and invisible characters are replaced by spaces and long values are cut
  (`policy.clean_text`); the ledger and the cycle log keep the original values,
  and `detail` goes to the ledger only (as stored, see above). If they can
  contain secrets or text written by someone you do not trust, clean them before
  you build a `Signal`. If your dispatcher passes an entry to an AI agent, treat
  those fields as untrusted input. New files are created with the process's
  default permissions (often readable by other local users); `chmod` them once
  (a rewrite keeps the bits) or set the directory's mode if that matters.
* **Cycle-log failures do not stop the loop.** If a row cannot be written, a
  warning is logged and `CycleResult.cycle_logged` is `False`; nothing is
  raised. A crash while a row is being written loses at most that row. Breaker
  and save-failure alerts are deduplicated through the cycle log, so a deleted or
  damaged log, a log directory that stops being writable, or `max_cycle_rows`
  trimming the alert row while an incident continues makes the alert go out
  again. Retention arguments must be sensible: `max_cycle_rows` from 1 to
  1,000,000,000, `max_cycle_days` above 0 and at most 36,500 (0 is refused, not
  read as "unlimited", and a larger value is refused because it would make the
  cutoff date overflow and silently stop all trimming). A damaged line in the
  log, or one nested more than 100 levels, is skipped when it is read, found by
  the same scan as for the ledger (on a thread with a normal stack: see "Run the
  loop on a thread with a normal stack" above). The state file is treated the
  same way: nested more than 100 levels, it is set aside as bad content.
  `write_state` and `append_cycle` do not refuse a value that deep, so keep your
  own state and rows shallower than that.
* **Business hours** are whole local hours within one day (`start < end`, no
  window across midnight), on the weekdays you list.
* **Tested on Linux.** The tests were run on Python 3.10, 3.11, 3.12, 3.13 and
  3.14 on Linux; the workflow in this repository runs the same versions. Other
  operating systems are expected to work and are untested.
* **`read_state` / `write_state`** in `remediation_ledger.cycle_log` are
  optional helpers for a freshness file of your own. `run_cycle` does not use
  them and writes only the ledger and the cycle log. They keep module-level state
  (not thread-safe).

## Related work

Other open-source projects touch parts of this problem. This list was compiled
on 2026-12-09 by reading each project's README or documentation page and its
repository metadata. It is not complete, the projects were read and not run,
and each project's own documentation is the authority on what it does. Star
counts are as read on that day.

* **[rutvej/DAA](https://github.com/rutvej/DAA)** (MIT, 55 stars). A
  self-hosted agent that takes an error report, investigates it and opens a
  pull request with a fix. Its README describes SHA-256 deduplication of
  errors and sliding-window cooldowns. It is the whole pipeline, including the
  investigation and the fix. This library is only the ledger and the policy, for
  a loop and a dispatcher you write, and has no model, no repository access and
  no network use.
* **[autosentry](https://pypi.org/project/autosentry/)** ([source](https://github.com/ulmentflam/autosentry),
  Apache-2.0, 2 stars; PyPI version 0.15.1 on that day). A supervisor for a
  long-running command: it watches the command's log, applies recovery rules,
  escalates to a Claude Code shell, and writes an incident folder and an
  attempts ledger. It runs and restarts the process. This library does not
  supervise anything; it is the state and the policy that such a supervisor
  could sit on.
* **[Prometheus Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/).**
  Its documentation describes grouping (alerts of a similar nature into one
  notification), inhibition (suppressing notifications for some alerts while
  others are firing) and silences (muting alerts for a time). Those govern
  notifications to people. This library governs whether to start an automated
  fix, and it records attempts, cooldowns and escalations per failure. The
  breaker here has a similar aim to grouping during an outage: many failures at
  once are treated as one incident.
* **[pybreaker](https://github.com/danielfm/pybreaker)** (BSD-3-Clause, 712
  stars; PyPI version 1.4.1 on that day). An implementation of the circuit
  breaker pattern that guards calls to an integration point, with a failure
  threshold and a reset timeout. It wraps one operation and opens after
  repeated failures of that operation. The breaker here works on a whole run
  (a burst of new fingerprints) and is not a call wrapper.

## Development

```bash
pip install -e '.[test]'
python -m pytest tests/
```

No mocking library is used. The tests drive the real ledger and real files
under pytest's `tmp_path`, with small fake dispatchers, notifiers and
escalators that record their calls. A few tests use pytest's `monkeypatch` to
make `os.replace` fail, to point `tempfile.tempdir` somewhere else, to make a
function raise, or to shrink a size cap so that a test needs less data, so that
the failure paths can be exercised. Time is passed in,
so no test depends on the clock except the two that check the default.

## How this was written

This code was written with AI coding assistants (Claude Code) under a person's
direction. Before each release, separate AI review passes read every file and
try to break it, and a person approves the release.

## Issues and pull requests

Bug reports are welcome. Do not paste real fingerprints or logs that reveal
internal names; a small synthetic case is enough (see
[`SECURITY.md`](https://github.com/plerity/remediation-ledger/blob/main/SECURITY.md)).
This is maintained by one person; there is no promise of support or of a reply
time.

## License

Apache License 2.0. See
[`LICENSE`](https://github.com/plerity/remediation-ledger/blob/main/LICENSE) and
[`NOTICE`](https://github.com/plerity/remediation-ledger/blob/main/NOTICE). No
trademark license is granted: "Plerity" is a name of Plerity, Inc., and the
license does not grant use of it.
