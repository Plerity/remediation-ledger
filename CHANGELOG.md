# Changelog

## 0.1.2

A small fix release. The loop's behaviour and safety rules are unchanged.

### Fixed

- **The small-stack test now pins what the README promises.** GitHub Actions failed `tests` for 0.1.1 on Python 3.14
  (the runner's build, 3.14.11): with a 64 KiB thread stack there is almost no headroom left, so building a ledger from
  a deeply nested file raised a Python `RecursionError` in the thread (the process exits normally, with no crash) and the
  file stayed where it was. The README already says that very small thread stacks are not supported; it promises only
  that a damaged ledger cannot overflow the C stack and crash the process. The test now checks exactly that for every
  stack size (the process is never killed by a signal), and checks that the file is set aside on a 256 KiB stack and on
  the platform default. At 64 KiB it accepts either "set aside" or "a Python exception and the file left in place".
  No library behaviour changed for the ledger.
- **The cycle log and the state file get the same depth scan before the decoder runs.** `read_cycles`, `trim_cycles`
  and `read_state_checked` used to call `json.loads` on a line or file of any depth, which could overflow the C stack of
  a thread whose stack the program made small. A line or file nested more than 100 levels is now handled as one that
  cannot be parsed: `read_cycles` skips the line, `trim_cycles` keeps it, and `read_state_checked` sets the state file
  aside (`.corrupt`). Nothing the loop itself writes is that deep. `write_state` and `append_cycle` write whatever you
  give them, so a state or a cycle-log row of your own that nests deeper than that is now set aside or skipped when it
  is read back.
- **A state file that is not valid UTF-8 is set aside instead of raising.** `read_state_checked` and `read_state` are
  documented as never raising, but a state file with a stray non-UTF-8 byte raised `UnicodeDecodeError` (in 0.1.1
  too) and, because the file stayed in place, again at every start. It is now handled like any other file that is
  not JSON: moved to `.corrupt` (or reported as "left in place" with `quarantine=False`).

### Tests

- The depth scan of a string with 500,000 escapes stays under 1 MB of peak memory (`tracemalloc`), and the scan stops at
  an escape the decoder refuses even when a closing quote follows it (both found by an independent review of 0.1.1).
- A line of the cycle log (read and trimmed) and a state file nested 100,000 levels deep are handled in a child process
  on a thread with a 262,144-byte stack, on every Python version, without a crash.
- The limit itself is pinned without threads: a cycle-log line or state file of exactly 100 levels is read, trimmed by
  age and accepted as any other, and one of 101 levels is skipped by `read_cycles`, kept by `trim_cycles` and set aside
  by `read_state_checked`.
- A non-UTF-8 state file (set aside, left in place, and through `read_state`), and a cycle-log row holding an encoded
  lone surrogate (`ED A0 80`), which `trim_cycles` dates and trims as it did in 0.1.1.

## 0.1.1

A fix release. Nothing here changes the safety rules (a fix is never started before its intent is saved, a failing
save starts and escalates nothing, attempt caps, escalation, back-off and the mass-failure breaker work as before).

### Fixed

- **A valid ledger is no longer set aside as corrupt when it is loaded from deep in the caller's call stack.** On
  Python 3.10 and 3.11 the JSON decoder shares the interpreter's frame budget, so a perfectly good ledger could fail to
  decode only because the code constructing `RemediationLedger` was already close to the recursion limit. It was then
  renamed to `.corrupt-<time>` and the loop started empty, losing every attempt count and escalation flag. The decode is
  now retried once on a short-lived helper thread, which starts with an empty stack. The interpreter's recursion limit
  is not changed, so other threads of your program are not affected. A file that is too deep even on an empty stack is
  still treated as bad content. A file nested more than 100 levels (the deepest ledger this library writes is about 66)
  is never decoded at all: a linear scan (about 25 to 30 ms per MB for a ledger this library wrote, run before the first
  decode) finds it first and it is set aside as bad content, on whatever thread builds the ledger. A hostile or damaged
  ledger file therefore cannot make the decoder overflow its C stack and crash the process, even on a thread whose
  stack the program made small with `threading.stack_size()`. One visible difference: a ledger with a part nested over
  100 levels in a key this library ignores used to load on every Python version (on 3.10 and 3.11 up to about the
  interpreter's recursion limit, on 3.12 and later to at least 5,000 levels); it is now set aside as bad content.
  Nothing this library writes is that deep. This does not make very small thread stacks a supported place to run the loop: see "Limits" in the README.
- **Merging many duplicate signals for one fingerprint no longer takes quadratic time.** With different detail keys,
  2,000 duplicates took about 5 seconds; the merge now takes time in proportion to the size of the details. The result
  is exactly what merging the signals one at a time gives, including when a size cap is reached (only the signal whose
  detail would break the cap loses its detail, and `detail_dropped` counts it) and when counts saturate at 10**15. One
  group of duplicates that reaches a cap no longer slows the merge of the others.
- **An `async def` dispatcher, escalator or notifier is refused.** It used to be accepted and its coroutine was never
  awaited: an async escalator looked as if it had handed a failure over, which muted the failure and told nobody.
  `run_cycle` now raises `TypeError` at the start (also in shadow mode and for a failed read, so the mistake shows before
  you go live), and a plain function that returns an awaitable is counted as a failed call. A `Task` or `Future` that
  your dispatcher already scheduled keeps running, but the cycle records a failed launch.
- **Every count setting in `PolicyConfig`, and `max_cycle_rows`, has a ceiling of 1,000,000,000.** A value of thousands
  of digits used to be accepted at construction and then raised inside a message on every cycle.
- **A file you `chmod` keeps its permissions.** The ledger, the cycle log (when it is trimmed) and the state file are
  rewritten through a temporary file, which used to come back with the default permissions after every save. The new file
  now has the permission bits of the one it replaces, and is never created more open than that file. If those bits
  cannot be read for any reason other than "the file does not exist" (a stale network mount, an I/O error), the save
  fails (a cycle reports `save_failed` and starts nothing) and is retried, instead of rewriting the file with the
  default permissions. On a file system
  that refuses `chmod`, the file keeps the bits it was created with and the save goes on. A leftover `.tmp` file from a
  save that was killed is removed and never reused, so it cannot keep wider bits than the file it was meant to replace,
  and a read-only leftover cannot make the next save fail.
- **The cycle log's directory is created if it is missing**, as the ledger's already was. Before, every cycle logged a
  warning and wrote no row, and because the breaker and save-failure alerts are deduplicated through that file, the
  alert was sent again every cycle.
- **A cycle log that is a hard link to the ledger, or a symlink loop, is refused with a clear `ValueError`** before
  anything is written. A hard link used to pass the check and let a failed read append a line to the ledger file, which
  made the next process quarantine the ledger.
- **`clean_text(text, limit)` is never longer than `limit`** (a limit below 3 used to give a longer result).
- **The message for a refused `detail` now says why**: keys of different types that cannot be sorted, a value of a type
  JSON cannot hold, NaN or Infinity, or a key that is not a string, number, boolean or `None`. It still never repeats text
  that came from the value itself.

### Added

- `CycleResult.active` and `CycleResult.oldest_active_hours` (added as the last fields, so building a `CycleResult`
  positionally works as it did in 0.1.0; also in each cycle-log row): how many fix sessions are live
  when the cycle ends and how many hours old the oldest is, so a session that is stuck holding a slot is visible without
  reading the ledger.
- `Signal` can be hashed (the hash leaves `detail` out; equality still compares it) and used in a set or as a dictionary
  key.
- `RemediationLedger.oldest_active_hours(now=None)`: hours since the oldest live fix session was started, or `None`.
- `remediation_ledger.ledger.count_detail_containers(value)`: the number of dicts and lists in a value, counted the way
  the cap on `detail` counts them, and `remediation_ledger.policy.MAX_COUNT_SETTING` (1,000,000,000): the ceiling of the
  count settings of `PolicyConfig`.

### Changed

- Arguments that used to be accepted loosely are checked before the cycle changes anything: `shadow` must be a `bool`
  (the string `"false"` is truthy and used to mean shadow mode), `PolicyConfig(business_hours_only=...)` must be a `bool`
  (the string `"false"` used to switch the window on), and every item of `blocking_sources` must be a `str` (a number
  used to raise on every tick, in the middle of the cycle). `blocking_sources` is read once, so any iterable of strings
  works.
- The sentence about merging duplicate signals now says exactly what happens (the signal whose detail would break a
  cap loses its detail; the earlier merged detail is kept and later signals are still merged).

### Documentation

- A README passage and a log line that said an unreadable ledger is moved aside now say what the code does: content that
  cannot be parsed is renamed to `.corrupt-<time>`, and a file that cannot be read at all raises and stays where it is.
- The README says that "bounded" means dicts, lists, nesting and integer size, not bytes; that an entry keeps the `kind`,
  `surface` and `owner` of its first sighting and why; that a relative `cycle_log` path is read against the current
  directory at each call; that a dispatcher that blocks longer than the timer interval leads to overlapping runs; and how
  big the cycle log can grow (roughly 300 bytes per present fingerprint per row).
- The cost of a cycle that escalates many entries is given as measured numbers with the method, in place of a figure
  without one.

### Tests

- Two guards that no test noticed losing now have tests (a cycle log whose temporary file would be the ledger; a save
  error that must not carry the operating system's message).
- New tests: a second thread recursing to the limit while a ledger is loaded from a nearly full stack; a deeply nested file
  loaded in a child process with small thread stacks (it must never crash the process); a comparison of the
  merge with merging one signal at a time on thousands of random inputs, with small caps, and at the real cap; file
  permissions; path edge cases; argument checks. The three tests that built details of 100,000 containers use a smaller
  cap, so they no longer take tens of seconds on a loaded machine.
- The depth scan is pinned by tests: the depth going back down when a container closes (150 sibling lists are not "too
  deep"), the limit at exactly 100 and 101 levels, an unterminated string, a text that is never given to the decoder,
  and a helper thread that is a daemon. A ledger is built on a thread with a small stack in a child process (it must
  never crash). A `stat()` that fails with `EIO`, `ESTALE` or `EACCES` must fail the save and leave the file's
  permissions and content alone, for the ledger, the state file and the cycle-log trim.

## 0.1.0

First public release.
