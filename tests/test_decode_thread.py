"""A ledger loaded from a nearly full call stack: decoded on a fresh thread, no process-wide state touched.

On Python 3.10 and 3.11 the JSON decoder shares the interpreter's frame budget, so a valid
ledger can fail to decode only because the caller is deep in its own stack. The retry runs on a
new thread, which starts with an empty stack. It must not change ``sys.setrecursionlimit``: that
limit belongs to the whole process, and changing it from library code can abort another thread
that is itself deep in recursive code.
"""

from __future__ import annotations

import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import threading
import time
import tracemalloc
from typing import Any

import pytest
from _helpers import NOW, new_ledger

import remediation_ledger.ledger as ledger_module
from remediation_ledger import RemediationLedger


def _write_valid_ledger(path: Path, levels: int = 62, padding: int = 0) -> None:
    """A ledger whose ``detail`` nests ``levels`` deep; ``padding`` adds that many numbers, to make decoding slow."""
    led = new_ledger(path)
    deep: dict[str, Any] = {}
    for _ in range(levels):
        deep = {"x": deep}
    led.observe(fingerprint="fp", kind="K", surface="s", detail={"d": deep, "pad": list(range(padding))}, now=NOW)
    led.save()


def _load_from_deep_stack(path: Path, spare: int) -> RemediationLedger:
    """Construct a ledger with only ``spare`` stack frames left below the recursion limit."""

    def descend(n: int) -> RemediationLedger:
        if n == 0:
            return RemediationLedger(path, allow_temporary=True)
        return descend(n - 1)

    return descend(sys.getrecursionlimit() - len(inspect.stack(0)) - spare)


class _Hammer:
    """A second thread that recurses to the limit over and over, with cleanup code in every frame.

    The cleanup call is the ordinary shape (a lock, a context manager, a logging call in a
    ``finally``). On Python 3.10 a thread like this was aborted by the interpreter when another
    thread lowered the recursion limit again after raising it.
    """

    def __init__(self) -> None:
        self.stop = threading.Event()
        self.recursion_errors = 0
        self.limits_seen: set[int] = set()
        self.failure: BaseException | None = None
        self.thread = threading.Thread(target=self._run, name="hammer", daemon=True)

    def _go(self, depth: int) -> None:
        try:
            self._go(depth + 1)
        finally:
            len("cleanup")

    def _run(self) -> None:
        try:
            while not self.stop.is_set():
                try:
                    self._go(0)
                except RecursionError:
                    self.recursion_errors += 1
                self.limits_seen.add(sys.getrecursionlimit())
        except BaseException as exc:  # reported by the test
            self.failure = exc

    def __enter__(self) -> _Hammer:
        self.thread.start()
        deadline = time.monotonic() + 10
        while self.recursion_errors == 0 and self.failure is None and time.monotonic() < deadline:
            time.sleep(0.005)  # do not start loading until it is really recursing to the limit
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.thread.join(timeout=30)


def test_a_valid_ledger_loads_from_a_nearly_full_stack_and_the_limit_is_untouched(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path)
    limit_before = sys.getrecursionlimit()
    for spare in (30, 60, 100):  # too few frames for the decoder on 3.10 and 3.11; 3.12 and later never needed it
        loaded = _load_from_deep_stack(path, spare)
        assert loaded.get("fp") is not None
        assert sys.getrecursionlimit() == limit_before
    assert list(tmp_path.glob("*.corrupt-*")) == []


def test_the_retry_runs_on_another_thread_and_never_changes_the_recursion_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    caller = threading.get_ident()
    threads: list[int] = []
    real_loads = json.loads

    def loads_that_fail_on_the_callers_stack(text: str) -> Any:
        threads.append(threading.get_ident())
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    def must_not_be_called(limit: int) -> None:
        raise AssertionError("the library must not change the process-wide recursion limit")

    monkeypatch.setattr(ledger_module.json, "loads", loads_that_fail_on_the_callers_stack)
    monkeypatch.setattr(sys, "setrecursionlimit", must_not_be_called)
    limit_before = sys.getrecursionlimit()
    assert ledger_module._loads_with_stack_retry('{"a": [1, 2]}') == {"a": [1, 2]}
    assert len(threads) == 2 and threads[1] != caller  # one failed try, one retry on the helper thread
    assert sys.getrecursionlimit() == limit_before
    assert [t.name for t in threading.enumerate() if t.name == "remediation-ledger-decode"] == []  # no thread left behind


def test_a_forced_retry_loads_the_whole_ledger_without_quarantining_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path)
    caller = threading.get_ident()
    real_loads = json.loads

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    loaded = new_ledger(path)
    assert loaded.get("fp") is not None and list(tmp_path.glob("*.corrupt-*")) == []


def test_what_the_helper_thread_raises_reaches_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    caller = threading.get_ident()
    real_loads = json.loads

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    with pytest.raises(json.JSONDecodeError):  # bad content: the constructor quarantines it
        ledger_module._loads_with_stack_retry("{not json")

    def always_too_deep(text: str) -> Any:
        raise RecursionError("deep on its own")

    monkeypatch.setattr(ledger_module.json, "loads", always_too_deep)
    with pytest.raises(RecursionError):  # too deep even on an empty stack: also bad content
        ledger_module._loads_with_stack_retry("[[[[")


def test_a_file_that_is_deep_on_its_own_is_quarantined_from_a_nearly_full_stack(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("[" * 100_000, encoding="utf-8")
    loaded = _load_from_deep_stack(path, 60)
    assert loaded.all_entries() == []
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


def test_a_thread_that_cannot_be_started_leaves_the_ledger_file_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path)
    before = path.read_bytes()
    caller = threading.get_ident()
    real_loads = json.loads

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    def no_threads(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    monkeypatch.setattr(threading.Thread, "start", no_threads)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        new_ledger(path)  # not "bad content": nothing is quarantined, nothing is lost
    monkeypatch.undo()
    assert path.read_bytes() == before and list(tmp_path.glob("*.corrupt-*")) == []


def test_another_thread_deep_in_recursion_survives_loads_from_a_nearly_full_stack(tmp_path: Path) -> None:
    # Python 3.10 aborted the whole process here when the library raised and then restored the limit.
    # The ledger is large so that decoding it takes longer than the interpreter's thread switch interval,
    # which is what lets the other thread run (and recurse) while the limit is raised.
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path, padding=120_000)
    limit_before = sys.getrecursionlimit()
    with _Hammer() as hammer:
        for _ in range(8):
            assert _load_from_deep_stack(path, 30).get("fp") is not None
    assert hammer.failure is None
    assert hammer.limits_seen <= {limit_before}  # it never saw the limit move
    assert hammer.recursion_errors > 0  # it really was recursing to the limit meanwhile
    assert sys.getrecursionlimit() == limit_before


def test_another_thread_deep_in_recursion_survives_a_forced_retry_on_any_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path, padding=120_000)
    caller = threading.get_ident()
    real_loads = json.loads

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    limit_before = sys.getrecursionlimit()
    with _Hammer() as hammer:
        for _ in range(8):
            assert new_ledger(path).get("fp") is not None
    assert hammer.failure is None and hammer.limits_seen <= {limit_before} and hammer.recursion_errors > 0


# ---------------------------------------------------------------------------
# A file nested beyond anything this library writes is not retried on a thread
# ---------------------------------------------------------------------------


def test_the_depth_scan_counts_brackets_and_skips_strings() -> None:
    scan = ledger_module._nests_deeper_than
    assert scan("[" * 100 + "]" * 100, 100) is False and scan("[" * 101 + "]" * 101, 100) is True
    assert scan("{\"a\": " * 101 + "1" + "}" * 101, 100) is True
    assert scan('{"text": "[[[[[[[[[[ {{{{{{{{{{ \\" [[[[ "}', 3) is False  # brackets and an escaped quote inside a string
    assert scan("[" * 5 + '"]]]]]]"' + "]" * 5, 5) is False  # closing brackets in a string do not lower the depth
    assert scan("[[[", 2) is True  # an unterminated file still counts the levels it opened
    assert scan("", 0) is False


def test_the_depth_scan_goes_back_down_when_a_container_closes() -> None:
    scan = ledger_module._nests_deeper_than
    siblings = "[" + ",".join(["[]"] * 150) + "]"  # 151 containers, never more than 2 deep
    assert scan(siblings, 100) is False
    assert scan("[" + ",".join(['{"a": []}'] * 150) + "]", 3) is False  # 3 deep at most, however many there are
    assert scan("[]" * 10 + "[" * 101, 100) is True  # closed containers lower the depth by exactly one each, no more
    assert scan("[]" * 10 + "[" * 100, 100) is False


def test_the_depth_scan_stops_at_an_unterminated_string() -> None:
    scan = ledger_module._nests_deeper_than
    assert scan('[[ "abc', 1) is True  # the levels opened before the string still count
    assert scan('[ "abc[[[[[', 1) is False  # nothing after the unterminated string is looked at (it cannot be decoded anyway)
    assert scan('["a\\"b[[[[" ]', 1) is False  # an escaped quote does not end a string


@pytest.mark.parametrize("escapes", [0, 1, 199, 200, 201, 399, 400, 401, 5_000])
def test_the_depth_scan_reads_on_past_a_string_with_many_escapes(escapes: int) -> None:
    scan = ledger_module._nests_deeper_than
    string = '"' + "\\x" * escapes + '"'  # the scan skips a string a few escapes at a time: a boundary must not lose its place
    assert scan("[" + string + "[" * 100, 100) is True  # 101 levels after the string
    assert scan("[" + string + "[" * 99, 100) is False
    assert scan('["' + "\\x" * escapes + '\\\n"' + "[" * 200, 100) is False  # an escape the decoder refuses ends the scan, even with a closing quote after it
    assert scan('["' + "\\x" * escapes + "\\", 100) is False  # a lone backslash at the end of the text


def test_the_depth_scan_needs_no_memory_for_a_string_with_many_escapes() -> None:
    text = '["' + "\\x" * 500_000 + '"]'  # one regex match over the whole string kept match state for every escape (over 100 bytes each)
    tracemalloc.start()
    try:
        assert ledger_module._nests_deeper_than(text, 100) is False
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1_000_000


def test_the_limit_is_exactly_one_hundred_levels() -> None:
    assert ledger_module._RETRY_MAX_DEPTH == 100
    scan = ledger_module._nests_deeper_than
    assert scan("[" * 100 + "]" * 100, ledger_module._RETRY_MAX_DEPTH) is False
    assert scan("[" * 101 + "]" * 101, ledger_module._RETRY_MAX_DEPTH) is True


def _caller_stack_is_full(monkeypatch: pytest.MonkeyPatch) -> list[threading.Thread]:
    """``json.loads`` fails on the caller's thread as if its stack were full; returns the helper threads that decoded."""
    caller = threading.get_ident()
    real_loads = json.loads
    helpers: list[threading.Thread] = []

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        helpers.append(threading.current_thread())
        return real_loads(text)

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    return helpers


def test_a_file_with_many_sibling_containers_is_still_retried_on_a_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    helpers = _caller_stack_is_full(monkeypatch)
    text = "[" + ",".join(["[]"] * 150) + "]"
    assert ledger_module._loads_with_stack_retry(text) == [[]] * 150  # not "too deep": it is 2 levels deep
    assert len(helpers) == 1


def test_a_file_of_exactly_one_hundred_levels_is_retried_and_one_more_level_is_not(monkeypatch: pytest.MonkeyPatch) -> None:
    helpers = _caller_stack_is_full(monkeypatch)
    assert ledger_module._loads_with_stack_retry("[" * 100 + "]" * 100) is not None
    assert len(helpers) == 1
    with pytest.raises(RecursionError):
        ledger_module._loads_with_stack_retry("[" * 101 + "]" * 101)
    assert len(helpers) == 1  # no second helper thread for the 101-level text


def test_the_helper_thread_is_a_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    helpers = _caller_stack_is_full(monkeypatch)
    ledger_module._loads_with_stack_retry('{"a": 1}')
    assert len(helpers) == 1 and helpers[0].daemon is True and helpers[0].name == "remediation-ledger-decode"


def test_a_file_nested_beyond_the_limit_is_never_handed_to_the_decoder(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def loads(text: str) -> Any:
        calls.append(text)
        raise AssertionError("the decoder must not see a text nested beyond the limit, on any thread")

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    with pytest.raises(RecursionError):
        ledger_module._loads_with_stack_retry('{"fp": ' + "[" * 5_000 + "]" * 5_000 + "}")
    assert calls == []


def test_a_too_deeply_nested_file_is_not_retried_on_a_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ledger.json"
    path.write_text("[" * 101 + "]" * 101, encoding="utf-8")

    def too_deep(text: str) -> Any:
        raise RecursionError("deep on its own")

    def no_threads(self: threading.Thread) -> None:
        raise AssertionError("a thread must not be started for a file nested this deeply")

    monkeypatch.setattr(ledger_module.json, "loads", too_deep)
    monkeypatch.setattr(threading.Thread, "start", no_threads)
    assert new_ledger(path).all_entries() == []  # set aside as bad content, as before
    assert len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


def test_a_valid_ledger_at_the_deepest_nesting_the_library_writes_still_uses_the_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path)  # a detail of 62 levels inside a ledger of 66
    assert not ledger_module._nests_deeper_than(path.read_text(encoding="utf-8"), ledger_module._RETRY_MAX_DEPTH)
    caller = threading.get_ident()
    real_loads = json.loads

    def loads(text: str) -> Any:
        if threading.get_ident() == caller:
            raise RecursionError("the caller's stack is full")
        return real_loads(text)

    monkeypatch.setattr(ledger_module.json, "loads", loads)
    assert new_ledger(path).get("fp") is not None


DEEP_FILE_SCRIPT = """
import sys, threading
size = int(sys.argv[2])
while True:  # the smallest size the platform accepts is at least what was asked for (it is 53248 on Python 3.14)
    try:
        threading.stack_size(size)
        break
    except ValueError:
        size += 4096
from remediation_ledger import RemediationLedger
led = RemediationLedger(sys.argv[1], allow_temporary=True)
print(len(led.all_entries()))
"""


def _run_with_small_thread_stack(path: Path, stack_size: int, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "load_with_small_stack.py"
    script.write_text(textwrap.dedent(DEEP_FILE_SCRIPT), encoding="utf-8")
    package_root = str(Path(ledger_module.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONPATH": package_root, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, str(script), str(path), str(stack_size)], capture_output=True, text=True, env=env, timeout=120)


@pytest.mark.parametrize("stack_size", [32_768, 65_536, 262_144, 1_048_576, 1_310_720])
def test_a_deep_file_does_not_crash_the_process_when_the_host_made_thread_stacks_small(tmp_path: Path, stack_size: int) -> None:
    # The decoder on a thread with a small C stack overflowed it (a segmentation fault, exit code -11) before the file
    # could be set aside, and again at every start, because the file stayed where it was.
    path = tmp_path / "ledger.json"
    path.write_text('{"fp": ' + "[" * 100_000 + "]" * 100_000 + "}", encoding="utf-8")
    proc = _run_with_small_thread_stack(path, stack_size, tmp_path)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    assert proc.stdout.strip() == "0" and len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


def test_a_normal_ledger_still_loads_when_the_host_made_thread_stacks_small(tmp_path: Path) -> None:
    path = tmp_path / "ledger.json"
    _write_valid_ledger(path)
    proc = _run_with_small_thread_stack(path, 32_768, tmp_path)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    assert proc.stdout.strip() == "1" and list(tmp_path.glob("*.corrupt-*")) == []


CALLER_THREAD_SCRIPT = """
import sys, threading
size = int(sys.argv[2])
while size:  # 0 means the platform default; else the smallest size the platform accepts is at least what was asked for (53248 on Python 3.14)
    try:
        threading.stack_size(size)
        break
    except ValueError:
        size += 4096
from remediation_ledger import RemediationLedger
out = []

def build():
    out.append(len(RemediationLedger(sys.argv[1], allow_temporary=True).all_entries()))

worker = threading.Thread(target=build)  # the loop runs on a thread whose stack the host made small
worker.start()
worker.join()
print(out[0] if out else "thread died")  # a Python exception in the thread is not a crash: the process goes on
"""

DEFAULT_STACK = 0  # "do not call threading.stack_size()"
SMALL_STACKS = [65_536, 262_144, DEFAULT_STACK]


def _build_a_deep_ledger_on_a_thread(tmp_path: Path, stack_size: int, depth: int) -> subprocess.CompletedProcess[str]:
    """Build a ledger from a ``depth``-level file on a thread with ``stack_size`` bytes of stack (0 = the default)."""
    path = tmp_path / "ledger.json"
    path.write_text('{"fp": {"detail": ' + "[" * depth + "]" * depth + "}}", encoding="utf-8")
    script = tmp_path / "build_on_a_small_thread.py"
    script.write_text(textwrap.dedent(CALLER_THREAD_SCRIPT), encoding="utf-8")
    package_root = str(Path(ledger_module.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONPATH": package_root, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, str(script), str(path), str(stack_size)], capture_output=True, text=True, env=env, timeout=120
    )


@pytest.mark.parametrize("stack_size", SMALL_STACKS)
@pytest.mark.parametrize("depth", [1_000, 100_000])
def test_a_deep_file_never_crashes_the_process_of_a_ledger_built_on_a_thread_with_a_small_stack(
    tmp_path: Path, stack_size: int, depth: int
) -> None:
    # The first decode used to run before the depth scan, on the caller's own thread: a segmentation fault (exit
    # code -11) on Python 3.10 to 3.13, and again at every start because the file stayed where it was. This is the
    # promise for every stack size, including 64 KiB, which the README calls unsupported: no signal kills the process.
    proc = _build_a_deep_ledger_on_a_thread(tmp_path, stack_size, depth)
    assert proc.returncode >= 0, (proc.returncode, proc.stderr[-300:])  # a negative code is a signal (-11 is SIGSEGV)


@pytest.mark.parametrize("stack_size", [262_144, DEFAULT_STACK])
@pytest.mark.parametrize("depth", [1_000, 100_000])
def test_a_deep_file_is_set_aside_on_a_thread_whose_stack_is_not_very_small(tmp_path: Path, stack_size: int, depth: int) -> None:
    proc = _build_a_deep_ledger_on_a_thread(tmp_path, stack_size, depth)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    assert proc.stdout.strip() == "0" and len(list(tmp_path.glob("ledger.json.corrupt-*"))) == 1


@pytest.mark.parametrize("depth", [1_000, 100_000])
def test_a_deep_file_on_a_very_small_thread_stack_is_set_aside_or_left_in_place(tmp_path: Path, depth: int) -> None:
    # With 64 KiB, Python 3.14.11 has so little headroom that even the library's own ``except`` clause raises
    # RecursionError: the thread ends with a Python exception and the file stays where it is. Older builds set it aside.
    proc = _build_a_deep_ledger_on_a_thread(tmp_path, 65_536, depth)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    set_aside = len(list(tmp_path.glob("ledger.json.corrupt-*")))
    if proc.stdout.strip() == "0":
        assert set_aside == 1
    else:
        assert proc.stdout.strip() == "thread died" and set_aside == 0 and (tmp_path / "ledger.json").exists()


# ---------------------------------------------------------------------------
# The cycle log and the state file get the same depth scan before the decoder
# ---------------------------------------------------------------------------

LOG_AND_STATE_SCRIPT = """
import json, sys, threading
from datetime import datetime, timezone
from remediation_ledger.cycle_log import read_cycles, read_state_checked, trim_cycles
threading.stack_size(262144)
what, path = sys.argv[1], sys.argv[2]
out = []

def work():
    if what == "read_cycles":
        out.append(len(read_cycles(path)))
    elif what == "trim_cycles":
        trim_cycles(path, datetime(2026, 6, 1, tzinfo=timezone.utc), max_rows=10, max_days=30)
        out.append("trimmed")
    else:
        state, problem = read_state_checked(path)
        out.append([state, problem])

worker = threading.Thread(target=work)
worker.start()
worker.join()
print(json.dumps(out))
"""

_DEEP = "[" * 100_000 + "]" * 100_000


def _run_log_or_state_script(tmp_path: Path, what: str, path: Path) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "log_and_state_on_a_small_thread.py"
    script.write_text(textwrap.dedent(LOG_AND_STATE_SCRIPT), encoding="utf-8")
    package_root = str(Path(ledger_module.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONPATH": package_root, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, str(script), what, str(path)], capture_output=True, text=True, env=env, timeout=120)


def test_a_deep_cycle_log_line_is_skipped_on_a_thread_with_a_262144_byte_stack(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    deep = '{"ts": "x", "deep": ' + _DEEP + "}\n"
    log.write_text('{"ts": "2026-05-31T00:00:00+00:00"}\n' + deep + '{"ts": "2026-05-31T01:00:00+00:00"}\n', encoding="utf-8")
    proc = _run_log_or_state_script(tmp_path, "read_cycles", log)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    assert json.loads(proc.stdout) == [2]  # the two ordinary rows; the deep line is skipped


def test_a_deep_cycle_log_line_is_kept_by_a_trim_on_a_thread_with_a_262144_byte_stack(tmp_path: Path) -> None:
    log = tmp_path / "cycles.jsonl"
    old, deep = '{"ts": "2026-01-01T00:00:00+00:00"}\n', '{"ts": "2026-01-01T00:00:00+00:00", "deep": ' + _DEEP + "}\n"
    log.write_text(old + deep + '{"ts": "2026-05-31T00:00:00+00:00"}\n', encoding="utf-8")
    proc = _run_log_or_state_script(tmp_path, "trim_cycles", log)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    assert json.loads(proc.stdout) == ["trimmed"]
    # the old ordinary row is trimmed; the line that cannot be read is kept, as every unreadable line is
    assert log.read_text(encoding="utf-8") == deep + '{"ts": "2026-05-31T00:00:00+00:00"}\n'


def test_a_deep_state_file_is_set_aside_on_a_thread_with_a_262144_byte_stack(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text('{"a": ' + _DEEP + "}", encoding="utf-8")
    proc = _run_log_or_state_script(tmp_path, "read_state_checked", state)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-300:])
    (result,) = json.loads(proc.stdout)
    assert result == [{}, "state file corrupt (quarantined as .corrupt); previous state reset"]
    assert not state.exists() and (tmp_path / "state.json.corrupt").exists()
