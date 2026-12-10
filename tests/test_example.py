"""The shipped example runs, and shows what its docstring says it shows."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType

import pytest

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "flapping_error.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("flapping_error_example", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses and typing look the module up by name
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    return module


def test_the_example_file_exists() -> None:
    assert EXAMPLE.is_file()


def test_the_simulation_tells_the_story_it_claims_to(tmp_path: Path) -> None:
    sys.dont_write_bytecode = True
    example = _load()
    try:
        results = example.simulate(tmp_path)
    finally:
        sys.modules.pop("flapping_error_example", None)

    steps = [(label.split(" ", 1)[1], [o.action for o in r.outcomes], r) for label, r in results]
    sequence = [actions for _, actions, _ in steps]
    assert sequence == [
        ["dispatched"],  # first sighting dispatches once
        ["skipped"],  # a repeat is skipped while the fix is active
        [],  # quiet run 1 of 2
        [],  # quiet run 2 of 2
        ["skipped"],  # regression inside the cooldown
        ["dispatched"],  # cooldown over: attempt 2
        ["skipped"],  # still active
        ["escalated"],  # session reaped, attempts used up
        ["skipped"],  # muted
        ["suppressed_by_breaker"] * 5,  # the burst
    ]
    green_resolved = steps[3][2]
    assert green_resolved.resolved == 1  # two quiet runs in a row resolved it
    assert "cooldown" in steps[4][2].outcomes[0].reason
    assert steps[7][2].reaped_active == 1
    burst = steps[9][2]
    assert burst.breaker_tripped and burst.breaker_alerted
    assert burst.dispatched == 0

    dispatched_total = sum(r.dispatched for _, _, r in steps)
    assert dispatched_total == 2  # exactly two fixes were ever started


def test_main_prints_one_block_per_cycle_and_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    sys.dont_write_bytecode = True
    example = _load()
    try:
        code = example.main()
    finally:
        sys.modules.pop("flapping_error_example", None)
    out = capsys.readouterr().out
    assert code == 0
    assert "first sighting" in out and "regression inside the cooldown" in out and "breaker trips" in out
    assert out.count("\nt+") + (1 if out.startswith("t+") else 0) == 10
    assert "suppressed_by_breaker" in out and "escalated" in out
