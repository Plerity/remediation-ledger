"""Importing the package loads nothing but the standard library."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

SRC = Path(__file__).resolve().parent.parent / "src"

SCRIPT = """
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
before = set(sys.modules)
import remediation_ledger
import remediation_ledger.cycle_log
import remediation_ledger.fingerprint
import remediation_ledger.ledger
import remediation_ledger.policy
import remediation_ledger.protocols
import remediation_ledger.cycle
import sysconfig
new = sorted(set(sys.modules) - before)
stdlib_dirs = {sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib")}

def is_stdlib(top):
    if top in sys.stdlib_module_names or top == "remediation_ledger":
        return True
    # build-generated stdlib helpers (for example _sysconfigdata_*) are not in the name list
    path = getattr(sys.modules[top], "__file__", None) or ""
    return any(path.startswith(d) for d in stdlib_dirs) and "-packages" not in path

foreign = sorted(t for t in {m.split(".")[0] for m in new} if not is_stdlib(t))
print("FOREIGN=" + ",".join(foreign))
print("NEW=" + str(len(new)))
"""


def _run() -> dict[str, str]:
    # -I: ignore PYTHON* variables and the user site, so only the standard library and SRC can be found.
    proc = subprocess.run(
        [sys.executable, "-I", "-c", SCRIPT, str(SRC)], capture_output=True, text=True, timeout=60, check=False
    )
    assert proc.returncode == 0, proc.stderr
    return dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)


def test_importing_the_package_loads_no_third_party_module() -> None:
    result = _run()
    assert result["FOREIGN"] == ""  # an empty list of foreign modules, not a missing line
    assert int(result["NEW"]) > 0  # the package itself did load


def test_the_package_declares_no_runtime_dependencies() -> None:
    pyproject = (SRC.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = []" in pyproject


def test_the_package_is_typed() -> None:
    assert (SRC / "remediation_ledger" / "py.typed").is_file()
