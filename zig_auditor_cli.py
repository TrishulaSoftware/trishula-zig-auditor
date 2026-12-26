"""
zig_auditor_cli.py — Python CLI Wrapper & Receipt Verifier for trishula-zig-auditor
===================================================================================
Architect: Cliff Finneyfrock ("cliffy")
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT_DIR = Path(__file__).resolve().parent


def find_auditor_binary() -> Path:
    env_bin = os.environ.get("TRISHULA_ZIG_AUDITOR_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    exe_name = "trishula_ast_wal_auditor.exe" if sys.platform == "win32" else "trishula_ast_wal_auditor"
    for cand in [ROOT_DIR / exe_name, ROOT_DIR / "zig-out" / "bin" / exe_name, Path("/usr/local/bin") / exe_name]:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"Auditor binary not found ({exe_name}). Build with: zig build-exe src/trishula_ast_wal_auditor.zig -O ReleaseFast")


def run_auditor(args: Sequence[str], binary: Path | None = None) -> tuple[int, dict]:
    bin_path = binary if binary is not None else find_auditor_binary()
    proc = subprocess.run(  # nosec B603
        [str(bin_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    report = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {"raw": proc.stdout, "stderr": proc.stderr}
    return proc.returncode, report


def main() -> int:
    if "--version" in sys.argv:
        print("trishula-zig-auditor 1.0.0")
        return 0
    if len(sys.argv) < 2 or "--help" in sys.argv or "-h" in sys.argv:
        print("Usage: trishula-zig-auditor <scan|wal> [options] <target>")
        return 0
    rc, report = run_auditor(sys.argv[1:])
    print(json.dumps(report, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
