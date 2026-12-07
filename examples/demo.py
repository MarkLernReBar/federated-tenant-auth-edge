#!/usr/bin/env python3
"""Offline demonstration of federated-tenant-auth-edge guarantees."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from federated_tenant_auth_edge.cli import run_demo  # noqa: E402


def main() -> int:
    start = time.perf_counter()
    output = run_demo()
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    print(output)
    print(f"Completed in {elapsed_ms:.2f} ms (offline, stdlib only).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
