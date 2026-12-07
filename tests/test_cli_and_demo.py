"""Behavioral tests for CLI subcommands and the offline demo script."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from federated_tenant_auth_edge.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_normalize_domain_accepts_and_refuses(capsys: pytest.CaptureFixture[str]) -> None:
    rc_ok = main(["normalize-domain", "\uff41cme\uff0ecom."])
    assert rc_ok == 0
    payload_ok = json.loads(capsys.readouterr().out)
    assert payload_ok["normalized"] == "acme.com"
    assert payload_ok["accepted"] is True
    assert payload_ok["is_consumer_domain"] is False

    rc_bad = main(["normalize-domain", "straße.de"])
    assert rc_bad == 1
    payload_bad = json.loads(capsys.readouterr().out)
    assert payload_bad["normalized"] is None
    assert payload_bad["accepted"] is False


def test_cli_check_admission_admits_and_denies(capsys: pytest.CaptureFixture[str]) -> None:
    rc_ok = main(
        [
            "check-admission",
            "--claimed",
            "acme.com",
            "--email",
            "alice@ACME.com",
            "--verified",
            "--borrowed",
            "America/New_York",
        ]
    )
    assert rc_ok == 0
    admitted = json.loads(capsys.readouterr().out)
    assert admitted["admitted"] is True
    assert admitted["domain"] == "acme.com"

    rc_deny = main(
        [
            "check-admission",
            "--claimed",
            "gmail.com",
            "--claimed",
            "acme.com",
            "--email",
            "attacker@gmail.com",
            "--verified",
        ]
    )
    assert rc_deny == 1
    denied = json.loads(capsys.readouterr().out)
    assert denied["admitted"] is False
    assert denied["outcome"] == "domain_not_claimed"


def test_cli_demo_exits_zero_and_covers_all_three_surfaces(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["demo"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "casefold sharp-s" in out
    assert "Advisory pre-mint host <-> tenant pinning" in out
    assert "Enrolled REQUIRED flow: PASSWORD -> TOTP -> issue_tokens=True" in out
    assert "All federated-tenant-auth-edge guarantees verified offline." in out


def test_examples_demo_runs_offline_quickly() -> None:
    demo_script = REPO_ROOT / "examples" / "demo.py"
    start = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(demo_script)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert proc.returncode == 0, proc.stderr
    assert "All federated-tenant-auth-edge guarantees verified offline." in proc.stdout
    # Generous upper bound for CI subprocess startup while ensuring zero I/O stalls.
    assert elapsed_ms < 5000.0
