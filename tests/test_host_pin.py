"""Behavioral tests for advisory pre-mint host <-> tenant pinning."""

from __future__ import annotations

import logging

import pytest

from federated_tenant_auth_edge.host_pin import (
    CROSS_TENANT_LOGIN_MESSAGE,
    HOST_PIN_UNDECIDED_LOG_MARKER,
    HostResolutionError,
    TenantHostRecord,
    check_host_tenant_conflict,
    evaluate_host_pin,
    resolve_host_tenant_id,
)


def test_cross_tenant_login_message_is_static_xss_safe_and_non_enumerating() -> None:
    for dangerous in ("<", ">", "&", '"', "{", "}", "%", ";"):
        assert dangerous not in CROSS_TENANT_LOGIN_MESSAGE
    assert "not in the organization" in CROSS_TENANT_LOGIN_MESSAGE


def test_resolve_host_tenant_id_handles_record_str_and_unknown() -> None:
    routes: dict[str, TenantHostRecord | str] = {
        "acme.example.com": TenantHostRecord(tenant_id="tenant-acme", routable=True),
        "paused.example.com": TenantHostRecord(tenant_id="tenant-paused", routable=False),
        "raw.example.com": "tenant-raw",
        "blank.example.com": TenantHostRecord(tenant_id="   "),
    }
    assert resolve_host_tenant_id("acme.example.com", resolver=routes.get) == "tenant-acme"
    # Non-routable status is deliberately ignored; middleware owns lifecycle enforcement.
    assert resolve_host_tenant_id("paused.example.com", resolver=routes.get) == "tenant-paused"
    assert resolve_host_tenant_id("raw.example.com", resolver=routes.get) == "tenant-raw"
    assert resolve_host_tenant_id("blank.example.com", resolver=routes.get) is None
    assert resolve_host_tenant_id("unknown.example.com", resolver=routes.get) is None


@pytest.mark.parametrize("host", [None, "", "   ", 123])
def test_resolve_host_tenant_id_handles_invalid_host_inputs(host: object) -> None:
    called = False

    def resolver(_host: str) -> str | None:
        nonlocal called
        called = True
        return "tenant-x"

    assert resolve_host_tenant_id(host, resolver=resolver) is None
    assert called is False


def test_resolve_fails_soft_and_logs_marker_on_control_plane_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def failing_resolver(_host: str) -> TenantHostRecord | None:
        raise HostResolutionError("control plane timeout")

    with caplog.at_level(logging.WARNING):
        result = resolve_host_tenant_id("acme.example.com", resolver=failing_resolver)

    assert result is None
    assert any(
        HOST_PIN_UNDECIDED_LOG_MARKER in rec.getMessage()
        and "control_plane_error" in rec.getMessage()
        for rec in caplog.records
    )


def test_resolve_fails_soft_and_logs_marker_on_unexpected_exception(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def buggy_resolver(_host: str) -> TenantHostRecord | None:
        raise RuntimeError("unexpected cache bug")

    with caplog.at_level(logging.WARNING):
        result = resolve_host_tenant_id("acme.example.com", resolver=buggy_resolver)

    assert result is None
    assert any(
        HOST_PIN_UNDECIDED_LOG_MARKER in rec.getMessage() and "resolver_error" in rec.getMessage()
        for rec in caplog.records
    )


def test_check_host_tenant_conflict_matrix() -> None:
    assert check_host_tenant_conflict("tenant-beta", "tenant-acme") is True
    assert check_host_tenant_conflict("tenant-acme", "tenant-acme") is False
    assert check_host_tenant_conflict(None, "tenant-acme") is False
    assert check_host_tenant_conflict("", "tenant-acme") is False
    assert check_host_tenant_conflict("tenant-beta", "") is False
    assert check_host_tenant_conflict("tenant-beta", None) is False


def test_evaluate_host_pin_returns_constant_message_only_on_conflict() -> None:
    routes = {"beta.example.com": TenantHostRecord(tenant_id="tenant-beta")}

    conflict = evaluate_host_pin("beta.example.com", "tenant-acme", resolver=routes.get)
    assert conflict.conflict is True
    assert conflict.host_tenant_id == "tenant-beta"
    assert conflict.account_tenant_id == "tenant-acme"
    assert conflict.message == CROSS_TENANT_LOGIN_MESSAGE

    same = evaluate_host_pin("beta.example.com", "tenant-beta", resolver=routes.get)
    assert same.conflict is False
    assert same.message == ""

    unknown = evaluate_host_pin("unknown.example.com", "tenant-acme", resolver=routes.get)
    assert unknown.conflict is False
    assert unknown.host_tenant_id is None
    assert unknown.message == ""


def test_single_lookup_pattern_does_not_multiply_resolver_calls() -> None:
    calls = 0

    def counting_resolver(host: str) -> TenantHostRecord | None:
        nonlocal calls
        calls += 1
        return TenantHostRecord(tenant_id="tenant-acme") if host == "acme.example.com" else None

    host_tenant = resolve_host_tenant_id("acme.example.com", resolver=counting_resolver)
    conflicts = [
        check_host_tenant_conflict(host_tenant, tid)
        for tid in ("tenant-acme", "tenant-beta", "tenant-gamma")
    ]
    assert calls == 1
    assert conflicts == [False, True, True]
