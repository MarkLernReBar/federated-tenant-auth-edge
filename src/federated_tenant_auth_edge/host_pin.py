"""Advisory pre-mint host-to-tenant pinning gate.

When a user whose account belongs to tenant A signs in on tenant B's hostname,
a naive login handler mints a session cookie for tenant A and redirects, only
for authoritative tenant-context middleware to reject the next request with a
401 and bounce the browser into a sign-in loop.

This module provides a pure, read-only pre-mint check that detects the conflict
before minting a session and returns a static, XSS-safe, non-enumerating
message. It is advisory and fails soft on resolver outages so control-plane
hiccups degrade gracefully to authoritative middleware enforcement rather than
taking logins offline.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

logger = logging.getLogger(__name__)

#: Stable log marker emitted whenever the advisory gate cannot decide.
HOST_PIN_UNDECIDED_LOG_MARKER: Final[str] = "auth_edge.host_pin_undecided"

#: Static rejection message safe for direct text or HTML embedding.
#: Never interpolate client-controlled host headers or tenant names into this string.
CROSS_TENANT_LOGIN_MESSAGE: Final[str] = (
    "Your account is not in the organization for this sign-in address. "
    "Use your organization's own address, or ask your administrator for it."
)


class HostResolutionError(Exception):
    """Raised by a host resolver port when the control plane cannot answer."""


@dataclass(frozen=True)
class TenantHostRecord:
    """Routing record returned by a host-to-tenant resolver.

    ``routable`` is deliberately ignored by this advisory pre-mint gate so
    lifecycle and key-revocation status stays owned by authoritative middleware.
    """

    tenant_id: str
    routable: bool = True


HostTenantResolver = Callable[[str], TenantHostRecord | str | None]


@dataclass(frozen=True)
class HostPinDecision:
    """Outcome of comparing a request host against a candidate account tenant."""

    conflict: bool
    host_tenant_id: str | None
    account_tenant_id: str
    message: str = ""


def resolve_host_tenant_id(host: object, *, resolver: HostTenantResolver) -> str | None:
    """Resolve ``host`` to its pinned tenant identifier, or ``None`` if undecided.

    Call once per login request and pass the returned value to
    ``check_host_tenant_conflict`` for each candidate account to avoid
    multiplying resolver lookups.

    Returns ``None`` on blank/non-string host, unknown host, missing tenant id,
    ``HostResolutionError``, or any unexpected resolver exception.
    """
    if not isinstance(host, str) or not host.strip():
        return None
    try:
        resolved = resolver(host)
    except HostResolutionError:
        logger.warning("%s reason=control_plane_error", HOST_PIN_UNDECIDED_LOG_MARKER)
        return None
    except Exception:
        logger.warning(
            "%s reason=resolver_error",
            HOST_PIN_UNDECIDED_LOG_MARKER,
            exc_info=True,
        )
        return None

    if resolved is None:
        return None
    if isinstance(resolved, TenantHostRecord):
        return resolved.tenant_id.strip() or None
    return resolved.strip() or None


def check_host_tenant_conflict(host_tenant_id: str | None, tenant_id: object) -> bool:
    """Return ``True`` when the host resolves to a different tenant than ``tenant_id``.

    Returns ``False`` whenever either side is absent or undecided.
    """
    if not host_tenant_id:
        return False
    normalized_host_tenant = host_tenant_id.strip()
    if not normalized_host_tenant:
        return False
    account_tenant = str(tenant_id or "").strip()
    if not account_tenant:
        return False
    return normalized_host_tenant != account_tenant


def evaluate_host_pin(
    host: object,
    tenant_id: object,
    *,
    resolver: HostTenantResolver,
) -> HostPinDecision:
    """One-shot host-pin evaluation for a single candidate account.

    Avoid calling inside a loop over multiple accounts; call
    ``resolve_host_tenant_id`` once and ``check_host_tenant_conflict`` per account.
    """
    host_tenant_id = resolve_host_tenant_id(host, resolver=resolver)
    account_tenant_id = str(tenant_id or "").strip()
    conflict = check_host_tenant_conflict(host_tenant_id, account_tenant_id)
    return HostPinDecision(
        conflict=conflict,
        host_tenant_id=host_tenant_id,
        account_tenant_id=account_tenant_id,
        message=CROSS_TENANT_LOGIN_MESSAGE if conflict else "",
    )
