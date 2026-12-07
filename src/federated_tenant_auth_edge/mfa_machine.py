"""Pure, port-injected custom-auth MFA challenge state machine and claim mapper.

Models Cognito/OIDC custom-authentication hooks (DEFINE, CREATE, VERIFY) and
pre-token claim projection with zero cloud SDK or framework dependencies:

- ``required_challenges`` encodes the tenant MFA policy vs enrollment matrix,
  planning ``TOTP`` for ``REQUIRED`` policy even when unenrolled so verification
  fails closed.
- ``define_auth_challenge`` checks exact positional challenge name and pass
  status, rejecting reordered or failed steps.
- ``create_auth_challenge`` keeps ``public_parameters`` free of secrets and
  carries the opaque ``passwordVerifiedToken`` only in server-side
  ``private_parameters`` for the ``TOTP`` challenge.
- ``interpret_verify_result`` and ``verify_auth_challenge`` distinguish
  definitive credential verdicts from infrastructure failures (401, 429, 5xx,
  network errors, non-boolean ``verified``), failing closed on every ambiguity.
- ``claims_from_app_client`` projects only tenant identity, cell, and an
  optional raw IdP domain attribute while rejecting authorization keys such as
  roles, groups, scopes, entitlements, and permissions.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

HTTP_OK: Final[int] = 200
HTTP_UNAUTHORIZED: Final[int] = 401
HTTP_TOO_MANY_REQUESTS: Final[int] = 429

CLAIM_TENANT_ID: Final[str] = "custom:tenant_id"
CLAIM_CELL: Final[str] = "cell"
CLAIM_IDP_DOMAIN: Final[str] = "custom:idp_domain"
IDP_DOMAIN_ATTRIBUTE: Final[str] = "zoneinfo"

FORBIDDEN_CLAIM_SUBSTRINGS: Final[tuple[str, ...]] = (
    "role",
    "entitlement",
    "group",
    "scope",
    "permission",
)


class CredentialVerdict(StrEnum):
    """Outcome of a credential verification round-trip.

    ``UNAVAILABLE`` represents infrastructure, configuration, throttling, or
    protocol errors rather than a credential judgement.
    """

    VERIFIED = "verified"
    INVALID_CREDENTIALS = "invalid_credentials"
    MFA_REQUIRED = "mfa_required"
    TENANT_NOT_FOUND = "tenant_not_found"
    UNAVAILABLE = "unavailable"


_REASON_TO_VERDICT: Final[dict[str, CredentialVerdict]] = {
    "invalid_credentials": CredentialVerdict.INVALID_CREDENTIALS,
    "mfa_required": CredentialVerdict.MFA_REQUIRED,
    "tenant_not_found": CredentialVerdict.TENANT_NOT_FOUND,
}


@dataclass(frozen=True)
class VerifyRequest:
    """Dual-mode credential verification request.

    Mode A verifies a ``password``. Mode B verifies a ``totp`` code paired with
    an opaque ``password_verified_token`` minted after Mode A succeeded.
    ``to_payload`` omits the ``password`` key completely in Mode B.
    """

    tenant: str
    email: str
    password: str = ""
    totp: str = ""
    password_verified_token: str = ""

    def to_payload(self) -> dict[str, str]:
        """Serialize into a transport JSON dict enforcing Mode A vs Mode B."""
        payload: dict[str, str] = {
            "tenant": self.tenant,
            "email": self.email,
            "totp": self.totp,
        }
        if self.password_verified_token:
            payload["password_verified_token"] = self.password_verified_token
        else:
            payload["password"] = self.password
        return payload


@dataclass(frozen=True)
class VerifyTransportResult:
    """Raw HTTP transport outcome returned by an injected ``VerifyPort``.

    ``status is None`` encodes a transport or network failure with no response.
    """

    status: int | None
    body: Mapping[str, object] | None = None


VerifyPort = Callable[[VerifyRequest], VerifyTransportResult]


@dataclass(frozen=True)
class CredentialDecision:
    """Pure credential decision derived from a ``VerifyTransportResult``."""

    verdict: CredentialVerdict
    password_verified_token: str = ""

    @property
    def verified(self) -> bool:
        return self.verdict is CredentialVerdict.VERIFIED

    @property
    def available(self) -> bool:
        return self.verdict is not CredentialVerdict.UNAVAILABLE

    @property
    def reason(self) -> str | None:
        if self.verdict in (CredentialVerdict.VERIFIED, CredentialVerdict.UNAVAILABLE):
            return None
        return self.verdict.value


def _extract_minted_token(body: Mapping[str, object]) -> str:
    token = body.get("password_verified_token")
    return token if isinstance(token, str) else ""


def interpret_verify_result(result: VerifyTransportResult) -> CredentialDecision:
    """Map a raw verification transport response to a ``CredentialDecision``."""
    if result.status is None or result.status != HTTP_OK:
        return CredentialDecision(CredentialVerdict.UNAVAILABLE)

    body = result.body
    if body is None:
        return CredentialDecision(CredentialVerdict.UNAVAILABLE)

    verified = body.get("verified")
    if verified is True:
        return CredentialDecision(CredentialVerdict.VERIFIED, _extract_minted_token(body))

    if verified is False:
        reason = body.get("reason")
        verdict = _REASON_TO_VERDICT.get(str(reason), CredentialVerdict.INVALID_CREDENTIALS)
        if verdict is CredentialVerdict.MFA_REQUIRED:
            return CredentialDecision(verdict, _extract_minted_token(body))
        return CredentialDecision(verdict)

    return CredentialDecision(CredentialVerdict.UNAVAILABLE)


def check_credentials(request: VerifyRequest, *, verify: VerifyPort) -> CredentialDecision:
    """Execute ``verify`` and interpret its transport response fail-closed."""
    return interpret_verify_result(verify(request))


class ChallengeName(StrEnum):
    PASSWORD = "PASSWORD"
    TOTP = "TOTP"


class MfaPolicy(StrEnum):
    """Tenant-level MFA requirement independent of per-user enrollment."""

    REQUIRED = "required"
    OPTIONAL = "optional"
    DISABLED = "disabled"


@dataclass(frozen=True)
class TenantAuthContext:
    """Per-attempt tenant MFA policy and user TOTP enrollment state."""

    mfa_policy: MfaPolicy
    mfa_enrolled: bool = False


@dataclass(frozen=True)
class ChallengeResult:
    """One completed step in the custom-auth session history."""

    name: str
    passed: bool


@dataclass(frozen=True)
class DefineDecision:
    """Outcome of the DEFINE_AUTH_CHALLENGE hook."""

    issue_tokens: bool = False
    fail_authentication: bool = False
    challenge_name: str | None = None


@dataclass(frozen=True)
class CreateDecision:
    """Outcome of the CREATE_AUTH_CHALLENGE hook. Never places secrets in public params."""

    challenge_name: str
    public_parameters: dict[str, object] = field(default_factory=dict)
    private_parameters: dict[str, object] = field(default_factory=dict)
    challenge_metadata: str = ""


@dataclass(frozen=True)
class VerifyChallengeDecision:
    """Outcome of the VERIFY_AUTH_CHALLENGE_RESPONSE hook."""

    answer_correct: bool
    verdict: CredentialVerdict
    password_verified_token: str = ""


def required_challenges(ctx: TenantAuthContext) -> tuple[str, ...]:
    """Return the ordered challenge plan for a tenant policy and user enrollment.

    ``REQUIRED`` policy always plans ``TOTP`` even when ``mfa_enrolled`` is
    ``False`` so an unenrolled user cannot bypass required MFA.
    """
    plan = [ChallengeName.PASSWORD.value]
    if ctx.mfa_policy is MfaPolicy.REQUIRED:
        plan.append(ChallengeName.TOTP.value)
    elif ctx.mfa_policy is MfaPolicy.OPTIONAL and ctx.mfa_enrolled:
        plan.append(ChallengeName.TOTP.value)
    return tuple(plan)


def define_auth_challenge(
    ctx: TenantAuthContext,
    session: Sequence[ChallengeResult],
) -> DefineDecision:
    """Determine whether to issue the next challenge, fail closed, or issue tokens."""
    plan = required_challenges(ctx)
    for index, expected_name in enumerate(plan):
        if index >= len(session):
            return DefineDecision(challenge_name=expected_name)
        step = session[index]
        if step.name != expected_name or not step.passed:
            return DefineDecision(fail_authentication=True)
    return DefineDecision(issue_tokens=True)


def create_auth_challenge(
    challenge_name: str,
    ctx: TenantAuthContext,
    *,
    password_verified_token: str = "",
) -> CreateDecision:
    """Construct public client hints and server-side private challenge parameters.

    ``passwordVerifiedToken`` is placed only in ``private_parameters`` and only
    when constructing the ``TOTP`` challenge.
    """
    public: dict[str, object] = {"challengeType": challenge_name}
    private: dict[str, object] = {}
    if challenge_name == ChallengeName.TOTP.value:
        public["mfaEnrolled"] = ctx.mfa_enrolled
        if password_verified_token:
            private["passwordVerifiedToken"] = password_verified_token
    return CreateDecision(
        challenge_name=challenge_name,
        public_parameters=public,
        private_parameters=private,
        challenge_metadata=f"custom-{challenge_name.lower()}",
    )


def _answer_correct(challenge_name: str, decision: CredentialDecision) -> bool:
    if not decision.available:
        return False
    if challenge_name == ChallengeName.PASSWORD.value:
        return decision.verdict in (CredentialVerdict.VERIFIED, CredentialVerdict.MFA_REQUIRED)
    if challenge_name == ChallengeName.TOTP.value:
        return decision.verdict is CredentialVerdict.VERIFIED
    return False


def verify_auth_challenge(
    challenge_name: str,
    request: VerifyRequest,
    *,
    verify: VerifyPort,
) -> VerifyChallengeDecision:
    """Verify a challenge response through ``verify`` and suppress tokens on failure."""
    decision = check_credentials(request, verify=verify)
    answer_correct = _answer_correct(challenge_name, decision)
    return VerifyChallengeDecision(
        answer_correct=answer_correct,
        verdict=decision.verdict,
        password_verified_token=decision.password_verified_token if answer_correct else "",
    )


class ClaimsError(Exception):
    """Raised when pre-token claims cannot be constructed safely."""


@dataclass(frozen=True)
class TenantAppClient:
    """Trusted control-plane record for an application client.

    Contains identity routing attributes only. Role, group, and permission
    fields are omitted by construction so tokens cannot carry stale authorization.
    """

    client_id: str
    tenant_id: str
    cell: str
    subdomain: str = ""
    mfa_required: bool = False


AppClientLookup = Callable[[str], TenantAppClient | None]


def _assert_no_authz_claims(claims: Mapping[str, str]) -> None:
    for key in claims:
        lowered = key.lower()
        if any(token in lowered for token in FORBIDDEN_CLAIM_SUBSTRINGS):
            raise ClaimsError(f"forbidden authorization claim would be emitted: {key}")


def claims_from_app_client(
    client_id: str,
    row: TenantAppClient | None,
    *,
    attested_domain: object = "",
    tenant_claim_key: str = CLAIM_TENANT_ID,
    cell_claim_key: str = CLAIM_CELL,
    idp_domain_claim_key: str = CLAIM_IDP_DOMAIN,
) -> dict[str, str]:
    """Project strict pre-token identity claims from a resolved app-client row.

    Copies ``attested_domain`` raw after stripping whitespace without normalizing
    it, keeping domain normalization single-homed in ``domain_admission``.
    Omits the domain claim when absent instead of raising.
    """
    if row is None:
        raise ClaimsError("no control-plane row for app client")
    if client_id != row.client_id:
        raise ClaimsError("app client id does not match control-plane row")
    if not row.tenant_id or not row.cell:
        raise ClaimsError("control-plane row missing tenant_id or cell")

    claims: dict[str, str] = {
        tenant_claim_key: str(row.tenant_id),
        cell_claim_key: str(row.cell),
    }
    domain = str(attested_domain or "").strip() if attested_domain is not None else ""
    if domain:
        claims[idp_domain_claim_key] = domain
    _assert_no_authz_claims(claims)
    return claims


def attested_domain_from_event(
    request: object,
    *,
    attribute: str = IDP_DOMAIN_ATTRIBUTE,
) -> str:
    """Read the raw IdP domain attribute from trusted ``userAttributes`` only.

    Total: ignores attacker-controllable ``clientMetadata`` and never raises.
    """
    if not isinstance(request, Mapping):
        return ""
    attributes = request.get("userAttributes")
    if not isinstance(attributes, Mapping):
        return ""
    raw = attributes.get(attribute)
    return str(raw).strip() if raw is not None else ""


def resolve_pre_token_claims(
    client_id: str,
    *,
    lookup: AppClientLookup,
    attested_domain: object = "",
    tenant_claim_key: str = CLAIM_TENANT_ID,
    cell_claim_key: str = CLAIM_CELL,
    idp_domain_claim_key: str = CLAIM_IDP_DOMAIN,
) -> dict[str, str]:
    """Resolve ``client_id`` through ``lookup`` and project strict pre-token claims."""
    return claims_from_app_client(
        client_id,
        lookup(client_id),
        attested_domain=attested_domain,
        tenant_claim_key=tenant_claim_key,
        cell_claim_key=cell_claim_key,
        idp_domain_claim_key=idp_domain_claim_key,
    )
