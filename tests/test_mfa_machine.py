"""Behavioral tests for the pure custom-auth MFA state machine and claim mapper."""

from __future__ import annotations

import pytest

from federated_tenant_auth_edge.mfa_machine import (
    CLAIM_CELL,
    CLAIM_IDP_DOMAIN,
    CLAIM_TENANT_ID,
    FORBIDDEN_CLAIM_SUBSTRINGS,
    IDP_DOMAIN_ATTRIBUTE,
    ChallengeName,
    ChallengeResult,
    ClaimsError,
    CredentialVerdict,
    MfaPolicy,
    TenantAppClient,
    TenantAuthContext,
    VerifyPort,
    VerifyRequest,
    VerifyTransportResult,
    attested_domain_from_event,
    check_credentials,
    claims_from_app_client,
    create_auth_challenge,
    define_auth_challenge,
    interpret_verify_result,
    required_challenges,
    resolve_pre_token_claims,
    verify_auth_challenge,
)

REQ = VerifyRequest(tenant="acme", email="alice@acme.test", password="pw")
ROW = TenantAppClient(client_id="app-123", tenant_id="tenant-abc", cell="cell-1")


def _port(result: VerifyTransportResult) -> VerifyPort:
    def _verify(_req: VerifyRequest) -> VerifyTransportResult:
        return result

    return _verify


# --- MFA policy vs enrollment matrix ---


@pytest.mark.parametrize(
    "policy,enrolled,expected",
    [
        (MfaPolicy.DISABLED, False, (ChallengeName.PASSWORD.value,)),
        (MfaPolicy.DISABLED, True, (ChallengeName.PASSWORD.value,)),
        (MfaPolicy.OPTIONAL, False, (ChallengeName.PASSWORD.value,)),
        (MfaPolicy.OPTIONAL, True, (ChallengeName.PASSWORD.value, ChallengeName.TOTP.value)),
        (MfaPolicy.REQUIRED, False, (ChallengeName.PASSWORD.value, ChallengeName.TOTP.value)),
        (MfaPolicy.REQUIRED, True, (ChallengeName.PASSWORD.value, ChallengeName.TOTP.value)),
    ],
)
def test_required_challenges_matrix(
    policy: MfaPolicy,
    enrolled: bool,
    expected: tuple[str, ...],
) -> None:
    ctx = TenantAuthContext(mfa_policy=policy, mfa_enrolled=enrolled)
    assert required_challenges(ctx) == expected


# --- DEFINE_AUTH_CHALLENGE transitions ---


def test_define_transitions_password_only_flow() -> None:
    ctx = TenantAuthContext(MfaPolicy.DISABLED)
    step1 = define_auth_challenge(ctx, session=[])
    assert step1.challenge_name == ChallengeName.PASSWORD.value
    assert step1.issue_tokens is False
    assert step1.fail_authentication is False

    done = define_auth_challenge(ctx, session=[ChallengeResult(ChallengeName.PASSWORD.value, True)])
    assert done.issue_tokens is True
    assert done.challenge_name is None

    failed = define_auth_challenge(
        ctx,
        session=[ChallengeResult(ChallengeName.PASSWORD.value, False)],
    )
    assert failed.fail_authentication is True
    assert failed.issue_tokens is False


def test_define_transitions_password_to_totp_to_issue_tokens() -> None:
    ctx = TenantAuthContext(MfaPolicy.REQUIRED, mfa_enrolled=True)
    after_pwd = define_auth_challenge(
        ctx,
        session=[ChallengeResult(ChallengeName.PASSWORD.value, True)],
    )
    assert after_pwd.challenge_name == ChallengeName.TOTP.value
    assert after_pwd.issue_tokens is False

    after_totp = define_auth_challenge(
        ctx,
        session=[
            ChallengeResult(ChallengeName.PASSWORD.value, True),
            ChallengeResult(ChallengeName.TOTP.value, True),
        ],
    )
    assert after_totp.issue_tokens is True
    assert after_totp.fail_authentication is False


def test_define_fails_closed_for_unenrolled_required_mfa() -> None:
    ctx = TenantAuthContext(MfaPolicy.REQUIRED, mfa_enrolled=False)
    after_pwd = define_auth_challenge(
        ctx,
        session=[ChallengeResult(ChallengeName.PASSWORD.value, True)],
    )
    assert after_pwd.challenge_name == ChallengeName.TOTP.value

    after_totp_fail = define_auth_challenge(
        ctx,
        session=[
            ChallengeResult(ChallengeName.PASSWORD.value, True),
            ChallengeResult(ChallengeName.TOTP.value, False),
        ],
    )
    assert after_totp_fail.fail_authentication is True
    assert after_totp_fail.issue_tokens is False


def test_define_rejects_reordered_or_injected_challenge_name() -> None:
    ctx = TenantAuthContext(MfaPolicy.REQUIRED, mfa_enrolled=True)
    decision = define_auth_challenge(
        ctx,
        session=[ChallengeResult(ChallengeName.TOTP.value, True)],
    )
    assert decision.fail_authentication is True
    assert decision.issue_tokens is False


# --- CREATE_AUTH_CHALLENGE secret isolation ---


def test_create_password_challenge_keeps_public_and_private_free_of_secrets() -> None:
    ctx = TenantAuthContext(MfaPolicy.REQUIRED, mfa_enrolled=True)
    created = create_auth_challenge(
        ChallengeName.PASSWORD.value,
        ctx,
        password_verified_token="tok-must-not-leak",
    )
    assert created.challenge_name == ChallengeName.PASSWORD.value
    assert created.private_parameters == {}
    public_keys = " ".join(created.public_parameters.keys()).lower()
    for forbidden_key in ("password", "secret", "role", "token"):
        assert forbidden_key not in public_keys
    public_values = " ".join(str(v) for v in created.public_parameters.values()).lower()
    for forbidden_value in ("secret", "tok-must-not-leak"):
        assert forbidden_value not in public_values


def test_create_totp_challenge_places_proof_token_in_private_parameters_only() -> None:
    ctx = TenantAuthContext(MfaPolicy.REQUIRED, mfa_enrolled=True)
    created = create_auth_challenge(
        ChallengeName.TOTP.value,
        ctx,
        password_verified_token="opaque-proof-9",
    )
    assert created.private_parameters == {"passwordVerifiedToken": "opaque-proof-9"}
    assert "passwordVerifiedToken" not in created.public_parameters
    assert "opaque-proof-9" not in " ".join(str(v) for v in created.public_parameters.values())
    assert created.public_parameters["mfaEnrolled"] is True


# --- VerifyRequest Mode A vs Mode B + transport interpretation ---


def test_verify_request_payload_omits_password_in_mode_b() -> None:
    mode_a = VerifyRequest(tenant="acme", email="alice@acme.test", password="secret").to_payload()
    assert mode_a["password"] == "secret"
    assert "password_verified_token" not in mode_a

    mode_b = VerifyRequest(
        tenant="acme",
        email="alice@acme.test",
        password="must-be-omitted",
        totp="123456",
        password_verified_token="opaque-proof-9",
    ).to_payload()
    assert "password" not in mode_b
    assert mode_b["password_verified_token"] == "opaque-proof-9"
    assert mode_b["totp"] == "123456"


@pytest.mark.parametrize(
    "transport",
    [
        VerifyTransportResult(status=401, body={"error": "service_unauthorized"}),
        VerifyTransportResult(status=429, body={"detail": "throttled"}),
        VerifyTransportResult(status=500, body={"error": "boom"}),
        VerifyTransportResult(status=None, body=None),
        VerifyTransportResult(status=200, body=None),
        VerifyTransportResult(status=200, body={"reason": "missing_verified"}),
        VerifyTransportResult(status=200, body={"verified": "true"}),
        VerifyTransportResult(status=200, body={"verified": 1}),
    ],
)
def test_interpret_verify_result_fails_closed_as_unavailable(
    transport: VerifyTransportResult,
) -> None:
    decision = interpret_verify_result(transport)
    assert decision.verdict is CredentialVerdict.UNAVAILABLE
    assert decision.available is False
    assert decision.verified is False
    assert decision.reason is None
    assert decision.password_verified_token == ""


def test_interpret_verify_result_maps_verdicts_and_prevents_enumeration() -> None:
    ok = interpret_verify_result(
        VerifyTransportResult(
            status=200,
            body={"verified": True, "password_verified_token": "tok-1"},
        )
    )
    assert ok.verified is True
    assert ok.available is True
    assert ok.reason is None
    assert ok.password_verified_token == "tok-1"

    mfa = interpret_verify_result(
        VerifyTransportResult(
            status=200,
            body={
                "verified": False,
                "reason": "mfa_required",
                "password_verified_token": "tok-2",
            },
        )
    )
    assert mfa.verdict is CredentialVerdict.MFA_REQUIRED
    assert mfa.password_verified_token == "tok-2"

    unknown_reason = interpret_verify_result(
        VerifyTransportResult(
            status=200,
            body={
                "verified": False,
                "reason": "user_not_found",
                "password_verified_token": "must-ignore",
            },
        )
    )
    bad_pw = interpret_verify_result(
        VerifyTransportResult(
            status=200,
            body={"verified": False, "reason": "invalid_credentials"},
        )
    )
    assert unknown_reason == bad_pw
    assert unknown_reason.verdict is CredentialVerdict.INVALID_CREDENTIALS
    assert unknown_reason.password_verified_token == ""


def test_non_string_minted_token_is_ignored() -> None:
    decision = interpret_verify_result(
        VerifyTransportResult(status=200, body={"verified": True, "password_verified_token": 999})
    )
    assert decision.password_verified_token == ""


# --- VERIFY_AUTH_CHALLENGE_RESPONSE ---


def test_verify_password_accepts_mfa_required_and_surfaces_minted_token() -> None:
    decision = verify_auth_challenge(
        ChallengeName.PASSWORD.value,
        REQ,
        verify=_port(
            VerifyTransportResult(
                status=200,
                body={
                    "verified": False,
                    "reason": "mfa_required",
                    "password_verified_token": "tok-7",
                },
            )
        ),
    )
    assert decision.answer_correct is True
    assert decision.verdict is CredentialVerdict.MFA_REQUIRED
    assert decision.password_verified_token == "tok-7"


def test_verify_totp_requires_full_verified_and_suppresses_token_on_failure() -> None:
    req = VerifyRequest(
        tenant="acme",
        email="alice@acme.test",
        totp="000000",
        password_verified_token="tok-7",
    )
    failed = verify_auth_challenge(
        ChallengeName.TOTP.value,
        req,
        verify=_port(
            VerifyTransportResult(
                status=200,
                body={
                    "verified": False,
                    "reason": "mfa_required",
                    "password_verified_token": "tok-7",
                },
            )
        ),
    )
    assert failed.answer_correct is False
    assert failed.password_verified_token == ""

    passed = verify_auth_challenge(
        ChallengeName.TOTP.value,
        req,
        verify=_port(VerifyTransportResult(status=200, body={"verified": True})),
    )
    assert passed.answer_correct is True
    assert passed.verdict is CredentialVerdict.VERIFIED


def test_verify_infra_failure_and_unknown_challenge_fail_closed() -> None:
    infra = verify_auth_challenge(
        ChallengeName.PASSWORD.value,
        REQ,
        verify=_port(VerifyTransportResult(status=401, body={"error": "service_unauthorized"})),
    )
    assert infra.answer_correct is False
    assert infra.verdict is CredentialVerdict.UNAVAILABLE
    assert infra.password_verified_token == ""

    unknown = verify_auth_challenge(
        "UNKNOWN_STEP",
        REQ,
        verify=_port(VerifyTransportResult(status=200, body={"verified": True})),
    )
    assert unknown.answer_correct is False


def test_check_credentials_invokes_injected_port() -> None:
    decision = check_credentials(
        REQ,
        verify=_port(VerifyTransportResult(status=200, body={"verified": True})),
    )
    assert decision.verified is True


# --- Strict pre-token claim projection ---


def test_claims_from_app_client_emits_only_identity_and_raw_domain() -> None:
    minimal = claims_from_app_client("app-123", ROW)
    assert minimal == {CLAIM_TENANT_ID: "tenant-abc", CLAIM_CELL: "cell-1"}

    # Raw domain is never normalized or lowercased inside pre-token claim mapping.
    with_domain = claims_from_app_client("app-123", ROW, attested_domain="  ACME.com  ")
    assert with_domain == {
        CLAIM_TENANT_ID: "tenant-abc",
        CLAIM_CELL: "cell-1",
        CLAIM_IDP_DOMAIN: "ACME.com",
    }

    for key in with_domain:
        for forbidden in FORBIDDEN_CLAIM_SUBSTRINGS:
            assert forbidden not in key.lower()


@pytest.mark.parametrize("absent", ["", "   ", None])
def test_absent_attested_domain_omits_claim_without_raising(absent: object) -> None:
    claims = claims_from_app_client("app-123", ROW, attested_domain=absent)
    assert CLAIM_IDP_DOMAIN not in claims
    assert claims == {CLAIM_TENANT_ID: "tenant-abc", CLAIM_CELL: "cell-1"}


@pytest.mark.parametrize(
    "bad_key",
    ["custom:roles", "groups", "permissions", "entitlement_tier", "auth_scope"],
)
def test_forbidden_authorization_claim_keys_are_rejected(bad_key: str) -> None:
    with pytest.raises(ClaimsError):
        claims_from_app_client("app-123", ROW, tenant_claim_key=bad_key)


def test_claims_fail_closed_on_missing_or_mismatched_client_row() -> None:
    with pytest.raises(ClaimsError):
        claims_from_app_client("app-123", None)
    with pytest.raises(ClaimsError):
        claims_from_app_client("other-client", ROW)
    with pytest.raises(ClaimsError):
        claims_from_app_client("app-123", TenantAppClient("app-123", "", "cell-1"))
    with pytest.raises(ClaimsError):
        claims_from_app_client("app-123", TenantAppClient("app-123", "tenant-abc", ""))


def test_attested_domain_from_event_ignores_client_metadata_and_is_total() -> None:
    event_request = {
        "userAttributes": {IDP_DOMAIN_ATTRIBUTE: "acme.com", "email": "alice@acme.com"},
        "clientMetadata": {IDP_DOMAIN_ATTRIBUTE: "evil.com"},
    }
    assert attested_domain_from_event(event_request) == "acme.com"

    for hostile in (None, {}, {"userAttributes": None}, {"userAttributes": []}, "bad", 42):
        assert attested_domain_from_event(hostile) == ""


def test_resolve_pre_token_claims_uses_injected_lookup() -> None:
    claims = resolve_pre_token_claims(
        "app-123",
        lookup=lambda cid: ROW if cid == "app-123" else None,
        attested_domain="straße.de",
    )
    assert claims[CLAIM_TENANT_ID] == "tenant-abc"
    assert claims[CLAIM_IDP_DOMAIN] == "straße.de"

    with pytest.raises(ClaimsError):
        resolve_pre_token_claims("unknown", lookup=lambda _cid: None)
