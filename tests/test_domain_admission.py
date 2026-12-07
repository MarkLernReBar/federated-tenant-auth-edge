"""Behavioral tests for federated SSO domain admission."""

from __future__ import annotations

import pytest

from federated_tenant_auth_edge.domain_admission import (
    ADMISSION_BARRED_CONSUMER_DOMAINS,
    MAX_DOMAIN_LENGTH,
    MAX_LABEL_LENGTH,
    AdmissionOutcome,
    domain_from_email,
    evaluate_admission,
    normalize_domain,
    normalized_claimed_domains,
    resolve_attestation,
    verify_consumer_domain_containment,
)

CLAIMED = ("acme.com",)


ACCEPTED_VECTORS = [
    ("acme.com", "acme.com"),
    ("ACME.com", "acme.com"),
    ("ACME.COM", "acme.com"),
    ("\uff41cme.com", "acme.com"),
    ("acme\uff0ecom", "acme.com"),
    ("acme.com.", "acme.com"),
    ("xn--80ADXHKS.com", "xn--80adxhks.com"),
    ("a.b.c.example.com", "a.b.c.example.com"),
    ("x1-2.co", "x1-2.co"),
    ("a" * MAX_LABEL_LENGTH + ".com", "a" * MAX_LABEL_LENGTH + ".com"),
]

REFUSED_VECTORS = [
    "acme.com\uff0fevil.com",
    "user\uff20evil.com",
    "acme.com/evil.com",
    "user@acme.com",
    "@acme.com",
    "https://acme.com",
    "*.acme.com",
    "straße.de",
    "STRAẞE.de",
    "İ.com",
    "ac\u00adme.com",
    "ac\u200bme.com",
    "ac\u200cme.com",
    "acme\u3002com",
    "acme\uff61com",
    "xn--zzzz.com",
    "xn--0.com",
    "xn--0000000000000000.com",
    "xn--a-.com",
    "xn--.com",
    "com",
    "acme.com..",
    ".acme.com",
    "-acme.com",
    "acme-.com",
    "acme..com",
    "[192.168.1.1]",
    "acme com",
    "acme_x.com",
    "a" * (MAX_LABEL_LENGTH + 1) + ".com",
    (("a" * 60 + ".") * 5) + "com",
]


@pytest.mark.parametrize("value,expected", ACCEPTED_VECTORS)
def test_normalize_domain_accepts_reference_vectors(value: str, expected: str) -> None:
    assert normalize_domain(value) == expected


@pytest.mark.parametrize("value", REFUSED_VECTORS)
def test_normalize_domain_refuses_invalid_vectors(value: str) -> None:
    assert normalize_domain(value) is None


def test_normalize_domain_exact_max_length_boundary() -> None:
    # 60 + 1 + 60 + 1 + 60 + 1 + 60 + 1 + 9 = 253
    exact_253 = ".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 60, "e" * 5 + ".com"])
    assert len(exact_253) == MAX_DOMAIN_LENGTH
    assert normalize_domain(exact_253) == exact_253

    over_254 = ".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 60, "e" * 6 + ".com"])
    assert len(over_254) == MAX_DOMAIN_LENGTH + 1
    assert normalize_domain(over_254) is None


@pytest.mark.parametrize("value", [None, 123, b"acme.com", "", [], {}, object()])
def test_normalize_domain_is_total_over_hostile_types(value: object) -> None:
    assert normalize_domain(value) is None


@pytest.mark.parametrize("value,_expected", ACCEPTED_VECTORS)
def test_normalize_domain_is_idempotent(value: str, _expected: str) -> None:
    first = normalize_domain(value)
    assert first is not None
    assert normalize_domain(first) == first


@pytest.mark.parametrize(
    "email,expected",
    [
        ("user@acme.com", "acme.com"),
        ("USER@ACME.com", "ACME.com"),
        ("odd@name@acme.com", "acme.com"),
        ("user@", ""),
        ("@acme.com", "acme.com"),
        ("nodomain", ""),
        ("", ""),
        (None, ""),
        (123, ""),
    ],
)
def test_domain_from_email_is_bare_and_total(email: object, expected: str) -> None:
    assert domain_from_email(email) == expected


def test_normalized_claimed_domains_dedupes_sorts_and_filters_barred() -> None:
    result = normalized_claimed_domains(
        ["ACME.com", "acme.com.", "\uff41cme.com", "straße.de", "gmail.com", "beta.example"]
    )
    assert result == ("acme.com", "beta.example")


@pytest.mark.parametrize("value", [None, "", "acme.com", b"acme.com", ()])
def test_normalized_claimed_domains_is_total(value: object) -> None:
    assert normalized_claimed_domains(value) == ()  # type: ignore[arg-type]


def test_consumer_domain_containment_invariant() -> None:
    superset = ADMISSION_BARRED_CONSUMER_DOMAINS | {"fastmail.com"}
    assert verify_consumer_domain_containment(ADMISSION_BARRED_CONSUMER_DOMAINS, superset) == ()

    shrunk_control_plane = ADMISSION_BARRED_CONSUMER_DOMAINS - {"gmail.com", "outlook.com"}
    missing = verify_consumer_domain_containment(
        ADMISSION_BARRED_CONSUMER_DOMAINS,
        shrunk_control_plane,
    )
    assert missing == ("gmail.com", "outlook.com")


def test_verified_claimed_domain_is_admitted() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@ACME.com",
        email_verified=True,
    )
    assert decision.admitted is True
    assert decision.outcome is None
    assert decision.domain == "acme.com"


def test_empty_allowlist_fires_first_even_for_unclaimed_or_unverified() -> None:
    decision = evaluate_admission(
        claimed_domains=["straße.de", "gmail.com"],
        email="user@evil.com",
        email_verified=False,
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_ALLOWLIST_EMPTY


def test_u_label_email_reports_domain_not_a_label() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@straße.de",
        email_verified=True,
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_A_LABEL


def test_not_a_label_on_dedicated_attestation_precedes_missing_email() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="",
        email_verified=False,
        attested_domain="straße.de",
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_A_LABEL


def test_unverified_email_never_admits_even_with_claimed_attestation() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@acme.com",
        email_verified=False,
        attested_domain="acme.com",
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_ATTESTATION_MISSING


def test_exact_matching_rejects_suffix_and_subdomain_spoofs() -> None:
    for email in (
        "user@notacme.com",
        "user@acme.com.evil.com",
        "user@evil-acme.com",
        "user@sub.acme.com",
    ):
        decision = evaluate_admission(
            claimed_domains=CLAIMED,
            email=email,
            email_verified=True,
        )
        assert decision.admitted is False
        assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED


def test_consumer_domain_is_barred_ahead_of_allowlist() -> None:
    decision = evaluate_admission(
        claimed_domains=["gmail.com", "acme.com"],
        email="user@gmail.com",
        email_verified=True,
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED
    assert "consumer" in decision.detail


def test_conjunction_attestation_can_narrow_never_widen() -> None:
    narrowed = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@acme.com",
        email_verified=True,
        attested_domain="evil.com",
    )
    assert narrowed.admitted is False
    assert narrowed.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED
    assert narrowed.domain == "evil.com"

    widen_attempt = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@evil.com",
        email_verified=True,
        attested_domain="acme.com",
    )
    assert widen_attempt.admitted is False
    assert widen_attempt.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED
    assert widen_attempt.domain == "evil.com"


@pytest.mark.parametrize(
    "timezone_value",
    ["America/New_York", "UTC", "Europe/London", "Asia/Kolkata", "GMT+5"],
)
def test_borrowed_carrier_timezone_is_absent_not_denial(timezone_value: str) -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@acme.com",
        email_verified=True,
        borrowed_attestation=timezone_value,
    )
    assert decision.admitted is True
    assert decision.outcome is None


def test_borrowed_carrier_valid_domain_still_narrows() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@acme.com",
        email_verified=True,
        borrowed_attestation="evil.com",
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED
    assert decision.domain == "evil.com"


def test_dedicated_carrier_takes_precedence_over_borrowed() -> None:
    assert resolve_attestation("acme.com", "evil.com") == "acme.com"
    assert resolve_attestation("", "America/New_York") == ""
    assert resolve_attestation("straße.de", "") == "straße.de"

    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@acme.com",
        email_verified=True,
        attested_domain="evil.com",
        borrowed_attestation="acme.com",
    )
    assert decision.admitted is False
    assert decision.outcome is AdmissionOutcome.DOMAIN_NOT_CLAIMED
    assert decision.domain == "evil.com"


def test_decision_audit_domain_strips_pii_and_control_chars() -> None:
    decision = evaluate_admission(
        claimed_domains=CLAIMED,
        email="secret.person@evil.com",
        email_verified=True,
    )
    assert decision.domain == "evil.com"
    assert "secret.person" not in decision.domain
    assert "@" not in decision.domain

    hostile = evaluate_admission(
        claimed_domains=CLAIMED,
        email="user@" + ("a" * 400) + "\n\rinjected",
        email_verified=True,
    )
    assert hostile.outcome is AdmissionOutcome.DOMAIN_NOT_A_LABEL
    assert len(hostile.domain) <= MAX_DOMAIN_LENGTH
    assert "\n" not in hostile.domain and "\r" not in hostile.domain
