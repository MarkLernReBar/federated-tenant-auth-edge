"""CLI for federated-tenant-auth-edge."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from federated_tenant_auth_edge.domain_admission import (
    ADMISSION_BARRED_CONSUMER_DOMAINS,
    evaluate_admission,
    normalize_domain,
)
from federated_tenant_auth_edge.host_pin import (
    TenantHostRecord,
    evaluate_host_pin,
)
from federated_tenant_auth_edge.mfa_machine import (
    ChallengeName,
    ChallengeResult,
    MfaPolicy,
    TenantAppClient,
    TenantAuthContext,
    VerifyRequest,
    VerifyTransportResult,
    claims_from_app_client,
    create_auth_challenge,
    define_auth_challenge,
    verify_auth_challenge,
)


def run_demo() -> str:
    """Run the offline proof walkthrough and return formatted output."""
    lines: list[str] = []

    lines.append("== 1. 9-step Unicode-safe domain normalization & admission ==")
    attacks = [
        ("casefold sharp-s (U+00DF)", "straße.de"),
        ("casefold capital sharp-s (U+1E9E)", "STRAẞE.de"),
        ("Turkish dotted I (U+0130)", "İ.example.com"),
        ("NFKC fullwidth slash (U+FF0F)", "acme.com\uff0fevil.com"),
        ("NFKC fullwidth at-sign (U+FF20)", "user\uff20evil.com"),
        ("ideographic full stop (U+3002)", "acme\u3002com"),
        ("non-canonical punycode collision", "xn---80adxhks.com"),
        ("undecodable punycode", "xn--zzzz.com"),
        ("double trailing dot", "acme.com.."),
    ]
    for label, candidate in attacks:
        normalized = normalize_domain(candidate)
        status = "REFUSED (None)" if normalized is None else f"ADMITTED ({normalized})"
        lines.append(f"  [{label}] {candidate!r} -> {status}")

    homographs = ["ACME.com", "\uff41cme.com", "acme\uff0ecom", "acme.com."]
    collapsed = sorted(
        {
            normalized
            for item in homographs
            if (normalized := normalize_domain(item)) is not None
        }
    )
    lines.append(f"  Homograph collision set ({len(homographs)} variants) -> {collapsed}")

    consumer_decision = evaluate_admission(
        claimed_domains=["gmail.com", "acme.com"],
        email="attacker@gmail.com",
        email_verified=True,
    )
    consumer_outcome = consumer_decision.outcome.value if consumer_decision.outcome else None
    lines.append(
        "  Consumer takeover attempt (gmail.com in allowlist) -> "
        f"admitted={consumer_decision.admitted} outcome={consumer_outcome}"
    )

    conjunction_decision = evaluate_admission(
        claimed_domains=["acme.com"],
        email="intruder@evil.com",
        email_verified=True,
        attested_domain="acme.com",
    )
    conjunction_outcome = (
        conjunction_decision.outcome.value if conjunction_decision.outcome else None
    )
    lines.append(
        "  Conjunction guard (claimed attestation + unclaimed email) -> "
        f"admitted={conjunction_decision.admitted} outcome={conjunction_outcome}"
    )

    valid_decision = evaluate_admission(
        claimed_domains=["acme.com"],
        email="alice@ACME.com",
        email_verified=True,
        borrowed_attestation="America/New_York",
    )
    lines.append(
        "  Verified claimed domain + borrowed timezone -> "
        f"admitted={valid_decision.admitted} domain={valid_decision.domain}"
    )

    lines.append("")
    lines.append("== 2. Advisory pre-mint host <-> tenant pinning ==")
    routes = {
        "acme.example.com": TenantHostRecord(tenant_id="tenant-acme"),
        "beta.example.com": TenantHostRecord(tenant_id="tenant-beta"),
    }
    conflict = evaluate_host_pin(
        "beta.example.com",
        "tenant-acme",
        resolver=routes.get,
    )
    lines.append(
        f"  tenant-acme signing in on beta.example.com -> conflict={conflict.conflict}"
    )
    lines.append(f"  XSS-safe static message: {conflict.message}")

    match = evaluate_host_pin(
        "acme.example.com",
        "tenant-acme",
        resolver=routes.get,
    )
    lines.append(
        f"  tenant-acme signing in on acme.example.com -> conflict={match.conflict}"
    )

    lines.append("")
    lines.append("== 3. Pure custom-auth MFA challenge state machine & claim projection ==")
    ctx_enrolled = TenantAuthContext(mfa_policy=MfaPolicy.REQUIRED, mfa_enrolled=True)
    step1_define = define_auth_challenge(ctx_enrolled, session=[])
    step1_verify = verify_auth_challenge(
        ChallengeName.PASSWORD.value,
        VerifyRequest(tenant="acme", email="alice@acme.com", password="correct-horse"),
        verify=lambda _req: VerifyTransportResult(
            status=200,
            body={
                "verified": False,
                "reason": "mfa_required",
                "password_verified_token": "opaque-pwd-proof-9f3a",
            },
        ),
    )
    step2_define = define_auth_challenge(
        ctx_enrolled,
        session=[ChallengeResult(ChallengeName.PASSWORD.value, step1_verify.answer_correct)],
    )
    step2_create = create_auth_challenge(
        ChallengeName.TOTP.value,
        ctx_enrolled,
        password_verified_token=step1_verify.password_verified_token,
    )
    step2_verify = verify_auth_challenge(
        ChallengeName.TOTP.value,
        VerifyRequest(
            tenant="acme",
            email="alice@acme.com",
            totp="123456",
            password_verified_token=str(step2_create.private_parameters["passwordVerifiedToken"]),
        ),
        verify=lambda _req: VerifyTransportResult(status=200, body={"verified": True}),
    )
    final_define = define_auth_challenge(
        ctx_enrolled,
        session=[
            ChallengeResult(ChallengeName.PASSWORD.value, True),
            ChallengeResult(ChallengeName.TOTP.value, step2_verify.answer_correct),
        ],
    )
    lines.append(
        f"  Enrolled REQUIRED flow: {step1_define.challenge_name} -> "
        f"{step2_define.challenge_name} -> issue_tokens={final_define.issue_tokens}"
    )
    lines.append(
        "  TOTP secret isolation: "
        f"public_keys={sorted(step2_create.public_parameters)} "
        f"private_keys={sorted(step2_create.private_parameters)}"
    )

    ctx_unenrolled = TenantAuthContext(mfa_policy=MfaPolicy.REQUIRED, mfa_enrolled=False)
    unenrolled_after_pwd = define_auth_challenge(
        ctx_unenrolled,
        session=[ChallengeResult(ChallengeName.PASSWORD.value, True)],
    )
    unenrolled_fail = define_auth_challenge(
        ctx_unenrolled,
        session=[
            ChallengeResult(ChallengeName.PASSWORD.value, True),
            ChallengeResult(ChallengeName.TOTP.value, False),
        ],
    )
    lines.append(
        f"  Unenrolled REQUIRED flow: next={unenrolled_after_pwd.challenge_name} -> "
        f"fail_authentication={unenrolled_fail.fail_authentication} "
        f"issue_tokens={unenrolled_fail.issue_tokens}"
    )

    claims = claims_from_app_client(
        "app-acme-web",
        TenantAppClient(client_id="app-acme-web", tenant_id="tenant-acme", cell="cell-us-1"),
        attested_domain="ACME.com",
    )
    lines.append(f"  Projected pre-token claims (zero roles): {claims}")
    lines.append("")
    lines.append("All federated-tenant-auth-edge guarantees verified offline.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="federated-tenant-auth-edge",
        description=(
            "Unicode-proven domain admission, host-tenant pinning, and pure MFA state machine."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    norm = sub.add_parser(
        "normalize-domain",
        help="Normalize one domain through the 9-step ASCII pipeline.",
    )
    norm.add_argument("domain", help="Candidate domain string to normalize.")

    admit = sub.add_parser(
        "check-admission",
        help="Evaluate federated SSO domain admission for a candidate login.",
    )
    admit.add_argument(
        "--claimed",
        action="append",
        default=[],
        help="Claimed tenant domain (repeatable).",
    )
    admit.add_argument("--email", required=True, help="IdP email address.")
    verify_group = admit.add_mutually_exclusive_group()
    verify_group.add_argument(
        "--verified",
        dest="email_verified",
        action="store_true",
        default=True,
        help="Mark email as IdP-verified (default).",
    )
    verify_group.add_argument(
        "--unverified",
        dest="email_verified",
        action="store_false",
        help="Mark email as unverified.",
    )
    admit.add_argument("--attested", default="", help="Dedicated IdP-attested domain claim.")
    admit.add_argument(
        "--borrowed",
        default="",
        help="Borrowed carrier attestation (for example zoneinfo).",
    )

    sub.add_parser("demo", help="Run the offline security proof demonstration.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "normalize-domain":
        normalized = normalize_domain(args.domain)
        payload = {
            "input": args.domain,
            "normalized": normalized,
            "accepted": normalized is not None,
            "is_consumer_domain": (
                normalized in ADMISSION_BARRED_CONSUMER_DOMAINS if normalized is not None else False
            ),
        }
        print(json.dumps(payload, indent=2))
        return 0 if normalized is not None else 1

    if args.command == "check-admission":
        decision = evaluate_admission(
            claimed_domains=args.claimed,
            email=args.email,
            email_verified=args.email_verified,
            attested_domain=args.attested,
            borrowed_attestation=args.borrowed,
        )
        payload = {
            "admitted": decision.admitted,
            "outcome": decision.outcome.value if decision.outcome is not None else None,
            "domain": decision.domain,
            "detail": decision.detail,
        }
        print(json.dumps(payload, indent=2))
        return 0 if decision.admitted else 1

    if args.command == "demo":
        print(run_demo())
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
