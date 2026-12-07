"""Per-tenant domain admission control for federated logins.

Shared identity providers such as Google Workspace or multi-tenant OIDC pools
authenticate humans across tenant boundaries. A client-pinned tenant claim
attests which application client requested the token, not which organization
owns the human holding it. This module gates just-in-time tenant provisioning
on the verified email domain and an optional narrowing IdP domain attestation.

Key invariants:
- ``normalize_domain`` is total: it returns ``None`` on refusal and never raises.
- NFKC runs first so fullwidth compatibility homographs collapse onto one value.
- The ASCII gate runs BEFORE ``lower()``, and ``casefold()`` is prohibited so
  U+00DF and U+1E9E cannot manufacture ASCII ``ss`` and admit a sibling domain.
- Positive per-label grammar runs POST-NFKC so fullwidth ``/`` (U+FF0F) and
  fullwidth ``@`` (U+FF20) cannot smuggle paths or authorities past prefilters.
- Every ``xn--`` label must round-trip byte-identically through RFC 3492
  punycode to reject non-canonical encodings.
- Consumer mailbox domains are barred ahead of the tenant allowlist.
- Verified email domain and IdP attestation are evaluated as a conjunction:
  an attestation can only narrow admission and can never widen it.
"""

from __future__ import annotations

import codecs
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

MAX_DOMAIN_LENGTH: Final[int] = 253
MAX_LABEL_LENGTH: Final[int] = 63
MIN_LABEL_COUNT: Final[int] = 2

# Applied to the POST-NFKC string. Must never become a raw-input prefilter.
_LABEL_GRAMMAR: Final[re.Pattern[str]] = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_A_LABEL_PREFIX: Final[str] = "xn--"
_AUDIT_DOMAIN_MAX: Final[int] = MAX_DOMAIN_LENGTH

#: Consumer mailbox domains barred from tenant admission.
#: When mirrored alongside a control-plane write validator, this set must remain
#: a subset of the control-plane consumer domain set so audits never under-report
#: tenants that login admission will reject.
ADMISSION_BARRED_CONSUMER_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "rocketmail.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "gmx.com",
        "mail.com",
        "yandex.com",
        "zoho.com",
    }
)


class AdmissionOutcome(StrEnum):
    """Distinct fail-closed outcomes in strict diagnostic precedence order."""

    DOMAIN_ALLOWLIST_EMPTY = "domain_allowlist_empty"
    DOMAIN_NOT_A_LABEL = "domain_not_a_label"
    DOMAIN_ATTESTATION_MISSING = "domain_attestation_missing"
    DOMAIN_NOT_CLAIMED = "domain_not_claimed"


@dataclass(frozen=True)
class AdmissionDecision:
    """Result of evaluating domain admission for one non-member federated login.

    ``outcome`` is ``None`` if and only if ``admitted`` is ``True``.
    ``domain`` carries the bare domain only, bounded and stripped of non-printable
    characters for safe audit logging without email local-part PII.
    """

    admitted: bool
    outcome: AdmissionOutcome | None = None
    domain: str = ""
    detail: str = ""


def normalize_domain(value: object) -> str | None:
    """Canonicalize one domain through the 9-step ASCII pipeline, or return ``None``.

    Total: returns ``None`` for any rejected or non-string input and never raises.

    Pipeline order:
    1. Non-empty ``str`` or refuse.
    2. NFKC normalization (collapses compatibility homographs onto ASCII).
    3. Strip at most one trailing root dot.
    4. ASCII gate BEFORE case conversion (blocks non-ASCII U-labels and prevents
       ``casefold()`` from manufacturing ASCII ``ss`` from U+00DF / U+1E9E).
    5. ``lower()`` (``casefold()`` is prohibited).
    6. Total length <= 253.
    7. At least 2 dot-separated labels.
    8. Per-label length 1..63 matching positive grammar ``[a-z0-9]([a-z0-9-]*[a-z0-9])?``.
    9. Byte-identical stdlib RFC 3492 punycode round-trip for every ``xn--`` label.
    """
    # 1. Require a non-empty string.
    if not isinstance(value, str) or not value:
        return None

    # 2. NFKC collapses fullwidth and compatibility homographs before inspection.
    result = unicodedata.normalize("NFKC", value)

    # 3. Strip at most one trailing root dot.
    if result.endswith("."):
        result = result[:-1]

    # 4. ASCII gate before any case operation.
    if not result.isascii():
        return None

    # 5. Lowercase ASCII only; casefold() is prohibited.
    result = result.lower()

    # 6. Total domain length bound.
    if len(result) > MAX_DOMAIN_LENGTH:
        return None

    # 7. Require at least two labels.
    labels = result.split(".")
    if len(labels) < MIN_LABEL_COUNT:
        return None

    # 8. Positive per-label grammar on the post-NFKC string.
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL_LENGTH:
            return None
        if not _LABEL_GRAMMAR.fullmatch(label):
            return None

    # 9. Canonical RFC 3492 punycode round-trip for every A-label.
    for label in labels:
        if not label.startswith(_A_LABEL_PREFIX):
            continue
        payload = label[len(_A_LABEL_PREFIX) :]
        try:
            decoded = codecs.decode(payload.encode("ascii"), "punycode")
            re_encoded = codecs.encode(decoded, "punycode").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        if re_encoded != payload:
            return None

    return ".".join(labels)


def domain_from_email(email: object) -> str:
    """Return the bare un-normalized domain part of an email address, or ``""``.

    Total: never raises. Drops the local part so audit records never carry PII.
    Splits on the last ``@`` and defers all domain validation to ``normalize_domain``.
    """
    if not isinstance(email, str) or "@" not in email:
        return ""
    return email.rsplit("@", 1)[-1].strip()


def normalized_claimed_domains(
    values: Iterable[object] | None,
    *,
    barred_consumer_domains: frozenset[str] = ADMISSION_BARRED_CONSUMER_DOMAINS,
) -> tuple[str, ...]:
    """Re-normalize, filter, deduplicate, and sort a tenant's claimed domains.

    Total over hostile inputs: ``None``, bare ``str``, ``bytes``, and non-iterables
    return an empty tuple rather than raising or splitting a string into characters.
    Unnormalizable entries and barred consumer domains are dropped.
    """
    if not values or isinstance(values, (str, bytes)):
        return ()
    try:
        candidates = list(values)
    except TypeError:
        return ()
    accepted: set[str] = set()
    for candidate in candidates:
        normalized = normalize_domain(candidate)
        if normalized is None:
            continue
        if normalized in barred_consumer_domains:
            continue
        accepted.add(normalized)
    return tuple(sorted(accepted))


def verify_consumer_domain_containment(
    admission_barred: frozenset[str],
    control_plane_barred: frozenset[str],
) -> tuple[str, ...]:
    """Verify ``admission_barred <= control_plane_barred``.

    Returns sorted domains present in ``admission_barred`` that are missing from
    ``control_plane_barred``. An empty tuple proves the containment invariant holds.
    """
    return tuple(sorted(admission_barred - control_plane_barred))


def audit_safe_domain(domain: object) -> str:
    """Strip non-printable control characters and bound length for audit logs."""
    cleaned = "".join(ch for ch in str(domain or "") if ch.isprintable())
    return cleaned[:_AUDIT_DOMAIN_MAX]


def resolve_attestation(dedicated: object, borrowed: object) -> str:
    """Select the attestation value to enforce based on carrier provenance.

    - ``dedicated`` (for example ``custom:idp_domain``) is strict: a malformed
      value is returned unchanged so it fails with ``DOMAIN_NOT_A_LABEL``.
    - ``borrowed`` (for example ``zoneinfo``) is lenient for non-normalizing
      values such as IANA timezones (``America/New_York``), treating them as
      absent ``""`` while enforcing any valid domain in full.
    """
    dedicated_value = str(dedicated).strip() if dedicated else ""
    if dedicated_value:
        return dedicated_value
    borrowed_value = str(borrowed).strip() if borrowed else ""
    if borrowed_value and normalize_domain(borrowed_value) is None:
        return ""
    return borrowed_value


def evaluate_admission(
    *,
    claimed_domains: Iterable[object] | None,
    email: object,
    email_verified: bool,
    attested_domain: object = "",
    borrowed_attestation: object = "",
    barred_consumer_domains: frozenset[str] = ADMISSION_BARRED_CONSUMER_DOMAINS,
) -> AdmissionDecision:
    """Decide whether a non-member federated principal may be provisioned.

    Outcomes are evaluated in strict diagnostic order:
    1. ``DOMAIN_ALLOWLIST_EMPTY`` when the tenant has no usable claimed domains.
    2. ``DOMAIN_NOT_A_LABEL`` when the verified email domain or dedicated
       attestation fails 9-step ASCII normalization.
    3. ``DOMAIN_ATTESTATION_MISSING`` when no verified email domain is present.
    4. ``DOMAIN_NOT_CLAIMED`` when the verified email domain or present
       attestation is a barred consumer domain or not in the tenant allowlist.
    """
    claimed = normalized_claimed_domains(
        claimed_domains,
        barred_consumer_domains=barred_consumer_domains,
    )

    # 1. Tenant configuration lockout check always fires first.
    if not claimed:
        return AdmissionDecision(
            admitted=False,
            outcome=AdmissionOutcome.DOMAIN_ALLOWLIST_EMPTY,
            detail="tenant claims no usable email domain; no federated identity can join",
        )

    # Unverified emails never yield a trusted domain.
    email_domain = domain_from_email(email) if email_verified else ""
    attested = resolve_attestation(attested_domain, borrowed_attestation)

    # 2. Malformed verified email domain or malformed dedicated attestation.
    normalized_email_domain: str | None = None
    if email_domain:
        normalized_email_domain = normalize_domain(email_domain)
        if normalized_email_domain is None:
            return AdmissionDecision(
                admitted=False,
                outcome=AdmissionOutcome.DOMAIN_NOT_A_LABEL,
                domain=audit_safe_domain(email_domain),
                detail=(
                    "asserted domain is not an ASCII A-label; internationalized "
                    "domains must be claimed and asserted in xn-- form"
                ),
            )

    normalized_attested: str | None = None
    if attested:
        normalized_attested = normalize_domain(attested)
        if normalized_attested is None:
            return AdmissionDecision(
                admitted=False,
                outcome=AdmissionOutcome.DOMAIN_NOT_A_LABEL,
                domain=audit_safe_domain(attested),
                detail=(
                    "asserted domain is not an ASCII A-label; internationalized "
                    "domains must be claimed and asserted in xn-- form"
                ),
            )

    # 3. Missing verified email domain; an attestation alone never admits.
    if normalized_email_domain is None:
        return AdmissionDecision(
            admitted=False,
            outcome=AdmissionOutcome.DOMAIN_ATTESTATION_MISSING,
            domain=audit_safe_domain(attested),
            detail="no verified email domain on the token",
        )

    # 4a. Consumer mailbox bar ahead of allowlist matching.
    if normalized_email_domain in barred_consumer_domains:
        return AdmissionDecision(
            admitted=False,
            outcome=AdmissionOutcome.DOMAIN_NOT_CLAIMED,
            domain=normalized_email_domain,
            detail="consumer email domain is barred from tenant admission",
        )

    # 4b. Exact match on verified email domain (never suffix matching).
    if normalized_email_domain not in claimed:
        return AdmissionDecision(
            admitted=False,
            outcome=AdmissionOutcome.DOMAIN_NOT_CLAIMED,
            domain=normalized_email_domain,
            detail="verified email domain is not claimed by this tenant",
        )

    # 4c. Conjunction: when an attestation is present it must also be claimed.
    if normalized_attested is not None and (
        normalized_attested in barred_consumer_domains or normalized_attested not in claimed
    ):
        return AdmissionDecision(
            admitted=False,
            outcome=AdmissionOutcome.DOMAIN_NOT_CLAIMED,
            domain=normalized_attested,
            detail="attested identity-provider domain is not claimed by this tenant",
        )

    return AdmissionDecision(admitted=True, domain=normalized_email_domain)
