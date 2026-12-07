"""Unicode adversarial proof tests for the 9-step domain normalizer."""

from __future__ import annotations

import codecs
import sys
import unicodedata

import pytest

from federated_tenant_auth_edge.domain_admission import (
    ADMISSION_BARRED_CONSUMER_DOMAINS,
    evaluate_admission,
    normalize_domain,
)


def test_exhaustive_unicode_sweep_proves_lower_vs_casefold_asymmetry() -> None:
    """Verify across all 1,114,112 Unicode codepoints why ASCII gate precedes lower().

    ``lower()`` manufactures ASCII from a non-ASCII NFKC string in zero codepoints.
    ``casefold()`` manufactures ASCII from a non-ASCII NFKC string in exactly two
    codepoints: U+00DF (ß) and U+1E9E (ẞ). Both are refused before case folding.
    """
    lower_manufactured: list[int] = []
    casefold_manufactured: list[int] = []

    for cp in range(sys.maxunicode + 1):
        ch = chr(cp)
        nfkc = unicodedata.normalize("NFKC", ch)
        if nfkc.isascii():
            continue
        if nfkc.lower().isascii():
            lower_manufactured.append(cp)
        if nfkc.casefold().isascii():
            casefold_manufactured.append(cp)

    assert lower_manufactured == []
    assert casefold_manufactured == [0x00DF, 0x1E9E]

    for cp in casefold_manufactured:
        candidate = f"stra{chr(cp)}e.de"
        assert normalize_domain(candidate) is None


def test_sharp_s_variants_never_collide_with_strasse_de() -> None:
    assert normalize_domain("straße.de") is None
    assert normalize_domain("STRAẞE.de") is None
    assert normalize_domain("strasse.de") == "strasse.de"

    for attacker in ("user@straße.de", "user@STRAẞE.de"):
        decision = evaluate_admission(
            claimed_domains=["strasse.de"],
            email=attacker,
            email_verified=True,
        )
        assert decision.admitted is False


def test_turkish_dotted_and_dotless_i_are_refused() -> None:
    # U+0130 (İ) and U+0131 (ı) remain non-ASCII after NFKC and fail the ASCII gate.
    assert normalize_domain("İ.example.com") is None
    assert normalize_domain("ı.example.com") is None
    assert normalize_domain("ACME\u0130.com") is None


def test_nfkc_manufactured_path_and_authority_delimiters_are_refused() -> None:
    # Both become pure ASCII after NFKC; only the post-NFKC positive grammar rejects them.
    fullwidth_slash = "acme.com\uff0fevil.com"
    fullwidth_at = "user\uff20evil.com"
    assert unicodedata.normalize("NFKC", fullwidth_slash) == "acme.com/evil.com"
    assert unicodedata.normalize("NFKC", fullwidth_at) == "user@evil.com"
    assert normalize_domain(fullwidth_slash) is None
    assert normalize_domain(fullwidth_at) is None


def test_fullwidth_vs_ideographic_dot_asymmetry() -> None:
    # U+FF0E NFKC-normalizes to ASCII '.' so homographs collide onto one stored value.
    assert normalize_domain("acme\uff0ecom") == "acme.com"
    # U+3002 and U+FF61 stay non-ASCII after NFKC and fail closed (stricter than IDNA ToASCII).
    assert normalize_domain("acme\u3002com") is None
    assert normalize_domain("acme\uff61com") is None


def test_nfkc_compatibility_homographs_collapse_to_identical_value() -> None:
    assert (
        normalize_domain("ACME.com")
        == normalize_domain("\uff41cme.com")
        == normalize_domain("\uff21CME.com")
        == normalize_domain("acme\uff0ecom")
        == normalize_domain("acme.com.")
        == "acme.com"
    )
    # Kelvin sign U+212A NFKC-normalizes to ASCII 'K', then lower() -> 'k'.
    assert normalize_domain("\u212a.com") == "k.com"


@pytest.mark.parametrize(
    "invisible",
    [
        "\u00ad",  # SOFT HYPHEN
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE
    ],
)
def test_invisible_characters_are_refused_fail_closed(invisible: str) -> None:
    assert normalize_domain(f"ac{invisible}me.com") is None


def test_non_canonical_punycode_is_rejected_while_canonical_passes() -> None:
    # Real canonical punycode for "münchen" is "xn--mnchen-3ya" and for "москва" is "xn--80adxhks".
    canonical_de = "xn--" + codecs.encode("münchen", "punycode").decode("ascii") + ".de"
    assert canonical_de == "xn--mnchen-3ya.de"
    assert normalize_domain(canonical_de) == "xn--mnchen-3ya.de"
    assert normalize_domain(canonical_de.upper()) == "xn--mnchen-3ya.de"

    # xn---80adxhks decodes cleanly in RFC 3492 punycode to "москва" (same U-label as
    # xn--80adxhks) and passes ASCII label grammar, yet fails the canonical round-trip check.
    assert codecs.decode(b"-80adxhks", "punycode") == codecs.decode(b"80adxhks", "punycode")
    assert normalize_domain("xn--80adxhks.com") == "xn--80adxhks.com"
    assert normalize_domain("xn---80adxhks.com") is None

    # Undecodable or grammar-invalid A-labels are also refused without raising.
    for bad in (
        "xn---80adxhks.com",
        "xn---a.com",
        "xn--zzzz.com",
        "xn--0.com",
        "xn--0000000000000000.com",
        "xn--a-.com",
        "xn--.com",
    ):
        assert normalize_domain(bad) is None


def test_fullwidth_consumer_domain_cannot_bypass_consumer_bar() -> None:
    for provider in ("gmail.com", "outlook.com", "yahoo.com", "icloud.com", "proton.me"):
        assert provider in ADMISSION_BARRED_CONSUMER_DOMAINS

    fullwidth_gmail = "\uff47mail\uff0ecom."
    assert normalize_domain(fullwidth_gmail) == "gmail.com"
    decision = evaluate_admission(
        claimed_domains=[fullwidth_gmail, "acme.com"],
        email=f"attacker@{fullwidth_gmail}",
        email_verified=True,
    )
    assert decision.admitted is False
    assert decision.domain == "gmail.com"
