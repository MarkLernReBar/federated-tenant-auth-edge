# federated-tenant-auth-edge

**Stop cross-tenant federated SSO account takeover, sign-in loops, and custom-auth MFA bypasses before a session is minted.**
This library packages a total 9-step Unicode-safe domain normalizer and admission evaluator, an advisory host-to-tenant pinning gate, and a pure port-injected custom-auth MFA state machine with zero third-party runtime dependencies on Python 3.11+.

[![CI](https://github.com/MarkLernReBar/federated-tenant-auth-edge/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/federated-tenant-auth-edge/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-158%20passed-brightgreen.svg)](#verify-in-30-seconds)
[![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Why standard approaches break

| Failure mode | What naive setups do | What federated-tenant-auth-edge guarantees mechanically |
| --- | --- | --- |
| Unicode `casefold()` cross-domain admission | Calling `str.casefold()` before checking ASCII maps `U+00DF` (`ß`) and `U+1E9E` (`ẞ`) to `ss`, turning `straße.de` into a different owner's `strasse.de`. | `normalize_domain()` runs NFKC first, strips at most one trailing dot, and enforces `isascii()` before `lower()`. An exhaustive test over all 1,114,112 Unicode codepoints verifies that `lower()` manufactures ASCII from zero non-ASCII NFKC inputs. |
| Post-NFKC delimiter smuggling and non-canonical punycode | Prefiltering raw input for `/` or `@` misses fullwidth `U+FF0F` (`／`) and `U+FF20` (`＠`), and accepting any decodable `xn--` label lets `xn---80adxhks.com` collide with `xn--80adxhks.com`. | `normalize_domain()` applies a positive `[a-z0-9]([a-z0-9-]*[a-z0-9])?` per-label grammar after NFKC and requires every `xn--` label to round-trip byte-identically through stdlib RFC 3492 punycode. |
| Consumer mailbox takeover and writable IdP attestation bypass | Allowing `gmail.com` in a tenant allowlist or letting a writable `zoneinfo` claim override an unclaimed email domain opens just-in-time provisioning to outsiders. | `evaluate_admission()` drops 19 barred consumer domains ahead of allowlist matching, requires `email_verified=True`, and evaluates the verified email domain and IdP attestation as a strict conjunction so an attestation can only narrow admission. |
| Cross-tenant sign-in loops and reflected HTML errors | Minting a session for tenant A on tenant B's hostname produces an immediate 401 redirect loop, and interpolating the `Host` header into an error page creates XSS. | `resolve_host_tenant_id()` and `check_host_tenant_conflict()` catch the mismatch before minting while failing soft on resolver outages, and return the uninterpolated `CROSS_TENANT_LOGIN_MESSAGE` constant. |
| Unenrolled required-MFA bypass and challenge secret leaks | Skipping TOTP when `mfa_enrolled` is false bypasses a tenant's `REQUIRED` policy, storing tokens in public challenge parameters exposes them to clients, and stamping roles into tokens breaks next-request revocation. | `define_auth_challenge()` plans `TOTP` for every `REQUIRED` tenant so unenrolled users fail closed, `create_auth_challenge()` confines `passwordVerifiedToken` to `private_parameters`, `verify_auth_challenge()` isolates `UNAVAILABLE` infra errors from credential verdicts, and `claims_from_app_client()` rejects role, group, scope, entitlement, and permission keys. |

## Verify in 30 seconds

Install the package and development tools:

```sh
python3 -m pip install -e ".[dev]"
```

Run the test suite (158 passing tests, including an exhaustive 1,114,112-codepoint Unicode sweep, zero network calls):

```sh
PYTHONPATH=src pytest -q
```

Run the offline demonstration covering Unicode homograph attacks, host-tenant conflict blocking, and MFA challenge state transitions:

```sh
PYTHONPATH=src python3 examples/demo.py
```

Observed output from `examples/demo.py`:

```text
== 1. 9-step Unicode-safe domain normalization & admission ==
  [casefold sharp-s (U+00DF)] 'straße.de' -> REFUSED (None)
  [casefold capital sharp-s (U+1E9E)] 'STRAẞE.de' -> REFUSED (None)
  [Turkish dotted I (U+0130)] 'İ.example.com' -> REFUSED (None)
  [NFKC fullwidth slash (U+FF0F)] 'acme.com／evil.com' -> REFUSED (None)
  [NFKC fullwidth at-sign (U+FF20)] 'user＠evil.com' -> REFUSED (None)
  [ideographic full stop (U+3002)] 'acme。com' -> REFUSED (None)
  [non-canonical punycode collision] 'xn---80adxhks.com' -> REFUSED (None)
  [undecodable punycode] 'xn--zzzz.com' -> REFUSED (None)
  [double trailing dot] 'acme.com..' -> REFUSED (None)
  Homograph collision set (4 variants) -> ['acme.com']
  Consumer takeover attempt (gmail.com in allowlist) -> admitted=False outcome=domain_not_claimed
  Conjunction guard (claimed attestation + unclaimed email) -> admitted=False outcome=domain_not_claimed
  Verified claimed domain + borrowed timezone -> admitted=True domain=acme.com

== 2. Advisory pre-mint host <-> tenant pinning ==
  tenant-acme signing in on beta.example.com -> conflict=True
  XSS-safe static message: Your account is not in the organization for this sign-in address. Use your organization's own address, or ask your administrator for it.
  tenant-acme signing in on acme.example.com -> conflict=False

== 3. Pure custom-auth MFA challenge state machine & claim projection ==
  Enrolled REQUIRED flow: PASSWORD -> TOTP -> issue_tokens=True
  TOTP secret isolation: public_keys=['challengeType', 'mfaEnrolled'] private_keys=['passwordVerifiedToken']
  Unenrolled REQUIRED flow: next=TOTP -> fail_authentication=True issue_tokens=False
  Projected pre-token claims (zero roles): {'custom:tenant_id': 'tenant-acme', 'cell': 'cell-us-1', 'custom:idp_domain': 'ACME.com'}

All federated-tenant-auth-edge guarantees verified offline.
Completed in 0.31 ms (offline, stdlib only).
```

## Architecture

```mermaid
flowchart LR
  IN["OIDC email + IdP domain claims"] --> NORM["domain_admission.normalize_domain (9-step ASCII gate)"]
  NORM --> ADMIT["domain_admission.evaluate_admission (conjunction + consumer bar)"]
  HOST["Request host + account tenant"] --> PIN["host_pin.evaluate_host_pin (advisory pre-mint gate)"]
  PIN --> MSG["CROSS_TENANT_LOGIN_MESSAGE (static XSS-safe copy)"]
  HOOK["Custom-auth session + VerifyPort"] --> DEF["mfa_machine.define_auth_challenge"]
  DEF --> CRE["mfa_machine.create_auth_challenge (private token only)"]
  CRE --> VER["mfa_machine.verify_auth_challenge (fail-closed UNAVAILABLE)"]
  APP["Trusted client_id + userAttributes"] --> CLM["mfa_machine.resolve_pre_token_claims (zero roles)"]
```

## Core mechanics

### Nine-step domain normalization and admission (`federated_tenant_auth_edge.domain_admission`)

`normalize_domain()` is total and returns `None` for every invalid or non-string input without raising. It executes these nine steps in fixed order:

1. Reject any value that is not a non-empty `str`.
2. Apply `unicodedata.normalize("NFKC", value)` so fullwidth and compatibility homographs (`ａcme.com`, `acme．com`) collapse onto one canonical value.
3. Strip at most one trailing root dot so `acme.com.` normalizes to `acme.com` while `acme.com..` fails.
4. Enforce `isascii()` before any case conversion so genuine U-labels (`straße.de`, `STRAẞE.de`, `İ.com`) and invisible characters (`\u00ad`, `\u200b`, `\u200c`) fail closed.
5. Apply `lower()` and never `casefold()`.
6. Enforce total length of at most 253 characters.
7. Require at least two dot-separated labels.
8. Enforce per-label length from 1 to 63 characters against the positive post-NFKC grammar `[a-z0-9](?:[a-z0-9-]*[a-z0-9])?`.
9. Decode and re-encode every `xn--` label with stdlib RFC 3492 `punycode`, requiring byte-identical round-trip equality and catching `(UnicodeError, ValueError)`.

`evaluate_admission()` evaluates four diagnostic outcomes in strict precedence order:

1. `AdmissionOutcome.DOMAIN_ALLOWLIST_EMPTY` fires first so an unpopulated tenant allowlist is never masked as a per-user error.
2. `AdmissionOutcome.DOMAIN_NOT_A_LABEL` reports an unnormalizable verified email domain or dedicated `attested_domain`. A non-normalizing `borrowed_attestation` (such as an IANA timezone `"America/New_York"` in `zoneinfo`) is treated as absent, while any valid domain in `borrowed_attestation` narrows admission in full.
3. `AdmissionOutcome.DOMAIN_ATTESTATION_MISSING` fires when the email is absent or `email_verified` is false. An IdP attestation alone never admits a user.
4. `AdmissionOutcome.DOMAIN_NOT_CLAIMED` fires for barred consumer domains (`ADMISSION_BARRED_CONSUMER_DOMAINS`) and for exact-match misses on either the verified email domain or the attested domain.

Use `verify_consumer_domain_containment(admission_barred, control_plane_barred)` in CI to verify that login-side consumer bars stay a subset of control-plane write validators.

### Advisory pre-mint host-tenant pinning (`federated_tenant_auth_edge.host_pin`)

Call `resolve_host_tenant_id(host, resolver=...)` once per login request, then pass the result to `check_host_tenant_conflict(host_tenant_id, account_tenant_id)` for each candidate account. Use `evaluate_host_pin()` for a one-shot check that attaches `CROSS_TENANT_LOGIN_MESSAGE` on conflict.

This gate is advisory and fails soft. If the resolver raises `HostResolutionError` or any unexpected exception, `resolve_host_tenant_id()` logs one warning carrying `HOST_PIN_UNDECIDED_LOG_MARKER` and returns `None` so authoritative per-request middleware remains the fail-closed enforcement point.

### Pure custom-auth MFA challenge machine and claim projection (`federated_tenant_auth_edge.mfa_machine`)

All verification I/O enters through an injected `VerifyPort` callable returning `VerifyTransportResult(status, body)`.

- `required_challenges(TenantAuthContext)` returns `("PASSWORD",)` for `DISABLED` or unenrolled `OPTIONAL` policies, and `("PASSWORD", "TOTP")` for enrolled `OPTIONAL` and every `REQUIRED` policy regardless of enrollment.
- `define_auth_challenge(ctx, session)` verifies exact positional challenge names and pass booleans, failing closed on any mismatch or failure.
- `create_auth_challenge(name, ctx, password_verified_token=...)` emits client hints in `public_parameters` and restricts `passwordVerifiedToken` to `private_parameters` on the `TOTP` step only.
- `VerifyRequest.to_payload()` omits the `password` field completely in Mode B when `password_verified_token` is present.
- `interpret_verify_result()` requires a strict Python `bool` for `verified`, maps `401`, `429`, `5xx`, `None`, and malformed bodies to `CredentialVerdict.UNAVAILABLE`, and collapses unknown failure reasons to `CredentialVerdict.INVALID_CREDENTIALS` to prevent account enumeration.
- `claims_from_app_client()` and `resolve_pre_token_claims()` stamp only `custom:tenant_id`, `cell`, and an optional raw `custom:idp_domain` attribute read from `userAttributes` via `attested_domain_from_event()`. Any key containing `role`, `entitlement`, `group`, `scope`, or `permission` raises `ClaimsError`.

### CLI usage (`federated-tenant-auth-edge`)

Normalize a candidate domain (exits `0` when accepted and `1` when refused):

```sh
federated-tenant-auth-edge normalize-domain "ａcme．com."
```

Evaluate federated admission from the shell (exits `0` when admitted and `1` when denied):

```sh
federated-tenant-auth-edge check-admission \
  --claimed acme.com \
  --email alice@ACME.com \
  --verified \
  --borrowed America/New_York
```

Run the built-in offline proof walkthrough:

```sh
federated-tenant-auth-edge demo
```

## License

MIT. See [LICENSE](LICENSE).

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 2. Zero-secret security, streams, and verified actions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [outbound-claim-guard](https://github.com/MarkLernReBar/outbound-claim-guard) | Zero-LLM fail-closed prompt-leak and span-based numeric claim-grounding firewall for AI outbound copy |
| [crm-effect-dag](https://github.com/MarkLernReBar/crm-effect-dag) | Compile-approve-execute DAG planner for multi-object CRM mutations with leases, schema-tolerant batching, and zero-PII readbacks |
| [agent-mandate-gateway](https://github.com/MarkLernReBar/agent-mandate-gateway) | Bounded autonomous-agent pilot mandates, unforgeable capability gateway, cursor-pinned discovery, and two-phase usage accounting |
| [webhook-floor-auth](https://github.com/MarkLernReBar/webhook-floor-auth) | Zero-dependency downgrade-proof multi-scheme webhook signature verifier with monotonic security floors |
| **federated-tenant-auth-edge** (this repo) | Unicode-proven federated SSO domain admission, host-tenant anti-loop pinning, and pure custom-auth MFA state machine |
| [mcp-grant-proxy](https://github.com/MarkLernReBar/mcp-grant-proxy) | Zero-secret multi-tenant stdio MCP proxy with single-use HMAC grants and 3D pre-flight cost reservation |
| [tool-refusal-boundary](https://github.com/MarkLernReBar/tool-refusal-boundary) | Zero-echo structural tool validation refusals and Unicode 15.1 secret admission |
| [agui-replay-ledger](https://github.com/MarkLernReBar/agui-replay-ledger) | HMAC-signed resume cursors and hash-chained SQLite AG-UI stream ledger |
| [django-tenant-outbox](https://github.com/MarkLernReBar/django-tenant-outbox) | Multi-tenant Django outbox with pre-effect authority, two-phase idempotency, DLQ reconciliation, cadence algebra, and RLS reaping |
| [verified-agent-actions](https://github.com/MarkLernReBar/verified-agent-actions) | SHA-256 pinned approved copy and closed-loop destination readback verification |
| [slack-agent-surface](https://github.com/MarkLernReBar/slack-agent-surface) | Zero-dep TypeScript Slack Block Kit validator, double-tap firewall, and session streaming |
| [scene-cue-video](https://github.com/MarkLernReBar/scene-cue-video) | Contract-bound narrated video scene prop resolver, TTS cue alignment, and TypeScript offscreen measurement runtime |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->
