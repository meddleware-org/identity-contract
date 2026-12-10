# Security Audit — `identity-contract`

**Classification:** Internal security review
**Project:** repos/identity-contract (the platform's identity contract, its Go verifier, its Rust crate and the conformance suite)
**Project type:** Go library and Rust crate (security-critical verification code, no service, no state)
**Template:**

- AUDIT_TEMPLATE.md (2026-11-01)
- AUDIT_TEMPLATE_AUTH.md (2026-10-08)
- AUDIT_TEMPLATE_RFC.md (2026-11-19)
- AUDIT_TEMPLATE_IOP.md (2026-11-19)
- AUDIT_TEMPLATE_PRIV.md (2026-11-20)
- AUDIT_TEMPLATE_DOCS.md (2026-11-20)

**Package manager / lockfile:** Go modules (standard library only); Cargo.lock committed for the Rust crate
**Publish model:** git tags (`v0.0.6` is the Rust crate's pin in the consoles); no registry package
**Runtime targets:** server (Go 1.26, Rust stable)
**Deployment status:** used in production by the registry token service and the relay origin verifier (Go) and by the content hub and Link in Bio consoles (Rust crate), since 2026-11-27 to 2026-12-04
**Review date:** 2026-12-04 (first pass, written for FU-0212)
**Reviewer:** Internal review
**Severity ceiling:** High — a flaw in a verifier accepts a token the provider did not issue
**Status:** first pass; no open findings; the contract is draft v1

---

## Executive summary

The contract (`docs/CONTRACT.md`) is the one interface every service, console, Worker and client relies on for sign-in and authorization, and this repository holds the two verifiers that implement it (Go for resource servers, Rust for the consoles) and the suite that decides whether a provider meets it. It had no audit until now. The review read the verifiers against the contract's sections and the tests that prove each control; it found nothing to fix. Both verifiers pin the algorithm list (never taken from the token), check issuer, audience, expiry, lifetime and `typ`, bind sender-constrained tokens to the caller's key with a one-use proof, bound every cache, and answer every refusal uniformly. The positive findings record that; the remaining items are on the register (a run against a second provider, FU-0182).

## Threat model / trust boundaries

An attacker who controls any token, ID token, logout token, DPoP proof, discovery document or key set that reaches a resource server or a console (they may also control the network between the verifier and the provider), and who wants a token accepted that the provider did not issue, accepted for the wrong audience, caller or purpose, or accepted again.

| Threat | Control | Test |
| --- | --- | --- |
| Algorithm confusion (`none`, HMAC with the public key, a token that names its own algorithm) | the algorithm list is pinned by the verifier (RS256, ES256, EdDSA; RSA at least 2048 bits), never taken from the token | `verifier/accesstoken_test.go`, `rust/src/jwt.rs` tests |
| Wrong issuer, audience, expiry, lifetime or `typ` (an ID token presented as an access token) | every claim is checked against the caller's configuration; `typ` must be `at+jwt`; lifetimes are capped | `accesstoken_test.go`, `idtoken_test.go` |
| Stolen sender-constrained token | `cnf.jkt` binds it to the caller's key (RFC 7638); the DPoP proof binds method, address, token hash and a one-use `jti` | `dpop_test.go`, `conformance/machine_test.go` |
| Replay of a proof, an ID token or a logout token | bounded replay caches keyed by `jti` | `dpop_test.go`, `rust/src/logout.rs` tests |
| A hostile or stale key set or discovery document | size and shape limits; refresh at most every 30 seconds on an unknown `kid`, never trusted older than an hour; the issuer must equal the configured one | `keyset_test.go`, `discovery_test.go` |
| A forged or confused authorization decision | AuthZEN answers are cached 30 s (allow) and 5 s (deny), never with a context, and any failure is a deny | `authzen` tests, `conformance/authzen_test.go` |
| Weak session identifiers or cookies in a console | 256 random bits, only a hash stored; the exact cookie attributes of the contract | `rust/src/session.rs` tests |
| Probing which check failed | one uniform RFC 9457 problem answer | the table in `verifier/problem.go` tests |

## Severity scale

Critical / High / Medium / Low / Info / Positive (unchanged across the corpus).

## Scope

In: `verifier/` (Go), `authzen/` (Go), `rust/` (the `meddleware-identity` crate), `conformance/` (the suite), `docs/CONTRACT.md`. Out: Keycloak and OpenFGA themselves (the workspace's `k8s/base/auth`), and each consumer's own use of the verifiers (their audits).

## Findings

### F1 — Positive: the algorithm list is pinned by the verifier
**Severity:** Positive
**Where:** `verifier/jwt.go`, `rust/src/jwt.rs`
**Issue:** —
**Impact:** `none`, an HMAC keyed with a public key, and a token that names its own algorithm are refused; RSA keys under 2048 bits are refused
**Remediation / evidence:** table-driven refusal tests in both languages; the relay verifier's RS256 and "RS256 confusion" tests (2026-12-03)

### F2 — Positive: every claim that matters is checked, and `typ` separates access tokens from ID tokens
**Severity:** Positive
**Where:** `verifier/accesstoken.go`, `idtoken.go`; `rust/src/idtoken.rs`, `logout.rs`
**Issue:** —
**Impact:** an ID token cannot be used as an access token and a logout token cannot be used as either; issuer, audience, expiry, lifetime and (for ID tokens) nonce and `iss` response parameter are enforced
**Remediation / evidence:** `accesstoken_test.go`, `idtoken_test.go`, the Rust unit tests (23)

### F3 — Positive: sender-constrained tokens and one-use proofs
**Severity:** Positive
**Where:** `verifier/dpop.go`
**Issue:** —
**Impact:** a stolen token is useless without the caller's key, and a captured proof works once
**Remediation / evidence:** `dpop_test.go`; the conformance suite's machine client against the live provider; the origin verifier's refusal table

### F4 — Positive: every cache is bounded and fails closed
**Severity:** Positive
**Where:** `verifier/keyset.go`, `rust/src/keyset.rs`, `authzen/`, `rust/src/authzen.rs`
**Issue:** —
**Impact:** an unknown `kid` refreshes the key set at most every 30 s; keys are never trusted older than an hour; AuthZEN answers are cached for 30 s (allow) and 5 s (deny), never with a context, and any failure is a deny
**Remediation / evidence:** `keyset_test.go`, `authzen` tests, `conformance/authzen_test.go`

### F5 — Positive: refusals are uniform and no secret is logged
**Severity:** Positive
**Where:** `verifier/problem.go`, `errors.go`
**Issue:** —
**Impact:** a caller learns only that the credential was refused; a log line carries a short code, never a token, a `sub` or an address
**Remediation / evidence:** the problem-details table test; the consumers' log assertions

### F6 — The conformance suite has only been run against one provider
**Severity:** Info   **Disposition:** deferred (FU-0182)
**Where:** `conformance/`
**Issue:** the contract is written against standards so that any provider passing the suite is a drop-in replacement, but only Keycloak has been run through it
**Impact:** the portability claim is untested; nothing is broken
**Remediation / evidence:** run the suite against the lean alternative (Rauthy) when the provider is next reviewed; FU-0182 records it as optional

### F7 — Drift: the repository had no audit
**Severity:** Low   **Disposition:** RESOLVED (2026-12-04)
**Where:** `docs/audit/`
**Issue:** every repository has an audit; this one had none
**Impact:** the DOCS, RFC, IOP, PRIV and CONF lens entries were missing
**Remediation / evidence:** this file

## RFC (standards inventory, B.RFC-1)

| Standard | Where |
| --- | --- |
| RFC 7517 JWK, RFC 7519 JWT | `verifier/jwk.go`, `jwt.go`; `rust/src/jwk.rs`, `jwt.rs` |
| RFC 7638 JWK thumbprint | `cnf.jkt` comparison (Go and Rust) |
| RFC 7636 PKCE | `rust/src/pkce.rs`; the conformance suite proves only S256 is accepted |
| RFC 7523 JWT client authentication | the conformance suite's machine client (`private_key_jwt`) |
| RFC 9068 JWT access tokens | `verifier/accesstoken.go` |
| RFC 9449 DPoP | `verifier/dpop.go` |
| RFC 9207 issuer identification | the console callback check (`rust/src/idtoken.rs` and the consoles) |
| RFC 9457 problem details | `verifier/problem.go` |
| OpenID Connect Core, Discovery, Back-Channel Logout | `verifier/idtoken.go`, `discovery.go`; `rust/src/idtoken.rs`, `discovery.rs`, `logout.rs` |
| AuthZEN 1.0 (OpenID Foundation) | `authzen/` and `rust/src/authzen.rs` |

No core path depends on an IETF draft. AuthZEN 1.0 is a final OpenID Foundation specification; its use is recorded in ADR-0016. Open standards not adopted yet are on triggers in FU-0195 (token exchange, resource indicators, FAPI, mTLS, JARM).

## IOP (portability and exit, B.IOP-2)

Nothing is stored. The contract is written against standards, not a product; Keycloak is the reference implementation and a provider that passes `conformance/` is a drop-in replacement (change the issuer). The one exit that matters is leaving Keycloak: the conformance suite is the test for the replacement, and `docs/auth/IDP_MIGRATION.md` of the workspace records the Rauthy alternative that was considered. Dependencies: the Go library uses only the standard library; the Rust crate is `meddleware-identity` (tag-pinned in the consumers, allowed in their `deny.toml`).

## PRIV

The verifiers see tokens and, for a console, an ID token; neither package logs a token, a `sub` or an address (a refusal is reported as a short code). The contract's section 8 limits what a console keeps (a hash of the session id, the ID token only to end the provider's session at sign-out). The login events that the provider itself keeps for 30 days are recorded in the processing record P6 of the workspace.

## DOCS and CONF

DOCS: every package has a package comment, every declaration a doc comment, and the Rust crate meets the line-level standard (2026-12-04, comment-only change; 23 tests). CONF: the conformance suite (`conformance/`, run against the live provider by `k8s/scripts/keycloak-live.sh conformance` in the workspace) is the configuration check of the provider; its browser artefacts test needs a person with a key and is run by `integrations/consoles-oidc`.

## Section A — Invariant verification matrix

| Invariant | Where | Proof |
| --- | --- | --- |
| I1 The algorithm list is pinned | `jwt.go`, `jwt.rs` | F1 |
| I2 Issuer, audience, expiry, lifetime and `typ` are checked | `accesstoken.go`, `idtoken.rs` | F2 |
| I3 A sender-constrained token needs its proof, once | `dpop.go` | F3 |
| I4 Caches are bounded; failures deny | `keyset.*`, `authzen*` | F4 |
| I5 Refusals are uniform; secrets are never logged | `problem.go` | F5 |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk
The Go module has no dependencies (standard library only). The Rust crate's dependencies are audited by `cargo deny` in `rust-ci.yml` (advisories, licences, sources); Dependabot is configured for Go modules, Actions and Cargo.

### B.2 Publish authority, capabilities & secret custody
Nothing is published to a registry: consumers pin git tags. No secret is held: the verifiers read only public keys and public discovery documents. The repository's workflows have no write access beyond `contents: read`.

## Section C — Test-coverage & hermetic/live split

### C.1 Coverage grade
High: table-driven refusal tests for every control in Go; 23 Rust tests (about 97 % of lines).

### C.2 Hermetic vs. live paths
Hermetic: all unit tests and fixtures (fake providers). Live: `conformance/` against the live provider (`k8s/scripts/keycloak-live.sh conformance` in the workspace) and the browser artefacts test (`integrations/consoles-oidc`, needs a virtual or real key).

## Section D — Deployment-readiness gates

### pre-localnet
n/a (no chain).
### pre-testnet
Met: used live by the registry, the relay origin and both consoles.
### pre-mainnet
Open: an external review of the contract and verifiers before mainnet (the workspace's FU-0018 covers the Move packages and the gateway; add this repository when the reviewer is chosen); the second-provider run (F6).

## Cross-project themes

The contract replaces two byte-identical Access JWT verifiers in the consoles (FU-0190) and the Worker's service token (stage 7). Consumers must keep their own checks in step with the contract's versions: a contract change is announced in `CHANGELOG.md` and the consumers bump the tag.

## Normative requirements

A consumer MUST use these packages rather than its own token checks, MUST pass its own audience and issuer, and MUST treat any verifier error as a refusal.

## Implementation suggestions

Keep the Rust crate and the Go library's tests in step (the same vectors); run the conformance suite on every provider upgrade.

## Open questions

- OQ1 — Is an external review of the verifiers part of the mainnet gate (FU-0018)? Not answered.

## Risks

A subtle error in a verifier would be accepted fleet-wide, which is why the tests are table-driven and the suite runs against a real provider; the risk is accepted until the external review.

## Re-verification log

- 2026-12-04 — first audit (FU-0212). Read the verifiers against `docs/CONTRACT.md`, ran the Go tests, the Rust tests (23) and `cargo clippy`, `cargo fmt`; the conformance suite passed against the live provider the same day (`keycloak-live.sh conformance`). RFC, IOP, PRIV, DOCS and CONF entries above.
